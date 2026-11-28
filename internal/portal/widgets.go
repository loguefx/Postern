package portal

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"postern/internal/store"
)

// Home page widgets: who's home (by whose phones are on the network), what's
// playing on Jellyfin, and download queues (qBittorrent, SABnzbd). Postern
// reads the apps with a key or login you give it on the app's page.

var widgetKinds = []struct{ ID, Label, KeyLabel, UserLabel string }{
	{"jellyfin", "Jellyfin: now playing", "API key (Jellyfin → Dashboard → API keys)", ""},
	{"qbittorrent", "qBittorrent: downloads", "Password", "Username"},
	{"sabnzbd", "SABnzbd: downloads", "API key (SABnzbd → Config → General)", ""},
}

var widgetHTTP = &http.Client{Timeout: 4 * time.Second}

type widgetCache struct {
	mu   sync.Mutex
	at   map[string]time.Time
	data map[string]any
	jars map[string]http.CookieJar // qBittorrent sessions
}

// cached runs fetch at most every 15 seconds per key.
func (c *widgetCache) cached(key string, fetch func() any) any {
	c.mu.Lock()
	if c.at == nil {
		c.at, c.data, c.jars = map[string]time.Time{}, map[string]any{}, map[string]http.CookieJar{}
	}
	if t, ok := c.at[key]; ok && time.Since(t) < 15*time.Second {
		v := c.data[key]
		c.mu.Unlock()
		return v
	}
	c.mu.Unlock()
	v := fetch()
	c.mu.Lock()
	c.at[key], c.data[key] = time.Now(), v
	c.mu.Unlock()
	return v
}

func (c *widgetCache) jar(key string) http.CookieJar {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jars == nil {
		c.jars = map[string]http.CookieJar{}
	}
	if j, ok := c.jars[key]; ok {
		return j
	}
	j, _ := cookiejar.New(nil)
	c.jars[key] = j
	return j
}

func (c *widgetCache) forget(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.at, key)
	delete(c.jars, key)
}

// ---- who's home ----

type homePerson struct {
	Name    string
	Devices []string
	Since   time.Time
}

func (s *Server) whoHome(ctx context.Context, st store.State) []homePerson {
	now := time.Now()
	by := map[string]*homePerson{}
	for _, d := range st.Devices {
		if d.Owner == "" || now.Sub(d.LastSeen) > 12*time.Minute {
			continue
		}
		p := by[d.Owner]
		if p == nil {
			name := d.Owner
			if u := s.loadUser(ctx, d.Owner); u != nil {
				name = u.Name
			}
			p = &homePerson{Name: name}
			by[d.Owner] = p
		}
		p.Devices = append(p.Devices, d.Label())
	}
	var out []homePerson
	for _, p := range by {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ---- Jellyfin ----

type playing struct {
	App, User, Title, Sub, Device string
	Pct                           int
	Paused                        bool
}

type widgetResult[T any] struct {
	Items []T
	Err   string
	App   string
	Speed string
}

func (s *Server) jellyfinNowPlaying(ctx context.Context, a store.App) widgetResult[playing] {
	res := widgetResult[playing]{App: a.Name}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(a.URL, "/")+"/Sessions?activeWithinSeconds=900", nil)
	req.Header.Set("Authorization", `MediaBrowser Token="`+a.APIKey+`"`)
	resp, err := widgetHTTP.Do(req)
	if err != nil {
		res.Err = "Couldn't reach " + a.Name
		return res
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		res.Err = a.Name + " didn't accept the API key"
		return res
	}
	var sessions []struct {
		UserName       string
		DeviceName     string
		Client         string
		NowPlayingItem *struct {
			Name, SeriesName, Type string
			ParentIndexNumber      int
			IndexNumber            int
			RunTimeTicks           int64
			ProductionYear         int
		}
		PlayState struct {
			PositionTicks int64
			IsPaused      bool
		}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&sessions); err != nil {
		res.Err = "Odd answer from " + a.Name
		return res
	}
	for _, x := range sessions {
		it := x.NowPlayingItem
		if it == nil {
			continue
		}
		p := playing{App: a.Name, User: x.UserName, Title: it.Name, Device: x.DeviceName, Paused: x.PlayState.IsPaused}
		switch {
		case it.SeriesName != "":
			p.Title = it.SeriesName
			p.Sub = fmt.Sprintf("S%d·E%d %s", it.ParentIndexNumber, it.IndexNumber, it.Name)
		case it.ProductionYear > 0:
			p.Sub = fmt.Sprint(it.ProductionYear)
		}
		if it.RunTimeTicks > 0 {
			p.Pct = int(100 * x.PlayState.PositionTicks / it.RunTimeTicks)
		}
		res.Items = append(res.Items, p)
	}
	return res
}

// ---- downloads ----

type download struct {
	Name  string
	Pct   int
	Left  string
	State string
}

func (s *Server) qbitDownloads(ctx context.Context, a store.App) widgetResult[download] {
	res := widgetResult[download]{App: a.Name}
	base := strings.TrimRight(a.URL, "/")
	client := &http.Client{Timeout: widgetHTTP.Timeout, Jar: s.widgets.jar(a.ID)}
	get := func() (*http.Response, error) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v2/torrents/info?filter=active&sort=added_on&reverse=true&limit=8", nil)
		req.Header.Set("Referer", base)
		return client.Do(req)
	}
	resp, err := get()
	if err == nil && resp.StatusCode == 403 { // not signed in yet
		resp.Body.Close()
		form := url.Values{"username": {a.APIUser}, "password": {a.APIKey}}
		lr, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v2/auth/login", strings.NewReader(form.Encode()))
		lr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		lr.Header.Set("Referer", base)
		lresp, lerr := client.Do(lr)
		if lerr != nil {
			res.Err = "Couldn't reach " + a.Name
			return res
		}
		body, _ := io.ReadAll(io.LimitReader(lresp.Body, 256))
		lresp.Body.Close()
		if !strings.Contains(string(body), "Ok") {
			res.Err = a.Name + " didn't accept the username and password"
			return res
		}
		resp, err = get()
	}
	if err != nil {
		res.Err = "Couldn't reach " + a.Name
		return res
	}
	defer resp.Body.Close()
	var ts []struct {
		Name     string  `json:"name"`
		Progress float64 `json:"progress"`
		ETA      int64   `json:"eta"`
		State    string  `json:"state"`
		DLSpeed  int64   `json:"dlspeed"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&ts); err != nil {
		res.Err = "Odd answer from " + a.Name
		return res
	}
	var speed int64
	for _, t := range ts {
		speed += t.DLSpeed
		d := download{Name: t.Name, Pct: int(t.Progress * 100), State: t.State}
		if t.ETA > 0 && t.ETA < 8640000 {
			d.Left = human(time.Duration(t.ETA) * time.Second)
		}
		res.Items = append(res.Items, d)
	}
	if speed > 0 {
		res.Speed = humanRate(speed)
	}
	return res
}

func (s *Server) sabDownloads(ctx context.Context, a store.App) widgetResult[download] {
	res := widgetResult[download]{App: a.Name}
	q := url.Values{"mode": {"queue"}, "output": {"json"}, "limit": {"8"}, "apikey": {a.APIKey}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(a.URL, "/")+"/api?"+q.Encode(), nil)
	resp, err := widgetHTTP.Do(req)
	if err != nil {
		res.Err = "Couldn't reach " + a.Name
		return res
	}
	defer resp.Body.Close()
	var body struct {
		Error string `json:"error"`
		Queue struct {
			Speed string `json:"speed"`
			Slots []struct {
				Filename   string `json:"filename"`
				Percentage string `json:"percentage"`
				Timeleft   string `json:"timeleft"`
				Status     string `json:"status"`
			} `json:"slots"`
		} `json:"queue"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&body); err != nil {
		res.Err = "Odd answer from " + a.Name
		return res
	}
	if body.Error != "" {
		res.Err = a.Name + ": " + body.Error
		return res
	}
	for _, x := range body.Queue.Slots {
		var pct int
		fmt.Sscan(x.Percentage, &pct)
		res.Items = append(res.Items, download{Name: x.Filename, Pct: pct, Left: x.Timeleft, State: x.Status})
	}
	if sp := strings.TrimSpace(body.Queue.Speed); sp != "" && sp != "0" && sp != "0 " {
		res.Speed = sp + "B/s"
	}
	return res
}

func humanRate(bps int64) string {
	switch {
	case bps >= 1<<20:
		return fmt.Sprintf("%.1f MB/s", float64(bps)/(1<<20))
	case bps >= 1<<10:
		return fmt.Sprintf("%d KB/s", bps>>10)
	}
	return fmt.Sprintf("%d B/s", bps)
}

// ---- settings on the app page ----

func (s *Server) appWidget(w http.ResponseWriter, r *http.Request, u *user) {
	a, ok := s.appFrom(w, r, u)
	if !ok {
		return
	}
	back := "/admin/apps/" + a.ID
	kind := r.FormValue("widget_kind")
	valid := kind == ""
	for _, k := range widgetKinds {
		valid = valid || k.ID == kind
	}
	if !valid {
		fail(w, r, back, "Pick a widget.")
		return
	}
	key, user := strings.TrimSpace(r.FormValue("api_key")), strings.TrimSpace(r.FormValue("api_user"))
	s.Store.Update(func(st *store.State) error {
		p := st.App(a.ID)
		if p == nil {
			return nil
		}
		if kind == "" {
			p.WidgetKind, p.APIKey, p.APIUser = "", "", ""
			return nil
		}
		if p.WidgetKind != kind {
			p.APIKey, p.APIUser = "", ""
		}
		p.WidgetKind = kind
		if key != "" {
			p.APIKey = key
		}
		p.APIUser = user
		switch kind {
		case "jellyfin":
			st.Widgets.NowPlaying = true
		default:
			st.Widgets.Downloads = true
		}
		return nil
	})
	s.widgets.forget(a.ID)
	if kind == "" {
		done(w, r, back, "Widget removed.")
		return
	}
	done(w, r, back, "Saved. The widget is on your home page.")
}
