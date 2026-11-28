package portal

import (
	"context"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"rsc.io/qr"

	"postern/internal/store"
)

// The home page: app tiles (opened through /go/{id} so launches are
// counted), announcements, maintenance notices, and widgets.

func (s *Server) homeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", s.signedIn(s.launcher))
	mux.HandleFunc("GET /widgets", s.signedIn(s.widgetsPartial))
	mux.HandleFunc("GET /wifi.svg", s.signedIn(s.wifiQR))
	mux.HandleFunc("GET /admin/settings/home", s.admin(s.homeSettingsPage))
	mux.HandleFunc("POST /admin/settings/home", s.admin(s.homeSettingsSave))
}

func (s *Server) launcher(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	now := time.Now()
	var tiles []tile
	var visible []string
	for _, a := range st.Apps {
		if canSee(u, a) {
			t := s.tileFor(a)
			if st.InMaintenance(a.ID, now) != nil && (t.Status.State == "down" || t.Status.State == "degraded") {
				t.Maint = true
			}
			tiles = append(tiles, t)
			visible = append(visible, a.ID)
		}
	}
	sort.Slice(tiles, func(i, j int) bool { return strings.ToLower(tiles[i].Name) < strings.ToLower(tiles[j].Name) })
	var maint []maintRow
	for _, m := range s.maintRows(st, "", now, false) {
		if m.From.Sub(now) < 7*24*time.Hour && s.maintVisible(st, m.ID, visible) {
			maint = append(maint, m)
		}
	}
	var wake []store.Device
	if u.IsAdmin() {
		for _, d := range st.Devices {
			if d.Wake {
				wake = append(wake, d)
			}
		}
	}
	data := map[string]any{
		"Tiles": tiles, "Welcome": s.welcomeBanner(u), "Banners": s.bannersFor(u, st), "Maint": maint, "Wake": wake,
		"WiFi": s.wifiFor(u, st), "HasWidgets": s.hasWidgets(u, st),
	}
	for k, v := range s.widgetData(r.Context(), u, st, false) {
		data[k] = v
	}
	s.render(w, r, u, http.StatusOK, "launcher.html", data)
}

func (s *Server) hasWidgets(u *user, st store.State) bool {
	if len(st.GameServers) > 0 && st.Widgets.Games {
		return true
	}
	if u.IsAdmin() || st.Widgets.WhoHomeEveryone {
		if st.Widgets.WhoHome {
			return true
		}
	}
	if !u.IsAdmin() {
		return false
	}
	for _, a := range st.Apps {
		if a.WidgetKind != "" && a.APIKey != "" {
			return true
		}
	}
	return false
}

// widgetData fills the widgets. With slow=false, app widgets are left for
// the page to load from /widgets so the home page never waits on an app.
func (s *Server) widgetData(ctx context.Context, u *user, st store.State, slow bool) map[string]any {
	data := map[string]any{}
	if st.Widgets.Games && len(st.GameServers) > 0 {
		data["Games"] = s.gameRows(u, nil)
	}
	if st.Widgets.WhoHome && (u.IsAdmin() || st.Widgets.WhoHomeEveryone) {
		data["Home"] = s.whoHome(ctx, st)
		data["ShowHome"] = true
	}
	if !u.IsAdmin() || !slow {
		return data
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	var play []widgetResult[playing]
	var dl []widgetResult[download]
	for _, a := range st.Apps {
		if a.WidgetKind == "" || a.APIKey == "" {
			continue
		}
		wg.Add(1)
		go func(a store.App) {
			defer wg.Done()
			v := s.widgets.cached(a.ID, func() any {
				switch a.WidgetKind {
				case "jellyfin":
					return s.jellyfinNowPlaying(ctx, a)
				case "qbittorrent":
					return s.qbitDownloads(ctx, a)
				case "sabnzbd":
					return s.sabDownloads(ctx, a)
				}
				return nil
			})
			mu.Lock()
			defer mu.Unlock()
			switch x := v.(type) {
			case widgetResult[playing]:
				play = append(play, x)
			case widgetResult[download]:
				dl = append(dl, x)
			}
		}(a)
	}
	wg.Wait()
	sort.Slice(play, func(i, j int) bool { return play[i].App < play[j].App })
	sort.Slice(dl, func(i, j int) bool { return dl[i].App < dl[j].App })
	if st.Widgets.NowPlaying && len(play) > 0 {
		data["Playing"] = play
	}
	if st.Widgets.Downloads && len(dl) > 0 {
		data["Downloads"] = dl
	}
	return data
}

// widgetsPartial is the widget area, loaded (and refreshed) by the home page.
func (s *Server) widgetsPartial(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	data := s.widgetData(r.Context(), u, st, true)
	data["Me"] = u
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := s.pages["launcher.html"].ExecuteTemplate(w, "widgets", data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

// ---- guest Wi-Fi ----

type wifiCard struct {
	SSID, Password, Security string
}

func (s *Server) wifiFor(u *user, st store.State) *wifiCard {
	g := st.GuestWiFi
	if g.SSID == "" || (!g.Everyone && !u.IsAdmin()) {
		return nil
	}
	sec := map[string]string{"WEP": "WEP", "nopass": "No password"}[g.Security]
	if sec == "" {
		sec = "WPA"
	}
	return &wifiCard{SSID: g.SSID, Password: g.Password, Security: sec}
}

// wifiString is the text phones understand when scanning a Wi-Fi QR code.
func wifiString(g store.GuestWiFi) string {
	esc := strings.NewReplacer(`\`, `\\`, `;`, `\;`, `,`, `\,`, `:`, `\:`, `"`, `\"`)
	t := g.Security
	if t == "" {
		t = "WPA"
	}
	out := "WIFI:T:" + t + ";S:" + esc.Replace(g.SSID) + ";"
	if t != "nopass" {
		out += "P:" + esc.Replace(g.Password) + ";"
	}
	if g.Hidden {
		out += "H:true;"
	}
	return out + ";"
}

func qrSVG(text string) (string, error) {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}
	const quiet = 4
	n := c.Size + 2*quiet
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, n, n, n, n)
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if c.Black(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}

func (s *Server) wifiQR(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	if s.wifiFor(u, st) == nil {
		http.NotFound(w, r)
		return
	}
	svg, err := qrSVG(wifiString(st.GuestWiFi))
	if err != nil {
		http.Error(w, "couldn't make the code", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Write([]byte(svg))
}

func (s *Server) homeSettingsPage(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	var qrcode template.HTML
	if st.GuestWiFi.SSID != "" {
		if svg, err := qrSVG(wifiString(st.GuestWiFi)); err == nil {
			qrcode = template.HTML(svg) // built from our own path data; no user text inside
		}
	}
	s.render(w, r, u, http.StatusOK, "home_settings.html", map[string]any{
		"W": st.Widgets, "G": st.GuestWiFi, "Categories": st.Categories, "QR": qrcode,
		"Report": st.Report, "Weekdays": []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"},
	})
}

func (s *Server) homeSettingsSave(w http.ResponseWriter, r *http.Request, u *user) {
	back := "/admin/settings/home"
	switch r.FormValue("part") {
	case "widgets":
		s.Store.Update(func(st *store.State) error {
			st.Widgets.WhoHome = r.FormValue("who_home") == "1"
			st.Widgets.WhoHomeEveryone = r.FormValue("who_home_everyone") == "1"
			st.Widgets.NowPlaying = r.FormValue("now_playing") == "1"
			st.Widgets.Downloads = r.FormValue("downloads") == "1"
			st.Widgets.Games = r.FormValue("games") == "1"
			return nil
		})
	case "wifi":
		g := store.GuestWiFi{
			SSID: strings.TrimSpace(r.FormValue("ssid")), Password: r.FormValue("password"),
			Security: r.FormValue("security"), Hidden: r.FormValue("hidden") == "1",
			Range: strings.TrimSpace(r.FormValue("range")), Category: r.FormValue("category"), Everyone: r.FormValue("everyone") == "1",
		}
		if g.Security != "WEP" && g.Security != "nopass" {
			g.Security = "WPA"
		}
		if len(g.SSID) > 32 {
			fail(w, r, back, "Wi-Fi names are at most 32 characters.")
			return
		}
		if g.Security == "WPA" && g.SSID != "" && (len(g.Password) < 8 || len(g.Password) > 63) {
			fail(w, r, back, "WPA passwords are 8 to 63 characters.")
			return
		}
		if g.Range != "" {
			p, err := netip.ParsePrefix(g.Range)
			if err != nil {
				fail(w, r, back, "Write the guest network's range like 192.168.50.0/24.")
				return
			}
			g.Range = p.Masked().String()
		}
		s.Store.Update(func(st *store.State) error {
			if g.Category != "" && st.Category(g.Category) == nil {
				g.Category = ""
			}
			st.GuestWiFi = g
			return nil
		})
	case "report":
		var day, hour int
		fmt.Sscan(r.FormValue("weekday"), &day)
		fmt.Sscan(r.FormValue("hour"), &hour)
		s.Store.Update(func(st *store.State) error {
			st.Report.Off = r.FormValue("on") != "1"
			st.Report.Weekday, st.Report.Hour = (day%7+7)%7, (hour%24+24)%24
			return nil
		})
	}
	done(w, r, back, "Saved.")
}
