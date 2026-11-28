package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"postern/internal/notify"
	"postern/internal/store"
)

// The internet line: speed tests against Cloudflare's public speed servers
// (every 6 hours by default), and a log of every time the internet or the
// router stopped answering, so you can tell your network apart from your
// provider's. Kept 90 days in data/isp.json.

type speedTest struct {
	At     time.Time `json:"at"`
	Down   float64   `json:"down"` // Mbit/s
	Up     float64   `json:"up"`
	PingMs int       `json:"ping"`
	Jitter int       `json:"jitter,omitempty"`
	Err    string    `json:"err,omitempty"`
	Manual bool      `json:"manual,omitempty"`
}

type outage struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to,omitempty"` // zero = still going
	Kind string    `json:"kind"`         // no-internet (provider) or offline (router/cable)
}

type ispLog struct {
	mu      sync.Mutex
	path    string
	Tests   []speedTest `json:"tests"`
	Outages []outage    `json:"outages"`
	running bool
}

func openISP(dir string) *ispLog {
	l := &ispLog{}
	if dir == "" {
		return l
	}
	l.path = filepath.Join(dir, "isp.json")
	if raw, err := os.ReadFile(l.path); err == nil {
		json.Unmarshal(raw, l)
	}
	// An outage left open by a restart ended when Postern stopped; we don't know when.
	for i := range l.Outages {
		if l.Outages[i].To.IsZero() {
			l.Outages[i].To = l.Outages[i].From
		}
	}
	return l
}

func (l *ispLog) saveLocked() {
	cut := time.Now().AddDate(0, 0, -90)
	l.Tests = keepAfter(l.Tests, func(t speedTest) time.Time { return t.At }, cut)
	l.Outages = keepAfter(l.Outages, func(o outage) time.Time { return o.From }, cut)
	if l.path == "" {
		return
	}
	raw, _ := json.Marshal(l)
	tmp := l.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err == nil {
		os.Rename(tmp, l.path)
	}
}

func keepAfter[T any](xs []T, at func(T) time.Time, cut time.Time) []T {
	out := xs[:0]
	for _, x := range xs {
		if !at(x).Before(cut) {
			out = append(out, x)
		}
	}
	return out
}

// netChanged is called by the connection check when the state changes.
// Notifications can only go out once the internet is back, so the message
// says how long it was down.
func (s *Server) netChanged(prev, cur string, at time.Time) {
	l := s.isp
	l.mu.Lock()
	var ended *outage
	if n := len(l.Outages); n > 0 && l.Outages[n-1].To.IsZero() {
		l.Outages[n-1].To = at
		o := l.Outages[n-1]
		ended = &o
	}
	if cur == "no-internet" || cur == "offline" {
		l.Outages = append(l.Outages, outage{From: at, Kind: cur})
	}
	l.saveLocked()
	l.mu.Unlock()
	if cur == "online" && ended != nil && ended.To.Sub(ended.From) >= time.Minute {
		where := "Your internet provider"
		if ended.Kind == "offline" {
			where = "Postern couldn't reach your router either, so it was likely a cable, Wi-Fi or router problem, not"
			where += " your provider"
		}
		body := fmt.Sprintf("The internet was down for %s (%s → %s). %s.", human(ended.To.Sub(ended.From)),
			ended.From.Local().Format("Jan 2 15:04"), ended.To.Local().Format("15:04"), strings.TrimSuffix(where, "."))
		if ended.Kind != "offline" {
			body = fmt.Sprintf("The internet was down for %s (%s → %s). Your router kept answering, so it was likely your provider.",
				human(ended.To.Sub(ended.From)), ended.From.Local().Format("Jan 2 15:04"), ended.To.Local().Format("15:04"))
		}
		s.notify(notify.Message{Kind: "internet", Tags: "globe_with_meridians", Title: "Internet is back", Body: body, URL: s.link("/admin/internet")})
	}
}

// ---- speed test ----

const cfSpeed = "https://speed.cloudflare.com"

var speedClient = &http.Client{Timeout: 90 * time.Second}

func runSpeedTest(ctx context.Context) speedTest {
	t := speedTest{At: time.Now()}
	// Latency: median of a few tiny requests (time to first byte).
	var pings []float64
	for i := 0; i < 6; i++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, cfSpeed+"/__down?bytes=0", nil)
		start := time.Now()
		resp, err := speedClient.Do(req)
		if err != nil {
			t.Err = "Couldn't reach Cloudflare's speed test"
			return t
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if i > 0 { // the first one includes setting up the connection
			pings = append(pings, float64(time.Since(start).Microseconds())/1000)
		}
	}
	sort.Float64s(pings)
	t.PingMs = int(math.Round(pings[len(pings)/2]))
	var jit float64
	for i := 1; i < len(pings); i++ {
		jit += math.Abs(pings[i] - pings[i-1])
	}
	t.Jitter = int(math.Round(jit / float64(len(pings)-1)))

	// Download: 25 MB.
	const downBytes = 25_000_000
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/__down?bytes=%d", cfSpeed, downBytes), nil)
	start := time.Now()
	resp, err := speedClient.Do(req)
	if err != nil {
		t.Err = "The download test failed: " + err.Error()
		return t
	}
	n, _ := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if secs := time.Since(start).Seconds(); secs > 0 {
		t.Down = round1(float64(n) * 8 / secs / 1e6)
	}

	// Upload: 8 MB.
	const upBytes = 8_000_000
	body := bytes.NewReader(make([]byte, upBytes))
	req, _ = http.NewRequestWithContext(ctx, http.MethodPost, cfSpeed+"/__up", body)
	req.ContentLength = upBytes
	start = time.Now()
	resp, err = speedClient.Do(req)
	if err != nil {
		t.Err = "The upload test failed: " + err.Error()
		return t
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if secs := time.Since(start).Seconds(); secs > 0 {
		t.Up = round1(upBytes * 8 / secs / 1e6)
	}
	return t
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

func (s *Server) speedTestNow(ctx context.Context, manual bool) (speedTest, bool) {
	l := s.isp
	l.mu.Lock()
	if l.running {
		l.mu.Unlock()
		return speedTest{}, false
	}
	l.running = true
	l.mu.Unlock()
	t := runSpeedTest(ctx)
	t.Manual = manual
	l.mu.Lock()
	l.running = false
	l.Tests = append(l.Tests, t)
	l.saveLocked()
	l.mu.Unlock()
	return t, true
}

// RunSpeedTests tests on the schedule from Settings, when the internet is up.
func (s *Server) RunSpeedTests(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(3 * time.Minute): // let things settle after a start
	}
	for {
		w := s.Store.View().Watch
		s.isp.mu.Lock()
		var last time.Time
		for _, t := range s.isp.Tests {
			if !t.Manual && t.At.After(last) {
				last = t.At
			}
		}
		s.isp.mu.Unlock()
		if !w.SpeedOff && time.Since(last) >= w.SpeedEvery() && s.netNow().State == "online" {
			if t, ok := s.speedTestNow(ctx, false); ok && t.Err != "" {
				log.Printf("speed test: %s", t.Err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Minute):
		}
	}
}

// ---- page ----

type outageRow struct {
	When, Lasted, Kind string
	Ongoing            bool
}

func (s *Server) internetPage(w http.ResponseWriter, r *http.Request, u *user) {
	l := s.isp
	l.mu.Lock()
	tests := append([]speedTest(nil), l.Tests...)
	outs := append([]outage(nil), l.Outages...)
	running := l.running
	l.mu.Unlock()
	now := time.Now()

	var rows []outageRow
	var downFor time.Duration
	from30 := now.AddDate(0, 0, -30)
	for i := len(outs) - 1; i >= 0; i-- {
		o := outs[i]
		end := o.To
		if end.IsZero() {
			end = now
		}
		if end.After(from30) {
			st := o.From
			if st.Before(from30) {
				st = from30
			}
			downFor += end.Sub(st)
		}
		if end.Sub(o.From) < 30*time.Second && !o.To.IsZero() {
			continue // blips under a check or two
		}
		kind := "Internet provider"
		if o.Kind == "offline" {
			kind = "Router or cable"
		}
		rows = append(rows, outageRow{When: span(o.From, end, now), Lasted: human(end.Sub(o.From)), Kind: kind, Ongoing: o.To.IsZero()})
		if len(rows) >= 50 {
			break
		}
	}
	var last *speedTest
	var recent []speedTest
	for i := len(tests) - 1; i >= 0; i-- {
		if tests[i].Err == "" && last == nil {
			t := tests[i]
			last = &t
		}
		if tests[i].At.After(from30) {
			recent = append(recent, tests[i])
		}
	}
	sort.Slice(recent, func(i, j int) bool { return recent[i].At.Before(recent[j].At) })
	var avgDown, avgUp float64
	var n int
	for _, t := range recent {
		if t.Err == "" {
			avgDown += t.Down
			avgUp += t.Up
			n++
		}
	}
	if n > 0 {
		avgDown, avgUp = round1(avgDown/float64(n)), round1(avgUp/float64(n))
	}
	var table []speedTest
	for i := len(recent) - 1; i >= 0 && len(table) < 30; i-- {
		table = append(table, recent[i])
	}
	st := s.Store.View().Watch
	s.render(w, r, u, http.StatusOK, "internet.html", map[string]any{
		"Last": last, "AvgDown": avgDown, "AvgUp": avgUp, "Tests": table, "Chart": speedChart(recent, from30, now),
		"Outages": rows, "Uptime": pct(100 * (1 - downFor.Seconds()/now.Sub(from30).Seconds())), "DownFor": human(downFor),
		"Running": running, "Watch": st, "EveryHours": int(st.SpeedEvery().Hours()),
	})
}

// speedChart draws download (solid) and upload (dashed) over 30 days.
func speedChart(tests []speedTest, from, to time.Time) template.HTML {
	if len(tests) == 0 {
		return ""
	}
	const W, H = 1000.0, 160.0
	var max float64 = 10
	for _, t := range tests {
		max = math.Max(max, math.Max(t.Down, t.Up))
	}
	max = math.Ceil(max/50) * 50
	x := func(t time.Time) float64 { return W * t.Sub(from).Seconds() / to.Sub(from).Seconds() }
	y := func(v float64) float64 { return H - H*v/max }
	path := func(get func(speedTest) float64) string {
		var b strings.Builder
		first := true
		for _, t := range tests {
			if t.Err != "" {
				continue
			}
			cmd := "L"
			if first {
				cmd, first = "M", false
			}
			fmt.Fprintf(&b, "%s%.1f %.1f ", cmd, x(t.At), y(get(t)))
		}
		return b.String()
	}
	svg := fmt.Sprintf(`<svg viewBox="0 0 %.0f %.0f" preserveAspectRatio="none" class="speedsvg" role="img" aria-label="Download and upload speed over 30 days">`+
		`<line x1="0" x2="%.0f" y1="%.1f" y2="%.1f" class="grid"/><line x1="0" x2="%.0f" y1="%.1f" y2="%.1f" class="grid"/>`+
		`<path d="%s" class="down"/><path d="%s" class="up"/></svg>`+
		`<div class="speedaxis"><span>%.0f Mbit/s</span><span>%.0f</span><span>0</span></div>`,
		W, H, W, y(max/2), y(max/2), W, y(max), y(max), path(func(t speedTest) float64 { return t.Down }), path(func(t speedTest) float64 { return t.Up }), max, max/2)
	return template.HTML(svg) // numbers only
}

func (s *Server) internetTest(w http.ResponseWriter, r *http.Request, u *user) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	t, ok := s.speedTestNow(ctx, true)
	switch {
	case !ok:
		fail(w, r, "/admin/internet", "A test is already running.")
	case t.Err != "":
		fail(w, r, "/admin/internet", t.Err)
	default:
		done(w, r, "/admin/internet", fmt.Sprintf("↓ %.1f Mbit/s · ↑ %.1f Mbit/s · %d ms", t.Down, t.Up, t.PingMs))
	}
}

func (s *Server) internetSettings(w http.ResponseWriter, r *http.Request, u *user) {
	var h int
	fmt.Sscan(r.FormValue("hours"), &h)
	s.Store.Update(func(st *store.State) error {
		st.Watch.SpeedOff = h == 0
		if h > 0 {
			st.Watch.SpeedHours = h
		}
		return nil
	})
	done(w, r, "/admin/internet", "Saved.")
}
