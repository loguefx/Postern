package portal

import (
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"postern/internal/dns"
	"postern/internal/store"
)

// seedTraffic gives the Traffic pages a believable day of lookups.
func seedTraffic(s *Server) {
	s.Store.Update(func(st *store.State) error {
		st.Devices = append(st.Devices,
			store.Device{MAC: "aa:bb:cc:00:00:01", IP: "192.168.0.21", Name: "Living-room TV", Owner: "bob", FirstSeen: time.Now(), LastSeen: time.Now()},
			store.Device{MAC: "aa:bb:cc:00:00:02", IP: "192.168.0.34", Name: "Alice's laptop", Owner: "alice", FirstSeen: time.Now(), LastSeen: time.Now()},
			store.Device{MAC: "aa:bb:cc:00:00:03", IP: "192.168.0.50", Hostname: "esp32-thermostat", FirstSeen: time.Now(), LastSeen: time.Now()})
		st.DNS.Blocked = []string{"doubleclick.net", "tiktok.com"}
		return nil
	})
	s.applyDNS()
	rng := rand.New(rand.NewSource(7))
	type pat struct {
		ip    string
		names []string
		rate  int
	}
	pats := []pat{
		{"192.168.0.21", []string{"www.netflix.com", "api-global.netflix.com", "occ-0-2433.1.nflxso.net", "ichnaea.netflix.com", "www.youtube.com", "i.ytimg.com", "ad.doubleclick.net"}, 40},
		{"192.168.0.34", []string{"github.com", "api.github.com", "www.google.com", "mail.google.com", "slack.com", "www.tiktok.com", "news.ycombinator.com", "registry.npmjs.org"}, 55},
		{"192.168.0.50", []string{"time.cloudflare.com", "mqtt.thermo.example"}, 12},
		{"192.168.0.77", []string{"connectivitycheck.gstatic.com", "graph.facebook.com", "www.instagram.com"}, 18},
	}
	now := time.Now()
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
	for day := 6; day >= 0; day-- {
		for h := 0; h < 24; h++ {
			t0 := start.AddDate(0, 0, -day).Add(time.Duration(h) * time.Hour)
			if t0.After(now) {
				break
			}
			busy := 0.25
			if h >= 7 && h <= 23 {
				busy = 1
			}
			if h >= 18 && h <= 22 {
				busy = 1.8
			}
			for _, p := range pats {
				n := int(float64(p.rate)*busy) + rng.Intn(10)
				for i := 0; i < n; i++ {
					name := p.names[rng.Intn(len(p.names))]
					q := dns.Query{T: t0.Add(time.Duration(rng.Intn(3600)) * time.Second), Client: p.ip, Name: name, Type: "A", Result: "ok", Ms: int64(5 + rng.Intn(40))}
					if q.T.After(now) {
						q.T = now.Add(-time.Duration(rng.Intn(60)) * time.Second)
					}
					if s.DNS.Blocked(name) {
						q.Result, q.Blocked, q.Ms = "blocked", true, 0
					} else {
						q.Answer = []string{"104.16.132.229"}
					}
					s.DNSActivity.Record(q)
				}
			}
		}
	}
}

func TestTrafficPages(t *testing.T) {
	e := newCodeEnv(t)
	// Before anything is looked up, the page offers setup.
	st, body := e.req("alice", "GET", "/admin/traffic", nil)
	must(t, st, body, 200, "See what your devices look up", "/admin/traffic/setup")
	st, body = e.req("alice", "GET", "/admin/traffic/setup", nil)
	must(t, st, body, 200, "Point your network at Postern", "Not from this device yet")

	seedTraffic(e.s)
	st, body = e.req("alice", "GET", "/admin/traffic", nil)
	must(t, st, body, 200, "Living-room TV", "Bob", "Alice&#39;s laptop", "esp32-thermostat", "192.168.0.77",
		"netflix.com", "doubleclick.net", "Recently blocked", `class="bcol`, "Name this device")
	for _, days := range []string{"7", "30"} {
		st, body = e.req("alice", "GET", "/admin/traffic?days="+days, nil)
		must(t, st, body, 200, "Lookups per day")
	}
	st, body = e.req("alice", "GET", "/admin/traffic/device/192.168.0.21", nil)
	must(t, st, body, 200, "Living-room TV", "netflix.com", "occ-0-2433.1.nflxso.net", "Latest lookups", "/admin/devices/aa:bb:cc:00:00:01")
	st, body = e.req("alice", "GET", "/admin/traffic/live", nil)
	must(t, st, body, 200, "Live lookups", "Living-room TV")
	st, body = e.req("alice", "GET", "/admin/traffic/live.json?device=192.168.0.34&blocked=1", nil)
	must(t, st, body, 200, `"name":"www.tiktok.com"`, `"blocked":true`, `"device":"Alice's laptop"`)
	if strings.Contains(body, "192.168.0.21") {
		t.Fatal("device filter ignored")
	}

	// Block and unblock from the page; the DNS server follows at once.
	st, loc := e.req("alice", "POST", "/admin/traffic/block", url.Values{"domain": {"https://www.Instagram.com/explore"}})
	must(t, st, loc, http.StatusSeeOther, "/admin/traffic")
	if !e.s.DNS.Blocked("www.instagram.com") || e.s.DNS.Blocked("instagram.com") {
		t.Fatal("block didn't apply to the server")
	}
	e.req("alice", "POST", "/admin/traffic/unblock", url.Values{"domain": {"www.instagram.com"}})
	if e.s.DNS.Blocked("www.instagram.com") {
		t.Fatal("unblock didn't apply")
	}
	st, loc = e.req("alice", "POST", "/admin/traffic/upstreams", url.Values{"upstreams": {"192.168.0.1\n9.9.9.9"}})
	must(t, st, loc, http.StatusSeeOther)
	if got := e.s.Store.View().DNS.Upstreams; len(got) != 2 || got[0] != "192.168.0.1:53" {
		t.Fatalf("upstreams = %v", got)
	}
	st, _ = e.req("alice", "POST", "/admin/traffic/upstreams", url.Values{"upstreams": {"dns.google"}})
	must(t, st, "", http.StatusSeeOther)
	if got := e.s.Store.View().DNS.Upstreams; len(got) != 2 {
		t.Fatalf("bad upstream was saved: %v", got)
	}

	// Admins only.
	st, _ = e.req("bob", "GET", "/admin/traffic", nil)
	must(t, st, "", http.StatusForbidden)
	st, _ = e.req("bob", "GET", "/admin/traffic/live.json", nil)
	must(t, st, "", http.StatusForbidden)
}
