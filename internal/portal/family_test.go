package portal

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"postern/internal/firewall"
	"postern/internal/store"
)

func TestDNSSettingsAndFamily(t *testing.T) {
	e := newCodeEnv(t)
	seedTraffic(e.s) // devices: Living-room TV (bob's), Alice's laptop, esp32-thermostat
	tv, laptop := "192.168.0.21", "192.168.0.34"

	st, body := e.req("alice", "GET", "/admin/traffic/settings", nil)
	must(t, st, body, 200, "Block lists", "HaGeZi", "Cloudflare, encrypted", "not encrypted", "living-room-tv.home")

	// A custom list from a (fake) list server.
	lists := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "# my list\n0.0.0.0 tracker.example\n||ads.example^\nfine.ads.example\n")
	}))
	defer lists.Close()
	st, loc := e.req("alice", "POST", "/admin/traffic/lists/add", url.Values{"name": {"My list"}, "url": {lists.URL + "/hosts"}})
	must(t, st, loc, http.StatusSeeOther)
	if b, by, _ := e.s.DNS.Verdict(tv, "x.tracker.example"); !b || by != "My list" {
		t.Fatalf("list not applied: %v %s", b, by)
	}
	st, body = e.req("alice", "GET", "/admin/traffic/settings", nil)
	must(t, st, body, 200, "My list", "3 sites")
	// Allow a site the list blocks.
	e.req("alice", "POST", "/admin/traffic/allow", url.Values{"domain": {"fine.ads.example"}, "back": {"/admin/traffic/settings#allow"}})
	if b, _, _ := e.s.DNS.Verdict(tv, "fine.ads.example"); b {
		t.Fatal("allowed site still blocked")
	}
	if b, _, _ := e.s.DNS.Verdict(tv, "bad.ads.example"); !b {
		t.Fatal("allowing one name unblocked its parent")
	}

	// Encrypted upstreams with one click.
	e.req("alice", "POST", "/admin/traffic/upstreams", url.Values{"preset": {"Quad9, encrypted"}})
	if ups := e.s.DNS.Upstreams(); len(ups) != 2 || ups[0].String() != "https://9.9.9.9/dns-query" || !ups[0].Encrypted() {
		t.Fatalf("upstreams %+v", ups)
	}
	st, body = e.req("alice", "GET", "/admin/traffic", nil)
	must(t, st, body, 200, "Blocking with 1 list", "leave the house encrypted")

	// Local names.
	e.req("alice", "POST", "/admin/traffic/records", url.Values{"name": {"NAS box"}, "ip": {"192.168.0.10"}})
	r := e.s.DNS.Rules()
	if a := r.Local["nas-box.home"]; len(a) != 1 || a[0].String() != "192.168.0.10" {
		t.Fatalf("record: %v", r.Local)
	}
	if a := r.Local["living-room-tv.home"]; len(a) != 1 || a[0].String() != tv {
		t.Fatalf("device name: %v", r.Local)
	}
	e.req("alice", "POST", "/admin/traffic/names", url.Values{"suffix": {"lan"}, "auto": {"1"}})
	if r := e.s.DNS.Rules(); r.Suffix != "lan" || len(r.Local["nas-box.lan"]) != 1 {
		t.Fatalf("suffix change: %s %v", r.Suffix, r.Local)
	}
	if st, _ := e.req("alice", "POST", "/admin/traffic/names", url.Values{"suffix": {"local"}}); st != http.StatusSeeOther || e.s.DNS.Rules().Suffix != "lan" {
		t.Fatal(".local should be refused")
	}

	// Pause the TV for 30 minutes, then resume.
	tvMAC := "aa:bb:cc:00:00:01"
	st, loc = e.req("alice", "POST", "/admin/devices/"+tvMAC+"/pause", url.Values{"for": {"30"}, "back": {"/admin/network"}})
	must(t, st, loc, http.StatusSeeOther, "/admin/network")
	if b, by, _ := e.s.DNS.Verdict(tv, "www.netflix.com"); !b || by != "Paused" {
		t.Fatalf("paused TV: %v %s", b, by)
	}
	if b, _, _ := e.s.DNS.Verdict(laptop, "www.netflix.com"); b {
		t.Fatal("the laptop was paused too")
	}
	st, body = e.req("alice", "GET", "/admin/network", nil)
	must(t, st, body, 200, "⏸ Paused", "Resume now")
	e.req("alice", "POST", "/admin/devices/"+tvMAC+"/pause", url.Values{"for": {""}})
	if b, _, _ := e.s.DNS.Verdict(tv, "www.netflix.com"); b {
		t.Fatal("resume didn't work")
	}

	// Pause a person: every device they own.
	e.req("alice", "POST", "/admin/people/bob/pause", url.Values{"for": {"forever"}})
	if b, by, _ := e.s.DNS.Verdict(tv, "www.youtube.com"); !b || by != "Paused" {
		t.Fatalf("bob's TV: %v %s", b, by)
	}
	st, body = e.req("alice", "GET", "/admin/people/bob", nil)
	must(t, st, body, 200, "Internet paused on all their devices", "Resume")
	e.req("alice", "POST", "/admin/people/bob/pause", url.Values{"for": {""}})

	// A Kids category: no social media, and bedtime right now.
	e.req("alice", "POST", "/admin/categories", url.Values{"name": {"Kids"}, "policy": {"full"}})
	var kids string
	for _, c := range e.s.Store.View().Categories {
		if c.Name == "Kids" {
			kids = c.ID
		}
	}
	e.s.Store.Update(func(st *store.State) error { st.Device(tvMAC).Category = kids; return nil })
	now := time.Now()
	from, to := now.Add(-time.Hour).Format("15:04"), now.Add(time.Hour).Format("15:04")
	st, loc = e.req("alice", "POST", "/admin/categories/"+kids+"/rules", url.Values{"group": {"social"}, "custom": {"roblox.com"}})
	must(t, st, loc, http.StatusSeeOther)
	if b, by, _ := e.s.DNS.Verdict(tv, "www.instagram.com"); !b || by != "Kids: social media" {
		t.Fatalf("social media for kids: %v %s", b, by)
	}
	if b, _, _ := e.s.DNS.Verdict(laptop, "www.instagram.com"); b {
		t.Fatal("social media blocked for a grown-up's laptop")
	}
	if b, _, _ := e.s.DNS.Verdict(tv, "games.roblox.com"); !b {
		t.Fatal("custom site not blocked")
	}
	e.req("alice", "POST", "/admin/categories/"+kids+"/rules", url.Values{"group": {"social"}, "bedtime": {"1"}, "from": {from}, "to": {to}})
	if b, by, _ := e.s.DNS.Verdict(tv, "www.wikipedia.org"); !b || by != "Bedtime (Kids)" {
		t.Fatalf("bedtime: %v %s", b, by)
	}
	st, body = e.req("alice", "GET", "/admin/categories/"+kids+"/rules", nil)
	must(t, st, body, 200, "bedtime for Kids right now", "Living-room TV", `value="social" checked`)
	st, body = e.req("alice", "GET", "/admin/network", nil)
	must(t, st, body, 200, "Rules 🌙", "Bedtime (Kids)")
	if st, _ := e.req("alice", "POST", "/admin/categories/"+kids+"/rules", url.Values{"bedtime": {"1"}, "from": {"25:00"}, "to": {"07:00"}}); st != http.StatusSeeOther {
		t.Fatal("expected a redirect")
	}
	if v := e.s.Store.View(); v.Category(kids).Rules.Bedtime == nil {
		t.Fatal("a bad bedtime replaced the good one")
	}

	// The firewall plan agrees (bedtime = no internet).
	st, body = e.req("alice", "GET", "/admin/firewall", nil)
	must(t, st, body, 200, "paused or in bedtime")

	// Bandwidth (gateway mode).
	e.s.cfg.Firewall.Enforce = true
	defer func() { e.s.cfg.Firewall.Enforce = false }()
	e.s.Usage.Add(now, map[string]firewall.Bytes{tv: {Up: 1000, Down: 2000}})
	e.s.Usage.Add(now, map[string]firewall.Bytes{tv: {Up: 5_001_000, Down: 1_200_002_000}})
	st, body = e.req("alice", "GET", "/admin/traffic", nil)
	must(t, st, body, 200, "Data used", "↓ 1.20 GB", "↑ 5.0 MB")
	st, body = e.req("alice", "GET", "/admin/traffic/device/"+tv, nil)
	must(t, st, body, 200, "↓ 1.20 GB")

	// Only admins.
	for _, p := range []string{"/admin/traffic/settings", "/admin/categories/" + kids + "/rules"} {
		if st, _ := e.req("bob", "GET", p, nil); st != http.StatusForbidden {
			t.Errorf("bob got %d for %s", st, p)
		}
	}
	if st, _ := e.req("bob", "POST", "/admin/people/bob/pause", url.Values{"for": {""}}); st != http.StatusForbidden {
		t.Error("bob could unpause himself")
	}
	_ = fmt.Sprint
}
