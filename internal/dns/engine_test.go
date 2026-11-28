package dns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func lookup(t *testing.T, addr, name string) ([]net.IP, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return resolver(addr, "udp").LookupIP(ctx, "ip4", strings.TrimSuffix(name, ".")+".") // fully qualified: Linux would add search domains
}

func TestEngineRules(t *testing.T) {
	up := fakeUpstream(t)
	s, addr, got := startServer(t, up)
	s.Apply(Rules{
		Upstreams: []string{up},
		Blocked:   []string{"tiktok.com"},
		Allowed:   []string{"good.ads.example"},
		Lists:     map[string]ListHit{"ads.example": {"Ads list", "ads"}, "evil.test": {"Threats", "threats"}},
		Local:     map[string][]netip.Addr{"jellyfin.home": {netip.MustParseAddr("192.168.1.50")}},
		Suffix:    "home",
		Reverse:   map[netip.Addr]string{netip.MustParseAddr("192.168.1.50"): "jellyfin.home"},
		Clients: map[string]*ClientRule{
			"127.0.0.1": {Blocked: map[string]string{"games.example": "Kids: games"}},
		},
	})
	ip := func(name string) string {
		ips, err := lookup(t, addr, name)
		if err != nil || len(ips) == 0 {
			return "err"
		}
		return ips[0].String()
	}
	for name, want := range map[string]string{
		"www.tiktok.com":     "0.0.0.0", // your block list
		"x.ads.example":      "0.0.0.0", // a subscribed list
		"good.ads.example":   "93.184.216.34",
		"mal.evil.test":      "0.0.0.0",
		"play.games.example": "0.0.0.0", // this device's category rule
		"jellyfin.home":      "192.168.1.50",
		"nothing.home":       "err", // stays inside: no such name
		"www.netflix.com":    "93.184.216.34",
	} {
		if g := ip(name); g != want {
			t.Errorf("%s = %s, want %s", name, g, want)
		}
	}
	// Reverse lookup of a known device.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	names, err := resolver(addr, "udp").LookupAddr(ctx, "192.168.1.50")
	if err != nil || len(names) == 0 || names[0] != "jellyfin.home." {
		t.Errorf("reverse = %v %v", names, err)
	}
	byName := map[string]Query{}
	for _, q := range *got {
		byName[q.Name] = q
	}
	if q := byName["mal.evil.test"]; q.BlockedBy != "Threats" || q.BlockKind != "threats" {
		t.Errorf("blocked by: %+v", q)
	}
	if q := byName["www.tiktok.com"]; q.BlockedBy != "your block list" {
		t.Errorf("blocked by: %+v", q)
	}
	if q := byName["jellyfin.home"]; !q.Local {
		t.Errorf("local: %+v", q)
	}

	// Pausing a device blocks everything for it.
	s.Apply(Rules{Upstreams: []string{up}, Clients: map[string]*ClientRule{"127.0.0.1": {BlockAll: "Paused"}}})
	if g := ip("www.netflix.com"); g != "0.0.0.0" {
		t.Errorf("paused device got %s", g)
	}
	if b, by, _ := s.Verdict("127.0.0.1", "anything.com"); !b || by != "Paused" {
		t.Errorf("verdict %v %s", b, by)
	}
	if b, _, _ := s.Verdict("10.0.0.9", "anything.com"); b {
		t.Error("another device was paused too")
	}
}

func TestCache(t *testing.T) {
	up := fakeUpstream(t)
	s, addr, got := startServer(t, up)
	for i := 0; i < 3; i++ {
		if _, err := lookup(t, addr, "cache.example"); err != nil {
			t.Fatal(err)
		}
	}
	var cached int
	for _, q := range *got {
		if q.Name == "cache.example" && q.Cached {
			cached++
		}
	}
	if cached < 2 {
		t.Fatalf("cached answers = %d", cached)
	}
	if st := s.CacheStats(); st.Hits < 2 || st.Entries == 0 {
		t.Fatalf("stats %+v", st)
	}
	// TTLs count down for cached answers.
	c := newCache(10)
	q := question{ID: 7, Name: "a.example", Type: typeA, Class: classIN}
	query := []byte{0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1}
	q.End = len(query)
	ans := addrReply(query, q, []netip.Addr{netip.MustParseAddr("1.2.3.4")}, 300)
	now := time.Now()
	c.put(q, query, ans, now)
	q.ID = 9
	out, ok := c.get(q, query, now.Add(100*time.Second))
	if !ok || binary.BigEndian.Uint16(out) != 9 {
		t.Fatal("cache miss or wrong id")
	}
	if ttl, _ := cacheTTL(out); ttl != 200 {
		t.Fatalf("ttl after 100s = %d", ttl)
	}
	if _, ok := c.get(q, query, now.Add(301*time.Second)); ok {
		t.Fatal("expired answer served")
	}
}

// dnsHandler answers DoH requests with the fake upstream's logic.
func dohServer(t *testing.T, up string) *httptest.Server {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/dns-message" || r.URL.Path != "/dns-query" {
			http.Error(w, "bad", 400)
			return
		}
		msg, _ := io.ReadAll(r.Body)
		out, err := exchange(msg, up, false)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		binary.BigEndian.PutUint16(out, 0) // like real DoH servers may
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestEncryptedUpstreams(t *testing.T) {
	up := fakeUpstream(t)
	doh := dohServer(t, up)
	pool := doh.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs

	// DoT: a TLS listener speaking DNS over TCP, using the same test certificate.
	cert := doh.TLS.Certificates[0]
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				msg, err := readTCP(c)
				if err != nil {
					return
				}
				out, _ := exchange(msg, up, false)
				writeTCP(c, out)
			}()
		}
	}()

	for _, upstream := range []string{doh.URL + "/dns-query", "tls://" + ln.Addr().String() + "#example.com"} {
		s := &Server{Listen: "127.0.0.1:0", TLS: &tls.Config{RootCAs: pool}}
		s.Apply(Rules{Upstreams: []string{upstream}, NoCache: true})
		ctx, cancel := context.WithCancel(context.Background())
		go s.ListenAndServe(ctx)
		for i := 0; i < 100 && !s.Status().Listening; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		ips, err := lookup(t, s.Status().Addr, "secret.example")
		cancel()
		if err != nil || len(ips) != 1 || ips[0].String() != "93.184.216.34" {
			t.Errorf("%s: %v %v", upstream, ips, err)
		}
		if u := s.Upstreams()[0]; !u.Encrypted() {
			t.Errorf("%s isn't marked encrypted", upstream)
		}
	}
	for in, want := range map[string]string{"https://1.1.1.1": "https://1.1.1.1/dns-query", "tls://9.9.9.9#dns.quad9.net": "tls://9.9.9.9:853#dns.quad9.net", "8.8.8.8": "8.8.8.8:53"} {
		u, err := ParseUpstream(in)
		if err != nil || u.String() != want {
			t.Errorf("ParseUpstream(%q) = %q %v", in, u.String(), err)
		}
	}
	if _, err := ParseUpstream("tls://dns.quad9.net"); err == nil {
		t.Error("tls upstream by name should need an IP")
	}
}

func TestLists(t *testing.T) {
	src := "# comment\n0.0.0.0 ads.one.com\n127.0.0.1 localhost\n||two.net^\n*.three.org\nfour.io # trailing\n@@||allowed.com^\n! adblock comment\nfour.io\n"
	got := strings.Join(ParseList(strings.NewReader(src)), ",")
	if got != "ads.one.com,four.io,three.org,two.net" {
		t.Fatalf("ParseList = %s", got)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, src) }))
	defer srv.Close()
	l, _ := OpenLists(t.TempDir())
	n, err := l.Update(context.Background(), "test", srv.URL)
	if err != nil || n != 4 {
		t.Fatalf("Update = %d %v", n, err)
	}
	l.Forget("test")
	if d := l.Domains("test"); len(d) != 4 {
		t.Fatalf("reloaded from disk: %v", d)
	}
	if _, err := l.Update(context.Background(), "../x", srv.URL); err == nil {
		t.Fatal("bad id accepted")
	}
}
