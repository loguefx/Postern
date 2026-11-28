package dns

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeUpstream answers every A question with 93.184.216.34 and
// "nxdomain.test" with no-such-name, over UDP and TCP.
func fakeUpstream(t *testing.T) string {
	answer := func(msg []byte) []byte {
		q, err := parseQuestion(msg)
		if err != nil {
			return nil
		}
		if q.Name == "nxdomain.test" {
			return errorReply(msg, q, 3)
		}
		out := append([]byte(nil), msg[:q.End]...)
		out[2] |= 0x80
		out[3] = 0x80
		binary.BigEndian.PutUint16(out[8:], 0)
		binary.BigEndian.PutUint16(out[10:], 0)
		if q.Type != typeA {
			binary.BigEndian.PutUint16(out[6:], 0)
			return out
		}
		binary.BigEndian.PutUint16(out[6:], 2)
		// a CNAME, then the address, to exercise name compression
		out = append(out, 0xC0, 12)
		out = binary.BigEndian.AppendUint16(out, typeCNAME)
		out = binary.BigEndian.AppendUint16(out, classIN)
		out = binary.BigEndian.AppendUint32(out, 60)
		target := []byte{4, 'e', 'd', 'g', 'e', 0xC0, 12}
		out = binary.BigEndian.AppendUint16(out, uint16(len(target)))
		cn := len(out)
		out = append(out, target...)
		out = append(out, 0xC0, byte(cn))
		out = binary.BigEndian.AppendUint16(out, typeA)
		out = binary.BigEndian.AppendUint16(out, classIN)
		out = binary.BigEndian.AppendUint32(out, 60)
		out = binary.BigEndian.AppendUint16(out, 4)
		return append(out, 93, 184, 216, 34)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); ln.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if out := answer(buf[:n]); out != nil {
				pc.WriteTo(out, a)
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				msg, err := readTCP(c)
				if err == nil {
					writeTCP(c, answer(msg))
				}
			}()
		}
	}()
	return pc.LocalAddr().String()
}

func startServer(t *testing.T, upstream string, blocked ...string) (*Server, string, *[]Query) {
	var mu sync.Mutex
	var got []Query
	s := &Server{Listen: "127.0.0.1:0", OnQuery: func(q Query) { mu.Lock(); got = append(got, q); mu.Unlock() }}
	s.SetRules([]string{upstream}, blocked)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.ListenAndServe(ctx)
	for i := 0; i < 100 && !s.Status().Listening; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !s.Status().Listening {
		t.Fatalf("not listening: %+v", s.Status())
	}
	return s, s.Status().Addr, &got
}

func resolver(addr, network string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
}

func TestForwardBlockAndRecord(t *testing.T) {
	up := fakeUpstream(t)
	_, addr, got := startServer(t, up, "ads.example")
	for _, network := range []string{"udp", "tcp"} {
		r := resolver(addr, network)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ips, err := r.LookupIP(ctx, "ip4", "www.netflix.com")
		cancel()
		if err != nil || len(ips) != 1 || ips[0].String() != "93.184.216.34" {
			t.Fatalf("%s: lookup = %v, %v", network, ips, err)
		}
		ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		ips, err = r.LookupIP(ctx, "ip4", "tracker.ads.example")
		cancel()
		if err != nil || len(ips) != 1 || !ips[0].Equal(net.IPv4zero) {
			t.Fatalf("%s: blocked lookup = %v, %v", network, ips, err)
		}
		ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		_, err = r.LookupIP(ctx, "ip4", "nxdomain.test.") // trailing dot: no search domains
		cancel()
		if err == nil {
			t.Fatalf("%s: nxdomain resolved", network)
		}
	}
	var ok, blocked, nx int
	for _, q := range *got {
		switch {
		case q.Name == "www.netflix.com" && q.Result == "ok" && q.Client == "127.0.0.1":
			ok++
			if len(q.Answer) != 2 || q.Answer[0] != "→ edge.www.netflix.com" || q.Answer[1] != "93.184.216.34" {
				t.Errorf("answer = %v", q.Answer)
			}
		case q.Name == "tracker.ads.example" && q.Blocked:
			blocked++
		case q.Name == "nxdomain.test" && q.Result == "no such name":
			nx++
		}
	}
	if ok < 2 || blocked < 2 || nx < 2 {
		t.Fatalf("recorded ok=%d blocked=%d nx=%d: %+v", ok, blocked, nx, *got)
	}
}

func TestRefusesInternetClients(t *testing.T) {
	s := &Server{}
	s.SetRules(nil, nil)
	s.Allow = LocalClient
	msg := []byte{0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	out := s.handle(msg, netip.MustParseAddr("8.8.8.8"), false)
	if out == nil || out[3]&0x0F != 5 {
		t.Fatalf("internet client not refused: %v", out)
	}
	for _, ok := range []string{"192.168.1.5", "10.0.0.2", "fd00::1", "100.100.1.1", "127.0.0.1"} {
		if !LocalClient(netip.MustParseAddr(ok)) {
			t.Errorf("%s should be allowed", ok)
		}
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{"TikTok.com": "tiktok.com", "https://www.x.com/home": "www.x.com", "*.ads.net.": "ads.net"} {
		if got, ok := NormalizeDomain(in); !ok || got != want {
			t.Errorf("NormalizeDomain(%q) = %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "nodot", "a b.com", "x;rm.com"} {
		if _, ok := NormalizeDomain(bad); ok {
			t.Errorf("NormalizeDomain(%q) should fail", bad)
		}
	}
	for in, want := range map[string]string{"1.1.1.1": "1.1.1.1:53", "192.168.0.1:5353": "192.168.0.1:5353", "2606:4700::1111": "[2606:4700::1111]:53"} {
		if got, err := NormalizeUpstream(in); err != nil || got != want {
			t.Errorf("NormalizeUpstream(%q) = %q %v", in, got, err)
		}
	}
	if _, err := NormalizeUpstream("dns.google"); err == nil {
		t.Error("hostnames shouldn't be accepted as upstreams")
	}
}

func TestSite(t *testing.T) {
	for in, want := range map[string]string{"api-global.netflix.com": "netflix.com", "www.bbc.co.uk": "bbc.co.uk", "example.com": "example.com",
		"1.0.168.192.in-addr.arpa": "reverse lookups (.arpa)", "localhost": "localhost"} {
		if got := Site(in); got != want {
			t.Errorf("Site(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestActivitySummaryAndPersistence(t *testing.T) {
	dir := t.TempDir()
	a, _ := OpenActivity(dir, 30*24*time.Hour)
	now := time.Now()
	for i := 0; i < 5; i++ {
		a.Record(Query{T: now, Client: "192.168.1.10", Name: "www.netflix.com", Result: "ok"})
	}
	a.Record(Query{T: now, Client: "192.168.1.10", Name: "ads.example", Result: "blocked", Blocked: true})
	a.Record(Query{T: now, Client: "192.168.1.20", Name: "api.netflix.com", Result: "ok"})
	a.Record(Query{T: now.AddDate(0, 0, -2), Client: "192.168.1.20", Name: "old.example", Result: "ok"})
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	b, _ := OpenActivity(dir, 30*24*time.Hour) // as if Postern restarted
	for _, act := range []*Activity{a, b} {
		s := act.Summarize(now, 1, "")
		if s.Total != 7 || s.Blocked != 1 || len(s.Clients) != 2 || len(s.Series) != 24 {
			t.Fatalf("today: %+v", s)
		}
		if s.Sites[0].Name != "netflix.com" || s.Sites[0].Total != 6 || s.Sites[0].Devices != 2 {
			t.Errorf("top site: %+v", s.Sites[0])
		}
		if s.Clients[0].IP != "192.168.1.10" || s.Clients[0].TopSite != "netflix.com" {
			t.Errorf("top client: %+v", s.Clients[0])
		}
		if h := s.Series[now.Hour()]; h.Total != 7 || h.Blocked != 1 {
			t.Errorf("this hour: %+v", h)
		}
		if w := act.Summarize(now, 7, ""); w.Total != 8 || len(w.Series) != 7 {
			t.Errorf("week: total %d, %d buckets", w.Total, len(w.Series))
		}
		if d := act.Summarize(now, 1, "192.168.1.20"); d.Total != 1 || d.Sites[0].Name != "netflix.com" {
			t.Errorf("one device: %+v", d)
		}
	}
	if r := a.Recent("192.168.1.10", true, 10); len(r) != 1 || r[0].Name != "ads.example" {
		t.Errorf("recent blocked: %+v", r)
	}
	a.Prune(now.AddDate(0, 0, 31))
	if s := b.Summarize(now.AddDate(0, 0, 31), 30, ""); s.Total != 0 {
		// b still has today cached; a fresh open must see nothing
		c, _ := OpenActivity(dir, 30*24*time.Hour)
		if c.Summarize(now, 30, "").Total != 0 {
			t.Error("old days weren't pruned")
		}
	}
	if !strings.HasPrefix(dateOf(now), "20") {
		t.Error(dateOf(now))
	}
}
