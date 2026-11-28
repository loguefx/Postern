package dns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultUpstreams are used until you pick your own (Cloudflare and Quad9).
var DefaultUpstreams = []string{"1.1.1.1:53", "9.9.9.9:53"}

// Query is one lookup a device made.
type Query struct {
	T       time.Time `json:"t"`
	Client  string    `json:"c"`           // the device's IP address
	Name    string    `json:"n"`           // e.g. "www.netflix.com"
	Type    string    `json:"q"`           // A, AAAA, HTTPS, ...
	Result  string    `json:"r"`           // "ok", "no such name", "blocked", "failed", ...
	Blocked bool      `json:"b,omitempty"` //
	Answer  []string  `json:"a,omitempty"` // addresses it got back
	Ms      int64     `json:"ms"`          // how long the upstream took

	BlockedBy string `json:"by,omitempty"` // which rule: "your block list", a list's name, "Paused", "Bedtime (Kids)"…
	BlockKind string `json:"bk,omitempty"` // the list's kind (ads, threats, adult…), for alerts
	Cached    bool   `json:"cached,omitempty"`
	Local     bool   `json:"local,omitempty"` // answered from Postern's own names
}

// Status says whether the server is running, for the Traffic page.
type Status struct {
	Enabled   bool
	Listening bool
	Addr      string
	Err       string
	Since     time.Time
}

type Server struct {
	Listen  string                // e.g. ":53"
	Allow   func(netip.Addr) bool // who may use it; default: private addresses only
	OnQuery func(Query)           // called for every answered lookup
	TLS     *tls.Config           // for encrypted upstreams; nil = the system's certificates

	rules  atomic.Pointer[rules]
	mu     sync.Mutex
	status Status
	cache  *cache
	ex     *exchanger
	once   sync.Once
}

// Rules is everything that decides how a lookup is answered.
type Rules struct {
	Upstreams []string                // where lookups go (plain, https:// or tls://)
	Blocked   []string                // your own block list
	Allowed   []string                // never blocked, whatever a list says
	Lists     map[string]ListHit      // domains from subscribed lists
	Local     map[string][]netip.Addr // names Postern answers itself, e.g. "jellyfin.home"
	Suffix    string                  // the home domain ("home"): unknown names under it don't leave the house
	Reverse   map[netip.Addr]string   // address -> name, for reverse lookups
	Clients   map[string]*ClientRule  // per-device rules, by IP address
	NoCache   bool
}

// ListHit says which list blocks a domain.
type ListHit struct{ Name, Kind string }

// ClientRule is what applies to one device right now.
type ClientRule struct {
	BlockAll string            // reason everything is blocked ("Paused", "Bedtime (Kids)"), or ""
	Blocked  map[string]string // domain -> reason ("Kids: social media")
}

type rules struct {
	Rules
	upstreams []Upstream
	blocked   map[string]bool
	allowed   map[string]bool
}

// SetRules changes the upstream servers and your block list; takes effect at once.
func (s *Server) SetRules(upstreams, blocked []string) {
	s.Apply(Rules{Upstreams: upstreams, Blocked: blocked})
}

// Apply swaps in a new set of rules (atomically: lookups in flight finish with the old ones).
func (s *Server) Apply(in Rules) {
	r := &rules{Rules: in, blocked: map[string]bool{}, allowed: map[string]bool{}}
	for _, u := range in.Upstreams {
		if up, err := ParseUpstream(u); err == nil {
			r.upstreams = append(r.upstreams, up)
		}
	}
	if len(r.upstreams) == 0 {
		for _, u := range DefaultUpstreams {
			up, _ := ParseUpstream(u)
			r.upstreams = append(r.upstreams, up)
		}
	}
	for _, b := range in.Blocked {
		if n, ok := NormalizeDomain(b); ok {
			r.blocked[n] = true
		}
	}
	for _, a := range in.Allowed {
		if n, ok := NormalizeDomain(a); ok {
			r.allowed[n] = true
		}
	}
	old := s.rules.Swap(r)
	s.init()
	if old != nil && !sameUpstreams(old.upstreams, r.upstreams) {
		s.cache.flush()
	}
}

func sameUpstreams(a, b []Upstream) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *Server) init() {
	s.once.Do(func() {
		s.cache = newCache(20000)
		s.ex = newExchanger(s.TLS)
	})
}

// Rules returns the rules in use (read-only).
func (s *Server) Rules() *Rules {
	if r := s.rules.Load(); r != nil {
		return &r.Rules
	}
	return nil
}

// CacheStats reports how often lookups were answered from memory.
func (s *Server) CacheStats() CacheStats {
	s.init()
	return s.cache.stats()
}

// FlushCache forgets every remembered answer.
func (s *Server) FlushCache() {
	s.init()
	s.cache.flush()
}

// Upstreams lists where lookups currently go.
func (s *Server) Upstreams() []Upstream {
	if r := s.rules.Load(); r != nil {
		return r.upstreams
	}
	return nil
}

// match finds name, or the nearest domain above it, in a set.
func match[V any](m map[string]V, name string) (V, bool) {
	var zero V
	if len(m) == 0 {
		return zero, false
	}
	for n := name; n != ""; {
		if v, ok := m[n]; ok {
			return v, true
		}
		_, rest, ok := strings.Cut(n, ".")
		if !ok {
			break
		}
		n = rest
	}
	return zero, false
}

// Verdict explains what Postern would do with a name for a device.
func (s *Server) Verdict(client, name string) (blocked bool, by, kind string) {
	r := s.rules.Load()
	if r == nil {
		return false, "", ""
	}
	return r.verdict(client, name)
}

func (r *rules) verdict(client, name string) (bool, string, string) {
	cr := r.Clients[client]
	if cr != nil && cr.BlockAll != "" {
		return true, cr.BlockAll, "rule"
	}
	if _, ok := match(r.allowed, name); ok {
		return false, "", ""
	}
	if _, ok := match(r.blocked, name); ok {
		return true, "your block list", "custom"
	}
	if cr != nil {
		if reason, ok := match(cr.Blocked, name); ok {
			return true, reason, "rule"
		}
	}
	if hit, ok := match(r.Lists, name); ok {
		return true, hit.Name, hit.Kind
	}
	return false, "", ""
}

func (s *Server) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

func (s *Server) setStatus(st Status) {
	s.mu.Lock()
	s.status = st
	s.mu.Unlock()
}

// Blocked reports whether name or any domain above it is blocked for everyone.
func (s *Server) Blocked(name string) bool {
	b, _, _ := s.Verdict("", name)
	return b
}

// NormalizeDomain cleans what someone typed into a block list entry.
func NormalizeDomain(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	s, _, _ = strings.Cut(s, "/")
	s = strings.TrimPrefix(strings.Trim(s, "."), "*.")
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") && s != "localhost" {
		return "", false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return "", false
		}
	}
	return s, true
}

// NormalizeUpstream turns "1.1.1.1" or "[2606:4700::1111]:53" into host:port.
func NormalizeUpstream(s string) (string, error) {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.String(), nil
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return netip.AddrPortFrom(a, 53).String(), nil
	}
	return "", fmt.Errorf("%q isn't an IP address", s)
}

// LocalClient is the default Allow: home-network addresses only, so Postern
// never becomes an open resolver for the internet.
func LocalClient(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(a) // CGNAT, Tailscale
}

// ListenAndServe answers on UDP and TCP until ctx ends.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if s.rules.Load() == nil {
		s.SetRules(nil, nil)
	}
	if s.Allow == nil {
		s.Allow = LocalClient
	}
	pc, err := net.ListenPacket("udp", s.Listen)
	if err != nil {
		s.setStatus(Status{Enabled: true, Addr: s.Listen, Err: friendlyListenErr(err)})
		return err
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String()) // same port as UDP
	if err != nil {
		pc.Close()
		s.setStatus(Status{Enabled: true, Addr: s.Listen, Err: friendlyListenErr(err)})
		return err
	}
	s.setStatus(Status{Enabled: true, Listening: true, Addr: pc.LocalAddr().String(), Since: time.Now()})
	go func() {
		<-ctx.Done()
		pc.Close()
		ln.Close()
	}()
	go s.serveTCP(ln)
	s.serveUDP(pc)
	return ctx.Err()
}

func friendlyListenErr(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "address already in use"), strings.Contains(msg, "Only one usage"):
		return "Something else on this machine already answers DNS on port 53 (often systemd-resolved or another DNS server). Stop it, or move Postern's DNS to another address."
	case strings.Contains(msg, "permission denied"), strings.Contains(msg, "access permissions"):
		return "Postern isn't allowed to use port 53. Run it with permission to use low ports (the Docker setup has this)."
	}
	return msg
}

// at most this many lookups in flight; extras wait their turn
var inflight = make(chan struct{}, 512)

func (s *Server) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		msg := append([]byte(nil), buf[:n]...)
		inflight <- struct{}{}
		go func() {
			defer func() { <-inflight }()
			if out := s.handle(msg, addrOf(addr), false); out != nil {
				pc.WriteTo(out, addr)
			}
		}()
	}
}

func (s *Server) serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go func() {
			defer c.Close()
			for {
				c.SetDeadline(time.Now().Add(30 * time.Second))
				msg, err := readTCP(c)
				if err != nil {
					return
				}
				out := s.handle(msg, addrOf(c.RemoteAddr()), true)
				if out == nil || writeTCP(c, out) != nil {
					return
				}
			}
		}()
	}
}

func addrOf(a net.Addr) netip.Addr {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}

func readTCP(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func writeTCP(w io.Writer, msg []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...))
	return err
}

// handle answers one query; nil means "don't answer".
func (s *Server) handle(msg []byte, client netip.Addr, tcp bool) []byte {
	q, err := parseQuestion(msg)
	if err != nil {
		return nil
	}
	if !client.IsValid() || !s.Allow(client) {
		return errorReply(msg, q, 5) // refused
	}
	r := s.rules.Load()
	s.init()
	now := time.Now()
	rec := Query{T: now, Client: client.String(), Name: q.Name, Type: typeName(q.Type)}
	if q.Name == "" {
		rec.Name = "."
	}

	// Postern's own names: jellyfin.home, and reverse lookups for known devices.
	if out := r.local(msg, q); out != nil {
		rec.Result, rec.Local = "ok", true
		if a, err := parseAnswer(out); err == nil {
			rec.Result, rec.Answer = rcodeName(a.Rcode), a.Addrs
		}
		s.record(rec)
		return out
	}
	if blocked, by, kind := r.verdict(rec.Client, q.Name); blocked {
		rec.Result, rec.Blocked, rec.BlockedBy, rec.BlockKind = "blocked", true, by, kind
		s.record(rec)
		return blockedReply(msg, q)
	}
	if !r.NoCache {
		if out, ok := s.cache.get(q, msg, now); ok {
			rec.Cached = true
			if a, err := parseAnswer(out); err == nil {
				rec.Result, rec.Answer = rcodeName(a.Rcode), a.Addrs
			}
			s.record(rec)
			return out
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	for _, up := range r.upstreams {
		out, err := s.ex.exchange(ctx, msg, up, tcp)
		if err != nil {
			continue
		}
		rec.Ms = time.Since(now).Milliseconds()
		if a, err := parseAnswer(out); err == nil {
			rec.Result, rec.Answer = rcodeName(a.Rcode), a.Addrs
		} else {
			rec.Result = "ok"
		}
		if !r.NoCache {
			s.cache.put(q, msg, out, now)
		}
		s.record(rec)
		return out
	}
	rec.Result, rec.Ms = "failed", time.Since(now).Milliseconds()
	s.record(rec)
	return errorReply(msg, q, 2) // server failure
}

// local answers names Postern knows itself, or nil to look elsewhere.
func (r *rules) local(msg []byte, q question) []byte {
	if q.Class != classIN {
		return nil
	}
	if q.Type == typePTR {
		if a, ok := reverseAddr(q.Name); ok {
			if name, ok := r.Reverse[a]; ok {
				return ptrReply(msg, q, name, 60)
			}
		}
		return nil
	}
	addrs, ok := r.Local[q.Name]
	if !ok {
		if r.Suffix != "" && (q.Name == r.Suffix || strings.HasSuffix(q.Name, "."+r.Suffix)) {
			return errorReply(msg, q, 3) // no such name, and don't ask the internet about it
		}
		return nil
	}
	return addrReply(msg, q, addrs, 60)
}

func (s *Server) record(q Query) {
	if s.OnQuery != nil {
		s.OnQuery(q)
	}
}

// exchange asks one upstream server. A fresh socket per query keeps answers
// from ever being mixed up between devices.
func exchange(msg []byte, upstream string, tcp bool) ([]byte, error) {
	network := "udp"
	if tcp {
		network = "tcp"
	}
	c, err := net.DialTimeout(network, upstream, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	var out []byte
	if tcp {
		if err := writeTCP(c, msg); err != nil {
			return nil, err
		}
		if out, err = readTCP(c); err != nil {
			return nil, err
		}
	} else {
		if _, err := c.Write(msg); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		out = buf[:n]
	}
	if len(out) < 12 || binary.BigEndian.Uint16(out) != binary.BigEndian.Uint16(msg) {
		return nil, errMalformed
	}
	return out, nil
}
