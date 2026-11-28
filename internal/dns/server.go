package dns

import (
	"context"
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

	rules  atomic.Pointer[rules]
	mu     sync.Mutex
	status Status
}

type rules struct {
	upstreams []string
	blocked   map[string]bool
}

// SetRules changes the upstream servers and block list; takes effect at once.
func (s *Server) SetRules(upstreams, blocked []string) {
	r := &rules{blocked: map[string]bool{}}
	for _, u := range upstreams {
		if n, err := NormalizeUpstream(u); err == nil {
			r.upstreams = append(r.upstreams, n)
		}
	}
	if len(r.upstreams) == 0 {
		r.upstreams = DefaultUpstreams
	}
	for _, b := range blocked {
		if n, ok := NormalizeDomain(b); ok {
			r.blocked[n] = true
		}
	}
	s.rules.Store(r)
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

// Blocked reports whether name or any domain above it is on the block list.
func (s *Server) Blocked(name string) bool {
	r := s.rules.Load()
	if r == nil || len(r.blocked) == 0 {
		return false
	}
	for n := name; n != ""; {
		if r.blocked[n] {
			return true
		}
		_, rest, ok := strings.Cut(n, ".")
		if !ok {
			break
		}
		n = rest
	}
	return false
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
	rec := Query{T: time.Now(), Client: client.String(), Name: q.Name, Type: typeName(q.Type)}
	if q.Name == "" {
		rec.Name = "."
	}
	if s.Blocked(q.Name) {
		rec.Result, rec.Blocked = "blocked", true
		s.record(rec)
		return blockedReply(msg, q)
	}
	start := time.Now()
	r := s.rules.Load()
	for _, up := range r.upstreams {
		out, err := exchange(msg, up, tcp)
		if err != nil {
			continue
		}
		rec.Ms = time.Since(start).Milliseconds()
		if a, err := parseAnswer(out); err == nil {
			rec.Result, rec.Answer = rcodeName(a.Rcode), a.Addrs
		} else {
			rec.Result = "ok"
		}
		s.record(rec)
		return out
	}
	rec.Result, rec.Ms = "failed", time.Since(start).Milliseconds()
	s.record(rec)
	return errorReply(msg, q, 2) // server failure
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
