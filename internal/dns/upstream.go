package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Upstream is where Postern sends the lookups it can't answer itself.
//
//	1.1.1.1 or 1.1.1.1:53          plain DNS
//	https://1.1.1.1/dns-query       DNS over HTTPS (encrypted)
//	tls://1.1.1.1 or tls://9.9.9.9#dns.quad9.net   DNS over TLS (encrypted)
type Upstream struct {
	Kind       string // "plain", "https", "tls"
	Addr       string // host:port (plain, tls) or URL (https)
	ServerName string // tls: the certificate name to check
}

func (u Upstream) String() string {
	switch u.Kind {
	case "https":
		return u.Addr
	case "tls":
		s := "tls://" + u.Addr
		if h, _, _ := net.SplitHostPort(u.Addr); u.ServerName != "" && u.ServerName != h {
			s += "#" + u.ServerName
		}
		return s
	}
	return u.Addr
}

func (u Upstream) Encrypted() bool { return u.Kind != "plain" }

// ParseUpstream reads one upstream as people type it.
func ParseUpstream(s string) (Upstream, error) {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "https://"):
		p, err := url.Parse(s)
		if err != nil || p.Host == "" {
			return Upstream{}, fmt.Errorf("%q isn't a valid address", s)
		}
		if p.Path == "" {
			p.Path = "/dns-query"
		}
		return Upstream{Kind: "https", Addr: p.String()}, nil
	case strings.HasPrefix(s, "tls://"):
		rest := strings.TrimPrefix(s, "tls://")
		host, name, _ := strings.Cut(rest, "#")
		ap, err := netip.ParseAddrPort(host)
		if err != nil {
			a, err2 := netip.ParseAddr(strings.Trim(host, "[]"))
			if err2 != nil {
				return Upstream{}, fmt.Errorf("%q: use an IP address, like tls://1.1.1.1", s)
			}
			ap = netip.AddrPortFrom(a, 853)
		}
		if name == "" {
			name = ap.Addr().String()
		}
		return Upstream{Kind: "tls", Addr: ap.String(), ServerName: name}, nil
	}
	n, err := NormalizeUpstream(s)
	if err != nil {
		return Upstream{}, err
	}
	return Upstream{Kind: "plain", Addr: n}, nil
}

// Presets are offered on the Traffic settings page.
var Presets = []struct {
	Name, Note string
	Upstreams  []string
}{
	{"Cloudflare, encrypted", "Fast and private. Lookups are encrypted, so your internet provider can't see them.", []string{"https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"}},
	{"Quad9, encrypted", "Also blocks known malware sites. Run by a Swiss non-profit.", []string{"https://9.9.9.9/dns-query", "https://149.112.112.112/dns-query"}},
	{"Google, encrypted", "", []string{"https://8.8.8.8/dns-query", "https://8.8.4.4/dns-query"}},
	{"Cloudflare and Quad9, plain", "Postern's default. Not encrypted.", []string{"1.1.1.1:53", "9.9.9.9:53"}},
}

// exchanger sends queries to upstreams.
type exchanger struct {
	tls  *tls.Config // nil = system roots (tests swap this)
	http *http.Client
}

func newExchanger(tlsConf *tls.Config) *exchanger {
	tr := &http.Transport{
		TLSClientConfig: tlsConf, ForceAttemptHTTP2: true,
		MaxIdleConns: 20, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 5 * time.Second,
		Proxy: nil, // DNS goes straight out
	}
	return &exchanger{tls: tlsConf, http: &http.Client{Transport: tr, Timeout: 5 * time.Second}}
}

func (x *exchanger) exchange(ctx context.Context, msg []byte, up Upstream, tcp bool) ([]byte, error) {
	var out []byte
	var err error
	switch up.Kind {
	case "https":
		out, err = x.doh(ctx, msg, up)
	case "tls":
		out, err = x.dot(msg, up)
	default:
		out, err = exchange(msg, up.Addr, tcp)
	}
	if err != nil {
		return nil, err
	}
	if len(out) < 12 || binary.BigEndian.Uint16(out) != binary.BigEndian.Uint16(msg) {
		// DoH servers may answer with ID 0 (RFC 8484 recommends sending 0); put ours back
		if len(out) >= 12 && up.Kind == "https" {
			binary.BigEndian.PutUint16(out, binary.BigEndian.Uint16(msg))
			return out, nil
		}
		return nil, errMalformed
	}
	return out, nil
}

func (x *exchanger) doh(ctx context.Context, msg []byte, up Upstream) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, up.Addr, bytes.NewReader(msg))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := x.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DNS over HTTPS: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 65535))
}

func (x *exchanger) dot(msg []byte, up Upstream) ([]byte, error) {
	conf := &tls.Config{ServerName: up.ServerName, MinVersion: tls.VersionTLS12}
	if x.tls != nil {
		conf = x.tls.Clone()
		conf.ServerName = up.ServerName
	}
	d := &net.Dialer{Timeout: 4 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp", up.Addr, conf)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeTCP(c, msg); err != nil {
		return nil, err
	}
	return readTCP(c)
}

var errNoUpstream = errors.New("no upstream answered")
