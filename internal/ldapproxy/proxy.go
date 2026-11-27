// Package ldapproxy is the LDAP address apps connect to. It forwards every byte
// to LLDAP unchanged, and watches bind (sign-in) requests and their results so
// Postern can show which apps use the directory, as whom, and whether it works.
package ldapproxy

import (
	"bytes"
	"io"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

const (
	tagBindRequest  = 0
	tagBindResponse = 1
)

// Client is one (source address, bind account) pair seen by the proxy.
type Client struct {
	IP       string
	BindDN   string               // the account the app itself signs in with
	Users    map[string]time.Time // people signed in through this app -> last time
	OK, Fail int // bind results (app logins + user sign-in checks)
	LastSeen time.Time
	LastOK   bool
}

// Activity is the in-memory record of who used the directory.
type Activity struct {
	mu      sync.Mutex
	clients map[string]*Client // ip
}

func NewActivity() *Activity { return &Activity{clients: map[string]*Client{}} }

// Snapshot returns all clients, most recent first.
func (a *Activity) Snapshot() []Client {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Client, 0, len(a.clients))
	for _, c := range a.clients {
		cp := *c
		cp.Users = map[string]time.Time{}
		for k, v := range c.Users {
			cp.Users[k] = v
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// ByIP returns the activity for one source address.
func (a *Activity) ByIP(ip string) (Client, bool) {
	for _, c := range a.Snapshot() {
		if c.IP == ip {
			return c, true
		}
	}
	return Client{}, false
}

// record notes a bind result. A svc_* account is the app's own login; any other
// uid=... bind is a person signing in through that app.
func (a *Activity) record(ip, dn string, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.clients[ip]
	if c == nil {
		c = &Client{IP: ip, Users: map[string]time.Time{}}
		a.clients[ip] = c
	}
	now := time.Now()
	switch uid := uidOf(dn); {
	case strings.HasPrefix(uid, "svc_") || uid == "admin":
		c.BindDN = dn
	case uid != "":
		c.Users[uid] = now
	}
	if ok {
		c.OK++
	} else {
		c.Fail++
	}
	c.LastSeen, c.LastOK = now, ok
}

func uidOf(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	k, v, ok := strings.Cut(first, "=")
	if !ok || !strings.EqualFold(strings.TrimSpace(k), "uid") {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(v))
}

type Proxy struct {
	Listen, Upstream string
	Activity         *Activity
}

func (p *Proxy) ListenAndServe() error {
	ln, err := net.Listen("tcp", p.Listen)
	if err != nil {
		return err
	}
	log.Printf("ldap proxy listening on %s -> %s", p.Listen, p.Upstream)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go p.handle(conn)
	}
}

func (p *Proxy) handle(client net.Conn) {
	defer client.Close()
	up, err := net.DialTimeout("tcp", p.Upstream, 5*time.Second)
	if err != nil {
		log.Printf("ldap proxy: upstream: %v", err)
		return
	}
	defer up.Close()

	ip, _, _ := net.SplitHostPort(client.RemoteAddr().String())
	var mu sync.Mutex
	pending := map[int64]string{} // message id -> bind DN

	done := make(chan struct{}, 2)
	// client -> LLDAP: note bind requests
	go func() {
		pump(client, up, func(pkt *ber.Packet) {
			if id, op, ok := envelope(pkt); ok && op.Tag == tagBindRequest && len(op.Children) >= 2 {
				dn, _ := op.Children[1].Value.(string)
				mu.Lock()
				pending[id] = dn
				mu.Unlock()
			}
		})
		done <- struct{}{}
	}()
	// LLDAP -> client: match bind responses
	go func() {
		pump(up, client, func(pkt *ber.Packet) {
			if id, op, ok := envelope(pkt); ok && op.Tag == tagBindResponse && len(op.Children) >= 1 {
				code, _ := op.Children[0].Value.(int64)
				mu.Lock()
				dn, seen := pending[id]
				delete(pending, id)
				mu.Unlock()
				if seen {
					p.Activity.record(ip, dn, code == 0)
				}
			}
		})
		done <- struct{}{}
	}()
	<-done // either side closing ends the session
}

// pump copies LDAP messages from src to dst byte-for-byte, calling inspect on each.
// If a message can't be parsed it falls back to a plain copy.
func pump(src, dst net.Conn, inspect func(*ber.Packet)) {
	var raw bytes.Buffer
	tee := io.TeeReader(src, &raw)
	for {
		raw.Reset()
		pkt, err := ber.ReadPacket(tee)
		if raw.Len() > 0 {
			if _, werr := dst.Write(raw.Bytes()); werr != nil {
				return
			}
		}
		if err != nil {
			if err != io.EOF && !isClosed(err) {
				io.Copy(dst, src) // unknown framing: stop inspecting, keep forwarding
			}
			return
		}
		inspect(pkt)
	}
}

func envelope(pkt *ber.Packet) (id int64, op *ber.Packet, ok bool) {
	if len(pkt.Children) < 2 {
		return 0, nil, false
	}
	id, ok = pkt.Children[0].Value.(int64)
	op = pkt.Children[1]
	return id, op, ok && op.ClassType == ber.ClassApplication
}

func isClosed(err error) bool {
	return strings.Contains(err.Error(), "use of closed network connection") ||
		strings.Contains(err.Error(), "connection reset")
}
