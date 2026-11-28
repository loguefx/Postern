package portal

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Postern checks every few seconds whether it can reach your router and the
// internet, and shows the answer in the top right of every page.

type netState struct {
	mu  sync.Mutex
	cur netStatus
}

type netStatus struct {
	State    string    `json:"state"` // checking, online, no-internet, offline
	Label    string    `json:"label"`
	Detail   string    `json:"detail"`
	Router   string    `json:"router,omitempty"`
	RouterOK bool      `json:"routerOK"`
	Internet bool      `json:"internet"`
	Since    time.Time `json:"since"`
	Checked  time.Time `json:"checked"`
}

func (s *Server) netNow() netStatus {
	s.net.mu.Lock()
	defer s.net.mu.Unlock()
	if s.net.cur.State == "" {
		return netStatus{State: "checking", Label: "Checking…", Detail: "Postern is checking your connection."}
	}
	return s.net.cur
}

func (s *Server) netStatusJSON(w http.ResponseWriter, r *http.Request, u *user) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(s.netNow())
}

// RunNetCheck keeps the online/offline status current.
func (s *Server) RunNetCheck(ctx context.Context) {
	for {
		s.checkNet(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(20 * time.Second):
		}
	}
}

func (s *Server) checkNet(ctx context.Context) {
	router := s.routerAddr()
	gateway := s.cfg.Firewall.Enforce // Postern is the router
	var routerOK, internet bool
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		routerOK = gateway || (router.IsValid() && reachable(ctx, router))
	}()
	go func() { defer wg.Done(); internet = internetUp(ctx) }()
	wg.Wait()

	n := netStatus{Checked: time.Now(), RouterOK: routerOK, Internet: internet}
	if router.IsValid() {
		n.Router = router.String()
	}
	switch {
	case internet:
		n.State, n.Label = "online", "Online"
		n.Detail = "Connected to the internet."
		if gateway {
			n.Detail = "Postern is your router and the internet is up."
		} else if routerOK {
			n.Detail = "Connected to your router (" + n.Router + ") and the internet."
		}
	case routerOK:
		n.State, n.Label = "no-internet", "No internet"
		n.Detail = "Your router (" + n.Router + ") answers, but the internet doesn't. Check your modem or internet provider."
		if gateway {
			n.Detail = "Postern is your router, but the internet doesn't answer. Check your modem or internet provider."
		}
	default:
		n.State, n.Label = "offline", "Offline"
		n.Detail = "Postern can't reach your router or the internet. Check its network cable or Wi-Fi."
		if !router.IsValid() {
			n.Detail = "Postern can't reach the internet, and it doesn't know where your router is."
		}
	}
	s.net.mu.Lock()
	prev := s.net.cur
	n.Since = prev.Since
	if prev.State != n.State {
		n.Since = n.Checked
	}
	s.net.cur = n
	s.net.mu.Unlock()
	if prev.State != "" && prev.State != n.State {
		action := map[string]string{"online": "Internet came back", "no-internet": "Internet went down", "offline": "Lost the connection to the router"}[n.State]
		s.audit.add(auditEntry{User: "postern", Area: "network", Action: action, Detail: n.Detail, OK: n.State == "online"})
	}
	if prev.State != n.State && n.State != "checking" {
		s.netChanged(prev.State, n.State, n.Checked)
	}
}

// routerAddr is the default gateway: from the routing table on Linux, or the
// first address in the LAN (192.168.1.1) as a guess.
func (s *Server) routerAddr() netip.Addr {
	if a, ok := defaultGateway(); ok {
		return a
	}
	if s.LAN.IsValid() && s.LAN.Addr().Is4() {
		return s.LAN.Masked().Addr().Next()
	}
	return netip.Addr{}
}

func defaultGateway() (netip.Addr, bool) {
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return netip.Addr{}, false
	}
	for _, line := range strings.Split(string(raw), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 3 || f[1] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil || len(b) != 4 {
			continue
		}
		var ip [4]byte
		binary.LittleEndian.PutUint32(ip[:], binary.BigEndian.Uint32(b))
		if a := netip.AddrFrom4(ip); !a.IsUnspecified() {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// reachable: something answers at addr. A refused connection counts, since
// the router had to be there to refuse it.
func reachable(ctx context.Context, addr netip.Addr) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ok := make(chan bool, 3)
	for _, port := range []string{"53", "80", "443"} {
		go func(port string) {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), port))
			if err == nil {
				c.Close()
				ok <- true
				return
			}
			ok <- errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "refused")
		}(port)
	}
	for i := 0; i < 3; i++ {
		if <-ok {
			return true
		}
	}
	return false
}

// internetUp: one of a few well-known public servers answers.
func internetUp(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	targets := []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"}
	ok := make(chan bool, len(targets))
	for _, t := range targets {
		go func(t string) {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", t)
			if err == nil {
				c.Close()
			}
			ok <- err == nil
		}(t)
	}
	for range targets {
		if <-ok {
			return true
		}
	}
	return false
}
