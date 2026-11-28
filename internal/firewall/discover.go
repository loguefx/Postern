// Package firewall discovers devices, ties them to people, and compiles
// "who can reach what" into nftables rules for gateway mode.
package firewall

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"postern/internal/store"
)

type Neighbor struct{ IP, MAC string }

// ReadARP lists resolved neighbors from the kernel's ARP table.
func ReadARP() ([]Neighbor, error) {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Neighbor
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 {
			continue
		}
		ip, flags, mac := fields[0], fields[2], strings.ToLower(fields[3])
		if flags == "0x0" || mac == "00:00:00:00:00:00" {
			continue // incomplete entry
		}
		out = append(out, Neighbor{IP: ip, MAC: mac})
	}
	return out, sc.Err()
}

// DetectLAN finds this host's home-network subnet and address,
// skipping loopback and container/VM bridges.
func DetectLAN() (netip.Prefix, netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return netip.Prefix{}, netip.Addr{}, err
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || virtual(ifc.Name) {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			addr, _ := netip.AddrFromSlice(ipn.IP.To4())
			ones, _ := ipn.Mask.Size()
			if addr.IsPrivate() {
				return netip.PrefixFrom(addr, ones).Masked(), addr, nil
			}
		}
	}
	return netip.Prefix{}, netip.Addr{}, fmt.Errorf("no private IPv4 network found")
}

func virtual(name string) bool {
	for _, p := range []string{"docker", "br-", "veth", "virbr", "vnet", "tun", "tap", "wg", "tailscale", "zt"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// Sweep nudges every address in the subnet with a tiny UDP packet so the kernel
// resolves it via ARP. No ports are scanned; it only fills the ARP table.
func Sweep(ctx context.Context, lan netip.Prefix) {
	if lan.Bits() < 22 {
		return // too large to sweep politely
	}
	sem := make(chan struct{}, 64)
	var wg sync.WaitGroup
	for a := lan.Masked().Addr().Next(); lan.Contains(a); a = a.Next() {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(a netip.Addr) {
			defer func() { <-sem; wg.Done() }()
			c, err := net.DialTimeout("udp4", netip.AddrPortFrom(a, 9).String(), time.Second)
			if err == nil {
				c.Write([]byte{0})
				c.Close()
			}
		}(a)
	}
	wg.Wait()
	time.Sleep(2 * time.Second) // let ARP replies arrive
}

func reverseName(ctx context.Context, ip string) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

// Discover keeps the device list current: sweep, read ARP, record what's there.
func Discover(ctx context.Context, st *store.Store, lan netip.Prefix, interval time.Duration) {
	names := NewNameFinder()
	names.Run(ctx)
	for {
		Sweep(ctx, lan)
		if n, err := ReadARP(); err != nil {
			log.Printf("discovery: %v", err)
		} else {
			names.Scan(ctx, n)
			record(ctx, st, lan, n, names)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

func record(ctx context.Context, st *store.Store, lan netip.Prefix, seen []Neighbor, nf *NameFinder) {
	names := map[string]string{}
	view := st.View()
	for _, n := range seen {
		if d := view.Device(n.MAC); d == nil || d.Hostname == "" {
			names[n.MAC] = reverseName(ctx, n.IP)
		}
	}
	now := time.Now()
	firstScan := len(view.Devices) == 0
	var added []string
	err := st.Update(func(s *store.State) error {
		for _, n := range seen {
			if a, err := netip.ParseAddr(n.IP); err != nil || !lan.Contains(a) {
				continue
			}
			d := s.Device(n.MAC)
			if d == nil {
				s.Devices = append(s.Devices, store.Device{MAC: n.MAC, FirstSeen: now})
				d = &s.Devices[len(s.Devices)-1]
				added = append(added, n.MAC)
			}
			d.IP, d.LastSeen = n.IP, now
			if d.Hostname == "" {
				d.Hostname = names[n.MAC]
			}
			if nf != nil {
				dh, md, nb := nf.For(n.MAC, n.IP)
				if dh.Name != "" {
					d.DHCPName = dh.Name
				}
				if md.Name != "" {
					d.Announced = md.Name
				}
				if m := firstNonEmpty(md.Model, dh.Model); m != "" {
					d.Model = m
				}
				if nb != "" {
					d.NetBIOS = nb
				}
			}
		}
		return nil
	})
	if err != nil {
		log.Printf("discovery: save: %v", err)
		return
	}
	// Announce newcomers (not everything found by the very first scan).
	if OnNewDevice != nil && !firstScan {
		v := st.View()
		for _, mac := range added {
			if d := v.Device(mac); d != nil {
				OnNewDevice(*d)
			}
		}
	}
}

// OnNewDevice, if set, hears about devices seen for the first time.
var OnNewDevice func(store.Device)

// Identities remembers which person last signed in to Postern from which address.
// That's how the firewall knows whose phone or laptop a device is, without a VPN app.
type Identities struct {
	mu sync.Mutex
	m  map[string]sighting
}

type sighting struct {
	user string
	at   time.Time
}

// IdentityTTL: a sign-in vouches for a device for this long.
const IdentityTTL = 12 * time.Hour

func NewIdentities() *Identities { return &Identities{m: map[string]sighting{}} }

func (i *Identities) Seen(ip, user string) {
	i.mu.Lock()
	i.m[ip] = sighting{user, time.Now()}
	i.mu.Unlock()
}

func (i *Identities) Lookup(ip string) (user string, at time.Time, ok bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	s, ok := i.m[ip]
	if !ok || time.Since(s.at) > IdentityTTL {
		return "", time.Time{}, false
	}
	return s.user, s.at, true
}
