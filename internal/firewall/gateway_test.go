//go:build gateway

// This test builds a real gateway out of Linux network namespaces: a switch
// that tags traffic with 802.1Q VLANs, a router with one VLAN interface per
// network, and hosts on each VLAN. It loads Postern's generated nftables
// ruleset on the router and pings every host from every other host, then
// checks the results against what the network map says.
//
// It needs root, iproute2, bridge and nft. Run it with:
//
//	sudo go test -tags gateway -run Gateway -v ./internal/firewall
package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"postern/internal/store"
)

type host struct {
	name, ip, gw string
	vlan         int // 0 = untagged (main network)
	mac          string
	zone         string
	only         []string
}

var hosts = []host{
	{name: "main1", ip: "192.168.1.10", gw: "192.168.1.1", mac: "02:00:00:00:01:10"},
	{name: "main2", ip: "192.168.1.11", gw: "192.168.1.1", mac: "02:00:00:00:01:11"},
	{name: "iot1", ip: "192.168.20.10", gw: "192.168.20.1", vlan: 20, mac: "02:00:00:00:20:10", zone: "iot"},
	// iot2 is limited to main2 only: an exception through the IoT -> Main block
	{name: "iot2", ip: "192.168.20.11", gw: "192.168.20.1", vlan: 20, mac: "02:00:00:00:20:11", zone: "iot", only: []string{"02:00:00:00:01:11"}},
	{name: "guest1", ip: "192.168.30.10", gw: "192.168.30.1", vlan: 30, mac: "02:00:00:00:30:10", zone: "guest"},
	{name: "guest2", ip: "192.168.30.11", gw: "192.168.30.1", vlan: 30, mac: "02:00:00:00:30:11", zone: "guest"},
}

func run(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func ns(name string, args ...string) []string {
	return append([]string{"ip", "netns", "exec", name}, args...)
}

// buildNetwork makes the namespaces, the VLAN-aware switch and the router.
func buildNetwork(t *testing.T) {
	names := []string{"pgw", "psw"}
	for _, h := range hosts {
		names = append(names, "p"+h.name)
	}
	for _, n := range names {
		exec.Command("ip", "netns", "del", n).Run()
		run(t, "ip", "netns", "add", n)
	}
	t.Cleanup(func() {
		for _, n := range names {
			exec.Command("ip", "netns", "del", n).Run()
		}
	})
	// Switch: a bridge that understands VLAN tags.
	run(t, ns("psw", "ip", "link", "add", "br0", "type", "bridge", "vlan_filtering", "1")...)
	run(t, ns("psw", "ip", "link", "set", "br0", "up")...)

	// Trunk from the switch to the router: main untagged, VLAN 20 and 30 tagged.
	run(t, "ip", "link", "add", "gtrunk", "type", "veth", "peer", "name", "strunk")
	run(t, "ip", "link", "set", "gtrunk", "netns", "pgw")
	run(t, "ip", "link", "set", "strunk", "netns", "psw")
	run(t, ns("psw", "ip", "link", "set", "strunk", "master", "br0", "up")...)
	for _, vid := range []string{"20", "30"} {
		run(t, ns("psw", "bridge", "vlan", "add", "dev", "strunk", "vid", vid)...)
	}

	// Router: one interface per network, forwarding on.
	run(t, ns("pgw", "ip", "link", "set", "lo", "up")...)
	run(t, ns("pgw", "ip", "link", "set", "gtrunk", "up")...)
	run(t, ns("pgw", "ip", "addr", "add", "192.168.1.1/24", "dev", "gtrunk")...)
	for _, v := range []struct{ id, addr string }{{"20", "192.168.20.1/24"}, {"30", "192.168.30.1/24"}} {
		dev := "gtrunk." + v.id
		run(t, ns("pgw", "ip", "link", "add", "link", "gtrunk", "name", dev, "type", "vlan", "id", v.id)...)
		run(t, ns("pgw", "ip", "addr", "add", v.addr, "dev", dev)...)
		run(t, ns("pgw", "ip", "link", "set", dev, "up")...)
	}
	run(t, ns("pgw", "sysctl", "-qw", "net.ipv4.ip_forward=1")...)

	// Hosts, each on an access port of its VLAN.
	for i, h := range hosts {
		eth, port := fmt.Sprintf("he%d", i), fmt.Sprintf("sp%d", i)
		run(t, "ip", "link", "add", eth, "type", "veth", "peer", "name", port)
		run(t, "ip", "link", "set", eth, "netns", "p"+h.name)
		run(t, "ip", "link", "set", port, "netns", "psw")
		run(t, ns("psw", "ip", "link", "set", port, "master", "br0", "up")...)
		if h.vlan != 0 {
			run(t, ns("psw", "bridge", "vlan", "del", "dev", port, "vid", "1")...)
			run(t, ns("psw", "bridge", "vlan", "add", "dev", port, "vid", fmt.Sprint(h.vlan), "pvid", "untagged")...)
		}
		run(t, ns("p"+h.name, "ip", "link", "set", "lo", "up")...)
		run(t, ns("p"+h.name, "ip", "link", "set", eth, "address", h.mac)...)
		run(t, ns("p"+h.name, "ip", "addr", "add", h.ip+"/24", "dev", eth)...)
		run(t, ns("p"+h.name, "ip", "link", "set", eth, "up")...)
		run(t, ns("p"+h.name, "ip", "route", "add", "default", "via", h.gw)...)
	}
}

func homeNetwork(vlans bool) store.State {
	st := store.State{
		Features: store.Features{VLANs: vlans},
		Zones: []store.Zone{
			{ID: "iot", Name: "IoT", VLAN: 20, Subnet: "192.168.20.0/24"},
			{ID: "guest", Name: "Guests", VLAN: 30, Subnet: "192.168.30.0/24", Isolated: true},
		},
		ZoneLinks: []store.ZoneLink{{From: store.MainZone, To: "iot"}},
	}
	for _, h := range hosts {
		st.Devices = append(st.Devices, store.Device{MAC: h.mac, IP: h.ip, Name: h.name, Zone: h.zone, OnlySee: h.only})
	}
	return st
}

func loadRules(t *testing.T, st store.State) Plan {
	t.Helper()
	p := Compile(context.Background(), Input{
		LAN: netip.MustParsePrefix("192.168.1.0/24"), Self: netip.MustParseAddr("192.168.1.1"), State: st,
	})
	f := filepath.Join(t.TempDir(), "rules.nft")
	os.WriteFile(f, []byte(p.Ruleset), 0o600)
	run(t, ns("pgw", "nft", "-f", f)...)
	return p
}

func pings(from, to host) bool {
	return exec.Command("ip", "netns", "exec", "p"+from.name, "ping", "-c", "1", "-W", "1", to.ip).Run() == nil
}

// checkAll pings every pair and compares with the map. Pairs Postern says it
// enforces must match exactly; pairs it calls "planned" share a network
// segment, so they must still reach each other (proving the label is honest).
func checkAll(t *testing.T, st store.State) {
	t.Helper()
	vis := See(st, true, netip.MustParseAddr("192.168.1.1"))
	byIP := map[string]int{}
	for i, d := range vis.Devices {
		byIP[d.Device.IP] = i
	}
	var table strings.Builder
	for _, a := range hosts {
		for _, b := range hosts {
			if a.name == b.name {
				continue
			}
			want := vis.Reach[byIP[a.ip]][byIP[b.ip]]
			got := pings(a, b)
			mark := "ok"
			switch {
			case want.Enforced && got != want.Can:
				mark = "WRONG"
				t.Errorf("%s -> %s: ping %v, map says %v (%s)", a.name, b.name, got, want.Can, want.Why)
			case !want.Enforced && !want.Can && !got:
				mark = "WRONG"
				t.Errorf("%s -> %s: map calls this planned (not enforced), but it was blocked", a.name, b.name)
			case !want.Enforced && !want.Can:
				mark = "planned"
			}
			fmt.Fprintf(&table, "%-7s -> %-7s ping=%-5v map=%-5v enforced=%-5v %-7s %s\n", a.name, b.name, got, want.Can, want.Enforced, mark, want.Why)
		}
	}
	t.Log("\n" + table.String())
}

func TestGatewayVLANs(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (network namespaces and nftables)")
	}
	buildNetwork(t)

	// Before any rules: the router forwards everything between VLANs.
	if !pings(hosts[2], hosts[0]) || !pings(hosts[4], hosts[0]) {
		t.Fatal("routing between VLANs doesn't work without rules; the test network is broken")
	}

	t.Run("with VLAN rules", func(t *testing.T) {
		st := homeNetwork(true)
		p := loadRules(t, st)
		t.Logf("ruleset:\n%s", p.Ruleset)
		checkAll(t, st)
		// The headline cases, spelled out.
		if !pings(hosts[0], hosts[2]) {
			t.Error("main1 should reach iot1 (Main may reach IoT)")
		}
		if pings(hosts[2], hosts[0]) {
			t.Error("iot1 must not reach main1 (IoT can't reach Main)")
		}
		if !pings(hosts[3], hosts[1]) || pings(hosts[3], hosts[0]) {
			t.Error("iot2 should reach only main2 (its chosen device)")
		}
		if pings(hosts[4], hosts[0]) || pings(hosts[4], hosts[2]) {
			t.Error("guests must not reach main or IoT")
		}
	})

	t.Run("both ways", func(t *testing.T) {
		st := homeNetwork(true)
		st.SetZoneLink("iot", store.MainZone, true)
		loadRules(t, st)
		checkAll(t, st)
		if !pings(hosts[2], hosts[0]) {
			t.Error("with both ways, iot1 should reach main1")
		}
	})

	t.Run("VLANs switched off", func(t *testing.T) {
		st := homeNetwork(false)
		st.Devices[3].OnlySee = nil
		loadRules(t, st)
		if !pings(hosts[2], hosts[0]) || !pings(hosts[4], hosts[2]) {
			t.Error("with VLANs off, Postern shouldn't block between networks")
		}
	})
}
