package firewall

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"postern/internal/store"
)

func homeState() store.State {
	return store.State{
		Features: store.Features{VLANs: true},
		Zones: []store.Zone{
			{ID: "iot", Name: "IoT", VLAN: 20, Subnet: "192.168.20.0/24"},
			{ID: "guest", Name: "Guests", VLAN: 30, Subnet: "192.168.30.0/24", Isolated: true},
			{ID: "media", Name: "Media"}, // planned, no VLAN yet
		},
		ZoneLinks: []store.ZoneLink{{From: "", To: "iot"}, {From: "", To: "media"}},
		Devices: []store.Device{
			{MAC: "laptop", IP: "192.168.1.10", Name: "Laptop"},                                     // main
			{MAC: "plug", IP: "192.168.20.5", Name: "Plug", Zone: "iot"},                            // iot
			{MAC: "cam", IP: "192.168.1.50", Name: "Camera", Zone: "iot"},                           // iot, but not moved yet
			{MAC: "g1", IP: "192.168.30.2", Name: "Guest 1", Zone: "guest"},                         // guests
			{MAC: "g2", IP: "192.168.30.3", Name: "Guest 2", Zone: "guest"},                         //
			{MAC: "tv", IP: "192.168.1.30", Name: "TV", Zone: "media", OnlySee: []string{"laptop"}}, // limited
			{MAC: "ha", IP: "192.168.1.2", Name: "Home Assistant"},                                  // main
		},
	}
}

func TestVisibility(t *testing.T) {
	st := homeState()
	v := See(st, true, netip.Addr{})
	idx := map[string]int{}
	for i, d := range v.Devices {
		idx[d.Device.MAC] = i
	}
	can := func(a, b string) Reach { return v.Reach[idx[a]][idx[b]] }
	for _, c := range []struct {
		from, to string
		want     bool
		enforced bool
		why      string
	}{
		{"laptop", "plug", true, true, "Main network may reach IoT"},
		{"plug", "laptop", false, true, "IoT can't reach Main network"},
		{"plug", "cam", true, false, "Both are on IoT"},
		{"g1", "g2", false, false, "keeps its devices apart"},
		{"g1", "laptop", false, true, "Guests can't reach Main"},
		{"laptop", "ha", true, false, "Both are on Main"},
		{"tv", "laptop", true, false, "specifically"},
		{"tv", "ha", false, false, "only see 1 chosen"},
		{"laptop", "tv", true, false, "Main network may reach Media"}, // Media has no VLAN: same segment
	} {
		r := can(c.from, c.to)
		if r.Can != c.want || r.Enforced != c.enforced || !strings.Contains(r.Why, c.why) {
			t.Errorf("%s -> %s = %+v, want can=%v enforced=%v why~%q", c.from, c.to, r, c.want, c.enforced, c.why)
		}
	}
	if v.Devices[idx["cam"]].OnNetwork || !v.Devices[idx["plug"]].OnNetwork {
		t.Error("the camera isn't on the IoT subnet yet; the plug is")
	}
	if n := v.Count(idx["laptop"]); n != 4 { // plug, cam, tv, ha
		t.Errorf("laptop sees %d", n)
	}
	// Without the gateway nothing is enforced.
	if r := See(st, false, netip.Addr{}).Reach[idx["plug"]][idx["laptop"]]; r.Enforced {
		t.Error("enforced without gateway mode")
	}
}

func TestZoneRuleset(t *testing.T) {
	st := homeState()
	p := Compile(context.Background(), Input{LAN: netip.MustParsePrefix("192.168.1.0/24"), State: st})
	for _, want := range []string{
		"set zone_iot {", "elements = { 192.168.20.0/24 }",
		"set zone_main {", "192.168.1.10",
		"set home {", "192.168.1.0/24, 192.168.20.0/24, 192.168.30.0/24",
		`ip saddr @zone_iot ip daddr @zone_main drop comment "IoT to Main network"`,
		`ip saddr @zone_guest ip daddr @zone_guest drop comment "Guests: isolated"`,
		`ip saddr 192.168.1.30 ip daddr { 192.168.1.10 } accept`,
		`ip saddr 192.168.1.30 ip daddr @home drop`,
	} {
		if !strings.Contains(p.Ruleset, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	if strings.Contains(p.Ruleset, "ip saddr @zone_main ip daddr @zone_iot drop") {
		t.Error("main may reach IoT, but a drop rule was made")
	}
	// zone rules come before app rules
	if i, j := strings.Index(p.Ruleset, "zone_iot ip daddr"), strings.Index(p.Ruleset, "chain account"); i < 0 || i > j {
		t.Error("zone rules out of place")
	}
}
