package firewall

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"

	"postern/internal/store"
)

// Reach is whether one device can start a connection to another, and why.
type Reach struct {
	Can bool
	Why string
	// Enforced: Postern actually stops it. False when the two devices share a
	// network segment (they talk directly, never through the gateway) or
	// Postern isn't the gateway.
	Enforced bool
}

type VisDevice struct {
	Device    store.Device
	Zone      string
	ZoneName  string
	OnNetwork bool // its address fits its zone's subnet
}

// Visibility says who can see whom on the home network.
type Visibility struct {
	Devices []VisDevice
	Reach   [][]Reach // [from][to]
	Gateway bool
}

// See works out every device's view of every other device.
func See(st store.State, gateway bool, self netip.Addr) Visibility {
	v := Visibility{Gateway: gateway}
	for _, d := range st.Devices {
		if d.IP == "" || (self.IsValid() && d.IP == self.String()) {
			continue
		}
		z, name, on := store.MainZone, "your network", true
		if st.Features.VLANs { // without VLANs, everything is one network
			z = st.ZoneOf(d)
			name, on = st.ZoneName(z), st.OnItsNetwork(d)
		}
		v.Devices = append(v.Devices, VisDevice{Device: d, Zone: z, ZoneName: name, OnNetwork: on})
	}
	sort.SliceStable(v.Devices, func(i, j int) bool {
		if v.Devices[i].ZoneName != v.Devices[j].ZoneName {
			return v.Devices[i].Zone < v.Devices[j].Zone
		}
		return ipLess(v.Devices[i].Device.IP, v.Devices[j].Device.IP)
	})
	v.Reach = make([][]Reach, len(v.Devices))
	for i, a := range v.Devices {
		v.Reach[i] = make([]Reach, len(v.Devices))
		for j, b := range v.Devices {
			if i != j {
				v.Reach[i][j] = reach(st, gateway, a, b)
			}
		}
	}
	return v
}

func reach(st store.State, gateway bool, a, b VisDevice) Reach {
	name := func(d VisDevice) string { return d.Device.Label() }
	// Postern can only stop traffic that passes through it.
	enforce := gateway && st.Separate(a.Zone, b.Zone)
	switch st.PolicyFor(a.Device) {
	case store.PolicyBlocked:
		return Reach{false, name(a) + " is in a Blocked category.", enforce}
	case store.PolicyInternet:
		return Reach{false, name(a) + " may only use the internet, not devices at home.", enforce}
	}
	if len(a.Device.OnlySee) > 0 {
		if slices.Contains(a.Device.OnlySee, b.Device.MAC) {
			return Reach{true, name(a) + " is allowed to see " + name(b) + " specifically.", enforce}
		}
		return Reach{false, fmt.Sprintf("%s may only see %d chosen device(s).", name(a), len(a.Device.OnlySee)), enforce}
	}
	if a.Zone == b.Zone {
		if z := st.Zone(a.Zone); z != nil && z.Isolated {
			return Reach{false, z.Name + " keeps its devices apart.", false}
		}
		return Reach{true, "Both are on " + a.ZoneName + ".", false}
	}
	if st.ZoneLinked(a.Zone, b.Zone) {
		return Reach{true, a.ZoneName + " may reach " + b.ZoneName + ".", enforce}
	}
	return Reach{false, a.ZoneName + " can't reach " + b.ZoneName + ".", enforce}
}

// Count returns how many devices i can see.
func (v Visibility) Count(i int) int {
	n := 0
	for j, r := range v.Reach[i] {
		if i != j && r.Can {
			n++
		}
	}
	return n
}

// zoneRules are the firewall rules for networks: which may reach which,
// isolated networks, and devices limited to chosen devices.
func zoneRules(in Input, add func(explain, nft string)) []string {
	st := in.State
	limitRules(in, add)
	if !st.Features.VLANs {
		return nil
	}
	members := map[string][]string{}
	for _, d := range st.Devices {
		if d.IP != "" && d.IP != in.Self.String() {
			z := st.ZoneOf(d)
			members[z] = append(members[z], d.IP)
		}
	}
	var sets []string
	zoneIDs := []string{store.MainZone}
	for _, z := range st.Zones {
		zoneIDs = append(zoneIDs, z.ID)
	}
	setName := func(id string) string {
		if id == store.MainZone {
			return "zone_main"
		}
		return "zone_" + id
	}
	for _, id := range zoneIDs {
		var elems []string
		if p, ok := st.Zone(id).Prefix(); ok && p.Addr().Is4() {
			elems = append(elems, p.String())
		} else {
			elems = append(elems, members[id]...)
		}
		def := "\tset " + setName(id) + " {\n\t\ttype ipv4_addr\n\t\tflags interval\n"
		if len(elems) > 0 {
			def += "\t\telements = " + set(dedupe(elems)) + "\n"
		}
		sets = append(sets, def+"\t}")
	}

	// Network to network.
	for _, from := range zoneIDs {
		for _, to := range zoneIDs {
			if from == to {
				if z := st.Zone(from); z != nil && z.Isolated {
					add(z.Name+" keeps its devices apart (only works between separate segments; also turn on client isolation on its Wi-Fi).",
						"ip saddr @"+setName(from)+" ip daddr @"+setName(to)+" drop "+comment(z.Name+": isolated"))
				}
				continue
			}
			if !st.ZoneLinked(from, to) {
				add(st.ZoneName(from)+" can't reach "+st.ZoneName(to)+".",
					"ip saddr @"+setName(from)+" ip daddr @"+setName(to)+" drop "+comment(st.ZoneName(from)+" to "+st.ZoneName(to)))
			}
		}
	}
	return sets
}

func dedupe(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// homeElems is everything that counts as "home": the LAN plus every zone's subnet.
func homeElems(in Input) []string {
	elems := []string{in.LAN.String()}
	for _, z := range in.State.Zones {
		if p, ok := z.Prefix(); ok && p.Addr().Is4() && !in.LAN.Overlaps(p) {
			elems = append(elems, p.String())
		}
	}
	return elems
}

// limitRules are for devices limited to chosen devices (with or without VLANs).
func limitRules(in Input, add func(explain, nft string)) {
	st := in.State
	for _, d := range st.Devices {
		if len(d.OnlySee) == 0 || d.IP == "" {
			continue
		}
		var ips []string
		for _, mac := range d.OnlySee {
			if t := st.Device(mac); t != nil && t.IP != "" {
				ips = append(ips, t.IP)
			}
		}
		if len(ips) > 0 {
			add(fmt.Sprintf("%s may reach the %d device(s) chosen for it.", d.Label(), len(ips)),
				"ip saddr "+d.IP+" ip daddr "+set(ips)+" accept "+comment(d.Label()+": chosen devices"))
		}
		add(fmt.Sprintf("%s may not reach any other device at home.", d.Label()),
			"ip saddr "+d.IP+" ip daddr @home drop "+comment(d.Label()+": nothing else at home"))
	}
}
