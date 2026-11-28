package store

import (
	"net/netip"
	"strings"
)

// Zone is a network segment, usually a VLAN: "Main", "IoT", "Guests".
// Devices with no zone are on the main network (ID "").
type Zone struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Color    string `json:"color,omitempty"`    // one of ZoneColors
	VLAN     int    `json:"vlan,omitempty"`     // 802.1Q tag, 1-4094; 0 = none
	Subnet   string `json:"subnet,omitempty"`   // e.g. 192.168.20.0/24, if it has its own
	Isolated bool   `json:"isolated,omitempty"` // devices inside can't see each other (like guest Wi-Fi)
}

// ZoneLink lets devices in From start connections to devices in To.
// Replies always come back; the other direction needs its own link.
type ZoneLink struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// MainZone stands for devices that aren't in any zone.
const MainZone = ""

// ZoneColors are the colors zones can have, in the order they're handed out.
var ZoneColors = []string{"teal", "blue", "amber", "violet", "rose", "green", "slate"}

func (st *State) Zone(id string) *Zone {
	for i := range st.Zones {
		if st.Zones[i].ID == id {
			return &st.Zones[i]
		}
	}
	return nil
}

// ZoneName is a zone's name, "Main network" for the main one.
func (st *State) ZoneName(id string) string {
	if z := st.Zone(id); z != nil {
		return z.Name
	}
	return "Main network"
}

// ZoneOf is the zone a device is in (MainZone if it isn't in a known zone).
func (st *State) ZoneOf(d Device) string {
	if d.Zone != "" && st.Zone(d.Zone) != nil {
		return d.Zone
	}
	return MainZone
}

// ZoneLinked reports whether devices in from may start connections to devices in to.
func (st *State) ZoneLinked(from, to string) bool {
	for _, l := range st.ZoneLinks {
		if l.From == from && l.To == to {
			return true
		}
	}
	return false
}

// SetZoneLink allows or stops from -> to.
func (st *State) SetZoneLink(from, to string, allow bool) {
	var keep []ZoneLink
	for _, l := range st.ZoneLinks {
		if !(l.From == from && l.To == to) {
			keep = append(keep, l)
		}
	}
	if allow {
		keep = append(keep, ZoneLink{from, to})
	}
	st.ZoneLinks = keep
}

// Prefix is the zone's subnet, if it has a valid one.
func (z *Zone) Prefix() (netip.Prefix, bool) {
	if z == nil || z.Subnet == "" {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(z.Subnet))
	if err != nil {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

// Separate reports whether two zones are different network segments, so
// traffic between them passes through the router (and can be filtered).
func (st *State) Separate(a, b string) bool {
	if a == b {
		return false
	}
	za, zb := st.Zone(a), st.Zone(b)
	pa, okA := za.Prefix()
	pb, okB := zb.Prefix()
	if okA && okB {
		return !pa.Overlaps(pb)
	}
	// One side has its own VLAN/subnet and the other is the main network: still separate.
	return (okA || (za != nil && za.VLAN > 0)) || (okB || (zb != nil && zb.VLAN > 0))
}

// OnItsNetwork says whether a device's address fits its zone's subnet
// (true when the zone has no subnet, so there's nothing to check).
func (st *State) OnItsNetwork(d Device) bool {
	p, ok := st.Zone(st.ZoneOf(d)).Prefix()
	if !ok {
		return true
	}
	a, err := netip.ParseAddr(d.IP)
	return err == nil && p.Contains(a)
}
