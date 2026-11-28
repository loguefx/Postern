package portal

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"postern/internal/store"
)

// mapJSON pulls the diagram's data out of the map page.
func mapJSON(t *testing.T, body string) mapData {
	t.Helper()
	m := regexp.MustCompile(`window\.NETMAP = (\{.*?\});</script>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no map data in page:\n%s", body)
	}
	var d mapData
	if err := json.Unmarshal([]byte(m[1]), &d); err != nil {
		t.Fatalf("map data: %v\n%s", err, m[1])
	}
	return d
}

func (d mapData) index(mac string) int {
	for i, x := range d.Devices {
		if x.MAC == mac {
			return i
		}
	}
	return -1
}

func TestNetworkMap(t *testing.T) {
	e := newCodeEnv(t)
	seedTraffic(e.s) // TV (bob's), Alice's laptop, esp32-thermostat
	tv, laptop, thermo := "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "aa:bb:cc:00:00:03"
	page := func() string { _, b := e.req("alice", "GET", "/admin/network/map", nil); return b }

	// Without VLANs: one network with every device, map only (no side panel or list).
	st, body := e.req("alice", "GET", "/admin/network/map", nil)
	must(t, st, body, 200, `id="nm-svg"`, "/static/netmap.js", "Set up VLANs", "Find a device", `id="nm-detail"`)
	if strings.Contains(body, "List view") || strings.Contains(body, "nm-panel") {
		t.Fatal("the map still has a list view or side panel")
	}
	if strings.Contains(body, "New network") || strings.Contains(body, `class="lg conn"`) {
		t.Fatal("VLAN controls shown while VLANs are off")
	}
	d := mapJSON(t, body)
	if d.VLANs || len(d.Zones) != 1 || d.Zones[0].Name != "Your network" || len(d.Devices) != 3 {
		t.Fatalf("map data: %+v", d)
	}
	i, j := d.index(tv), d.index(laptop)
	if r := d.Reach[i][j]; !r.Can || r.Why != "Both are on your network." {
		t.Fatalf("tv -> laptop: %+v", r)
	}
	if !d.Devices[i].Online || d.Devices[i].Owner != "Bob" {
		t.Fatalf("tv: %+v", d.Devices[i])
	}
	st, js := e.req("alice", "GET", "/static/netmap.js", nil)
	must(t, st, js, 200, "selectDevice", "/admin/network/move")
	if st, _ := e.req("alice", "POST", "/admin/network/zones", url.Values{"name": {"IoT"}}); st != http.StatusNotFound {
		t.Fatalf("zone create with VLANs off: %d", st)
	}

	// Limit the thermostat to the laptop (works without VLANs).
	e.req("alice", "POST", "/admin/devices/"+thermo+"/onlysee", url.Values{"mode": {"some"}, "see": {laptop}})
	d = mapJSON(t, page())
	k := d.index(thermo)
	if r := d.Reach[k][d.index(tv)]; r.Can || !strings.Contains(r.Why, "only see 1 chosen") {
		t.Fatalf("limited thermostat -> tv: %+v", r)
	}
	if len(d.Devices[k].Only) != 1 {
		t.Fatalf("only: %v", d.Devices[k].Only)
	}

	// VLANs on: an IoT network, the thermostat dragged onto it.
	e.req("alice", "POST", "/admin/settings/features", url.Values{"vlans": {"1"}})
	e.req("alice", "POST", "/admin/network/zones", url.Values{"name": {"IoT"}, "vlan": {"20"}, "subnet": {"192.168.20.0/24"}})
	e.req("alice", "POST", "/admin/devices/"+thermo+"/onlysee", url.Values{"mode": {"all"}})
	iot := e.s.Store.View().Zones[0].ID
	r, _ := http.NewRequest("POST", e.srv.URL+"/admin/network/move", strings.NewReader(url.Values{"mac": {thermo}, "zone": {iot}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept", "application/json")
	r.AddCookie(e.cookies["alice"])
	resp, err := http.DefaultClient.Do(r)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("drag and drop: %v %v", err, resp)
	}
	resp.Body.Close()
	st, body = e.req("alice", "GET", "/admin/network/map", nil)
	must(t, st, body, 200, "New network", `class="lg conn"`, `id="nm-pop"`, "Planning mode")
	d = mapJSON(t, body)
	if len(d.Zones) != 2 || d.Zones[1].VLAN != 20 || len(d.Links) != 1 || d.Links[0] != [2]string{"", iot} {
		t.Fatalf("zones %+v links %+v", d.Zones, d.Links)
	}
	k = d.index(thermo)
	if d.Devices[k].Zone != iot || d.Devices[k].OnNetwork {
		t.Fatalf("thermostat: %+v", d.Devices[k])
	}
	if r := d.Reach[k][d.index(laptop)]; r.Can || r.Why != "IoT can't reach Main network." {
		t.Fatalf("thermostat -> laptop: %+v", r)
	}
	if r := d.Reach[d.index(laptop)][k]; !r.Can {
		t.Fatalf("laptop -> thermostat: %+v", r)
	}

	// Rule chips and isolation.
	e.req("alice", "POST", "/admin/network/links", url.Values{"from": {iot}, "to": {""}, "allow": {"1"}})
	e.req("alice", "POST", "/admin/network/links", url.Values{"from": {iot}, "to": {iot}, "allow": {"0"}})
	v := e.s.Store.View()
	if !v.ZoneLinked(iot, "") || !v.Zone(iot).Isolated {
		t.Fatalf("links %+v zone %+v", v.ZoneLinks, v.Zone(iot))
	}
	st, body = e.req("alice", "GET", "/admin/firewall", nil)
	must(t, st, body, 200, "IoT keeps its devices apart")

	// The map redraws live from map.json.
	st, body = e.req("alice", "GET", "/admin/network/map.json", nil)
	var live mapData
	if st != 200 || json.Unmarshal([]byte(body), &live) != nil || len(live.Links) != 2 || !live.Zones[1].Isolated {
		t.Fatalf("map.json %d: %s", st, body)
	}

	// VLANs off: networks out of the picture and out of the firewall.
	e.req("alice", "POST", "/admin/settings/features", url.Values{"vlans": {"0"}})
	if _, body = e.req("alice", "GET", "/admin/firewall", nil); strings.Contains(body, "IoT") {
		t.Fatal("VLAN rules still in the firewall after turning VLANs off")
	}
	if d = mapJSON(t, page()); len(d.Zones) != 1 || d.Devices[d.index(thermo)].Zone != "" {
		t.Fatalf("map with VLANs off: %+v", d.Zones)
	}

	// Deleting a network puts its devices back on the main one.
	e.req("alice", "POST", "/admin/settings/features", url.Values{"vlans": {"1"}})
	e.req("alice", "POST", "/admin/network/zones/"+iot+"/delete", nil)
	v = e.s.Store.View()
	if len(v.Zones) != 0 || v.Device(thermo).Zone != "" || len(v.ZoneLinks) != 0 {
		t.Fatalf("after delete: zones %v device zone %q links %v", v.Zones, v.Device(thermo).Zone, v.ZoneLinks)
	}
	if st, _ := e.req("bob", "GET", "/admin/network/map", nil); st != http.StatusForbidden {
		t.Fatal("bob saw the map")
	}
}

// seedNetworkMap gives the demo a home with an IoT and a guest network.
func seedNetworkMap(s *Server) {
	now := time.Now()
	s.Store.Update(func(st *store.State) error {
		st.Features.VLANs = true
		st.Zones = []store.Zone{
			{ID: "iot", Name: "IoT", Color: "amber", VLAN: 20, Subnet: "192.168.20.0/24"},
			{ID: "guest", Name: "Guests", Color: "rose", VLAN: 30, Subnet: "192.168.30.0/24", Isolated: true},
		}
		st.ZoneLinks = []store.ZoneLink{{From: "", To: "iot"}}
		add := func(mac, ip, name, zone, owner string, online bool) {
			seen := now
			if !online {
				seen = now.Add(-3 * time.Hour)
			}
			st.Devices = append(st.Devices, store.Device{MAC: mac, IP: ip, Name: name, Zone: zone, Owner: owner, FirstSeen: now, LastSeen: seen})
		}
		add("aa:bb:cc:00:00:10", "192.168.0.10", "NAS", "", "", true)
		add("aa:bb:cc:00:00:11", "192.168.0.41", "Bob's phone", "", "bob", true)
		add("aa:bb:cc:00:00:12", "192.168.20.12", "Front-door camera", "iot", "", true)
		add("aa:bb:cc:00:00:13", "192.168.20.13", "Smart plug", "iot", "", false)
		add("aa:bb:cc:00:00:14", "192.168.30.5", "Guest phone", "guest", "", true)
		add("aa:bb:cc:00:00:15", "192.168.30.6", "Guest laptop", "guest", "", true)
		if d := st.Device("aa:bb:cc:00:00:03"); d != nil {
			d.Zone = "iot"
		}
		if d := st.Device("aa:bb:cc:00:00:12"); d != nil {
			d.OnlySee = []string{"aa:bb:cc:00:00:10"}
		}
		return nil
	})
	s.applyDNS()
}

func TestNetworkPairs(t *testing.T) {
	e := newCodeEnv(t)
	e.req("alice", "POST", "/admin/settings/features", url.Values{"vlans": {"1"}})
	e.req("alice", "POST", "/admin/network/zones", url.Values{"name": {"IoT"}})
	iot := e.s.Store.View().Zones[0].ID
	for mode, want := range map[string][2]bool{"apart": {false, false}, "out": {true, false}, "in": {false, true}, "both": {true, true}} {
		st, loc := e.req("alice", "POST", "/admin/network/links", url.Values{"from": {""}, "to": {iot}, "mode": {mode}})
		must(t, st, loc, http.StatusSeeOther)
		v := e.s.Store.View()
		if got := [2]bool{v.ZoneLinked("", iot), v.ZoneLinked(iot, "")}; got != want {
			t.Errorf("%s: main->iot, iot->main = %v, want %v", mode, got, want)
		}
	}
	if st, _ := e.req("alice", "POST", "/admin/network/links", url.Values{"from": {iot}, "to": {iot}, "mode": {"both"}}); st != http.StatusSeeOther {
		t.Fatal("expected a redirect")
	}
	st, js := e.req("alice", "GET", "/static/netmap.js", nil)
	must(t, st, js, 200, "Keep apart", "both ways", "can only answer", "/admin/network/map.json")
}

func TestMapDevicePopupActions(t *testing.T) {
	e := newCodeEnv(t)
	dev := func(mac string) *store.Device { st := e.s.Store.View(); return st.Device(mac) }
	seedTraffic(e.s)
	tv := "aa:bb:cc:00:00:01"
	act := func(v url.Values) (int, string) {
		v.Set("mac", tv)
		return e.req("alice", "POST", "/admin/network/device", v)
	}
	if st, body := act(url.Values{"action": {"save"}, "name": {"Living room TV"}, "owner": {"bob"}}); st != 200 || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("save: %d %s", st, body)
	}
	d := dev(tv)
	if d.Name != "Living room TV" || d.Owner != "bob" || !d.Allowed {
		t.Fatalf("after save: %+v", d)
	}
	act(url.Values{"action": {"pause"}, "for": {"60"}})
	if !dev(tv).PausedUntil.After(time.Now()) {
		t.Fatal("not paused")
	}
	act(url.Values{"action": {"resume"}})
	if dev(tv).PausedUntil.After(time.Now()) {
		t.Fatal("still paused")
	}
	act(url.Values{"action": {"onlysee"}, "mode": {"some"}, "see": {"aa:bb:cc:00:00:02"}})
	if got := dev(tv).OnlySee; len(got) != 1 {
		t.Fatalf("only see: %v", got)
	}
	if st, _ := act(url.Values{"action": {"save"}, "owner": {"not a person!"}}); st != 400 {
		t.Fatalf("bad owner accepted: %d", st)
	}
	if st, _ := e.req("bob", "POST", "/admin/network/device", url.Values{"mac": {tv}, "action": {"forget"}}); st != 403 {
		t.Fatalf("bob changed a device: %d", st)
	}
	_, body := e.req("alice", "GET", "/admin/network/map", nil)
	m := mapJSON(t, body)
	i := m.index(tv)
	if m.Devices[i].Name != "Living room TV" || m.Devices[i].Kind != "tv" || m.Devices[i].OwnerID != "bob" || len(m.People) == 0 || len(m.Groups) == 0 {
		t.Fatalf("map device: %+v", m.Devices[i])
	}
	act(url.Values{"action": {"forget"}})
	if dev(tv) != nil {
		t.Fatal("not forgotten")
	}
}

func TestDeviceKinds(t *testing.T) {
	for _, c := range []struct {
		d    store.Device
		want string
	}{
		{store.Device{Announced: "steve's 9th Fire TV", Vendor: "Amazon", Model: "Fire TV"}, "tv"},
		{store.Device{Hostname: "Android.local", Vendor: "Amazon"}, "tv"},
		{store.Device{Announced: "DESKTOP-NGKI3A5", Vendor: "Proxmox Server Solutions"}, "computer"},
		{store.Device{Hostname: "HomeLabNas.local", Vendor: "GIGA-BYTE"}, "server"},
		{store.Device{Vendor: "Ring"}, "camera"},
		{store.Device{Hostname: "PS5-AB5110.local", Vendor: "Sony Interactive Entertainment"}, "console"},
		{store.Device{Vendor: "Espressif"}, "smart"},
		{store.Device{Announced: "Hue Bridge - 65C4A6", Vendor: "Signify"}, "smart"},
		{store.Device{Hostname: "iPad.local", Vendor: "Apple"}, "phone"},
		{store.Device{Vendor: "Private address"}, "phone"},
		{store.Device{NetBIOS: "ENLIGHTEN", Vendor: "Intel Corporate"}, "computer"},
	} {
		if got := deviceKind(c.d, false, false); got != c.want {
			t.Errorf("%+v: %s, want %s", c.d, got, c.want)
		}
	}
}
