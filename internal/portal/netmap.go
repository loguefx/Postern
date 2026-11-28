package portal

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"postern/internal/firewall"
	"postern/internal/store"
)

func (s *Server) mapRoutes(mux *http.ServeMux) {
	m := func(h userHandler) http.HandlerFunc { return s.admin(s.mapOn(h)) }
	mux.HandleFunc("GET /admin/network/map", s.admin(s.mapPage))
	mux.HandleFunc("GET /admin/network/map.json", s.admin(s.mapJSONHandler))
	mux.HandleFunc("POST /admin/network/zones", m(s.zoneCreate))
	mux.HandleFunc("POST /admin/network/zones/{id}", m(s.zoneUpdate))
	mux.HandleFunc("POST /admin/network/zones/{id}/delete", m(s.zoneDelete))
	mux.HandleFunc("POST /admin/network/links", m(s.zoneLink))
	mux.HandleFunc("POST /admin/network/move", m(s.deviceMove))
	mux.HandleFunc("POST /admin/devices/{mac}/onlysee", s.admin(s.deviceOnlySee))
	mux.HandleFunc("POST /admin/network/device", s.admin(s.mapDeviceAction))
	mux.HandleFunc("POST /admin/settings/features", s.admin(s.featuresSave))
}

// mapOn keeps VLAN controls out of the way until they're switched on in Settings.
func (s *Server) mapOn(h userHandler) userHandler {
	return func(w http.ResponseWriter, r *http.Request, u *user) {
		if !s.Store.View().Features.VLANs {
			s.message(w, r, u, http.StatusNotFound, "VLANs are off",
				"Turn on VLANs in Settings → Features to split your network into separate networks on the map.")
			return
		}
		h(w, r, u)
	}
}

func (s *Server) featuresSave(w http.ResponseWriter, r *http.Request, u *user) {
	on := r.FormValue("vlans") == "1"
	s.Store.Update(func(st *store.State) error { st.Features.VLANs = on; return nil })
	s.applyDNS()
	if on {
		done(w, r, "/admin/settings#features", "VLANs are on. Create networks and drag devices onto them under Network → Map.")
		return
	}
	done(w, r, "/admin/settings#features", "VLANs are off. Your networks are kept, but don't apply, until you turn them back on.")
}

// mapData is what the map page draws. It's sent to the page as JSON and
// laid out in the browser, so the diagram fits however many networks there are.
type mapData struct {
	Zones   []mapZone   `json:"zones"`
	Devices []mapDev    `json:"devices"`
	Reach   [][]mapEdge `json:"reach"` // [from][to], same order as Devices
	Links   [][2]string `json:"links"` // network pairs that may reach each other
	VLANs   bool        `json:"vlans"`
	Gateway bool        `json:"gateway"`
	Colors  []string    `json:"colors"`

	People     []mapOpt `json:"people"`
	Categories []mapOpt `json:"categories"`
	Groups     []mapOpt `json:"groups"` // device kinds, in display order (id, label, icon)
	DNS        bool     `json:"dns"`    // lookups are recorded (link to Traffic)
}

type mapOpt struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Icon  string `json:"icon,omitempty"`
}

type mapZone struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Color    string `json:"color"`
	VLAN     int    `json:"vlan,omitempty"`
	Subnet   string `json:"subnet,omitempty"`
	Isolated bool   `json:"isolated,omitempty"`
	Main     bool   `json:"main,omitempty"`
}

type mapDev struct {
	MAC       string   `json:"mac"`
	Name      string   `json:"name"`
	IP        string   `json:"ip"`
	Zone      string   `json:"zone"`
	Online    bool     `json:"online"`
	Paused    bool     `json:"paused,omitempty"`
	Category  string   `json:"category,omitempty"`
	Owner     string   `json:"owner,omitempty"`
	OnNetwork bool     `json:"onNetwork"`
	Only      []string `json:"only,omitempty"`

	// Details for the device's popup.
	Kind    string   `json:"kind"`
	MAC2    string   `json:"-"`
	Vendor  string   `json:"vendor,omitempty"`
	Model   string   `json:"model,omitempty"`
	AKA     []string `json:"aka,omitempty"`
	Seen    string   `json:"seen"`  // "just now", "3 h ago"
	First   string   `json:"first"` // when it first joined
	OwnerID string   `json:"ownerID,omitempty"`
	CatID   string   `json:"catID,omitempty"`
	Custom  string   `json:"custom,omitempty"` // the name you gave it
	Wake    bool     `json:"wake,omitempty"`
	Router  bool     `json:"router,omitempty"`
	Self    bool     `json:"self,omitempty"`
	Policy  string   `json:"policy,omitempty"` // its category's rule, in words
}

type mapEdge struct {
	Can      bool   `json:"c"`
	Why      string `json:"w,omitempty"`
	Enforced bool   `json:"e,omitempty"`
}

func (s *Server) mapPage(w http.ResponseWriter, r *http.Request, u *user) {
	md, _ := s.buildMap(r)
	s.render(w, r, u, http.StatusOK, "netmap.html", map[string]any{
		"Map": md, "VLANs": md.VLANs, "Gateway": md.Gateway, "Colors": store.ZoneColors,
	})
}

// mapJSONHandler lets the page redraw after a change without reloading.
func (s *Server) mapJSONHandler(w http.ResponseWriter, r *http.Request, u *user) {
	md, _ := s.buildMap(r)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(md)
}

func (s *Server) buildMap(r *http.Request) (mapData, firewall.Visibility) {
	st := s.Store.View()
	gateway := s.cfg.Firewall.Enforce
	vlans := st.Features.VLANs
	vis := firewall.See(st, gateway, s.Self)
	people := map[string]string{}
	if v, err := s.loadDir(r.Context()); err == nil {
		for _, p := range v.people() {
			people[p.ID] = displayName(p)
		}
	}

	md := mapData{VLANs: vlans, Gateway: gateway, Colors: store.ZoneColors, Links: [][2]string{}}
	mainName := "Your network"
	if vlans {
		mainName = "Main network"
	}
	main := mapZone{ID: store.MainZone, Name: mainName, Color: "slate", Main: true}
	if s.LAN.IsValid() {
		main.Subnet = s.LAN.String()
	}
	md.Zones = append(md.Zones, main)
	md.People, md.Categories = []mapOpt{}, []mapOpt{}
	if vlans {
		for _, z := range st.Zones {
			md.Zones = append(md.Zones, mapZone{ID: z.ID, Name: z.Name, Color: z.Color, VLAN: z.VLAN, Subnet: z.Subnet, Isolated: z.Isolated})
		}
		for _, l := range st.ZoneLinks {
			md.Links = append(md.Links, [2]string{l.From, l.To})
		}
	}
	now := time.Now()
	router := s.routerAddr().String()
	for _, d := range vis.Devices {
		dv := d.Device
		x := mapDev{MAC: dv.MAC, Name: dv.Label(), IP: dv.IP, Zone: d.Zone, OnNetwork: d.OnNetwork,
			Online: now.Sub(dv.LastSeen) < 11*time.Minute, Paused: dv.PausedUntil.After(now),
			Owner: orID(people[dv.Owner], dv.Owner), Only: dv.OnlySee,
			Vendor: dv.Vendor, Model: dv.Model, AKA: dv.AlsoKnownAs(), Seen: ago(dv.LastSeen), First: dv.FirstSeen.Local().Format("Jan 2, 2006"),
			OwnerID: dv.Owner, CatID: dv.Category, Custom: dv.Name, Wake: dv.Wake,
			Router: dv.IP == router, Self: s.Self.IsValid() && dv.IP == s.Self.String(), Policy: st.PolicyFor(dv).Label()}
		x.Kind = deviceKind(dv, x.Router, x.Self)
		if x.Router && dv.Name == "" {
			x.Name = "Router"
			if dv.Vendor != "" {
				x.Name = dv.Vendor + " router"
			}
		}
		if x.Self && dv.Name == "" {
			x.Name = "Postern (this machine)"
		}
		if c := st.Category(dv.Category); c != nil {
			x.Category = c.Name
		}
		md.Devices = append(md.Devices, x)
	}
	for id, n := range people {
		md.People = append(md.People, mapOpt{ID: id, Label: n})
	}
	slices.SortFunc(md.People, func(a, b mapOpt) int { return strings.Compare(strings.ToLower(a.Label), strings.ToLower(b.Label)) })
	for _, c := range st.Categories {
		md.Categories = append(md.Categories, mapOpt{ID: c.ID, Label: c.Name + " (" + c.Policy.Label() + ")"})
	}
	for _, g := range kindGroups {
		md.Groups = append(md.Groups, mapOpt{ID: g.ID, Label: g.Label, Icon: g.Icon})
	}
	md.DNS = s.cfg.DNS.On()
	md.Reach = make([][]mapEdge, len(vis.Reach))
	for i, row := range vis.Reach {
		md.Reach[i] = make([]mapEdge, len(row))
		for j, e := range row {
			md.Reach[i][j] = mapEdge{Can: e.Can, Why: e.Why, Enforced: e.Enforced}
		}
	}
	return md, vis
}

// ---- networks ----

func cleanZone(r *http.Request) (store.Zone, string) {
	z := store.Zone{
		Name:     strings.Join(strings.Fields(r.FormValue("name")), " "),
		Color:    r.FormValue("color"),
		Subnet:   strings.TrimSpace(r.FormValue("subnet")),
		Isolated: r.FormValue("isolated") == "1",
	}
	if z.Name == "" || utf8.RuneCountInString(z.Name) > 30 {
		return z, "Give the network a name (up to 30 characters), like IoT or Guests."
	}
	if strings.EqualFold(z.Name, "Main network") {
		return z, "That name is taken by the main network."
	}
	if v := strings.TrimSpace(r.FormValue("vlan")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 4094 {
			return z, "VLAN numbers go from 1 to 4094."
		}
		z.VLAN = n
	}
	if z.Subnet != "" {
		p, err := netip.ParsePrefix(z.Subnet)
		if err != nil || !p.Addr().Is4() || p.Bits() < 8 {
			return z, "Write the address range like 192.168.20.0/24."
		}
		z.Subnet = p.Masked().String()
	}
	if !slices.Contains(store.ZoneColors, z.Color) {
		z.Color = ""
	}
	return z, ""
}

func (s *Server) zoneCreate(w http.ResponseWriter, r *http.Request, u *user) {
	back := "/admin/network/map"
	z, msg := cleanZone(r)
	if msg != "" {
		fail(w, r, back, msg)
		return
	}
	err := s.Store.Update(func(st *store.State) error {
		for _, o := range st.Zones {
			if strings.EqualFold(o.Name, z.Name) {
				return fmt.Errorf("there's already a network called %s", o.Name)
			}
			if z.VLAN > 0 && o.VLAN == z.VLAN {
				return fmt.Errorf("%s already uses VLAN %d", o.Name, z.VLAN)
			}
		}
		z.ID = store.NewID()
		if z.Color == "" {
			z.Color = store.ZoneColors[len(st.Zones)%len(store.ZoneColors)]
		}
		st.Zones = append(st.Zones, z)
		// Sensible start: the main network can reach the new one, not the other way round.
		st.SetZoneLink(store.MainZone, z.ID, true)
		return nil
	})
	if err != nil {
		fail(w, r, back, strings.ToUpper(err.Error()[:1])+err.Error()[1:]+".")
		return
	}
	s.applyDNS()
	done(w, r, back, "Created "+z.Name+". The main network can reach it; it can't reach the main network. Drag devices onto it.")
}

func (s *Server) zoneUpdate(w http.ResponseWriter, r *http.Request, u *user) {
	back := "/admin/network/map"
	z, msg := cleanZone(r)
	if msg != "" {
		fail(w, r, back, msg)
		return
	}
	id := r.PathValue("id")
	err := s.Store.Update(func(st *store.State) error {
		cur := st.Zone(id)
		if cur == nil {
			return fmt.Errorf("that network doesn't exist")
		}
		for _, o := range st.Zones {
			if o.ID != id && z.VLAN > 0 && o.VLAN == z.VLAN {
				return fmt.Errorf("%s already uses VLAN %d", o.Name, z.VLAN)
			}
		}
		if z.Color == "" {
			z.Color = cur.Color
		}
		z.ID = id
		*cur = z
		return nil
	})
	if err != nil {
		fail(w, r, back, strings.ToUpper(err.Error()[:1])+err.Error()[1:]+".")
		return
	}
	done(w, r, back, "Saved "+z.Name+".")
}

func (s *Server) zoneDelete(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	var name string
	s.Store.Update(func(st *store.State) error {
		if z := st.Zone(id); z != nil {
			name = z.Name
		}
		st.Zones = slices.DeleteFunc(st.Zones, func(z store.Zone) bool { return z.ID == id })
		st.ZoneLinks = slices.DeleteFunc(st.ZoneLinks, func(l store.ZoneLink) bool { return l.From == id || l.To == id })
		for i := range st.Devices {
			if st.Devices[i].Zone == id {
				st.Devices[i].Zone = store.MainZone
			}
		}
		return nil
	})
	done(w, r, "/admin/network/map", "Deleted "+name+". Its devices are back on the main network.")
}

// zoneLink allows or stops one network reaching another (or, on the
// diagonal, devices inside a network seeing each other).
func (s *Server) zoneLink(w http.ResponseWriter, r *http.Request, u *user) {
	from, to, allow := r.FormValue("from"), r.FormValue("to"), r.FormValue("allow") == "1"
	mode := r.FormValue("mode") // between two networks: "apart", "out" (from -> to), "in" (to -> from), "both"
	err := s.Store.Update(func(st *store.State) error {
		for _, id := range []string{from, to} {
			if id != store.MainZone && st.Zone(id) == nil {
				return fmt.Errorf("unknown network")
			}
		}
		if mode != "" {
			if from == to {
				return fmt.Errorf("pick two different networks")
			}
			switch mode {
			case "apart", "out", "in", "both":
			default:
				return fmt.Errorf("unknown choice")
			}
			st.SetZoneLink(from, to, mode == "out" || mode == "both")
			st.SetZoneLink(to, from, mode == "in" || mode == "both")
			return nil
		}
		if from == to {
			if z := st.Zone(from); z != nil {
				z.Isolated = !allow
				return nil
			}
			return fmt.Errorf("the main network's devices always see each other")
		}
		st.SetZoneLink(from, to, allow)
		return nil
	})
	if err != nil {
		mapReply(w, r, false, err.Error())
		return
	}
	st := s.Store.View()
	a, b := st.ZoneName(from), st.ZoneName(to)
	if mode != "" {
		mapReply(w, r, true, map[string]string{
			"apart": a + " and " + b + " are kept apart now.",
			"out":   a + " devices can reach " + b + " devices now, not the other way round.",
			"in":    b + " devices can reach " + a + " devices now, not the other way round.",
			"both":  a + " and " + b + " devices can reach each other now.",
		}[mode])
		return
	}
	msg := st.ZoneName(from) + " can't reach " + st.ZoneName(to) + " now."
	if from == to {
		msg = map[bool]string{true: "Devices on " + st.ZoneName(from) + " can see each other.", false: st.ZoneName(from) + " keeps its devices apart now."}[allow]
	} else if allow {
		msg = st.ZoneName(from) + " can reach " + st.ZoneName(to) + " now."
	}
	mapReply(w, r, true, msg)
}

// mapReply answers drag-and-drop requests with JSON, and forms with a redirect.
func mapReply(w http.ResponseWriter, r *http.Request, ok bool, msg string) {
	if r.Header.Get("Accept") == "application/json" {
		w.Header().Set("Content-Type", "application/json")
		if ok {
			setFlash(w, "ok", msg)
			fmt.Fprintf(w, `{"ok":true}`)
		} else {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"ok":false}`)
		}
		return
	}
	back := r.FormValue("back")
	if !strings.HasPrefix(back, "/admin/network/map") {
		back = "/admin/network/map"
	}
	if ok {
		done(w, r, back, msg)
	} else {
		fail(w, r, back, msg)
	}
}

func (s *Server) deviceMove(w http.ResponseWriter, r *http.Request, u *user) {
	mac, zone := strings.ToLower(r.FormValue("mac")), r.FormValue("zone")
	var label, zname string
	err := s.Store.Update(func(st *store.State) error {
		d := st.Device(mac)
		if d == nil {
			return fmt.Errorf("that device is gone")
		}
		if zone != store.MainZone && st.Zone(zone) == nil {
			return fmt.Errorf("that network doesn't exist")
		}
		d.Zone, label, zname = zone, d.Label(), st.ZoneName(zone)
		return nil
	})
	if err != nil {
		mapReply(w, r, false, err.Error())
		return
	}
	s.applyDNS()
	msg := "Moved " + label + " to " + zname + "."
	v := s.Store.View()
	if d := v.Device(mac); d != nil && !v.OnItsNetwork(*d) {
		z := v.Zone(zone)
		msg += fmt.Sprintf(" It's still at %s, outside %s: connect it to that network's Wi-Fi or switch port", d.IP, z.Subnet)
		if z.VLAN > 0 {
			msg += fmt.Sprintf(" (VLAN %d)", z.VLAN)
		}
		msg += "."
	}
	mapReply(w, r, true, msg)
}

func (s *Server) deviceOnlySee(w http.ResponseWriter, r *http.Request, u *user) {
	mac := strings.ToLower(r.PathValue("mac"))
	back := "/admin/network/map?device=" + mac
	r.ParseForm()
	var only []string
	if r.FormValue("mode") == "some" {
		for _, m := range r.Form["see"] {
			if m = strings.ToLower(m); m != mac && !slices.Contains(only, m) {
				only = append(only, m)
			}
		}
		if len(only) == 0 {
			fail(w, r, back, "Tick at least one device, or choose \"Whatever its network allows\".")
			return
		}
	}
	var label string
	err := s.Store.Update(func(st *store.State) error {
		d := st.Device(mac)
		if d == nil {
			return fmt.Errorf("gone")
		}
		for _, m := range only {
			if st.Device(m) == nil {
				return fmt.Errorf("unknown device")
			}
		}
		d.OnlySee, label = only, d.Label()
		return nil
	})
	if err != nil {
		fail(w, r, back, "That device is gone.")
		return
	}
	if len(only) == 0 {
		done(w, r, back, label+" can see whatever its network allows.")
		return
	}
	done(w, r, back, fmt.Sprintf("%s can only see the %d device(s) you chose.", label, len(only)))
}

// mapDeviceAction is every change made from a device's popup on the map.
// It answers with JSON so the map can redraw without leaving the page.
func (s *Server) mapDeviceAction(w http.ResponseWriter, r *http.Request, u *user) {
	mac := strings.ToLower(r.FormValue("mac"))
	action := r.FormValue("action")
	reply := func(ok bool, msg string) {
		w.Header().Set("Content-Type", "application/json")
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
		}
		json.NewEncoder(w).Encode(map[string]any{"ok": ok, "msg": msg})
		s.audit.add(auditEntry{User: u.ID, IP: clientIP(r), Area: "network", Action: "Changed a device on the map", Target: mac, Detail: msg, OK: ok})
	}
	st := s.Store.View()
	d := st.Device(mac)
	if d == nil {
		reply(false, "That device is gone.")
		return
	}
	label := d.Label()
	var msg string
	var err error
	switch action {
	case "save":
		name := strings.Join(strings.Fields(r.FormValue("name")), " ")
		owner, cat := r.FormValue("owner"), r.FormValue("category")
		if utf8.RuneCountInString(name) > 40 {
			reply(false, "Names can be at most 40 characters.")
			return
		}
		if owner != "" && (!validUID(owner) || isService(owner)) {
			reply(false, "Pick a person as the owner.")
			return
		}
		err = s.Store.Update(func(st *store.State) error {
			p := st.Device(mac)
			if cat != "" && st.Category(cat) == nil {
				cat = ""
			}
			p.Name, p.Owner, p.Category, p.Allowed = name, owner, cat, true
			label = p.Label()
			return nil
		})
		msg = "Saved " + label + "."
		s.applyDNS()
	case "pause", "resume":
		until := time.Time{}
		if action == "pause" {
			until, _ = pauseUntil(r.FormValue("for"), time.Now())
			if until.IsZero() {
				until = time.Now().Add(time.Hour)
			}
		}
		err = s.Store.Update(func(st *store.State) error { st.Device(mac).PausedUntil = until; return nil })
		s.applyDNS()
		msg = label + "'s internet is back on."
		if action == "pause" {
			msg = label + "'s internet is paused"
			if !until.Equal(store.Forever) {
				msg += " until " + until.Local().Format("15:04")
			}
			msg += "."
		}
	case "wake":
		if err = s.wake(mac); err == nil {
			msg = "Sent a wake-up to " + label + ". It usually takes 10–60 seconds."
		}
	case "wakebutton":
		on := r.FormValue("on") == "1"
		err = s.Store.Update(func(st *store.State) error { st.Device(mac).Wake = on; return nil })
		msg = map[bool]string{true: label + " has a Wake button on your home page now.", false: "Removed the Wake button from your home page."}[on]
	case "forget":
		err = s.Store.Update(func(st *store.State) error {
			st.Devices = slices.DeleteFunc(st.Devices, func(x store.Device) bool { return x.MAC == mac })
			return nil
		})
		msg = "Forgot " + label + ". If it's still on the network, it comes back on the next scan."
	case "onlysee":
		r.ParseForm()
		var only []string
		if r.FormValue("mode") == "some" {
			for _, m := range r.Form["see"] {
				if m = strings.ToLower(m); m != mac && st.Device(m) != nil && !slices.Contains(only, m) {
					only = append(only, m)
				}
			}
			if len(only) == 0 {
				reply(false, "Tick at least one device, or choose \"Whatever its network allows\".")
				return
			}
		}
		err = s.Store.Update(func(st *store.State) error { st.Device(mac).OnlySee = only; return nil })
		msg = label + " can see whatever its network allows."
		if len(only) > 0 {
			msg = fmt.Sprintf("%s can only see the %d device(s) you chose.", label, len(only))
		}
	default:
		reply(false, "Unknown change.")
		return
	}
	if err != nil {
		reply(false, "That didn't work: "+err.Error())
		return
	}
	reply(true, msg)
}
