package portal

import (
	"context"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"postern/internal/firewall"
	"postern/internal/store"
)

type deviceRow struct {
	Device      store.Device
	Category    string
	Policy      store.Policy
	Owner       string // display name
	SignedIn    string // person signed in to Postern from it recently
	SignedInAt  time.Time
	Restricted  string // "Paused", "Bedtime (Kids)"
	PausedUntil time.Time
}

type categoryRow struct {
	Category store.Category
	Count    int
}

func (s *Server) networkPage(w http.ResponseWriter, r *http.Request, u *user) {
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	names := map[string]string{}
	for _, p := range v.people() {
		names[p.ID] = displayName(p)
	}
	st := s.Store.View()
	counts := map[string]int{}
	var rows []deviceRow
	for _, d := range st.Devices {
		row := deviceRow{Device: d, Policy: st.PolicyFor(d), Owner: names[d.Owner]}
		if c := st.Category(d.Category); c != nil {
			row.Category = c.Name
		}
		if who, at, ok := s.Identities.Lookup(d.IP); ok {
			row.SignedIn, row.SignedInAt = orID(names[who], who), at
		}
		user := d.Owner
		if user == "" {
			user, _, _ = s.Identities.Lookup(d.IP)
		}
		row.Restricted = st.Restriction(d, user, time.Now())
		row.PausedUntil = d.PausedUntil
		counts[d.Category]++
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i].Device, rows[j].Device
		if (a.Category == "") != (b.Category == "") {
			return a.Category == "" // uncategorized first: they need attention
		}
		return ipLess(a.IP, b.IP)
	})
	var cats []categoryRow
	for _, c := range st.Categories {
		cats = append(cats, categoryRow{c, counts[c.ID]})
	}
	unknown := st.UnknownPolicy
	if unknown == "" {
		unknown = store.PolicyFull
	}
	s.render(w, r, u, http.StatusOK, "network.html", map[string]any{
		"Devices": rows, "Categories": cats, "Policies": store.Policies, "Unknown": unknown,
		"Uncategorized": counts[""], "LAN": s.LAN.String(), "Self": s.Self.String(),
		"Scanning": s.cfg.Firewall.ScanEnabled(),
	})
}

func ipLess(a, b string) bool {
	x, e1 := netip.ParseAddr(a)
	y, e2 := netip.ParseAddr(b)
	if e1 != nil || e2 != nil {
		return a < b
	}
	return x.Less(y)
}

func (s *Server) unknownPolicy(w http.ResponseWriter, r *http.Request, u *user) {
	p := store.Policy(r.FormValue("policy"))
	if !p.Valid() {
		fail(w, r, "/admin/network", "Pick a rule.")
		return
	}
	_ = s.Store.Update(func(st *store.State) error { st.UnknownPolicy = p; return nil })
	done(w, r, "/admin/network", "Devices without a category: "+p.Label()+".")
}

func cleanCategory(name string, p store.Policy) (string, string) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" || utf8.RuneCountInString(name) > 30 {
		return "", "Give the category a name (up to 30 characters)."
	}
	if !p.Valid() {
		return "", "Pick what devices in it may do."
	}
	return name, ""
}

func (s *Server) categoryCreate(w http.ResponseWriter, r *http.Request, u *user) {
	p := store.Policy(r.FormValue("policy"))
	name, msg := cleanCategory(r.FormValue("name"), p)
	if msg != "" {
		fail(w, r, "/admin/network", msg)
		return
	}
	_ = s.Store.Update(func(st *store.State) error {
		st.Categories = append(st.Categories, store.Category{ID: store.NewID(), Name: name, Policy: p})
		return nil
	})
	done(w, r, "/admin/network", "Created "+name+".")
}

func (s *Server) categoryUpdate(w http.ResponseWriter, r *http.Request, u *user) {
	p := store.Policy(r.FormValue("policy"))
	name, msg := cleanCategory(r.FormValue("name"), p)
	if msg != "" {
		fail(w, r, "/admin/network", msg)
		return
	}
	id := r.PathValue("id")
	_ = s.Store.Update(func(st *store.State) error {
		if c := st.Category(id); c != nil {
			c.Name, c.Policy = name, p
		}
		return nil
	})
	done(w, r, "/admin/network", "Saved "+name+".")
}

func (s *Server) categoryDelete(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	_ = s.Store.Update(func(st *store.State) error {
		st.Categories = slices.DeleteFunc(st.Categories, func(c store.Category) bool { return c.ID == id })
		for i := range st.Devices {
			if st.Devices[i].Category == id {
				st.Devices[i].Category = ""
			}
		}
		return nil
	})
	done(w, r, "/admin/network", "Category deleted. Its devices are uncategorized now.")
}

func (s *Server) deviceFrom(w http.ResponseWriter, r *http.Request, u *user) (store.Device, bool) {
	st := s.Store.View()
	if d := st.Device(strings.ToLower(r.PathValue("mac"))); d != nil {
		return *d, true
	}
	s.message(w, r, u, http.StatusNotFound, "Not found", "Postern hasn't seen that device.")
	return store.Device{}, false
}

func (s *Server) devicePage(w http.ResponseWriter, r *http.Request, u *user) {
	d, ok := s.deviceFrom(w, r, u)
	if !ok {
		return
	}
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	type person struct{ ID, Name string }
	var people []person
	for _, p := range v.people() {
		people = append(people, person{p.ID, displayName(p)})
	}
	// What can this device reach, and why?
	var access *firewall.DeviceAccess
	plan := s.plan(r.Context(), v)
	for i := range plan.Access {
		if plan.Access[i].Device.MAC == d.MAC {
			access = &plan.Access[i]
		}
	}
	st := s.Store.View()
	s.render(w, r, u, http.StatusOK, "device.html", map[string]any{
		"Device": d, "Categories": st.Categories, "People": people, "Access": access,
		"Policy": st.PolicyFor(d), "PausedNow": d.PausedUntil.After(time.Now()), "PausedForever": d.PausedUntil.Equal(store.Forever),
	})
}

func (s *Server) deviceUpdate(w http.ResponseWriter, r *http.Request, u *user) {
	d, ok := s.deviceFrom(w, r, u)
	if !ok {
		return
	}
	back := "/admin/devices/" + d.MAC
	name := strings.Join(strings.Fields(r.FormValue("name")), " ")
	cat, owner := r.FormValue("category"), r.FormValue("owner")
	if utf8.RuneCountInString(name) > 40 {
		fail(w, r, back, "Names can be at most 40 characters.")
		return
	}
	if owner != "" && (!validUID(owner) || isService(owner)) {
		fail(w, r, back, "Pick a person as the owner.")
		return
	}
	err := s.Store.Update(func(st *store.State) error {
		if cat != "" && st.Category(cat) == nil {
			cat = ""
		}
		if p := st.Device(d.MAC); p != nil {
			p.Name, p.Category, p.Owner = name, cat, owner
		}
		return nil
	})
	if err != nil {
		fail(w, r, back, "Couldn't save.")
		return
	}
	done(w, r, back, "Saved.")
}

func (s *Server) deviceForget(w http.ResponseWriter, r *http.Request, u *user) {
	d, ok := s.deviceFrom(w, r, u)
	if !ok {
		return
	}
	_ = s.Store.Update(func(st *store.State) error {
		st.Devices = slices.DeleteFunc(st.Devices, func(x store.Device) bool { return x.MAC == d.MAC })
		return nil
	})
	done(w, r, "/admin/network", "Forgot "+d.Label()+". If it's still on the network it will reappear as new.")
}

// ---- firewall ----

func (s *Server) plan(ctx context.Context, v *dirView) firewall.Plan {
	return firewall.Compile(ctx, firewall.Input{
		LAN: s.LAN, Self: s.Self, State: s.Store.View(),
		GroupNames: v.names(), Members: v.members(), AdminGroup: v.Admins,
		Identity: s.Identities.Lookup, Now: time.Now(),
	})
}

func (s *Server) firewallPage(w http.ResponseWriter, r *http.Request, u *user) {
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	p := s.plan(r.Context(), v)
	s.fwMu.Lock()
	last := s.lastApply
	s.fwMu.Unlock()
	s.render(w, r, u, http.StatusOK, "firewall.html", map[string]any{
		"Plan": p, "Enforce": s.cfg.Firewall.Enforce, "Last": last, "Groups": groupRules(p.Rules),
		"Mode": s.Store.View().Setup.Mode,
	})
}

// ruleGroup is a set of firewall rules that come from one place in Postern.
type ruleGroup struct {
	ID, Title, Blurb, Link, LinkText string
	Rules                            []firewall.Rule
}

// groupRules sorts the rules by where they're set, so each group can say
// what it does and link to the page that changes it.
func groupRules(rules []firewall.Rule) []ruleGroup {
	groups := []ruleGroup{
		{ID: "basics", Title: "Always on", Blurb: "Safety rules every gateway needs."},
		{ID: "devices", Title: "Paused and restricted devices", Blurb: "From device categories, pauses and bedtimes.", Link: "/admin/network", LinkText: "Devices"},
		{ID: "limits", Title: "Devices limited to chosen devices", Blurb: "From \"Limit what it can see\" on a device.", Link: "/admin/network/map", LinkText: "Network map"},
		{ID: "networks", Title: "Between networks (VLANs)", Blurb: "Which networks can reach which.", Link: "/admin/network/map", LinkText: "Network map"},
		{ID: "apps", Title: "Who can use each app", Blurb: "Only devices of people allowed to use an app can reach it.", Link: "/admin/apps", LinkText: "Apps"},
	}
	idx := map[string]int{}
	for i, g := range groups {
		idx[g.ID] = i
	}
	for _, r := range rules {
		kind := "basics"
		switch {
		case strings.Contains(r.Nft, "dport"):
			kind = "apps"
		case strings.Contains(r.Nft, ": chosen devices") || strings.Contains(r.Nft, ": nothing else at home"):
			kind = "limits"
		case strings.Contains(r.Nft, "@zone_"):
			kind = "networks"
		case strings.Contains(r.Nft, "Paused or bedtime") || strings.Contains(r.Nft, "Blocked devices") ||
			strings.Contains(r.Nft, "Internet-only") || strings.Contains(r.Nft, "Home-network-only"):
			kind = "devices"
		}
		groups[idx[kind]].Rules = append(groups[idx[kind]].Rules, r)
	}
	return groups
}

// RunEnforcer applies the compiled rules whenever they change (gateway mode only).
func (s *Server) RunEnforcer(ctx context.Context) {
	if !s.cfg.Firewall.Enforce {
		return
	}
	log.Printf("firewall: enforcing (gateway mode)")
	for {
		if v, err := s.loadDir(ctx); err != nil {
			log.Printf("firewall: directory: %v", err)
		} else {
			p := s.plan(ctx, v)
			s.fwMu.Lock()
			changed := p.Ruleset != s.lastApply.Ruleset || s.lastApply.Err != ""
			s.fwMu.Unlock()
			if changed {
				res := applyResult{At: time.Now(), Ruleset: p.Ruleset}
				if err := firewall.Apply(ctx, p.Ruleset); err != nil {
					res.Err = err.Error()
					log.Printf("firewall: apply failed: %v", err)
				} else {
					log.Printf("firewall: applied %d rules", len(p.Rules))
				}
				s.fwMu.Lock()
				s.lastApply = res
				s.fwMu.Unlock()
			}
			if s.Usage != nil {
				if c, err := firewall.Counters(ctx); err == nil {
					s.Usage.Add(time.Now(), c)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}
