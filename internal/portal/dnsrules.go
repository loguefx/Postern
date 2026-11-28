package portal

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"postern/internal/dns"
	"postern/internal/notify"
	"postern/internal/store"
)

// compiledLists caches the combined block list (it can be a million names),
// rebuilt only when the subscriptions change.
type compiledLists struct {
	mu  sync.Mutex
	key string
	m   map[string]dns.ListHit
}

func (s *Server) listMap(subs []dns.List) map[string]dns.ListHit {
	var key strings.Builder
	for _, l := range subs {
		if l.Enabled {
			fmt.Fprintf(&key, "%s@%d;", l.ID, l.Updated.Unix())
		}
	}
	s.lists.mu.Lock()
	defer s.lists.mu.Unlock()
	if s.lists.m != nil && s.lists.key == key.String() {
		return s.lists.m
	}
	m := map[string]dns.ListHit{}
	if s.DNSLists != nil {
		for _, l := range subs {
			if !l.Enabled {
				s.DNSLists.Forget(l.ID)
				continue
			}
			hit := dns.ListHit{Name: l.Name, Kind: l.Kind}
			for _, d := range s.DNSLists.Domains(l.ID) {
				if _, dup := m[d]; !dup {
					m[d] = hit
				}
			}
		}
	}
	s.lists.key, s.lists.m = key.String(), m
	return m
}

var slugRe = regexp.MustCompile(`[^a-z0-9-]+`)

// slug turns "Living-room TV" into "living-room-tv".
func slug(name string) string {
	return strings.Trim(slugRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-"), "-")
}

// applyDNS gives the DNS server the current rules: lists, local names,
// and each device's pause, bedtime and category blocks.
func (s *Server) applyDNS() {
	if s.DNS == nil {
		return
	}
	st := s.Store.View()
	now := time.Now()
	r := dns.Rules{
		Upstreams: st.DNS.Upstreams, Blocked: st.DNS.Blocked, Allowed: st.DNS.Allowed,
		Lists: s.listMap(st.DNS.ListSubs()), Suffix: st.DNS.HomeSuffix(),
		Local: map[string][]netip.Addr{}, Reverse: map[netip.Addr]string{}, Clients: map[string]*dns.ClientRule{},
	}
	suffix := "." + r.Suffix
	addName := func(name string, a netip.Addr, reverse bool) {
		n := slug(name)
		if n == "" || !a.IsValid() {
			return
		}
		full := n + suffix
		if !slices.Contains(r.Local[full], a) {
			r.Local[full] = append(r.Local[full], a)
		}
		if _, taken := r.Reverse[a]; reverse && !taken {
			r.Reverse[a] = full
		}
	}
	for _, rec := range st.DNS.Records {
		if a, err := netip.ParseAddr(rec.IP); err == nil {
			addName(rec.Name, a, true)
		}
	}
	if !st.DNS.NoAutoNames {
		if s.Self.IsValid() {
			addName("postern", s.Self, true)
		}
		for _, a := range st.Apps {
			if u, err := url.Parse(a.URL); err == nil {
				if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
					addName(a.Name, ip, false)
				}
			}
		}
		for _, d := range st.Devices {
			if ip, err := netip.ParseAddr(d.IP); err == nil && (d.Name != "" || d.Hostname != "") {
				label := d.Name
				if label == "" {
					label, _, _ = strings.Cut(d.Hostname, ".")
				}
				addName(label, ip, true)
			}
		}
	}
	for _, d := range st.Devices {
		user := d.Owner
		if user == "" && s.Identities != nil {
			user, _, _ = s.Identities.Lookup(d.IP)
		}
		rule := &dns.ClientRule{BlockAll: st.Restriction(d, user, now)}
		if c := st.Category(d.Category); c != nil && len(c.Rules.Block) > 0 {
			rule.Blocked = map[string]string{}
			for _, b := range c.Rules.Block {
				if doms, name := dns.GroupDomains(b); doms != nil {
					for _, x := range doms {
						rule.Blocked[x] = c.Name + ": " + strings.ToLower(name)
					}
				} else if x, ok := dns.NormalizeDomain(b); ok {
					rule.Blocked[x] = c.Name + ": blocked site"
				}
			}
		}
		if rule.BlockAll != "" || rule.Blocked != nil {
			r.Clients[d.IP] = rule
		}
	}
	s.DNS.Apply(r)
}

// RunDNSRules keeps time-based rules (pauses, bedtimes) current and block lists fresh.
func (s *Server) RunDNSRules(ctx context.Context) {
	lastLists := time.Time{}
	for {
		if time.Since(lastLists) > 24*time.Hour {
			s.updateLists(ctx, false)
			lastLists = time.Now()
		}
		s.applyDNS()
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

// updateLists downloads enabled lists that are a day old (or all, with force).
func (s *Server) updateLists(ctx context.Context, force bool) {
	if s.DNSLists == nil {
		return
	}
	for _, l := range s.Store.View().DNS.ListSubs() {
		if !l.Enabled || (!force && time.Since(l.Updated) < 23*time.Hour) {
			continue
		}
		s.updateList(ctx, l.ID)
	}
}

func (s *Server) updateList(ctx context.Context, id string) error {
	var sub *dns.List
	for _, l := range s.Store.View().DNS.ListSubs() {
		if l.ID == id {
			l := l
			sub = &l
		}
	}
	if sub == nil {
		return fmt.Errorf("no such list")
	}
	c, cancel := context.WithTimeout(ctx, 3*time.Minute)
	n, err := s.DNSLists.Update(c, sub.ID, sub.URL)
	cancel()
	s.Store.Update(func(st *store.State) error {
		st.DNS.Lists = st.DNS.ListSubs()
		for i := range st.DNS.Lists {
			if st.DNS.Lists[i].ID == id {
				if err != nil {
					st.DNS.Lists[i].Err = err.Error()
				} else {
					st.DNS.Lists[i].Count, st.DNS.Lists[i].Updated, st.DNS.Lists[i].Err = n, time.Now(), ""
				}
			}
		}
		return nil
	})
	if err != nil {
		log.Printf("dns: list %s: %v", id, err)
	}
	return err
}

// ---- alerts ----

type alertLimiter struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (a *alertLimiter) allow(key string, every time.Duration) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.last == nil {
		a.last = map[string]time.Time{}
	}
	if time.Since(a.last[key]) < every {
		return false
	}
	a.last[key] = time.Now()
	return true
}

// DNSQuery sees every lookup; it raises an alert when a device asks for a known malware site.
func (s *Server) DNSQuery(q dns.Query) {
	if q.BlockKind != "threats" || !s.alerts.allow(q.Client+"|"+dns.Site(q.Name), time.Hour) {
		return
	}
	who := q.Client
	for _, d := range s.Store.View().Devices {
		if d.IP == q.Client {
			who = d.Label()
		}
	}
	s.notify(notify.Message{Kind: "blocked_threat", Tags: "warning", Title: "Blocked a dangerous site for " + who,
		Body: fmt.Sprintf("%s tried to reach %s, which %s lists as malware or phishing. Postern blocked it.", who, q.Name, q.BlockedBy),
		URL:  s.link("/admin/traffic/device/" + q.Client)})
}

// NewDevice is called when the network scan finds a device for the first time.
func (s *Server) NewDevice(d store.Device) {
	s.notify(notify.Message{Kind: "new_device", Tags: "new", Title: "New device on your network: " + d.Label(),
		Body: fmt.Sprintf("%s (%s) joined. Give it a name and a category in Postern.", d.Label(), d.IP),
		URL:  s.link("/admin/devices/" + d.MAC)})
}

// ---- pause ----

func pauseUntil(choice string, now time.Time) (time.Time, string) {
	switch choice {
	case "30":
		return now.Add(30 * time.Minute), "for 30 minutes"
	case "60":
		return now.Add(time.Hour), "for an hour"
	case "120":
		return now.Add(2 * time.Hour), "for 2 hours"
	case "morning":
		t := time.Date(now.Year(), now.Month(), now.Day(), 7, 0, 0, 0, now.Location())
		if !t.After(now) {
			t = t.AddDate(0, 0, 1)
		}
		return t, "until 7:00"
	case "forever":
		return store.Forever, "until you turn it back on"
	}
	return time.Time{}, ""
}

func (s *Server) devicePause(w http.ResponseWriter, r *http.Request, u *user) {
	mac := r.PathValue("mac")
	back := r.FormValue("back")
	if !strings.HasPrefix(back, "/admin/") {
		back = "/admin/network"
	}
	until, words := pauseUntil(r.FormValue("for"), time.Now())
	var label string
	err := s.Store.Update(func(st *store.State) error {
		d := st.Device(mac)
		if d == nil {
			return fmt.Errorf("no such device")
		}
		d.PausedUntil, label = until, d.Label()
		return nil
	})
	if err != nil {
		fail(w, r, back, "That device is gone.")
		return
	}
	s.applyDNS()
	if until.IsZero() {
		done(w, r, back, label+" can use the internet again.")
		return
	}
	done(w, r, back, "Paused the internet on "+label+" "+words+".")
}

func (s *Server) personPause(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	back := "/admin/people/" + id
	if !validUID(id) {
		http.NotFound(w, r)
		return
	}
	until, words := pauseUntil(r.FormValue("for"), time.Now())
	s.Store.Update(func(st *store.State) error {
		if st.PausedPeople == nil {
			st.PausedPeople = map[string]time.Time{}
		}
		if until.IsZero() {
			delete(st.PausedPeople, id)
		} else {
			st.PausedPeople[id] = until
		}
		return nil
	})
	s.applyDNS()
	if until.IsZero() {
		done(w, r, back, "Internet is back on for "+id+"'s devices.")
		return
	}
	done(w, r, back, "Paused the internet on all of "+id+"'s devices "+words+".")
}

// ---- category rules ----

func (s *Server) categoryRulesPage(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	c := st.Category(r.PathValue("id"))
	if c == nil {
		s.message(w, r, u, http.StatusNotFound, "Not found", "That category doesn't exist.")
		return
	}
	var custom []string
	groups := map[string]bool{}
	for _, b := range c.Rules.Block {
		if d, _ := dns.GroupDomains(b); d != nil {
			groups[b] = true
		} else {
			custom = append(custom, b)
		}
	}
	bed := c.Rules.Bedtime
	if bed == nil {
		bed = &store.Schedule{From: "21:00", To: "07:00"}
	}
	days := map[int]bool{}
	for _, d := range bed.Days {
		days[d] = true
	}
	var devices []store.Device
	for _, d := range st.Devices {
		if d.Category == c.ID {
			devices = append(devices, d)
		}
	}
	s.render(w, r, u, http.StatusOK, "category.html", map[string]any{
		"C": c, "Groups": dns.SiteGroups, "On": groups, "Custom": strings.Join(custom, "\n"),
		"Bed": bed, "HasBed": c.Rules.Bedtime != nil, "Days": days, "DayNames": []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"},
		"Devices": devices, "Active": c.Rules.Bedtime.Active(time.Now()),
	})
}

func (s *Server) categoryRulesSave(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	back := "/admin/categories/" + id + "/rules"
	r.ParseForm()
	var block []string
	for _, g := range r.Form["group"] {
		if d, _ := dns.GroupDomains(g); d != nil {
			block = append(block, g)
		}
	}
	for _, line := range strings.Fields(strings.ReplaceAll(r.FormValue("custom"), ",", " ")) {
		if d, ok := dns.NormalizeDomain(line); ok && !slices.Contains(block, d) {
			block = append(block, d)
		}
	}
	var bed *store.Schedule
	if r.FormValue("bedtime") == "1" {
		bed = &store.Schedule{From: r.FormValue("from"), To: r.FormValue("to")}
		for _, d := range r.Form["day"] {
			if n, err := strconv.Atoi(d); err == nil && n >= 0 && n < 7 {
				bed.Days = append(bed.Days, n)
			}
		}
		if len(bed.Days) == 7 {
			bed.Days = nil
		}
		if !bed.Valid() {
			fail(w, r, back, "Bedtime needs a start and an end time, like 21:00 to 07:00.")
			return
		}
	}
	var name string
	err := s.Store.Update(func(st *store.State) error {
		c := st.Category(id)
		if c == nil {
			return fmt.Errorf("no such category")
		}
		c.Rules = store.CategoryRules{Block: block, Bedtime: bed}
		name = c.Name
		return nil
	})
	if err != nil {
		fail(w, r, "/admin/network", "That category doesn't exist.")
		return
	}
	s.applyDNS()
	done(w, r, back, "Saved the rules for "+name+".")
}
