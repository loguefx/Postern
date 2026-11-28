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

	"postern/internal/dns"
	"postern/internal/firewall"
	"postern/internal/store"
)

func init() {
	funcs["hasPrefix"] = strings.HasPrefix
	funcs["pct"] = func(a, b int) string {
		if b == 0 {
			return "0%"
		}
		p := float64(a) * 100 / float64(b)
		if p > 0 && p < 1 {
			return "<1%"
		}
		return fmt.Sprintf("%.0f%%", p)
	}
	funcs["num"] = func(n int) string {
		s := strconv.Itoa(n)
		for i := len(s) - 3; i > 0; i -= 3 {
			s = s[:i] + "," + s[i:]
		}
		return s
	}
	funcs["contains"] = slices.Contains[[]string]
	funcs["barw"] = func(n, max int) float64 {
		if max <= 0 {
			return 0
		}
		return float64(n) * 100 / float64(max)
	}
	funcs["int"] = func(n uint64) int { return int(n) }
	funcs["clock"] = func(t time.Time) string { return t.Local().Format("15:04:05") }
}

func (s *Server) trafficRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/traffic", s.admin(s.trafficPage))
	mux.HandleFunc("GET /admin/traffic/device/{ip}", s.admin(s.trafficDevice))
	mux.HandleFunc("GET /admin/traffic/live", s.admin(s.trafficLive))
	mux.HandleFunc("GET /admin/traffic/live.json", s.admin(s.trafficLiveJSON))
	mux.HandleFunc("GET /admin/traffic/setup", s.admin(s.trafficSetup))
	mux.HandleFunc("POST /admin/traffic/block", s.admin(s.trafficBlock))
	mux.HandleFunc("POST /admin/traffic/unblock", s.admin(s.trafficUnblock))
	mux.HandleFunc("POST /admin/traffic/upstreams", s.admin(s.trafficUpstreams))
}

// who is a device as people know it: its name, and whose it is.
type who struct {
	IP, Label, Owner, MAC string
	Known                 bool
}

// deviceNames maps IP addresses to the names given on the Network page.
func (s *Server) deviceNames(r *http.Request) func(ip string) who {
	st := s.Store.View()
	byIP := map[string]store.Device{}
	for _, d := range st.Devices {
		byIP[d.IP] = d
	}
	people := map[string]string{}
	if v, err := s.loadDir(r.Context()); err == nil {
		for _, p := range v.people() {
			people[p.ID] = displayName(p)
		}
	}
	return func(ip string) who {
		w := who{IP: ip, Label: ip}
		if d, ok := byIP[ip]; ok {
			w.Label, w.MAC, w.Known = d.Label(), d.MAC, true
			w.Owner = orID(people[d.Owner], d.Owner)
		}
		if a, err := netip.ParseAddr(ip); err == nil {
			switch {
			case a.IsLoopback():
				w.Label, w.Known = "Postern itself", true
			case a == s.Self:
				w.Label, w.Known = "This Postern machine", true
			}
		}
		if w.Owner == "" {
			if id, _, ok := s.Identities.Lookup(ip); ok {
				w.Owner = orID(people[id], id) + " (signed in)"
			}
		}
		return w
	}
}

func periodDays(r *http.Request) int {
	switch r.URL.Query().Get("days") {
	case "7":
		return 7
	case "30":
		return 30
	}
	return 1
}

// bar is one column of the lookups chart, as percentages of the tallest.
type bar struct {
	dns.Bucket
	Allowed    int
	AllowedPct float64
	BlockedPct float64
	Tip        string
	ShowLabel  bool
	IsNow      bool
}

func chartBars(series []dns.Bucket, days int) ([]bar, int) {
	max := 0
	for _, b := range series {
		if b.Total > max {
			max = b.Total
		}
	}
	now := time.Now()
	var out []bar
	for i, b := range series {
		x := bar{Bucket: b, Allowed: b.Total - b.Blocked}
		if max > 0 {
			x.AllowedPct = float64(x.Allowed) * 100 / float64(max)
			x.BlockedPct = float64(b.Blocked) * 100 / float64(max)
		}
		when := b.Label
		if days == 1 {
			when = b.Start.Format("15:04") + "–" + b.Start.Add(time.Hour).Format("15:04")
			x.ShowLabel = i%3 == 0
			x.IsNow = now.Hour() == i
		} else {
			x.ShowLabel = days <= 7 || i%5 == 0 || i == len(series)-1
			x.IsNow = i == len(series)-1
		}
		x.Tip = fmt.Sprintf("%s: %d lookups, %d blocked", when, b.Total, b.Blocked)
		out = append(out, x)
	}
	return out, max
}

type clientRow struct {
	dns.ClientTotal
	Who  who
	Data *dataUsed
}

type dataUsed struct{ Up, Down string }

func (s *Server) trafficPage(w http.ResponseWriter, r *http.Request, u *user) {
	days := periodDays(r)
	sum := s.DNSActivity.Summarize(time.Now(), days, "")
	names := s.deviceNames(r)
	var clients []clientRow
	var usage map[string]firewall.Bytes
	if s.Usage != nil && s.cfg.Firewall.Enforce {
		usage = s.Usage.Totals(time.Now(), days)
	}
	var total firewall.Bytes
	for _, c := range sum.Clients {
		row := clientRow{ClientTotal: c, Who: names(c.IP)}
		if b, ok := usage[c.IP]; ok {
			row.Data = &dataUsed{firewall.HumanBytes(b.Up), firewall.HumanBytes(b.Down)}
		}
		clients = append(clients, row)
	}
	for _, b := range usage {
		total.Up += b.Up
		total.Down += b.Down
	}
	st0 := s.Store.View()
	listsOn, listSites := 0, 0
	for _, l := range st0.DNS.ListSubs() {
		if l.Enabled {
			listsOn++
			listSites += l.Count
		}
	}
	encrypted := false
	if s.DNS != nil {
		ups := s.DNS.Upstreams()
		encrypted = len(ups) > 0
		for _, u := range ups {
			encrypted = encrypted && u.Encrypted()
		}
	}
	bars, max := chartBars(sum.Series, days)
	var blocked []dns.Query
	for _, q := range s.DNSActivity.Recent("", true, 8) {
		blocked = append(blocked, q)
	}
	st := s.Store.View()
	s.render(w, r, u, http.StatusOK, "traffic.html", map[string]any{
		"Days": days, "Sum": sum, "Clients": clients, "Bars": bars, "Max": max,
		"Status": s.DNS.Status(), "On": s.cfg.DNS.On(), "Blocklist": st.DNS.Blocked,
		"Upstreams": upstreamsText(st.DNS.Upstreams), "RecentBlocked": blocked, "Names": names,
		"Empty": sum.Total == 0 && len(s.DNSActivity.Recent("", false, 1)) == 0, "KeepDays": s.cfg.DNS.KeepDays,
		"Bandwidth": usage != nil, "DataTotal": firewall.HumanBytes(total.Up + total.Down),
		"ListsOn": listsOn, "ListSites": listSites, "Encrypted": encrypted, "Cache": s.DNS.CacheStats(),
	})
}

func upstreamsText(u []string) string {
	if len(u) == 0 {
		u = dns.DefaultUpstreams
	}
	return strings.Join(u, "\n")
}

func (s *Server) trafficDevice(w http.ResponseWriter, r *http.Request, u *user) {
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		s.message(w, r, u, http.StatusNotFound, "Not found", "That isn't a device address.")
		return
	}
	days := periodDays(r)
	sum := s.DNSActivity.Summarize(time.Now(), days, ip.String())
	bars, max := chartBars(sum.Series, days)
	s.render(w, r, u, http.StatusOK, "traffic_device.html", map[string]any{
		"Days": days, "Sum": sum, "Bars": bars, "Max": max, "Who": s.deviceNames(r)(ip.String()),
		"Recent": s.DNSActivity.Recent(ip.String(), false, 100), "Blocklist": s.Store.View().DNS.Blocked,
		"Data": s.deviceData(ip.String(), days),
	})
}

func (s *Server) trafficLive(w http.ResponseWriter, r *http.Request, u *user) {
	names := s.deviceNames(r)
	sum := s.DNSActivity.Summarize(time.Now(), 1, "")
	var devices []who
	for _, c := range sum.Clients {
		devices = append(devices, names(c.IP))
	}
	s.render(w, r, u, http.StatusOK, "traffic_live.html", map[string]any{
		"Devices": devices, "Device": r.URL.Query().Get("device"), "OnlyBlocked": r.URL.Query().Get("blocked") == "1",
	})
}

type liveRow struct {
	T       int64    `json:"t"` // unix ms, for "only newer than"
	Time    string   `json:"time"`
	IP      string   `json:"ip"`
	Device  string   `json:"device"`
	Name    string   `json:"name"`
	Site    string   `json:"site"`
	Type    string   `json:"type"`
	Result  string   `json:"result"`
	Blocked bool     `json:"blocked"`
	Answer  []string `json:"answer,omitempty"`
	Ms      int64    `json:"ms"`
	By      string   `json:"by,omitempty"`
}

func (s *Server) trafficLiveJSON(w http.ResponseWriter, r *http.Request, u *user) {
	q := r.URL.Query()
	after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
	names := s.deviceNames(r)
	rows := []liveRow{}
	for _, x := range s.DNSActivity.Recent(q.Get("device"), q.Get("blocked") == "1", 200) {
		if x.T.UnixMilli() <= after {
			break
		}
		rows = append(rows, liveRow{T: x.T.UnixMilli(), Time: x.T.Local().Format("15:04:05"), IP: x.Client,
			Device: names(x.Client).Label, Name: x.Name, Site: dns.Site(x.Name), Type: x.Type,
			Result: x.Result, Blocked: x.Blocked, Answer: x.Answer, Ms: x.Ms, By: x.BlockedBy})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(rows)
}

func (s *Server) trafficSetup(w http.ResponseWriter, r *http.Request, u *user) {
	me := clientIP(r)
	var seen *dns.Query
	if rec := s.DNSActivity.Recent(me, false, 1); len(rec) > 0 && time.Since(rec[0].T) < 15*time.Minute {
		seen = &rec[0]
	}
	addr := s.Self.String()
	if !s.Self.IsValid() {
		addr = "this machine's address"
	}
	s.render(w, r, u, http.StatusOK, "traffic_setup.html", map[string]any{
		"Status": s.DNS.Status(), "On": s.cfg.DNS.On(), "Addr": addr, "MyIP": me, "Seen": seen, "KeepDays": s.cfg.DNS.KeepDays,
	})
}

func backTo(r *http.Request) string {
	if b := r.FormValue("back"); strings.HasPrefix(b, "/admin/traffic") {
		return b
	}
	return "/admin/traffic"
}

func (s *Server) trafficBlock(w http.ResponseWriter, r *http.Request, u *user) {
	var added []string
	for _, line := range strings.FieldsFunc(r.FormValue("domain"), func(c rune) bool { return c == '\n' || c == ',' || c == ' ' }) {
		if d, ok := dns.NormalizeDomain(line); ok {
			added = append(added, d)
		}
	}
	if len(added) == 0 {
		fail(w, r, backTo(r), "Type a site like tiktok.com.")
		return
	}
	err := s.Store.Update(func(st *store.State) error {
		for _, d := range added {
			if !slices.Contains(st.DNS.Blocked, d) {
				st.DNS.Blocked = append(st.DNS.Blocked, d)
			}
		}
		slices.Sort(st.DNS.Blocked)
		return nil
	})
	if err != nil {
		fail(w, r, backTo(r), "Couldn't save: "+err.Error())
		return
	}
	s.applyDNS()
	done(w, r, backTo(r), "Blocked "+strings.Join(added, ", ")+" (and everything under it) for every device.")
}

func (s *Server) trafficUnblock(w http.ResponseWriter, r *http.Request, u *user) {
	d, _ := dns.NormalizeDomain(r.FormValue("domain"))
	_ = s.Store.Update(func(st *store.State) error {
		st.DNS.Blocked = slices.DeleteFunc(st.DNS.Blocked, func(x string) bool { return x == d })
		return nil
	})
	s.applyDNS()
	done(w, r, backTo(r), d+" is allowed again.")
}

func (s *Server) trafficUpstreams(w http.ResponseWriter, r *http.Request, u *user) {
	var ups []string
	raw := r.FormValue("upstreams")
	if p := r.FormValue("preset"); p != "" {
		for _, pr := range dns.Presets {
			if pr.Name == p {
				raw = strings.Join(pr.Upstreams, " ")
			}
		}
	}
	for _, f := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
		up, err := dns.ParseUpstream(f)
		if err != nil {
			fail(w, r, "/admin/traffic/settings#upstreams", err.Error()+". Use addresses like 1.1.1.1, https://1.1.1.1/dns-query or tls://9.9.9.9.")
			return
		}
		ups = append(ups, up.String())
	}
	if slices.Equal(ups, dns.DefaultUpstreams) {
		ups = nil
	}
	_ = s.Store.Update(func(st *store.State) error { st.DNS.Upstreams = ups; return nil })
	s.applyDNS()
	done(w, r, "/admin/traffic/settings#upstreams", "Saved. Lookups now go to "+strings.Join(orDefault(ups), ", ")+".")
}

func orDefault(ups []string) []string {
	if len(ups) == 0 {
		return dns.DefaultUpstreams
	}
	return ups
}

// deviceData is how much a device sent and received (gateway mode only).
func (s *Server) deviceData(ip string, days int) *dataUsed {
	if s.Usage == nil || !s.cfg.Firewall.Enforce {
		return nil
	}
	b, ok := s.Usage.Totals(time.Now(), days)[ip]
	if !ok {
		return nil
	}
	return &dataUsed{firewall.HumanBytes(b.Up), firewall.HumanBytes(b.Down)}
}
