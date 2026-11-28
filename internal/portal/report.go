package portal

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"postern/internal/history"
	"postern/internal/notify"
	"postern/internal/store"
)

// The weekly report: one message to the admins with how the week went.
// Your own account usage page lives here too.

func (s *Server) reportRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/settings/report", s.admin(s.reportPreview))
	mux.HandleFunc("POST /admin/settings/report/now", s.admin(s.reportNow))
	mux.HandleFunc("GET /account/usage", s.signedIn(s.usagePage))
}

type weekReport struct {
	From, To  time.Time
	Title     string
	Sections  []reportSection
	Attention []string
}

type reportSection struct {
	Title string
	Lines []string
}

func (s *Server) buildReport(ctx context.Context, now time.Time) weekReport {
	from := now.AddDate(0, 0, -7)
	st := s.Store.View()
	rep := weekReport{From: from, To: now, Title: "Your week in Postern: " + from.Local().Format("Jan 2") + " – " + now.Local().Format("Jan 2")}

	// Apps
	var apps reportSection
	apps.Title = "Apps"
	type appLine struct {
		line string
		up   float64
	}
	var al []appLine
	for _, a := range st.Apps {
		samples, _ := s.History.Range(a.ID, from, now)
		_, sum, inc := history.Analyze(samples, from, now, now)
		if !sum.HasData {
			al = append(al, appLine{a.Name + ": not checked", 101})
			continue
		}
		l := fmt.Sprintf("%s: %s up", a.Name, pct(sum.Uptime))
		if sum.Outages > 0 {
			l += fmt.Sprintf(", %d outage%s (%s, longest %s)", sum.Outages, plural(sum.Outages), human(sum.Bad), human(sum.Longest))
			if len(inc) > 0 && inc[0].Note != "" {
				l += " · last: " + inc[0].Note
			}
		}
		al = append(al, appLine{l, sum.Uptime})
	}
	sort.Slice(al, func(i, j int) bool { return al[i].up < al[j].up })
	for _, x := range al {
		apps.Lines = append(apps.Lines, x.line)
	}
	if len(apps.Lines) == 0 {
		apps.Lines = []string{"No apps yet."}
	}
	use := s.launches.use(now, 7)
	var most []string
	type kv struct {
		name string
		n    int
	}
	var ranks []kv
	for _, a := range st.Apps {
		if u := use[a.ID]; u != nil {
			ranks = append(ranks, kv{a.Name, u.Opens})
		}
	}
	sort.Slice(ranks, func(i, j int) bool { return ranks[i].n > ranks[j].n })
	for i, r := range ranks {
		if i == 5 {
			break
		}
		most = append(most, fmt.Sprintf("%s (%d)", r.name, r.n))
	}
	if len(most) > 0 {
		apps.Lines = append(apps.Lines, "Opened most from Postern: "+strings.Join(most, ", "))
	}
	rep.Sections = append(rep.Sections, apps)

	// Network
	var nw reportSection
	nw.Title = "Network"
	var newDev []string
	for _, d := range st.Devices {
		if d.FirstSeen.After(from) {
			newDev = append(newDev, d.Label())
		}
	}
	if len(newDev) > 0 {
		sort.Strings(newDev)
		l := fmt.Sprintf("%d new device%s: %s", len(newDev), plural(len(newDev)), strings.Join(firstN(newDev, 8), ", "))
		if len(newDev) > 8 {
			l += "…"
		}
		nw.Lines = append(nw.Lines, l)
	} else {
		nw.Lines = append(nw.Lines, "No new devices.")
	}
	if s.cfg.DNS.On() && s.DNSActivity != nil {
		sum := s.DNSActivity.Summarize(now, 7, "")
		if sum.Total > 0 {
			nw.Lines = append(nw.Lines, fmt.Sprintf("%s lookups, %s blocked (%s)", fmtNum(sum.Total), fmtNum(sum.Blocked), pctOf(sum.Blocked, sum.Total)))
		}
	}
	s.isp.mu.Lock()
	var downs int
	var downFor time.Duration
	for _, o := range s.isp.Outages {
		end := o.To
		if end.IsZero() {
			end = now
		}
		if end.After(from) && end.Sub(o.From) >= time.Minute {
			downs++
			downFor += end.Sub(o.From)
		}
	}
	var speeds []float64
	for _, t := range s.isp.Tests {
		if t.At.After(from) && t.Err == "" {
			speeds = append(speeds, t.Down)
		}
	}
	s.isp.mu.Unlock()
	if downs > 0 {
		nw.Lines = append(nw.Lines, fmt.Sprintf("Internet down %d time%s, %s in total", downs, plural(downs), human(downFor)))
	} else {
		nw.Lines = append(nw.Lines, "Internet: no outages.")
	}
	if len(speeds) > 0 {
		sort.Float64s(speeds)
		nw.Lines = append(nw.Lines, fmt.Sprintf("Download speed: typically %.0f Mbit/s (slowest %.0f)", speeds[len(speeds)/2], speeds[0]))
	}
	rep.Sections = append(rep.Sections, nw)

	// People
	var pp reportSection
	pp.Title = "People"
	signins, failed := map[string]bool{}, 0
	for _, e := range s.audit.since(from) {
		if e.Area != "sign-in" {
			continue
		}
		if e.OK && e.Action == "Signed in" {
			signins[e.User] = true
		} else if e.Action == "Failed to sign in" {
			failed++
		}
	}
	pp.Lines = append(pp.Lines, fmt.Sprintf("%d %s signed in to Postern", len(signins), map[bool]string{true: "person", false: "people"}[len(signins) == 1]))
	if failed > 0 {
		pp.Lines = append(pp.Lines, fmt.Sprintf("%d wrong password%s", failed, plural(failed)))
	}
	open := 0
	for _, q := range st.Requests {
		if q.Status == "open" {
			open++
		}
	}
	if open > 0 {
		pp.Lines = append(pp.Lines, fmt.Sprintf("%d open request%s waiting for you", open, plural(open)))
		rep.Attention = append(rep.Attention, fmt.Sprintf("%d request%s to answer", open, plural(open)))
	}
	rep.Sections = append(rep.Sections, pp)

	// Things that need attention
	for _, srv := range s.serverRows() {
		for _, p := range srv.Problems {
			rep.Attention = append(rep.Attention, srv.Name+": "+p.Text)
		}
		if srv.Updates > 0 {
			rep.Attention = append(rep.Attention, fmt.Sprintf("%s: %d container update%s available", srv.Name, srv.Updates, plural(srv.Updates)))
		}
	}
	s.watch.expiry.mu.Lock()
	for _, c := range s.watch.expiry.certs {
		if !c.NotAfter.IsZero() && time.Until(c.NotAfter) < 21*24*time.Hour {
			rep.Attention = append(rep.Attention, "Certificate for "+c.Host+expiresWords(c.NotAfter))
		}
	}
	for _, d := range s.watch.expiry.domains {
		if !d.Expires.IsZero() && time.Until(d.Expires) < 30*24*time.Hour {
			rep.Attention = append(rep.Attention, "Domain "+d.Domain+expiresWords(d.Expires))
		}
	}
	s.watch.expiry.mu.Unlock()
	s.watch.exposure.mu.Lock()
	for _, f := range s.watch.exposure.forwards {
		if f.Risk == "high" && f.Enabled {
			rep.Attention = append(rep.Attention, fmt.Sprintf("Port %s %d is open to the internet (%s)", f.Protocol, f.External, f.Device))
		}
	}
	s.watch.exposure.mu.Unlock()
	if st.Backup.Folder != "" && (st.Backup.LastErr != "" || time.Since(st.Backup.LastAt) > 8*24*time.Hour) {
		rep.Attention = append(rep.Attention, "Postern's own backup hasn't worked recently")
	}
	return rep
}

func (r weekReport) Text() string {
	var b strings.Builder
	if len(r.Attention) > 0 {
		b.WriteString("Needs attention:\n")
		for _, a := range r.Attention {
			b.WriteString("• " + a + "\n")
		}
		b.WriteString("\n")
	} else {
		b.WriteString("✓ Nothing needs your attention.\n\n")
	}
	for _, s := range r.Sections {
		b.WriteString(s.Title + "\n")
		for _, l := range s.Lines {
			b.WriteString("• " + l + "\n")
		}
		b.WriteString("\n")
	}
	return strings.TrimSpace(b.String())
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func firstN(xs []string, n int) []string {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}

func fmtNum(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func pctOf(a, b int) string {
	if b == 0 {
		return "0%"
	}
	return fmt.Sprintf("%.1f%%", 100*float64(a)/float64(b))
}

func (s *Server) sendReport(ctx context.Context, now time.Time) {
	rep := s.buildReport(ctx, now)
	tag := "bar_chart"
	if len(rep.Attention) > 0 {
		tag = "warning"
	}
	s.notify(notify.Message{Kind: "weekly", Tags: tag, Title: rep.Title, Body: rep.Text(), URL: s.link("/admin/settings/report"), To: s.adminEmails(ctx, "")})
	s.Store.Update(func(st *store.State) error { st.Report.LastSent = now; return nil })
}

// RunWeeklyReport sends the report at the chosen day and hour.
func (s *Server) RunWeeklyReport(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Minute):
		}
		r := s.Store.View().Report
		now := time.Now()
		if r.Off || int(now.Weekday()) != r.Weekday || now.Hour() != r.Hour || now.Sub(r.LastSent) < 6*24*time.Hour {
			continue
		}
		s.sendReport(ctx, now)
	}
}

func (s *Server) reportPreview(w http.ResponseWriter, r *http.Request, u *user) {
	rep := s.buildReport(r.Context(), time.Now())
	s.render(w, r, u, http.StatusOK, "report.html", map[string]any{"R": rep, "Settings": s.Store.View().Report})
}

func (s *Server) reportNow(w http.ResponseWriter, r *http.Request, u *user) {
	n := s.Store.View().Notify
	if !n.HasNtfy() && !n.HasEmail() {
		fail(w, r, "/admin/settings/home", "Set up ntfy or email under Settings first.")
		return
	}
	s.sendReport(context.Background(), time.Now())
	done(w, r, "/admin/settings/home", "Sent.")
}

// ---- your usage (Account → Usage) ----

type usageDevice struct {
	store.Device
	Days     []usageDay
	Week     int // lookups
	WeekHrs  int
	TodayHrs int
}

type usageDay struct {
	Label string
	Hours int
	H     int // bar height in %
}

func (s *Server) usagePage(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	now := time.Now()
	var devs []usageDevice
	for _, d := range st.Devices {
		if d.Owner != u.ID {
			continue
		}
		ud := usageDevice{Device: d}
		if s.cfg.DNS.On() && s.DNSActivity != nil && d.IP != "" {
			for _, day := range s.DNSActivity.Usage(now, 7, []string{d.IP}) {
				ud.Week += day.Lookups
				ud.WeekHrs += day.Hours
				ud.Days = append(ud.Days, usageDay{Label: day.Date.Format("Mon"), Hours: day.Hours, H: day.Hours * 100 / 24})
			}
			if n := len(ud.Days); n > 0 {
				ud.TodayHrs = ud.Days[n-1].Hours
			}
		}
		devs = append(devs, ud)
	}
	sort.Slice(devs, func(i, j int) bool { return devs[i].LastSeen.After(devs[j].LastSeen) })

	type appOpen struct {
		Name  string
		Opens int
	}
	var opened []appOpen
	use := s.launches.use(now, 30)
	for _, a := range st.Apps {
		if x := use[a.ID]; x != nil {
			for _, p := range x.Top {
				if p.ID == u.ID {
					opened = append(opened, appOpen{a.Name, p.Opens})
				}
			}
		}
	}
	sort.Slice(opened, func(i, j int) bool { return opened[i].Opens > opened[j].Opens })

	// Sign-ins: to Postern (activity log) and to apps through Postern's LDAP port.
	var signins []auditEntry
	for _, e := range s.audit.since(now.AddDate(0, 0, -30)) {
		if e.Area == "sign-in" && (e.User == u.ID || e.Target == u.ID) {
			signins = append(signins, e)
		}
	}
	for i, j := 0, len(signins)-1; i < j; i, j = i+1, j-1 {
		signins[i], signins[j] = signins[j], signins[i]
	}
	if len(signins) > 25 {
		signins = signins[:25]
	}
	type appSignin struct {
		App  string
		Last time.Time
	}
	var viaApps []appSignin
	for _, c := range s.Activity.Snapshot() {
		if t, ok := c.Users[u.ID]; ok {
			name := c.IP
			for _, a := range st.Apps {
				if hostIs(a.URL, c.IP) {
					name = a.Name
				}
			}
			viaApps = append(viaApps, appSignin{name, t})
		}
	}
	sort.Slice(viaApps, func(i, j int) bool { return viaApps[i].Last.After(viaApps[j].Last) })
	s.render(w, r, u, http.StatusOK, "usage.html", map[string]any{
		"Devices": devs, "Opened": opened, "Signins": signins, "ViaApps": viaApps, "DNSOn": s.cfg.DNS.On(),
	})
}

// hostIs says whether an app's address points at an IP.
func hostIs(appURL, ip string) bool {
	h := appURL
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	h, _, _ = strings.Cut(h, "/")
	if i := strings.LastIndex(h, ":"); i >= 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	return strings.Trim(h, "[]") == ip
}
