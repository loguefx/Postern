package portal

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"postern/internal/notify"
	"postern/internal/store"
)

// Certificate and domain expiry: Postern looks at the HTTPS certificate of
// every app (and any names you add), and at when your domains run out (from
// the public RDAP registry), and warns 3 weeks and 1 week ahead.

type certInfo struct {
	Host     string
	Port     string
	NotAfter time.Time
	Issuer   string
	Names    string
	Trusted  bool   // a browser would accept it
	Err      string // couldn't connect, etc.
	Apps     []string
}

type domainInfo struct {
	Domain    string
	Expires   time.Time
	Registrar string
	Err       string
}

type expiryState struct {
	mu      sync.Mutex
	checked time.Time
	certs   []certInfo
	domains []domainInfo
	warned  map[string]string // item -> level already announced
}

func (s *Server) RunExpiry(ctx context.Context) {
	s.watch.expiry.warned = map[string]string{}
	for {
		s.checkExpiry(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(12 * time.Hour):
		}
	}
}

// watchTargets lists HTTPS host:ports (from apps and the watch list) and domains.
func watchTargets(st store.State) (map[string][]string, []string) {
	hosts := map[string][]string{} // host:port -> app names
	domains := map[string]bool{}
	add := func(raw, app string) {
		if !strings.Contains(raw, "://") {
			raw = "https://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return
		}
		h := strings.ToLower(u.Hostname())
		if d := registrable(h); d != "" {
			domains[d] = true
		}
		if u.Scheme != "https" {
			return
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		k := net.JoinHostPort(h, port)
		if _, ok := hosts[k]; !ok {
			hosts[k] = nil
		}
		if app != "" {
			hosts[k] = append(hosts[k], app)
		}
	}
	for _, a := range st.Apps {
		add(a.URL, a.Name)
	}
	for _, h := range st.Watch.Hosts {
		add(h, "")
	}
	var ds []string
	for d := range domains {
		ds = append(ds, d)
	}
	sort.Strings(ds)
	return hosts, ds
}

// registrable is the domain someone pays for ("example.co.uk" for
// "jellyfin.example.co.uk"); "" for IP addresses and home-only names.
func registrable(h string) string {
	if net.ParseIP(h) != nil || !strings.Contains(h, ".") {
		return ""
	}
	labels := strings.Split(h, ".")
	tld := labels[len(labels)-1]
	switch tld {
	case "home", "lan", "local", "internal", "localdomain", "arpa", "test", "invalid", "localhost", "corp", "intranet":
		return ""
	}
	if strings.HasSuffix(h, ".home.arpa") {
		return ""
	}
	n := 2
	// Common two-part endings where the domain is one label more.
	if len(labels) >= 3 {
		two := labels[len(labels)-2] + "." + tld
		if slices.Contains([]string{"co.uk", "org.uk", "me.uk", "ac.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "co.za", "com.mx", "co.in", "com.tr"}, two) {
			n = 3
		}
		// Dynamic DNS names: the provider owns the domain, not you.
		if slices.Contains([]string{"duckdns.org", "ddns.net", "no-ip.org", "dynu.net", "freeddns.org", "synology.me", "myqnapcloud.com", "ts.net", "tailscale.net"}, two) {
			return ""
		}
	}
	if len(labels) < n {
		return ""
	}
	return strings.Join(labels[len(labels)-n:], ".")
}

func checkCert(ctx context.Context, hostport string) certInfo {
	host, port, _ := net.SplitHostPort(hostport)
	ci := certInfo{Host: host, Port: port}
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", hostport, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	if err != nil {
		ci.Err = "Couldn't connect: " + shortErr(err)
		return ci
	}
	defer conn.Close()
	chain := conn.ConnectionState().PeerCertificates
	if len(chain) == 0 {
		ci.Err = "No certificate"
		return ci
	}
	leaf := chain[0]
	ci.NotAfter = leaf.NotAfter
	ci.Issuer = leaf.Issuer.CommonName
	if len(leaf.Issuer.Organization) > 0 {
		ci.Issuer = leaf.Issuer.Organization[0]
	}
	ci.Names = strings.Join(leaf.DNSNames, ", ")
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, verr := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
	ci.Trusted = verr == nil
	return ci
}

func shortErr(err error) string {
	msg := err.Error()
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		msg = msg[i+2:]
	}
	return msg
}

// rdapExpiry asks the public registry when a domain runs out.
func rdapExpiry(ctx context.Context, domain string) domainInfo {
	di := domainInfo{Domain: domain}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://rdap.org/domain/"+url.PathEscape(domain), nil)
	req.Header.Set("Accept", "application/rdap+json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		di.Err = "Couldn't ask the registry"
		return di
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		di.Err = "The registry doesn't know this domain"
		return di
	}
	if resp.StatusCode != 200 {
		di.Err = fmt.Sprintf("The registry answered HTTP %d", resp.StatusCode)
		return di
	}
	var body struct {
		Events []struct {
			Action string    `json:"eventAction"`
			Date   time.Time `json:"eventDate"`
		} `json:"events"`
		Entities []struct {
			Roles      []string `json:"roles"`
			VCardArray []any    `json:"vcardArray"`
		} `json:"entities"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		di.Err = "Odd answer from the registry"
		return di
	}
	for _, e := range body.Events {
		if e.Action == "expiration" {
			di.Expires = e.Date
		}
	}
	for _, e := range body.Entities {
		if slices.Contains(e.Roles, "registrar") {
			di.Registrar = vcardName(e.VCardArray)
		}
	}
	if di.Expires.IsZero() {
		di.Err = "The registry doesn't share the expiry date for this domain"
	}
	return di
}

func vcardName(v []any) string {
	if len(v) < 2 {
		return ""
	}
	props, _ := v[1].([]any)
	for _, p := range props {
		f, _ := p.([]any)
		if len(f) >= 4 && f[0] == "fn" {
			if s, ok := f[3].(string); ok {
				return s
			}
		}
	}
	return ""
}

func (s *Server) checkExpiry(ctx context.Context) {
	st := s.Store.View()
	hosts, domains := watchTargets(st)
	var certs []certInfo
	var mu sync.Mutex
	var wg sync.WaitGroup
	for hp, apps := range hosts {
		wg.Add(1)
		go func(hp string, apps []string) {
			defer wg.Done()
			c := checkCert(ctx, hp)
			c.Apps = apps
			mu.Lock()
			certs = append(certs, c)
			mu.Unlock()
		}(hp, apps)
	}
	var ds []domainInfo
	for _, d := range domains {
		ds = append(ds, rdapExpiry(ctx, d))
	}
	wg.Wait()
	sort.Slice(certs, func(i, j int) bool { return certs[i].Host < certs[j].Host })

	e := &s.watch.expiry
	e.mu.Lock()
	e.checked, e.certs, e.domains = time.Now(), certs, ds
	type alert struct{ key, level, title, body string }
	var alerts []alert
	level := func(t time.Time) string {
		left := time.Until(t)
		switch {
		case left <= 0:
			return "expired"
		case left <= 7*24*time.Hour:
			return "week"
		case left <= 21*24*time.Hour:
			return "3weeks"
		}
		return ""
	}
	for _, c := range certs {
		if c.NotAfter.IsZero() {
			continue
		}
		if l := level(c.NotAfter); l != "" && e.warned["cert:"+c.Host] != l {
			e.warned["cert:"+c.Host] = l
			alerts = append(alerts, alert{"cert:" + c.Host, l, "HTTPS certificate for " + c.Host + expiresWords(c.NotAfter),
				"Renew it, or check that automatic renewal (Let's Encrypt, Caddy, Traefik…) is still working. Issued by " + c.Issuer + "."})
		} else if l == "" {
			delete(e.warned, "cert:"+c.Host)
		}
	}
	for _, d := range ds {
		if d.Expires.IsZero() {
			continue
		}
		if l := level(d.Expires); l != "" && e.warned["domain:"+d.Domain] != l {
			e.warned["domain:"+d.Domain] = l
			who := "your registrar"
			if d.Registrar != "" {
				who = d.Registrar
			}
			alerts = append(alerts, alert{"domain:" + d.Domain, l, "Domain " + d.Domain + expiresWords(d.Expires),
				"Renew it at " + who + ", or turn on auto-renew. When a domain lapses, every app using it stops working."})
		} else if l == "" {
			delete(e.warned, "domain:"+d.Domain)
		}
	}
	e.mu.Unlock()
	for _, a := range alerts {
		s.notify(notify.Message{Kind: "expiry", Tags: "hourglass", Title: a.title, Body: a.body, URL: s.link("/admin/apps/expiry")})
	}
}

func expiresWords(t time.Time) string {
	left := time.Until(t)
	if left <= 0 {
		return " has expired"
	}
	days := int(left.Hours() / 24)
	if days == 0 {
		return " expires today"
	}
	return fmt.Sprintf(" expires in %d day%s (%s)", days, map[bool]string{true: "", false: "s"}[days == 1], t.Local().Format("Jan 2"))
}

type expiryRow struct {
	Name, Kind, Detail, Err string
	Apps                    []string
	When                    time.Time
	Days                    int
	Class                   string // good, warning, critical, none
	Untrusted               bool
}

func expiryClass(t time.Time) (int, string) {
	if t.IsZero() {
		return 0, "none"
	}
	days := int(time.Until(t).Hours() / 24)
	switch {
	case days < 7:
		return days, "critical"
	case days < 21:
		return days, "warning"
	}
	return days, "good"
}

func (s *Server) expiryPage(w http.ResponseWriter, r *http.Request, u *user) {
	e := &s.watch.expiry
	e.mu.Lock()
	var rows []expiryRow
	for _, c := range e.certs {
		row := expiryRow{Name: c.Host, Kind: "Certificate", Err: c.Err, Apps: c.Apps, When: c.NotAfter, Untrusted: c.Err == "" && !c.Trusted}
		if c.Port != "443" {
			row.Name += ":" + c.Port
		}
		row.Detail = c.Issuer
		row.Days, row.Class = expiryClass(c.NotAfter)
		rows = append(rows, row)
	}
	for _, d := range e.domains {
		row := expiryRow{Name: d.Domain, Kind: "Domain", Err: d.Err, When: d.Expires, Detail: d.Registrar}
		row.Days, row.Class = expiryClass(d.Expires)
		rows = append(rows, row)
	}
	checked := e.checked
	e.mu.Unlock()
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].When.IsZero() != rows[j].When.IsZero() {
			return !rows[i].When.IsZero()
		}
		return rows[i].When.Before(rows[j].When)
	})
	s.render(w, r, u, http.StatusOK, "expiry.html", map[string]any{"Rows": rows, "Checked": checked, "Hosts": s.Store.View().Watch.Hosts})
}

func (s *Server) expiryHosts(w http.ResponseWriter, r *http.Request, u *user) {
	back := "/admin/apps/expiry"
	var hosts []string
	for _, line := range strings.FieldsFunc(r.FormValue("hosts"), func(r rune) bool { return r == '\n' || r == ',' || r == ' ' || r == '\r' }) {
		h := strings.ToLower(strings.TrimSpace(line))
		if h == "" {
			continue
		}
		if len(h) > 200 || strings.ContainsAny(h, "<>\"' ") {
			fail(w, r, back, "That doesn't look like a name: "+clip(h, 40))
			return
		}
		if !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) > 50 {
		fail(w, r, back, "Up to 50 names.")
		return
	}
	s.Store.Update(func(st *store.State) error { st.Watch.Hosts = hosts; return nil })
	go s.checkExpiry(context.Background())
	done(w, r, back, "Saved. Checking them now; reload in a few seconds.")
}

func (s *Server) expiryRecheck(w http.ResponseWriter, r *http.Request, u *user) {
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	s.checkExpiry(ctx)
	done(w, r, "/admin/apps/expiry", "Checked.")
}
