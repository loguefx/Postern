package portal

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"postern/internal/certs"
	"postern/internal/dnsprov"
	"postern/internal/notify"
	"postern/internal/store"
)

// Automatic HTTPS: Postern gets a wildcard certificate for your domain from
// Let's Encrypt (proving it owns the domain with a TXT record at your DNS
// provider), serves itself at https://postern.<domain>, and passes
// https://<app>.<domain> on to each app that has a name. With "point names at
// Postern" on, it also sets those names' A records to Postern's home address.

type httpsState struct {
	mu       sync.Mutex
	store    *certs.Store
	running  bool // a certificate request is going on
	log      []string
	srv      *http.Server
	port     int
	redirect *http.Server
	manual   *manualTXT
	dnsErr   map[string]string // name -> last error setting its A record
}

type manualTXT struct {
	Name, Value string
	ok          chan struct{}
}

func (h *httpsState) addLog(s string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.log = append(h.log, time.Now().Local().Format("15:04:05")+"  "+s)
	if len(h.log) > 60 {
		h.log = h.log[len(h.log)-60:]
	}
}

func (s *Server) httpsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/settings/https", s.admin(s.httpsPage))
	mux.HandleFunc("POST /admin/settings/https", s.admin(s.httpsSave))
	mux.HandleFunc("POST /admin/settings/https/test", s.admin(s.httpsTest))
	mux.HandleFunc("POST /admin/settings/https/obtain", s.admin(s.httpsObtain))
	mux.HandleFunc("POST /admin/settings/https/manual", s.admin(s.httpsManualDone))
	mux.HandleFunc("GET /admin/settings/https/log", s.admin(s.httpsLogJSON))
	mux.HandleFunc("POST /admin/apps/{id}/https", s.admin(s.appSubdomain))
}

func (s *Server) certStore() *certs.Store {
	s.https.mu.Lock()
	defer s.https.mu.Unlock()
	if s.https.store == nil {
		st, err := certs.Open(s.cfg.Server.DataDir + "/https")
		if err != nil {
			log.Printf("https: %v", err)
			return nil
		}
		s.https.store = st
	}
	return s.https.store
}

var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
var labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ---- getting the certificate ----

func (s *Server) obtain(ctx context.Context) error {
	h := s.Store.View().HTTPS
	cs := s.certStore()
	if cs == nil {
		return errors.New("can't save certificates")
	}
	s.https.mu.Lock()
	if s.https.running {
		s.https.mu.Unlock()
		return errors.New("already getting a certificate")
	}
	s.https.running, s.https.log = true, nil
	s.https.mu.Unlock()
	defer func() {
		s.https.mu.Lock()
		s.https.running, s.https.manual = false, nil
		s.https.mu.Unlock()
	}()
	prov, err := dnsprov.New(h.Provider, h.Domain, h.Creds)
	if err != nil {
		s.https.addLog("✕ " + err.Error())
		return err
	}
	req := certs.Request{Domain: h.Domain, Email: h.Email, Staging: h.Staging, Provider: prov, Log: s.https.addLog}
	if h.Provider == "manual" {
		req.Manual = func(ctx context.Context, name, value string) error {
			m := &manualTXT{Name: name, Value: value, ok: make(chan struct{})}
			s.https.mu.Lock()
			s.https.manual = m
			s.https.mu.Unlock()
			s.notify(notify.Message{Kind: "expiry", Tags: "lock", Title: "Add a DNS record for your HTTPS certificate",
				Body: "Add a TXT record " + name + " with the value " + value + " at your DNS provider, then press Done in Postern.",
				URL:  s.link("/admin/settings/https")})
			select {
			case <-m.ok:
				return nil
			case <-ctx.Done():
				return errors.New("stopped waiting for the TXT record")
			}
		}
	}
	err = cs.Obtain(ctx, req)
	s.Store.Update(func(st *store.State) error {
		st.HTTPS.LastTry, st.HTTPS.LastErr = time.Now(), ""
		if err != nil {
			st.HTTPS.LastErr = err.Error()
		}
		return nil
	})
	if err != nil {
		s.https.addLog("✕ " + err.Error())
		return err
	}
	s.syncDNS(ctx)
	s.startHTTPS()
	return nil
}

// RunHTTPS starts serving HTTPS when there's a certificate, and renews it.
func (s *Server) RunHTTPS(ctx context.Context) {
	s.startHTTPS()
	for {
		h := s.Store.View().HTTPS
		cs := s.certStore()
		if h.On && cs != nil && h.Provider != "manual" && cs.NeedsRenewal(h.Domain) && time.Since(h.LastTry) > 6*time.Hour {
			c, cancel := context.WithTimeout(ctx, 15*time.Minute)
			if err := s.obtain(c); err != nil {
				log.Printf("https: %v", err)
				s.notify(notify.Message{Kind: "expiry", Tags: "warning", Title: "Couldn't renew the HTTPS certificate", Body: err.Error(), URL: s.link("/admin/settings/https")})
			}
			cancel()
		}
		if h.On && h.SetDNS {
			s.syncDNS(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(6 * time.Hour):
		}
	}
}

// startHTTPS (re)starts the HTTPS listener when settings or the certificate change.
func (s *Server) startHTTPS() {
	h := s.Store.View().HTTPS
	cs := s.certStore()
	s.https.mu.Lock()
	defer s.https.mu.Unlock()
	want := h.On && cs != nil && cs.Current() != nil
	if s.https.srv != nil && (!want || s.https.port != h.ListenPort()) {
		s.https.srv.Close()
		s.https.srv = nil
	}
	if s.https.redirect != nil && (!want || !h.Redirect) {
		s.https.redirect.Close()
		s.https.redirect = nil
	}
	if !want {
		return
	}
	if s.https.srv == nil {
		port := h.ListenPort()
		srv := &http.Server{
			Addr:              fmt.Sprintf(":%d", port),
			Handler:           s.hostRouter(s.Handler()),
			TLSConfig:         &tls.Config{GetCertificate: cs.GetCertificate, MinVersion: tls.VersionTLS12},
			ReadHeaderTimeout: 15 * time.Second,
		}
		s.https.srv, s.https.port = srv, port
		go func() {
			log.Printf("https: serving https://%s on :%d", h.Host(), port)
			if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("https: %v", err)
				s.https.addLog("✕ Couldn't listen on port " + fmt.Sprint(port) + ": " + err.Error())
			}
		}()
	}
	if h.Redirect && s.https.redirect == nil {
		rs := &http.Server{Addr: ":80", ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := r.Host
			if hh, _, err := net.SplitHostPort(host); err == nil {
				host = hh
			}
			cur := s.Store.View().HTTPS
			if !strings.HasSuffix(host, "."+cur.Domain) {
				host = cur.Host()
			}
			if p := cur.ListenPort(); p != 443 {
				host = fmt.Sprintf("%s:%d", host, p)
			}
			http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
		})}
		s.https.redirect = rs
		go func() {
			if err := rs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("https: port 80: %v", err)
			}
		}()
	}
}

// hostRouter sends https://<app>.<domain> to the app and everything else to Postern.
func (s *Server) hostRouter(portal http.Handler) http.Handler {
	var mu sync.Mutex
	proxies := map[string]*httputil.ReverseProxy{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := s.Store.View()
		host := strings.ToLower(r.Host)
		if hh, _, err := net.SplitHostPort(host); err == nil {
			host = hh
		}
		dom := st.HTTPS.Domain
		if dom == "" || host == st.HTTPS.Host() || !strings.HasSuffix(host, "."+dom) {
			portal.ServeHTTP(w, r)
			return
		}
		label := strings.TrimSuffix(host, "."+dom)
		var app *store.App
		for i := range st.Apps {
			if st.Apps[i].Subdomain != "" && st.Apps[i].Subdomain == label {
				app = &st.Apps[i]
			}
		}
		if app == nil {
			http.Error(w, "Postern doesn't know "+host+". Give an app this name on its page in Postern.", http.StatusNotFound)
			return
		}
		target, err := url.Parse(app.URL)
		if err != nil || target.Host == "" {
			http.Error(w, "This app's address in Postern isn't valid.", http.StatusBadGateway)
			return
		}
		key := app.ID + "|" + app.URL
		mu.Lock()
		p := proxies[key]
		if p == nil {
			p = &httputil.ReverseProxy{
				Rewrite: func(pr *httputil.ProxyRequest) {
					pr.SetURL(target)
					pr.SetXForwarded()
					pr.Out.Host = pr.In.Host // apps build links from the name people used
				},
				Transport: &http.Transport{
					Proxy:                 nil,
					TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, // home apps often have self-signed certificates
					ResponseHeaderTimeout: 2 * time.Minute,
					IdleConnTimeout:       90 * time.Second,
				},
				ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
					http.Error(w, app.Name+" isn't answering ("+shortErrText(err)+").", http.StatusBadGateway)
				},
				FlushInterval: -1, // stream (video, server-sent events)
			}
			proxies[key] = p
		}
		mu.Unlock()
		p.ServeHTTP(w, r)
	})
}

func shortErrText(err error) string {
	m := err.Error()
	if i := strings.LastIndex(m, ": "); i >= 0 {
		m = m[i+2:]
	}
	return m
}

// syncDNS points Postern's name and every app name at Postern's home address.
func (s *Server) syncDNS(ctx context.Context) {
	st := s.Store.View()
	h := st.HTTPS
	if !h.On || !h.SetDNS || h.Provider == "manual" || !s.Self.IsValid() {
		return
	}
	prov, err := dnsprov.New(h.Provider, h.Domain, h.Creds)
	if err != nil {
		return
	}
	names := []string{h.Host()}
	for _, a := range st.Apps {
		if a.Subdomain != "" {
			names = append(names, a.Subdomain+"."+h.Domain)
		}
	}
	errs := map[string]string{}
	for _, n := range names {
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		if err := prov.SetA(c, n, s.Self.String()); err != nil {
			errs[n] = err.Error()
		}
		cancel()
		if h.Provider == "duckdns" {
			break // one address covers every name under it
		}
	}
	s.https.mu.Lock()
	s.https.dnsErr = errs
	s.https.mu.Unlock()
}

// ---- pages ----

func (s *Server) httpsPage(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	h := st.HTTPS
	cs := s.certStore()
	var cert map[string]any
	if cs != nil {
		if l := cs.Current(); l != nil {
			issuer := l.Issuer.CommonName
			if len(l.Issuer.Organization) > 0 {
				issuer = l.Issuer.Organization[0] + " (" + l.Issuer.CommonName + ")"
			}
			cert = map[string]any{"Names": strings.Join(l.DNSNames, ", "), "Until": l.NotAfter, "Days": int(time.Until(l.NotAfter).Hours() / 24),
				"Issuer": issuer, "Staging": strings.Contains(strings.ToLower(issuer), "staging") || strings.Contains(issuer, "(STAGING)"), "Covers": h.Domain != "" && cs.Covers(h.Domain)}
		}
	}
	s.https.mu.Lock()
	running, manual, serving, dnsErr := s.https.running, s.https.manual, s.https.srv != nil, s.https.dnsErr
	logLines := append([]string(nil), s.https.log...)
	s.https.mu.Unlock()
	var named []map[string]string
	for _, a := range st.Apps {
		if a.Subdomain != "" && h.Domain != "" {
			named = append(named, map[string]string{"Name": a.Name, "URL": "https://" + a.Subdomain + "." + h.Domain + portSuffix(h), "ID": a.ID})
		}
	}
	creds := map[string]bool{}
	for k, v := range h.Creds {
		creds[k] = v != ""
	}
	s.render(w, r, u, http.StatusOK, "https.html", map[string]any{
		"H": h, "Providers": dnsprov.Providers, "Cert": cert, "Running": running, "Manual": manual, "Serving": serving,
		"Log": logLines, "Saved": creds, "Named": named, "DNSErr": dnsErr, "Self": s.Self.String(), "PortSuffix": portSuffix(h),
	})
}

func portSuffix(h store.HTTPS) string {
	if p := h.ListenPort(); p != 443 {
		return fmt.Sprintf(":%d", p)
	}
	return ""
}

func (s *Server) httpsSave(w http.ResponseWriter, r *http.Request, u *user) {
	back := "/admin/settings/https"
	dom := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(r.FormValue("domain"), "*.")))
	name := strings.ToLower(strings.TrimSpace(r.FormValue("name")))
	prov := r.FormValue("provider")
	info, ok := dnsprov.InfoFor(prov)
	if !ok {
		fail(w, r, back, "Pick your DNS provider.")
		return
	}
	if !domainRe.MatchString(dom) {
		fail(w, r, back, "Write your domain like example.com.")
		return
	}
	if name == "" {
		name = "postern"
	}
	if !labelRe.MatchString(name) {
		fail(w, r, back, "Postern's name can only have letters, numbers and dashes, like postern.")
		return
	}
	var port int
	fmt.Sscan(r.FormValue("port"), &port)
	if port != 0 && (port < 1 || port > 65535 || port == 8088 || port == 3890 || port == 53) {
		fail(w, r, back, "Pick another port: that one is taken.")
		return
	}
	email := strings.TrimSpace(r.FormValue("email"))
	if email != "" && !strings.Contains(email, "@") {
		fail(w, r, back, "That email address doesn't look right.")
		return
	}
	s.Store.Update(func(st *store.State) error {
		h := &st.HTTPS
		if h.Provider != prov || h.Domain != dom {
			h.Creds = map[string]string{}
		}
		if h.Creds == nil {
			h.Creds = map[string]string{}
		}
		for _, f := range info.Fields {
			if v := strings.TrimSpace(r.FormValue("cred_" + f.Key)); v != "" {
				h.Creds[f.Key] = v
			}
		}
		h.On, h.Domain, h.Name, h.Provider, h.Email, h.Port = true, dom, name, prov, email, port
		h.Staging, h.Redirect, h.SetDNS = r.FormValue("staging") == "1", r.FormValue("redirect") == "1", r.FormValue("set_dns") == "1"
		return nil
	})
	s.startHTTPS()
	go s.syncDNS(context.Background())
	done(w, r, back, "Saved. Now test the connection to "+info.Name+", then get the certificate.")
}

// httpsTest adds and removes a test TXT record, to check the token works.
func (s *Server) httpsTest(w http.ResponseWriter, r *http.Request, u *user) {
	back := "/admin/settings/https"
	h := s.Store.View().HTTPS
	prov, err := dnsprov.New(h.Provider, h.Domain, h.Creds)
	if err != nil {
		fail(w, r, back, "Can't test yet: "+err.Error()+".")
		return
	}
	if h.Provider == "manual" {
		done(w, r, back, "Nothing to test: with this choice you add the record yourself when Postern asks.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	name := "_postern-test." + h.Domain
	val := "postern-test-" + store.NewID()
	if err := prov.SetTXT(ctx, name, val); err != nil {
		fail(w, r, back, "That didn't work: "+err.Error())
		return
	}
	prov.DeleteTXT(ctx, name, val)
	done(w, r, back, "✓ Postern can change DNS records for "+h.Domain+". You can get the certificate now.")
}

func (s *Server) httpsObtain(w http.ResponseWriter, r *http.Request, u *user) {
	h := s.Store.View().HTTPS
	if !h.On || h.Domain == "" {
		fail(w, r, "/admin/settings/https", "Save your domain and DNS provider first.")
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		if err := s.obtain(ctx); err != nil {
			log.Printf("https: %v", err)
		}
	}()
	s.audit.add(auditEntry{User: u.ID, IP: clientIP(r), Area: "settings", Action: "Asked for an HTTPS certificate", Target: "*." + h.Domain, OK: true})
	time.Sleep(300 * time.Millisecond)
	done(w, r, "/admin/settings/https", "Getting the certificate. This page shows how it goes; it usually takes one to three minutes.")
}

func (s *Server) httpsManualDone(w http.ResponseWriter, r *http.Request, u *user) {
	s.https.mu.Lock()
	m := s.https.manual
	s.https.mu.Unlock()
	if m != nil {
		select {
		case <-m.ok:
		default:
			close(m.ok)
		}
	}
	done(w, r, "/admin/settings/https", "Checking the record…")
}

func (s *Server) httpsLogJSON(w http.ResponseWriter, r *http.Request, u *user) {
	s.https.mu.Lock()
	out := map[string]any{"running": s.https.running, "log": append([]string(nil), s.https.log...), "manual": s.https.manual != nil}
	s.https.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, out)
}

func (s *Server) appSubdomain(w http.ResponseWriter, r *http.Request, u *user) {
	a, ok := s.appFrom(w, r, u)
	if !ok {
		return
	}
	back := "/admin/apps/" + a.ID
	sub := strings.ToLower(strings.TrimSpace(r.FormValue("subdomain")))
	st := s.Store.View()
	if sub != "" {
		if !labelRe.MatchString(sub) {
			fail(w, r, back, "Use letters, numbers and dashes, like jellyfin.")
			return
		}
		if sub == st.HTTPS.Name || (st.HTTPS.Name == "" && sub == "postern") {
			fail(w, r, back, "That's Postern's own name.")
			return
		}
		for _, o := range st.Apps {
			if o.ID != a.ID && o.Subdomain == sub {
				fail(w, r, back, o.Name+" already uses that name.")
				return
			}
		}
	}
	s.Store.Update(func(st *store.State) error {
		if p := st.App(a.ID); p != nil {
			p.Subdomain = sub
		}
		return nil
	})
	go s.syncDNS(context.Background())
	if sub == "" {
		done(w, r, back, "Removed the HTTPS name.")
		return
	}
	h := st.HTTPS
	done(w, r, back, fmt.Sprintf("%s answers at https://%s.%s%s now (once the certificate and DNS are set up).", a.Name, sub, h.Domain, portSuffix(h)))
}
