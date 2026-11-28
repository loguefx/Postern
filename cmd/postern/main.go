// Postern: identity, network and portal in one box.
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"time"

	"postern/internal/actions"
	"postern/internal/auth"
	"postern/internal/config"
	"postern/internal/directory"
	"postern/internal/dns"
	"postern/internal/firewall"
	"postern/internal/health"
	"postern/internal/history"
	"postern/internal/invite"
	"postern/internal/ldapproxy"
	"postern/internal/portal"
	"postern/internal/repos"
	"postern/internal/store"
)

func main() {
	cfgPath := flag.String("config", "postern.yaml", "path to config file")
	flag.Parse()
	ctx := context.Background()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	key, err := auth.LoadOrCreateKey(filepath.Join(cfg.Server.DataDir, "session.key"))
	if err != nil {
		log.Fatalf("session key: %v", err)
	}
	invites, err := invite.Open(filepath.Join(cfg.Server.DataDir, "invites.json"))
	if err != nil {
		log.Fatalf("invites: %v", err)
	}
	st, err := store.Open(cfg.StatePath())
	if err != nil {
		log.Fatalf("state: %v", err)
	}
	pass, err := cfg.Directory.AdminPassword()
	if err != nil {
		log.Fatalf("directory: read admin password: %v", err)
	}
	dir := directory.NewClient(cfg.Directory.APIURL, cfg.Directory.AdminUser, pass)
	pw := directory.Passworder{URL: cfg.Directory.URL, AdminDN: cfg.Directory.AdminDN, AdminPass: pass}
	go ensureAdmins(ctx, dir)

	// Network: which LAN are we on, and what's our address on it?
	lan, self, err := firewall.DetectLAN()
	if err != nil {
		log.Printf("network: %v", err)
	}
	if cfg.Firewall.LAN != "" {
		if lan, err = netip.ParsePrefix(cfg.Firewall.LAN); err != nil {
			log.Fatalf("firewall.lan: %v", err)
		}
	}
	log.Printf("network: LAN %s, this host %s", lan, self)

	// The LDAP address apps use: forwards to LLDAP and records who signs in.
	activity := ldapproxy.NewActivity()
	upstream, err := url.Parse(cfg.Directory.URL)
	if err != nil || upstream.Host == "" {
		log.Fatalf("directory.url: %v", cfg.Directory.URL)
	}
	go func() {
		p := &ldapproxy.Proxy{Listen: cfg.LDAPProxy.Listen, Upstream: upstream.Host, Activity: activity}
		log.Fatalf("ldap proxy: %v", p.ListenAndServe())
	}()

	hist, err := history.Open(filepath.Join(cfg.Server.DataDir, "history"), 90*24*time.Hour)
	if err != nil {
		log.Fatalf("history: %v", err)
	}
	go func() {
		for {
			hist.Prune(time.Now())
			time.Sleep(6 * time.Hour)
		}
	}()

	checker := health.New()
	checker.OnResult = func(id string, s health.Status) {
		smp := history.Sample{T: s.Checked.Unix(), S: string(s.State), Ms: s.Latency.Milliseconds(), Code: s.Code}
		if s.State == health.Down || s.State == health.Degraded {
			smp.Note = s.Detail
		}
		if err := hist.Append(id, smp); err != nil {
			log.Printf("history: %v", err)
		}
	}
	go checker.Run(ctx, 30*time.Second, func() []health.Target {
		var ts []health.Target
		for _, a := range st.View().Apps {
			ts = append(ts, health.Target{ID: a.ID, URL: a.URL})
		}
		return ts
	})

	if cfg.Firewall.ScanEnabled() && lan.IsValid() {
		go firewall.Discover(ctx, st, lan, 5*time.Minute)
	}

	code, err := repos.Open(filepath.Join(cfg.Server.DataDir, "repos"))
	if err != nil {
		log.Fatalf("repos: %v", err)
	}
	if !code.Available() {
		log.Printf("repos: git not found; the Code section will be read-only until it's installed")
	}

	// DNS: the network's name server, and a record of what each device looked up.
	dnsAct, err := dns.OpenActivity(filepath.Join(cfg.Server.DataDir, "dns"), time.Duration(cfg.DNS.KeepDays)*24*time.Hour)
	if err != nil {
		log.Fatalf("dns: %v", err)
	}
	dnsSrv := &dns.Server{Listen: cfg.DNS.Listen, OnQuery: dnsAct.Record}
	dnsSrv.SetRules(st.View().DNS.Upstreams, st.View().DNS.Blocked)
	if cfg.DNS.On() {
		go func() {
			if err := dnsSrv.ListenAndServe(ctx); err != nil {
				log.Printf("dns: %v", err)
			}
		}()
		go func() {
			for t := time.NewTicker(30 * time.Second); ; <-t.C {
				if err := dnsAct.Flush(); err != nil {
					log.Printf("dns: save: %v", err)
				}
				dnsAct.Prune(time.Now())
			}
		}()
	}

	runner := actions.New(code, cfg.Actions.Executor)
	if p := runner.Problem(); p != "" {
		log.Printf("actions: %s", p)
	} else {
		log.Printf("actions: running workflows with %s", runner.Executor)
	}
	runner.Start(ctx)

	srv, err := portal.New(cfg, portal.Deps{
		Dir: dir, Pw: pw, Sessions: auth.New(key, 7*24*time.Hour), Invites: invites, Store: st,
		Health: checker, History: hist, Activity: activity, Identities: firewall.NewIdentities(),
		Repos: code, Actions: runner, DNS: dnsSrv, DNSActivity: dnsAct, LAN: lan, Self: self,
	})
	if err != nil {
		log.Fatalf("portal: %v", err)
	}
	go srv.RunEnforcer(ctx)

	mode := "preview (rules are shown, not applied)"
	if cfg.Firewall.Enforce {
		mode = "enforcing"
	}
	log.Printf("postern listening on %s; firewall %s", cfg.Server.Listen, mode)
	log.Fatal(http.ListenAndServe(cfg.Server.Listen, srv.Handler()))
}

// ensureAdmins makes sure the Admins group exists, retrying while LLDAP starts.
func ensureAdmins(ctx context.Context, dir *directory.Client) {
	delay := time.Second
	for attempt := 1; attempt <= 8; attempt++ {
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, err := directory.EnsureAdminsGroup(c, dir)
		cancel()
		if err == nil {
			log.Printf("directory: ready")
			return
		}
		log.Printf("directory: attempt %d: %v", attempt, err)
		time.Sleep(delay)
		delay *= 2
	}
}
