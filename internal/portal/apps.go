package portal

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"postern/internal/directory"
	"postern/internal/firewall"
	"postern/internal/health"
	"postern/internal/ldapproxy"
	"postern/internal/store"

	"github.com/go-ldap/ldap/v3"
)

// usage summarizes how an app uses Postern's directory.
type usage struct {
	Seen     bool
	Client   ldapproxy.Client
	People   []personSeen
	LoginsAs string
}

type personSeen struct {
	ID string
	At time.Time
}

type appRow struct {
	App    store.App
	Tile   tile
	Groups []string
	IPs    []string
	Usage  usage
	Day    daySummary
}

func (s *Server) usageFor(a store.App, ips []string) usage {
	var u usage
	for _, c := range s.Activity.Snapshot() {
		byLogin := a.ServiceLogin != "" && uidFromDN(c.BindDN) == a.ServiceLogin
		if !byLogin && !slices.Contains(ips, c.IP) {
			continue
		}
		if !u.Seen || c.LastSeen.After(u.Client.LastSeen) {
			u.Client = c
		}
		u.Seen = true
		u.LoginsAs = uidFromDN(c.BindDN)
		for id, at := range c.Users {
			u.People = append(u.People, personSeen{id, at})
		}
	}
	sort.Slice(u.People, func(i, j int) bool { return u.People[i].At.After(u.People[j].At) })
	return u
}

func uidFromDN(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	_, v, _ := strings.Cut(first, "=")
	return v
}

func (s *Server) appsList(w http.ResponseWriter, r *http.Request, u *user) {
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	st := s.Store.View()
	matched := map[string]bool{}
	var rows []appRow
	for _, a := range st.Apps {
		t := firewall.ResolveTarget(r.Context(), a)
		row := appRow{App: a, Tile: s.tileFor(a), IPs: t.IPs, Usage: s.usageFor(a, t.IPs), Day: s.last24(a)}
		for _, g := range a.Groups {
			row.Groups = append(row.Groups, v.groupName(g))
		}
		for _, ip := range t.IPs {
			matched[ip] = true
		}
		if a.ServiceLogin != "" {
			matched["login:"+a.ServiceLogin] = true
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return strings.ToLower(rows[i].App.Name) < strings.ToLower(rows[j].App.Name) })

	// Directory clients that don't match any app you've added.
	type unknown struct {
		Client ldapproxy.Client
		Label  string
	}
	var others []unknown
	for _, c := range s.Activity.Snapshot() {
		if matched[c.IP] || matched["login:"+uidFromDN(c.BindDN)] {
			continue
		}
		label := c.IP
		for _, d := range st.Devices {
			if d.IP == c.IP {
				label = d.Label()
			}
		}
		others = append(others, unknown{c, label})
	}
	s.render(w, r, u, http.StatusOK, "apps.html", map[string]any{
		"Apps": rows, "Others": others, "Groups": v.Groups, "AdminsID": v.Admins,
	})
}

func cleanApp(name, raw string) (string, string, string) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" || utf8.RuneCountInString(name) > 40 {
		return "", "", "Give the app a name (up to 40 characters)."
	}
	raw = strings.TrimSpace(raw)
	if raw != "" && !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", "The address should look like http://192.168.0.50:8096 or https://jellyfin.home.lan."
	}
	return name, u.String(), ""
}

func (s *Server) validGroups(ctx context.Context, ids []int) ([]int, error) {
	v, err := s.loadDir(ctx)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, id := range ids {
		if _, ok := v.byGroup[id]; ok && id != v.Admins && !slices.Contains(out, id) {
			out = append(out, id) // Admins always see everything, so it's never stored
		}
	}
	return out, nil
}

func (s *Server) checkSoon(a store.App) {
	go s.Health.CheckAll(context.Background(), []health.Target{{ID: a.ID, URL: a.URL}})
}

func (s *Server) appCreate(w http.ResponseWriter, r *http.Request, u *user) {
	name, addr, msg := cleanApp(r.FormValue("name"), r.FormValue("url"))
	if msg != "" {
		fail(w, r, "/admin/apps", msg)
		return
	}
	groups, err := s.validGroups(r.Context(), formInts(r, "group"))
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	a := store.App{ID: store.NewID(), Name: name, URL: addr, Groups: groups, Created: time.Now(),
		Kind: detectKind(r.Context(), addr)}
	if err := s.Store.Update(func(st *store.State) error { st.Apps = append(st.Apps, a); return nil }); err != nil {
		log.Printf("app create: %v", err)
		fail(w, r, "/admin/apps", "Couldn't save the app.")
		return
	}
	s.checkSoon(a)
	log.Printf("%s added app %q (%s)", u.ID, name, addr)
	done(w, r, "/admin/apps/"+a.ID, "Added "+name+". Next: choose who can use it, then set up sign-in.")
}

func (s *Server) appFrom(w http.ResponseWriter, r *http.Request, u *user) (store.App, bool) {
	st := s.Store.View()
	if a := st.App(r.PathValue("id")); a != nil {
		return *a, true
	}
	s.message(w, r, u, http.StatusNotFound, "Not found", "That app doesn't exist.")
	return store.App{}, false
}

func (s *Server) appPage(w http.ResponseWriter, r *http.Request, u *user) {
	a, ok := s.appFrom(w, r, u)
	if !ok {
		return
	}
	// Apps added before detection existed: ask once per address.
	if _, seen := s.probed.LoadOrStore(a.ID+" "+a.URL, true); !seen && a.Kind == "" {
		if kind := detectKind(r.Context(), a.URL); kind != "" {
			a.Kind = kind
			_ = s.Store.Update(func(st *store.State) error {
				if p := st.App(a.ID); p != nil {
					p.Kind = kind
				}
				return nil
			})
		}
	}
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	var groups []checkRow
	for _, g := range v.Groups {
		if g.ID != v.Admins {
			groups = append(groups, checkRow{g.ID, g.DisplayName, slices.Contains(a.Groups, g.ID)})
		}
	}
	t := firewall.ResolveTarget(r.Context(), a)
	data := map[string]any{
		"App": a, "Tile": s.tileFor(a), "Groups": groups, "Target": t, "Usage": s.usageFor(a, t.IPs),
		"Allowed": s.allowedNames(v, a), "KindName": kindName(a.Kind), "Day": s.last24(a),
	}
	if a.ServiceLogin != "" {
		pass, _ := directory.BindSecret(s.cfg.SecretsDir(), a.ServiceLogin)
		data["Steps"] = buildGuide(a.Kind, s.guideVars(v, a, pass))
	}
	data["Use"] = s.appUseFor(r.Context(), a.ID)
	data["WidgetKinds"] = widgetKinds
	data["HTTPS"] = s.Store.View().HTTPS
	data["HTTPSPort"] = portSuffix(s.Store.View().HTTPS)
	s.render(w, r, u, http.StatusOK, "app.html", data)
}

func kindName(kind string) string {
	if kind == "jellyfin" {
		return "Jellyfin"
	}
	return ""
}

// allowedNames lists who can use an app, Admins first.
func (s *Server) allowedNames(v *dirView, a store.App) []string {
	names := []string{directory.AdminsGroup}
	for _, g := range a.Groups {
		names = append(names, v.groupName(g))
	}
	return names
}

func (s *Server) guideVars(v *dirView, a store.App, pass string) guideVars {
	base := s.cfg.Directory.BaseDN
	host, port := s.ldapHostPort()
	allowed := s.allowedNames(v, a)
	return guideVars{
		App: a.Name, Host: host, Port: port,
		LoginDN: s.userDN(a.ServiceLogin), LoginPass: pass,
		PeopleDN: "ou=people," + base, GroupsDN: "ou=groups," + base,
		UserFilter:   memberOf(allowed, "ou=groups,"+base),
		AdminFilter:  memberOf([]string{directory.AdminsGroup}, "ou=groups,"+base),
		AllowedNames: strings.Join(allowed, ", "),
	}
}

// appSignin feeds the live "connected" indicator on the setup guide.
func (s *Server) appSignin(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	a := st.App(r.PathValue("id"))
	if a == nil {
		http.NotFound(w, r)
		return
	}
	use := s.usageFor(*a, firewall.ResolveTarget(r.Context(), *a).IPs)
	out := map[string]any{"seen": use.Seen}
	if use.Seen {
		var people []string
		for _, p := range use.People {
			people = append(people, p.ID)
		}
		out["last"] = ago(use.Client.LastSeen)
		out["ok"], out["fail"], out["people"] = use.Client.OK, use.Client.Fail, people
		out["last_ok"] = use.Client.LastOK
	}
	writeJSON(w, out)
}

// appTest answers "can this person sign in to the app?" by doing exactly what the
// app does: sign in as the app's login and search with the app's filter.
func (s *Server) appTest(w http.ResponseWriter, r *http.Request, u *user) {
	a, ok := s.appFrom(w, r, u)
	if !ok {
		return
	}
	who := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	reply := func(ok bool, msg string) { writeJSON(w, map[string]any{"ok": ok, "message": msg}) }
	if a.ServiceLogin == "" {
		reply(false, "Set up sign-in first.")
		return
	}
	if !validUID(who) {
		reply(false, "Type a username.")
		return
	}
	v, err := s.loadDir(r.Context())
	if err != nil {
		reply(false, "Postern can't reach its directory right now.")
		return
	}
	person, err := s.Dir.User(r.Context(), who)
	if err != nil || isService(who) {
		reply(false, "There's no one called "+who+" in Postern.")
		return
	}
	pass, err := directory.BindSecret(s.cfg.SecretsDir(), a.ServiceLogin)
	if err != nil {
		reply(false, a.Name+"'s login password is missing. Press “New password for "+a.Name+"” below.")
		return
	}
	gv := s.guideVars(v, a, pass)
	conn, err := ldap.DialURL(s.cfg.Directory.URL)
	if err != nil {
		reply(false, "Postern can't reach its directory right now.")
		return
	}
	defer conn.Close()
	if err := conn.Bind(gv.LoginDN, pass); err != nil {
		reply(false, a.Name+"'s login to Postern isn't working. Press “New password for "+a.Name+"” below, then update it in "+a.Name+".")
		return
	}
	res, err := conn.Search(ldap.NewSearchRequest(gv.PeopleDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 5, false,
		"(&(uid="+ldap.EscapeFilter(who)+")"+gv.UserFilter+")", []string{"uid"}, nil))
	if err != nil {
		reply(false, "The check failed: "+err.Error())
		return
	}
	name := displayName(person)
	if len(res.Entries) == 1 {
		reply(true, name+" can sign in to "+a.Name+" with their Postern username and password.")
		return
	}
	reply(false, name+" can't sign in to "+a.Name+": they aren't in "+strings.Join(s.allowedNames(v, a), " or ")+". Add them to one of those groups.")
}

// appRotate gives the app's login a new password (e.g. if it was lost).
func (s *Server) appRotate(w http.ResponseWriter, r *http.Request, u *user) {
	a, ok := s.appFrom(w, r, u)
	if !ok || a.ServiceLogin == "" {
		return
	}
	back := "/admin/apps/" + a.ID
	if _, err := directory.RotateServiceLogin(s.Pw, s.cfg.Directory.BaseDN, s.cfg.SecretsDir(), a.ServiceLogin); err != nil {
		log.Printf("rotate %s: %v", a.ServiceLogin, err)
		fail(w, r, back, "Couldn't make a new password.")
		return
	}
	done(w, r, back, "New password made. Paste it into "+a.Name+"'s “bind password” field (step 2).")
}

func (s *Server) appUpdate(w http.ResponseWriter, r *http.Request, u *user) {
	a, ok := s.appFrom(w, r, u)
	if !ok {
		return
	}
	back := "/admin/apps/" + a.ID
	name, addr, msg := cleanApp(r.FormValue("name"), r.FormValue("url"))
	if msg != "" {
		fail(w, r, back, msg)
		return
	}
	groups, err := s.validGroups(r.Context(), formInts(r, "group"))
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	kind := r.FormValue("kind")
	switch kind {
	case "jellyfin", "other":
	default:
		kind = detectKind(r.Context(), addr)
	}
	if kind == "other" {
		kind = ""
	}
	err = s.Store.Update(func(st *store.State) error {
		if p := st.App(a.ID); p != nil {
			if p.URL != addr || kind != "" {
				p.Kind = kind
			}
			p.Name, p.URL, p.Groups = name, addr, groups
			a = *p
		}
		return nil
	})
	if err != nil {
		fail(w, r, back, "Couldn't save the app.")
		return
	}
	s.checkSoon(a)
	done(w, r, back, "Saved.")
}

func loginSlug(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "_"):
			b.WriteByte('_')
		}
	}
	s := strings.Trim(b.String(), "_")
	if len(s) > 20 {
		s = s[:20]
	}
	return s
}

func (s *Server) appLoginCreate(w http.ResponseWriter, r *http.Request, u *user) {
	a, ok := s.appFrom(w, r, u)
	if !ok {
		return
	}
	back := "/admin/apps/" + a.ID
	id := a.ServiceLogin
	if id == "" {
		slug := loginSlug(a.Name)
		if slug == "" {
			slug = a.ID
		}
		id = "svc_" + slug
		for _, other := range s.Store.View().Apps {
			if other.ID != a.ID && other.ServiceLogin == id {
				id += "_" + a.ID[:4]
			}
		}
	}
	if _, err := directory.EnsureServiceLogin(r.Context(), s.Dir, s.Pw, s.cfg.Directory.BaseDN, s.cfg.SecretsDir(), id); err != nil {
		log.Printf("app login %s: %v", id, err)
		fail(w, r, back, "Couldn't create the login: "+friendlyErr(err))
		return
	}
	_ = s.Store.Update(func(st *store.State) error {
		if p := st.App(a.ID); p != nil {
			p.ServiceLogin = id
		}
		return nil
	})
	done(w, r, back, "Sign-in is ready on Postern’s side. Now follow the steps below in "+a.Name+".")
}

func (s *Server) appLoginRemove(w http.ResponseWriter, r *http.Request, u *user) {
	a, ok := s.appFrom(w, r, u)
	if !ok || a.ServiceLogin == "" {
		return
	}
	if err := directory.RemoveServiceLogin(r.Context(), s.Dir, s.cfg.SecretsDir(), a.ServiceLogin); err != nil {
		log.Printf("remove login %s: %v", a.ServiceLogin, err)
	}
	_ = s.Store.Update(func(st *store.State) error {
		if p := st.App(a.ID); p != nil {
			p.ServiceLogin = ""
		}
		return nil
	})
	done(w, r, "/admin/apps/"+a.ID, a.Name+" no longer uses Postern accounts. People sign in to it the old way.")
}

func (s *Server) appDelete(w http.ResponseWriter, r *http.Request, u *user) {
	a, ok := s.appFrom(w, r, u)
	if !ok {
		return
	}
	if a.ServiceLogin != "" {
		if err := directory.RemoveServiceLogin(r.Context(), s.Dir, s.cfg.SecretsDir(), a.ServiceLogin); err != nil {
			log.Printf("remove login %s: %v", a.ServiceLogin, err)
		}
	}
	_ = s.Store.Update(func(st *store.State) error {
		st.Apps = slices.DeleteFunc(st.Apps, func(x store.App) bool { return x.ID == a.ID })
		return nil
	})
	s.launches.forget(a.ID)
	if err := s.History.Remove(a.ID); err != nil {
		log.Printf("history remove %s: %v", a.ID, err)
	}
	log.Printf("%s removed app %q", u.ID, a.Name)
	done(w, r, "/admin/apps", "Removed "+a.Name+" from Postern. The app itself isn't touched.")
}

// ldapHostPort is the address apps use to reach Postern's sign-in service.
func (s *Server) ldapHostPort() (string, string) {
	host := s.cfg.LDAPProxy.AdvertiseHost
	if host == "" && s.Self.IsValid() {
		host = s.Self.String()
	}
	_, port, err := net.SplitHostPort(s.cfg.LDAPProxy.Listen)
	if err != nil || port == "" {
		port = "3890"
	}
	return host, port
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
}
