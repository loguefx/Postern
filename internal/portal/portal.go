// Package portal serves the launcher, sign-in and the admin UI.
package portal

import (
	"bytes"
	"context"
	"embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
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
	"postern/internal/keys"
	"postern/internal/ldapproxy"
	"postern/internal/repos"
	"postern/internal/sshgit"
	"postern/internal/store"
)

//go:embed static templates
var assets embed.FS

type Deps struct {
	Dir         *directory.Client
	Pw          directory.Passworder
	Sessions    *auth.Sessions
	Invites     *invite.Store
	Store       *store.Store
	Health      *health.Checker
	History     *history.Store
	Activity    *ldapproxy.Activity
	Identities  *firewall.Identities
	Repos       *repos.Store
	Actions     *actions.Runner
	Keys        *keys.Store
	SSH         *sshgit.Server
	DNS         *dns.Server
	DNSActivity *dns.Activity
	DNSLists    *dns.Lists
	Usage       *firewall.Usage // bytes per device (gateway mode)
	LAN         netip.Prefix
	Self        netip.Addr
}

type Server struct {
	cfg *config.Config
	Deps
	pages map[string]*template.Template

	setupMu   sync.Mutex
	setupDone atomic.Bool

	fwMu      sync.Mutex
	lastApply applyResult

	probed  sync.Map // app id+url -> already asked "what are you?"
	gitAuth sync.Map // sha256(uid, password) -> time.Time until which it's trusted

	publicBase atomic.Value // "https://postern.home", for links in notifications
	imp        imports      // repositories being imported
	lists      compiledLists
	alerts     alertLimiter
	audit      *auditLog
	backupMu   sync.Mutex
	net        netState

	launches  *launchLog
	locks     *lockouts
	vendors   vendors
	games     gameState
	widgets   widgetCache
	isp       *ispLog
	agents    agentState
	watch     watchState
	appAlerts appAlerts
	cmds      cmdQueue
	https     httpsState
}

type applyResult struct {
	At      time.Time
	Err     string
	Ruleset string
}

var funcs = template.FuncMap{
	"when": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return t.Local().Format("Jan 2, 15:04")
	},
	"ago":       ago,
	"ms":        func(d time.Duration) string { return fmt.Sprintf("%d ms", d.Milliseconds()) },
	"stateIcon": stateIcon,
	"stateWord": stateWord,
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}

func New(cfg *config.Config, deps Deps) (*Server, error) {
	s := &Server{cfg: cfg, Deps: deps, pages: map[string]*template.Template{}, audit: openAudit(cfg.Server.DataDir),
		launches: openLaunches(cfg.Server.DataDir), locks: newLockouts(), isp: openISP(cfg.Server.DataDir)}
	files, err := fs.Glob(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	// templates/part_*.html are shared pieces (like the diff view), available to every page.
	partials, _ := fs.Glob(assets, "templates/part_*.html")
	for _, f := range files {
		name := path.Base(f)
		if name == "layout.html" || strings.HasPrefix(name, "part_") {
			continue
		}
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(assets, append([]string{"templates/layout.html", f}, partials...)...)
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", name, err)
		}
		s.pages[name] = t
	}
	return s, nil
}

func (s *Server) Handler() http.Handler {
	static, _ := fs.Sub(assets, "static")
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })

	mux.HandleFunc("GET /setup", s.setupPage)
	mux.HandleFunc("POST /setup", s.setupSubmit)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginSubmit)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /invite/{token}", s.invitePage)
	mux.HandleFunc("POST /invite/{token}", s.inviteSubmit)

	mux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/people", http.StatusFound)
	})
	// People
	mux.HandleFunc("GET /admin/people", s.admin(s.peopleList))
	mux.HandleFunc("POST /admin/people", s.admin(s.peopleCreate))
	mux.HandleFunc("GET /admin/people/{id}", s.admin(s.personPage))
	mux.HandleFunc("POST /admin/people/{id}/groups", s.admin(s.personGroups))
	mux.HandleFunc("POST /admin/people/{id}/password", s.admin(s.personPassword))
	mux.HandleFunc("POST /admin/people/{id}/delete", s.admin(s.personDelete))
	// Groups
	mux.HandleFunc("GET /admin/groups", s.admin(s.groupsList))
	mux.HandleFunc("POST /admin/groups", s.admin(s.groupCreate))
	mux.HandleFunc("GET /admin/groups/{id}", s.admin(s.groupPage))
	mux.HandleFunc("POST /admin/groups/{id}/rename", s.admin(s.groupRename))
	mux.HandleFunc("POST /admin/groups/{id}/members", s.admin(s.groupAddMember))
	mux.HandleFunc("POST /admin/groups/{id}/members/{uid}/remove", s.admin(s.groupRemoveMember))
	mux.HandleFunc("POST /admin/groups/{id}/delete", s.admin(s.groupDelete))
	// Apps
	mux.HandleFunc("GET /admin/apps", s.admin(s.appsList))
	mux.HandleFunc("POST /admin/apps", s.admin(s.appCreate))
	mux.HandleFunc("GET /admin/apps/{id}", s.admin(s.appPage))
	mux.HandleFunc("POST /admin/apps/{id}", s.admin(s.appUpdate))
	mux.HandleFunc("POST /admin/apps/{id}/login", s.admin(s.appLoginCreate))
	mux.HandleFunc("POST /admin/apps/{id}/login/rotate", s.admin(s.appRotate))
	mux.HandleFunc("GET /admin/apps/{id}/signin", s.admin(s.appSignin))
	mux.HandleFunc("POST /admin/apps/{id}/test", s.admin(s.appTest))
	mux.HandleFunc("POST /admin/apps/{id}/login/remove", s.admin(s.appLoginRemove))
	mux.HandleFunc("POST /admin/apps/{id}/delete", s.admin(s.appDelete))
	mux.HandleFunc("GET /admin/apps/{id}/history", s.admin(s.appHistory))
	// Network & firewall
	mux.HandleFunc("GET /admin/network", s.admin(s.networkPage))
	mux.HandleFunc("POST /admin/network/unknown", s.admin(s.unknownPolicy))
	mux.HandleFunc("POST /admin/categories", s.admin(s.categoryCreate))
	mux.HandleFunc("POST /admin/categories/{id}", s.admin(s.categoryUpdate))
	mux.HandleFunc("POST /admin/categories/{id}/delete", s.admin(s.categoryDelete))
	mux.HandleFunc("GET /admin/devices/{mac}", s.admin(s.devicePage))
	mux.HandleFunc("POST /admin/devices/{mac}", s.admin(s.deviceUpdate))
	mux.HandleFunc("POST /admin/devices/{mac}/forget", s.admin(s.deviceForget))
	mux.HandleFunc("GET /admin/firewall", s.admin(s.firewallPage))
	// Invites
	mux.HandleFunc("GET /admin/invites", s.admin(s.invitesList))
	mux.HandleFunc("POST /admin/invites", s.admin(s.invitesCreate))
	mux.HandleFunc("POST /admin/invites/{token}/revoke", s.admin(s.invitesRevoke))
	// Code: git repositories (web UI) and clone/push over HTTP
	s.codeRoutes(mux)
	s.issueRoutes(mux)
	s.actionsRoutes(mux)
	s.accountRoutes(mux)
	s.protectRoutes(mux)
	s.notifyRoutes(mux)
	s.releaseRoutes(mux)
	s.mirrorRoutes(mux)
	s.dnsRoutes(mux)
	s.mapRoutes(mux)
	s.opsRoutes(mux)
	s.trafficRoutes(mux)
	s.communityRoutes(mux)
	s.statusRoutes(mux)
	s.deviceExtraRoutes(mux)
	s.gameRoutes(mux)
	s.homeRoutes(mux)
	s.extrasRoutes(mux)
	s.httpsRoutes(mux)
	mux.HandleFunc("POST /admin/settings/unlock", s.admin(s.unlockSubmit))
	mux.HandleFunc("/git/", s.gitHTTP)

	// Rejects cross-site form posts (CSRF) using Sec-Fetch-Site / Origin.
	return securityHeaders(http.NewCrossOriginProtection().Handler(mux))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer") // invite tokens live in URLs
		next.ServeHTTP(w, r)
	})
}

// ---- directory snapshot ----

// dirView is one consistent read of people and groups from LLDAP.
type dirView struct {
	Groups  []directory.GroupWithMembers // user-made groups + Admins (system groups hidden)
	Admins  int                          // Admins group id
	Users   []directory.User
	byGroup map[int]directory.GroupWithMembers
}

func (s *Server) loadDir(ctx context.Context) (*dirView, error) {
	groups, err := s.Dir.GroupsWithMembers(ctx)
	if err != nil {
		return nil, err
	}
	users, err := s.Dir.Users(ctx)
	if err != nil {
		return nil, err
	}
	v := &dirView{Users: users, Admins: -1, byGroup: map[int]directory.GroupWithMembers{}}
	for _, g := range groups {
		if directory.IsSystemGroup(g.DisplayName) {
			continue
		}
		if g.DisplayName == directory.AdminsGroup {
			v.Admins = g.ID
		}
		v.Groups = append(v.Groups, g)
		v.byGroup[g.ID] = g
	}
	sort.Slice(v.Groups, func(i, j int) bool {
		// Admins first, then alphabetical
		a, b := v.Groups[i], v.Groups[j]
		if (a.ID == v.Admins) != (b.ID == v.Admins) {
			return a.ID == v.Admins
		}
		return strings.ToLower(a.DisplayName) < strings.ToLower(b.DisplayName)
	})
	return v, nil
}

func (v *dirView) groupName(id int) string {
	if g, ok := v.byGroup[id]; ok {
		return g.DisplayName
	}
	return "(deleted group)"
}

// people are the human accounts (no app logins).
func (v *dirView) people() []directory.User {
	var out []directory.User
	for _, u := range v.Users {
		if !isService(u.ID) {
			out = append(out, u)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(displayName(out[i])) < strings.ToLower(displayName(out[j]))
	})
	return out
}

// members maps user id -> group ids (for the firewall).
func (v *dirView) members() map[string][]int {
	m := map[string][]int{}
	for _, u := range v.Users {
		for _, g := range u.Groups {
			m[u.ID] = append(m[u.ID], g.ID)
		}
		if isOwner(u) && v.Admins >= 0 {
			m[u.ID] = append(m[u.ID], v.Admins)
		}
	}
	return m
}

func (v *dirView) names() map[int]string {
	m := map[int]string{}
	for _, g := range v.Groups {
		m[g.ID] = g.DisplayName
	}
	return m
}

func isOwner(u directory.User) bool {
	for _, g := range u.Groups {
		if g.DisplayName == "lldap_admin" {
			return true
		}
	}
	return false
}

// ---- identity ----

type user struct {
	ID, Name string
	Email    string
	Groups   map[int]bool
	ReadOnly bool // signed in to git with a read-only token
	Admin    bool
}

func (u *user) IsAdmin() bool { return u != nil && u.Admin }

type userHandler func(http.ResponseWriter, *http.Request, *user)

func (s *Server) currentUser(r *http.Request) *user {
	uid, ok := s.Sessions.User(r)
	if !ok {
		return nil
	}
	return s.loadUser(r.Context(), uid)
}

// loadUser is looked up on every request, so removing someone or changing their groups takes effect immediately.
func (s *Server) loadUser(ctx context.Context, uid string) *user {
	lu, err := s.Dir.User(ctx, uid)
	if err != nil {
		return nil
	}
	u := &user{ID: lu.ID, Name: displayName(lu), Email: lu.Email, Groups: map[int]bool{}, Admin: isOwner(lu)}
	for _, g := range lu.Groups {
		u.Groups[g.ID] = true
		if g.DisplayName == directory.AdminsGroup {
			u.Admin = true
		}
	}
	return u
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) signedIn(h userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := s.currentUser(r)
		if u == nil {
			if s.needsSetup(r.Context()) {
				http.Redirect(w, r, "/setup", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, "/login?next="+urlQueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
		s.rememberBase(r)
		// Being signed in from this address tells the firewall whose device it is.
		s.Identities.Seen(clientIP(r), u.ID)
		s.audited(w, r, u, h)
	}
}

func (s *Server) admin(h userHandler) http.HandlerFunc {
	return s.signedIn(func(w http.ResponseWriter, r *http.Request, u *user) {
		if !u.IsAdmin() {
			s.message(w, r, u, http.StatusForbidden, "Admins only", "Ask an admin if you need access to this page.")
			return
		}
		h(w, r, u)
	})
}

// ---- launcher ----

type tile struct {
	ID, Name, URL, Initial string
	Status                 health.Status
	Maint                  bool // down during planned maintenance
}

func (s *Server) tileFor(a store.App) tile {
	initial := "?"
	if a.Name != "" {
		initial = strings.ToUpper(a.Name[:1])
	}
	return tile{ID: a.ID, Name: a.Name, URL: a.URL, Initial: initial, Status: s.Health.Get(a.ID)}
}

func canSee(u *user, a store.App) bool {
	if u.IsAdmin() {
		return true
	}
	for _, g := range a.Groups {
		if u.Groups[g] {
			return true
		}
	}
	return false
}

// ---- rendering & flash messages ----

func (s *Server) render(w http.ResponseWriter, r *http.Request, u *user, status int, page string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["Me"] = u
	data["Path"] = r.URL.Path
	if u != nil {
		data["Features"] = s.Store.View().Features
		data["Net"] = s.netNow()
	}
	data["Section"] = section(r.URL.Path)
	if kind, msg, ok := takeFlash(w, r); ok {
		if kind == "err" {
			data["Error"] = msg
		} else {
			data["Flash"] = msg
		}
	}
	var buf bytes.Buffer
	if err := s.pages[page].ExecuteTemplate(&buf, "layout.html", data); err != nil {
		log.Printf("render %s: %v", page, err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	buf.WriteTo(w)
}

func (s *Server) message(w http.ResponseWriter, r *http.Request, u *user, status int, title, msg string) {
	s.render(w, r, u, status, "message.html", map[string]any{"Title": title, "Message": msg})
}

func (s *Server) dirError(w http.ResponseWriter, r *http.Request, u *user, err error) {
	log.Printf("directory: %v", err)
	s.message(w, r, u, http.StatusBadGateway, "Directory unreachable", "Postern couldn't reach LLDAP. Check that it's running.")
}

const flashCookie = "postern_flash"

func setFlash(w http.ResponseWriter, kind, msg string) {
	http.SetCookie(w, &http.Cookie{
		Name: flashCookie, Value: base64.RawURLEncoding.EncodeToString([]byte(kind + "|" + msg)),
		Path: "/", MaxAge: 60, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func takeFlash(w http.ResponseWriter, r *http.Request) (kind, msg string, ok bool) {
	c, err := r.Cookie(flashCookie)
	if err != nil {
		return "", "", false
	}
	http.SetCookie(w, &http.Cookie{Name: flashCookie, Value: "", Path: "/", MaxAge: -1})
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return "", "", false
	}
	kind, msg, ok = strings.Cut(string(raw), "|")
	return kind, msg, ok
}

func done(w http.ResponseWriter, r *http.Request, to, msg string) {
	setFlash(w, "ok", msg)
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func fail(w http.ResponseWriter, r *http.Request, to, msg string) {
	setFlash(w, "err", msg)
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// section groups pages for the menu: who (people), what (apps), where (network).
func section(p string) string {
	switch {
	case strings.HasPrefix(p, "/admin/people"), strings.HasPrefix(p, "/admin/groups"), strings.HasPrefix(p, "/admin/invites"):
		return "people"
	case strings.HasPrefix(p, "/admin/apps"), strings.HasPrefix(p, "/admin/servers"):
		return "apps"
	case strings.HasPrefix(p, "/admin/network"), strings.HasPrefix(p, "/admin/devices"), strings.HasPrefix(p, "/admin/firewall"),
		strings.HasPrefix(p, "/admin/traffic"), strings.HasPrefix(p, "/admin/internet"), strings.HasPrefix(p, "/admin/exposure"):
		return "network"
	case p == "/code" || strings.HasPrefix(p, "/code/"):
		return "code"
	case strings.HasPrefix(p, "/admin/settings"), strings.HasPrefix(p, "/admin/welcome"):
		return "settings"
	case p == "/status":
		return "status"
	case p == "/requests":
		return "requests"
	case strings.HasPrefix(p, "/account"):
		return "account"
	}
	return "home"
}

// ---- small helpers ----

var uidRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)

func validUID(id string) bool  { return uidRe.MatchString(id) }
func isService(id string) bool { return strings.HasPrefix(id, "svc_") }

func displayName(u directory.User) string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.ID
}

func (s *Server) userDN(id string) string { return directory.UserDN(s.cfg.Directory.BaseDN, id) }

// formInts reads repeated integer form fields (e.g. group checkboxes).
func formInts(r *http.Request, key string) []int {
	r.ParseForm()
	var out []int
	for _, v := range r.Form[key] {
		var n int
		if _, err := fmt.Sscan(v, &n); err == nil {
			out = append(out, n)
		}
	}
	return out
}
