package portal

import (
	"bufio"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The audit log records every change made through Postern: who, when, from
// which address, what they did and what Postern said back. It never records
// what was typed into a form, so passwords and tokens stay out of it.

type auditEntry struct {
	At     time.Time `json:"at"`
	User   string    `json:"user"`
	IP     string    `json:"ip,omitempty"`
	Area   string    `json:"area"`   // people, apps, network, dns, code, settings, sign-in
	Action string    `json:"action"` // "Removed a user"
	Target string    `json:"target,omitempty"`
	Detail string    `json:"detail,omitempty"` // the message Postern showed
	OK     bool      `json:"ok"`
}

const (
	auditKeep     = 5000  // entries kept in memory and shown
	auditFileMax  = 20000 // the file is trimmed back to auditKeep past this
	auditPageSize = 100
)

type auditLog struct {
	mu      sync.Mutex
	path    string // "" = memory only
	entries []auditEntry
	lines   int
}

func openAudit(dir string) *auditLog {
	a := &auditLog{}
	if dir == "" {
		return a
	}
	a.path = filepath.Join(dir, "audit.jsonl")
	f, err := os.Open(a.path)
	if err != nil {
		return a
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var e auditEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			a.entries = append(a.entries, e)
			a.lines++
		}
	}
	if len(a.entries) > auditKeep {
		a.entries = a.entries[len(a.entries)-auditKeep:]
	}
	return a
}

func (a *auditLog) add(e auditEntry) {
	if e.At.IsZero() {
		e.At = time.Now()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, e)
	if len(a.entries) > auditKeep {
		a.entries = a.entries[len(a.entries)-auditKeep:]
	}
	if a.path == "" {
		return
	}
	line, _ := json.Marshal(e)
	if a.lines >= auditFileMax {
		a.rewriteLocked()
		return
	}
	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		log.Printf("audit: %v", err)
		return
	}
	f, err := os.OpenFile(a.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("audit: %v", err)
		return
	}
	f.Write(append(line, '\n'))
	f.Close()
	a.lines++
}

func (a *auditLog) rewriteLocked() {
	var b strings.Builder
	for _, e := range a.entries {
		line, _ := json.Marshal(e)
		b.Write(line)
		b.WriteByte('\n')
	}
	tmp := a.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err == nil {
		os.Rename(tmp, a.path)
	}
	a.lines = len(a.entries)
}

// list returns entries newest first, filtered.
func (a *auditLog) list(user, area, q string) []auditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	q = strings.ToLower(q)
	var out []auditEntry
	for i := len(a.entries) - 1; i >= 0; i-- {
		e := a.entries[i]
		if user != "" && e.User != user || area != "" && e.Area != area {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(e.Action+" "+e.Target+" "+e.Detail+" "+e.User+" "+e.IP), q) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func (a *auditLog) users() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for i := len(a.entries) - 1; i >= 0; i-- {
		if u := a.entries[i].User; u != "" && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out
}

// auditActions names each kind of change. Keys are the route patterns.
var auditActions = map[string][2]string{
	"POST /admin/people":                            {"people", "Added a user"},
	"POST /admin/people/{id}/delete":                {"people", "Removed a user"},
	"POST /admin/people/{id}/groups":                {"people", "Changed a user's groups"},
	"POST /admin/people/{id}/password":              {"people", "Set a user's password"},
	"POST /admin/people/{id}/pause":                 {"network", "Paused or resumed a user's internet"},
	"POST /admin/groups":                            {"people", "Created a group"},
	"POST /admin/groups/{id}/delete":                {"people", "Deleted a group"},
	"POST /admin/groups/{id}/members":               {"people", "Added someone to a group"},
	"POST /admin/groups/{id}/members/{uid}/remove":  {"people", "Removed someone from a group"},
	"POST /admin/groups/{id}/rename":                {"people", "Renamed a group"},
	"POST /admin/invites":                           {"people", "Created an invite"},
	"POST /admin/invites/{token}/revoke":            {"people", "Removed an invite"},
	"POST /admin/apps":                              {"apps", "Added an app"},
	"POST /admin/apps/{id}":                         {"apps", "Changed an app"},
	"POST /admin/apps/{id}/delete":                  {"apps", "Removed an app"},
	"POST /admin/apps/{id}/login":                   {"apps", "Set up an app's sign-in"},
	"POST /admin/apps/{id}/login/remove":            {"apps", "Stopped an app's sign-in"},
	"POST /admin/apps/{id}/login/rotate":            {"apps", "Changed an app's sign-in password"},
	"POST /admin/apps/{id}/test":                    {"apps", "Tested an app's sign-in"},
	"POST /admin/categories":                        {"network", "Created a device category"},
	"POST /admin/categories/{id}":                   {"network", "Changed a device category"},
	"POST /admin/categories/{id}/delete":            {"network", "Deleted a device category"},
	"POST /admin/categories/{id}/rules":             {"network", "Changed a category's rules"},
	"POST /admin/devices/{mac}":                     {"network", "Changed a device"},
	"POST /admin/devices/{mac}/forget":              {"network", "Forgot a device"},
	"POST /admin/devices/{mac}/onlysee":             {"network", "Limited what a device can see"},
	"POST /admin/devices/{mac}/pause":               {"network", "Paused or resumed a device's internet"},
	"POST /admin/network/unknown":                   {"network", "Changed the rule for unknown devices"},
	"POST /admin/network/zones":                     {"network", "Created a network"},
	"POST /admin/network/zones/{id}":                {"network", "Changed a network"},
	"POST /admin/network/zones/{id}/delete":         {"network", "Deleted a network"},
	"POST /admin/network/links":                     {"network", "Changed which networks can reach each other"},
	"POST /admin/network/move":                      {"network", "Moved a device to another network"},
	"POST /admin/traffic/allow":                     {"dns", "Allowed a site"},
	"POST /admin/traffic/unallow":                   {"dns", "Removed an allowed site"},
	"POST /admin/traffic/block":                     {"dns", "Blocked a site"},
	"POST /admin/traffic/unblock":                   {"dns", "Unblocked a site"},
	"POST /admin/traffic/cache/flush":               {"dns", "Cleared the DNS cache"},
	"POST /admin/traffic/lists":                     {"dns", "Turned a block list on or off"},
	"POST /admin/traffic/lists/add":                 {"dns", "Added a block list"},
	"POST /admin/traffic/lists/delete":              {"dns", "Deleted a block list"},
	"POST /admin/traffic/lists/update":              {"dns", "Updated block lists"},
	"POST /admin/traffic/names":                     {"dns", "Changed local name settings"},
	"POST /admin/traffic/records":                   {"dns", "Added a local name"},
	"POST /admin/traffic/records/delete":            {"dns", "Removed a local name"},
	"POST /admin/traffic/upstreams":                 {"dns", "Changed where DNS lookups go"},
	"POST /admin/settings/features":                 {"settings", "Turned a feature on or off"},
	"POST /admin/settings/notifications":            {"settings", "Changed notification settings"},
	"POST /admin/settings/notifications/test":       {"settings", "Sent a test notification"},
	"POST /admin/settings/backup":                   {"settings", "Changed backup settings"},
	"POST /admin/settings/backup/now":               {"settings", "Made a backup"},
	"POST /admin/settings/restore":                  {"settings", "Restored a backup"},
	"POST /admin/welcome/{step}":                    {"settings", "Used the setup guide"},
	"POST /code":                                    {"code", "Created a repository"},
	"POST /code/settings":                           {"code", "Changed git sign-in settings"},
	"POST /code/{repo}/settings":                    {"code", "Changed a repository's settings"},
	"POST /code/{repo}/settings/delete":             {"code", "Deleted a repository"},
	"POST /code/{repo}/settings/protection":         {"code", "Changed branch protection"},
	"POST /code/{repo}/settings/protection/delete":  {"code", "Removed branch protection"},
	"POST /code/{repo}/settings/secrets":            {"code", "Added a workflow secret"},
	"POST /code/{repo}/settings/secrets/delete":     {"code", "Removed a workflow secret"},
	"POST /code/{repo}/settings/mirror/push":        {"code", "Added a push mirror"},
	"POST /code/{repo}/settings/mirror/push/delete": {"code", "Removed a push mirror"},
	"POST /code/{repo}/settings/mirror/pull/stop":   {"code", "Stopped mirroring a repository"},
	"POST /code/{repo}/tags/delete":                 {"code", "Deleted a tag"},
}

// auditTarget is what the change was about: the user, app, device or repository in the address.
func auditTarget(r *http.Request) string {
	var parts []string
	for _, k := range []string{"repo", "id", "mac", "uid", "step"} {
		if v := r.PathValue(k); v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " / ")
}

// statusWriter remembers the status code a handler sent.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// audited runs h and records the change, if it is one we log.
func (s *Server) audited(w http.ResponseWriter, r *http.Request, u *user, h userHandler) {
	what, ok := auditActions[r.Pattern]
	if !ok || r.Method == http.MethodGet {
		h(w, r, u)
		return
	}
	sw := &statusWriter{ResponseWriter: w}
	h(sw, r, u)
	kind, msg := flashFrom(w.Header())
	code := sw.code
	if code == 0 {
		code = http.StatusOK
	}
	if code == http.StatusForbidden && msg == "" {
		msg = "Not allowed: admins only."
	}
	s.audit.add(auditEntry{
		User: u.ID, IP: clientIP(r), Area: what[0], Action: what[1], Target: auditTarget(r),
		Detail: msg, OK: code < 400 && kind != "err",
	})
}

// flashFrom reads back the message a handler set for the next page.
func flashFrom(h http.Header) (kind, msg string) {
	for _, c := range h.Values("Set-Cookie") {
		v, ok := strings.CutPrefix(c, flashCookie+"=")
		if !ok {
			continue
		}
		v, _, _ = strings.Cut(v, ";")
		if v == "" {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(v)
		if err != nil {
			continue
		}
		kind, msg, _ = strings.Cut(string(raw), "|")
	}
	return kind, msg
}

var auditAreas = []struct{ ID, Label string }{
	{"people", "Users and groups"}, {"apps", "Apps"}, {"network", "Network"}, {"dns", "DNS"},
	{"code", "Code"}, {"settings", "Settings"}, {"sign-in", "Sign-ins"},
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request, u *user) {
	q := r.URL.Query()
	who, area, text := q.Get("user"), q.Get("area"), strings.TrimSpace(q.Get("q"))
	all := s.audit.list(who, area, text)
	more := len(all) > auditPageSize
	if more {
		all = all[:auditPageSize]
	}
	s.render(w, r, u, http.StatusOK, "audit.html", map[string]any{
		"Entries": all, "More": more, "Users": s.audit.users(), "Areas": auditAreas,
		"User": who, "Area": area, "Q": text, "Locks": s.locks.list(time.Now()),
	})
}

func (s *Server) auditCSV(w http.ResponseWriter, r *http.Request, u *user) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="postern-activity.csv"`)
	cw := csv.NewWriter(w)
	cw.Write([]string{"time", "user", "address", "area", "action", "about", "result", "message"})
	for _, e := range s.audit.list("", "", "") {
		res := "ok"
		if !e.OK {
			res = "failed"
		}
		cw.Write([]string{e.At.Format(time.RFC3339), cell(e.User), e.IP, e.Area, e.Action, cell(e.Target), res, cell(e.Detail)})
	}
	cw.Flush()
}

// cell stops a spreadsheet from treating text as a formula.
func cell(s string) string {
	if s != "" && strings.ContainsAny(s[:1], "=+-@\t\r") {
		return "'" + s
	}
	return s
}

// since returns entries at or after t, oldest first.
func (a *auditLog) since(t time.Time) []auditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	i := len(a.entries)
	for i > 0 && !a.entries[i-1].At.Before(t) {
		i--
	}
	return append([]auditEntry(nil), a.entries[i:]...)
}
