package portal

import (
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func urlQueryEscape(s string) string { return url.QueryEscape(s) }

// safeNext only allows local redirects after sign-in (no open redirects).
func safeNext(n string) string {
	if strings.HasPrefix(n, "/") && !strings.HasPrefix(n, "//") && !strings.HasPrefix(n, "/\\") {
		return n
	}
	return "/"
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.URL.Query().Get("next"))
	if s.currentUser(r) != nil {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	if s.needsSetup(r.Context()) {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	s.render(w, r, nil, http.StatusOK, "login.html", map[string]any{"Next": next})
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	uid := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	pass := r.FormValue("password")
	next := safeNext(r.FormValue("next"))

	ok := validUID(uid) && !isService(uid) && pass != ""
	if ok {
		if err := s.Pw.CheckPassword(s.userDN(uid), pass); err != nil {
			log.Printf("login failed for %q from %s", uid, r.RemoteAddr)
			ok = false
			s.audit.add(auditEntry{User: uid, IP: clientIP(r), Area: "sign-in", Action: "Failed to sign in", Detail: "Wrong password."})
		}
	}
	if !ok {
		time.Sleep(400 * time.Millisecond) // slow down guessing a little
		s.render(w, r, nil, http.StatusUnauthorized, "login.html", map[string]any{
			"Next": next, "Username": uid, "Error": "Wrong username or password.",
		})
		return
	}
	s.Sessions.Issue(w, r, uid)
	s.Identities.Seen(clientIP(r), uid)
	s.audit.add(auditEntry{User: uid, IP: clientIP(r), Area: "sign-in", Action: "Signed in", OK: true})
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.Sessions.Clear(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
