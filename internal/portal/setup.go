package portal

import (
	"context"
	"log"
	"net/http"
	"net/netip"
	"strings"

	"postern/internal/directory"
)

// First-run setup: until someone is in the Admins group, Postern asks the first
// visitor to create their own account and makes them the first admin.

// needsSetup reports whether no real person is in the Admins group yet.
// Once an admin exists the answer is cached, so setup never reopens while running.
func (s *Server) needsSetup(ctx context.Context) bool {
	if s.setupDone.Load() {
		return false
	}
	users, err := s.Dir.Users(ctx)
	if err != nil {
		return false // directory down: fall through to the normal sign-in page
	}
	for _, u := range users {
		if isService(u.ID) || u.ID == "admin" {
			continue
		}
		for _, g := range u.Groups {
			if g.DisplayName == directory.AdminsGroup {
				s.setupDone.Store(true)
				return false
			}
		}
	}
	return true
}

// fromLocalNetwork: setup is only offered to this machine and the home LAN,
// so an internet visitor can never claim the first admin account.
func fromLocalNetwork(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	a := ap.Addr().Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast()
}

func (s *Server) setupPage(w http.ResponseWriter, r *http.Request) {
	if !s.needsSetup(r.Context()) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !fromLocalNetwork(r) {
		s.message(w, r, nil, http.StatusForbidden, "Setup isn't finished",
			"Postern can only be set up from your home network.")
		return
	}
	s.render(w, r, nil, http.StatusOK, "setup.html", map[string]any{"Form": map[string]string{}})
}

func (s *Server) setupSubmit(w http.ResponseWriter, r *http.Request) {
	// One setup at a time, re-checked under the lock, so two visitors can't both become "first".
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if !s.needsSetup(r.Context()) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !fromLocalNetwork(r) {
		s.message(w, r, nil, http.StatusForbidden, "Setup isn't finished",
			"Postern can only be set up from your home network.")
		return
	}
	adminsID, err := directory.EnsureAdminsGroup(r.Context(), s.Dir)
	if err != nil {
		s.dirError(w, r, nil, err)
		return
	}

	uid := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	display := strings.TrimSpace(r.FormValue("display"))
	email := strings.TrimSpace(r.FormValue("email"))
	pass := r.FormValue("password")
	again := func(msg string) {
		s.render(w, r, nil, http.StatusBadRequest, "setup.html", map[string]any{
			"Error": msg, "Form": map[string]string{"username": uid, "display": display, "email": email},
		})
	}
	if msg := checkNewAccount(uid, pass); msg != "" {
		again(msg)
		return
	}
	if pass != r.FormValue("confirm") {
		again("The two passwords don't match.")
		return
	}
	if err := s.createPerson(r.Context(), uid, display, email, pass, []int{adminsID}); err != nil {
		log.Printf("setup %s: %v", uid, err)
		again("Couldn't create your account: " + friendlyErr(err) + " If Postern just started, wait a few seconds and try again.")
		return
	}
	s.setupDone.Store(true)
	log.Printf("setup complete: %s is the first admin (from %s)", uid, r.RemoteAddr)
	s.Sessions.Issue(w, r, uid)
	done(w, r, "/admin/people", "You're all set. Add the people you share with, or send them an invite.")
}
