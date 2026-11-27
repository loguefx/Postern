package portal

import (
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"postern/internal/invite"
)

// ---- admin side ----

type inviteRow struct {
	invite.Invite
	GroupName, Link, Status string
	Valid                   bool
}

func inviteStatus(inv invite.Invite, now time.Time) string {
	switch {
	case inv.Valid(now):
		return "Active"
	case inv.MaxUses > 0 && inv.Uses >= inv.MaxUses:
		return "Used up"
	}
	return "Expired"
}

func inviteLink(r *http.Request, token string) string {
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return scheme + "://" + r.Host + "/invite/" + token
}

func (s *Server) invitesList(w http.ResponseWriter, r *http.Request, u *user) {
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	now := time.Now()
	var rows []inviteRow
	for _, inv := range s.Invites.List() {
		rows = append(rows, inviteRow{inv, v.groupName(inv.GroupID), inviteLink(r, inv.Token), inviteStatus(inv, now), inv.Valid(now)})
	}
	var newLink string
	if t := r.URL.Query().Get("new"); t != "" {
		if inv, ok := s.Invites.Get(t); ok && inv.Valid(now) {
			newLink = inviteLink(r, inv.Token)
		}
	}
	s.render(w, r, u, http.StatusOK, "invites.html", map[string]any{
		"Invites": rows, "Groups": v.Groups, "Admins": v.Admins, "NewLink": newLink,
		"Localhost": strings.HasPrefix(r.Host, "localhost") || strings.HasPrefix(r.Host, "127."),
	})
}

func (s *Server) invitesCreate(w http.ResponseWriter, r *http.Request, u *user) {
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	group, _ := strconv.Atoi(r.FormValue("group"))
	ttl, terr := time.ParseDuration(r.FormValue("ttl"))
	uses, uerr := strconv.Atoi(r.FormValue("uses"))
	if _, ok := v.byGroup[group]; !ok || terr != nil || ttl <= 0 || ttl > 30*24*time.Hour || uerr != nil || uses < 0 || uses > 100 {
		fail(w, r, "/admin/invites", "That invite didn't make sense. Pick a group and try again.")
		return
	}
	inv, err := s.Invites.Create(group, strings.TrimSpace(r.FormValue("note")), u.ID, ttl, uses)
	if err != nil {
		log.Printf("invite create: %v", err)
		fail(w, r, "/admin/invites", "Couldn't save the invite.")
		return
	}
	log.Printf("%s created an invite to %q", u.ID, v.groupName(group))
	http.Redirect(w, r, "/admin/invites?new="+inv.Token, http.StatusSeeOther)
}

func (s *Server) invitesRevoke(w http.ResponseWriter, r *http.Request, u *user) {
	if err := s.Invites.Revoke(r.PathValue("token")); err != nil {
		fail(w, r, "/admin/invites", "Couldn't remove the invite.")
		return
	}
	done(w, r, "/admin/invites", "Invite removed. The link no longer works.")
}

// ---- public side ----

func (s *Server) validInvite(token string) (invite.Invite, bool) {
	inv, ok := s.Invites.Get(token)
	return inv, ok && inv.Valid(time.Now())
}

func (s *Server) inviteData(r *http.Request, inv invite.Invite) map[string]any {
	name := "a group"
	var apps []string
	if v, err := s.loadDir(r.Context()); err == nil {
		name = v.groupName(inv.GroupID)
		who := &user{Groups: map[int]bool{inv.GroupID: true}, Admin: inv.GroupID == v.Admins}
		for _, a := range s.Store.View().Apps {
			if canSee(who, a) {
				apps = append(apps, a.Name)
			}
		}
	}
	return map[string]any{"GroupName": name, "Apps": apps, "Form": map[string]string{}}
}

func (s *Server) expiredInvite(w http.ResponseWriter, r *http.Request) {
	s.message(w, r, nil, http.StatusGone, "This invite has expired",
		"It's been used up, revoked, or it's too old. Ask whoever sent it for a new link.")
}

func (s *Server) invitePage(w http.ResponseWriter, r *http.Request) {
	inv, ok := s.validInvite(r.PathValue("token"))
	if !ok {
		s.expiredInvite(w, r)
		return
	}
	s.render(w, r, nil, http.StatusOK, "invite.html", s.inviteData(r, inv))
}

func (s *Server) inviteSubmit(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	inv, ok := s.validInvite(token)
	if !ok {
		s.expiredInvite(w, r)
		return
	}
	uid := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	display := strings.TrimSpace(r.FormValue("display"))
	email := strings.TrimSpace(r.FormValue("email"))
	pass := r.FormValue("password")
	again := func(msg string) {
		data := s.inviteData(r, inv)
		data["Error"] = msg
		data["Form"] = map[string]string{"username": uid, "display": display, "email": email}
		s.render(w, r, nil, http.StatusBadRequest, "invite.html", data)
	}
	if msg := checkNewAccount(uid, pass); msg != "" {
		again(msg)
		return
	}
	if pass != r.FormValue("confirm") {
		again("The two passwords don't match.")
		return
	}
	// Take the use first so two people can't both squeeze through a single-use link.
	if err := s.Invites.Consume(token, uid); err != nil {
		s.expiredInvite(w, r)
		return
	}
	if err := s.createPerson(r.Context(), uid, display, email, pass, []int{inv.GroupID}); err != nil {
		s.Invites.Refund(token, uid)
		log.Printf("invite signup %s: %v", uid, err)
		again("Couldn't create your account: " + friendlyErr(err))
		return
	}
	log.Printf("%s joined group %d via invite from %s", uid, inv.GroupID, inv.CreatedBy)
	s.Sessions.Issue(w, r, uid)
	s.Identities.Seen(clientIP(r), uid)
	if display == "" {
		display = uid
	}
	done(w, r, "/", "Welcome, "+display+"! These are the apps you can use.")
}
