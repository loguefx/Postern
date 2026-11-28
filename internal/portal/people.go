package portal

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"postern/internal/directory"
	"postern/internal/store"
)

type personRow struct {
	ID, DisplayName, Email string
	Groups                 []string
	Owner, Admin           bool
}

func personRowOf(u directory.User, v *dirView) personRow {
	row := personRow{ID: u.ID, DisplayName: displayName(u), Email: u.Email, Owner: isOwner(u)}
	if strings.HasSuffix(row.Email, "@postern.invalid") {
		row.Email = ""
	}
	for _, g := range u.Groups {
		if _, ok := v.byGroup[g.ID]; ok {
			row.Groups = append(row.Groups, g.DisplayName)
		}
		if g.ID == v.Admins {
			row.Admin = true
		}
	}
	return row
}

func (s *Server) peopleList(w http.ResponseWriter, r *http.Request, u *user) {
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	var rows []personRow
	for _, p := range v.people() {
		rows = append(rows, personRowOf(p, v))
	}
	s.render(w, r, u, http.StatusOK, "people.html", map[string]any{"People": rows, "Groups": v.Groups})
}

func checkNewAccount(uid, pass string) string {
	switch {
	case !validUID(uid):
		return "Usernames are 2–32 characters: lowercase letters, numbers, dot, dash or underscore."
	case isService(uid) || uid == "admin" || strings.HasPrefix(uid, "lldap"):
		return "That username is reserved."
	case len(pass) < 8:
		return "Passwords need at least 8 characters."
	}
	return ""
}

func friendlyErr(err error) string {
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "unique") || strings.Contains(msg, "exist") || strings.Contains(msg, "duplicate") {
		return "that name is already taken."
	}
	return "the directory refused (details are in Postern's log)."
}

// createPerson makes the user, sets the password and joins groups.
// If the password can't be set, the half-made user is removed again.
func (s *Server) createPerson(ctx context.Context, uid, display, email, pass string, groupIDs []int) error {
	if display == "" {
		display = uid
	}
	if email == "" {
		email = uid + "@postern.invalid" // LLDAP requires an email
	}
	if err := s.Dir.CreateUser(ctx, directory.NewUser{ID: uid, Email: email, DisplayName: display}); err != nil {
		return err
	}
	if err := s.Pw.SetPassword(s.userDN(uid), pass); err != nil {
		_ = s.Dir.DeleteUser(ctx, uid)
		return err
	}
	for _, g := range groupIDs {
		if err := s.Dir.AddUserToGroup(ctx, uid, g); err != nil {
			return err
		}
	}
	return nil
}

// setGroups makes a user's membership match want, across all non-system groups.
func (s *Server) setGroups(ctx context.Context, v *dirView, uid string, current []directory.Group, want []int) error {
	has := map[int]bool{}
	for _, g := range current {
		has[g.ID] = true
	}
	for _, g := range v.Groups {
		var err error
		wanted := slices.Contains(want, g.ID)
		switch {
		case wanted && !has[g.ID]:
			err = s.Dir.AddUserToGroup(ctx, uid, g.ID)
		case !wanted && has[g.ID]:
			err = s.Dir.RemoveUserFromGroup(ctx, uid, g.ID)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) peopleCreate(w http.ResponseWriter, r *http.Request, u *user) {
	uid := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	display := strings.TrimSpace(r.FormValue("display"))
	pass := r.FormValue("password")
	if msg := checkNewAccount(uid, pass); msg != "" {
		fail(w, r, "/admin/people", msg)
		return
	}
	err := s.createPerson(r.Context(), uid, display, strings.TrimSpace(r.FormValue("email")), pass, formInts(r, "group"))
	if err != nil {
		log.Printf("create %s: %v", uid, err)
		fail(w, r, "/admin/people", "Couldn't add "+uid+": "+friendlyErr(err))
		return
	}
	log.Printf("%s added %s", u.ID, uid)
	if display == "" {
		display = uid
	}
	done(w, r, "/admin/people/"+uid, "Added "+display+".")
}

type checkRow struct {
	ID     int
	Name   string
	Member bool
}

func (s *Server) personPage(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	if !validUID(id) || isService(id) {
		s.message(w, r, u, http.StatusNotFound, "Not found", "There's no one called "+id+".")
		return
	}
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	var lu *directory.User
	for i := range v.Users {
		if v.Users[i].ID == id {
			lu = &v.Users[i]
		}
	}
	if lu == nil {
		s.message(w, r, u, http.StatusNotFound, "Not found", "There's no one called "+id+".")
		return
	}
	row := personRowOf(*lu, v)
	member := map[int]bool{}
	for _, g := range lu.Groups {
		member[g.ID] = true
	}
	var groups []checkRow
	for _, g := range v.Groups {
		groups = append(groups, checkRow{g.ID, g.DisplayName, member[g.ID]})
	}
	who := &user{ID: id, Groups: member, Admin: row.Admin || row.Owner}
	st := s.Store.View()
	var apps []string
	for _, a := range st.Apps {
		if canSee(who, a) {
			apps = append(apps, a.Name)
		}
	}
	var devices []store.Device
	for _, d := range st.Devices {
		if d.Owner == id {
			devices = append(devices, d)
		}
	}
	self := id == u.ID
	var note string
	switch {
	case id == "admin":
		note = "This is the built-in recovery account. It can't be removed."
	case self:
		note = "You can't remove yourself."
	}
	until := s.Store.View().PausedPeople[id]
	s.render(w, r, u, http.StatusOK, "person.html", map[string]any{
		"Paused": until.After(time.Now()), "PausedUntil": until, "PausedForever": until.Equal(store.Forever),
		"Person": row, "Groups": groups, "Apps": apps, "Devices": devices, "Note": note,
		"CanDelete": !self && id != "admin",
	})
}

func (s *Server) personGroups(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	back := "/admin/people/" + id
	if !validUID(id) || isService(id) {
		fail(w, r, "/admin/people", "Can't change groups for "+id+".")
		return
	}
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	lu, err := s.Dir.User(r.Context(), id)
	if err != nil {
		fail(w, r, "/admin/people", "There's no one called "+id+".")
		return
	}
	want := formInts(r, "group")
	if id == u.ID && !slices.Contains(want, v.Admins) && !isOwner(lu) {
		fail(w, r, back, "You can't take yourself out of Admins. Ask another admin to do it.")
		return
	}
	if err := s.setGroups(r.Context(), v, id, lu.Groups, want); err != nil {
		log.Printf("groups %s: %v", id, err)
		fail(w, r, back, "Couldn't save groups: "+friendlyErr(err))
		return
	}
	log.Printf("%s set groups of %s to %v", u.ID, id, want)
	done(w, r, back, "Groups saved.")
}

func (s *Server) personPassword(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	back := "/admin/people/" + id
	if !validUID(id) || isService(id) {
		fail(w, r, "/admin/people", "Can't set a password for "+id+".")
		return
	}
	pass := r.FormValue("password")
	if len(pass) < 8 {
		fail(w, r, back, "Passwords need at least 8 characters.")
		return
	}
	if err := s.Pw.SetPassword(s.userDN(id), pass); err != nil {
		log.Printf("password %s: %v", id, err)
		fail(w, r, back, "Couldn't set the password: "+friendlyErr(err))
		return
	}
	log.Printf("%s set password of %s", u.ID, id)
	done(w, r, back, "Password changed.")
}

func (s *Server) personDelete(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	if !validUID(id) || isService(id) || id == "admin" || id == u.ID {
		fail(w, r, "/admin/people/"+id, "That account can't be removed.")
		return
	}
	if err := s.Dir.DeleteUser(r.Context(), id); err != nil {
		log.Printf("delete %s: %v", id, err)
		fail(w, r, "/admin/people/"+id, "Couldn't remove: "+friendlyErr(err))
		return
	}
	// Devices they owned become unowned.
	_ = s.Store.Update(func(st *store.State) error {
		for i := range st.Devices {
			if st.Devices[i].Owner == id {
				st.Devices[i].Owner = ""
			}
		}
		return nil
	})
	log.Printf("%s removed %s", u.ID, id)
	done(w, r, "/admin/people", fmt.Sprintf("Removed %s.", id))
}
