package portal

import (
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"postern/internal/directory"
	"postern/internal/store"
)

func cleanGroupName(s string) (string, string) {
	name := strings.Join(strings.Fields(s), " ")
	switch {
	case name == "":
		return "", "Give the group a name."
	case utf8.RuneCountInString(name) > 40:
		return "", "Group names can be at most 40 characters."
	case strings.ContainsAny(name, `,+"\<>;=#`):
		return "", `Group names can't contain , + " \ < > ; = or #.`
	case directory.IsSystemGroup(strings.ToLower(name)):
		return "", "Names starting with lldap_ are reserved."
	}
	return name, ""
}

type groupRow struct {
	ID       int
	Name     string
	Members  []string
	Apps     []string
	IsAdmins bool
}

func (s *Server) groupsList(w http.ResponseWriter, r *http.Request, u *user) {
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	apps := s.Store.View().Apps
	var rows []groupRow
	for _, g := range v.Groups {
		row := groupRow{ID: g.ID, Name: g.DisplayName, IsAdmins: g.ID == v.Admins}
		for _, m := range g.Users {
			if !isService(m.ID) {
				row.Members = append(row.Members, orID(m.DisplayName, m.ID))
			}
		}
		for _, a := range apps {
			if row.IsAdmins || slices.Contains(a.Groups, g.ID) {
				row.Apps = append(row.Apps, a.Name)
			}
		}
		rows = append(rows, row)
	}
	s.render(w, r, u, http.StatusOK, "groups.html", map[string]any{"Groups": rows})
}

func orID(name, id string) string {
	if name != "" {
		return name
	}
	return id
}

func (s *Server) groupCreate(w http.ResponseWriter, r *http.Request, u *user) {
	name, msg := cleanGroupName(r.FormValue("name"))
	if msg != "" {
		fail(w, r, "/admin/groups", msg)
		return
	}
	g, err := s.Dir.CreateGroup(r.Context(), name)
	if err != nil {
		log.Printf("create group %q: %v", name, err)
		fail(w, r, "/admin/groups", "Couldn't create "+name+": "+friendlyErr(err))
		return
	}
	log.Printf("%s created group %q", u.ID, name)
	done(w, r, "/admin/groups/"+strconv.Itoa(g.ID), "Created "+name+". Now add some people.")
}

// groupFrom resolves the {id} path value to a visible group.
func (s *Server) groupFrom(w http.ResponseWriter, r *http.Request, u *user) (*dirView, directory.GroupWithMembers, bool) {
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return nil, directory.GroupWithMembers{}, false
	}
	id, _ := strconv.Atoi(r.PathValue("id"))
	g, ok := v.byGroup[id]
	if !ok {
		s.message(w, r, u, http.StatusNotFound, "Not found", "That group doesn't exist.")
		return nil, g, false
	}
	return v, g, true
}

func (s *Server) groupPage(w http.ResponseWriter, r *http.Request, u *user) {
	v, g, ok := s.groupFrom(w, r, u)
	if !ok {
		return
	}
	in := map[string]bool{}
	type member struct{ ID, Name string }
	var members, others []member
	for _, m := range g.Users {
		if !isService(m.ID) {
			in[m.ID] = true
			members = append(members, member{m.ID, orID(m.DisplayName, m.ID)})
		}
	}
	for _, p := range v.people() {
		if !in[p.ID] {
			others = append(others, member{p.ID, displayName(p)})
		}
	}
	isAdmins := g.ID == v.Admins
	var apps []store.App
	for _, a := range s.Store.View().Apps {
		if isAdmins || slices.Contains(a.Groups, g.ID) {
			apps = append(apps, a)
		}
	}
	s.render(w, r, u, http.StatusOK, "group.html", map[string]any{
		"Group": g, "Members": members, "Others": others, "Apps": apps, "IsAdmins": isAdmins,
	})
}

func (s *Server) groupRename(w http.ResponseWriter, r *http.Request, u *user) {
	v, g, ok := s.groupFrom(w, r, u)
	if !ok {
		return
	}
	back := "/admin/groups/" + strconv.Itoa(g.ID)
	if g.ID == v.Admins {
		fail(w, r, back, "The Admins group can't be renamed.")
		return
	}
	name, msg := cleanGroupName(r.FormValue("name"))
	if msg != "" {
		fail(w, r, back, msg)
		return
	}
	if err := s.Dir.RenameGroup(r.Context(), g.ID, name); err != nil {
		log.Printf("rename group %d: %v", g.ID, err)
		fail(w, r, back, "Couldn't rename: "+friendlyErr(err))
		return
	}
	done(w, r, back, "Renamed to "+name+".")
}

func (s *Server) groupAddMember(w http.ResponseWriter, r *http.Request, u *user) {
	_, g, ok := s.groupFrom(w, r, u)
	if !ok {
		return
	}
	back := "/admin/groups/" + strconv.Itoa(g.ID)
	uid := r.FormValue("user")
	if !validUID(uid) || isService(uid) {
		fail(w, r, back, "Pick someone to add.")
		return
	}
	if err := s.Dir.AddUserToGroup(r.Context(), uid, g.ID); err != nil {
		log.Printf("add %s to %d: %v", uid, g.ID, err)
		fail(w, r, back, "Couldn't add them: "+friendlyErr(err))
		return
	}
	log.Printf("%s added %s to %q", u.ID, uid, g.DisplayName)
	done(w, r, back, "Added "+uid+" to "+g.DisplayName+".")
}

func (s *Server) groupRemoveMember(w http.ResponseWriter, r *http.Request, u *user) {
	v, g, ok := s.groupFrom(w, r, u)
	if !ok {
		return
	}
	back := "/admin/groups/" + strconv.Itoa(g.ID)
	uid := r.PathValue("uid")
	if g.ID == v.Admins && uid == u.ID {
		fail(w, r, back, "You can't take yourself out of Admins. Ask another admin to do it.")
		return
	}
	if err := s.Dir.RemoveUserFromGroup(r.Context(), uid, g.ID); err != nil {
		log.Printf("remove %s from %d: %v", uid, g.ID, err)
		fail(w, r, back, "Couldn't remove them: "+friendlyErr(err))
		return
	}
	log.Printf("%s removed %s from %q", u.ID, uid, g.DisplayName)
	done(w, r, back, "Removed "+uid+" from "+g.DisplayName+".")
}

func (s *Server) groupDelete(w http.ResponseWriter, r *http.Request, u *user) {
	v, g, ok := s.groupFrom(w, r, u)
	if !ok {
		return
	}
	if g.ID == v.Admins {
		fail(w, r, "/admin/groups/"+strconv.Itoa(g.ID), "The Admins group can't be deleted.")
		return
	}
	if err := s.Dir.DeleteGroup(r.Context(), g.ID); err != nil {
		log.Printf("delete group %d: %v", g.ID, err)
		fail(w, r, "/admin/groups/"+strconv.Itoa(g.ID), "Couldn't delete: "+friendlyErr(err))
		return
	}
	// Apps no longer reference it.
	_ = s.Store.Update(func(st *store.State) error {
		for i := range st.Apps {
			st.Apps[i].Groups = slices.DeleteFunc(st.Apps[i].Groups, func(id int) bool { return id == g.ID })
		}
		return nil
	})
	log.Printf("%s deleted group %q", u.ID, g.DisplayName)
	done(w, r, "/admin/groups", "Deleted "+g.DisplayName+".")
}
