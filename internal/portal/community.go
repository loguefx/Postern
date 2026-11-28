package portal

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"postern/internal/notify"
	"postern/internal/store"
)

// Announcements (banners on the home page) and the requests box (people ask
// the admins for things; admins answer).

func init() {
	funcs["requestKind"] = store.RequestKindLabel
	funcs["nl2br"] = func(s string) []string { return strings.Split(s, "\n") }
	funcs["dict"] = func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			if k, ok := kv[i].(string); ok {
				m[k] = kv[i+1]
			}
		}
		return m
	}
}

func (s *Server) communityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /requests", s.signedIn(s.requestsPage))
	mux.HandleFunc("POST /requests", s.signedIn(s.requestCreate))
	mux.HandleFunc("POST /requests/{id}", s.signedIn(s.requestUpdate))
	mux.HandleFunc("GET /admin/settings/announcements", s.admin(s.announcementsPage))
	mux.HandleFunc("POST /admin/settings/announcements", s.admin(s.announcementCreate))
	mux.HandleFunc("POST /admin/settings/announcements/{id}/delete", s.admin(s.announcementDelete))
	mux.HandleFunc("POST /announcements/{id}/dismiss", s.signedIn(s.announcementDismiss))
}

// ---- announcements ----

type banner struct {
	ID, Text, Level string
	Lines           []string
}

// bannersFor are the announcements a person sees and hasn't closed.
func (s *Server) bannersFor(u *user, st store.State) []banner {
	now := time.Now()
	gone := st.Dismissed[u.ID]
	var out []banner
	for _, a := range st.Announcements {
		if !a.Active(now) || slices.Contains(gone, a.ID) {
			continue
		}
		if len(a.Groups) > 0 && !u.IsAdmin() {
			ok := false
			for _, g := range a.Groups {
				ok = ok || u.Groups[g]
			}
			if !ok {
				continue
			}
		}
		lvl := a.Level
		if lvl == "" {
			lvl = "info"
		}
		out = append(out, banner{ID: a.ID, Text: a.Text, Level: lvl, Lines: strings.Split(a.Text, "\n")})
	}
	return out
}

func (s *Server) announcementsPage(w http.ResponseWriter, r *http.Request, u *user) {
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	st := s.Store.View()
	type row struct {
		store.Announcement
		GroupNames []string
		Live       bool
	}
	var rows []row
	for _, a := range st.Announcements {
		x := row{Announcement: a, Live: a.Active(time.Now())}
		for _, g := range a.Groups {
			x.GroupNames = append(x.GroupNames, v.groupName(g))
		}
		rows = append(rows, x)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Created.After(rows[j].Created) })
	s.render(w, r, u, http.StatusOK, "announcements.html", map[string]any{"Rows": rows, "Groups": v.Groups})
}

func (s *Server) announcementCreate(w http.ResponseWriter, r *http.Request, u *user) {
	back := "/admin/settings/announcements"
	text := strings.TrimSpace(strings.ReplaceAll(r.FormValue("text"), "\r\n", "\n"))
	if text == "" || utf8.RuneCountInString(text) > 500 {
		fail(w, r, back, "Write a message of up to 500 characters.")
		return
	}
	lvl := r.FormValue("level")
	if lvl != "good" && lvl != "warn" {
		lvl = "info"
	}
	var until time.Time
	if d := r.FormValue("days"); d != "" && d != "0" {
		var n int
		fmt.Sscan(d, &n)
		if n > 0 {
			until = time.Now().AddDate(0, 0, n)
		}
	}
	groups, err := s.validGroups(r.Context(), formInts(r, "group"))
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	a := store.Announcement{ID: store.NewID(), Text: text, Level: lvl, Groups: groups, Until: until, Created: time.Now(), By: u.ID}
	if err := s.Store.Update(func(st *store.State) error { st.Announcements = append(st.Announcements, a); return nil }); err != nil {
		fail(w, r, back, "Couldn't save.")
		return
	}
	done(w, r, back, "Posted. It's on everyone's home page now.")
}

func (s *Server) announcementDelete(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	s.Store.Update(func(st *store.State) error {
		st.Announcements = slices.DeleteFunc(st.Announcements, func(a store.Announcement) bool { return a.ID == id })
		for uid, ids := range st.Dismissed {
			st.Dismissed[uid] = slices.DeleteFunc(ids, func(x string) bool { return x == id })
		}
		return nil
	})
	done(w, r, "/admin/settings/announcements", "Removed.")
}

func (s *Server) announcementDismiss(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	s.Store.Update(func(st *store.State) error {
		if st.Dismissed == nil {
			st.Dismissed = map[string][]string{}
		}
		exists := slices.ContainsFunc(st.Announcements, func(a store.Announcement) bool { return a.ID == id })
		if exists && !slices.Contains(st.Dismissed[u.ID], id) {
			st.Dismissed[u.ID] = append(st.Dismissed[u.ID], id)
		}
		return nil
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ---- requests ----

type requestRow struct {
	store.Request
	ByName      string
	RepliedName string
	Mine        bool
}

func (s *Server) requestsPage(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	names := map[string]string{}
	name := func(id string) string {
		if id == "" {
			return ""
		}
		if n, ok := names[id]; ok {
			return n
		}
		n := id
		if p := s.loadUser(r.Context(), id); p != nil {
			n = p.Name
		}
		names[id] = n
		return n
	}
	show := r.URL.Query().Get("show")
	var open, closed []requestRow
	for _, q := range st.Requests {
		if !u.IsAdmin() && q.By != u.ID {
			continue
		}
		row := requestRow{Request: q, ByName: name(q.By), RepliedName: name(q.RepliedBy), Mine: q.By == u.ID}
		if q.Status == "open" {
			open = append(open, row)
		} else {
			closed = append(closed, row)
		}
	}
	sort.Slice(open, func(i, j int) bool { return open[i].Created.Before(open[j].Created) })
	sort.Slice(closed, func(i, j int) bool { return closed[i].Updated.After(closed[j].Updated) })
	if show != "all" && len(closed) > 20 {
		closed = closed[:20]
	}
	s.render(w, r, u, http.StatusOK, "requests.html", map[string]any{
		"Open": open, "Closed": closed, "Kinds": store.RequestKinds, "Kind": r.URL.Query().Get("kind"),
	})
}

func (s *Server) requestCreate(w http.ResponseWriter, r *http.Request, u *user) {
	text := strings.TrimSpace(strings.ReplaceAll(r.FormValue("text"), "\r\n", "\n"))
	kind := r.FormValue("kind")
	if store.RequestKindLabel(kind) == "Something else" {
		kind = "other"
	}
	if text == "" || utf8.RuneCountInString(text) > 2000 {
		fail(w, r, "/requests", "Say what you'd like, in up to 2000 characters.")
		return
	}
	mine := 0
	for _, q := range s.Store.View().Requests {
		if q.By == u.ID && q.Status == "open" {
			mine++
		}
	}
	if mine >= 20 && !u.IsAdmin() {
		fail(w, r, "/requests", "You have 20 open requests. Wait for some answers first.")
		return
	}
	now := time.Now()
	q := store.Request{ID: store.NewID(), Kind: kind, Text: text, By: u.ID, Status: "open", Created: now, Updated: now}
	if err := s.Store.Update(func(st *store.State) error { st.Requests = append(st.Requests, q); return nil }); err != nil {
		fail(w, r, "/requests", "Couldn't save your request.")
		return
	}
	s.notify(notify.Message{Kind: "request_new", Tags: "raising_hand", Title: u.Name + " asked: " + store.RequestKindLabel(kind),
		Body: trimBody(text), URL: s.link("/requests"), To: s.adminEmails(r.Context(), u.ID)})
	done(w, r, "/requests", "Sent. You'll see the answer here"+map[bool]string{true: " and by email.", false: "."}[u.Email != ""])
}

func (s *Server) requestUpdate(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	action := r.FormValue("action") // done, declined, reopen, cancel, reply
	reply := strings.TrimSpace(strings.ReplaceAll(r.FormValue("reply"), "\r\n", "\n"))
	if utf8.RuneCountInString(reply) > 2000 {
		fail(w, r, "/requests", "Replies can be up to 2000 characters.")
		return
	}
	var got store.Request
	err := s.Store.Update(func(st *store.State) error {
		for i := range st.Requests {
			q := &st.Requests[i]
			if q.ID != id {
				continue
			}
			if action == "cancel" {
				if q.By != u.ID && !u.IsAdmin() {
					return fmt.Errorf("not yours")
				}
				st.Requests = slices.Delete(st.Requests, i, i+1)
				got = store.Request{}
				return nil
			}
			if !u.IsAdmin() {
				return fmt.Errorf("admins only")
			}
			switch action {
			case "done", "declined":
				q.Status = action
			case "reopen":
				q.Status = "open"
			}
			if reply != "" {
				q.Reply, q.RepliedBy = reply, u.ID
			}
			q.Updated = time.Now()
			got = *q
			return nil
		}
		return fmt.Errorf("that request is gone")
	})
	if err != nil {
		fail(w, r, "/requests", "Couldn't change it: "+err.Error()+".")
		return
	}
	if got.ID == "" {
		done(w, r, "/requests", "Request removed.")
		return
	}
	if got.By != u.ID && (action == "done" || action == "declined" || reply != "") {
		word := map[string]string{"done": "done ✓", "declined": "declined"}[got.Status]
		title := "Your request: " + store.RequestKindLabel(got.Kind)
		if word != "" {
			title += " (" + word + ")"
		}
		body := trimBody(got.Text)
		if got.Reply != "" {
			body = u.Name + ": " + got.Reply + "\n\nYou asked: " + body
		}
		// The requester hears by email; the admins' push channel doesn't need it.
		if to := s.emailsFor([]string{got.By}, ""); len(to) > 0 {
			st := s.Store.View().Notify
			if st.HasEmail() && st.Enabled("request_reply") {
				m := notify.Message{Kind: "request_reply", Title: title, Body: body, URL: s.link("/requests"), To: to}
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					notify.SendEmailOnly(ctx, st, m)
				}()
			}
		}
	}
	done(w, r, "/requests", "Saved.")
}

// adminEmails are the email addresses of every admin except one person.
func (s *Server) adminEmails(ctx context.Context, except string) []string {
	v, err := s.loadDir(ctx)
	if err != nil {
		return nil
	}
	var ids []string
	for _, p := range v.people() {
		if isOwner(p) {
			ids = append(ids, p.ID)
			continue
		}
		for _, g := range p.Groups {
			if g.ID == v.Admins {
				ids = append(ids, p.ID)
			}
		}
	}
	return s.emailsFor(ids, except)
}
