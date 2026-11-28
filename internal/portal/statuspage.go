package portal

import (
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"postern/internal/health"
	"postern/internal/history"
	"postern/internal/store"
)

// The status page answers "is it down, or is it me?" for the apps a person
// can use. A public version (no sign-in) shows only apps marked public.
// Maintenance windows are planned downtime: they show as notices and don't
// count as outages.

func (s *Server) statusRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /status", s.signedIn(s.statusPage))
	mux.HandleFunc("GET /status/public", s.publicStatus)
	mux.HandleFunc("GET /go/{id}", s.signedIn(s.launch))
	mux.HandleFunc("GET /admin/apps/maintenance", s.admin(s.maintenancePage))
	mux.HandleFunc("POST /admin/apps/maintenance", s.admin(s.maintenanceCreate))
	mux.HandleFunc("POST /admin/apps/maintenance/{id}/end", s.admin(s.maintenanceEnd))
	mux.HandleFunc("POST /admin/apps/{id}/public", s.admin(s.appPublic))
	mux.HandleFunc("POST /admin/apps/{id}/widget", s.admin(s.appWidget))
}

type statusRow struct {
	ID, Name, URL    string
	State, Label     string
	Detail           string
	Day, Week, Month string // uptime
	HasData          bool
	Since            string // for an ongoing outage
	Maint            *maintRow
	Strip            []stripSeg
	Public           bool
}

type maintRow struct {
	ID, Note, When, AppNames string
	Now                      bool
	From, To                 time.Time
}

func (s *Server) maintRows(st store.State, app string, now time.Time, includePast bool) []maintRow {
	names := map[string]string{}
	for _, a := range st.Apps {
		names[a.ID] = a.Name
	}
	var out []maintRow
	for _, m := range st.Maintenance {
		if !includePast && !m.To.After(now) {
			continue
		}
		if app != "" && len(m.Apps) > 0 && !slices.Contains(m.Apps, app) {
			continue
		}
		var an []string
		for _, id := range m.Apps {
			if n, ok := names[id]; ok {
				an = append(an, n)
			}
		}
		appNames := "All apps"
		if len(an) > 0 {
			appNames = strings.Join(an, ", ")
		}
		out = append(out, maintRow{ID: m.ID, Note: m.Note, When: span(m.From, m.To, now), AppNames: appNames,
			Now: !now.Before(m.From) && now.Before(m.To), From: m.From, To: m.To})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].From.Before(out[j].From) })
	return out
}

// span says when something happens, the way people say it.
func span(from, to, now time.Time) string {
	from, to = from.Local(), to.Local()
	day := func(t time.Time) string {
		y, m, d := now.Date()
		switch ty, tm, td := t.Date(); {
		case ty == y && tm == m && td == d:
			return "Today"
		case t.Sub(now) > 0 && t.Sub(now) < 48*time.Hour && td == now.AddDate(0, 0, 1).Day():
			return "Tomorrow"
		}
		return t.Format("Mon Jan 2")
	}
	if from.YearDay() == to.YearDay() && from.Year() == to.Year() {
		return day(from) + " " + from.Format("15:04") + "–" + to.Format("15:04")
	}
	return day(from) + " " + from.Format("15:04") + " → " + day(to) + " " + to.Format("15:04")
}

func (s *Server) statusRow(a store.App, st store.State, now time.Time) statusRow {
	h := s.Health.Get(a.ID)
	row := statusRow{ID: a.ID, Name: a.Name, URL: a.URL, State: string(h.State), Label: h.Label(), Detail: h.Detail, Public: a.Public}
	if h.State == health.Unknown {
		row.State = "none"
	}
	samples, _ := s.History.Range(a.ID, now.AddDate(0, 0, -30), now)
	for i, p := range []struct {
		d   time.Duration
		out *string
	}{{24 * time.Hour, &row.Day}, {7 * 24 * time.Hour, &row.Week}, {30 * 24 * time.Hour, &row.Month}} {
		from := now.Add(-p.d)
		segs, sum, inc := history.Analyze(samples, from, now, now)
		if sum.HasData {
			*p.out = pct(sum.Uptime)
			row.HasData = true
		} else {
			*p.out = "–"
		}
		if i == 0 {
			row.Strip = strip(segs, from, now)
			if len(inc) > 0 && inc[0].Ongoing {
				row.Since = ago(inc[0].From)
			}
		}
	}
	if m := st.InMaintenance(a.ID, now); m != nil {
		rows := s.maintRows(store.State{Apps: st.Apps, Maintenance: []store.Maintenance{*m}}, "", now, false)
		if len(rows) > 0 {
			row.Maint = &rows[0]
			if h.State == health.Down || h.State == health.Degraded {
				row.State, row.Label = history.Maint, "Maintenance"
			}
		}
	}
	return row
}

func (s *Server) statusPage(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	now := time.Now()
	var rows []statusRow
	var visible []string
	for _, a := range st.Apps {
		if canSee(u, a) {
			rows = append(rows, s.statusRow(a, st, now))
			visible = append(visible, a.ID)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return strings.ToLower(rows[i].Name) < strings.ToLower(rows[j].Name) })
	var maint []maintRow
	for _, m := range s.maintRows(st, "", now, false) {
		maint = append(maint, m)
	}
	maint = slices.DeleteFunc(maint, func(m maintRow) bool { return !s.maintVisible(st, m.ID, visible) })
	down := 0
	for _, r := range rows {
		if r.State == "down" || r.State == "degraded" {
			down++
		}
	}
	s.render(w, r, u, http.StatusOK, "status.html", map[string]any{
		"Rows": rows, "Maint": maint, "Down": down, "Public": false, "ClientIP": clientIP(r),
	})
}

func (s *Server) maintVisible(st store.State, id string, apps []string) bool {
	for _, m := range st.Maintenance {
		if m.ID != id {
			continue
		}
		if len(m.Apps) == 0 {
			return len(apps) > 0
		}
		for _, a := range m.Apps {
			if slices.Contains(apps, a) {
				return true
			}
		}
	}
	return false
}

func (s *Server) publicStatus(w http.ResponseWriter, r *http.Request) {
	st := s.Store.View()
	now := time.Now()
	var rows []statusRow
	var visible []string
	for _, a := range st.Apps {
		if a.Public {
			row := s.statusRow(a, st, now)
			row.URL, row.Detail = "", "" // only names and status in public
			rows = append(rows, row)
			visible = append(visible, a.ID)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return strings.ToLower(rows[i].Name) < strings.ToLower(rows[j].Name) })
	maint := slices.DeleteFunc(s.maintRows(st, "", now, false), func(m maintRow) bool { return !s.maintVisible(st, m.ID, visible) })
	for i := range maint {
		maint[i].AppNames = "" // may name apps that aren't public
	}
	down := 0
	for _, r := range rows {
		if r.State == "down" || r.State == "degraded" {
			down++
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, nil, http.StatusOK, "status.html", map[string]any{"Rows": rows, "Maint": maint, "Down": down, "Public": true})
}

// ---- maintenance windows ----

func (s *Server) maintenancePage(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	now := time.Now()
	all := s.maintRows(st, "", now, true)
	var upcoming, past []maintRow
	for _, m := range all {
		if m.To.After(now) {
			upcoming = append(upcoming, m)
		} else {
			past = append(past, m)
		}
	}
	slices.Reverse(past)
	if len(past) > 15 {
		past = past[:15]
	}
	start := now.Add(time.Hour).Truncate(time.Hour)
	s.render(w, r, u, http.StatusOK, "maintenance.html", map[string]any{
		"Apps": st.Apps, "Upcoming": upcoming, "Past": past,
		"FromValue": start.Format(dtLocal), "ToValue": start.Add(time.Hour).Format(dtLocal),
	})
}

func (s *Server) maintenanceCreate(w http.ResponseWriter, r *http.Request, u *user) {
	back := "/admin/apps/maintenance"
	from, err1 := time.ParseInLocation(dtLocal, r.FormValue("from"), time.Local)
	to, err2 := time.ParseInLocation(dtLocal, r.FormValue("to"), time.Local)
	if err1 != nil || err2 != nil || !to.After(from) {
		fail(w, r, back, "Pick a start and an end after it.")
		return
	}
	if to.Sub(from) > 14*24*time.Hour {
		fail(w, r, back, "Maintenance can last at most two weeks.")
		return
	}
	if to.Before(time.Now()) {
		fail(w, r, back, "That time is already over.")
		return
	}
	note := strings.TrimSpace(r.FormValue("note"))
	if utf8.RuneCountInString(note) > 200 {
		fail(w, r, back, "Keep the note under 200 characters.")
		return
	}
	r.ParseForm()
	st := s.Store.View()
	var apps []string
	for _, id := range r.Form["app"] {
		if st.App(id) != nil {
			apps = append(apps, id)
		}
	}
	m := store.Maintenance{ID: store.NewID(), Apps: apps, From: from, To: to, Note: note, By: u.ID, Created: time.Now()}
	s.Store.Update(func(st *store.State) error {
		st.Maintenance = append(st.Maintenance, m)
		// keep the list short: drop windows that ended over 90 days ago
		cut := time.Now().AddDate(0, 0, -90)
		st.Maintenance = slices.DeleteFunc(st.Maintenance, func(x store.Maintenance) bool { return x.To.Before(cut) })
		return nil
	})
	done(w, r, back, "Planned. People see a notice on their home page, and checks in that time don't count as outages.")
}

func (s *Server) maintenanceEnd(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	now := time.Now()
	s.Store.Update(func(st *store.State) error {
		for i, m := range st.Maintenance {
			if m.ID != id {
				continue
			}
			if m.From.After(now) {
				st.Maintenance = slices.Delete(st.Maintenance, i, i+1) // not started: cancel
			} else {
				st.Maintenance[i].To = now // started: end it now
			}
			return nil
		}
		return nil
	})
	done(w, r, "/admin/apps/maintenance", "Done.")
}

func (s *Server) appPublic(w http.ResponseWriter, r *http.Request, u *user) {
	a, ok := s.appFrom(w, r, u)
	if !ok {
		return
	}
	on := r.FormValue("public") == "1"
	s.Store.Update(func(st *store.State) error {
		if p := st.App(a.ID); p != nil {
			p.Public = on
		}
		return nil
	})
	msg := a.Name + " is no longer on the public status page."
	if on {
		msg = a.Name + " is on the public status page now. Only its name and status are shown."
	}
	done(w, r, "/admin/apps/"+a.ID, msg)
}
