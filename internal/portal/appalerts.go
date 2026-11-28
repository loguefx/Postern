package portal

import (
	"context"
	"fmt"
	"sync"
	"time"

	"postern/internal/health"
	"postern/internal/notify"
)

// App down alerts: a notification when an app has been down for a while,
// and another when it's back. Planned maintenance stays quiet.

const downAfter = 2 * time.Minute

type appAlert struct {
	since   time.Time // first failed check of this outage
	alerted bool
	detail  string
}

type appAlerts struct {
	mu sync.Mutex
	by map[string]*appAlert
}

// AppChecked is called by the health checker after every check.
func (s *Server) AppChecked(id string, st health.Status) {
	view := s.Store.View()
	a := view.App(id)
	if a == nil {
		return
	}
	bad := st.State == health.Down || st.State == health.Degraded
	maint := view.InMaintenance(id, st.Checked) != nil
	now := st.Checked

	s.appAlerts.mu.Lock()
	if s.appAlerts.by == nil {
		s.appAlerts.by = map[string]*appAlert{}
	}
	cur := s.appAlerts.by[id]
	var send *notify.Message
	switch {
	case bad && cur == nil:
		s.appAlerts.by[id] = &appAlert{since: now, detail: st.Detail}
	case bad && !cur.alerted && !maint && now.Sub(cur.since) >= downAfter:
		cur.alerted, cur.detail = true, st.Detail
		word := "is down"
		if st.State == health.Degraded {
			word = "is having problems"
		}
		send = &notify.Message{Kind: "app_down", Tags: "rotating_light", Title: a.Name + " " + word,
			Body: fmt.Sprintf("%s has been %s for %s. %s", a.Name, map[bool]string{true: "having problems", false: "down"}[st.State == health.Degraded], human(now.Sub(cur.since)), st.Detail),
			URL:  s.link("/admin/apps/" + id + "/history")}
	case !bad && cur != nil:
		if cur.alerted {
			send = &notify.Message{Kind: "app_down", Tags: "white_check_mark", Title: a.Name + " is back",
				Body: fmt.Sprintf("%s is answering again after %s down (%s → %s). It said: %s", a.Name, human(now.Sub(cur.since)),
					cur.since.Local().Format("15:04"), now.Local().Format("15:04"), cur.detail),
				URL: s.link("/admin/apps/" + id + "/history")}
		}
		delete(s.appAlerts.by, id)
	}
	s.appAlerts.mu.Unlock()
	if send != nil {
		send.To = s.adminEmails(context.Background(), "")
		s.notify(*send)
		action := map[bool]string{true: "App is back", false: "App went down"}[!bad]
		s.audit.add(auditEntry{User: "postern", Area: "apps", Action: action, Target: a.Name, Detail: send.Body, OK: !bad})
	}
}
