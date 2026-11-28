package portal

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Launches counts how often each app is opened from the home page, per day
// and per person, so you can see which apps people actually use. Kept for
// 90 days in data/launches.json.

type launchLog struct {
	mu    sync.Mutex
	path  string
	Days  map[string]map[string]map[string]int `json:"days"` // date -> app -> user -> count
	dirty bool
}

func openLaunches(dir string) *launchLog {
	l := &launchLog{Days: map[string]map[string]map[string]int{}}
	if dir == "" {
		return l
	}
	l.path = filepath.Join(dir, "launches.json")
	if raw, err := os.ReadFile(l.path); err == nil {
		json.Unmarshal(raw, l)
		if l.Days == nil {
			l.Days = map[string]map[string]map[string]int{}
		}
	}
	return l
}

func (l *launchLog) add(app, uid string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	d := now.Local().Format("2006-01-02")
	if l.Days[d] == nil {
		l.Days[d] = map[string]map[string]int{}
	}
	if l.Days[d][app] == nil {
		l.Days[d][app] = map[string]int{}
	}
	l.Days[d][app][uid]++
	l.dirty = true
}

// save writes the file if anything changed, and drops days past 90.
func (l *launchLog) save(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.AddDate(0, 0, -90).Format("2006-01-02")
	for d := range l.Days {
		if d < cutoff {
			delete(l.Days, d)
			l.dirty = true
		}
	}
	if !l.dirty || l.path == "" {
		return
	}
	raw, _ := json.Marshal(l)
	tmp := l.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		log.Printf("launches: %v", err)
		return
	}
	os.Rename(tmp, l.path)
	l.dirty = false
}

type appUse struct {
	Opens  int
	People int
	Top    []personUse // most opens first
	Last   string      // date of the last open
}

type personUse struct {
	ID    string
	Name  string
	Opens int
}

// use totals the last `days` days for every app.
func (l *launchLog) use(now time.Time, days int) map[string]*appUse {
	l.mu.Lock()
	defer l.mu.Unlock()
	from := now.AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	per := map[string]map[string]int{}
	out := map[string]*appUse{}
	for d, apps := range l.Days {
		if d < from {
			continue
		}
		for app, users := range apps {
			if per[app] == nil {
				per[app] = map[string]int{}
			}
			a := out[app]
			if a == nil {
				a = &appUse{}
				out[app] = a
			}
			if d > a.Last {
				a.Last = d
			}
			for u, n := range users {
				per[app][u] += n
				a.Opens += n
			}
		}
	}
	for app, users := range per {
		a := out[app]
		a.People = len(users)
		for u, n := range users {
			a.Top = append(a.Top, personUse{ID: u, Opens: n})
		}
		sort.Slice(a.Top, func(i, j int) bool { return a.Top[i].Opens > a.Top[j].Opens })
	}
	return out
}

// forget removes an app's counts (when the app is removed).
func (l *launchLog) forget(app string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, apps := range l.Days {
		delete(apps, app)
	}
	l.dirty = true
}

// ---- the /go/{id} link on home page tiles ----

func (s *Server) launch(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	a := st.App(r.PathValue("id"))
	if a == nil || !canSee(u, *a) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.launches.add(a.ID, u.ID, time.Now())
	http.Redirect(w, r, a.URL, http.StatusFound)
}

func (s *Server) RunLaunchSaver(stop <-chan struct{}) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			s.launches.save(time.Now())
			return
		case <-t.C:
			s.launches.save(time.Now())
		}
	}
}

// appUseFor is the app page's "who uses it" card: the last 30 days.
func (s *Server) appUseFor(ctx context.Context, app string) *appUse {
	u := s.launches.use(time.Now(), 30)[app]
	if u == nil {
		return nil
	}
	for i := range u.Top {
		u.Top[i].Name = u.Top[i].ID
		if p := s.loadUser(ctx, u.Top[i].ID); p != nil {
			u.Top[i].Name = p.Name
		}
	}
	if len(u.Top) > 8 {
		u.Top = u.Top[:8]
	}
	return u
}
