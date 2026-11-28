package dns

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Activity remembers lookups: the most recent ones in full (for the live
// view) and per-day totals by device and name (for the charts and tables).
//
// Days are saved as <dir>/2026-11-27.json and deleted after the retention.
type Activity struct {
	dir  string
	keep time.Duration

	mu     sync.Mutex
	recent []Query // ring buffer
	next   int
	days   map[string]*Day
	dirty  map[string]bool
}

type Day struct {
	Date         string                `json:"date"` // local date, 2006-01-02
	Total        int                   `json:"total"`
	Blocked      int                   `json:"blocked"`
	Failed       int                   `json:"failed"`
	Hours        [24]int               `json:"hours"`
	HoursBlocked [24]int               `json:"hours_blocked"`
	Clients      map[string]*ClientDay `json:"clients"`
}

type ClientDay struct {
	Total        int                   `json:"total"`
	Blocked      int                   `json:"blocked"`
	Hours        [24]int               `json:"hours"`
	HoursBlocked [24]int               `json:"hours_blocked"`
	Last         int64                 `json:"last"`
	Names        map[string]*NameCount `json:"names"`
	Other        int                   `json:"other,omitempty"` // lookups past the per-day name cap
}

type NameCount struct {
	N    int   `json:"n"`
	B    int   `json:"b,omitempty"`
	Last int64 `json:"l"`
}

const (
	recentSize      = 5000
	namesPerClient  = 3000
	daysKeptInCache = 40
)

func OpenActivity(dir string, keep time.Duration) (*Activity, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Activity{dir: dir, keep: keep, recent: make([]Query, 0, recentSize), days: map[string]*Day{}, dirty: map[string]bool{}}, nil
}

func dateOf(t time.Time) string { return t.Local().Format("2006-01-02") }

var dateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// day returns the day's totals, loading it from disk if needed. Caller holds mu.
func (a *Activity) day(date string, create bool) *Day {
	if d, ok := a.days[date]; ok {
		return d
	}
	var d *Day
	if raw, err := os.ReadFile(filepath.Join(a.dir, date+".json")); err == nil {
		d = &Day{}
		if json.Unmarshal(raw, d) != nil {
			d = nil
		}
	}
	if d == nil {
		if !create {
			return nil
		}
		d = &Day{Date: date}
	}
	if d.Clients == nil {
		d.Clients = map[string]*ClientDay{}
	}
	if len(a.days) >= daysKeptInCache {
		for k := range a.days {
			if !a.dirty[k] && k != date {
				delete(a.days, k)
				break
			}
		}
	}
	a.days[date] = d
	return d
}

// Record adds one lookup.
func (a *Activity) Record(q Query) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.recent) < recentSize {
		a.recent = append(a.recent, q)
	} else {
		a.recent[a.next] = q
	}
	a.next = (a.next + 1) % recentSize

	date := dateOf(q.T)
	d := a.day(date, true)
	h := q.T.Local().Hour()
	d.Total++
	d.Hours[h]++
	c := d.Clients[q.Client]
	if c == nil {
		c = &ClientDay{Names: map[string]*NameCount{}}
		d.Clients[q.Client] = c
	}
	c.Total++
	c.Hours[h]++
	c.Last = q.T.Unix()
	if q.Blocked {
		d.Blocked++
		d.HoursBlocked[h]++
		c.Blocked++
		c.HoursBlocked[h]++
	}
	if q.Result == "failed" {
		d.Failed++
	}
	n := c.Names[q.Name]
	if n == nil {
		if len(c.Names) >= namesPerClient {
			c.Other++
			a.dirty[date] = true
			return
		}
		n = &NameCount{}
		c.Names[q.Name] = n
	}
	n.N++
	n.Last = q.T.Unix()
	if q.Blocked {
		n.B++
	}
	a.dirty[date] = true
}

// Flush saves changed days to disk.
func (a *Activity) Flush() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	var firstErr error
	for date := range a.dirty {
		d := a.days[date]
		if d == nil {
			continue
		}
		raw, err := json.Marshal(d)
		if err == nil {
			p := filepath.Join(a.dir, date+".json")
			if err = os.WriteFile(p+".tmp", raw, 0o600); err == nil {
				err = os.Rename(p+".tmp", p)
			}
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
		delete(a.dirty, date)
	}
	return firstErr
}

// Prune deletes days older than the retention.
func (a *Activity) Prune(now time.Time) {
	cutoff := dateOf(now.Add(-a.keep))
	ents, _ := os.ReadDir(a.dir)
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range ents {
		date, ok := strings.CutSuffix(e.Name(), ".json")
		if ok && dateRe.MatchString(date) && date < cutoff {
			os.Remove(filepath.Join(a.dir, e.Name()))
			delete(a.days, date)
		}
	}
}

// Recent returns up to n of the latest lookups, newest first, optionally for
// one device and/or only blocked ones.
func (a *Activity) Recent(client string, onlyBlocked bool, n int) []Query {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []Query
	size := len(a.recent)
	for i := 1; i <= size && len(out) < n; i++ {
		q := a.recent[(a.next-i+size*2)%size]
		if (client == "" || q.Client == client) && (!onlyBlocked || q.Blocked) {
			out = append(out, q)
		}
	}
	return out
}

// ---- summaries ----

type Bucket struct {
	Label   string // "14:00" or "Nov 27"
	Start   time.Time
	Total   int
	Blocked int
}

type ClientTotal struct {
	IP      string
	Total   int
	Blocked int
	Last    time.Time
	TopSite string
}

type NameTotal struct {
	Name    string
	Total   int
	Blocked int
	Last    time.Time
	Devices int // how many devices looked it up
}

type Summary struct {
	Days         int // 1 = today
	From         time.Time
	Total        int
	Blocked      int
	Failed       int
	Series       []Bucket // by hour for today, by day otherwise
	Clients      []ClientTotal
	Sites        []NameTotal // grouped by site, e.g. "netflix.com"
	Names        []NameTotal // full names, e.g. "occ-0-2433.1.nflxso.net"
	BlockedNames []NameTotal
}

// Summarize totals the last `days` days (1 = today), optionally for one device.
func (a *Activity) Summarize(now time.Time, days int, client string) Summary {
	if days < 1 {
		days = 1
	}
	now = now.Local()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
	s := Summary{Days: days, From: today.AddDate(0, 0, -(days - 1))}

	a.mu.Lock()
	defer a.mu.Unlock()
	clients := map[string]*ClientTotal{}
	type agg struct {
		NameTotal
		devices map[string]bool
	}
	names, sites := map[string]*agg{}, map[string]*agg{}
	clientSites := map[string]map[string]int{}
	add := func(m map[string]*agg, key, dev string, n *NameCount) {
		x := m[key]
		if x == nil {
			x = &agg{NameTotal: NameTotal{Name: key}, devices: map[string]bool{}}
			m[key] = x
		}
		x.Total += n.N
		x.Blocked += n.B
		if t := time.Unix(n.Last, 0); t.After(x.Last) {
			x.Last = t
		}
		x.devices[dev] = true
	}
	if days == 1 {
		for h := 0; h < 24; h++ {
			st := today.Add(time.Duration(h) * time.Hour)
			s.Series = append(s.Series, Bucket{Label: st.Format("15:04"), Start: st})
		}
	}
	for i := 0; i < days; i++ {
		dt := s.From.AddDate(0, 0, i)
		b := Bucket{Label: dt.Format("Jan 2"), Start: dt}
		d := a.day(dt.Format("2006-01-02"), false)
		if d == nil {
			if days > 1 {
				s.Series = append(s.Series, b)
			}
			continue
		}
		for ip, c := range d.Clients {
			if client != "" && ip != client {
				continue
			}
			s.Total += c.Total
			s.Blocked += c.Blocked
			b.Total += c.Total
			b.Blocked += c.Blocked
			if days == 1 {
				for h := 0; h < 24; h++ {
					s.Series[h].Total += c.Hours[h]
					s.Series[h].Blocked += c.HoursBlocked[h]
				}
			}
			ct := clients[ip]
			if ct == nil {
				ct = &ClientTotal{IP: ip}
				clients[ip] = ct
				clientSites[ip] = map[string]int{}
			}
			ct.Total += c.Total
			ct.Blocked += c.Blocked
			if t := time.Unix(c.Last, 0); t.After(ct.Last) {
				ct.Last = t
			}
			for name, n := range c.Names {
				add(names, name, ip, n)
				site := Site(name)
				add(sites, site, ip, n)
				clientSites[ip][site] += n.N
			}
		}
		if client == "" {
			s.Failed += d.Failed
		}
		if days > 1 {
			s.Series = append(s.Series, b)
		}
	}
	for ip, ct := range clients {
		best, bestN := "", 0
		for site, n := range clientSites[ip] {
			if n > bestN || n == bestN && site < best {
				best, bestN = site, n
			}
		}
		ct.TopSite = best
		s.Clients = append(s.Clients, *ct)
	}
	sort.Slice(s.Clients, func(i, j int) bool {
		if s.Clients[i].Total != s.Clients[j].Total {
			return s.Clients[i].Total > s.Clients[j].Total
		}
		return s.Clients[i].IP < s.Clients[j].IP
	})
	flat := func(m map[string]*agg, keep func(NameTotal) bool, limit int) []NameTotal {
		var out []NameTotal
		for _, x := range m {
			x.Devices = len(x.devices)
			if keep == nil || keep(x.NameTotal) {
				out = append(out, x.NameTotal)
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Total != out[j].Total {
				return out[i].Total > out[j].Total
			}
			return out[i].Name < out[j].Name
		})
		if len(out) > limit {
			out = out[:limit]
		}
		return out
	}
	s.Sites = flat(sites, nil, 50)
	s.Names = flat(names, nil, 100)
	s.BlockedNames = flat(names, func(n NameTotal) bool { return n.Blocked > 0 }, 30)
	return s
}

// secondLevel are country-code second levels, so "bbc.co.uk" stays together.
var secondLevel = map[string]bool{"co": true, "com": true, "net": true, "org": true, "gov": true, "ac": true, "edu": true, "ne": true, "or": true, "go": true}

// Site groups a name by the part people recognize: "netflix.com" for
// "api-global.netflix.com". Reverse lookups are grouped together.
func Site(name string) string {
	if strings.HasSuffix(name, ".arpa") {
		return "reverse lookups (.arpa)"
	}
	parts := strings.Split(name, ".")
	n := len(parts)
	switch {
	case n <= 2:
		return name
	case len(parts[n-1]) == 2 && secondLevel[parts[n-2]]:
		return strings.Join(parts[n-3:], ".")
	}
	return strings.Join(parts[n-2:], ".")
}

// DayUse is one device's activity on one day: lookups, and how many hours
// had real use (enough lookups that someone was likely using it).
type DayUse struct {
	Date    time.Time
	Lookups int
	Hours   int
	ByHour  [24]int
}

// activeHourMin is the lookups in an hour that count as "in use"; idle
// phones and TVs still look things up a little every hour.
const activeHourMin = 60

// Usage returns the last `days` days for the given devices (by address), oldest first.
func (a *Activity) Usage(now time.Time, days int, clients []string) []DayUse {
	now = now.Local()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []DayUse
	for i := days - 1; i >= 0; i-- {
		dt := today.AddDate(0, 0, -i)
		u := DayUse{Date: dt}
		if d := a.day(dt.Format("2006-01-02"), false); d != nil {
			for _, ip := range clients {
				if c := d.Clients[ip]; c != nil {
					u.Lookups += c.Total
					for h, n := range c.Hours {
						u.ByHour[h] += n
					}
				}
			}
		}
		for _, n := range u.ByHour {
			if n >= activeHourMin {
				u.Hours++
			}
		}
		out = append(out, u)
	}
	return out
}
