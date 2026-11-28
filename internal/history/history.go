// Package history records every status check and answers "what happened when?".
//
// Storage is one JSON-lines file per app per UTC day:
// <dir>/<app id>/2026-11-27.jsonl. Files older than the retention are pruned.
package history

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"
)

// Check results, worst last.
const (
	Up       = "up"
	Slow     = "slow"
	Degraded = "degraded" // answered with a server error
	Down     = "down"     // no answer
	NoData   = "none"     // Postern wasn't checking (e.g. it was off)
	Maint    = "maint"    // down during planned maintenance: not an outage
)

// Interval is how often apps are checked; a longer silence counts as "no data".
const Interval = 30 * time.Second

const gapAfter = 3 * Interval

type Sample struct {
	T    int64  `json:"t"` // unix seconds
	S    string `json:"s"`
	Ms   int64  `json:"ms,omitempty"`
	Code int    `json:"c,omitempty"`
	Note string `json:"n,omitempty"` // why it was down
}

func (s Sample) Time() time.Time { return time.Unix(s.T, 0) }

type Store struct {
	dir  string
	keep time.Duration
	mu   sync.Mutex
}

func Open(dir string, keep time.Duration) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir, keep: keep}, nil
}

var idRe = regexp.MustCompile(`^[0-9a-f]{1,32}$`)

func (s *Store) appDir(app string) (string, error) {
	if !idRe.MatchString(app) {
		return "", fmt.Errorf("history: bad app id %q", app)
	}
	return filepath.Join(s.dir, app), nil
}

func dayFile(dir string, t time.Time) string {
	return filepath.Join(dir, t.UTC().Format("2006-01-02")+".jsonl")
}

func (s *Store) Append(app string, smp Sample) error {
	dir, err := s.appDir(app)
	if err != nil {
		return err
	}
	line, err := json.Marshal(smp)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(dayFile(dir, smp.Time()), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// Range returns samples in [from, to), plus the one just before from (so the
// state at the start of the range is known), oldest first.
func (s *Store) Range(app string, from, to time.Time) ([]Sample, error) {
	dir, err := s.appDir(app)
	if err != nil {
		return nil, err
	}
	start := from.Add(-gapAfter)
	var out []Sample
	for d := start.UTC().Truncate(24 * time.Hour); d.Before(to); d = d.Add(24 * time.Hour) {
		f, err := os.Open(dayFile(dir, d))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var smp Sample
			if json.Unmarshal(sc.Bytes(), &smp) != nil {
				continue // a torn last line after a crash
			}
			if t := smp.Time(); !t.Before(start) && t.Before(to) {
				out = append(out, smp)
			}
		}
		f.Close()
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].T < out[j].T })
	return out, nil
}

// Remove deletes an app's history (when the app is removed from Postern).
func (s *Store) Remove(app string) error {
	dir, err := s.appDir(app)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return os.RemoveAll(dir)
}

// Prune deletes day files older than the retention period.
func (s *Store) Prune(now time.Time) {
	cutoff := now.Add(-s.keep).UTC().Format("2006-01-02")
	apps, _ := os.ReadDir(s.dir)
	for _, a := range apps {
		days, _ := os.ReadDir(filepath.Join(s.dir, a.Name()))
		for _, d := range days {
			if name := d.Name(); len(name) >= 10 && name[:10] < cutoff {
				os.Remove(filepath.Join(s.dir, a.Name(), name))
			}
		}
	}
}

// ---- analysis ----

// Seg is a stretch of time in one state.
type Seg struct {
	From, To time.Time
	State    string
	Note     string // first reason seen (for down/degraded)
	Code     int
}

func (g Seg) Duration() time.Duration { return g.To.Sub(g.From) }

// Segments turns samples into continuous stretches covering [from, to).
// Each check speaks for the time until the next one (at most gapAfter);
// anything uncovered is NoData.
func Segments(samples []Sample, from, to time.Time) []Seg {
	var segs []Seg
	add := func(a, b time.Time, state, note string, code int) {
		if a.Before(from) {
			a = from
		}
		if b.After(to) {
			b = to
		}
		if !b.After(a) {
			return
		}
		if n := len(segs); n > 0 && segs[n-1].State == state && !segs[n-1].To.Before(a) {
			segs[n-1].To = b
			return
		}
		if n := len(segs); n > 0 && segs[n-1].To.Before(a) {
			segs = append(segs, Seg{From: segs[n-1].To, To: a, State: NoData})
		} else if n == 0 && a.After(from) {
			segs = append(segs, Seg{From: from, To: a, State: NoData})
		}
		segs = append(segs, Seg{From: a, To: b, State: state, Note: note, Code: code})
	}
	for i, smp := range samples {
		start := smp.Time()
		end := start.Add(gapAfter)
		if i+1 < len(samples) {
			if next := samples[i+1].Time(); next.Before(end) {
				end = next
			}
		}
		add(start, end, smp.S, smp.Note, smp.Code)
	}
	if len(segs) == 0 {
		return []Seg{{From: from, To: to, State: NoData}}
	}
	if last := segs[len(segs)-1]; last.To.Before(to) {
		segs = append(segs, Seg{From: last.To, To: to, State: NoData})
	}
	return segs
}

type Incident struct {
	From, To time.Time
	State    string // worst state during it
	Note     string
	Code     int
	Ongoing  bool
}

func (i Incident) Duration() time.Duration { return i.To.Sub(i.From) }

type Summary struct {
	HasData  bool
	Covered  time.Duration // time with checks
	Bad      time.Duration // down or having problems
	Uptime   float64       // percent of covered time that was fine
	Outages  int
	Longest  time.Duration
	AvgMs    int64
	MaxMs    int64
	Checks   int
	LastSeen time.Time
}

func bad(state string) bool { return state == Down || state == Degraded }

// Analyze summarizes a period. now marks whether an outage is still going.
func Analyze(samples []Sample, from, to, now time.Time) ([]Seg, Summary, []Incident) {
	segs := Segments(samples, from, to)
	var sum Summary
	var inc []Incident
	for _, g := range segs {
		if g.State == NoData {
			continue
		}
		sum.Covered += g.Duration()
		if bad(g.State) {
			sum.Bad += g.Duration()
			if n := len(inc); n > 0 && !inc[n-1].To.Before(g.From) {
				inc[n-1].To = g.To
				if g.State == Down {
					inc[n-1].State = Down
				}
				continue
			}
			inc = append(inc, Incident{From: g.From, To: g.To, State: g.State, Note: g.Note, Code: g.Code})
		}
	}
	for i := range inc {
		if d := inc[i].Duration(); d > sum.Longest {
			sum.Longest = d
		}
		if !inc[i].To.Before(to) && !to.Before(now.Add(-gapAfter)) {
			inc[i].Ongoing = true
		}
	}
	sum.Outages = len(inc)
	sum.HasData = sum.Covered > 0
	if sum.HasData {
		sum.Uptime = 100 * float64(sum.Covered-sum.Bad) / float64(sum.Covered)
	}
	var total, n int64
	for _, smp := range samples {
		t := smp.Time()
		if t.Before(from) || !t.Before(to) {
			continue
		}
		sum.Checks++
		sum.LastSeen = t
		if smp.S != Down && smp.Ms > 0 {
			total += smp.Ms
			n++
			if smp.Ms > sum.MaxMs {
				sum.MaxMs = smp.Ms
			}
		}
	}
	if n > 0 {
		sum.AvgMs = total / n
	}
	// Newest first reads best in a "what happened" list.
	sort.Slice(inc, func(i, j int) bool { return inc[i].From.After(inc[j].From) })
	return segs, sum, inc
}

// Point is the average response time of the answered checks in one time bucket.
type Point struct {
	T  time.Time
	Ms int64
	N  int // 0 = no answered checks (a gap in the line)
}

func Buckets(samples []Sample, from, to time.Time, step time.Duration) []Point {
	n := int(to.Sub(from) / step)
	if to.Sub(from)%step != 0 {
		n++
	}
	if n <= 0 {
		return nil
	}
	pts := make([]Point, n)
	sums := make([]int64, n)
	for i := range pts {
		pts[i].T = from.Add(time.Duration(i) * step)
	}
	for _, smp := range samples {
		t := smp.Time()
		if t.Before(from) || !t.Before(to) || smp.S == Down || smp.Ms <= 0 {
			continue
		}
		i := int(t.Sub(from) / step)
		sums[i] += smp.Ms
		pts[i].N++
	}
	for i := range pts {
		if pts[i].N > 0 {
			pts[i].Ms = sums[i] / int64(pts[i].N)
		}
	}
	return pts
}

// StepFor picks a bucket size that gives a few hundred points for a period.
func StepFor(d time.Duration) time.Duration {
	switch {
	case d <= 26*time.Hour:
		return 5 * time.Minute
	case d <= 8*24*time.Hour:
		return 30 * time.Minute
	case d <= 32*24*time.Hour:
		return 2 * time.Hour
	}
	return 6 * time.Hour
}
