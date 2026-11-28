package portal

import (
	"encoding/json"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"postern/internal/history"
	"postern/internal/store"
)

// ---- words for states (always shown with an icon, never color alone) ----

func stateIcon(s string) string {
	switch s {
	case history.Up:
		return "✓"
	case history.Slow:
		return "◷"
	case history.Degraded:
		return "!"
	case history.Down:
		return "✕"
	case history.Maint:
		return "🔧"
	}
	return "–"
}

func stateWord(s string) string {
	switch s {
	case history.Up:
		return "Up"
	case history.Slow:
		return "Slow"
	case history.Degraded:
		return "Having problems"
	case history.Down:
		return "Down"
	case history.Maint:
		return "Maintenance"
	}
	return "No data"
}

// human formats a duration the way people say it.
func human(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < 10*time.Minute:
		m, sec := int(d.Minutes()), int(d.Seconds())%60
		if sec == 0 {
			return fmt.Sprintf("%d min", m)
		}
		return fmt.Sprintf("%d min %d s", m, sec)
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Round(time.Minute).Minutes()))
	case d < 24*time.Hour:
		h, m := int(d.Hours()), int(d.Minutes())%60
		if m == 0 {
			return fmt.Sprintf("%d h", h)
		}
		return fmt.Sprintf("%d h %d min", h, m)
	}
	days, h := int(d.Hours())/24, int(d.Hours())%24
	if h == 0 {
		return fmt.Sprintf("%d days", days)
	}
	return fmt.Sprintf("%d days %d h", days, h)
}

func pct(p float64) string {
	switch {
	case p >= 100:
		return "100%"
	case p >= 99.95:
		return "99.9%" // never round a real outage up to 100%
	case p >= 10:
		return fmt.Sprintf("%.1f%%", math.Floor(p*10)/10)
	}
	return fmt.Sprintf("%.1f%%", p)
}

// ---- the selected period ----

type period struct {
	From, To time.Time
	Key      string // "24h", "7d", "30d", "90d", "day", "custom"
	Day      string // YYYY-MM-DD when Key == "day"
	Label    string
}

var presets = []struct {
	Key, Label string
	D          time.Duration
}{
	{"24h", "Last 24 hours", 24 * time.Hour},
	{"7d", "Last 7 days", 7 * 24 * time.Hour},
	{"30d", "Last 30 days", 30 * 24 * time.Hour},
	{"90d", "Last 90 days", 90 * 24 * time.Hour},
}

const dtLocal = "2006-01-02T15:04"

func parsePeriod(r *http.Request, now time.Time) (period, string) {
	q := r.URL.Query()
	loc := now.Location()
	if d := q.Get("day"); d != "" {
		day, err := time.ParseInLocation("2006-01-02", d, loc)
		if err != nil || day.After(now) {
			return defaultPeriod(now), "That day isn't valid."
		}
		to := day.AddDate(0, 0, 1)
		if to.After(now) {
			to = now
		}
		return period{From: day, To: to, Key: "day", Day: d, Label: day.Format("Monday, January 2")}, ""
	}
	if f, t := q.Get("from"), q.Get("to"); f != "" || t != "" {
		from, e1 := time.ParseInLocation(dtLocal, f, loc)
		to, e2 := time.ParseInLocation(dtLocal, t, loc)
		switch {
		case e1 != nil || e2 != nil:
			return defaultPeriod(now), "Pick both a start and an end."
		case !to.After(from):
			return defaultPeriod(now), "The end has to be after the start."
		case to.Sub(from) > 92*24*time.Hour:
			return defaultPeriod(now), "Pick at most 92 days at a time."
		}
		if to.After(now) {
			to = now
		}
		return period{From: from, To: to, Key: "custom", Label: rangeLabel(from, to)}, ""
	}
	for _, p := range presets {
		if q.Get("range") == p.Key {
			return period{From: now.Add(-p.D), To: now, Key: p.Key, Label: p.Label}, ""
		}
	}
	return defaultPeriod(now), ""
}

func defaultPeriod(now time.Time) period {
	return period{From: now.Add(-24 * time.Hour), To: now, Key: "24h", Label: "Last 24 hours"}
}

func rangeLabel(from, to time.Time) string {
	if from.YearDay() == to.YearDay() && from.Year() == to.Year() {
		return from.Format("Jan 2, 15:04") + " – " + to.Format("15:04")
	}
	return from.Format("Jan 2, 15:04") + " – " + to.Format("Jan 2, 15:04")
}

// timeFmt picks how precise time labels should be for a period.
func timeFmt(d time.Duration) string {
	if d <= 26*time.Hour {
		return "15:04"
	}
	return "Jan 2 15:04"
}

func tickFmt(d time.Duration) string {
	if d <= 26*time.Hour {
		return "15:04"
	}
	return "Jan 2"
}

func ticks(from, to time.Time, n int) []string {
	f := tickFmt(to.Sub(from))
	out := make([]string, n)
	for i := range n {
		out[i] = from.Add(time.Duration(float64(to.Sub(from)) * float64(i) / float64(n-1))).Format(f)
	}
	return out
}

// ---- timeline strip ----

type stripSeg struct {
	State, Tip string
	Grow       float64
}

// stripState keeps the timeline to what matters: up or down. Slow answers
// count as up; server errors and timeouts count as down.
func stripState(s string) string {
	switch s {
	case history.Slow:
		return history.Up
	case history.Degraded:
		return history.Down
	}
	return s
}

// stripStates is the legend: up and down, plus maintenance when there was some.
func stripStates(segs []history.Seg) []string {
	out := []string{history.Up, history.Down}
	for _, g := range segs {
		if g.State == history.Maint {
			return append(out, history.Maint)
		}
	}
	return out
}

func strip(segs []history.Seg, from, to time.Time) []stripSeg {
	f := timeFmt(to.Sub(from))
	total := float64(to.Sub(from))
	var merged []history.Seg
	for _, g := range segs {
		g.State = stripState(g.State)
		if n := len(merged); n > 0 && merged[n-1].State == g.State && !merged[n-1].To.Before(g.From) {
			merged[n-1].To = g.To
			if merged[n-1].Note == "" {
				merged[n-1].Note = g.Note
			}
			continue
		}
		merged = append(merged, g)
	}
	var out []stripSeg
	for _, g := range merged {
		tip := fmt.Sprintf("%s %s · %s → %s (%s)", stateIcon(g.State), stateWord(g.State),
			g.From.Format(f), g.To.Format(f), human(g.Duration()))
		if g.Note != "" {
			tip += " · " + g.Note
		}
		out = append(out, stripSeg{State: g.State, Tip: tip, Grow: math.Round(10000*float64(g.Duration())/total) / 100})
	}
	return out
}

// ---- response-time chart (server-rendered SVG) ----

type chart struct {
	SVG    template.HTML
	YTicks []string // top to bottom
	XTicks []string
	Points template.JS // [[label, ms|null], ...] for the hover readout
	Rows   []chartRow  // table view
	Empty  bool
	Top    int64 // value at the top of the y axis, in ms
}

type chartRow struct {
	When   string
	Ms     int64
	Checks int
}

var niceSteps = []int64{10, 20, 50, 100, 200, 500, 1000, 2000, 5000}

func niceMax(v int64) int64 {
	for _, s := range niceSteps {
		if v <= s {
			return s
		}
	}
	return (v/1000 + 1) * 1000
}

func msLabel(v int64) string {
	if v >= 1000 {
		return fmt.Sprintf("%g s", float64(v)/1000)
	}
	return fmt.Sprintf("%d ms", v)
}

func responseChart(pts []history.Point, from, to time.Time) chart {
	const W, H = 1000.0, 200.0
	c := chart{XTicks: ticks(from, to, 5), Empty: true}
	var max int64
	for _, p := range pts {
		if p.N > 0 {
			c.Empty = false
			if p.Ms > max {
				max = p.Ms
			}
		}
	}
	top := niceMax(int64(float64(max) * 1.1))
	c.Top = top
	c.YTicks = []string{msLabel(top), msLabel(top / 2), "0"}

	f := timeFmt(to.Sub(from))
	var b strings.Builder
	fmt.Fprintf(&b, `<svg viewBox="0 0 %g %g" preserveAspectRatio="none" aria-hidden="true">`, W, H)
	for _, y := range []float64{0, H / 2, H} {
		fmt.Fprintf(&b, `<line class="grid" x1="0" x2="%g" y1="%g" y2="%g"/>`, W, y, y)
	}
	var path strings.Builder
	pen := false
	readout := make([][2]any, len(pts))
	n := float64(len(pts) - 1)
	if n < 1 {
		n = 1
	}
	for i, p := range pts {
		label := p.T.Format(f)
		if p.N == 0 {
			pen = false
			readout[i] = [2]any{label, nil}
			continue
		}
		readout[i] = [2]any{label, p.Ms}
		x := W * float64(i) / n
		y := H - H*float64(p.Ms)/float64(top)
		if y < 1 {
			y = 1
		}
		if pen {
			fmt.Fprintf(&path, "L%.1f %.1f", x, y)
		} else {
			fmt.Fprintf(&path, "M%.1f %.1f", x, y)
			// a lone point still needs to be visible
			fmt.Fprintf(&path, "L%.1f %.1f", x+0.01, y)
		}
		pen = true
		c.Rows = append(c.Rows, chartRow{When: label, Ms: p.Ms, Checks: p.N})
	}
	fmt.Fprintf(&b, `<path class="line" d="%s"/></svg>`, path.String())
	c.SVG = template.HTML(b.String())
	js, _ := json.Marshal(readout)
	c.Points = template.JS(js)
	return c
}

// ---- calendar ----

type calDay struct {
	Num      int
	Date     string // YYYY-MM-DD
	Class    string // none, good, warning, serious, critical, future
	Icon     string
	Label    string // short, inside the cell
	Tip      string // full sentence
	Selected bool
}

type calendar struct {
	Title       string
	Prev, Next  template.URL // links to the previous/next month, keeping the period; "" if none
	Weeks       [][]calDay
	WeekdayHead []string
}

func severity(sum history.Summary) (string, string) {
	switch {
	case !sum.HasData:
		return "none", ""
	case sum.Bad == 0:
		return "good", "✓"
	case sum.Bad < 5*time.Minute:
		return "warning", "!"
	case sum.Bad < time.Hour:
		return "serious", "!"
	}
	return "critical", "✕"
}

func (s *Server) calendar(a store.App, month time.Time, now time.Time, selected string, keep url.Values) calendar {
	loc := now.Location()
	first := time.Date(month.Year(), month.Month(), 1, 0, 0, 0, 0, loc)
	next := first.AddDate(0, 1, 0)
	end := next
	if end.After(now) {
		end = now
	}
	samples, _ := s.History.Range(a.ID, first, end)

	cal := calendar{Title: first.Format("January 2006"), WeekdayHead: []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}}
	link := func(m time.Time) template.URL {
		q := url.Values{}
		for k, v := range keep {
			if k != "month" {
				q[k] = v
			}
		}
		q.Set("month", m.Format("2006-01"))
		return template.URL("?" + q.Encode())
	}
	if earliest := now.AddDate(0, 0, -90); first.After(earliest) {
		cal.Prev = link(first.AddDate(0, -1, 0))
	}
	if next.Before(now) {
		cal.Next = link(next)
	}

	week := make([]calDay, int(first.Weekday())) // blanks before the 1st
	i := 0
	for d := first; d.Before(next); d = d.AddDate(0, 0, 1) {
		day := calDay{Num: d.Day(), Date: d.Format("2006-01-02")}
		day.Selected = day.Date == selected
		if d.After(now) {
			day.Class = "future"
		} else {
			dEnd := d.AddDate(0, 0, 1)
			if dEnd.After(now) {
				dEnd = now
			}
			// samples are sorted; take this day's slice (plus the one before it)
			for i < len(samples) && samples[i].Time().Before(d.Add(-history.Interval*3)) {
				i++
			}
			j := i
			for j < len(samples) && samples[j].Time().Before(dEnd) {
				j++
			}
			_, sum, _ := history.Analyze(samples[i:j], d, dEnd, now)
			day.Class, day.Icon = severity(sum)
			date := d.Format("Mon Jan 2")
			switch {
			case !sum.HasData:
				day.Tip = date + ": no checks recorded"
			case sum.Bad == 0:
				day.Label, day.Tip = pct(sum.Uptime), date+": up the whole time"
			default:
				day.Label = pct(sum.Uptime)
				day.Tip = fmt.Sprintf("%s: %s up · %d outage(s), %s in total", date, pct(sum.Uptime), sum.Outages, human(sum.Bad))
			}
		}
		week = append(week, day)
		if len(week) == 7 {
			cal.Weeks = append(cal.Weeks, week)
			week = nil
		}
	}
	if len(week) > 0 {
		for len(week) < 7 {
			week = append(week, calDay{})
		}
		cal.Weeks = append(cal.Weeks, week)
	}
	return cal
}

// ---- incidents for display ----

type incidentRow struct {
	Icon, Word, When, Lasted, Note string
	Ongoing                        bool
}

func incidentRows(inc []history.Incident, from, to time.Time) []incidentRow {
	f := "Mon Jan 2, 15:04"
	var out []incidentRow
	for _, x := range inc {
		row := incidentRow{Icon: stateIcon(x.State), Word: stateWord(x.State), Note: x.Note, Ongoing: x.Ongoing}
		if x.Ongoing {
			row.When = "Since " + x.From.Format(f)
			row.Lasted = human(x.Duration()) + " so far"
		} else {
			endF := "15:04"
			if x.From.YearDay() != x.To.YearDay() {
				endF = f
			}
			row.When = x.From.Format(f) + " → " + x.To.Format(endF)
			row.Lasted = human(x.Duration())
		}
		if x.From.Equal(from) && !x.Ongoing {
			row.When = "Before " + row.When // started before the period shown
		}
		out = append(out, row)
	}
	return out
}

// ---- 24-hour summary for the app page and the Apps list ----

type daySummary struct {
	Strip   []stripSeg
	Uptime  string
	HasData bool
	Outages int
}

func (s *Server) last24(a store.App) daySummary {
	now := time.Now()
	from := now.Add(-24 * time.Hour)
	samples, _ := s.History.Range(a.ID, from, now)
	segs, sum, _ := history.Analyze(samples, from, now, now)
	return daySummary{Strip: strip(segs, from, now), Uptime: pct(sum.Uptime), HasData: sum.HasData, Outages: sum.Outages}
}

// ---- the page ----

func (s *Server) appHistory(w http.ResponseWriter, r *http.Request, u *user) {
	a, ok := s.appFrom(w, r, u)
	if !ok {
		return
	}
	now := time.Now()
	p, problem := parsePeriod(r, now)
	samples, err := s.History.Range(a.ID, p.From, p.To)
	if err != nil {
		s.message(w, r, u, http.StatusInternalServerError, "Couldn't read history", err.Error())
		return
	}
	segs, sum, inc := history.Analyze(samples, p.From, p.To, now)

	month := p.To.Add(-time.Nanosecond)
	if m := r.URL.Query().Get("month"); m != "" {
		if t, err := time.ParseInLocation("2006-01", m, now.Location()); err == nil {
			month = t
		}
	}
	data := map[string]any{
		"App": a, "Tile": s.tileFor(a), "Period": p, "Presets": presets, "Problem": problem,
		"Sum": sum, "Uptime": pct(sum.Uptime), "Longest": human(sum.Longest), "Bad": human(sum.Bad),
		"Strip": strip(segs, p.From, p.To), "Ticks": ticks(p.From, p.To, 5),
		"Chart":     responseChart(history.Buckets(samples, p.From, p.To, history.StepFor(p.To.Sub(p.From))), p.From, p.To),
		"Incidents": incidentRows(inc, p.From, p.To),
		"Calendar":  s.calendar(a, month, now, p.Day, r.URL.Query()),
		"FromValue": p.From.Format(dtLocal), "ToValue": p.To.Format(dtLocal), "Max": now.Format(dtLocal),
		"NowIcon": stateIcon(string(s.Health.Get(a.ID).State)),
		"States":  stripStates(segs),
	}
	s.render(w, r, u, http.StatusOK, "history.html", data)
}
