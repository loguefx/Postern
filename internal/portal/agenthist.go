package portal

import (
	"bufio"
	"encoding/json"
	"fmt"
	"html/template"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"postern/internal/agent"
)

// Server history: every agent report adds one small sample (CPU, memory,
// hottest temperature, each disk's fill) to data/agents/<id>/<day>.jsonl.
// Kept for 30 days and drawn as charts on the server's page.

type metricSample struct {
	T     int64          `json:"t"`
	CPU   float64        `json:"cpu"`
	Mem   float64        `json:"mem"`            // % used
	Temp  float64        `json:"temp,omitempty"` // °C, hottest sensor
	Load  float64        `json:"load"`
	Disks map[string]int `json:"disks,omitempty"` // mount -> % full
}

const histKeep = 30 * 24 * time.Hour

func (s *Server) histDir(agentID string) string {
	return filepath.Join(s.cfg.Server.DataDir, "agents", agentID)
}

func sampleOf(rep agent.Report, at time.Time) metricSample {
	m := metricSample{T: at.Unix(), CPU: rep.CPUPct, Load: rep.Load[0], Disks: map[string]int{}}
	if rep.MemTotal > 0 {
		m.Mem = math.Round(1000*(1-float64(rep.MemAvail)/float64(rep.MemTotal))) / 10
	}
	for _, t := range rep.Temps {
		m.Temp = math.Max(m.Temp, t.C)
	}
	for _, d := range rep.Disks {
		m.Disks[d.Mount] = d.Pct()
	}
	return m
}

func (s *Server) recordMetrics(agentID string, rep agent.Report, at time.Time) {
	if s.cfg.Server.DataDir == "" {
		return
	}
	dir := s.histDir(agentID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	line, _ := json.Marshal(sampleOf(rep, at))
	f, err := os.OpenFile(filepath.Join(dir, at.UTC().Format("2006-01-02")+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	f.Write(append(line, '\n'))
	f.Close()
	// Tidy once a day: drop files past 30 days.
	if at.Hour() == 3 && at.Minute() == 0 {
		cut := at.Add(-histKeep).UTC().Format("2006-01-02")
		files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
		for _, p := range files {
			if strings.TrimSuffix(filepath.Base(p), ".jsonl") < cut {
				os.Remove(p)
			}
		}
	}
}

func (s *Server) readMetrics(agentID string, from, to time.Time) []metricSample {
	dir := s.histDir(agentID)
	var out []metricSample
	for d := from.UTC().Truncate(24 * time.Hour); !d.After(to); d = d.Add(24 * time.Hour) {
		f, err := os.Open(filepath.Join(dir, d.Format("2006-01-02")+".jsonl"))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var m metricSample
			if json.Unmarshal(sc.Bytes(), &m) == nil && m.T >= from.Unix() && m.T <= to.Unix() {
				out = append(out, m)
			}
		}
		f.Close()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].T < out[j].T })
	return out
}

// ---- charts ----

type serverChart struct {
	Title string
	Unit  string
	Now   string // latest value
	Peak  string
	SVG   template.HTML
	Keys  []chartKey
	Empty bool
}

type chartKey struct{ Label, Class string }

type series struct {
	label string
	vals  []float64 // NaN = no data
}

// bucketed averages samples into n buckets between from and to.
func bucketed(samples []metricSample, from, to time.Time, n int, get func(metricSample) (float64, bool)) []float64 {
	sum := make([]float64, n)
	cnt := make([]int, n)
	span := to.Sub(from).Seconds()
	for _, m := range samples {
		v, ok := get(m)
		if !ok {
			continue
		}
		i := int(float64(n) * (float64(m.T) - float64(from.Unix())) / span)
		if i == n { // taken in the very last second
			i = n - 1
		}
		if i < 0 || i >= n {
			continue
		}
		sum[i] += v
		cnt[i]++
	}
	out := make([]float64, n)
	for i := range out {
		if cnt[i] == 0 {
			out[i] = math.NaN()
		} else {
			out[i] = sum[i] / float64(cnt[i])
		}
	}
	return out
}

var seriesClasses = []string{"s1", "s2", "s3", "s4", "s5", "s6"}

func drawChart(ss []series, top float64, warn float64) template.HTML {
	const W, H = 1000.0, 140.0
	var b strings.Builder
	fmt.Fprintf(&b, `<svg viewBox="0 0 %.0f %.0f" preserveAspectRatio="none" class="srvsvg" role="img">`, W, H)
	for _, f := range []float64{0.5, 1} {
		fmt.Fprintf(&b, `<line x1="0" x2="%.0f" y1="%.1f" y2="%.1f" class="grid"/>`, W, H-H*f, H-H*f)
	}
	if warn > 0 && warn < top {
		y := H - H*warn/top
		fmt.Fprintf(&b, `<line x1="0" x2="%.0f" y1="%.1f" y2="%.1f" class="warnline"/>`, W, y, y)
	}
	for si, s := range ss {
		n := len(s.vals)
		var p strings.Builder
		pen := false
		for i, v := range s.vals {
			if math.IsNaN(v) {
				pen = false
				continue
			}
			x := W * (float64(i) + 0.5) / float64(n)
			y := H - H*math.Min(v, top)/top
			if pen {
				fmt.Fprintf(&p, "L%.1f %.1f ", x, y)
			} else {
				fmt.Fprintf(&p, "M%.1f %.1f ", x, y)
				pen = true
			}
		}
		fmt.Fprintf(&b, `<path d="%s" class="%s"/>`, p.String(), seriesClasses[si%len(seriesClasses)])
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String()) // numbers and our own class names only
}

func niceTop(v, floor float64) float64 {
	v = math.Max(v, floor)
	for _, s := range []float64{1, 2, 5, 10, 20, 25, 50, 100, 200} {
		if v <= s {
			return s
		}
	}
	return math.Ceil(v/100) * 100
}

func lastVal(vals []float64) float64 {
	for i := len(vals) - 1; i >= 0; i-- {
		if !math.IsNaN(vals[i]) {
			return vals[i]
		}
	}
	return math.NaN()
}

func maxVal(vals []float64) float64 {
	m := math.NaN()
	for _, v := range vals {
		if !math.IsNaN(v) && (math.IsNaN(m) || v > m) {
			m = v
		}
	}
	return m
}

func fmtVal(v float64, unit string) string {
	if math.IsNaN(v) {
		return "–"
	}
	return fmt.Sprintf("%.0f%s", v, unit)
}

func (s *Server) serverCharts(agentID string, from, to time.Time, tempWarn, diskWarn int) []serverChart {
	samples := s.readMetrics(agentID, from, to)
	const n = 240
	one := func(title, unit string, get func(metricSample) (float64, bool), floor, warn float64) serverChart {
		vals := bucketed(samples, from, to, n, get)
		top := niceTop(maxVal(vals), floor)
		if unit == "%" {
			top = 100
		}
		c := serverChart{Title: title, Unit: unit, Now: fmtVal(lastVal(vals), unit), Peak: fmtVal(maxVal(vals), unit), Empty: math.IsNaN(maxVal(vals))}
		c.SVG = drawChart([]series{{title, vals}}, top, warn)
		c.Keys = []chartKey{{fmt.Sprintf("0–%.0f%s", top, unit), "s1"}}
		return c
	}
	charts := []serverChart{
		one("CPU busy", "%", func(m metricSample) (float64, bool) { return m.CPU, true }, 0, 0),
		one("Memory used", "%", func(m metricSample) (float64, bool) { return m.Mem, m.Mem > 0 }, 0, 0),
		one("Hottest sensor", " °C", func(m metricSample) (float64, bool) { return m.Temp, m.Temp > 0 }, 60, float64(tempWarn)),
	}
	// Disks: one line per mount on the same chart.
	mounts := map[string]bool{}
	for _, m := range samples {
		for k := range m.Disks {
			mounts[k] = true
		}
	}
	var names []string
	for k := range mounts {
		names = append(names, k)
	}
	sort.Strings(names)
	if len(names) > len(seriesClasses) {
		names = names[:len(seriesClasses)]
	}
	dc := serverChart{Title: "Disks", Unit: "%", Empty: len(names) == 0}
	var ss []series
	for i, mnt := range names {
		vals := bucketed(samples, from, to, n, func(m metricSample) (float64, bool) { v, ok := m.Disks[mnt]; return float64(v), ok })
		ss = append(ss, series{mnt, vals})
		dc.Keys = append(dc.Keys, chartKey{mnt + " " + fmtVal(lastVal(vals), "%"), seriesClasses[i]})
	}
	dc.SVG = drawChart(ss, 100, float64(diskWarn))
	charts = append(charts, dc)
	return charts
}
