package history

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 27, 20, 0, 0, 0, time.UTC)

// series makes one sample every 30s from start, with state given per sample.
func series(start time.Time, states ...string) []Sample {
	var out []Sample
	for i, s := range states {
		out = append(out, Sample{T: start.Add(time.Duration(i) * Interval).Unix(), S: s, Ms: 10})
	}
	return out
}

func repeat(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}

func TestAllUp(t *testing.T) {
	smp := series(t0, repeat(Up, 120)...) // 1 hour
	segs, sum, inc := Analyze(smp, t0, t0.Add(time.Hour), t0.Add(time.Hour))
	if len(segs) != 1 || segs[0].State != Up {
		t.Fatalf("segs = %+v", segs)
	}
	if sum.Uptime != 100 || len(inc) != 0 || sum.Checks != 120 {
		t.Fatalf("sum = %+v inc = %+v", sum, inc)
	}
}

func TestOutage(t *testing.T) {
	states := append(repeat(Up, 20), repeat(Down, 10)...) // 10 down checks = 5 min
	states = append(states, repeat(Up, 30)...)
	smp := series(t0, states...)
	smp[20].Note = "connection refused"
	_, sum, inc := Analyze(smp, t0, t0.Add(30*time.Minute), t0.Add(time.Hour))
	if len(inc) != 1 {
		t.Fatalf("incidents = %+v", inc)
	}
	if got := inc[0].Duration(); got != 5*time.Minute {
		t.Errorf("outage lasted %s, want 5m", got)
	}
	if !inc[0].From.Equal(t0.Add(10*time.Minute)) || inc[0].Note != "connection refused" || inc[0].Ongoing {
		t.Errorf("incident = %+v", inc[0])
	}
	if want := 100 * 25.0 / 30.0; sum.Uptime < want-0.01 || sum.Uptime > want+0.01 {
		t.Errorf("uptime %.3f, want %.3f", sum.Uptime, want)
	}
	if sum.Longest != 5*time.Minute || sum.Outages != 1 {
		t.Errorf("sum = %+v", sum)
	}
}

func TestDegradedThenDownIsOneIncident(t *testing.T) {
	states := append(append(repeat(Up, 4), Degraded, Degraded, Down, Down), repeat(Up, 4)...)
	_, _, inc := Analyze(series(t0, states...), t0, t0.Add(6*time.Minute), t0.Add(time.Hour))
	if len(inc) != 1 || inc[0].State != Down || inc[0].Duration() != 2*time.Minute {
		t.Fatalf("incidents = %+v", inc)
	}
}

func TestGapIsNoData(t *testing.T) {
	smp := append(series(t0, repeat(Up, 10)...), series(t0.Add(time.Hour), repeat(Up, 10)...)...)
	segs, sum, inc := Analyze(smp, t0, t0.Add(time.Hour+5*time.Minute), t0.Add(2*time.Hour))
	var gap time.Duration
	for _, g := range segs {
		if g.State == NoData {
			gap += g.Duration()
		}
	}
	// Checks 0..9 cover 5 minutes; the 10th speaks for 90s more; then nothing until +60m.
	if want := 60*time.Minute - 5*time.Minute - 90*time.Second + 30*time.Second; gap != want {
		t.Errorf("no-data time %s, want %s (segs %+v)", gap, want, segs)
	}
	if sum.Uptime != 100 || len(inc) != 0 {
		t.Errorf("a gap must not count as an outage: %+v %+v", sum, inc)
	}
}

func TestOngoing(t *testing.T) {
	smp := series(t0, append(repeat(Up, 4), repeat(Down, 4)...)...)
	end := t0.Add(4 * time.Minute)
	_, _, inc := Analyze(smp, t0, end, end)
	if len(inc) != 1 || !inc[0].Ongoing {
		t.Fatalf("want an ongoing outage, got %+v", inc)
	}
}

func TestEmpty(t *testing.T) {
	segs, sum, _ := Analyze(nil, t0, t0.Add(time.Hour), t0)
	if len(segs) != 1 || segs[0].State != NoData || sum.HasData {
		t.Fatalf("segs %+v sum %+v", segs, sum)
	}
}

func TestBuckets(t *testing.T) {
	smp := series(t0, Up, Up, Down, Up) // 10ms each, down excluded
	pts := Buckets(smp, t0, t0.Add(10*time.Minute), 5*time.Minute)
	if len(pts) != 2 || pts[0].N != 3 || pts[0].Ms != 10 || pts[1].N != 0 {
		t.Fatalf("points = %+v", pts)
	}
}

func TestStoreAcrossMidnight(t *testing.T) {
	st, err := Open(t.TempDir(), 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mid := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	for _, smp := range series(mid.Add(-time.Minute), Up, Up, Down, Down) {
		if err := st.Append("abc123", smp); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.Range("abc123", mid.Add(-time.Minute), mid.Add(time.Minute))
	if err != nil || len(got) != 4 {
		t.Fatalf("got %d samples, err %v", len(got), err)
	}
	if _, err := st.Range("../etc", mid, mid); err == nil {
		t.Fatal("path traversal not rejected")
	}
	st.Prune(mid.Add(100 * 24 * time.Hour))
	if got, _ := st.Range("abc123", mid.Add(-time.Minute), mid.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("prune left %d samples", len(got))
	}
}
