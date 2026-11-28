package firewall

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"postern/internal/store"
)

const nftJSON = `{"nftables": [{"metainfo": {"version": "1.0.9"}},
{"chain": {"family": "inet", "table": "postern", "name": "account", "handle": 9}},
{"rule": {"family": "inet", "table": "postern", "chain": "account", "handle": 10, "comment": "up 192.168.1.20",
  "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "192.168.1.20"}}, {"counter": {"packets": 12, "bytes": 3000}}]}},
{"rule": {"family": "inet", "table": "postern", "chain": "account", "handle": 11, "comment": "down 192.168.1.20",
  "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "192.168.1.20"}}, {"counter": {"packets": 90, "bytes": 125000}}]}}]}`

func TestCountersAndUsage(t *testing.T) {
	c, err := parseCounters([]byte(nftJSON))
	if err != nil || c["192.168.1.20"] != (Bytes{Up: 3000, Down: 125000}) {
		t.Fatalf("parse: %+v %v", c, err)
	}
	u, _ := OpenUsage(t.TempDir(), 30*24*time.Hour)
	now := time.Now()
	u.Add(now, c) // first reading only sets the baseline
	u.Add(now, map[string]Bytes{"192.168.1.20": {Up: 5000, Down: 225000}})
	u.Add(now, map[string]Bytes{"192.168.1.20": {Up: 100, Down: 1000}}) // ruleset reloaded: counters restarted
	got := u.Totals(now, 1)["192.168.1.20"]
	if got != (Bytes{Up: 2100, Down: 101000}) {
		t.Fatalf("totals = %+v", got)
	}
	if HumanBytes(1_250_000_000) != "1.25 GB" {
		t.Error(HumanBytes(1_250_000_000))
	}
}

func TestPauseAndBedtimeRules(t *testing.T) {
	night := time.Date(2026, 11, 27, 23, 30, 0, 0, time.Local) // a Friday
	st := store.State{
		Categories: []store.Category{{ID: "kids", Name: "Kids", Policy: store.PolicyFull,
			Rules: store.CategoryRules{Bedtime: &store.Schedule{From: "21:00", To: "07:00"}}}},
		Devices: []store.Device{
			{MAC: "a", IP: "192.168.1.20", Category: "kids"},
			{MAC: "b", IP: "192.168.1.21", PausedUntil: night.Add(time.Hour)},
			{MAC: "c", IP: "192.168.1.22", Owner: "bob"},
			{MAC: "d", IP: "192.168.1.23"},
		},
		PausedPeople: map[string]time.Time{"bob": store.Forever},
	}
	p := Compile(context.Background(), Input{LAN: netip.MustParsePrefix("192.168.1.0/24"), State: st, Now: night})
	got := map[string]string{}
	for _, a := range p.Access {
		got[a.Device.IP] = a.Restricted
	}
	if got["192.168.1.20"] != "Bedtime (Kids)" || got["192.168.1.21"] != "Paused" || got["192.168.1.22"] != "Paused" || got["192.168.1.23"] != "" {
		t.Fatalf("restrictions: %v", got)
	}
	if !strings.Contains(p.Ruleset, `ip saddr { 192.168.1.20, 192.168.1.21, 192.168.1.22 } ip daddr != @lan drop comment "Paused or bedtime"`) {
		t.Fatalf("ruleset:\n%s", p.Ruleset)
	}
	if !strings.Contains(p.Ruleset, "chain account") || !strings.Contains(p.Ruleset, `ip daddr 192.168.1.23 counter comment "down 192.168.1.23"`) {
		t.Fatalf("no bandwidth counters:\n%s", p.Ruleset)
	}
	// In the morning, bedtime is over.
	p = Compile(context.Background(), Input{LAN: netip.MustParsePrefix("192.168.1.0/24"), State: st, Now: night.Add(9 * time.Hour)})
	for _, a := range p.Access {
		if a.Device.IP == "192.168.1.20" && a.Restricted != "" {
			t.Fatalf("still bedtime at 8:30: %s", a.Restricted)
		}
	}
}

func TestSchedule(t *testing.T) {
	school := &store.Schedule{From: "21:00", To: "07:00", Days: []int{0, 1, 2, 3, 4}} // Sun–Thu nights
	thu := time.Date(2026, 11, 26, 22, 0, 0, 0, time.Local)                           // Thursday
	for _, c := range []struct {
		t    time.Time
		want bool
	}{
		{thu, true}, {thu.Add(8 * time.Hour), true}, // Friday 06:00 still Thursday's night
		{thu.Add(10 * time.Hour), false}, // Friday 08:00
		{thu.Add(24 * time.Hour), false}, // Friday 22:00: not a school night
		{thu.Add(-2 * time.Hour), false}, // Thursday 20:00
	} {
		if got := school.Active(c.t); got != c.want {
			t.Errorf("%s: %v, want %v", c.t.Format("Mon 15:04"), got, c.want)
		}
	}
	day := &store.Schedule{From: "09:00", To: "15:00"}
	if !day.Active(time.Date(2026, 11, 27, 10, 0, 0, 0, time.Local)) || day.Active(time.Date(2026, 11, 27, 16, 0, 0, 0, time.Local)) {
		t.Error("daytime window")
	}
}
