package store

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"postern/internal/dns"
)

// CategoryRules are a device category's extra limits.
type CategoryRules struct {
	Block   []string  `json:"block,omitempty"`   // site groups ("social") and domains blocked for these devices
	Bedtime *Schedule `json:"bedtime,omitempty"` // no internet during these hours
}

// Schedule is a daily window, like 22:00 to 07:00 on school nights.
type Schedule struct {
	From string `json:"from"`           // "22:00"
	To   string `json:"to"`             // "07:00" (earlier than From = overnight)
	Days []int  `json:"days,omitempty"` // days it starts on, 0 = Sunday; empty = every day
}

func minutes(hhmm string) (int, bool) {
	h, m, ok := strings.Cut(hhmm, ":")
	hi, e1 := strconv.Atoi(h)
	mi, e2 := strconv.Atoi(m)
	if !ok || e1 != nil || e2 != nil || hi < 0 || hi > 23 || mi < 0 || mi > 59 {
		return 0, false
	}
	return hi*60 + mi, true
}

func (s *Schedule) Valid() bool {
	f, ok1 := minutes(s.From)
	t, ok2 := minutes(s.To)
	return ok1 && ok2 && f != t
}

func (s *Schedule) onDay(d time.Weekday) bool {
	if len(s.Days) == 0 {
		return true
	}
	for _, x := range s.Days {
		if x == int(d) {
			return true
		}
	}
	return false
}

// Active reports whether now falls inside the window. An overnight window
// belongs to the day it starts on (Friday 22:00 to Saturday 07:00 is "Friday").
func (s *Schedule) Active(now time.Time) bool {
	if s == nil || !s.Valid() {
		return false
	}
	f, _ := minutes(s.From)
	t, _ := minutes(s.To)
	now = now.Local()
	m := now.Hour()*60 + now.Minute()
	if f < t {
		return m >= f && m < t && s.onDay(now.Weekday())
	}
	if m >= f {
		return s.onDay(now.Weekday())
	}
	if m < t {
		return s.onDay(now.AddDate(0, 0, -1).Weekday())
	}
	return false
}

var dayNames = []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}

// Describe says it in words: "22:00 to 07:00, Sun–Thu".
func (s *Schedule) Describe() string {
	if s == nil {
		return ""
	}
	days := "every day"
	if len(s.Days) > 0 && len(s.Days) < 7 {
		var n []string
		for _, d := range s.Days {
			if d >= 0 && d < 7 {
				n = append(n, dayNames[d])
			}
		}
		days = strings.Join(n, ", ")
	}
	return fmt.Sprintf("%s to %s, %s", s.From, s.To, days)
}

// LocalRecord is a name you give an address yourself ("nas" -> 192.168.1.10).
type LocalRecord struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
}

// Forever is the "until I turn it back on" pause.
var Forever = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// Restriction says why a device has no internet right now ("Paused",
// "Bedtime (Kids)"), or "". user is whoever uses the device.
func (st *State) Restriction(d Device, user string, now time.Time) string {
	if d.PausedUntil.After(now) {
		return "Paused"
	}
	if user != "" && st.PausedPeople[user].After(now) {
		return "Paused"
	}
	if c := st.Category(d.Category); c != nil && c.Rules.Bedtime.Active(now) {
		return "Bedtime (" + c.Name + ")"
	}
	return ""
}

// ListSubs keeps the block list subscriptions, filling in the presets.
func (s DNSSettings) ListSubs() []dns.List {
	have := map[string]bool{}
	var out []dns.List
	for _, l := range s.Lists {
		have[l.ID] = true
		out = append(out, l)
	}
	for _, p := range dns.PresetLists {
		if !have[p.ID] {
			out = append(out, p)
		}
	}
	return out
}
