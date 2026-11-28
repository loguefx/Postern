package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// accountChain counts bytes per device as traffic passes through the
// gateway. It's its own chain, so the counters don't clutter the rules people read.
func accountChain(ips []string) string {
	var b strings.Builder
	b.WriteString("\n\tchain account {\n\t\ttype filter hook forward priority filter - 10; policy accept;\n")
	for _, ip := range ips {
		fmt.Fprintf(&b, "\t\tip saddr %s counter comment \"up %s\"\n", ip, ip)
		fmt.Fprintf(&b, "\t\tip daddr %s counter comment \"down %s\"\n", ip, ip)
	}
	b.WriteString("\t}\n")
	return b.String()
}

// Counters reads the per-device byte counts from the kernel.
func Counters(ctx context.Context) (map[string]Bytes, error) {
	out, err := exec.CommandContext(ctx, "nft", "-j", "list", "chain", "inet", "postern", "account").Output()
	if err != nil {
		return nil, err
	}
	return parseCounters(out)
}

type Bytes struct {
	Up   uint64 `json:"u"` // from the device (uploads)
	Down uint64 `json:"d"` // to the device (downloads)
}

func parseCounters(raw []byte) (map[string]Bytes, error) {
	var doc struct {
		Nftables []struct {
			Rule *struct {
				Comment string            `json:"comment"`
				Expr    []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := map[string]Bytes{}
	for _, item := range doc.Nftables {
		if item.Rule == nil {
			continue
		}
		dir, ip, ok := strings.Cut(item.Rule.Comment, " ")
		if !ok || (dir != "up" && dir != "down") {
			continue
		}
		for _, e := range item.Rule.Expr {
			var c struct {
				Counter *struct {
					Bytes uint64 `json:"bytes"`
				} `json:"counter"`
			}
			if json.Unmarshal(e, &c) == nil && c.Counter != nil {
				b := out[ip]
				if dir == "up" {
					b.Up = c.Counter.Bytes
				} else {
					b.Down = c.Counter.Bytes
				}
				out[ip] = b
			}
		}
	}
	return out, nil
}

// Usage keeps hourly byte counts per device, one file per day.
type Usage struct {
	dir  string
	keep time.Duration

	mu   sync.Mutex
	last map[string]Bytes             // previous counter readings
	days map[string]map[string]*Day24 // date -> ip -> hours
}

type Day24 struct {
	Hours [24]Bytes `json:"h"`
}

func (d *Day24) Total() Bytes {
	var t Bytes
	for _, h := range d.Hours {
		t.Up += h.Up
		t.Down += h.Down
	}
	return t
}

func OpenUsage(dir string, keep time.Duration) (*Usage, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Usage{dir: dir, keep: keep, last: map[string]Bytes{}, days: map[string]map[string]*Day24{}}, nil
}

func (u *Usage) day(date string) map[string]*Day24 {
	if d, ok := u.days[date]; ok {
		return d
	}
	d := map[string]*Day24{}
	if raw, err := os.ReadFile(filepath.Join(u.dir, date+".json")); err == nil {
		json.Unmarshal(raw, &d)
	}
	u.days[date] = d
	if len(u.days) > 40 {
		for k := range u.days {
			if k != date {
				delete(u.days, k)
				break
			}
		}
	}
	return d
}

// Add records a reading. Counters only grow, except when the ruleset is
// reloaded and they start again from zero.
func (u *Usage) Add(now time.Time, reading map[string]Bytes) {
	u.mu.Lock()
	defer u.mu.Unlock()
	date, h := now.Local().Format("2006-01-02"), now.Local().Hour()
	d := u.day(date)
	for ip, cur := range reading {
		prev, seen := u.last[ip]
		delta := cur
		if seen {
			if cur.Up >= prev.Up {
				delta.Up = cur.Up - prev.Up
			}
			if cur.Down >= prev.Down {
				delta.Down = cur.Down - prev.Down
			}
		} else {
			delta = Bytes{} // first reading: we don't know when these bytes were counted
		}
		u.last[ip] = cur
		if delta.Up == 0 && delta.Down == 0 {
			continue
		}
		e := d[ip]
		if e == nil {
			e = &Day24{}
			d[ip] = e
		}
		e.Hours[h].Up += delta.Up
		e.Hours[h].Down += delta.Down
	}
	raw, _ := json.Marshal(d)
	p := filepath.Join(u.dir, date+".json")
	if os.WriteFile(p+".tmp", raw, 0o600) == nil {
		os.Rename(p+".tmp", p)
	}
}

// Totals sums the last `days` days (1 = today) per device.
func (u *Usage) Totals(now time.Time, days int) map[string]Bytes {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := map[string]Bytes{}
	for i := 0; i < days; i++ {
		for ip, d := range u.day(now.Local().AddDate(0, 0, -i).Format("2006-01-02")) {
			t := d.Total()
			o := out[ip]
			o.Up += t.Up
			o.Down += t.Down
			out[ip] = o
		}
	}
	return out
}

// Prune deletes days past the retention.
func (u *Usage) Prune(now time.Time) {
	cutoff := now.Add(-u.keep).Format("2006-01-02")
	ents, _ := os.ReadDir(u.dir)
	var old []string
	for _, e := range ents {
		if d, ok := strings.CutSuffix(e.Name(), ".json"); ok && d < cutoff {
			old = append(old, e.Name())
		}
	}
	sort.Strings(old)
	for _, f := range old {
		os.Remove(filepath.Join(u.dir, f))
	}
}

// HumanBytes says 1.2 GB.
func HumanBytes(n uint64) string {
	const k = 1000
	switch {
	case n < k:
		return fmt.Sprintf("%d B", n)
	case n < k*k:
		return fmt.Sprintf("%.0f KB", float64(n)/k)
	case n < k*k*k:
		return fmt.Sprintf("%.1f MB", float64(n)/(k*k))
	case n < k*k*k*k:
		return fmt.Sprintf("%.2f GB", float64(n)/(k*k*k))
	}
	return fmt.Sprintf("%.2f TB", float64(n)/(k*k*k*k))
}
