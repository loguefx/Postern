package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"postern/internal/agent"
)

type collector struct {
	cfg      config
	prevCPU  [2]uint64 // busy, total
	mu       sync.Mutex
	updates  map[string]agent.Update // image ref -> last check
	checking bool
}

func newCollector(cfg config) *collector {
	return &collector{cfg: cfg, updates: map[string]agent.Update{}}
}

func (c *collector) collect(ctx context.Context) agent.Report {
	r := agent.Report{Version: agent.Version, At: time.Now(), CPUs: runtime.NumCPU()}
	r.Host, _ = os.Hostname()
	r.OS = osName()
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		r.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		var up float64
		fmt.Sscan(string(b), &up)
		r.Uptime = int64(up)
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		fmt.Sscan(string(b), &r.Load[0], &r.Load[1], &r.Load[2])
	}
	r.CPUPct = c.cpu()
	r.MemTotal, r.MemAvail = meminfo()
	r.Disks = disks(c.cfg.SkipMounts)
	r.Temps = temps()
	if on(c.cfg.SMART, true) {
		if _, err := exec.LookPath("smartctl"); err == nil {
			r.Drives = smart(ctx)
		} else if c.cfg.SMART != nil {
			r.Problems = append(r.Problems, "smartctl isn't installed, so drive health can't be read")
		}
	}
	for _, b := range c.cfg.Backups {
		r.Backups = append(r.Backups, backup(ctx, b))
	}
	if _, err := os.Stat(dockerSock); err == nil && on(c.cfg.Docker, true) {
		cs, err := containers(ctx)
		if err != nil {
			r.Problems = append(r.Problems, "Couldn't read containers: "+err.Error())
		}
		if on(c.cfg.Updates, true) {
			c.attachUpdates(cs)
		}
		r.Containers = cs
	}
	r.Controls = c.controls()
	return r
}

func (c *collector) controls() bool {
	_, err := os.Stat(dockerSock)
	return err == nil && on(c.cfg.Controls, true) && on(c.cfg.Docker, true)
}

func osName() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return runtime.GOOS
}

func (c *collector) cpu() float64 {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	line := strings.SplitN(string(b), "\n", 2)[0]
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "cpu" {
		return 0
	}
	var total, idle uint64
	for i, v := range f[1:] {
		n, _ := strconv.ParseUint(v, 10, 64)
		total += n
		if i == 3 || i == 4 { // idle, iowait
			idle += n
		}
	}
	busy := total - idle
	pb, pt := c.prevCPU[0], c.prevCPU[1]
	c.prevCPU = [2]uint64{busy, total}
	if pt == 0 || total <= pt {
		return 0
	}
	return float64(int(1000*float64(busy-pb)/float64(total-pt))) / 10
}

func meminfo() (total, avail uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var k string
		var v uint64
		fmt.Sscan(sc.Text(), &k, &v)
		switch k {
		case "MemTotal:":
			total = v * 1024
		case "MemAvailable:":
			avail = v * 1024
		}
	}
	return
}

var pseudoFS = map[string]bool{
	"proc": true, "sysfs": true, "tmpfs": true, "devtmpfs": true, "devpts": true, "cgroup": true, "cgroup2": true,
	"overlay": true, "squashfs": true, "mqueue": true, "debugfs": true, "tracefs": true, "securityfs": true, "pstore": true,
	"bpf": true, "configfs": true, "fusectl": true, "hugetlbfs": true, "autofs": true, "binfmt_misc": true, "nsfs": true,
	"ramfs": true, "rpc_pipefs": true, "efivarfs": true, "fuse.portal": true, "fuse.gvfsd-fuse": true, "nfsd": true, "shm": true,
}

func disks(skip []string) []agent.Disk {
	f, err := os.Open("/proc/self/mounts")
	if err != nil {
		return nil
	}
	defer f.Close()
	seen := map[string]bool{}
	var out []agent.Disk
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) < 3 {
			continue
		}
		dev, mount, fsType := p[0], unescape(p[1]), p[2]
		if pseudoFS[fsType] || slices.Contains(skip, mount) || strings.HasPrefix(mount, "/snap/") ||
			strings.HasPrefix(mount, "/var/lib/docker/") || strings.HasPrefix(mount, "/run/") || strings.HasPrefix(mount, "/boot/efi") {
			continue
		}
		if seen[dev] { // btrfs subvolumes, bind mounts
			continue
		}
		var st syscall.Statfs_t
		if syscall.Statfs(mount, &st) != nil || st.Blocks == 0 {
			continue
		}
		seen[dev] = true
		bs := uint64(st.Bsize)
		total := st.Blocks * bs
		used := total - st.Bfree*bs
		out = append(out, agent.Disk{Mount: mount, Dev: dev, FS: fsType, Total: total, Used: used})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mount < out[j].Mount })
	return out
}

func unescape(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\134`, `\`).Replace(s)
}

func temps() []agent.Temp {
	dirs, _ := filepath.Glob("/sys/class/hwmon/hwmon*")
	var out []agent.Temp
	for _, d := range dirs {
		chip := readTrim(filepath.Join(d, "name"))
		inputs, _ := filepath.Glob(filepath.Join(d, "temp*_input"))
		for _, in := range inputs {
			v, err := strconv.Atoi(readTrim(in))
			if err != nil || v <= 0 || v > 150000 {
				continue
			}
			label := readTrim(strings.TrimSuffix(in, "_input") + "_label")
			name := chip
			if label != "" {
				name += ": " + label
			}
			out = append(out, agent.Temp{Name: name, C: float64(v) / 1000})
		}
	}
	if len(out) == 0 { // some boards only expose thermal zones
		zones, _ := filepath.Glob("/sys/class/thermal/thermal_zone*")
		for _, z := range zones {
			v, err := strconv.Atoi(readTrim(filepath.Join(z, "temp")))
			if err == nil && v > 0 {
				out = append(out, agent.Temp{Name: readTrim(filepath.Join(z, "type")), C: float64(v) / 1000})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].C > out[j].C })
	if len(out) > 12 {
		out = out[:12]
	}
	return out
}

func readTrim(p string) string {
	b, _ := os.ReadFile(p)
	return strings.TrimSpace(string(b))
}

// ---- SMART ----

func smart(ctx context.Context) []agent.Drive {
	out, err := exec.CommandContext(ctx, "smartctl", "--scan", "-j").Output()
	if err != nil && len(out) == 0 {
		return []agent.Drive{{Dev: "smartctl", Err: "smartctl --scan failed (the agent needs to run as root)"}}
	}
	var scan struct {
		Devices []struct{ Name, Type string } `json:"devices"`
	}
	json.Unmarshal(out, &scan)
	var drives []agent.Drive
	for _, d := range scan.Devices {
		drives = append(drives, smartDrive(ctx, d.Name, d.Type))
	}
	return drives
}

func smartDrive(ctx context.Context, dev, typ string) agent.Drive {
	dr := agent.Drive{Dev: dev}
	args := []string{"-a", "-j", dev}
	if typ != "" {
		args = append([]string{"-d", typ}, args...)
	}
	out, _ := exec.CommandContext(ctx, "smartctl", args...).Output() // non-zero exit codes carry warnings
	var s struct {
		Model  string `json:"model_name"`
		Serial string `json:"serial_number"`
		Status *struct {
			Passed bool `json:"passed"`
		} `json:"smart_status"`
		Temp struct {
			Current int `json:"current"`
		} `json:"temperature"`
		PowerOn struct {
			Hours int `json:"hours"`
		} `json:"power_on_time"`
		ATA struct {
			Table []struct {
				ID  int `json:"id"`
				Raw struct {
					Value int `json:"value"`
				} `json:"raw"`
			} `json:"table"`
		} `json:"ata_smart_attributes"`
		NVMe *struct {
			MediaErrors int `json:"media_errors"`
			PctUsed     int `json:"percentage_used"`
		} `json:"nvme_smart_health_information_log"`
		Smartctl struct {
			Messages []struct {
				String string `json:"string"`
			} `json:"messages"`
		} `json:"smartctl"`
	}
	if err := json.Unmarshal(out, &s); err != nil {
		dr.Err = "Couldn't read SMART data"
		return dr
	}
	dr.Model, dr.Serial, dr.TempC, dr.Hours = s.Model, s.Serial, s.Temp.Current, s.PowerOn.Hours
	if s.Status == nil {
		dr.Err = "No SMART status (USB enclosures often hide it)"
		if len(s.Smartctl.Messages) > 0 {
			dr.Err = s.Smartctl.Messages[0].String
		}
		return dr
	}
	dr.Passed = s.Status.Passed
	for _, a := range s.ATA.Table {
		switch a.ID {
		case 5:
			dr.Realloc = a.Raw.Value
		case 197:
			dr.Pending = a.Raw.Value
		}
	}
	if s.NVMe != nil {
		dr.MediaErrs, dr.Wear = s.NVMe.MediaErrors, s.NVMe.PctUsed
	}
	return dr
}

// ---- backups ----

func backup(ctx context.Context, b backupConfig) agent.Backup {
	out := agent.Backup{Name: b.Name}
	switch {
	case b.Restic != nil:
		out.Kind = "restic"
		if out.Name == "" {
			out.Name = "restic " + b.Restic.Repo
		}
		cmd := exec.CommandContext(ctx, "restic", "-r", b.Restic.Repo, "snapshots", "--latest", "1", "--json", "--no-lock")
		if b.Restic.PasswordFile != "" {
			cmd.Args = append(cmd.Args, "--password-file", b.Restic.PasswordFile)
		}
		raw, err := cmd.Output()
		if err != nil {
			out.Err = "restic couldn't list snapshots: " + exitText(err)
			return out
		}
		var snaps []struct {
			Time  time.Time `json:"time"`
			Paths []string  `json:"paths"`
		}
		json.Unmarshal(raw, &snaps)
		for _, s := range snaps {
			if s.Time.After(out.Last) {
				out.Last = s.Time
				out.Detail = strings.Join(s.Paths, ", ")
			}
		}
		if out.Last.IsZero() {
			out.Err = "No snapshots yet"
		}
	case b.Borg != nil:
		out.Kind = "borg"
		if out.Name == "" {
			out.Name = "borg " + b.Borg.Repo
		}
		cmd := exec.CommandContext(ctx, "borg", "list", "--last", "1", "--json", b.Borg.Repo)
		cmd.Env = append(os.Environ(), "BORG_RELOCATED_REPO_ACCESS_IS_OK=yes", "BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=yes")
		if b.Borg.PassphraseFile != "" {
			cmd.Env = append(cmd.Env, "BORG_PASSCOMMAND=cat "+b.Borg.PassphraseFile)
		}
		raw, err := cmd.Output()
		if err != nil {
			out.Err = "borg couldn't list archives: " + exitText(err)
			return out
		}
		var list struct {
			Archives []struct {
				Name  string `json:"name"`
				Start string `json:"start"`
			} `json:"archives"`
		}
		json.Unmarshal(raw, &list)
		for _, a := range list.Archives {
			if t, err := time.ParseInLocation("2006-01-02T15:04:05.000000", a.Start, time.Local); err == nil && t.After(out.Last) {
				out.Last, out.Detail = t, a.Name
			}
		}
		if out.Last.IsZero() {
			out.Err = "No archives yet"
		}
	case b.Path != "":
		if out.Name == "" {
			out.Name = b.Path
		}
		fi, err := os.Stat(b.Path)
		if err != nil {
			out.Kind, out.Err = "folder", "Not found: "+b.Path
			return out
		}
		if !fi.IsDir() {
			out.Kind, out.Last = "file", fi.ModTime()
			return out
		}
		out.Kind = "folder"
		var newest string
		count := 0
		filepath.WalkDir(b.Path, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() && strings.Count(strings.TrimPrefix(p, b.Path), "/") >= 3 {
				return filepath.SkipDir
			}
			if count++; count > 20000 {
				return filepath.SkipAll
			}
			if d.Type().IsRegular() {
				if info, err := d.Info(); err == nil && info.ModTime().After(out.Last) {
					out.Last, newest = info.ModTime(), p
				}
			}
			return nil
		})
		if newest != "" {
			out.Detail = "Newest: " + strings.TrimPrefix(strings.TrimPrefix(newest, b.Path), "/")
		} else {
			out.Err = "The folder is empty"
		}
	default:
		out.Err = "Set restic, borg or path for this backup in the agent's config"
	}
	return out
}

func exitText(err error) string {
	if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
		line := strings.TrimSpace(strings.SplitN(string(ee.Stderr), "\n", 2)[0])
		if len(line) > 160 {
			line = line[:160] + "…"
		}
		return line
	}
	return err.Error()
}
