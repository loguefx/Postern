// Package agent is what postern-agent sends to Postern: the health of one
// server (disks, drives, temperatures, memory), its backups, and its
// containers with any newer versions available.
package agent

import "time"

const Version = "1"

// TokenPrefix starts every agent token, so they're easy to recognise.
const TokenPrefix = "pa_"

type Report struct {
	Version string     `json:"version"`
	At      time.Time  `json:"at"`
	Host    string     `json:"host"`
	OS      string     `json:"os,omitempty"`
	Kernel  string     `json:"kernel,omitempty"`
	Uptime  int64      `json:"uptime,omitempty"` // seconds
	CPUs    int        `json:"cpus,omitempty"`
	Load    [3]float64 `json:"load"`
	CPUPct  float64    `json:"cpu_pct"` // busy, averaged since the last report

	MemTotal uint64 `json:"mem_total"`
	MemAvail uint64 `json:"mem_avail"`

	Disks      []Disk      `json:"disks,omitempty"`
	Drives     []Drive     `json:"drives,omitempty"`
	Temps      []Temp      `json:"temps,omitempty"`
	Backups    []Backup    `json:"backups,omitempty"`
	Containers []Container `json:"containers,omitempty"`
	Problems   []string    `json:"problems,omitempty"` // things the agent itself couldn't do
	// Controls: the agent accepts restart/stop/start/update/logs requests.
	Controls bool `json:"controls,omitempty"`
}

// Command is something Postern asks the agent to do with one container.
// Only these actions exist; the agent never runs anything else.
type Command struct {
	ID        string `json:"id"`
	Action    string `json:"action"` // logs, restart, stop, start, update
	Container string `json:"container"`
	Lines     int    `json:"lines,omitempty"` // for logs
}

// Actions are the only things a command can ask for.
var Actions = []string{"logs", "restart", "stop", "start", "update"}

// Result is the agent's answer to a command.
type Result struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Output string `json:"output"` // logs, or what happened
}

type Disk struct {
	Mount string `json:"mount"`
	Dev   string `json:"dev"`
	FS    string `json:"fs"`
	Total uint64 `json:"total"`
	Used  uint64 `json:"used"`
}

func (d Disk) Pct() int {
	if d.Total == 0 {
		return 0
	}
	return int(100 * d.Used / d.Total)
}

// Drive is one physical disk's SMART health (needs smartctl and root).
type Drive struct {
	Dev       string `json:"dev"`
	Model     string `json:"model,omitempty"`
	Serial    string `json:"serial,omitempty"`
	Passed    bool   `json:"passed"`
	TempC     int    `json:"temp_c,omitempty"`
	Hours     int    `json:"hours,omitempty"`
	Realloc   int    `json:"realloc,omitempty"`    // reallocated sectors
	Pending   int    `json:"pending,omitempty"`    // sectors waiting to be reallocated
	MediaErrs int    `json:"media_errs,omitempty"` // NVMe
	Wear      int    `json:"wear,omitempty"`       // NVMe percentage used
	Err       string `json:"err,omitempty"`
}

// Warning says what's worrying about a drive, or "".
func (d Drive) Warning() string {
	switch {
	case d.Err != "":
		return ""
	case !d.Passed:
		return "The drive says it's failing. Back it up and replace it."
	case d.Pending > 0:
		return "Sectors are waiting to be reallocated: the drive may be starting to fail."
	case d.Realloc > 50:
		return "Many sectors were reallocated: plan to replace it."
	case d.MediaErrs > 0:
		return "The drive has reported media errors."
	case d.Wear >= 90:
		return "The SSD is nearly worn out."
	}
	return ""
}

type Temp struct {
	Name string  `json:"name"`
	C    float64 `json:"c"`
}

type Backup struct {
	Name   string    `json:"name"`
	Kind   string    `json:"kind"` // restic, borg, folder, file
	Last   time.Time `json:"last,omitempty"`
	Detail string    `json:"detail,omitempty"`
	Err    string    `json:"err,omitempty"`
}

type Container struct {
	Name    string    `json:"name"`
	Compose string    `json:"compose,omitempty"` // "project/service" when started by Docker Compose
	Image   string    `json:"image"`
	State   string    `json:"state"`  // running, exited…
	Status  string    `json:"status"` // "Up 3 days"
	Created time.Time `json:"created"`
	Version string    `json:"version,omitempty"` // from the image's labels
	Source  string    `json:"source,omitempty"`  // project page, for release notes
	Update  *Update   `json:"update,omitempty"`
}

type Update struct {
	Available bool      `json:"available"`
	Checked   time.Time `json:"checked"`
	Err       string    `json:"err,omitempty"`
}
