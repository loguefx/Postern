package portal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"postern/internal/agent"
	"postern/internal/notify"
	"postern/internal/store"
)

// Servers: machines running postern-agent. Each reports every minute with
// its own token; Postern keeps the latest report, warns about full disks,
// hot or failing drives, stale backups and silent agents, and lists
// containers with newer versions.

type agentState struct {
	mu       sync.Mutex
	reports  map[string]agent.Report
	received map[string]time.Time
	from     map[string]string // agent id -> address it reports from
	active   map[string]string // alert key -> message, while the problem lasts
	updates  map[string]bool   // "agent/container/image" already announced
	lastUpd  time.Time
	loaded   bool
}

func (s *Server) agentRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/agent/report", s.agentReport)
	mux.HandleFunc("GET /agent/install.sh", s.agentInstallScript)
	mux.HandleFunc("GET /agent/postern-agent", s.agentBinary)
	mux.HandleFunc("GET /admin/servers", s.admin(s.serversPage))
	mux.HandleFunc("POST /admin/servers", s.admin(s.serverCreate))
	mux.HandleFunc("GET /admin/servers/{id}", s.admin(s.serverPage))
	mux.HandleFunc("POST /admin/servers/{id}", s.admin(s.serverSettings))
	mux.HandleFunc("POST /admin/servers/{id}/token", s.admin(s.serverToken))
	mux.HandleFunc("POST /admin/servers/{id}/delete", s.admin(s.serverDelete))
	mux.HandleFunc("GET /admin/apps/updates", s.admin(s.updatesPage))
	s.cmdRoutes(mux)
}

func (a *agentState) load(dir string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.loaded {
		return
	}
	a.loaded = true
	a.reports, a.received, a.from = map[string]agent.Report{}, map[string]time.Time{}, map[string]string{}
	a.active, a.updates = map[string]string{}, map[string]bool{}
	files, _ := filepath.Glob(filepath.Join(dir, "agents", "*.json"))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var saved struct {
			Report   agent.Report `json:"report"`
			Received time.Time    `json:"received"`
			From     string       `json:"from"`
		}
		if json.Unmarshal(raw, &saved) == nil {
			id := strings.TrimSuffix(filepath.Base(f), ".json")
			a.reports[id], a.received[id], a.from[id] = saved.Report, saved.Received, saved.From
			for _, c := range saved.Report.Containers { // don't re-announce known updates after a restart
				if c.Update != nil && c.Update.Available {
					a.updates[id+"/"+c.Name+"/"+c.Image] = true
				}
			}
		}
	}
}

func newAgentToken() (token, hash string) {
	b := make([]byte, 24)
	rand.Read(b)
	token = agent.TokenPrefix + hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:])
}

func (s *Server) agentFor(r *http.Request) *store.AgentServer {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !strings.HasPrefix(tok, agent.TokenPrefix) {
		return nil
	}
	sum := sha256.Sum256([]byte(tok))
	h := hex.EncodeToString(sum[:])
	for _, a := range s.Store.View().Agents {
		if subtle.ConstantTimeCompare([]byte(a.TokenHash), []byte(h)) == 1 {
			return &a
		}
	}
	return nil
}

func (s *Server) agentReport(w http.ResponseWriter, r *http.Request) {
	a := s.agentFor(r)
	if a == nil {
		time.Sleep(300 * time.Millisecond)
		http.Error(w, "unknown token", http.StatusUnauthorized)
		return
	}
	var rep agent.Report
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&rep); err != nil {
		http.Error(w, "bad report", http.StatusBadRequest)
		return
	}
	now := time.Now()
	st := &s.agents
	st.load(s.cfg.Server.DataDir)
	st.mu.Lock()
	st.reports[a.ID], st.received[a.ID], st.from[a.ID] = rep, now, clientIP(r)
	st.mu.Unlock()
	if dir := filepath.Join(s.cfg.Server.DataDir, "agents"); s.cfg.Server.DataDir != "" {
		os.MkdirAll(dir, 0o700)
		raw, _ := json.Marshal(map[string]any{"report": rep, "received": now, "from": clientIP(r)})
		tmp := filepath.Join(dir, a.ID+".json.tmp")
		if os.WriteFile(tmp, raw, 0o600) == nil {
			os.Rename(tmp, filepath.Join(dir, a.ID+".json"))
		}
	}
	s.recordMetrics(a.ID, rep, now)
	s.evaluateAgent(*a, rep, now)
	w.WriteHeader(http.StatusNoContent)
}

// ---- alerts ----

type serverProblem struct {
	Key, Text string
	Level     string // warning, critical
}

func agentProblems(a store.AgentServer, rep agent.Report, received, now time.Time) []serverProblem {
	var out []serverProblem
	if now.Sub(received) > 5*time.Minute {
		out = append(out, serverProblem{"silent", fmt.Sprintf("The agent hasn't reported for %s. Is the server off, or the agent stopped?", human(now.Sub(received))), "critical"})
		return out // the rest is old news
	}
	for _, d := range rep.Disks {
		if p := d.Pct(); p >= a.DiskWarn() {
			lvl := "warning"
			if p >= 97 {
				lvl = "critical"
			}
			out = append(out, serverProblem{"disk:" + d.Mount, fmt.Sprintf("%s is %d%% full (%s free).", d.Mount, p, humanSize(int64(d.Total-d.Used))), lvl})
		}
	}
	for _, d := range rep.Drives {
		if wmsg := d.Warning(); wmsg != "" {
			out = append(out, serverProblem{"drive:" + d.Serial + d.Dev, d.Dev + " (" + d.Model + "): " + wmsg, "critical"})
		}
		if d.TempC >= 60 {
			out = append(out, serverProblem{"drivetemp:" + d.Dev, fmt.Sprintf("Drive %s is at %d °C. Drives last longer under 50 °C: check the fans and airflow.", d.Dev, d.TempC), "warning"})
		}
	}
	var hot agent.Temp
	for _, t := range rep.Temps {
		if t.C > hot.C {
			hot = t
		}
	}
	if hot.C >= float64(a.TempWarn()) {
		out = append(out, serverProblem{"temp", fmt.Sprintf("%s is at %.0f °C.", hot.Name, hot.C), "warning"})
	}
	for _, b := range rep.Backups {
		switch {
		case b.Err != "":
			out = append(out, serverProblem{"backup:" + b.Name, "Backup “" + b.Name + "”: " + b.Err, "critical"})
		case !b.Last.IsZero() && now.Sub(b.Last) > a.BackupWarn():
			out = append(out, serverProblem{"backup:" + b.Name, fmt.Sprintf("Backup “%s” last ran %s ago.", b.Name, human(now.Sub(b.Last))), "warning"})
		}
	}
	if rep.MemTotal > 0 && rep.MemAvail*20 < rep.MemTotal {
		out = append(out, serverProblem{"memory", fmt.Sprintf("Only %s of memory is free.", humanSize(int64(rep.MemAvail))), "warning"})
	}
	return out
}

func (s *Server) evaluateAgent(a store.AgentServer, rep agent.Report, received time.Time) {
	now := time.Now()
	probs := agentProblems(a, rep, received, now)
	st := &s.agents
	st.mu.Lock()
	var fresh []serverProblem
	var fixed []string
	seen := map[string]bool{}
	for _, p := range probs {
		k := a.ID + "|" + p.Key
		seen[k] = true
		if _, ok := st.active[k]; !ok {
			fresh = append(fresh, p)
		}
		st.active[k] = p.Text
	}
	for k, text := range st.active {
		if strings.HasPrefix(k, a.ID+"|") && !seen[k] {
			delete(st.active, k)
			if !strings.HasSuffix(k, "|silent") {
				fixed = append(fixed, text)
			} else {
				fixed = append(fixed, "The agent is reporting again.")
			}
		}
	}
	// New container updates, announced at most once a day.
	var newUpd []string
	for _, c := range rep.Containers {
		if c.Update == nil || !c.Update.Available {
			continue
		}
		k := a.ID + "/" + c.Name + "/" + c.Image
		if !st.updates[k] {
			newUpd = append(newUpd, c.Name+" ("+c.Image+")")
		}
	}
	sendUpd := len(newUpd) > 0 && now.Sub(st.lastUpd) > 20*time.Hour
	if sendUpd {
		st.lastUpd = now
		for _, c := range rep.Containers {
			if c.Update != nil && c.Update.Available {
				st.updates[a.ID+"/"+c.Name+"/"+c.Image] = true
			}
		}
	}
	st.mu.Unlock()

	for _, p := range fresh {
		tag := "warning"
		if p.Level == "critical" {
			tag = "rotating_light"
		}
		s.notify(notify.Message{Kind: "server_warn", Tags: tag, Title: a.Name + ": needs attention", Body: p.Text, URL: s.link("/admin/servers/" + a.ID)})
		s.audit.add(auditEntry{User: "postern", Area: "apps", Action: "Server needs attention", Target: a.Name, Detail: p.Text})
	}
	for _, t := range fixed {
		s.audit.add(auditEntry{User: "postern", Area: "apps", Action: "Server problem cleared", Target: a.Name, Detail: t, OK: true})
	}
	if sendUpd {
		body := "New versions are out for: " + strings.Join(newUpd, ", ") + "."
		if len(newUpd) > 6 {
			body = fmt.Sprintf("New versions are out for %d containers, including %s.", len(newUpd), strings.Join(newUpd[:5], ", "))
		}
		s.notify(notify.Message{Kind: "updates", Tags: "package", Title: a.Name + ": updates available", Body: body, URL: s.link("/admin/apps/updates")})
	}
}

// RunAgentWatch notices agents that went quiet.
func (s *Server) RunAgentWatch(ctx context.Context) {
	s.agents.load(s.cfg.Server.DataDir)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
		for _, a := range s.Store.View().Agents {
			s.agents.mu.Lock()
			rep, ok := s.agents.reports[a.ID]
			got := s.agents.received[a.ID]
			s.agents.mu.Unlock()
			if ok {
				s.evaluateAgent(a, rep, got)
			}
		}
	}
}

// ---- pages ----

type serverRow struct {
	store.AgentServer
	Report   *agent.Report
	Received time.Time
	From     string
	Problems []serverProblem
	State    string // up, slow, down, none
	Updates  int
	MemPct   int
	TopTemp  *agent.Temp
}

func (s *Server) serverRows() []serverRow {
	s.agents.load(s.cfg.Server.DataDir)
	now := time.Now()
	var out []serverRow
	for _, a := range s.Store.View().Agents {
		row := serverRow{AgentServer: a, State: "none"}
		s.agents.mu.Lock()
		if rep, ok := s.agents.reports[a.ID]; ok {
			r := rep
			row.Report, row.Received, row.From = &r, s.agents.received[a.ID], s.agents.from[a.ID]
		}
		s.agents.mu.Unlock()
		if row.Report != nil {
			row.Problems = agentProblems(a, *row.Report, row.Received, now)
			row.State = "up"
			for _, p := range row.Problems {
				if p.Level == "critical" {
					row.State = "down"
				} else if row.State == "up" {
					row.State = "slow"
				}
			}
			for _, c := range row.Report.Containers {
				if c.Update != nil && c.Update.Available {
					row.Updates++
				}
			}
			if row.Report.MemTotal > 0 {
				row.MemPct = int(100 - 100*row.Report.MemAvail/row.Report.MemTotal)
			}
			for i := range row.Report.Temps {
				if row.TopTemp == nil || row.Report.Temps[i].C > row.TopTemp.C {
					row.TopTemp = &row.Report.Temps[i]
				}
			}
		}
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func (s *Server) serversPage(w http.ResponseWriter, r *http.Request, u *user) {
	s.render(w, r, u, http.StatusOK, "servers.html", map[string]any{"Rows": s.serverRows()})
}

func (s *Server) serverCreate(w http.ResponseWriter, r *http.Request, u *user) {
	name := strings.Join(strings.Fields(r.FormValue("name")), " ")
	if name == "" || utf8.RuneCountInString(name) > 40 {
		fail(w, r, "/admin/servers", "Give the server a name of up to 40 characters.")
		return
	}
	tok, hash := newAgentToken()
	a := store.AgentServer{ID: store.NewID(), Name: name, TokenHash: hash, Created: time.Now()}
	s.Store.Update(func(st *store.State) error { st.Agents = append(st.Agents, a); return nil })
	s.renderServer(w, r, u, a.ID, tok)
}

func (s *Server) serverToken(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	tok, hash := newAgentToken()
	found := false
	s.Store.Update(func(st *store.State) error {
		for i := range st.Agents {
			if st.Agents[i].ID == id {
				st.Agents[i].TokenHash, found = hash, true
			}
		}
		return nil
	})
	if !found {
		http.Redirect(w, r, "/admin/servers", http.StatusSeeOther)
		return
	}
	s.renderServer(w, r, u, id, tok)
}

func (s *Server) serverPage(w http.ResponseWriter, r *http.Request, u *user) {
	s.renderServer(w, r, u, r.PathValue("id"), "")
}

func (s *Server) renderServer(w http.ResponseWriter, r *http.Request, u *user, id, token string) {
	var row *serverRow
	for _, x := range s.serverRows() {
		if x.ID == id {
			x := x
			row = &x
		}
	}
	if row == nil {
		http.Redirect(w, r, "/admin/servers", http.StatusSeeOther)
		return
	}
	base := s.link("")
	if !strings.HasPrefix(base, "http") {
		base = "http://" + r.Host
	}
	rng := r.URL.Query().Get("range")
	span := map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}[rng]
	if span == 0 {
		rng, span = "24h", 24*time.Hour
	}
	now := time.Now()
	s.render(w, r, u, http.StatusOK, "server.html", map[string]any{"S": row, "Token": token, "Base": base,
		"Range": rng, "Charts": s.serverCharts(id, now.Add(-span), now, row.TempWarn(), row.DiskWarn()), "Ticks": ticks(now.Add(-span), now, 5),
		"Ranges": []mapOpt{{ID: "24h", Label: "24 hours"}, {ID: "7d", Label: "7 days"}, {ID: "30d", Label: "30 days"}}})
}

func (s *Server) serverSettings(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	var disk, temp, hours int
	fmt.Sscan(r.FormValue("disk_pct"), &disk)
	fmt.Sscan(r.FormValue("temp_c"), &temp)
	fmt.Sscan(r.FormValue("backup_hours"), &hours)
	name := strings.Join(strings.Fields(r.FormValue("name")), " ")
	s.Store.Update(func(st *store.State) error {
		for i := range st.Agents {
			a := &st.Agents[i]
			if a.ID != id {
				continue
			}
			if name != "" && utf8.RuneCountInString(name) <= 40 {
				a.Name = name
			}
			if disk >= 50 && disk <= 99 {
				a.DiskPct = disk
			}
			if temp >= 40 && temp <= 110 {
				a.TempC = temp
			}
			if hours >= 1 && hours <= 24*60 {
				a.BackupHours = hours
			}
		}
		return nil
	})
	done(w, r, "/admin/servers/"+id, "Saved.")
}

func (s *Server) serverDelete(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	s.Store.Update(func(st *store.State) error {
		st.Agents = slices.DeleteFunc(st.Agents, func(a store.AgentServer) bool { return a.ID == id })
		return nil
	})
	s.agents.mu.Lock()
	delete(s.agents.reports, id)
	for k := range s.agents.active {
		if strings.HasPrefix(k, id+"|") {
			delete(s.agents.active, k)
		}
	}
	s.agents.mu.Unlock()
	os.Remove(filepath.Join(s.cfg.Server.DataDir, "agents", id+".json"))
	done(w, r, "/admin/servers", "Removed. Its agent's token no longer works; uninstall it on the server with: sudo systemctl disable --now postern-agent")
}

type updateRow struct {
	Server, ServerID string
	agent.Container
	Notes string
}

func (s *Server) updatesPage(w http.ResponseWriter, r *http.Request, u *user) {
	var avail, current, unknown []updateRow
	for _, srv := range s.serverRows() {
		if srv.Report == nil {
			continue
		}
		for _, c := range srv.Report.Containers {
			row := updateRow{Server: srv.Name, ServerID: srv.ID, Container: c, Notes: releaseNotes(c)}
			switch {
			case c.Update == nil:
				unknown = append(unknown, row)
			case c.Update.Err != "":
				unknown = append(unknown, row)
			case c.Update.Available:
				avail = append(avail, row)
			default:
				current = append(current, row)
			}
		}
	}
	s.render(w, r, u, http.StatusOK, "updates.html", map[string]any{"Avail": avail, "Current": current, "Unknown": unknown, "HasAgents": len(s.Store.View().Agents) > 0})
}

// releaseNotes is where to read what changed in an image.
func releaseNotes(c agent.Container) string {
	src := strings.TrimSuffix(c.Source, ".git")
	if strings.HasPrefix(src, "https://github.com/") {
		parts := strings.Split(strings.TrimPrefix(src, "https://github.com/"), "/")
		if len(parts) >= 2 {
			return "https://github.com/" + parts[0] + "/" + parts[1] + "/releases"
		}
	}
	if strings.HasPrefix(src, "https://") {
		return src
	}
	img := c.Image
	if i := strings.LastIndex(img, ":"); i > strings.LastIndex(img, "/") {
		img = img[:i]
	}
	switch {
	case strings.HasPrefix(img, "ghcr.io/"), strings.HasPrefix(img, "lscr.io/"):
		p := strings.Split(strings.SplitN(img, "/", 2)[1], "/")
		if strings.HasPrefix(img, "lscr.io/linuxserver/") && len(p) == 2 {
			return "https://github.com/linuxserver/docker-" + p[1] + "/releases"
		}
		if len(p) >= 2 {
			return "https://github.com/" + p[0] + "/" + p[1] + "/releases"
		}
	case !strings.Contains(strings.SplitN(img, "/", 2)[0], "."):
		if !strings.Contains(img, "/") {
			return "https://hub.docker.com/_/" + img + "?tab=tags"
		}
		return "https://hub.docker.com/r/" + img + "/tags"
	}
	return ""
}

// ---- getting the agent onto a server ----

// agentDir is where the Docker image keeps the agent builds.
const agentDir = "/usr/local/share/postern"

func (s *Server) agentBinary(w http.ResponseWriter, r *http.Request) {
	arch := r.URL.Query().Get("arch")
	if arch != "arm64" {
		arch = "amd64"
	}
	path := filepath.Join(agentDir, "postern-agent-linux-"+arch)
	f, err := os.Open(path)
	if err != nil {
		http.Error(w, "This Postern doesn't include the agent. Build it with: go build ./cmd/postern-agent", http.StatusNotFound)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=postern-agent")
	io.Copy(w, f)
}

func (s *Server) agentInstallScript(w http.ResponseWriter, r *http.Request) {
	base := "http://" + r.Host
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		base = "https://" + r.Host
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	fmt.Fprintf(w, installScript, base)
}

const installScript = `#!/bin/sh
# Installs postern-agent as a systemd service. Usage:
#   curl -fsSL %[1]s/agent/install.sh | sudo sh -s -- <token>
set -eu
TOKEN="${1:-}"
case "$TOKEN" in pa_*) ;; *) echo "Give the token from Postern: sh -s -- pa_..." >&2; exit 1;; esac
[ "$(id -u)" = 0 ] || { echo "Run it with sudo." >&2; exit 1; }
case "$(uname -m)" in x86_64|amd64) ARCH=amd64;; aarch64|arm64) ARCH=arm64;; *) echo "Unsupported CPU: $(uname -m)" >&2; exit 1;; esac
echo "Downloading postern-agent ($ARCH)…"
curl -fsSL "%[1]s/agent/postern-agent?arch=$ARCH" -o /usr/local/bin/postern-agent.new
chmod 755 /usr/local/bin/postern-agent.new
mv /usr/local/bin/postern-agent.new /usr/local/bin/postern-agent
if [ ! -f /etc/postern-agent.yaml ]; then
  umask 077
  cat > /etc/postern-agent.yaml <<EOF
# postern-agent: reports this server's health to Postern.
postern: %[1]s
token: $TOKEN
every: 60s
# Backups to watch (uncomment and edit):
# backups:
#   - name: Photos
#     restic: { repo: /mnt/backup/restic, password_file: /root/.restic-pass }
#   - name: Borg
#     borg: { repo: /mnt/backup/borg, passphrase_file: /root/.borg-pass }
#   - name: Nightly dump
#     path: /mnt/backup/nightly
EOF
else
  sed -i "s|^token:.*|token: $TOKEN|" /etc/postern-agent.yaml
fi
cat > /etc/systemd/system/postern-agent.service <<EOF
[Unit]
Description=Postern agent (reports server health to Postern)
After=network-online.target docker.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/postern-agent -config /etc/postern-agent.yaml
Restart=always
RestartSec=10
# Root so it can read drive health (smartctl) and the Docker socket.
User=root
NoNewPrivileges=true
ProtectHome=read-only

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now postern-agent
systemctl restart postern-agent
command -v smartctl >/dev/null || echo "Tip: install smartmontools so Postern can see drive health."
echo "Done. Postern should show this server within a minute."
`
