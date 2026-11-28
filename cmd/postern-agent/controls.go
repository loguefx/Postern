package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os/exec"
	"slices"
	"strings"
	"time"

	"postern/internal/agent"
)

// Controls: the agent asks Postern for commands (it never listens itself),
// runs only the fixed actions in agent.Actions on containers that exist,
// and posts back the result.

var dockerSlow = &http.Client{
	Timeout:   3 * time.Minute,
	Transport: docker.Transport,
}

func runControls(cfg config) {
	poll := &http.Client{Timeout: 40 * time.Second}
	base := strings.TrimRight(cfg.Postern, "/")
	for {
		req, _ := http.NewRequest(http.MethodGet, base+"/api/agent/commands", nil)
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
		resp, err := poll.Do(req)
		if err != nil {
			time.Sleep(10 * time.Second)
			continue
		}
		var cmds []agent.Command
		if resp.StatusCode == http.StatusOK {
			json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&cmds)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			time.Sleep(30 * time.Second) // old Postern, or the token was replaced
			continue
		}
		for _, c := range cmds {
			go func(c agent.Command) {
				res := runCommand(c)
				body, _ := json.Marshal(res)
				req, _ := http.NewRequest(http.MethodPost, base+"/api/agent/result", bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+cfg.Token)
				req.Header.Set("Content-Type", "application/json")
				if r, err := client.Do(req); err == nil {
					r.Body.Close()
				} else {
					log.Printf("controls: sending result: %v", err)
				}
			}(c)
		}
	}
}

type inspect struct {
	Name   string
	Config struct {
		Image  string
		Tty    bool
		Labels map[string]string
	}
	State struct{ Status string }
}

func runCommand(c agent.Command) agent.Result {
	res := agent.Result{ID: c.ID}
	if !slices.Contains(agent.Actions, c.Action) || c.Container == "" || strings.ContainsAny(c.Container, "/?#&") {
		res.Output = "Not something this agent does."
		return res
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var info inspect
	if err := dockerGet(ctx, "/containers/"+url.PathEscape(c.Container)+"/json", &info); err != nil {
		res.Output = "No container called " + c.Container + "."
		return res
	}
	log.Printf("controls: %s %s", c.Action, c.Container)
	name := url.PathEscape(c.Container)
	switch c.Action {
	case "logs":
		n := c.Lines
		if n <= 0 || n > 2000 {
			n = 300
		}
		out, err := containerLogs(ctx, name, n, info.Config.Tty)
		if err != nil {
			res.Output = "Couldn't read the logs: " + err.Error()
			return res
		}
		res.OK, res.Output = true, out
	case "restart", "stop", "start":
		q := ""
		if c.Action != "start" {
			q = "?t=15"
		}
		code, msg, err := dockerPost(ctx, "/containers/"+name+"/"+c.Action+q)
		switch {
		case err != nil:
			res.Output = err.Error()
		case code == http.StatusNotModified:
			res.OK, res.Output = true, map[string]string{"stop": "It was already stopped.", "start": "It was already running."}[c.Action]
		case code >= 300:
			res.Output = fmt.Sprintf("Docker said: %s", msg)
		default:
			res.OK = true
			res.Output = map[string]string{"restart": "Restarted.", "stop": "Stopped.", "start": "Started."}[c.Action]
		}
	case "update":
		res = update(ctx, c, info)
	}
	return res
}

func dockerPost(ctx context.Context, path string) (int, string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker"+path, nil)
	resp, err := dockerSlow.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var m struct{ Message string }
	json.Unmarshal(b, &m)
	return resp.StatusCode, firstOf(m.Message, strings.TrimSpace(string(b))), nil
}

// containerLogs reads the last n lines, untangling Docker's stdout/stderr frames.
func containerLogs(ctx context.Context, name string, n int, tty bool) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://docker/containers/%s/logs?stdout=1&stderr=1&timestamps=1&tail=%d", name, n), nil)
	resp, err := dockerSlow.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if tty {
		return string(raw), nil
	}
	var out bytes.Buffer
	for len(raw) >= 8 {
		size := int(binary.BigEndian.Uint32(raw[4:8]))
		if 8+size > len(raw) {
			size = len(raw) - 8
		}
		out.Write(raw[8 : 8+size])
		raw = raw[8+size:]
	}
	return out.String(), nil
}

// update pulls the newest image. For Compose containers it also recreates
// the container the way `docker compose up -d` does; for others it says so.
func update(ctx context.Context, c agent.Command, info inspect) agent.Result {
	res := agent.Result{ID: c.ID}
	l := info.Config.Labels
	project, service, dir := l["com.docker.compose.project"], l["com.docker.compose.service"], l["com.docker.compose.project.working_dir"]
	if project != "" && service != "" && dir != "" {
		if _, err := exec.LookPath("docker"); err != nil {
			res.Output = "The docker command isn't installed on this server, so the agent can't run docker compose."
			return res
		}
		args := []string{"compose", "-p", project, "--project-directory", dir}
		for _, f := range strings.Split(l["com.docker.compose.project.config_files"], ",") {
			if f = strings.TrimSpace(f); f != "" {
				args = append(args, "-f", f)
			}
		}
		var log bytes.Buffer
		for _, step := range [][]string{{"pull", service}, {"up", "-d", service}} {
			cmd := exec.CommandContext(ctx, "docker", append(append([]string{}, args...), step...)...)
			cmd.Dir = dir
			cmd.Stdout, cmd.Stderr = &log, &log
			fmt.Fprintf(&log, "$ docker compose %s\n", strings.Join(step, " "))
			if err := cmd.Run(); err != nil {
				res.Output = log.String() + "\nFailed: " + err.Error()
				return res
			}
		}
		res.OK, res.Output = true, log.String()+"\nUpdated "+service+"."
		return res
	}
	img := info.Config.Image
	registry, repo, tag := parseRef(img)
	from := repo
	if registry != "registry-1.docker.io" {
		from = registry + "/" + repo
	}
	code, msg, err := dockerPost(ctx, "/images/create?fromImage="+url.QueryEscape(from)+"&tag="+url.QueryEscape(tag))
	if err != nil || code >= 300 {
		res.Output = "Couldn't pull " + img + ": " + firstOf(msg, fmt.Sprint(err))
		return res
	}
	res.OK = true
	res.Output = "Pulled the newest " + img + ". This container wasn't started with Docker Compose, so recreate it yourself (with the same docker run options) to use the new image."
	return res
}
