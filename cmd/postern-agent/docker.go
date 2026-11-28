package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"postern/internal/agent"
)

// Containers come from the Docker API on its socket. Update checks ask each
// image's registry (anonymously) for the current digest of the tag the
// container runs, at most every 6 hours per image.

const dockerSock = "/var/run/docker.sock"

var docker = &http.Client{
	Timeout: 15 * time.Second,
	Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", dockerSock)
	}},
}

func dockerGet(ctx context.Context, path string, v any) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	resp, err := docker.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("docker: HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(v)
}

type imageInfo struct {
	RepoDigests []string
	Config      struct {
		Labels map[string]string
	}
}

func containers(ctx context.Context) ([]agent.Container, error) {
	var list []struct {
		Names   []string
		Image   string
		ImageID string
		State   string
		Status  string
		Created int64
		Labels  map[string]string
	}
	if err := dockerGet(ctx, "/containers/json?all=1", &list); err != nil {
		return nil, err
	}
	images := map[string]imageInfo{}
	var out []agent.Container
	for _, c := range list {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		ct := agent.Container{Name: name, Image: c.Image, State: c.State, Status: c.Status, Created: time.Unix(c.Created, 0)}
		if p, sv := c.Labels["com.docker.compose.project"], c.Labels["com.docker.compose.service"]; p != "" && sv != "" {
			ct.Compose = p + "/" + sv
		}
		info, ok := images[c.ImageID]
		if !ok {
			dockerGet(ctx, "/images/"+url.PathEscape(c.ImageID)+"/json", &info)
			images[c.ImageID] = info
		}
		l := info.Config.Labels
		ct.Version = firstOf(l["org.opencontainers.image.version"], l["build_version"], l["version"])
		ct.Source = firstOf(l["org.opencontainers.image.source"], l["org.opencontainers.image.url"])
		out = append(out, ct)
		digestMu.Lock()
		imageDigests[c.Image] = info.RepoDigests
		digestMu.Unlock()
	}
	return out, nil
}

// imageDigests: image ref -> the digests the local image is known by.
var (
	digestMu     sync.Mutex
	imageDigests = map[string][]string{}
)

func localDigests(ref string) []string {
	digestMu.Lock()
	defer digestMu.Unlock()
	return imageDigests[ref]
}

func firstOf(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

func (c *collector) attachUpdates(cs []agent.Container) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var due []string
	for i := range cs {
		ref := cs[i].Image
		if u, ok := c.updates[ref]; ok {
			uu := u
			cs[i].Update = &uu
			if time.Since(u.Checked) < 6*time.Hour {
				continue
			}
		}
		if !strings.HasPrefix(ref, "sha256:") && !strings.Contains(ref, "@") {
			due = append(due, ref)
		}
	}
	if len(due) == 0 || c.checking {
		return
	}
	c.checking = true
	go func() { // registries can be slow; report the answer next time
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		seen := map[string]bool{}
		for _, ref := range due {
			if seen[ref] {
				continue
			}
			seen[ref] = true
			u := agent.Update{Checked: time.Now()}
			remote, err := remoteDigest(ctx, ref)
			if err != nil {
				u.Err = err.Error()
			} else {
				u.Available = true
				local := localDigests(ref)
				for _, d := range local {
					if strings.HasSuffix(d, "@"+remote) {
						u.Available = false
					}
				}
				if len(local) == 0 {
					u.Available, u.Err = false, "Built locally, nothing to compare"
				}
			}
			c.mu.Lock()
			c.updates[ref] = u
			c.mu.Unlock()
		}
		c.mu.Lock()
		c.checking = false
		c.mu.Unlock()
	}()
}

// parseRef splits "lscr.io/linuxserver/jellyfin:latest" into registry, repository and tag.
func parseRef(ref string) (registry, repo, tag string) {
	tag = "latest"
	name := ref
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name, tag = name[:i], name[i+1:]
	}
	parts := strings.SplitN(name, "/", 2)
	if len(parts) == 2 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		registry, repo = parts[0], parts[1]
	} else {
		registry, repo = "registry-1.docker.io", name
		if !strings.Contains(repo, "/") {
			repo = "library/" + repo
		}
	}
	if registry == "docker.io" || registry == "index.docker.io" {
		registry = "registry-1.docker.io"
	}
	return
}

var regClient = &http.Client{Timeout: 20 * time.Second}

const manifestTypes = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, " +
	"application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json"

func remoteDigest(ctx context.Context, ref string) (string, error) {
	registry, repo, tag := parseRef(ref)
	u := "https://" + registry + "/v2/" + repo + "/manifests/" + tag
	do := func(token string) (*http.Response, error) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
		req.Header.Set("Accept", manifestTypes)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return regClient.Do(req)
	}
	resp, err := do("")
	if err != nil {
		return "", fmt.Errorf("couldn't reach %s", registry)
	}
	resp.Body.Close()
	if resp.StatusCode == 401 {
		tok, err := registryToken(ctx, resp.Header.Get("Www-Authenticate"), repo)
		if err != nil {
			return "", err
		}
		if resp, err = do(tok); err != nil {
			return "", fmt.Errorf("couldn't reach %s", registry)
		}
		resp.Body.Close()
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("%s answered HTTP %d", registry, resp.StatusCode)
	}
	d := resp.Header.Get("Docker-Content-Digest")
	if d == "" {
		return "", fmt.Errorf("%s didn't say the digest", registry)
	}
	return d, nil
}

// registryToken gets an anonymous pull token, as `docker pull` does.
func registryToken(ctx context.Context, challenge, repo string) (string, error) {
	if !strings.HasPrefix(challenge, "Bearer ") {
		return "", fmt.Errorf("the registry wants a login")
	}
	params := map[string]string{}
	for _, part := range splitParams(strings.TrimPrefix(challenge, "Bearer ")) {
		k, v, _ := strings.Cut(part, "=")
		params[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	realm := params["realm"]
	if realm == "" {
		return "", fmt.Errorf("the registry wants a login")
	}
	q := url.Values{}
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	scope := params["scope"]
	if scope == "" {
		scope = "repository:" + repo + ":pull"
	}
	q.Set("scope", scope)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, realm+"?"+q.Encode(), nil)
	resp, err := regClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil || (body.Token == "" && body.AccessToken == "") {
		return "", fmt.Errorf("the registry wants a login")
	}
	return firstOf(body.Token, body.AccessToken), nil
}

// splitParams splits a=b,c="d,e" on commas outside quotes.
func splitParams(s string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for _, r := range s {
		switch {
		case r == '"':
			quoted = !quoted
			cur.WriteRune(r)
		case r == ',' && !quoted:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	return append(out, cur.String())
}
