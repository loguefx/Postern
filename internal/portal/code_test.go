package portal

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"postern/internal/actions"
	"postern/internal/auth"
	"postern/internal/config"
	"postern/internal/directory"
	"postern/internal/dns"
	"postern/internal/firewall"
	"postern/internal/health"
	"postern/internal/keys"
	"postern/internal/repos"
	"postern/internal/sshgit"
	"postern/internal/store"
)

// Test people: alice is an admin, bob is in Family (id 2), carol is in no group.
var testUsers = map[string]directory.User{
	"alice": {ID: "alice", Email: "alice@example.test", DisplayName: "Alice", Groups: []directory.Group{{ID: 1, DisplayName: directory.AdminsGroup}}},
	"bob":   {ID: "bob", DisplayName: "Bob", Groups: []directory.Group{{ID: 2, DisplayName: "Family"}}},
	"carol": {ID: "carol", DisplayName: "Carol"},
}

const testPassword = "correct horse"

// fakeLLDAP answers the few GraphQL queries the Code pages make.
func fakeLLDAP(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/simple/login" {
			json.NewEncoder(w).Encode(map[string]string{"token": "t"})
			return
		}
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		var data any
		switch {
		case strings.Contains(req.Query, "user(userId"):
			u, ok := testUsers[req.Variables["id"].(string)]
			if !ok {
				json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"message": "not found"}}})
				return
			}
			data = map[string]any{"user": u}
		case strings.Contains(req.Query, "query { groups"):
			data = map[string]any{"groups": []map[string]any{
				{"id": 1, "displayName": directory.AdminsGroup, "users": []any{}},
				{"id": 2, "displayName": "Family", "users": []any{}},
			}}
		default:
			var us []directory.User
			for _, u := range testUsers {
				us = append(us, u)
			}
			data = map[string]any{"users": us}
		}
		json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
}

// fakeLDAP accepts binds with testPassword and rejects everything else.
func fakeLDAP(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					p, err := ber.ReadPacket(c)
					if err != nil || len(p.Children) < 2 || p.Children[1].Tag != 0 {
						return
					}
					op := p.Children[1]
					code := int64(49) // invalid credentials
					if len(op.Children) >= 3 && op.Children[2].Data.String() == testPassword {
						code = 0
					}
					resp := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
					resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, p.Children[0].Value, ""))
					br := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 1, nil, "")
					br.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
					br.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
					br.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
					resp.AppendChild(br)
					c.Write(resp.Bytes())
				}
			}(c)
		}
	}()
	return "ldap://" + ln.Addr().String()
}

type codeEnv struct {
	s       *Server
	t       *testing.T
	srv     *httptest.Server
	cookies map[string]*http.Cookie
	work    string
}

func newCodeEnv(t *testing.T) *codeEnv {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	lldap := fakeLLDAP(t)
	t.Cleanup(lldap.Close)
	ldapURL := fakeLDAP(t)
	tmp := t.TempDir()
	rs, err := repos.Open(filepath.Join(tmp, "repos"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.Server{DataDir: tmp}, Directory: config.Directory{BaseDN: "dc=test"}, DNS: config.DNS{Listen: "127.0.0.1:0", KeepDays: 30}}
	st, err := store.Open(filepath.Join(tmp, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	act, err := dns.OpenActivity(filepath.Join(tmp, "dns"), 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dnsSrv := &dns.Server{Listen: "127.0.0.1:0", OnQuery: act.Record}
	dnsSrv.SetRules(nil, nil)
	gitKeys, err := keys.Open(filepath.Join(tmp, "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	sshSrv := &sshgit.Server{Listen: "127.0.0.1:0", HostKey: filepath.Join(tmp, "hostkey"), Keys: gitKeys, Repos: rs}
	dnsLists, _ := dns.OpenLists(filepath.Join(tmp, "dns", "lists"))
	usage, _ := firewall.OpenUsage(filepath.Join(tmp, "bandwidth"), 24*time.Hour)
	runner := actions.New(rs, "shell")
	runCtx, stopRunner := context.WithCancel(context.Background())
	t.Cleanup(stopRunner)
	runner.Start(runCtx)
	sessions := auth.New([]byte("0123456789abcdef0123456789abcdef"), time.Hour)
	s, err := New(cfg, Deps{
		Dir: directory.NewClient(lldap.URL, "admin", "x"), Pw: directory.Passworder{URL: ldapURL},
		Sessions: sessions, Identities: firewall.NewIdentities(), Repos: rs,
		Store: st, DNS: dnsSrv, DNSActivity: act, Actions: runner, Keys: gitKeys, SSH: sshSrv,
		DNSLists: dnsLists, Usage: usage, Health: health.New(),
	})
	if err != nil {
		t.Fatal(err)
	}
	s.setupDone.Store(true)
	sshSrv.Authorize, sshSrv.AfterPush = s.SSHAuthorize, s.SSHAfterPush
	runner.OnFinish = s.RunFinished
	go sshSrv.ListenAndServe(runCtx)
	for i := 0; i < 100; i++ {
		if a, _ := sshSrv.Status(); a != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	e := &codeEnv{s: s, t: t, srv: httptest.NewServer(s.Handler()), cookies: map[string]*http.Cookie{}, work: filepath.Join(tmp, "work")}
	t.Cleanup(e.srv.Close)
	for id := range testUsers {
		rec := httptest.NewRecorder()
		sessions.Issue(rec, httptest.NewRequest("GET", "/", nil), id)
		e.cookies[id] = rec.Result().Cookies()[0]
	}
	return e
}

func (e *codeEnv) req(who, method, path string, form url.Values) (int, string) {
	e.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r, _ := http.NewRequest(method, e.srv.URL+path, body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if c := e.cookies[who]; c != nil {
		r.AddCookie(c)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(r)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound {
		return resp.StatusCode, resp.Header.Get("Location")
	}
	return resp.StatusCode, string(b)
}

func (e *codeEnv) gitURL(who, pass, repo string) string {
	u, _ := url.Parse(e.srv.URL)
	u.User = url.UserPassword(who, pass)
	u.Path = "/git/" + repo + ".git"
	return u.String()
}

// git runs a git command in dir and returns combined output.
func (e *codeEnv) git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_AUTHOR_NAME=Alice", "GIT_AUTHOR_EMAIL=a@x",
		"GIT_COMMITTER_NAME=Alice", "GIT_COMMITTER_EMAIL=a@x", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e *codeEnv) mustGit(dir string, args ...string) string {
	e.t.Helper()
	out, err := e.git(dir, args...)
	if err != nil {
		e.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return out
}

func must(t *testing.T, status int, body string, wantStatus int, wantIn ...string) {
	t.Helper()
	if status != wantStatus {
		t.Fatalf("status %d, want %d\n%s", status, wantStatus, body)
	}
	for _, w := range wantIn {
		if !strings.Contains(body, w) {
			t.Fatalf("response missing %q\n%s", w, body)
		}
	}
}

func TestCodeEndToEnd(t *testing.T) {
	e := newCodeEnv(t)
	os.MkdirAll(e.work, 0o755)

	// Admin creates a repository for Family.
	st, loc := e.req("alice", "POST", "/code", url.Values{"name": {"demo"}, "description": {"A test repo"}, "group": {"2"}})
	must(t, st, loc, http.StatusSeeOther, "/code/demo")
	st, body := e.req("alice", "GET", "/code/demo", nil)
	must(t, st, body, 200, "This repository is empty", "/git/demo.git")
	st, body = e.req("bob", "GET", "/code", nil)
	must(t, st, body, 200, "demo")
	st, body = e.req("carol", "GET", "/code", nil)
	must(t, st, body, 200)
	if strings.Contains(body, `href="/code/demo"`) {
		t.Fatal("carol can see a repo she has no group for")
	}
	st, _ = e.req("carol", "GET", "/code/demo", nil)
	must(t, st, "", 404)

	// Clone (empty), commit, push.
	clone := filepath.Join(e.work, "demo")
	e.mustGit(e.work, "clone", e.gitURL("alice", testPassword, "demo"), clone)
	e.mustGit(clone, "switch", "-c", "main")
	os.WriteFile(filepath.Join(clone, "README.md"), []byte("# Demo\n\nHello.\n"), 0o644)
	os.MkdirAll(filepath.Join(clone, "src"), 0o755)
	os.WriteFile(filepath.Join(clone, "src", "app.go"), []byte("package main\n\nfunc main() {\n\tprintln(\"hi\")\n}\n"), 0o644)
	e.mustGit(clone, "add", ".")
	e.mustGit(clone, "commit", "-m", "First commit")
	e.mustGit(clone, "push", "-u", "origin", "main")

	// Second commit: change a line, add one, delete nothing.
	os.WriteFile(filepath.Join(clone, "src", "app.go"), []byte("package main\n\nfunc main() {\n\tprintln(\"hello\")\n\tprintln(\"bye\")\n}\n"), 0o644)
	e.mustGit(clone, "commit", "-am", "Say hello & bye")
	e.mustGit(clone, "push")
	head := strings.TrimSpace(e.mustGit(clone, "rev-parse", "HEAD"))

	// Bob (Family) can clone; Carol can't; a wrong password can't.
	e.mustGit(e.work, "clone", e.gitURL("bob", testPassword, "demo"), filepath.Join(e.work, "bob"))
	if out, err := e.git(e.work, "clone", e.gitURL("carol", testPassword, "demo"), filepath.Join(e.work, "carol")); err == nil {
		t.Fatalf("carol cloned:\n%s", out)
	}
	if out, err := e.git(e.work, "clone", e.gitURL("bob", "wrong", "demo"), filepath.Join(e.work, "wrong")); err == nil {
		t.Fatalf("wrong password cloned:\n%s", out)
	}

	// Browse.
	st, body = e.req("bob", "GET", "/code/demo", nil)
	must(t, st, body, 200, "README.md", "src", "Say hello &amp; bye", "<h1>Demo</h1>")
	st, body = e.req("bob", "GET", "/code/demo/tree/src", nil)
	must(t, st, body, 200, "app.go")
	st, body = e.req("bob", "GET", "/code/demo/blob/src/app.go", nil)
	must(t, st, body, 200, `id="L4"`, "println(&#34;hello&#34;)", "Edit")
	st, body = e.req("bob", "GET", "/code/demo/raw/src/app.go", nil)
	must(t, st, body, 200, "println(\"bye\")")
	st, body = e.req("bob", "GET", "/code/demo/commits", nil)
	must(t, st, body, 200, "First commit", "Say hello &amp; bye")

	// The commit page shows added, removed and untouched lines.
	st, body = e.req("bob", "GET", "/code/demo/commit/"+head, nil)
	must(t, st, body, 200, "1 file changed", "+2", "−1", `<tr class="add"`, `<tr class="del"`, `<tr class="ctx"`, "src/app.go")
	st, body = e.req("bob", "GET", "/code/demo/commit/"+head+"?view=split&context=all", nil)
	must(t, st, body, 200, "diff split", `class="code del"`, `class="code add"`, "Show only changes")

	// Edit in the browser, onto a new branch.
	st, body = e.req("bob", "GET", "/code/demo/edit/README.md", nil)
	must(t, st, body, 200, "Commit changes", "Hello.")
	st, loc = e.req("bob", "POST", "/code/demo/commit?ref=main", url.Values{
		"base": {head}, "ref": {"main"}, "orig": {"README.md"}, "path": {"README.md"},
		"content": {"# Demo\r\n\r\nHello from the browser.\r\n"}, "message": {"Edit README"}, "branch": {"feature/readme"},
	})
	must(t, st, loc, http.StatusSeeOther, "/code/demo/commit/")
	// A stale edit (base no longer the tip) is refused, and the text is kept.
	st, body = e.req("bob", "POST", "/code/demo/commit?ref=feature/readme", url.Values{
		"base": {head}, "ref": {"feature/readme"}, "orig": {"README.md"}, "path": {"README.md"},
		"content": {"conflicting"}, "message": {"x"}, "branch": {"feature/readme"},
	})
	must(t, st, body, http.StatusConflict, "Someone pushed", "conflicting")

	// Compare the branch with main; the web commit kept LF line endings.
	st, body = e.req("bob", "GET", "/code/demo/compare?from=main&to=feature/readme", nil)
	must(t, st, body, 200, "1 commit", "Edit README", "README.md", "Hello from the browser.")
	e.mustGit(clone, "fetch")
	if got := e.mustGit(clone, "show", "origin/feature/readme:README.md"); got != "# Demo\n\nHello from the browser.\n" {
		t.Fatalf("README on branch = %q", got)
	}

	// New file from the browser, then delete it.
	st, loc = e.req("bob", "POST", "/code/demo/commit?ref=main", url.Values{
		"new": {"1"}, "base": {head}, "ref": {"main"}, "path": {"docs/notes.txt"}, "content": {"note\n"}, "branch": {"main"},
	})
	must(t, st, loc, http.StatusSeeOther, "/code/demo/commit/")
	e.mustGit(clone, "pull")
	if b, _ := os.ReadFile(filepath.Join(clone, "docs", "notes.txt")); string(b) != "note\n" {
		t.Fatalf("notes.txt = %q", b)
	}
	tip := strings.TrimSpace(e.mustGit(clone, "rev-parse", "HEAD"))
	st, loc = e.req("bob", "POST", "/code/demo/delete/docs/notes.txt", url.Values{"base": {tip}})
	must(t, st, loc, http.StatusSeeOther, "/code/demo/tree/docs")
	st, body = e.req("bob", "GET", "/code/demo/commits", nil)
	must(t, st, body, 200, "Delete docs/notes.txt", "Add notes.txt", "Bob")

	// Settings are admin-only; delete needs the name typed.
	st, _ = e.req("bob", "GET", "/code/demo/settings", nil)
	must(t, st, "", 403)
	st, body = e.req("alice", "GET", "/code/demo/settings", nil)
	must(t, st, body, 200, "Family")
	e.req("alice", "POST", "/code/demo/settings/delete", url.Values{"confirm": {"nope"}})
	st, _ = e.req("alice", "GET", "/code/demo", nil)
	must(t, st, "", 200)
	e.req("alice", "POST", "/code/demo/settings/delete", url.Values{"confirm": {"demo"}})
	st, _ = e.req("alice", "GET", "/code/demo", nil)
	must(t, st, "", 404)
}

// TestCodeDemo serves a populated Postern for looking at in a browser:
// POSTERN_DEMO=127.0.0.1:8099 go test ./internal/portal -run TestCodeDemo -timeout 0
func TestCodeDemo(t *testing.T) {
	addr := os.Getenv("POSTERN_DEMO")
	if addr == "" {
		t.Skip("set POSTERN_DEMO=host:port to run")
	}
	e := newCodeEnv(t)
	h := e.srv.Config.Handler
	e.srv.Close()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	e.srv = &httptest.Server{Listener: ln, Config: &http.Server{Handler: h}}
	e.srv.Start()
	os.MkdirAll(e.work, 0o755)
	e.req("alice", "POST", "/code", url.Values{"name": {"homelab"}, "description": {"Configs for the house"}, "group": {"2"}})
	e.req("alice", "POST", "/code", url.Values{"name": {"empty-one"}})
	clone := filepath.Join(e.work, "homelab")
	e.mustGit(e.work, "clone", e.gitURL("alice", testPassword, "homelab"), clone)
	e.mustGit(clone, "switch", "-c", "main")
	write := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(clone, p)), 0o755)
		os.WriteFile(filepath.Join(clone, p), []byte(s), 0o644)
	}
	write("README.md", "# homelab\n\nEverything that runs in the house.\n\n- compose files\n- scripts\n")
	write("compose.yaml", "services:\n  jellyfin:\n    image: jellyfin/jellyfin:10.9\n    ports:\n      - \"8096:8096\"\n    restart: unless-stopped\n")
	write("scripts/backup.sh", "#!/bin/sh\nset -e\nrsync -a /data /backup\necho done\n")
	write("old-notes.txt", "remember to rotate keys\n")
	e.mustGit(clone, "add", ".")
	e.mustGit(clone, "commit", "-m", "Initial import")
	write("compose.yaml", "services:\n  jellyfin:\n    image: jellyfin/jellyfin:10.10\n    ports:\n      - \"8096:8096\"\n    volumes:\n      - ./media:/media\n    restart: unless-stopped\n  pihole:\n    image: pihole/pihole:latest\n")
	write("scripts/backup.sh", "#!/bin/sh\nset -eu\nrsync -a --delete /data /backup\necho \"backup finished at $(date)\"\n")
	os.Remove(filepath.Join(clone, "old-notes.txt"))
	write("docs/network.md", "# Network\n\nVLAN 10: trusted\nVLAN 20: IoT\n")
	write(".github/workflows/ci.yml", "name: Validate\non: [push, pull_request, workflow_dispatch]\njobs:\n  lint:\n    name: Check compose file\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - name: Compose file has services\n        run: |\n          echo \"Checking compose.yaml on $GITHUB_REF_NAME\"\n          grep -c 'image:' compose.yaml\n          grep -q services compose.yaml && echo 'looks good'\n      - name: No latest tags\n        run: |\n          if grep -n ':latest' compose.yaml; then echo 'pin your image versions' >&2; exit 1; fi\n")
	e.mustGit(clone, "add", "-A")
	e.mustGit(clone, "commit", "-m", "Upgrade Jellyfin, add Pi-hole\n\nAlso tightens the backup script and drops old notes.")
	e.mustGit(clone, "push", "-u", "origin", "main")
	e.mustGit(clone, "switch", "-c", "feature/grafana")
	write("compose.yaml", "services:\n  jellyfin:\n    image: jellyfin/jellyfin:10.10\n    ports:\n      - \"8096:8096\"\n    volumes:\n      - ./media:/media\n    restart: unless-stopped\n  pihole:\n    image: pihole/pihole:latest\n  grafana:\n    image: grafana/grafana:11\n")
	e.mustGit(clone, "commit", "-am", "Add Grafana")
	e.mustGit(clone, "push", "-u", "origin", "feature/grafana")
	e.req("bob", "POST", "/code/homelab/issues", url.Values{"title": {"Pi-hole uses the latest tag"}, "labels": {"bug"},
		"body": {"The **Validate** workflow fails because `pihole/pihole:latest` isn't pinned.\n\n- [x] find the version we run\n- [ ] pin it in compose.yaml"}})
	e.req("alice", "POST", "/code/homelab/issues", url.Values{"title": {"Add Grafana dashboards"}, "labels": {"idea, monitoring"}, "body": {"Would be nice to graph the UPS."}})
	e.req("alice", "POST", "/code/homelab/issues/1/comment", url.Values{"body": {"We run 2024.07.0, I'll pin it."}})
	e.req("alice", "POST", "/code/homelab/pulls", url.Values{"base": {"main"}, "head": {"feature/grafana"}, "title": {"Add Grafana"},
		"labels": {"monitoring"}, "body": {"Adds Grafana next to Pi-hole.\n\nCloses #2"}})
	seedTraffic(e.s)
	seedNetworkMap(e.s)
	e.s.DNS.Listen = "127.0.0.1:5399"
	go e.s.DNS.ListenAndServe(context.Background())
	go e.s.RunNetCheck(context.Background())
	t.Logf("demo on http://%s  (cookie postern_session=%s for alice)", addr, e.cookies["alice"].Value)
	os.WriteFile(filepath.Join(os.TempDir(), "postern-demo-cookie.txt"), []byte(e.cookies["alice"].Value), 0o600)
	select {}
}
