package portal

import (
	"bufio"
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSMTP accepts mail and hands each message's data to got.
func fakeSMTP(t *testing.T, got chan<- string) string {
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
				r := bufio.NewReader(c)
				say := func(s string) { io.WriteString(c, s+"\r\n") }
				say("220 fake ESMTP")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
						say("250 fake")
					case strings.HasPrefix(cmd, "DATA"):
						say("354 go on")
						var b strings.Builder
						for {
							l, err := r.ReadString('\n')
							if err != nil || l == ".\r\n" {
								break
							}
							b.WriteString(l)
						}
						got <- b.String()
						say("250 ok")
					case strings.HasPrefix(cmd, "QUIT"):
						say("221 bye")
						return
					default:
						say("250 ok")
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestRepoFeatures(t *testing.T) {
	e := newCodeEnv(t)
	os.MkdirAll(e.work, 0o755)

	// Notifications: a fake ntfy topic and a fake mail server.
	var mu sync.Mutex
	var pushes []string
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		title, _ := new(mime.WordDecoder).DecodeHeader(r.Header.Get("Title")) // ntfy decodes RFC 2047 titles too
		pushes = append(pushes, title+" | "+string(b))
		mu.Unlock()
	}))
	defer ntfy.Close()
	mails := make(chan string, 20)
	smtpHost, smtpPort, _ := net.SplitHostPort(fakeSMTP(t, mails))
	st, loc := e.req("alice", "POST", "/admin/settings/notifications", url.Values{"ntfy_url": {ntfy.URL + "/homelab"},
		"smtp_host": {smtpHost}, "smtp_port": {smtpPort}, "from": {"Postern <postern@example.test>"},
		"on": {"pr_opened", "pr_merged", "review", "comment", "issue_opened", "run_failed"}})
	must(t, st, loc, http.StatusSeeOther)
	st, loc = e.req("alice", "POST", "/admin/settings/notifications/test", nil)
	must(t, st, loc, http.StatusSeeOther)
	if m := <-mails; !strings.Contains(m, "Subject: Postern test notification") || !strings.Contains(m, "To: alice@example.test") {
		t.Fatalf("test email: %s", m)
	}

	// A repository with CI, pushed before it's protected.
	e.req("alice", "POST", "/code", url.Values{"name": {"guard"}, "group": {"2"}})
	clone := filepath.Join(e.work, "guard")
	e.mustGit(e.work, "clone", e.gitURL("bob", testPassword, "guard"), clone)
	e.mustGit(clone, "switch", "-c", "main")
	os.MkdirAll(filepath.Join(clone, ".github", "workflows"), 0o755)
	os.WriteFile(filepath.Join(clone, ".github", "workflows", "ci.yml"), []byte("on: [push, pull_request]\njobs:\n  t:\n    runs-on: x\n    steps:\n      - run: test -f app.txt\n"), 0o644)
	os.WriteFile(filepath.Join(clone, "app.txt"), []byte("one\ntwo\nthree\n"), 0o644)
	e.mustGit(clone, "add", ".")
	e.mustGit(clone, "commit", "-m", "Start")
	e.mustGit(clone, "push", "-u", "origin", "main")
	waitRuns(t, e, "guard", 1)

	// Protect main fully, and release/* against force-pushes only.
	st, loc = e.req("alice", "POST", "/code/guard/settings/protection", url.Values{"pattern": {"main"},
		"require_pr": {"1"}, "require_checks": {"1"}, "require_approval": {"1"}, "block_force": {"1"}, "block_delete": {"1"}})
	must(t, st, loc, http.StatusSeeOther)
	e.req("alice", "POST", "/code/guard/settings/protection", url.Values{"pattern": {"release/*"}, "block_force": {"1"}})
	os.WriteFile(filepath.Join(clone, "app.txt"), []byte("one\n2\nthree\n"), 0o644)
	e.mustGit(clone, "commit", "-am", "Straight to main")
	if out, err := e.git(clone, "push"); err == nil || !strings.Contains(out, "main is protected") {
		t.Fatalf("direct push to main: %v\n%s", err, out)
	}
	if out, err := e.git(clone, "push", "origin", ":main"); err == nil || !strings.Contains(out, "can't be deleted") {
		t.Fatalf("deleting main: %v\n%s", err, out)
	}
	e.mustGit(clone, "push", "origin", "HEAD:release/1")
	e.mustGit(clone, "reset", "--hard", "HEAD~1")
	if out, err := e.git(clone, "push", "--force", "origin", "HEAD:release/1"); err == nil || !strings.Contains(out, "force-pushes") {
		t.Fatalf("force push to release/1: %v\n%s", err, out)
	}
	// Web edits to main go to a new branch instead.
	st, body := e.req("bob", "GET", "/code/guard/edit/app.txt", nil)
	must(t, st, body, 200, "main is protected", `value="bob-patch-1"`)
	head := strings.TrimSpace(e.mustGit(clone, "rev-parse", "HEAD"))
	st, body = e.req("bob", "POST", "/code/guard/commit?ref=main", url.Values{"base": {head}, "ref": {"main"}, "orig": {"app.txt"},
		"path": {"app.txt"}, "content": {"x\n"}, "branch": {"main"}})
	must(t, st, body, http.StatusConflict, "protected")

	// A pull request: blocked until checks pass and someone approves.
	e.mustGit(clone, "switch", "-c", "feat")
	os.WriteFile(filepath.Join(clone, "app.txt"), []byte("one\nTWO\nthree\nfour\n"), 0o644)
	e.mustGit(clone, "commit", "-am", "Shout two, add four")
	e.mustGit(clone, "push", "-u", "origin", "feat")
	e.req("bob", "POST", "/code/guard/pulls", url.Values{"base": {"main"}, "head": {"feat"}, "title": {"Shout"}})
	waitRuns(t, e, "guard", 3)
	st, body = e.req("bob", "GET", "/code/guard/pulls/1", nil)
	must(t, st, body, 200, "main is protected", "needs an approving review", "Merging is blocked")
	baseSHA := regexp.MustCompile(`name="base_sha" value="([0-9a-f]+)"`).FindStringSubmatch(body)[1]
	headSHA := regexp.MustCompile(`name="head_sha" value="([0-9a-f]+)"`).FindStringSubmatch(body)[1]
	e.req("bob", "POST", "/code/guard/pulls/1/merge", url.Values{"base_sha": {baseSHA}, "head_sha": {headSHA}})
	if m, _ := e.s.Repos.ReadMeta("guard"); m.Issue(1).State != "open" {
		t.Fatal("merged without approval")
	}
	// Bob can't approve his own; Alice comments on a line, asks for changes, then approves.
	st, loc = e.req("bob", "POST", "/code/guard/pulls/1/review", url.Values{"state": {"approved"}})
	must(t, st, loc, http.StatusSeeOther)
	st, loc = e.req("alice", "POST", "/code/guard/pulls/1/comments", url.Values{"path": {"app.txt"}, "line": {"2"}, "side": {"new"},
		"commit": {headSHA}, "code": {"TWO"}, "body": {"Why **shout**?"}})
	must(t, st, loc, http.StatusSeeOther, "?tab=files#c")
	e.req("alice", "POST", "/code/guard/pulls/1/review", url.Values{"state": {"changes_requested"}, "body": {"Please lower it"}})
	st, body = e.req("bob", "GET", "/code/guard/pulls/1", nil)
	must(t, st, body, 200, "commented on", "app.txt</code> line 2", "<strong>shout</strong>", "requested changes", "Someone asked for changes")
	st, body = e.req("bob", "GET", "/code/guard/pulls/1?tab=files", nil)
	must(t, st, body, 200, `data-new="2"`, `data-path="app.txt"`, "Why", "Review changes")
	e.req("alice", "POST", "/code/guard/pulls/1/review", url.Values{"state": {"approved"}, "body": {"Fine, ship it"}})
	st, body = e.req("bob", "GET", "/code/guard/pulls/1", nil)
	must(t, st, body, 200, "approved these changes", "Merge pull request")
	if strings.Contains(body, "Merging is blocked") {
		t.Fatal("still blocked after approval")
	}
	st, loc = e.req("bob", "POST", "/code/guard/pulls/1/merge", url.Values{"base_sha": {baseSHA}, "head_sha": {headSHA}, "method": {"merge"}, "message": {"Merge #1"}})
	must(t, st, loc, http.StatusSeeOther)
	if m, _ := e.s.Repos.ReadMeta("guard"); m.Issue(1).State != "merged" {
		t.Fatal("approved pull request didn't merge")
	}

	// Releases, tags and downloads.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range map[string]string{"tag": "v1.0.0", "target": "main", "title": "First!", "notes": "## New\n- shouting"} {
		mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("files", "app-linux.tar")
	fw.Write([]byte("binary-ish contents"))
	mw.Close()
	req, _ := http.NewRequest("POST", e.srv.URL+"/code/guard/releases", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.AddCookie(e.cookies["bob"])
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil || resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("release: %v %v", err, resp)
	}
	resp.Body.Close()
	st, body = e.req("bob", "GET", "/code/guard/releases", nil)
	must(t, st, body, 200, "First!", "Latest", "<h2>New</h2>", "app-linux.tar", "v1.0.0")
	st, body = e.req("bob", "GET", "/code/guard/releases/1/files/app-linux.tar", nil)
	must(t, st, body, 200, "binary-ish contents")
	st, body = e.req("bob", "GET", "/code/guard/archive/v1.0.0.zip?ref=v1.0.0", nil)
	if st != 200 || !strings.HasPrefix(body, "PK") || !strings.Contains(body, "guard-v1.0.0/app.txt") {
		t.Fatalf("zip: %d %q", st, body[:min(60, len(body))])
	}
	st, body = e.req("bob", "GET", "/code/guard/archive/main.tar.gz", nil)
	if st != 200 || !strings.HasPrefix(body, "\x1f\x8b") {
		t.Fatalf("tar.gz: %d", st)
	}
	st, body = e.req("bob", "GET", "/code/guard/tags", nil)
	must(t, st, body, 200, "v1.0.0", "First!")
	e.req("alice", "POST", "/code/guard/tags/delete", url.Values{"tag": {"v1.0.0"}})
	if tags, _ := e.s.Repos.Tags(t.Context(), "guard"); len(tags) != 1 {
		t.Fatal("a tag in use by a release was deleted")
	}

	// Mirroring: import guard as a read-only mirror, using a token.
	_, body = e.req("bob", "POST", "/account/tokens", url.Values{"name": {"mirror"}, "access": {"write"}})
	token := regexp.MustCompile(`pst_[a-z2-7]+`).FindString(body)
	src := e.srv.URL + "/git/guard.git"
	st, loc = e.req("alice", "POST", "/code", url.Values{"name": {"copy"}, "group": {"2"}, "import_url": {src},
		"import_user": {"bob"}, "import_token": {token}, "mirror": {"1"}})
	must(t, st, loc, http.StatusSeeOther, "/code")
	for i := 0; i < 200 && e.s.importing("copy"); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if jobs := e.s.imp.list(); len(jobs) > 0 {
		t.Fatalf("import: %+v", jobs)
	}
	st, body = e.req("bob", "GET", "/code/copy/commits", nil)
	must(t, st, body, 200, "Merge #1", "Shout two")
	mc := filepath.Join(e.work, "mirrorclone")
	e.mustGit(e.work, "clone", e.gitURL("bob", testPassword, "copy"), mc)
	os.WriteFile(filepath.Join(mc, "x.txt"), []byte("x\n"), 0o644)
	e.mustGit(mc, "add", ".")
	e.mustGit(mc, "commit", "-m", "Into the mirror")
	if out, err := e.git(mc, "push", "origin", "HEAD:other"); err == nil || !strings.Contains(out, "read-only mirror") {
		t.Fatalf("push to a mirror: %v\n%s", err, out)
	}
	// New work on guard reaches the mirror when it syncs.
	e.mustGit(clone, "switch", "-c", "later", "origin/main")
	e.mustGit(clone, "pull", "origin", "main")
	os.WriteFile(filepath.Join(clone, "later.txt"), []byte("later\n"), 0o644)
	e.mustGit(clone, "add", ".")
	e.mustGit(clone, "commit", "-m", "Later work")
	e.mustGit(clone, "push", "-u", "origin", "later")
	if err := e.s.Repos.SyncPull(t.Context(), "copy"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.s.Repos.BranchExists(t.Context(), "copy", "later"); !ok {
		t.Fatal("mirror didn't pick up the new branch")
	}
	st, body = e.req("alice", "GET", "/code/copy/settings", nil)
	must(t, st, body, 200, "Read-only mirror", "/git/guard.git")
	if strings.Contains(body, token) {
		t.Fatal("token shown on the settings page")
	}

	// Push mirror: guard -> an empty repository, kept in step after each push.
	e.req("alice", "POST", "/code", url.Values{"name": {"backup"}, "group": {"2"}})
	st, loc = e.req("alice", "POST", "/code/guard/settings/mirror/push", url.Values{"url": {e.srv.URL + "/git/backup.git"},
		"username": {"bob"}, "token": {token}})
	must(t, st, loc, http.StatusSeeOther, "/code/guard/settings#mirror")
	if _, ok := e.s.Repos.BranchExists(t.Context(), "backup", "later"); !ok {
		t.Fatal("push mirror didn't copy branches")
	}
	e.mustGit(clone, "push", "origin", "later:newer")
	for i := 0; i < 100; i++ {
		if _, ok := e.s.Repos.BranchExists(t.Context(), "backup", "newer"); ok {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, ok := e.s.Repos.BranchExists(t.Context(), "backup", "newer"); !ok {
		t.Fatal("push mirror didn't follow a push")
	}
	if _, err := e.req("alice", "POST", "/code/guard/settings/mirror/push", url.Values{"url": {"file:///etc"}}); err != "" && !strings.Contains(err, "settings") {
		t.Log(err)
	}
	if m, _ := e.s.Repos.ReadMeta("guard"); m.PushMirror.URL != e.srv.URL+"/git/backup.git" {
		t.Fatal("a file:// mirror was accepted")
	}

	// Alice (who has an email address) heard about Bob's pull request.
	deadline := time.After(10 * time.Second)
	var got []string
	for len(got) < 1 {
		select {
		case m := <-mails:
			if strings.Contains(m, "guard") {
				got = append(got, m)
			}
		case <-deadline:
			t.Fatal("no email about the pull request")
		}
	}
	mu.Lock()
	all := strings.Join(pushes, "\n")
	mu.Unlock()
	for _, want := range []string{"opened #1 Shout", "approved #1", "merged #1"} {
		if !strings.Contains(all, want) {
			t.Errorf("ntfy missing %q in:\n%s", want, all)
		}
	}
}
