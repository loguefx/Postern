package portal

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"postern/internal/repos"
)

func TestMarkdown(t *testing.T) {
	md := markdown{issueURL: "/code/x/issues/"}
	got := string(md.render("# Title\n\nHello **world** and `code` see #12, @bob and https://example.com/a.\n\n" +
		"- [x] done\n- [ ] todo\n\n```go\nfmt.Println(\"<b>\")\n```\n\n> quoted\n\n<script>alert(1)</script> [bad](javascript:alert(1)) [ok](/code/x)"))
	for _, want := range []string{"<h1>Title</h1>", "<strong>world</strong>", "<code>code</code>", `<a class="ref" href="/code/x/issues/12">#12</a>`,
		`<b class="mention">@bob</b>`, `<a href="https://example.com/a" rel="nofollow noopener">https://example.com/a</a>.`,
		`<input type="checkbox" disabled checked> done`, `<input type="checkbox" disabled> todo`,
		`<pre class="md-code" data-lang="go"><code>fmt.Println(&#34;&lt;b&gt;&#34;)`, "<blockquote><p>quoted</p>", "&lt;script&gt;alert(1)&lt;/script&gt;",
		`<a href="/code/x" rel="nofollow noopener">ok</a>`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "<script>") || strings.Contains(got, `href="javascript`) {
		t.Errorf("unsafe output:\n%s", got)
	}
}

// waitRuns waits until every run in the repo is finished and returns them.
func waitRuns(t *testing.T, e *codeEnv, repo string, want int) []*repos.Run {
	t.Helper()
	for i := 0; i < 600; i++ {
		m, _ := e.s.Repos.ReadMeta(repo)
		done := len(m.Runs) >= want
		for _, r := range m.Runs {
			done = done && repos.Done(r.Status)
		}
		if done {
			return m.Runs
		}
		time.Sleep(100 * time.Millisecond)
	}
	m, _ := e.s.Repos.ReadMeta(repo)
	t.Fatalf("runs didn't finish: %d runs", len(m.Runs))
	return nil
}

func TestIssuesPullsActions(t *testing.T) {
	e := newCodeEnv(t)
	os.MkdirAll(e.work, 0o755)
	e.req("alice", "POST", "/code", url.Values{"name": {"proj"}, "group": {"2"}})

	// Push main with a workflow; the push starts it.
	clone := filepath.Join(e.work, "proj")
	e.mustGit(e.work, "clone", e.gitURL("bob", testPassword, "proj"), clone)
	e.mustGit(clone, "switch", "-c", "main")
	os.MkdirAll(filepath.Join(clone, ".github", "workflows"), 0o755)
	os.WriteFile(filepath.Join(clone, ".github", "workflows", "ci.yml"), []byte(`name: CI
on:
  push:
  pull_request:
  workflow_dispatch:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: No TODOs allowed
        run: |
          echo "checking $GITHUB_REF_NAME"
          ! grep -r TODO --include=*.txt .
`), 0o644)
	os.WriteFile(filepath.Join(clone, "notes.txt"), []byte("line one\nline two\n"), 0o644)
	e.mustGit(clone, "add", ".")
	e.mustGit(clone, "commit", "-m", "Start")
	e.mustGit(clone, "push", "-u", "origin", "main")
	runs := waitRuns(t, e, "proj", 1)
	if runs[0].Status != "success" || runs[0].Event != "push" || runs[0].Actor != "bob" {
		t.Fatalf("push run: %+v", runs[0])
	}
	st, body := e.req("bob", "GET", "/code/proj/actions", nil)
	must(t, st, body, 200, "CI", "Start", "runicon success")
	st, body = e.req("bob", "GET", "/code/proj/actions/runs/1", nil)
	must(t, st, body, 200, "No TODOs allowed", "Set up job", "Complete job")
	st, body = e.req("bob", "GET", "/code/proj/actions/runs/1/log?job=0&step=2", nil)
	must(t, st, body, 200, "checking main")
	st, body = e.req("bob", "GET", "/code/proj/actions/runs/1/status.json", nil)
	must(t, st, body, 200, `"Status":"success"`)
	st, body = e.req("bob", "GET", "/code/proj/commits", nil)
	must(t, st, body, 200, `class="cstat ok"`)

	// Issues: open, label, comment, close, reopen.
	st, loc := e.req("bob", "POST", "/code/proj/issues", url.Values{"title": {"Line two is wrong"}, "body": {"It says **two**."}, "labels": {"bug, Bug, docs"}})
	must(t, st, loc, http.StatusSeeOther, "/code/proj/issues/1")
	st, body = e.req("bob", "GET", "/code/proj/issues/1", nil)
	must(t, st, body, 200, "Line two is wrong", "<strong>two</strong>", ">bug<", ">docs<")
	e.req("alice", "POST", "/code/proj/issues/1/comment", url.Values{"body": {"Confirmed, see #1"}})
	e.req("alice", "POST", "/code/proj/issues/1/comment", url.Values{"action": {"close"}})
	st, body = e.req("bob", "GET", "/code/proj/issues?state=closed", nil)
	must(t, st, body, 200, "Line two is wrong", "1 Closed")
	e.req("bob", "POST", "/code/proj/issues/1/comment", url.Values{"action": {"reopen"}})
	st, body = e.req("bob", "GET", "/code/proj/issues/1", nil)
	must(t, st, body, 200, "Confirmed, see", "closed this", "reopened this", `class="state open"`)
	st, body = e.req("bob", "GET", "/code/proj/issues?label=docs", nil)
	must(t, st, body, 200, "Line two is wrong")
	st, body = e.req("bob", "GET", "/code/proj/issues?q=nothing-matches", nil)
	must(t, st, body, 200, "Nothing matches")
	// Only the author or an admin can edit.
	e.req("carol", "POST", "/code/proj/issues/1/edit", url.Values{"title": {"hacked"}})
	e.req("alice", "POST", "/code/proj/issues/1/edit", url.Values{"title": {"Line two is wrong!"}, "body": {"Edited"}})
	m, _ := e.s.Repos.ReadMeta("proj")
	if m.Issue(1).Title != "Line two is wrong!" {
		t.Fatalf("title = %q", m.Issue(1).Title)
	}

	// A branch with a fix that fails the check, then a pull request.
	e.mustGit(clone, "switch", "-c", "fix-line-two")
	os.WriteFile(filepath.Join(clone, "notes.txt"), []byte("line one\nline 2\nTODO tidy up\n"), 0o644)
	e.mustGit(clone, "commit", "-am", "Fix line two")
	e.mustGit(clone, "push", "-u", "origin", "fix-line-two")
	waitRuns(t, e, "proj", 2)
	st, body = e.req("bob", "GET", "/code/proj/compare?from=main&to=fix-line-two", nil)
	must(t, st, body, 200, "Open a pull request", "/code/proj/pulls/new?base=main&amp;head=fix-line-two")
	st, body = e.req("bob", "GET", "/code/proj/pulls/new?base=main&head=fix-line-two", nil)
	must(t, st, body, 200, "Able to merge", "Fix line two")
	st, loc = e.req("bob", "POST", "/code/proj/pulls", url.Values{"base": {"main"}, "head": {"fix-line-two"}, "title": {"Fix line two"}, "body": {"Fixes #1"}})
	must(t, st, loc, http.StatusSeeOther, "/code/proj/pulls/2")
	runs = waitRuns(t, e, "proj", 3)
	var prRun *repos.Run
	for _, r := range runs {
		if r.Event == "pull_request" {
			prRun = r
		}
	}
	if prRun == nil || prRun.Status != "failure" || prRun.PR != 2 {
		t.Fatalf("pull request run: %+v", prRun)
	}
	st, body = e.req("bob", "GET", "/code/proj/pulls/2", nil)
	must(t, st, body, 200, "Some checks were not successful", "no conflicts with main", "Merge anyway", "Fixes")
	st, body = e.req("bob", "GET", "/code/proj/pulls/2?tab=files", nil)
	must(t, st, body, 200, "notes.txt", `<tr class="del">`, "line two", "line 2")
	st, body = e.req("bob", "GET", "/code/proj/pulls/2?tab=commits", nil)
	must(t, st, body, 200, "Fix line two")
	st, body = e.req("bob", "GET", "/code/proj/pulls", nil)
	must(t, st, body, 200, "Fix line two", "fix-line-two")

	// Pushing a fix updates the PR and re-runs its checks.
	os.WriteFile(filepath.Join(clone, "notes.txt"), []byte("line one\nline 2\n"), 0o644)
	e.mustGit(clone, "commit", "-am", "Remove the TODO")
	e.mustGit(clone, "push")
	runs = waitRuns(t, e, "proj", 5)
	head := strings.TrimSpace(e.mustGit(clone, "rev-parse", "HEAD"))
	m, _ = e.s.Repos.ReadMeta("proj")
	if m.CheckStatus(head) != "success" {
		t.Fatalf("checks on the fix: %s", m.CheckStatus(head))
	}
	st, body = e.req("bob", "GET", "/code/proj/pulls/2", nil)
	must(t, st, body, 200, "pushed 1 commit", "All checks have passed", "Merge pull request")
	baseSHA := regexp.MustCompile(`name="base_sha" value="([0-9a-f]+)"`).FindStringSubmatch(body)[1]

	// A stale merge (someone pushed to main) is refused.
	st, loc = e.req("bob", "POST", "/code/proj/pulls/2/merge", url.Values{"base_sha": {strings.Repeat("0", 40)}, "head_sha": {head}})
	must(t, st, loc, http.StatusSeeOther)
	if m, _ := e.s.Repos.ReadMeta("proj"); m.Issue(2).State != "open" {
		t.Fatal("stale merge went through")
	}
	// Merge for real, deleting the branch; "Fixes #1" closes the issue.
	st, loc = e.req("bob", "POST", "/code/proj/pulls/2/merge", url.Values{"base_sha": {baseSHA}, "head_sha": {head}, "method": {"merge"},
		"message": {"Merge pull request #2"}, "delete_branch": {"1"}})
	must(t, st, loc, http.StatusSeeOther, "/code/proj/pulls/2")
	m, _ = e.s.Repos.ReadMeta("proj")
	if pr := m.Issue(2); pr.State != "merged" || pr.PR.Merged == "" || m.Issue(1).State != "closed" {
		t.Fatalf("after merge: pr %+v, issue %s", pr.PR, m.Issue(1).State)
	}
	if _, ok := e.s.Repos.BranchExists(t.Context(), "proj", "fix-line-two"); ok {
		t.Fatal("branch wasn't deleted")
	}
	e.mustGit(clone, "switch", "main")
	e.mustGit(clone, "pull")
	if b, _ := os.ReadFile(filepath.Join(clone, "notes.txt")); string(b) != "line one\nline 2\n" {
		t.Fatalf("main after merge: %q", b)
	}
	if parents := strings.Fields(e.mustGit(clone, "log", "-1", "--format=%P")); len(parents) != 2 {
		t.Fatalf("merge commit parents: %v", parents)
	}
	st, body = e.req("bob", "GET", "/code/proj/pulls/2", nil)
	must(t, st, body, 200, "Merged", "merged this as", "deleted the")
	st, body = e.req("bob", "GET", "/code/proj/issues/1", nil)
	must(t, st, body, 200, "closed this in #2")

	// Squash merge, and a conflicting pull request.
	for _, b := range []struct{ name, content, msg string }{{"squashme", "line one\nline 2\nthree\n", "Add three"}, {"clash", "line one\nLINE TWO\n", "Shout"}} {
		e.mustGit(clone, "switch", "-c", b.name, "main")
		os.WriteFile(filepath.Join(clone, "notes.txt"), []byte(b.content), 0o644)
		e.mustGit(clone, "commit", "-am", b.msg)
		os.WriteFile(filepath.Join(clone, "extra-"+b.name), []byte("x\n"), 0o644)
		e.mustGit(clone, "add", ".")
		e.mustGit(clone, "commit", "-m", b.msg+" more")
		e.mustGit(clone, "push", "-u", "origin", b.name)
	}
	e.req("bob", "POST", "/code/proj/pulls", url.Values{"base": {"main"}, "head": {"squashme"}, "title": {"Add three"}})
	e.req("bob", "POST", "/code/proj/pulls", url.Values{"base": {"main"}, "head": {"clash"}, "title": {"Shout"}})
	_, body = e.req("bob", "GET", "/code/proj/pulls/3", nil)
	base3 := regexp.MustCompile(`name="base_sha" value="([0-9a-f]+)"`).FindStringSubmatch(body)[1]
	head3 := regexp.MustCompile(`name="head_sha" value="([0-9a-f]+)"`).FindStringSubmatch(body)[1]
	e.req("bob", "POST", "/code/proj/pulls/3/merge", url.Values{"base_sha": {base3}, "head_sha": {head3}, "method": {"squash"}, "message": {"Add three (#3)"}})
	e.mustGit(clone, "switch", "main")
	e.mustGit(clone, "pull")
	if parents := strings.Fields(e.mustGit(clone, "log", "-1", "--format=%P")); len(parents) != 1 {
		t.Fatalf("squash should have one parent: %v", parents)
	}
	if subj := strings.TrimSpace(e.mustGit(clone, "log", "-1", "--format=%s")); subj != "Add three (#3)" {
		t.Fatalf("squash subject %q", subj)
	}
	st, body = e.req("bob", "GET", "/code/proj/pulls/4", nil)
	must(t, st, body, 200, "conflicts that must be resolved", "notes.txt", "git merge origin/main")

	// Manual run, re-run and secrets.
	st, loc = e.req("bob", "POST", "/code/proj/actions/dispatch", url.Values{"workflow": {".github/workflows/ci.yml"}, "ref": {"main"}})
	must(t, st, loc, http.StatusSeeOther, "/code/proj/actions/runs/")
	st, _ = e.req("bob", "POST", "/code/proj/settings/secrets", url.Values{"name": {"TOKEN"}, "value": {"x"}})
	must(t, st, "", http.StatusForbidden)
	st, loc = e.req("alice", "POST", "/code/proj/settings/secrets", url.Values{"name": {"deploy_token"}, "value": {"abc123"}})
	must(t, st, loc, http.StatusSeeOther)
	st, body = e.req("alice", "GET", "/code/proj/settings", nil)
	must(t, st, body, 200, "DEPLOY_TOKEN")
	if strings.Contains(body, "abc123") {
		t.Fatal("secret value shown")
	}
	waitRuns(t, e, "proj", 1)

	// Carol (no group) can't see any of it.
	for _, p := range []string{"/code/proj/issues", "/code/proj/pulls/2", "/code/proj/actions", "/code/proj/actions/runs/1/log?job=0&step=0"} {
		if st, _ := e.req("carol", "GET", p, nil); st != http.StatusNotFound {
			t.Errorf("carol got %d for %s", st, p)
		}
	}
}
