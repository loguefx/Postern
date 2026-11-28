package actions

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"postern/internal/repos"
)

const ciYAML = `
name: CI
on:
  push:
    branches: [main, 'release/**']
  pull_request:
    branches: [main]
  workflow_dispatch:
env:
  GREETING: hello
jobs:
  test:
    name: Test
    runs-on: ubuntu-latest
    strategy:
      matrix:
        go: ['1.22', '1.25']
        os: [linux]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: ${{ matrix.go }}
      - run: go test ./...
  deploy:
    needs: test
    if: github.ref_name == 'main'
    runs-on: ubuntu-22.04
    steps:
      - run: echo deploying
`

func TestParseWorkflow(t *testing.T) {
	w, err := Parse(".github/workflows/ci.yml", []byte(ciYAML))
	if err != nil {
		t.Fatal(err)
	}
	if w.Name != "CI" || !w.Dispatch || w.Env["GREETING"] != "hello" || len(w.Jobs) != 2 {
		t.Fatalf("workflow: %+v", w)
	}
	for _, c := range []struct {
		ev, branch string
		want       bool
	}{{"push", "main", true}, {"push", "release/v1/x", true}, {"push", "feature", false},
		{"pull_request", "main", true}, {"pull_request", "dev", false}, {"workflow_dispatch", "any", true}} {
		if got := w.Matches(c.ev, c.branch); got != c.want {
			t.Errorf("Matches(%s, %s) = %v", c.ev, c.branch, got)
		}
	}
	test := w.Jobs[0]
	if len(test.Matrix) != 2 || test.Matrix[0]["go"] != "1.22" || test.Matrix[1]["go"] != "1.25" || test.Matrix[0]["os"] != "linux" {
		t.Fatalf("matrix (versions must stay text, not 1.2): %v", test.Matrix)
	}
	x := &Expander{Vars: map[string]string{"matrix.go": "1.25"}}
	if img, _ := ImageFor(test, test.Matrix[1], x); img != "golang:1.25" {
		t.Errorf("image = %s", img)
	}
	if img, _ := ImageFor(w.Jobs[1], nil, x); img != "ubuntu:22.04" {
		t.Errorf("deploy image = %s", img)
	}
	if w.Jobs[1].Needs[0] != "test" {
		t.Errorf("needs = %v", w.Jobs[1].Needs)
	}
	for _, bad := range []string{"on: push\n", "jobs:\n  a:\n    steps: []\non: push\n", "on: push\njobs:\n  a:\n    needs: nope\n    steps:\n      - run: x\n", "on: [push\n"} {
		if _, err := Parse("bad.yml", []byte(bad)); err == nil {
			t.Errorf("should fail: %q", bad)
		}
	}
}

func TestExpressions(t *testing.T) {
	x := &Expander{Vars: map[string]string{"github.ref_name": "main", "github.event_name": "push", "env.A": "1", "secrets.T": "s3cret"}}
	if got := x.Expand("ref=${{ github.ref_name }} tok=${{secrets.T}} none=${{ env.MISSING || 'dflt' }}"); got != "ref=main tok=s3cret none=dflt" {
		t.Errorf("Expand = %q", got)
	}
	for _, c := range []struct {
		cond, status string
		want         bool
	}{
		{"", "success", true}, {"", "failure", false},
		{"always()", "failure", true}, {"failure()", "failure", true}, {"failure()", "success", false},
		{"github.ref_name == 'main'", "success", true}, {"${{ github.ref_name != 'main' }}", "success", false},
		{"github.ref_name == 'main'", "failure", false}, // no status function: needs success
		{"github.event_name == 'push' && env.A == '1'", "success", true},
		{"github.event_name == 'pull_request' || env.A == '1'", "success", true},
		{"!cancelled()", "failure", true}, {"startsWith(github.ref_name, 'ma')", "success", true},
		{"(github.event_name == 'push') && success()", "success", true},
	} {
		if got := x.If(c.cond, c.status); got != c.want {
			t.Errorf("If(%q, %s) = %v", c.cond, c.status, got)
		}
	}
}

func TestMasker(t *testing.T) {
	var out strings.Builder
	m := newMasker(&out, []string{"hunter22"}, nopCloser{})
	m.Write([]byte("password is hun"))
	m.Write([]byte("ter22\nok\nlast hunter22"))
	m.Close()
	if got := out.String(); got != "password is ***\nok\nlast ***" {
		t.Errorf("masked = %q", got)
	}
}

// newRepo makes a repository with the given files committed on main.
func newRepo(t *testing.T, files map[string]string) (*repos.Store, string) {
	t.Helper()
	st, err := repos.Open(filepath.Join(t.TempDir(), "repos"))
	if err != nil || !st.Available() {
		t.Skip("git not available")
	}
	ctx := context.Background()
	if err := st.Create(ctx, "app", "", nil); err != nil {
		t.Fatal(err)
	}
	var ch []repos.Change
	for p, c := range files {
		ch = append(ch, repos.Change{Path: p, Content: []byte(c)})
	}
	sha, err := st.CommitFiles(ctx, "app", repos.CommitRequest{Branch: "main", Changes: ch, Message: "Add CI", Author: repos.Author{Name: "T", Email: "t@x"}})
	if err != nil {
		t.Fatal(err)
	}
	return st, sha
}

func waitRun(t *testing.T, st *repos.Store, id int) *repos.Run {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		m, _ := st.ReadMeta("app")
		if r := m.Run(id); r != nil && repos.Done(r.Status) {
			return r
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("run didn't finish")
	return nil
}

func TestRunnerShell(t *testing.T) {
	wf := `
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      WHO: ${{ github.actor }}
    steps:
      - uses: actions/checkout@v4
      - name: Look around
        run: |
          echo "hello $WHO on $GITHUB_REF_NAME"
          test -f README.md && echo "found the readme"
          echo "token=${{ secrets.TOKEN }}"
          echo "$TOKEN_ENV"
        env:
          TOKEN_ENV: ${{ secrets.TOKEN }}
      - name: Sub folder
        working-directory: sub
        run: cat inner.txt
      - uses: some/marketplace-action@v1
      - name: Break
        run: exit 3
      - name: Never runs
        run: echo nope
      - name: Cleanup
        if: always()
        run: echo cleaning
  after:
    needs: build
    runs-on: ubuntu-latest
    steps:
      - run: echo should be skipped
`
	st, sha := newRepo(t, map[string]string{".github/workflows/ci.yml": wf, "README.md": "# hi\n", "sub/inner.txt": "inside\n"})
	st.UpdateMeta("app", func(m *repos.Meta) error { m.Secrets = map[string]string{"TOKEN": "sup3rs3cret"}; return nil })
	r := New(st, "shell")
	if r.Shell == "" {
		t.Skip("no shell")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Start(ctx)
	ids := r.Trigger("app", Event{Kind: "push", Branch: "main", SHA: sha, Actor: "alice"})
	if len(ids) != 1 {
		t.Fatalf("runs = %v", ids)
	}
	run := waitRun(t, st, ids[0])
	if run.Status != "failure" || run.Title != "Add CI" || len(run.Jobs) != 2 {
		t.Fatalf("run: %+v", run)
	}
	b := run.Jobs[0]
	want := []string{"success", "success", "success", "success", "skipped", "failure", "skipped", "success", "success"}
	for i, s := range b.Steps {
		if s.Status != want[i] {
			t.Errorf("step %d %q = %s, want %s (%s)", i, s.Name, s.Status, want[i], s.Note)
		}
	}
	if run.Jobs[1].Status != "skipped" {
		t.Errorf("job after a failed need = %s", run.Jobs[1].Status)
	}
	log := func(step int) string {
		b, _ := os.ReadFile(r.LogPath("app", run.ID, 0, step))
		return string(b)
	}
	l := log(2)
	if !strings.Contains(l, "hello alice on main") || !strings.Contains(l, "found the readme") {
		t.Errorf("log: %q", l)
	}
	if strings.Contains(l, "sup3rs3cret") || strings.Count(l, "***") != 2 {
		t.Errorf("secret not masked: %q", l)
	}
	if !strings.Contains(log(3), "inside") {
		t.Errorf("working-directory log: %q", log(3))
	}
	if !strings.Contains(b.Steps[5].Note, "code 3") {
		t.Errorf("failure note: %q", b.Steps[5].Note)
	}
	if !strings.Contains(log(7), "cleaning") {
		t.Errorf("always() step didn't run")
	}

	// Re-run creates a new run of the same workflow.
	id2, err := r.Rerun("app", run.ID, "bob")
	if err != nil || id2 == run.ID {
		t.Fatal(id2, err)
	}
	if r2 := waitRun(t, st, id2); r2.Number != 2 || r2.Actor != "bob" {
		t.Errorf("rerun: %+v", r2)
	}
}

func TestRunnerCancelAndBadWorkflow(t *testing.T) {
	wf := "on: push\njobs:\n  slow:\n    runs-on: x\n    steps:\n      - run: sleep 30\n"
	st, sha := newRepo(t, map[string]string{".github/workflows/slow.yml": wf, ".github/workflows/broken.yml": "on: push\njobs: {}\n"})
	r := New(st, "shell")
	if r.Shell == "" {
		t.Skip("no shell")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Start(ctx)
	ids := r.Trigger("app", Event{Kind: "push", Branch: "main", SHA: sha, Actor: "a"})
	m, _ := st.ReadMeta("app")
	var broken *repos.Run
	for _, run := range m.Runs {
		if strings.HasSuffix(run.Workflow, "broken.yml") {
			broken = run
		}
	}
	if len(ids) != 1 || broken == nil || broken.Status != "failure" || !strings.Contains(broken.Error, "no jobs") {
		t.Fatalf("ids %v, broken %+v", ids, broken)
	}
	// wait until it's running, then cancel
	for i := 0; i < 100; i++ {
		m, _ := st.ReadMeta("app")
		if m.Run(ids[0]).Jobs[0].Steps[1].Status == "running" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	start := time.Now()
	r.Cancel("app", ids[0])
	run := waitRun(t, st, ids[0])
	if run.Status != "cancelled" || time.Since(start) > 15*time.Second {
		t.Fatalf("cancel: %s after %s", run.Status, time.Since(start))
	}

	off := New(st, "off")
	if off.Problem() == "" {
		t.Fatal("off runner should explain itself")
	}
	ids = off.Trigger("app", Event{Kind: "push", Branch: "main", SHA: sha})
	m, _ = st.ReadMeta("app")
	if r := m.Run(ids[0]); r.Status != "skipped" || r.Error == "" {
		t.Fatalf("off: %+v", r)
	}
}
