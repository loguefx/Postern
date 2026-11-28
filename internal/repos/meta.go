package repos

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Meta is everything about a repository that isn't in git: issues, pull
// requests, workflow runs and secrets. It lives next to the repository
// (<name>.git/postern.json), so deleting the repository deletes it too.
type Meta struct {
	NextNumber  int               `json:"next_number"` // issues and pull requests share numbers, like GitHub
	Issues      []*Issue          `json:"issues"`
	NextRun     int               `json:"next_run"`
	Runs        []*Run            `json:"runs"`
	Secrets     map[string]string `json:"secrets,omitempty"`
	Protections []Protection      `json:"protections,omitempty"`
	Releases    []*Release        `json:"releases,omitempty"`
	NextRelease int               `json:"next_release,omitempty"`
	PushMirror  *Mirror           `json:"push_mirror,omitempty"`
	PullMirror  *Mirror           `json:"pull_mirror,omitempty"`
}

// Issue is an issue, or a pull request when PR is set.
type Issue struct {
	Number     int       `json:"number"`
	Title      string    `json:"title"`
	Body       string    `json:"body"`
	Author     string    `json:"author"`
	AuthorName string    `json:"author_name"`
	State      string    `json:"state"` // "open", "closed", "merged"
	Labels     []string  `json:"labels,omitempty"`
	Created    time.Time `json:"created"`
	Updated    time.Time `json:"updated"`
	Events     []Event   `json:"events,omitempty"`
	PR         *PullInfo `json:"pr,omitempty"`
}

func (i *Issue) IsPR() bool { return i.PR != nil }

// Comments counts the comments (not other timeline events).
func (i *Issue) Comments() int {
	n := 0
	for _, e := range i.Events {
		if e.Kind == "comment" {
			n++
		}
	}
	return n
}

type PullInfo struct {
	Head      string    `json:"head"`               // branch with the changes
	Base      string    `json:"base"`               // branch to merge into
	HeadSHA   string    `json:"head_sha,omitempty"` // head when merged or closed
	BaseSHA   string    `json:"base_sha,omitempty"` // base when merged
	Merged    string    `json:"merged,omitempty"`   // the commit that landed on base
	MergedBy  string    `json:"merged_by,omitempty"`
	MergedAt  time.Time `json:"merged_at,omitempty"`
	MergeKind string    `json:"merge_kind,omitempty"` // "merge", "squash"
}

// Event is one entry on an issue's timeline.
type Event struct {
	Kind       string    `json:"kind"` // comment, closed, reopened, merged, pushed, labeled, renamed, review, line_comment
	Author     string    `json:"author"`
	AuthorName string    `json:"author_name"`
	Body       string    `json:"body,omitempty"`
	T          time.Time `json:"t"`
	ID         int       `json:"id,omitempty"`

	// reviews
	State string `json:"state,omitempty"` // approved, changes_requested, commented
	// comments on a line of the diff
	Path   string `json:"path,omitempty"`
	Line   int    `json:"line,omitempty"`
	Side   string `json:"side,omitempty"` // "new" or "old"
	Commit string `json:"commit,omitempty"`
	Code   string `json:"code,omitempty"` // the line, as it was when commented on
}

// Reviews returns each reviewer's latest decision (approved / changes_requested).
func (i *Issue) Reviews() []Event {
	latest := map[string]Event{}
	var order []string
	for _, e := range i.Events {
		if e.Kind == "review" && (e.State == "approved" || e.State == "changes_requested") {
			if _, ok := latest[e.Author]; !ok {
				order = append(order, e.Author)
			}
			latest[e.Author] = e
		}
	}
	var out []Event
	for _, a := range order {
		out = append(out, latest[a])
	}
	return out
}

// Approved reports at least one approval and nobody asking for changes.
func (i *Issue) Approved() (approved bool, changesRequested bool) {
	for _, r := range i.Reviews() {
		switch r.State {
		case "approved":
			approved = true
		case "changes_requested":
			changesRequested = true
		}
	}
	return approved && !changesRequested, changesRequested
}

// Release is a named version of the code at a tag, with notes and files.
type Release struct {
	ID         int       `json:"id"`
	Tag        string    `json:"tag"`
	Title      string    `json:"title"`
	Notes      string    `json:"notes"`
	Author     string    `json:"author"`
	AuthorName string    `json:"author_name"`
	Prerelease bool      `json:"prerelease,omitempty"`
	Created    time.Time `json:"created"`
	Assets     []Asset   `json:"assets,omitempty"`
}

type Asset struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

func (m *Meta) Release(id int) *Release {
	for _, r := range m.Releases {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// Mirror keeps a repository in sync with one somewhere else.
type Mirror struct {
	URL      string    `json:"url"`
	Username string    `json:"username,omitempty"`
	Token    string    `json:"token,omitempty"` // never shown back
	LastSync time.Time `json:"last_sync,omitempty"`
	LastErr  string    `json:"last_error,omitempty"`
	Interval int       `json:"interval_minutes,omitempty"` // pull mirrors
}

// Run is one workflow run (GitHub Actions style).
type Run struct {
	ID       int       `json:"id"`
	Number   int       `json:"number"`   // per workflow file
	Workflow string    `json:"workflow"` // path, e.g. .github/workflows/ci.yml
	Name     string    `json:"name"`
	Event    string    `json:"event"` // push, pull_request, workflow_dispatch
	Ref      string    `json:"ref"`   // branch
	SHA      string    `json:"sha"`
	Title    string    `json:"title"` // commit subject or PR title
	Actor    string    `json:"actor"`
	PR       int       `json:"pr,omitempty"`
	Status   string    `json:"status"` // queued, running, success, failure, cancelled
	Created  time.Time `json:"created"`
	Started  time.Time `json:"started,omitempty"`
	Finished time.Time `json:"finished,omitempty"`
	Jobs     []*JobRun `json:"jobs"`
	Error    string    `json:"error,omitempty"` // why the whole run failed (bad workflow file, ...)
}

type JobRun struct {
	Key      string            `json:"key"` // job id in the workflow
	Name     string            `json:"name"`
	Matrix   map[string]string `json:"matrix,omitempty"`
	Needs    []string          `json:"needs,omitempty"`
	Image    string            `json:"image,omitempty"`
	Status   string            `json:"status"` // queued, running, success, failure, cancelled, skipped
	Started  time.Time         `json:"started,omitempty"`
	Finished time.Time         `json:"finished,omitempty"`
	Steps    []*StepRun        `json:"steps"`
}

type StepRun struct {
	Name     string    `json:"name"`
	Status   string    `json:"status"`
	Note     string    `json:"note,omitempty"`
	Started  time.Time `json:"started,omitempty"`
	Finished time.Time `json:"finished,omitempty"`
}

func Done(status string) bool {
	return status == "success" || status == "failure" || status == "cancelled" || status == "skipped"
}

func (r *Run) Duration() time.Duration {
	if r.Started.IsZero() {
		return 0
	}
	end := r.Finished
	if end.IsZero() {
		end = time.Now()
	}
	return end.Sub(r.Started).Round(time.Second)
}

func (j *JobRun) Duration() time.Duration {
	if j.Started.IsZero() {
		return 0
	}
	end := j.Finished
	if end.IsZero() {
		end = time.Now()
	}
	return end.Sub(j.Started).Round(time.Second)
}

const maxRunsKept = 300

func (s *Store) metaPath(name string) string { return filepath.Join(s.dir(name), "postern.json") }

// RunsDir is where run logs are kept.
func (s *Store) RunsDir(name string) string { return filepath.Join(s.dir(name), "postern-runs") }

// Dir is the repository's directory on disk.
func (s *Store) Dir(name string) string { return s.dir(name) }

func (s *Store) loadMeta(name string) (*Meta, error) {
	m := &Meta{NextNumber: 1, NextRun: 1}
	raw, err := os.ReadFile(s.metaPath(name))
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, m); err != nil {
		return nil, err
	}
	return m, nil
}

// ReadMeta returns a copy of the repository's issues, pull requests and runs.
func (s *Store) ReadMeta(name string) (*Meta, error) {
	if !ValidName(name) {
		return nil, ErrNotFound
	}
	s.metaMu.Lock()
	defer s.metaMu.Unlock()
	return s.loadMeta(name)
}

// UpdateMeta changes the metadata and saves it; nothing is saved if fn fails.
func (s *Store) UpdateMeta(name string, fn func(*Meta) error) error {
	if !ValidName(name) {
		return ErrNotFound
	}
	s.metaMu.Lock()
	defer s.metaMu.Unlock()
	m, err := s.loadMeta(name)
	if err != nil {
		return err
	}
	if err := fn(m); err != nil {
		return err
	}
	if len(m.Runs) > maxRunsKept {
		old := m.Runs[:len(m.Runs)-maxRunsKept]
		for _, r := range old {
			os.RemoveAll(filepath.Join(s.RunsDir(name), strconv.Itoa(r.ID)))
		}
		m.Runs = append([]*Run(nil), m.Runs[len(m.Runs)-maxRunsKept:]...)
	}
	raw, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return err
	}
	p := s.metaPath(name)
	if err := os.WriteFile(p+".tmp", raw, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

func (m *Meta) Issue(n int) *Issue {
	for _, i := range m.Issues {
		if i.Number == n {
			return i
		}
	}
	return nil
}

func (m *Meta) Run(id int) *Run {
	for _, r := range m.Runs {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// OpenPR finds an open pull request from head into base.
func (m *Meta) OpenPR(head, base string) *Issue {
	for _, i := range m.Issues {
		if i.PR != nil && i.State == "open" && i.PR.Head == head && (base == "" || i.PR.Base == base) {
			return i
		}
	}
	return nil
}

// IssueFilter picks issues or pull requests to list.
type IssueFilter struct {
	PRs    bool
	State  string // "open", "closed" (includes merged), "" = all
	Search string
	Label  string
}

func (m *Meta) List(f IssueFilter) []*Issue {
	var out []*Issue
	q := strings.ToLower(strings.TrimSpace(f.Search))
	for _, i := range m.Issues {
		if i.IsPR() != f.PRs {
			continue
		}
		switch f.State {
		case "open":
			if i.State != "open" {
				continue
			}
		case "closed":
			if i.State == "open" {
				continue
			}
		}
		if q != "" && !strings.Contains(strings.ToLower(i.Title+"\n"+i.Body), q) {
			continue
		}
		if f.Label != "" && !containsFold(i.Labels, f.Label) {
			continue
		}
		out = append(out, i)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Number > out[b].Number })
	return out
}

// Counts returns open issues and open pull requests.
func (m *Meta) Counts() (issues, prs int) {
	for _, i := range m.Issues {
		if i.State != "open" {
			continue
		}
		if i.IsPR() {
			prs++
		} else {
			issues++
		}
	}
	return
}

// AllLabels lists every label used in the repository.
func (m *Meta) AllLabels() []string {
	seen := map[string]bool{}
	var out []string
	for _, i := range m.Issues {
		for _, l := range i.Labels {
			if !seen[strings.ToLower(l)] {
				seen[strings.ToLower(l)] = true
				out = append(out, l)
			}
		}
	}
	sort.Slice(out, func(a, b int) bool { return strings.ToLower(out[a]) < strings.ToLower(out[b]) })
	return out
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// RunsFor lists runs newest first, optionally only for one commit or workflow.
func (m *Meta) RunsFor(sha, workflow string) []*Run {
	var out []*Run
	for i := len(m.Runs) - 1; i >= 0; i-- {
		r := m.Runs[i]
		if (sha == "" || r.SHA == sha) && (workflow == "" || r.Workflow == workflow) {
			out = append(out, r)
		}
	}
	return out
}

// CheckStatus sums up the runs for a commit: "", "pending", "success" or "failure".
func (m *Meta) CheckStatus(sha string) string {
	latest := map[string]*Run{} // newest run per workflow+event
	for _, r := range m.Runs {
		if r.SHA == sha {
			latest[r.Workflow+"|"+r.Event] = r
		}
	}
	if len(latest) == 0 {
		return ""
	}
	st := "success"
	for _, r := range latest {
		switch r.Status {
		case "failure", "cancelled":
			return "failure"
		case "queued", "running":
			st = "pending"
		}
	}
	return st
}
