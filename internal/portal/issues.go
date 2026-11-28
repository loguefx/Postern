package portal

import (
	"errors"
	"fmt"
	"hash/fnv"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"postern/internal/repos"
)

func init() {
	funcs["join"] = strings.Join
	funcs["list"] = func(xs ...string) []string { return xs }
	// labelhue gives each label one of 12 evenly spaced hues, always the same for the same name.
	funcs["labelhue"] = func(l string) int {
		h := fnv.New32a()
		h.Write([]byte(strings.ToLower(l)))
		return int(h.Sum32()%12) * 30
	}
}

func (s *Server) issueRoutes(mux *http.ServeMux) {
	r := func(p string, h repoHandler) { mux.HandleFunc(p, s.signedIn(s.withRepo(h))) }
	r("GET /code/{repo}/issues", s.issuesList)
	r("GET /code/{repo}/issues/new", s.issueNew)
	r("POST /code/{repo}/issues", s.issueCreate)
	r("GET /code/{repo}/issues/{n}", s.issuePage)
	r("POST /code/{repo}/issues/{n}/comment", s.issueComment)
	r("POST /code/{repo}/issues/{n}/edit", s.issueEdit)
	r("POST /code/{repo}/issues/{n}/labels", s.issueLabels)
	r("GET /code/{repo}/pulls", s.pullsList)
	r("GET /code/{repo}/pulls/new", s.pullNew)
	r("POST /code/{repo}/pulls", s.pullCreate)
	r("GET /code/{repo}/pulls/{n}", s.pullPage)
	r("POST /code/{repo}/pulls/{n}/merge", s.pullMerge)
	r("POST /code/{repo}/pulls/{n}/comments", s.pullLineComment)
	r("POST /code/{repo}/pulls/{n}/review", s.pullReview)
}

// md renders Markdown for this repository: #12 links to its issues.
func (rc *repoCtx) MD(src string) template.HTML {
	return markdown{issueURL: "/code/" + rc.Repo.Name + "/issues/"}.render(src)
}

func eventFor(u *user, kind, body string) repos.Event {
	return repos.Event{Kind: kind, Author: u.ID, AuthorName: u.Name, Body: body, T: time.Now()}
}

func cleanTitle(t string) (string, string) {
	t = strings.Join(strings.Fields(t), " ")
	switch {
	case t == "":
		return "", "Give it a title."
	case utf8.RuneCountInString(t) > 200:
		return "", "Keep the title under 200 characters."
	}
	return t, ""
}

func cleanLabels(raw string) []string {
	var out []string
	for _, l := range strings.Split(raw, ",") {
		l = strings.Join(strings.Fields(l), " ")
		if l != "" && utf8.RuneCountInString(l) <= 30 && !slices.ContainsFunc(out, func(x string) bool { return strings.EqualFold(x, l) }) {
			out = append(out, l)
		}
	}
	if len(out) > 10 {
		out = out[:10]
	}
	return out
}

const maxBody = 64 << 10

// ---- lists ----

type listView struct {
	Items  []*repos.Issue
	State  string
	Q      string
	Label  string
	Open   int
	Closed int
	Labels []string
}

func listFor(rc *repoCtx, r *http.Request, prs bool) listView {
	q := r.URL.Query()
	v := listView{State: q.Get("state"), Q: q.Get("q"), Label: q.Get("label")}
	if v.State != "closed" && v.State != "all" {
		v.State = "open"
	}
	state := v.State
	if state == "all" {
		state = ""
	}
	v.Items = rc.Meta.List(repos.IssueFilter{PRs: prs, State: state, Search: v.Q, Label: v.Label})
	v.Open = len(rc.Meta.List(repos.IssueFilter{PRs: prs, State: "open", Search: v.Q, Label: v.Label}))
	v.Closed = len(rc.Meta.List(repos.IssueFilter{PRs: prs, State: "closed", Search: v.Q, Label: v.Label}))
	v.Labels = rc.Meta.AllLabels()
	return v
}

func (s *Server) issuesList(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "issues"
	s.renderRepo(w, r, u, rc, http.StatusOK, "issues.html", map[string]any{"L": listFor(rc, r, false), "PRs": false})
}

func (s *Server) pullsList(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "pulls"
	s.renderRepo(w, r, u, rc, http.StatusOK, "issues.html", map[string]any{"L": listFor(rc, r, true), "PRs": true})
}

// ---- issues ----

func (s *Server) issueNew(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "issues"
	s.renderRepo(w, r, u, rc, http.StatusOK, "issue_new.html", map[string]any{"Labels": rc.Meta.AllLabels()})
}

func (s *Server) issueCreate(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "issues"
	title, msg := cleanTitle(r.FormValue("title"))
	body := strings.TrimSpace(r.FormValue("body"))
	if msg == "" && len(body) > maxBody {
		msg = "That description is too long."
	}
	if msg != "" {
		s.renderRepo(w, r, u, rc, http.StatusBadRequest, "issue_new.html", map[string]any{
			"Error": msg, "Title": r.FormValue("title"), "Body": body, "LabelText": r.FormValue("labels"), "Labels": rc.Meta.AllLabels()})
		return
	}
	var n int
	err := s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
		n = m.NextNumber
		m.NextNumber++
		now := time.Now()
		m.Issues = append(m.Issues, &repos.Issue{Number: n, Title: title, Body: body, Author: u.ID, AuthorName: u.Name,
			State: "open", Labels: cleanLabels(r.FormValue("labels")), Created: now, Updated: now})
		return nil
	})
	if err != nil {
		fail(w, r, "/code/"+rc.Repo.Name+"/issues", "Couldn't save: "+err.Error())
		return
	}
	if m, err := s.Repos.ReadMeta(rc.Repo.Name); err == nil {
		if is := m.Issue(n); is != nil {
			s.notifyIssue(rc, is, u, "issue_opened", fmt.Sprintf("%s opened #%d %s", u.Name, n, title), body)
		}
	}
	done(w, r, fmt.Sprintf("/code/%s/issues/%d", rc.Repo.Name, n), "Opened issue #"+strconv.Itoa(n)+".")
}

func (s *Server) issueFrom(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) (*repos.Issue, bool) {
	n, _ := strconv.Atoi(r.PathValue("n"))
	if is := rc.Meta.Issue(n); is != nil {
		return is, true
	}
	s.message(w, r, u, http.StatusNotFound, "Not found", fmt.Sprintf("There's no issue or pull request #%s in %s.", r.PathValue("n"), rc.Repo.Name))
	return nil, false
}

func issueURL(repo string, is *repos.Issue) string {
	kind := "issues"
	if is.IsPR() {
		kind = "pulls"
	}
	return fmt.Sprintf("/code/%s/%s/%d", repo, kind, is.Number)
}

func (s *Server) issuePage(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	is, ok := s.issueFrom(w, r, u, rc)
	if !ok {
		return
	}
	if is.IsPR() {
		http.Redirect(w, r, issueURL(rc.Repo.Name, is), http.StatusFound)
		return
	}
	rc.Tab = "issues"
	s.renderRepo(w, r, u, rc, http.StatusOK, "issue.html", map[string]any{"I": is, "CanEditIt": is.Author == u.ID || u.IsAdmin()})
}

// issueComment adds a comment and/or closes or reopens (issues and pull requests).
func (s *Server) issueComment(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	is, ok := s.issueFrom(w, r, u, rc)
	if !ok {
		return
	}
	back := issueURL(rc.Repo.Name, is)
	body := strings.TrimSpace(r.FormValue("body"))
	action := r.FormValue("action") // "", "close", "reopen"
	if body == "" && action == "" {
		fail(w, r, back, "Write a comment first.")
		return
	}
	if len(body) > maxBody {
		fail(w, r, back, "That comment is too long.")
		return
	}
	err := s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
		x := m.Issue(is.Number)
		if body != "" {
			x.Events = append(x.Events, eventFor(u, "comment", body))
		}
		switch {
		case action == "close" && x.State == "open":
			x.State = "closed"
			if x.IsPR() {
				x.PR.HeadSHA, _ = s.Repos.BranchExists(r.Context(), rc.Repo.Name, x.PR.Head)
			}
			x.Events = append(x.Events, eventFor(u, "closed", ""))
		case action == "reopen" && x.State == "closed":
			if x.IsPR() && m.OpenPR(x.PR.Head, x.PR.Base) != nil {
				return errors.New("there's already an open pull request for these branches")
			}
			x.State = "open"
			x.Events = append(x.Events, eventFor(u, "reopened", ""))
		}
		x.Updated = time.Now()
		return nil
	})
	if err != nil {
		fail(w, r, back, "Couldn't save: "+err.Error())
		return
	}
	if body != "" {
		s.notifyIssue(rc, is, u, "comment", fmt.Sprintf("%s commented on #%d %s", u.Name, is.Number, is.Title), body)
	}
	http.Redirect(w, r, back+"#bottom", http.StatusSeeOther)
}

func (s *Server) issueEdit(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	is, ok := s.issueFrom(w, r, u, rc)
	if !ok {
		return
	}
	back := issueURL(rc.Repo.Name, is)
	if is.Author != u.ID && !u.IsAdmin() {
		fail(w, r, back, "Only the person who opened it (or an admin) can edit it.")
		return
	}
	title, msg := cleanTitle(r.FormValue("title"))
	body := strings.TrimSpace(r.FormValue("body"))
	if msg == "" && len(body) > maxBody {
		msg = "That description is too long."
	}
	if msg != "" {
		fail(w, r, back, msg)
		return
	}
	_ = s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
		x := m.Issue(is.Number)
		if x.Title != title {
			x.Events = append(x.Events, eventFor(u, "renamed", x.Title+" → "+title))
		}
		x.Title, x.Body, x.Updated = title, body, time.Now()
		return nil
	})
	done(w, r, back, "Saved.")
}

func (s *Server) issueLabels(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	is, ok := s.issueFrom(w, r, u, rc)
	if !ok {
		return
	}
	labels := cleanLabels(r.FormValue("labels"))
	_ = s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
		x := m.Issue(is.Number)
		if !slices.Equal(x.Labels, labels) {
			x.Labels, x.Updated = labels, time.Now()
			x.Events = append(x.Events, eventFor(u, "labeled", strings.Join(labels, ", ")))
		}
		return nil
	})
	http.Redirect(w, r, issueURL(rc.Repo.Name, is), http.StatusSeeOther)
}

// ---- pull requests ----

func (s *Server) pullNew(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "pulls"
	q := r.URL.Query()
	base, head := q.Get("base"), q.Get("head")
	if base == "" {
		base = rc.Default
	}
	if head == "" {
		for _, b := range rc.Branches {
			if b != base {
				head = b
				break
			}
		}
	}
	data := map[string]any{"Base": base, "Head": head, "Labels": rc.Meta.AllLabels()}
	if pr := rc.Meta.OpenPR(head, base); pr != nil {
		data["Existing"] = pr
	}
	if head != "" && head != base && slices.Contains(rc.Branches, head) && slices.Contains(rc.Branches, base) {
		ctx := r.Context()
		hs, _ := s.Repos.Resolve(ctx, rc.Repo.Name, head)
		bs, _ := s.Repos.Resolve(ctx, rc.Repo.Name, base)
		mb := s.Repos.MergeBase(ctx, rc.Repo.Name, bs, hs)
		cs, _ := s.Repos.Log(ctx, rc.Repo.Name, mb+".."+hs, "", 0, 250)
		mc, _ := s.Repos.CheckMerge(ctx, rc.Repo.Name, bs, hs)
		data["Commits"], data["Check"] = cs, mc
		if len(cs) > 0 {
			data["Title"] = cs[len(cs)-1].Subject
			if len(cs) == 1 {
				data["Body"] = cs[0].Body
			} else {
				data["Title"] = humanBranch(head)
			}
		}
	}
	s.renderRepo(w, r, u, rc, http.StatusOK, "pull_new.html", data)
}

// humanBranch turns "feature/dark-mode" into "Feature/dark mode".
func humanBranch(b string) string {
	b = strings.NewReplacer("-", " ", "_", " ").Replace(b)
	if b == "" {
		return b
	}
	return strings.ToUpper(b[:1]) + b[1:]
}

func (s *Server) pullCreate(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	base, head := r.FormValue("base"), r.FormValue("head")
	back := "/code/" + rc.Repo.Name + "/pulls/new?base=" + url.QueryEscape(base) + "&head=" + url.QueryEscape(head)
	title, msg := cleanTitle(r.FormValue("title"))
	body := strings.TrimSpace(r.FormValue("body"))
	switch {
	case msg != "":
	case !slices.Contains(rc.Branches, base) || !slices.Contains(rc.Branches, head):
		msg = "Pick two branches that exist."
	case base == head:
		msg = "Pick two different branches."
	case len(body) > maxBody:
		msg = "That description is too long."
	}
	if msg != "" {
		fail(w, r, back, msg)
		return
	}
	var n int
	err := s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
		if pr := m.OpenPR(head, base); pr != nil {
			n = pr.Number
			return errExists
		}
		n = m.NextNumber
		m.NextNumber++
		now := time.Now()
		m.Issues = append(m.Issues, &repos.Issue{Number: n, Title: title, Body: body, Author: u.ID, AuthorName: u.Name,
			State: "open", Labels: cleanLabels(r.FormValue("labels")), Created: now, Updated: now,
			PR: &repos.PullInfo{Head: head, Base: base}})
		return nil
	})
	if errors.Is(err, errExists) {
		done(w, r, fmt.Sprintf("/code/%s/pulls/%d", rc.Repo.Name, n), "There's already an open pull request for these branches.")
		return
	}
	if err != nil {
		fail(w, r, back, "Couldn't save: "+err.Error())
		return
	}
	if sha, ok := s.Repos.BranchExists(r.Context(), rc.Repo.Name, head); ok && s.Actions != nil {
		s.Actions.Trigger(rc.Repo.Name, actionsEvent{Kind: "pull_request", Branch: head, Base: base, SHA: sha, Actor: u.ID, PR: n, Title: title})
	}
	if m, err := s.Repos.ReadMeta(rc.Repo.Name); err == nil {
		if is := m.Issue(n); is != nil {
			s.notifyIssue(rc, is, u, "pr_opened", fmt.Sprintf("%s opened #%d %s (%s → %s)", u.Name, n, title, head, base), body)
		}
	}
	done(w, r, fmt.Sprintf("/code/%s/pulls/%d", rc.Repo.Name, n), "Opened pull request #"+strconv.Itoa(n)+".")
}

var errExists = errors.New("exists")

func (s *Server) pullPage(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	is, ok := s.issueFrom(w, r, u, rc)
	if !ok {
		return
	}
	if !is.IsPR() {
		http.Redirect(w, r, issueURL(rc.Repo.Name, is), http.StatusFound)
		return
	}
	rc.Tab = "pulls"
	ctx := r.Context()
	pr := is.PR
	tab := r.URL.Query().Get("tab")
	if tab != "commits" && tab != "files" {
		tab = "conversation"
	}
	data := map[string]any{"I": is, "PR": pr, "PTab": tab, "CanEditIt": is.Author == u.ID || u.IsAdmin()}

	// Which commits does it compare? Open: the live branches. Merged/closed: what it was.
	var baseSHA, headSHA string
	headSHA, headExists := s.Repos.BranchExists(ctx, rc.Repo.Name, pr.Head)
	baseSHA, baseExists := s.Repos.BranchExists(ctx, rc.Repo.Name, pr.Base)
	if is.State != "open" {
		if pr.HeadSHA != "" {
			headSHA = pr.HeadSHA
		}
		if pr.BaseSHA != "" {
			baseSHA = pr.BaseSHA
		}
	}
	data["HeadExists"], data["HeadSHA"] = headExists, headSHA
	if headSHA == "" || baseSHA == "" {
		data["Gone"] = true
	} else {
		mb := s.Repos.MergeBase(ctx, rc.Repo.Name, baseSHA, headSHA)
		cs, _ := s.Repos.Log(ctx, rc.Repo.Name, mb+".."+headSHA, "", 0, 250)
		data["Commits"], data["Days"] = cs, groupByDay(cs)
		if is.State == "open" && baseExists && headExists {
			mc, err := s.Repos.CheckMerge(ctx, rc.Repo.Name, baseSHA, headSHA)
			if err != nil {
				log.Printf("repos: merge check: %v", err)
			}
			data["Check"], data["BaseSHA"] = mc, baseSHA
			data["Runs"] = rc.Meta.RunsFor(headSHA, "")
			data["Status"] = rc.Meta.CheckStatus(headSHA)
			data["MergeMsg"] = fmt.Sprintf("Merge pull request #%d from %s\n\n%s", is.Number, pr.Head, is.Title)
			data["SquashMsg"] = squashMessage(is, cs)
			data["Blockers"] = mergeBlockers(rc.Meta, is, headSHA)
			data["Protection"] = rc.Meta.Protected(pr.Base)
		}
		if tab == "files" {
			data["LineComments"] = lineComments(rc, is, headSHA)
			data["ReviewOpen"] = r.URL.Query().Get("review") == "1"
			view, whole, n, links := diffOptions(w, r)
			d, err := s.Repos.Diff(ctx, rc.Repo.Name, mb, headSHA, n)
			if err != nil {
				d = &repos.Diff{}
			}
			data["Diff"], data["View"], data["Whole"], data["Links"] = d, view, whole, links
		}
	}
	s.renderRepo(w, r, u, rc, http.StatusOK, "pull.html", data)
}

func squashMessage(is *repos.Issue, cs []repos.Commit) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s (#%d)\n\n", is.Title, is.Number)
	for i := len(cs) - 1; i >= 0; i-- {
		b.WriteString("* " + cs[i].Subject + "\n")
	}
	return strings.TrimSpace(b.String())
}

var closesRe = regexp.MustCompile(`(?i)\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s+#(\d+)`)

func (s *Server) pullMerge(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	is, ok := s.issueFrom(w, r, u, rc)
	if !ok || !is.IsPR() {
		return
	}
	back := issueURL(rc.Repo.Name, is)
	if is.State != "open" {
		fail(w, r, back, "This pull request isn't open.")
		return
	}
	pr := is.PR
	if blockers := mergeBlockers(rc.Meta, is, r.FormValue("head_sha")); len(blockers) > 0 {
		fail(w, r, back, pr.Base+" is protected. "+strings.Join(blockers, " "))
		return
	}
	squash := r.FormValue("method") == "squash"
	msg := strings.TrimSpace(r.FormValue("message"))
	if msg == "" {
		msg = fmt.Sprintf("Merge pull request #%d from %s", is.Number, pr.Head)
	}
	ctx := r.Context()
	sha, err := s.Repos.Merge(ctx, rc.Repo.Name, repos.MergeRequest{
		Base: pr.Base, Head: pr.Head, BaseSHA: r.FormValue("base_sha"), HeadSHA: r.FormValue("head_sha"),
		Squash: squash, Message: msg, Author: s.author(u),
	})
	switch {
	case errors.Is(err, repos.ErrStale):
		fail(w, r, back, "Someone pushed to "+pr.Base+" or "+pr.Head+" just now. Check the changes and merge again.")
		return
	case errors.Is(err, repos.ErrConflict):
		fail(w, r, back, "These branches have conflicts. Merge "+pr.Base+" into "+pr.Head+" on your computer, fix them, and push.")
		return
	case errors.Is(err, repos.ErrNoChange):
		fail(w, r, back, pr.Head+" is already part of "+pr.Base+".")
		return
	case err != nil:
		log.Printf("repos: merge #%d in %s: %v", is.Number, rc.Repo.Name, err)
		fail(w, r, back, "Couldn't merge: "+err.Error())
		return
	}
	headSHA := r.FormValue("head_sha")
	deleted := false
	if r.FormValue("delete_branch") == "1" && pr.Head != rc.Default {
		deleted = s.Repos.DeleteBranch(ctx, rc.Repo.Name, pr.Head, headSHA) == nil
	}
	// "Fixes #12" in the title, description or commits closes those issues.
	var closes []int
	if pr.Base == rc.Default {
		text := is.Title + "\n" + is.Body + "\n" + msg
		for _, m := range closesRe.FindAllStringSubmatch(text, -1) {
			if n, _ := strconv.Atoi(m[1]); n != is.Number && !slices.Contains(closes, n) {
				closes = append(closes, n)
			}
		}
	}
	_ = s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
		x := m.Issue(is.Number)
		now := time.Now()
		x.State, x.Updated = "merged", now
		x.PR.Merged, x.PR.MergedBy, x.PR.MergedAt = sha, u.Name, now
		x.PR.HeadSHA, x.PR.BaseSHA = headSHA, r.FormValue("base_sha")
		x.PR.MergeKind = map[bool]string{true: "squash", false: "merge"}[squash]
		ev := eventFor(u, "merged", sha)
		x.Events = append(x.Events, ev)
		if deleted {
			x.Events = append(x.Events, eventFor(u, "branch_deleted", pr.Head))
		}
		for _, n := range closes {
			if c := m.Issue(n); c != nil && !c.IsPR() && c.State == "open" {
				c.State, c.Updated = "closed", now
				c.Events = append(c.Events, eventFor(u, "closed", fmt.Sprintf("in #%d", is.Number)))
			}
		}
		return nil
	})
	changes := []repos.RefChange{{Branch: pr.Base, Old: r.FormValue("base_sha"), New: sha}}
	if deleted {
		changes = append(changes, repos.RefChange{Branch: pr.Head, Old: headSHA})
	}
	s.afterPush(rc.Repo.Name, changes, u)
	s.notifyIssue(rc, is, u, "pr_merged", fmt.Sprintf("%s merged #%d %s into %s", u.Name, is.Number, is.Title, pr.Base), "")
	note := "Merged into " + pr.Base + "."
	if deleted {
		note += " Deleted " + pr.Head + "."
	}
	if len(closes) > 0 {
		note += fmt.Sprintf(" Closed %d linked issue(s).", len(closes))
	}
	done(w, r, back, note)
}

// ---- code review ----

type lineCommentView struct {
	ID         int
	Path, Side string
	Line       int
	Author     string
	Ago        string
	HTML       template.HTML
	Outdated   bool
}

func lineComments(rc *repoCtx, is *repos.Issue, headSHA string) []lineCommentView {
	out := []lineCommentView{}
	for _, e := range is.Events {
		if e.Kind == "line_comment" {
			out = append(out, lineCommentView{ID: e.ID, Path: e.Path, Side: e.Side, Line: e.Line, Author: e.AuthorName,
				Ago: ago(e.T), HTML: rc.MD(e.Body), Outdated: e.Commit != headSHA})
		}
	}
	return out
}

func nextEventID(is *repos.Issue) int {
	n := 0
	for _, e := range is.Events {
		if e.ID > n {
			n = e.ID
		}
	}
	return n + 1
}

func (s *Server) pullLineComment(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	is, ok := s.issueFrom(w, r, u, rc)
	if !ok || !is.IsPR() {
		return
	}
	back := issueURL(rc.Repo.Name, is) + "?tab=files"
	body := strings.TrimSpace(r.FormValue("body"))
	path, okPath := repos.CleanPath(r.FormValue("path"))
	line, _ := strconv.Atoi(r.FormValue("line"))
	side := r.FormValue("side")
	if body == "" || len(body) > maxBody || !okPath || path == "" || line < 1 || (side != "new" && side != "old") {
		fail(w, r, back, "Write a comment for that line.")
		return
	}
	code := r.FormValue("code")
	if len(code) > 400 {
		code = code[:400]
	}
	var id int
	s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
		x := m.Issue(is.Number)
		e := eventFor(u, "line_comment", body)
		e.ID, e.Path, e.Line, e.Side, e.Commit, e.Code = nextEventID(x), path, line, side, r.FormValue("commit"), code
		id = e.ID
		x.Events = append(x.Events, e)
		x.Updated = time.Now()
		return nil
	})
	s.notifyIssue(rc, is, u, "comment", fmt.Sprintf("%s commented on %s line %d", u.Name, path, line), body)
	http.Redirect(w, r, fmt.Sprintf("%s#c%d", back, id), http.StatusSeeOther)
}

func (s *Server) pullReview(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	is, ok := s.issueFrom(w, r, u, rc)
	if !ok || !is.IsPR() {
		return
	}
	back := issueURL(rc.Repo.Name, is)
	state := r.FormValue("state")
	body := strings.TrimSpace(r.FormValue("body"))
	switch state {
	case "approved", "changes_requested":
		if is.Author == u.ID {
			fail(w, r, back+"?tab=files", "You can't approve or request changes on your own pull request. Leave a comment instead.")
			return
		}
	case "commented":
		if body == "" {
			fail(w, r, back+"?tab=files&review=1", "Write something, or choose Approve or Request changes.")
			return
		}
	default:
		fail(w, r, back+"?tab=files", "Pick Comment, Approve or Request changes.")
		return
	}
	if len(body) > maxBody {
		fail(w, r, back, "That review is too long.")
		return
	}
	s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
		x := m.Issue(is.Number)
		e := eventFor(u, "review", body)
		e.ID, e.State, e.Commit = nextEventID(x), state, r.FormValue("commit")
		x.Events = append(x.Events, e)
		x.Updated = time.Now()
		return nil
	})
	word := map[string]string{"approved": "approved", "changes_requested": "requested changes on", "commented": "reviewed"}[state]
	s.notifyIssue(rc, is, u, "review", fmt.Sprintf("%s %s #%d %s", u.Name, word, is.Number, is.Title), body)
	done(w, r, back, "Review submitted.")
}
