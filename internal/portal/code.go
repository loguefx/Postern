package portal

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"postern/internal/repos"
)

func init() {
	funcs["shortsha"] = func(s string) string {
		if len(s) > 8 {
			return s[:8]
		}
		return s
	}
	funcs["bars"] = repos.Bars
	funcs["size"] = humanSize
	funcs["add"] = func(a, b int) int { return a + b }
	funcs["hasSuffixFold"] = func(s string, suffixes ...string) bool {
		for _, x := range suffixes {
			if strings.HasSuffix(strings.ToLower(s), x) {
				return true
			}
		}
		return false
	}
	funcs["initial"] = func(s string) string {
		for _, r := range s {
			return strings.ToUpper(string(r))
		}
		return "?"
	}
	funcs["pathesc"] = pathEscape
	funcs["day"] = func(t time.Time) string { return t.Local().Format("Mon, Jan 2, 2006") }
}

func (s *Server) codeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /code", s.signedIn(s.codeList))
	mux.HandleFunc("POST /code", s.admin(s.codeCreate))
	mux.HandleFunc("GET /code/{repo}", s.signedIn(s.withRepo(s.repoTree)))
	mux.HandleFunc("GET /code/{repo}/tree/{path...}", s.signedIn(s.withRepo(s.repoTree)))
	mux.HandleFunc("GET /code/{repo}/blob/{path...}", s.signedIn(s.withRepo(s.repoBlob)))
	mux.HandleFunc("GET /code/{repo}/raw/{path...}", s.signedIn(s.withRepo(s.repoRaw)))
	mux.HandleFunc("GET /code/{repo}/edit/{path...}", s.signedIn(s.withRepo(s.repoEdit)))
	mux.HandleFunc("GET /code/{repo}/new", s.signedIn(s.withRepo(s.repoNew)))
	mux.HandleFunc("POST /code/{repo}/commit", s.signedIn(s.withRepo(s.repoCommitSubmit)))
	mux.HandleFunc("POST /code/{repo}/delete/{path...}", s.signedIn(s.withRepo(s.repoDeleteFile)))
	mux.HandleFunc("GET /code/{repo}/commits", s.signedIn(s.withRepo(s.repoCommits)))
	mux.HandleFunc("GET /code/{repo}/commit/{sha}", s.signedIn(s.withRepo(s.repoCommit)))
	mux.HandleFunc("GET /code/{repo}/compare", s.signedIn(s.withRepo(s.repoCompare)))
	mux.HandleFunc("GET /code/{repo}/settings", s.admin(s.withRepo(s.repoSettings)))
	mux.HandleFunc("POST /code/{repo}/settings", s.admin(s.withRepo(s.repoSettingsSave)))
	mux.HandleFunc("POST /code/{repo}/settings/delete", s.admin(s.withRepo(s.repoDelete)))
}

func canUseRepo(u *user, r repos.Repo) bool {
	if u.IsAdmin() {
		return true
	}
	for _, g := range r.Groups {
		if u.Groups[g] {
			return true
		}
	}
	return false
}

// ---- repository list ----

type repoRow struct {
	Repo   repos.Repo
	Groups []string
}

func (s *Server) codeList(w http.ResponseWriter, r *http.Request, u *user) {
	all, err := s.Repos.List(r.Context())
	if err != nil {
		log.Printf("repos: %v", err)
	}
	var names map[int]string
	data := map[string]any{"GitMissing": !s.Repos.Available(), "TokensOnly": s.Store.View().Code.TokensOnly}
	if u.IsAdmin() {
		if v, err := s.loadDir(r.Context()); err == nil {
			names = v.names()
			data["Groups"] = v.Groups
			data["AdminsID"] = v.Admins
		}
	}
	var rows []repoRow
	for _, rp := range all {
		if !canUseRepo(u, rp) {
			continue
		}
		row := repoRow{Repo: rp}
		for _, g := range rp.Groups {
			if n, ok := names[g]; ok {
				row.Groups = append(row.Groups, n)
			}
		}
		rows = append(rows, row)
	}
	data["Repos"] = rows
	if u.IsAdmin() {
		data["Imports"] = s.imp.list()
	}
	s.render(w, r, u, http.StatusOK, "code.html", data)
}

func (s *Server) codeCreate(w http.ResponseWriter, r *http.Request, u *user) {
	name := strings.TrimSpace(r.FormValue("name"))
	desc := strings.Join(strings.Fields(r.FormValue("description")), " ")
	switch {
	case !repos.ValidName(name):
		fail(w, r, "/code", "Repository names use letters, numbers, dots, dashes and underscores (up to 63), and can't end in .git.")
		return
	case utf8.RuneCountInString(desc) > 200:
		fail(w, r, "/code", "Keep the description under 200 characters.")
		return
	}
	if src := strings.TrimSpace(r.FormValue("import_url")); src != "" {
		addr, err := repos.CheckRemote(src)
		if err != nil {
			fail(w, r, "/code", err.Error()+".")
			return
		}
		if _, err := s.Repos.Get(r.Context(), name); err == nil || s.importing(name) {
			fail(w, r, "/code", "There's already a repository called "+name+".")
			return
		}
		s.startImport(name, desc, formInts(r, "group"), repos.Mirror{URL: addr, Username: strings.TrimSpace(r.FormValue("import_user")),
			Token: r.FormValue("import_token")}, r.FormValue("mirror") == "1")
		done(w, r, "/code", "Importing "+name+" from "+addr+". This page shows when it's ready.")
		return
	}
	if err := s.Repos.Create(r.Context(), name, desc, formInts(r, "group")); err != nil {
		if errors.Is(err, repos.ErrExists) {
			fail(w, r, "/code", "There's already a repository called "+name+".")
			return
		}
		log.Printf("repos: create %s: %v", name, err)
		fail(w, r, "/code", "Couldn't create the repository: "+err.Error())
		return
	}
	done(w, r, "/code/"+name, "Created "+name+". Clone it, or push an existing project to it.")
}

// ---- per-repository context ----

type repoCtx struct {
	Repo     repos.Repo
	Branches []string
	Default  string
	Ref      string // branch, tag or hash being viewed
	SHA      string // the commit it points to; "" when the repo is empty
	IsBranch bool
	Empty    bool
	CloneURL string
	SSHURL   string
	CanEdit  bool
	Tab      string

	Meta       *repos.Meta // issues, pull requests and runs
	OpenIssues int
	OpenPRs    int
}

// Check is the Actions status of a commit: "", "pending", "success" or "failure".
func (rc *repoCtx) Check(sha string) string {
	if rc.Meta == nil {
		return ""
	}
	return rc.Meta.CheckStatus(sha)
}

type repoHandler func(http.ResponseWriter, *http.Request, *user, *repoCtx)

func (s *Server) withRepo(h repoHandler) userHandler {
	return func(w http.ResponseWriter, r *http.Request, u *user) {
		if !s.Repos.Available() {
			s.message(w, r, u, http.StatusServiceUnavailable, "Git isn't installed",
				"The Code section needs git on the Postern server. Install it (the Docker image includes it) and restart Postern.")
			return
		}
		rp, err := s.Repos.Get(r.Context(), r.PathValue("repo"))
		if err != nil || !canUseRepo(u, rp) {
			s.message(w, r, u, http.StatusNotFound, "Repository not found", "It doesn't exist, or it isn't shared with any of your groups.")
			return
		}
		ctx := r.Context()
		rc := &repoCtx{Repo: rp, CloneURL: cloneURL(r, rp.Name), SSHURL: s.sshURL(r, rp.Name), CanEdit: canUseRepo(u, rp)}
		rc.Branches, _ = s.Repos.Branches(ctx, rp.Name)
		rc.Default = s.Repos.DefaultBranch(ctx, rp.Name)
		rc.Ref = r.URL.Query().Get("ref")
		if rc.Ref == "" {
			rc.Ref = rc.Default
		}
		rc.IsBranch = slices.Contains(rc.Branches, rc.Ref)
		if rc.Meta, err = s.Repos.ReadMeta(rp.Name); err != nil {
			log.Printf("repos: %s: %v", rp.Name, err)
			rc.Meta = &repos.Meta{}
		}
		rc.OpenIssues, rc.OpenPRs = rc.Meta.Counts()
		if len(rc.Branches) == 0 {
			rc.Empty = true
		} else if rc.SHA, err = s.Repos.Resolve(ctx, rp.Name, rc.Ref); err != nil {
			s.message(w, r, u, http.StatusNotFound, "Not found", "There's no branch, tag or commit called "+rc.Ref+" in "+rp.Name+".")
			return
		}
		h(w, r, u, rc)
	}
}

func (s *Server) renderRepo(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx, status int, page string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["R"] = rc
	s.render(w, r, u, status, page, data)
}

func cloneURL(r *http.Request, name string) string {
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return scheme + "://" + r.Host + "/git/" + name + ".git"
}

type crumb struct{ Name, Path string }

func crumbs(p string) []crumb {
	if p == "" {
		return nil
	}
	var out []crumb
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		out = append(out, crumb{Name: seg, Path: strings.Join(parts[:i+1], "/")})
	}
	return out
}

func pathEscape(p string) string {
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

// Q is "?ref=<ref>" when looking at something other than the default branch.
func (rc *repoCtx) Q() string {
	if rc.Ref == rc.Default || rc.Ref == "" {
		return ""
	}
	return "?ref=" + url.QueryEscape(rc.Ref)
}

// Link builds /code/<repo>/<kind>/<path> on the current ref.
func (rc *repoCtx) Link(kind, p string) string {
	return "/code/" + rc.Repo.Name + "/" + kind + "/" + pathEscape(p) + rc.Q()
}

func humanSize(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1<<20:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
}

func repoPath(w http.ResponseWriter, r *http.Request) (string, bool) {
	p, ok := repos.CleanPath(r.PathValue("path"))
	if !ok {
		http.Error(w, "bad path", http.StatusBadRequest)
	}
	return p, ok
}

// ---- files ----

func (s *Server) repoTree(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "files"
	if rc.Empty {
		s.renderRepo(w, r, u, rc, http.StatusOK, "repo.html", nil)
		return
	}
	p, ok := repoPath(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	switch s.Repos.Type(ctx, rc.Repo.Name, rc.SHA, p) {
	case "tree":
	case "blob":
		http.Redirect(w, r, rc.Link("blob", p), http.StatusFound)
		return
	default:
		s.message(w, r, u, http.StatusNotFound, "Not found", p+" isn't in "+rc.Ref+".")
		return
	}
	entries, err := s.Repos.Entries(ctx, rc.Repo.Name, rc.SHA, p)
	if err != nil {
		log.Printf("repos: %v", err)
	}
	data := map[string]any{"Dir": p, "Crumbs": crumbs(p), "Entries": entries}
	if p != "" {
		data["Up"] = path.Dir(p)
	}
	if last, _ := s.Repos.Log(ctx, rc.Repo.Name, rc.SHA, p, 0, 1); len(last) > 0 {
		data["Last"] = last[0]
	}
	data["Count"] = s.Repos.CommitCount(ctx, rc.Repo.Name, rc.SHA)
	for _, e := range entries {
		n := strings.ToLower(e.Name)
		if e.Type == "blob" && (n == "readme" || n == "readme.md" || n == "readme.txt" || n == "readme.markdown" || n == "readme.rst") {
			if b, _, err := s.Repos.Blob(ctx, rc.Repo.Name, rc.SHA, e.Path, 512<<10); err == nil && b != nil && !repos.IsBinary(b) {
				data["Readme"] = map[string]string{"Name": e.Name, "Text": string(b)}
			}
			break
		}
	}
	s.renderRepo(w, r, u, rc, http.StatusOK, "repo.html", data)
}

var imageExt = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".svg": true, ".ico": true, ".bmp": true}

func (s *Server) repoBlob(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "files"
	p, ok := repoPath(w, r)
	if !ok {
		return
	}
	if rc.Empty || s.Repos.Type(r.Context(), rc.Repo.Name, rc.SHA, p) != "blob" {
		s.message(w, r, u, http.StatusNotFound, "Not found", p+" isn't a file in "+rc.Ref+".")
		return
	}
	b, size, err := s.Repos.Blob(r.Context(), rc.Repo.Name, rc.SHA, p, 2<<20)
	if err != nil {
		s.message(w, r, u, http.StatusNotFound, "Not found", p+" isn't a file in "+rc.Ref+".")
		return
	}
	data := map[string]any{"File": p, "Crumbs": crumbs(p), "Size": size, "Raw": rc.Link("raw", p)}
	switch {
	case b == nil:
		data["TooBig"] = true
	case repos.IsBinary(b) || !utf8.Valid(b):
		data["Binary"] = true
		data["Image"] = imageExt[strings.ToLower(path.Ext(p))]
	default:
		text := strings.TrimSuffix(string(b), "\n")
		data["Lines"] = strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
		data["Editable"] = rc.CanEdit && rc.IsBranch
	}
	if strings.ToLower(path.Ext(p)) == ".svg" {
		data["Image"] = true
	}
	if last, _ := s.Repos.Log(r.Context(), rc.Repo.Name, rc.SHA, p, 0, 1); len(last) > 0 {
		data["Last"] = last[0]
	}
	s.renderRepo(w, r, u, rc, http.StatusOK, "blob.html", data)
}

func (s *Server) repoRaw(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	p, ok := repoPath(w, r)
	if !ok || rc.Empty {
		http.NotFound(w, r)
		return
	}
	b, size, err := s.Repos.Blob(r.Context(), rc.Repo.Name, rc.SHA, p, 64<<20)
	if err != nil || b == nil {
		if size > 0 {
			http.Error(w, "file too large to download here; clone the repository instead", http.StatusRequestEntityTooLarge)
			return
		}
		http.NotFound(w, r)
		return
	}
	ct := "text/plain; charset=utf-8"
	if repos.IsBinary(b) || !utf8.Valid(b) || strings.EqualFold(path.Ext(p), ".svg") {
		ct = "application/octet-stream"
		if ext := strings.ToLower(path.Ext(p)); imageExt[ext] {
			ct = mime.TypeByExtension(ext)
		}
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	// Never let repository content run as part of Postern.
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self'; style-src 'unsafe-inline'")
	h.Set("Content-Disposition", "inline; filename*=UTF-8''"+url.PathEscape(path.Base(p)))
	w.Write(b)
}

// ---- editing in the browser ----

func (s *Server) repoEdit(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "files"
	p, ok := repoPath(w, r)
	if !ok {
		return
	}
	if !rc.IsBranch {
		s.message(w, r, u, http.StatusBadRequest, "Pick a branch to edit", "You're looking at "+rc.Ref+", which isn't a branch. Switch to a branch, then edit.")
		return
	}
	b, _, err := s.Repos.Blob(r.Context(), rc.Repo.Name, rc.SHA, p, 1<<20)
	if err != nil || b == nil || repos.IsBinary(b) || !utf8.Valid(b) {
		s.message(w, r, u, http.StatusBadRequest, "Can't edit this file here", "Only text files up to 1 MB can be edited in the browser. Clone the repository to change it.")
		return
	}
	s.renderRepo(w, r, u, rc, http.StatusOK, "edit.html", map[string]any{
		"Path": p, "Orig": p, "Content": string(b), "Base": rc.SHA, "Branch": s.editTarget(rc, u), "Protected": s.protectedPR(rc, rc.Ref), "CRLF": bytes.Contains(b, []byte("\r\n")),
		"Message": "Update " + path.Base(p), "Crumbs": crumbs(p),
	})
}

func (s *Server) repoNew(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "files"
	if !rc.Empty && !rc.IsBranch {
		s.message(w, r, u, http.StatusBadRequest, "Pick a branch first", "You're looking at "+rc.Ref+", which isn't a branch.")
		return
	}
	dir, _ := repos.CleanPath(r.URL.Query().Get("dir"))
	p := ""
	if dir != "" {
		p = dir + "/"
	}
	if rc.Empty && dir == "" {
		p = "README.md"
	}
	s.renderRepo(w, r, u, rc, http.StatusOK, "edit.html", map[string]any{
		"New": true, "Path": p, "Base": rc.SHA, "Branch": rc.Ref, "Message": "", "Crumbs": crumbs(dir),
	})
}

func (s *Server) repoCommitSubmit(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "files"
	ctx := r.Context()
	isNew := r.FormValue("new") == "1"
	orig, _ := repos.CleanPath(r.FormValue("orig"))
	p, okPath := repos.CleanPath(r.FormValue("path"))
	base := r.FormValue("base")
	from := r.FormValue("ref")
	target := strings.TrimSpace(r.FormValue("branch"))
	if target == "" {
		target = from
	}
	msg := strings.TrimSpace(r.FormValue("message"))
	content := r.FormValue("content")
	crlf := r.FormValue("crlf") == "1"
	if !crlf {
		content = strings.ReplaceAll(content, "\r\n", "\n") // browsers send CRLF; keep the file's own line endings
	}
	if msg == "" {
		msg = "Update " + path.Base(p)
		if isNew {
			msg = "Add " + path.Base(p)
		}
	}
	again := func(e string) {
		s.renderRepo(w, r, u, rc, http.StatusConflict, "edit.html", map[string]any{
			"New": isNew, "Path": r.FormValue("path"), "Orig": orig, "Content": content, "Base": base, "Branch": target,
			"Message": r.FormValue("message"), "Crumbs": crumbs(orig), "Error": e, "CRLF": crlf,
		})
	}
	if !okPath || p == "" || strings.HasSuffix(r.FormValue("path"), "/") {
		again("Give the file a name, like docs/notes.md.")
		return
	}
	if base != "" {
		if sha, err := s.Repos.Resolve(ctx, rc.Repo.Name, base); err != nil || sha != base {
			again("That version of the repository no longer exists. Copy your changes and start again.")
			return
		}
	}
	if s.protectedPR(rc, target) {
		again(target + " is protected: changes go through pull requests. Commit to a new branch (like " + suggestBranch(rc, u) + "), then open a pull request.")
		return
	}
	req := repos.CommitRequest{Branch: target, Parent: base, Message: msg, Author: s.author(u)}
	if _, exists := s.Repos.BranchExists(ctx, rc.Repo.Name, target); exists {
		if target != from {
			again("A branch called " + target + " already exists. Commit to " + from + " or pick a new branch name.")
			return
		}
		req.ExpectOld = base
	} else if base == "" && !rc.Empty {
		again("Pick which branch to start from.")
		return
	}
	if base != "" && (isNew || p != orig) && s.Repos.Type(ctx, rc.Repo.Name, base, p) != "" {
		again(p + " already exists. Pick another name.")
		return
	}
	if !isNew && p != orig {
		req.Changes = append(req.Changes, repos.Change{Path: orig, Delete: true})
	}
	req.Changes = append(req.Changes, repos.Change{Path: p, Content: []byte(content)})
	sha, err := s.Repos.CommitFiles(ctx, rc.Repo.Name, req)
	if err == nil {
		s.afterPush(rc.Repo.Name, []repos.RefChange{{Branch: target, Old: req.ExpectOld, New: sha}}, u)
	}
	switch {
	case errors.Is(err, repos.ErrStale):
		again("Someone pushed to " + target + " while you were editing. Copy your changes, reload, and apply them again.")
		return
	case errors.Is(err, repos.ErrNoChange):
		again("You haven't changed anything yet.")
		return
	case err != nil:
		log.Printf("repos: commit to %s: %v", rc.Repo.Name, err)
		again("Couldn't commit: " + err.Error())
		return
	}
	done(w, r, "/code/"+rc.Repo.Name+"/commit/"+sha, "Committed to "+target+".")
}

func (s *Server) repoDeleteFile(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	p, ok := repoPath(w, r)
	if !ok {
		return
	}
	back := rc.Link("blob", p)
	if s.protectedPR(rc, rc.Ref) {
		fail(w, r, back, rc.Ref+" is protected: delete the file on another branch and open a pull request.")
		return
	}
	if !rc.IsBranch || rc.SHA != r.FormValue("base") {
		fail(w, r, back, "The branch changed since you opened this page. Reload and try again.")
		return
	}
	sha, err := s.Repos.CommitFiles(r.Context(), rc.Repo.Name, repos.CommitRequest{
		Branch: rc.Ref, Parent: rc.SHA, ExpectOld: rc.SHA, Message: "Delete " + p, Author: s.author(u),
		Changes: []repos.Change{{Path: p, Delete: true}},
	})
	if err != nil {
		log.Printf("repos: delete %s in %s: %v", p, rc.Repo.Name, err)
		fail(w, r, back, "Couldn't delete it: "+err.Error())
		return
	}
	s.afterPush(rc.Repo.Name, []repos.RefChange{{Branch: rc.Ref, Old: rc.SHA, New: sha}}, u)
	dir := path.Dir(p)
	if dir == "." {
		dir = ""
	}
	done(w, r, rc.Link("tree", dir), "Deleted "+p+".")
}

func (s *Server) author(u *user) repos.Author {
	email := u.Email
	if email == "" {
		email = u.ID + "@postern"
	}
	return repos.Author{Name: u.Name, Email: email}
}

// ---- history ----

type dayGroup struct {
	Day     string
	Commits []repos.Commit
}

func groupByDay(cs []repos.Commit) []dayGroup {
	var out []dayGroup
	for _, c := range cs {
		d := c.When.Local().Format("Mon, Jan 2, 2006")
		if len(out) == 0 || out[len(out)-1].Day != d {
			out = append(out, dayGroup{Day: d})
		}
		out[len(out)-1].Commits = append(out[len(out)-1].Commits, c)
	}
	return out
}

const commitsPerPage = 30

func (s *Server) repoCommits(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "commits"
	if rc.Empty {
		s.renderRepo(w, r, u, rc, http.StatusOK, "repo.html", nil)
		return
	}
	p, _ := repos.CleanPath(r.URL.Query().Get("path"))
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	cs, err := s.Repos.Log(r.Context(), rc.Repo.Name, rc.SHA, p, (page-1)*commitsPerPage, commitsPerPage+1)
	if err != nil {
		log.Printf("repos: log: %v", err)
	}
	more := len(cs) > commitsPerPage
	if more {
		cs = cs[:commitsPerPage]
	}
	q := url.Values{}
	if rc.Ref != rc.Default {
		q.Set("ref", rc.Ref)
	}
	if p != "" {
		q.Set("path", p)
	}
	pageURL := func(n int) string {
		q.Set("page", strconv.Itoa(n))
		return "/code/" + rc.Repo.Name + "/commits?" + q.Encode()
	}
	data := map[string]any{"Days": groupByDay(cs), "Filter": p, "Page": page}
	if more {
		data["Next"] = pageURL(page + 1)
	}
	if page > 1 {
		data["Prev"] = pageURL(page - 1)
	}
	s.renderRepo(w, r, u, rc, http.StatusOK, "commits.html", data)
}

// diffOptions reads the view toggles (inline/side-by-side, whole files) and
// remembers the layout choice in a cookie.
func diffOptions(w http.ResponseWriter, r *http.Request) (view string, whole bool, ctxLines int, links map[string]string) {
	q := r.URL.Query()
	view = q.Get("view")
	if view != "" {
		http.SetCookie(w, &http.Cookie{Name: "postern_diffview", Value: view, Path: "/code", MaxAge: 365 * 86400, SameSite: http.SameSiteLaxMode, HttpOnly: true})
	} else if c, err := r.Cookie("postern_diffview"); err == nil {
		view = c.Value
	}
	if view != "split" {
		view = "inline"
	}
	whole = q.Get("context") == "all"
	ctxLines = 3
	if whole {
		ctxLines = repos.WholeFileContext
	}
	with := func(k, v string) string {
		q2 := url.Values{}
		for key, vals := range q {
			q2[key] = vals
		}
		if v == "" {
			q2.Del(k)
		} else {
			q2.Set(k, v)
		}
		if e := q2.Encode(); e != "" {
			return r.URL.Path + "?" + e
		}
		return r.URL.Path
	}
	links = map[string]string{
		"Inline": with("view", "inline"), "Split": with("view", "split"),
		"Whole": with("context", "all"), "Changes": with("context", ""),
	}
	return
}

func (s *Server) repoCommit(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "commits"
	ctx := r.Context()
	sha, err := s.Repos.Resolve(ctx, rc.Repo.Name, r.PathValue("sha"))
	if err != nil {
		s.message(w, r, u, http.StatusNotFound, "Commit not found", "There's no commit "+r.PathValue("sha")+" in "+rc.Repo.Name+".")
		return
	}
	c, err := s.Repos.Commit(ctx, rc.Repo.Name, sha)
	if err != nil {
		s.message(w, r, u, http.StatusNotFound, "Commit not found", "There's no commit "+sha+" in "+rc.Repo.Name+".")
		return
	}
	base := ""
	if len(c.Parents) > 0 {
		base = c.Parents[0]
	}
	view, whole, n, links := diffOptions(w, r)
	d, err := s.Repos.Diff(ctx, rc.Repo.Name, base, sha, n)
	if err != nil {
		log.Printf("repos: diff: %v", err)
		d = &repos.Diff{}
	}
	s.renderRepo(w, r, u, rc, http.StatusOK, "commit.html", map[string]any{
		"Commit": c, "Diff": d, "View": view, "Whole": whole, "Links": links,
		"Browse": "/code/" + rc.Repo.Name + "/tree/?ref=" + url.QueryEscape(sha),
	})
}

func (s *Server) repoCompare(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "compare"
	if rc.Empty {
		s.renderRepo(w, r, u, rc, http.StatusOK, "repo.html", nil)
		return
	}
	ctx := r.Context()
	q := r.URL.Query()
	from, to := q.Get("from"), q.Get("to")
	if from == "" {
		from = rc.Default
	}
	if to == "" {
		to = rc.Default
		for _, b := range rc.Branches {
			if b != from {
				to = b
				break
			}
		}
	}
	data := map[string]any{"From": from, "To": to}
	fromSHA, err1 := s.Repos.Resolve(ctx, rc.Repo.Name, from)
	toSHA, err2 := s.Repos.Resolve(ctx, rc.Repo.Name, to)
	switch {
	case err1 != nil:
		data["Error"] = "There's no branch, tag or commit called " + from + "."
	case err2 != nil:
		data["Error"] = "There's no branch, tag or commit called " + to + "."
	case fromSHA == toSHA:
		data["Same"] = true
	default:
		mb := s.Repos.MergeBase(ctx, rc.Repo.Name, fromSHA, toSHA)
		view, whole, n, links := diffOptions(w, r)
		d, err := s.Repos.Diff(ctx, rc.Repo.Name, mb, toSHA, n)
		if err != nil {
			log.Printf("repos: compare: %v", err)
			d = &repos.Diff{}
		}
		cs, _ := s.Repos.Log(ctx, rc.Repo.Name, mb+".."+toSHA, "", 0, 200)
		data["Diff"], data["View"], data["Whole"], data["Links"] = d, view, whole, links
		data["Days"] = groupByDay(cs)
		data["Ahead"] = len(cs)
	}
	s.renderRepo(w, r, u, rc, http.StatusOK, "compare.html", data)
}

// ---- settings ----

func (s *Server) repoSettings(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "settings"
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	sel := map[int]bool{}
	for _, g := range rc.Repo.Groups {
		sel[g] = true
	}
	var secrets []string
	for k := range rc.Meta.Secrets {
		secrets = append(secrets, k)
	}
	slices.Sort(secrets)
	s.renderRepo(w, r, u, rc, http.StatusOK, "repo_settings.html", map[string]any{
		"Groups": v.Groups, "AdminsID": v.Admins, "Selected": sel, "Secrets": secrets,
	})
}

func (s *Server) repoSettingsSave(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	back := "/code/" + rc.Repo.Name + "/settings"
	desc := strings.Join(strings.Fields(r.FormValue("description")), " ")
	if utf8.RuneCountInString(desc) > 200 {
		fail(w, r, back, "Keep the description under 200 characters.")
		return
	}
	if err := s.Repos.SetMeta(r.Context(), rc.Repo.Name, desc, formInts(r, "group")); err != nil {
		fail(w, r, back, "Couldn't save: "+err.Error())
		return
	}
	done(w, r, back, "Saved.")
}

func (s *Server) repoDelete(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	if r.FormValue("confirm") != rc.Repo.Name {
		fail(w, r, "/code/"+rc.Repo.Name+"/settings", "Type the repository's name to delete it.")
		return
	}
	if err := s.Repos.Delete(rc.Repo.Name); err != nil {
		fail(w, r, "/code/"+rc.Repo.Name+"/settings", "Couldn't delete it: "+err.Error())
		return
	}
	log.Printf("repos: %s deleted %s", u.ID, rc.Repo.Name)
	done(w, r, "/code", "Deleted "+rc.Repo.Name+".")
}

// protectedPR reports whether branch only takes changes through pull requests.
func (s *Server) protectedPR(rc *repoCtx, branch string) bool {
	p := rc.Meta.Protected(branch)
	return p != nil && p.RequirePR
}

// editTarget is the branch a web edit commits to: the current one, or a new
// one when the current branch is protected.
func (s *Server) editTarget(rc *repoCtx, u *user) string {
	if s.protectedPR(rc, rc.Ref) {
		return suggestBranch(rc, u)
	}
	return rc.Ref
}
