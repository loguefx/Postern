package portal

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"postern/internal/actions"
	"postern/internal/repos"
)

type actionsEvent = actions.Event

func init() {
	funcs["dur"] = func(d time.Duration) string {
		switch {
		case d <= 0:
			return ""
		case d < time.Minute:
			return fmt.Sprintf("%ds", int(d.Seconds()))
		case d < time.Hour:
			return fmt.Sprintf("%dm %ds", int(d.Minutes()), int(d.Seconds())%60)
		}
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	funcs["statusword"] = func(s string) string {
		return map[string]string{"queued": "Queued", "running": "In progress", "success": "Success", "failure": "Failed",
			"cancelled": "Cancelled", "skipped": "Skipped", "pending": "Checks running"}[s]
	}
	funcs["eventword"] = func(s string) string {
		return map[string]string{"push": "push", "pull_request": "pull request", "workflow_dispatch": "manual run"}[s]
	}
}

func (s *Server) actionsRoutes(mux *http.ServeMux) {
	r := func(p string, h repoHandler) { mux.HandleFunc(p, s.signedIn(s.withRepo(h))) }
	r("GET /code/{repo}/actions", s.actionsList)
	r("POST /code/{repo}/actions/dispatch", s.actionsDispatch)
	r("GET /code/{repo}/actions/runs/{id}", s.runPage)
	r("GET /code/{repo}/actions/runs/{id}/status.json", s.runStatus)
	r("GET /code/{repo}/actions/runs/{id}/log", s.runLog)
	r("POST /code/{repo}/actions/runs/{id}/cancel", s.runCancel)
	r("POST /code/{repo}/actions/runs/{id}/rerun", s.runRerun)
	mux.HandleFunc("POST /code/{repo}/settings/secrets", s.admin(s.withRepo(s.secretSet)))
	mux.HandleFunc("POST /code/{repo}/settings/secrets/delete", s.admin(s.withRepo(s.secretDelete)))
}

// afterPush reacts to branches moving, however it happened (git push, a web
// edit, a merge): it starts push workflows and updates open pull requests.
func (s *Server) afterPush(repo string, changes []repos.RefChange, u *user) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	m, err := s.Repos.ReadMeta(repo)
	if err != nil {
		return
	}
	if len(changes) > 0 {
		s.pushMirror(repo)
	}
	for _, c := range changes {
		if c.New == "" {
			continue
		}
		if s.Actions != nil {
			s.Actions.Trigger(repo, actions.Event{Kind: "push", Branch: c.Branch, SHA: c.New, Actor: u.ID})
		}
		for _, is := range m.Issues {
			if is.PR == nil || is.State != "open" || is.PR.Head != c.Branch {
				continue
			}
			n := 0
			if c.Old != "" {
				n = s.Repos.CommitCount(ctx, repo, c.Old+".."+c.New)
			}
			note := "updated the branch"
			if n > 0 {
				note = fmt.Sprintf("pushed %d commit%s", n, map[bool]string{true: "", false: "s"}[n == 1])
			}
			s.Repos.UpdateMeta(repo, func(m *repos.Meta) error {
				if x := m.Issue(is.Number); x != nil {
					x.Events = append(x.Events, eventFor(u, "pushed", note))
					x.Updated = time.Now()
				}
				return nil
			})
			if s.Actions != nil {
				s.Actions.Trigger(repo, actions.Event{Kind: "pull_request", Branch: c.Branch, Base: is.PR.Base, SHA: c.New,
					Actor: u.ID, PR: is.Number, Title: is.Title})
			}
		}
	}
}

// ---- runs list ----

type workflowRow struct {
	Path, Name string
	Dispatch   bool
	Err        string
}

func (s *Server) actionsList(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "actions"
	data := map[string]any{"Problem": s.Actions.Problem(), "Executor": s.Actions.Executor}
	var wfs []workflowRow
	if !rc.Empty {
		head, _ := s.Repos.Resolve(r.Context(), rc.Repo.Name, rc.Default)
		ok, bad := s.Actions.Workflows(r.Context(), rc.Repo.Name, head)
		for _, wf := range ok {
			wfs = append(wfs, workflowRow{Path: wf.Path, Name: wf.Name, Dispatch: wf.Dispatch})
		}
		for p, err := range bad {
			wfs = append(wfs, workflowRow{Path: p, Name: p, Err: err.Error()})
		}
	}
	filter := r.URL.Query().Get("workflow")
	runs := rc.Meta.RunsFor("", filter)
	if len(runs) > 100 {
		runs = runs[:100]
	}
	data["Workflows"], data["Filter"], data["Runs"] = wfs, filter, runs
	s.renderRepo(w, r, u, rc, http.StatusOK, "actions.html", data)
}

func (s *Server) actionsDispatch(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	back := "/code/" + rc.Repo.Name + "/actions"
	branch := r.FormValue("ref")
	sha, ok := s.Repos.BranchExists(r.Context(), rc.Repo.Name, branch)
	if !ok {
		fail(w, r, back, "Pick a branch to run it on.")
		return
	}
	ids := s.Actions.Trigger(rc.Repo.Name, actions.Event{Kind: "workflow_dispatch", Branch: branch, SHA: sha, Actor: u.ID, Workflow: r.FormValue("workflow")})
	if len(ids) == 0 {
		fail(w, r, back, "That workflow can't be started by hand on "+branch+". Add \"workflow_dispatch:\" to its on: section.")
		return
	}
	done(w, r, fmt.Sprintf("%s/runs/%d", back, ids[0]), "Started.")
}

// ---- one run ----

func (s *Server) runFrom(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) (*repos.Run, bool) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	if run := rc.Meta.Run(id); run != nil {
		return run, true
	}
	s.message(w, r, u, http.StatusNotFound, "Run not found", "That workflow run doesn't exist (old runs are removed after 300).")
	return nil, false
}

func (s *Server) runPage(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	run, ok := s.runFrom(w, r, u, rc)
	if !ok {
		return
	}
	rc.Tab = "actions"
	job, _ := strconv.Atoi(r.URL.Query().Get("job"))
	if job < 0 || job >= len(run.Jobs) {
		job = 0
	}
	// pick the first failed job if none was chosen
	if r.URL.Query().Get("job") == "" {
		for i, j := range run.Jobs {
			if j.Status == "failure" {
				job = i
				break
			}
		}
	}
	s.renderRepo(w, r, u, rc, http.StatusOK, "run.html", map[string]any{"Run": run, "Job": job})
}

func (s *Server) runStatus(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	run := rc.Meta.Run(id)
	if run == nil {
		http.NotFound(w, r)
		return
	}
	type step struct {
		Name, Status, Note string
		Dur                string
	}
	type job struct {
		Name, Status, Dur string
		Steps             []step
	}
	out := struct {
		Status, Dur string
		Jobs        []job
	}{Status: run.Status, Dur: funcs["dur"].(func(time.Duration) string)(run.Duration())}
	for _, j := range run.Jobs {
		jj := job{Name: j.Name, Status: j.Status, Dur: funcs["dur"].(func(time.Duration) string)(j.Duration())}
		for _, st := range j.Steps {
			d := ""
			if !st.Started.IsZero() {
				end := st.Finished
				if end.IsZero() {
					end = time.Now()
				}
				d = funcs["dur"].(func(time.Duration) string)(end.Sub(st.Started).Round(time.Second))
			}
			jj.Steps = append(jj.Steps, step{Name: st.Name, Status: st.Status, Note: st.Note, Dur: d})
		}
		out.Jobs = append(out.Jobs, jj)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(out)
}

var ansiRe = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]")

// runLog returns a step's log from offset on; X-Next-Offset says where to continue.
func (s *Server) runLog(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	q := r.URL.Query()
	job, _ := strconv.Atoi(q.Get("job"))
	step, _ := strconv.Atoi(q.Get("step"))
	off, _ := strconv.ParseInt(q.Get("offset"), 10, 64)
	run := rc.Meta.Run(id)
	if run == nil || job < 0 || job >= len(run.Jobs) || step < 0 || step >= len(run.Jobs[job].Steps) || off < 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	f, err := os.Open(s.Actions.LogPath(rc.Repo.Name, id, job, step))
	if err != nil {
		w.Header().Set("X-Next-Offset", "0")
		return
	}
	defer f.Close()
	f.Seek(off, io.SeekStart)
	b, _ := io.ReadAll(io.LimitReader(f, 512<<10))
	w.Header().Set("X-Next-Offset", strconv.FormatInt(off+int64(len(b)), 10))
	w.Write(ansiRe.ReplaceAll(b, nil))
}

func (s *Server) runCancel(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	run, ok := s.runFrom(w, r, u, rc)
	if !ok {
		return
	}
	s.Actions.Cancel(rc.Repo.Name, run.ID)
	done(w, r, fmt.Sprintf("/code/%s/actions/runs/%d", rc.Repo.Name, run.ID), "Cancelling…")
}

func (s *Server) runRerun(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	run, ok := s.runFrom(w, r, u, rc)
	if !ok {
		return
	}
	id, err := s.Actions.Rerun(rc.Repo.Name, run.ID, u.ID)
	if err != nil || id == 0 {
		fail(w, r, fmt.Sprintf("/code/%s/actions/runs/%d", rc.Repo.Name, run.ID), "Couldn't start it again.")
		return
	}
	done(w, r, fmt.Sprintf("/code/%s/actions/runs/%d", rc.Repo.Name, id), "Started again.")
}

// ---- secrets ----

var secretNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

func (s *Server) secretSet(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	back := "/code/" + rc.Repo.Name + "/settings#secrets"
	name := strings.ToUpper(strings.TrimSpace(r.FormValue("name")))
	value := r.FormValue("value")
	switch {
	case !secretNameRe.MatchString(name) || strings.HasPrefix(name, "GITHUB_"):
		fail(w, r, back, "Secret names use letters, numbers and underscores (like DEPLOY_TOKEN), and can't start with GITHUB_.")
		return
	case value == "" || len(value) > 48<<10:
		fail(w, r, back, "Give the secret a value (up to 48 KB).")
		return
	}
	err := s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
		if m.Secrets == nil {
			m.Secrets = map[string]string{}
		}
		m.Secrets[name] = value
		return nil
	})
	if err != nil {
		fail(w, r, back, "Couldn't save: "+err.Error())
		return
	}
	log.Printf("actions: %s set secret %s on %s", u.ID, name, rc.Repo.Name)
	done(w, r, back, "Saved "+name+". Workflows can use it as ${{ secrets."+name+" }}.")
}

func (s *Server) secretDelete(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	name := r.FormValue("name")
	s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error { delete(m.Secrets, name); return nil })
	done(w, r, "/code/"+rc.Repo.Name+"/settings#secrets", "Deleted "+name+".")
}
