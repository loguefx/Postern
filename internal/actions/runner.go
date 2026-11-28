package actions

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"postern/internal/repos"
)

// Event is something that can start workflows.
type Event struct {
	Kind     string // "push", "pull_request", "workflow_dispatch"
	Branch   string // the pushed branch, or the pull request's head branch
	Base     string // pull request base branch
	SHA      string
	Actor    string
	PR       int
	Title    string
	Workflow string // workflow_dispatch: which file
}

// Runner queues and runs workflow jobs, one run at a time.
type Runner struct {
	Repos    *repos.Store
	Executor string                            // "docker", "shell" or "off"
	Docker   string                            // docker CLI path
	Shell    string                            // bash (or sh) for the shell executor
	OnFinish func(repo string, run *repos.Run) // called when a run ends

	queue  chan runRef
	mu     sync.Mutex
	active map[runRef]context.CancelFunc
}

type runRef struct {
	Repo string
	ID   int
}

// New picks how jobs run. mode is "auto" (Docker if it's installed, otherwise
// off), "docker", "shell" (directly on this machine) or "off".
func New(store *repos.Store, mode string) *Runner {
	r := &Runner{Repos: store, queue: make(chan runRef, 1000), active: map[runRef]context.CancelFunc{}}
	r.Docker, _ = exec.LookPath("docker")
	if p, err := exec.LookPath("bash"); err == nil {
		r.Shell = p
	} else if p, err := exec.LookPath("sh"); err == nil {
		r.Shell = p
	} else if g := store.Git(); g != "" && runtime.GOOS == "windows" {
		// Git for Windows ships bash next to git: <Git>\cmd\git.exe -> <Git>\bin\bash.exe
		if p := filepath.Join(filepath.Dir(filepath.Dir(g)), "bin", "bash.exe"); fileExists(p) {
			r.Shell = p
		}
	}
	switch mode {
	case "", "auto":
		r.Executor = "off"
		if r.Docker != "" {
			r.Executor = "docker"
		}
	case "docker":
		r.Executor = "docker"
	case "shell":
		r.Executor = "shell"
	default:
		r.Executor = "off"
	}
	return r
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// Problem explains why jobs can't run, or "" if they can.
func (r *Runner) Problem() string {
	switch {
	case r.Executor == "off":
		return "Postern isn't set up to run workflows. Install Docker on this machine (or give Postern's container the Docker socket) and set actions.executor to docker or auto in postern.yaml."
	case r.Executor == "docker" && r.Docker == "":
		return "actions.executor is docker, but the docker command isn't installed where Postern runs."
	case r.Executor == "shell" && r.Shell == "":
		return "actions.executor is shell, but neither bash nor sh is installed."
	}
	return ""
}

// Start resumes queued runs, fails runs that were interrupted, and starts working.
func (r *Runner) Start(ctx context.Context) {
	if list, err := r.Repos.List(ctx); err == nil {
		for _, rp := range list {
			var requeue []int
			r.Repos.UpdateMeta(rp.Name, func(m *repos.Meta) error {
				for _, run := range m.Runs {
					switch run.Status {
					case "running":
						run.Status, run.Finished, run.Error = "failure", time.Now(), "Postern restarted while this was running."
						for _, j := range run.Jobs {
							if !repos.Done(j.Status) {
								j.Status = "cancelled"
							}
						}
					case "queued":
						requeue = append(requeue, run.ID)
					}
				}
				return nil
			})
			for _, id := range requeue {
				r.queue <- runRef{rp.Name, id}
			}
		}
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ref := <-r.queue:
				r.execute(ctx, ref)
			}
		}
	}()
}

// ---- starting runs ----

var workflowDirs = []string{".github/workflows", ".postern/workflows"}

// Workflows reads every workflow file at a commit. Files that don't parse
// come back as errors keyed by path.
func (r *Runner) Workflows(ctx context.Context, repo, sha string) ([]*Workflow, map[string]error) {
	var wfs []*Workflow
	bad := map[string]error{}
	for _, dir := range workflowDirs {
		if r.Repos.Type(ctx, repo, sha, dir) != "tree" {
			continue
		}
		ents, _ := r.Repos.Entries(ctx, repo, sha, dir)
		for _, e := range ents {
			if e.Type != "blob" || !(strings.HasSuffix(e.Name, ".yml") || strings.HasSuffix(e.Name, ".yaml")) {
				continue
			}
			w, err := Parse(e.Path, r.Repos.ReadFile(ctx, repo, sha, e.Path))
			if err != nil {
				bad[e.Path] = err
				continue
			}
			wfs = append(wfs, w)
		}
	}
	sort.Slice(wfs, func(i, j int) bool { return wfs[i].Path < wfs[j].Path })
	return wfs, bad
}

// Trigger starts every workflow the event matches. It returns the new run ids.
func (r *Runner) Trigger(repo string, ev Event) []int {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	wfs, bad := r.Workflows(ctx, repo, ev.SHA)
	match := ev.Branch
	if ev.Kind == "pull_request" {
		match = ev.Base
	}
	if ev.Title == "" {
		if c, err := r.Repos.Commit(ctx, repo, ev.SHA); err == nil {
			ev.Title = c.Subject
		}
	}
	var ids []int
	for _, w := range wfs {
		if ev.Kind == "workflow_dispatch" && w.Path != ev.Workflow {
			continue
		}
		if !w.Matches(ev.Kind, match) {
			continue
		}
		if id := r.create(repo, w, ev, ""); id > 0 {
			ids = append(ids, id)
		}
	}
	if ev.Kind == "push" {
		for p, err := range bad {
			r.create(repo, &Workflow{Path: p, Name: path.Base(p)}, ev, err.Error())
		}
	}
	return ids
}

// Rerun starts a run again with the same commit and event.
func (r *Runner) Rerun(repo string, id int, actor string) (int, error) {
	m, err := r.Repos.ReadMeta(repo)
	if err != nil {
		return 0, err
	}
	old := m.Run(id)
	if old == nil {
		return 0, repos.ErrNotFound
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	src := r.Repos.ReadFile(ctx, repo, old.SHA, old.Workflow)
	w, perr := Parse(old.Workflow, src)
	if perr != nil {
		w = &Workflow{Path: old.Workflow, Name: old.Name}
	}
	ev := Event{Kind: old.Event, Branch: old.Ref, SHA: old.SHA, Actor: actor, PR: old.PR, Title: old.Title}
	msg := ""
	if perr != nil {
		msg = perr.Error()
	}
	return r.create(repo, w, ev, msg), nil
}

func (r *Runner) create(repo string, w *Workflow, ev Event, parseErr string) int {
	now := time.Now()
	run := &repos.Run{Workflow: w.Path, Name: w.Name, Event: ev.Kind, Ref: ev.Branch, SHA: ev.SHA, Title: ev.Title,
		Actor: ev.Actor, PR: ev.PR, Status: "queued", Created: now}
	if parseErr != "" {
		run.Status, run.Error, run.Finished = "failure", parseErr, now
	} else if p := r.Problem(); p != "" {
		run.Status, run.Error, run.Finished = "skipped", p, now
	}
	for _, j := range w.Jobs {
		for _, mx := range j.Matrix {
			jr := &repos.JobRun{Key: j.Key, Name: jobName(j, mx), Matrix: mx, Needs: j.Needs, Status: "queued"}
			if run.Status != "queued" {
				jr.Status = "skipped"
			}
			jr.Steps = append(jr.Steps, &repos.StepRun{Name: "Set up job", Status: "queued"})
			for _, st := range j.Steps {
				jr.Steps = append(jr.Steps, &repos.StepRun{Name: st.Name, Status: "queued"})
			}
			jr.Steps = append(jr.Steps, &repos.StepRun{Name: "Complete job", Status: "queued"})
			run.Jobs = append(run.Jobs, jr)
		}
	}
	err := r.Repos.UpdateMeta(repo, func(m *repos.Meta) error {
		run.ID = m.NextRun
		m.NextRun++
		for _, o := range m.Runs {
			if o.Workflow == w.Path && o.Number >= run.Number {
				run.Number = o.Number
			}
		}
		run.Number++
		m.Runs = append(m.Runs, run)
		return nil
	})
	if err != nil {
		log.Printf("actions: %s: %v", repo, err)
		return 0
	}
	if run.Status == "queued" {
		r.queue <- runRef{repo, run.ID}
	}
	return run.ID
}

func jobName(j Job, mx map[string]string) string {
	if len(mx) == 0 {
		return j.Name
	}
	var vals []string
	for _, k := range j.MatrixKeys {
		vals = append(vals, mx[k])
	}
	return j.Name + " (" + strings.Join(vals, ", ") + ")"
}

// Cancel stops a queued or running run.
func (r *Runner) Cancel(repo string, id int) {
	r.mu.Lock()
	stop := r.active[runRef{repo, id}]
	r.mu.Unlock()
	if stop != nil {
		stop()
		return
	}
	r.Repos.UpdateMeta(repo, func(m *repos.Meta) error {
		if run := m.Run(id); run != nil && run.Status == "queued" {
			run.Status, run.Finished = "cancelled", time.Now()
			for _, j := range run.Jobs {
				j.Status = "cancelled"
				for _, s := range j.Steps {
					s.Status = "cancelled"
				}
			}
		}
		return nil
	})
}

// ---- running ----

func (r *Runner) update(ref runRef, fn func(*repos.Run)) {
	r.Repos.UpdateMeta(ref.Repo, func(m *repos.Meta) error {
		if run := m.Run(ref.ID); run != nil {
			fn(run)
		}
		return nil
	})
}

// LogPath is where a step's output is written.
func (r *Runner) LogPath(repo string, run, job, step int) string {
	return filepath.Join(r.Repos.RunsDir(repo), strconv.Itoa(run), fmt.Sprintf("%d-%d.log", job, step))
}

func (r *Runner) execute(parent context.Context, ref runRef) {
	m, err := r.Repos.ReadMeta(ref.Repo)
	if err != nil {
		return
	}
	run := m.Run(ref.ID)
	if run == nil || run.Status != "queued" {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	r.mu.Lock()
	r.active[ref] = cancel
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.active, ref)
		r.mu.Unlock()
	}()

	r.update(ref, func(x *repos.Run) { x.Status, x.Started = "running", time.Now() })
	w, perr := Parse(run.Workflow, r.Repos.ReadFile(ctx, ref.Repo, run.SHA, run.Workflow))
	if perr != nil {
		r.update(ref, func(x *repos.Run) { x.Status, x.Error, x.Finished = "failure", perr.Error(), time.Now() })
		return
	}
	os.MkdirAll(filepath.Join(r.Repos.RunsDir(ref.Repo), strconv.Itoa(run.ID)), 0o700)

	status := map[int]string{} // job index -> result
	keyDone := func(key string) (done bool, ok bool) {
		done, ok = true, true
		for i, j := range run.Jobs {
			if j.Key != key {
				continue
			}
			st, has := status[i]
			if !has {
				done = false
			} else if st != "success" {
				ok = false
			}
		}
		return
	}
	for len(status) < len(run.Jobs) {
		progressed := false
		for i, jr := range run.Jobs {
			if _, has := status[i]; has {
				continue
			}
			ready, needsOK := true, true
			for _, n := range jr.Needs {
				d, ok := keyDone(n)
				ready = ready && d
				needsOK = needsOK && ok
			}
			if !ready {
				continue
			}
			progressed = true
			job := w.job(jr.Key)
			switch {
			case ctx.Err() != nil:
				status[i] = "cancelled"
				r.finishJob(ref, i, "cancelled")
			case job == nil:
				status[i] = "failure"
				r.finishJob(ref, i, "failure")
			default:
				status[i] = r.runJob(ctx, ref, run, w, job, i, jr.Matrix, needsOK)
			}
		}
		if !progressed { // needs that can't be met
			for i := range run.Jobs {
				if _, has := status[i]; !has {
					status[i] = "skipped"
					r.finishJob(ref, i, "skipped")
				}
			}
		}
	}
	final := "success"
	for _, st := range status {
		if st == "cancelled" && final != "failure" {
			final = "cancelled"
		}
		if st == "failure" {
			final = "failure"
		}
	}
	if ctx.Err() != nil && final == "success" {
		final = "cancelled"
	}
	r.update(ref, func(x *repos.Run) { x.Status, x.Finished = final, time.Now() })
	if r.OnFinish != nil {
		if m, err := r.Repos.ReadMeta(ref.Repo); err == nil {
			if run := m.Run(ref.ID); run != nil {
				r.OnFinish(ref.Repo, run)
			}
		}
	}
}

func (r *Runner) finishJob(ref runRef, i int, status string) {
	r.update(ref, func(x *repos.Run) {
		j := x.Jobs[i]
		j.Status = status
		if j.Finished.IsZero() {
			j.Finished = time.Now()
		}
		for _, s := range j.Steps {
			if !repos.Done(s.Status) {
				if s.Status == "running" {
					s.Status = status
				} else {
					s.Status = "skipped"
				}
				s.Finished = time.Now()
			}
		}
	})
}

// session is one job's workspace and (for Docker) container.
type session struct {
	r         *Runner
	ws        string // checkout on this machine
	container string // docker container name, or ""
	wsInJob   string // workspace path as the steps see it
}

func (r *Runner) runJob(ctx context.Context, ref runRef, run *repos.Run, w *Workflow, job *Job, idx int, mx map[string]string, needsOK bool) string {
	meta, _ := r.Repos.ReadMeta(ref.Repo)
	secrets := map[string]string{}
	if meta != nil {
		secrets = meta.Secrets
	}
	x := &Expander{Vars: map[string]string{}}
	vars := x.Vars
	refName := run.Ref
	vars["github.sha"], vars["github.ref_name"], vars["github.ref"] = run.SHA, refName, "refs/heads/"+refName
	vars["github.repository"], vars["github.event_name"], vars["github.actor"] = ref.Repo, run.Event, run.Actor
	vars["github.run_id"], vars["github.run_number"] = strconv.Itoa(run.ID), strconv.Itoa(run.Number)
	vars["github.workflow"], vars["github.job"], vars["runner.os"], vars["runner.temp"] = w.Name, job.Key, "Linux", "/tmp"
	if run.PR > 0 {
		vars["github.head_ref"] = run.Ref
		vars["github.event.pull_request.number"] = strconv.Itoa(run.PR)
		vars["github.event.number"] = strconv.Itoa(run.PR)
	}
	for k, v := range mx {
		vars["matrix."+k] = v
	}
	for k, v := range secrets {
		vars["secrets."+k] = v
	}
	env := map[string]string{}
	for _, src := range []map[string]string{w.Env, job.Env} {
		for k, v := range src {
			env[k] = x.Expand(v)
			vars["env."+k] = env[k]
		}
	}
	jobStatus := "success"
	if !needsOK {
		jobStatus = "failure"
	}
	if !x.If(job.If, jobStatus) {
		r.finishJob(ref, idx, "skipped")
		return "skipped"
	}
	if !needsOK {
		r.finishJob(ref, idx, "skipped")
		return "skipped"
	}
	timeout := time.Duration(job.Timeout) * time.Minute
	if timeout <= 0 {
		timeout = 60 * time.Minute
	}
	jctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	masks := make([]string, 0, len(secrets))
	for _, v := range secrets {
		if len(v) >= 3 {
			masks = append(masks, v)
		}
	}
	nSteps := len(job.Steps) + 2
	stepStart := func(si int) {
		r.update(ref, func(x *repos.Run) {
			j := x.Jobs[idx]
			if j.Started.IsZero() {
				j.Status, j.Started = "running", time.Now()
			}
			j.Steps[si].Status, j.Steps[si].Started = "running", time.Now()
		})
	}
	stepEnd := func(si int, st, note string) {
		r.update(ref, func(x *repos.Run) {
			s := x.Jobs[idx].Steps[si]
			s.Status, s.Note, s.Finished = st, note, time.Now()
			if s.Started.IsZero() {
				s.Started = s.Finished
			}
		})
	}
	openLog := func(si int) io.WriteCloser {
		f, err := os.OpenFile(r.LogPath(ref.Repo, ref.ID, idx, si), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nopCloser{io.Discard}
		}
		return newMasker(&capped{w: f, max: 5 << 20}, masks, f)
	}

	// Set up job: checkout and container.
	stepStart(0)
	lg := openLog(0)
	image, imgNote := ImageFor(*job, mx, x)
	sess, err := r.setup(jctx, ref, run, idx, image, lg)
	if imgNote != "" {
		fmt.Fprintf(lg, "Image: %s (%s)\n", image, imgNote)
	}
	lg.Close()
	if err != nil {
		stepEnd(0, "failure", err.Error())
		r.finishJob(ref, idx, resultFor(jctx, ctx, "failure"))
		sess.cleanup()
		return resultFor(jctx, ctx, "failure")
	}
	r.update(ref, func(x *repos.Run) {
		if r.Executor == "docker" {
			x.Jobs[idx].Image = image
		}
	})
	stepEnd(0, "success", "")
	vars["github.workspace"] = sess.wsInJob

	baseEnv := map[string]string{
		"CI": "true", "GITHUB_ACTIONS": "true", "POSTERN": "true",
		"GITHUB_SHA": run.SHA, "GITHUB_REF": "refs/heads/" + refName, "GITHUB_REF_NAME": refName,
		"GITHUB_REPOSITORY": ref.Repo, "GITHUB_EVENT_NAME": run.Event, "GITHUB_ACTOR": run.Actor,
		"GITHUB_RUN_ID": strconv.Itoa(run.ID), "GITHUB_RUN_NUMBER": strconv.Itoa(run.Number),
		"GITHUB_WORKFLOW": w.Name, "GITHUB_JOB": job.Key, "GITHUB_WORKSPACE": sess.wsInJob, "RUNNER_OS": "Linux",
	}
	if run.PR > 0 {
		baseEnv["GITHUB_HEAD_REF"] = run.Ref
	}
	for k, v := range env {
		baseEnv[k] = v
	}

	for si, st := range job.Steps {
		n := si + 1
		cur := jobStatus
		if jctx.Err() != nil {
			cur = "cancelled"
		}
		if !x.If(st.If, cur) {
			stepEnd(n, "skipped", "")
			continue
		}
		stepStart(n)
		lg := openLog(n)
		if st.Uses != "" {
			handled, note := BuiltinStep(st.Uses)
			fmt.Fprintln(lg, note)
			lg.Close()
			if handled {
				stepEnd(n, "success", "")
			} else {
				stepEnd(n, "skipped", note)
			}
			continue
		}
		stepEnv := map[string]string{}
		for k, v := range baseEnv {
			stepEnv[k] = v
		}
		for k, v := range st.Env {
			stepEnv[k] = x.Expand(v)
		}
		script := x.Expand(st.Run)
		dir := x.Expand(st.Dir)
		err := sess.exec(jctx, script, st.Shell, dir, stepEnv, lg)
		lg.Close()
		switch {
		case err == nil:
			stepEnd(n, "success", "")
		case jctx.Err() != nil:
			reason := "cancelled"
			if ctx.Err() == nil {
				reason = "failure"
				stepEnd(n, "failure", fmt.Sprintf("Timed out after %s.", timeout))
			} else {
				stepEnd(n, "cancelled", "")
			}
			jobStatus = reason
		case st.ContinueOnError:
			stepEnd(n, "success", "Failed, but continue-on-error is set: "+err.Error())
		default:
			stepEnd(n, "failure", err.Error())
			jobStatus = "failure"
		}
	}

	stepStart(nSteps - 1)
	lg = openLog(nSteps - 1)
	sess.cleanupLog(lg)
	lg.Close()
	stepEnd(nSteps-1, "success", "")
	if ctx.Err() != nil {
		jobStatus = "cancelled"
	}
	r.finishJob(ref, idx, jobStatus)
	return jobStatus
}

func resultFor(jctx, ctx context.Context, def string) string {
	if ctx.Err() != nil {
		return "cancelled"
	}
	return def
}

var unsafeName = regexp.MustCompile(`[^a-zA-Z0-9_.-]`)

func (r *Runner) setup(ctx context.Context, ref runRef, run *repos.Run, idx int, image string, lg io.Writer) (*session, error) {
	s := &session{r: r}
	ws, err := os.MkdirTemp("", "postern-job-")
	if err != nil {
		return s, err
	}
	s.ws, s.wsInJob = ws, ws
	fmt.Fprintf(lg, "Checking out %s at %s\n", ref.Repo, run.SHA)
	git := r.Repos.Git()
	env := append(os.Environ(), repos.BaseEnv()...)
	for _, args := range [][]string{
		{"clone", "--quiet", "--no-checkout", r.Repos.Dir(ref.Repo), ws},
		{"-C", ws, "checkout", "--quiet", "--detach", run.SHA},
	} {
		cmd := exec.CommandContext(ctx, git, args...)
		cmd.Env, cmd.Stdout, cmd.Stderr = env, lg, lg
		if err := cmd.Run(); err != nil {
			return s, fmt.Errorf("checkout failed: %v", err)
		}
	}
	switch r.Executor {
	case "shell":
		fmt.Fprintf(lg, "Running steps directly on the Postern machine with %s (actions.executor: shell).\n", r.Shell)
		return s, nil
	case "docker":
		s.container = fmt.Sprintf("postern-%s-%d-%d", unsafeName.ReplaceAllString(ref.Repo, "_"), ref.ID, idx)
		s.wsInJob = "/workspace"
		fmt.Fprintf(lg, "Starting container %s from %s\n", s.container, image)
		steps := [][]string{
			{"create", "--name", s.container, "--label", "postern.repo=" + ref.Repo, "--entrypoint", "sleep", image, "infinity"},
			{"cp", ws + string(os.PathSeparator) + ".", s.container + ":/workspace"},
			{"start", s.container},
		}
		for _, args := range steps {
			cmd := exec.CommandContext(ctx, r.Docker, args...)
			cmd.Stdout, cmd.Stderr = lg, lg
			if err := cmd.Run(); err != nil {
				return s, fmt.Errorf("docker %s failed: %v", args[0], err)
			}
		}
		return s, nil
	}
	return s, errors.New(r.Problem())
}

// launcher runs a step with bash if the image has it, else sh (like GitHub's default shell).
const launcher = `if command -v bash >/dev/null 2>&1; then exec bash --noprofile --norc -eo pipefail -c "$1"; else exec sh -e -c "$1"; fi`

func (s *session) exec(ctx context.Context, script, shell, dir string, env map[string]string, lg io.Writer) error {
	if d, ok := repos.CleanPath(dir); ok {
		dir = d
	} else {
		return fmt.Errorf("working-directory %q leaves the workspace", dir)
	}
	var cmd *exec.Cmd
	names := make([]string, 0, len(env))
	for k := range env {
		names = append(names, k)
	}
	sort.Strings(names)
	switch s.r.Executor {
	case "docker":
		args := []string{"exec", "-w", path.Join("/workspace", dir)}
		for _, k := range names {
			args = append(args, "-e", k) // value comes from the docker CLI's own environment, so secrets stay off the command line
		}
		switch shell {
		case "sh":
			args = append(args, s.container, "sh", "-e", "-c", script)
		case "bash":
			args = append(args, s.container, "bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script)
		default:
			args = append(args, s.container, "sh", "-c", launcher, "sh", script)
		}
		cmd = exec.CommandContext(ctx, s.r.Docker, args...)
		cmd.Env = os.Environ()
	default:
		sh := s.r.Shell
		args := []string{"-e", "-c", script}
		if strings.HasSuffix(strings.TrimSuffix(filepath.Base(sh), ".exe"), "bash") && shell != "sh" {
			args = []string{"--noprofile", "--norc", "-eo", "pipefail", "-c", script}
		}
		cmd = exec.CommandContext(ctx, sh, args...)
		cmd.Dir = filepath.Join(s.ws, filepath.FromSlash(dir))
		cmd.Env = hostEnv()
	}
	for _, k := range names {
		cmd.Env = append(cmd.Env, k+"="+env[k])
	}
	cmd.Stdout, cmd.Stderr = lg, lg
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() > 0 {
		return fmt.Errorf("exited with code %d", ee.ExitCode())
	}
	return err
}

// hostEnv is the little of Postern's own environment a shell step gets.
func hostEnv() []string {
	keep := []string{"PATH", "HOME", "USER", "LANG", "TMPDIR", "TMP", "TEMP", "SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA"}
	var out []string
	for _, k := range keep {
		if v, ok := os.LookupEnv(k); ok {
			out = append(out, k+"="+v)
		}
	}
	if runtime.GOOS != "windows" {
		out = append(out, "SHELL=/bin/sh")
	}
	return out
}

func (s *session) cleanupLog(lg io.Writer) {
	if s.container != "" {
		fmt.Fprintf(lg, "Removing container %s\n", s.container)
	}
	fmt.Fprintln(lg, "Cleaning up the workspace")
	s.cleanup()
}

func (s *session) cleanup() {
	if s == nil {
		return
	}
	if s.container != "" {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		exec.CommandContext(ctx, s.r.Docker, "rm", "-f", s.container).Run()
		cancel()
		s.container = ""
	}
	if s.ws != "" {
		os.RemoveAll(s.ws)
		s.ws = ""
	}
}

// ---- log writers ----

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

// capped stops writing after max bytes.
type capped struct {
	w     io.Writer
	max   int
	n     int
	ended bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.n >= c.max {
		if !c.ended {
			c.ended = true
			io.WriteString(c.w, "\n[Postern: log too long, the rest isn't kept]\n")
		}
		return len(p), nil
	}
	c.n += len(p)
	return c.w.Write(p)
}

// masker replaces secret values with *** before they reach the log.
// It holds back partial lines so a secret split across writes is still caught.
type masker struct {
	w     io.Writer
	masks []string
	buf   []byte
	f     io.Closer
	mu    sync.Mutex
}

func newMasker(w io.Writer, masks []string, f io.Closer) *masker {
	return &masker{w: w, masks: masks, f: f}
}

func (m *masker) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.buf = append(m.buf, p...)
	if i := bytes.LastIndexByte(m.buf, '\n'); i >= 0 {
		m.w.Write(m.mask(m.buf[:i+1]))
		m.buf = append([]byte(nil), m.buf[i+1:]...)
	} else if len(m.buf) > 64<<10 {
		m.w.Write(m.mask(m.buf))
		m.buf = nil
	}
	return len(p), nil
}

func (m *masker) mask(b []byte) []byte {
	for _, s := range m.masks {
		b = bytes.ReplaceAll(b, []byte(s), []byte("***"))
	}
	return b
}

func (m *masker) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.buf) > 0 {
		m.w.Write(m.mask(m.buf))
		m.buf = nil
	}
	return m.f.Close()
}
