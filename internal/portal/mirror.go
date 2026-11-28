package portal

import (
	"context"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"postern/internal/repos"
)

// importJob is an import running in the background.
type importJob struct {
	Name, URL string
	Started   time.Time
	Err       string
}

type imports struct {
	mu   sync.Mutex
	jobs map[string]*importJob
}

func (im *imports) list() []importJob {
	im.mu.Lock()
	defer im.mu.Unlock()
	var out []importJob
	for _, j := range im.jobs {
		out = append(out, *j)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started.After(out[j].Started) })
	return out
}

func (s *Server) mirrorRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /code/import/dismiss", s.admin(s.importDismiss))
	mux.HandleFunc("POST /code/{repo}/settings/mirror/push", s.admin(s.withRepo(s.pushMirrorSave)))
	mux.HandleFunc("POST /code/{repo}/settings/mirror/push/now", s.admin(s.withRepo(s.pushMirrorNow)))
	mux.HandleFunc("POST /code/{repo}/settings/mirror/push/delete", s.admin(s.withRepo(s.pushMirrorDelete)))
	mux.HandleFunc("POST /code/{repo}/settings/mirror/pull/now", s.admin(s.withRepo(s.pullMirrorNow)))
	mux.HandleFunc("POST /code/{repo}/settings/mirror/pull/stop", s.admin(s.withRepo(s.pullMirrorStop)))
}

// startImport copies a repository from elsewhere in the background.
func (s *Server) startImport(name, desc string, groups []int, src repos.Mirror, keep bool) {
	s.imp.mu.Lock()
	if s.imp.jobs == nil {
		s.imp.jobs = map[string]*importJob{}
	}
	job := &importJob{Name: name, URL: src.URL, Started: time.Now()}
	s.imp.jobs[name] = job
	s.imp.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		err := s.Repos.Import(ctx, name, desc, groups, src, keep)
		s.imp.mu.Lock()
		defer s.imp.mu.Unlock()
		if err != nil {
			job.Err = err.Error()
			log.Printf("repos: import %s: %v", name, job.Err)
			return
		}
		delete(s.imp.jobs, name)
		log.Printf("repos: imported %s from %s", name, src.URL)
	}()
}

func (s *Server) importDismiss(w http.ResponseWriter, r *http.Request, u *user) {
	s.imp.mu.Lock()
	if j := s.imp.jobs[r.FormValue("name")]; j != nil && j.Err != "" {
		delete(s.imp.jobs, j.Name)
	}
	s.imp.mu.Unlock()
	http.Redirect(w, r, "/code", http.StatusSeeOther)
}

// importing reports whether a repository is still being copied in.
func (s *Server) importing(name string) bool {
	s.imp.mu.Lock()
	defer s.imp.mu.Unlock()
	j := s.imp.jobs[name]
	return j != nil && j.Err == ""
}

// RunMirrors keeps pull mirrors up to date.
func (s *Server) RunMirrors(ctx context.Context) {
	for {
		for _, name := range s.Repos.DuePullMirrors(ctx, time.Now()) {
			c, cancel := context.WithTimeout(ctx, 15*time.Minute)
			if err := s.Repos.SyncPull(c, name); err != nil {
				log.Printf("mirror: %s: %v", name, err)
			}
			cancel()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Minute):
		}
	}
}

// pushMirror sends the latest branches to the push mirror, if there is one.
func (s *Server) pushMirror(repo string) {
	m, err := s.Repos.ReadMeta(repo)
	if err != nil || m.PushMirror == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		if err := s.Repos.SyncPush(ctx, repo); err != nil {
			log.Printf("mirror: push %s: %v", repo, err)
		}
	}()
}

func (s *Server) pushMirrorSave(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	back := "/code/" + rc.Repo.Name + "/settings#mirror"
	addr, err := repos.CheckRemote(r.FormValue("url"))
	if err != nil {
		fail(w, r, back, err.Error()+".")
		return
	}
	s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
		old := m.PushMirror
		m.PushMirror = &repos.Mirror{URL: addr, Username: strings.TrimSpace(r.FormValue("username")), Token: r.FormValue("token")}
		if m.PushMirror.Token == "" && old != nil && old.URL == addr {
			m.PushMirror.Token = old.Token // keep the saved token
		}
		return nil
	})
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := s.Repos.SyncPush(ctx, rc.Repo.Name); err != nil {
		fail(w, r, back, "Saved, but the first push failed: "+err.Error())
		return
	}
	done(w, r, back, "Every branch and tag now goes to "+addr+" after each change.")
}

func (s *Server) pushMirrorNow(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	back := "/code/" + rc.Repo.Name + "/settings#mirror"
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := s.Repos.SyncPush(ctx, rc.Repo.Name); err != nil {
		fail(w, r, back, "Push failed: "+err.Error())
		return
	}
	done(w, r, back, "Pushed.")
}

func (s *Server) pushMirrorDelete(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error { m.PushMirror = nil; return nil })
	done(w, r, "/code/"+rc.Repo.Name+"/settings#mirror", "Stopped pushing to the mirror.")
}

func (s *Server) pullMirrorNow(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	back := "/code/" + rc.Repo.Name + "/settings#mirror"
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	if err := s.Repos.SyncPull(ctx, rc.Repo.Name); err != nil {
		fail(w, r, back, "Update failed: "+err.Error())
		return
	}
	done(w, r, back, "Up to date with "+rc.Meta.PullMirror.URL+".")
}

func (s *Server) pullMirrorStop(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	if err := s.Repos.StopPullMirror(rc.Repo.Name); err != nil {
		fail(w, r, "/code/"+rc.Repo.Name+"/settings#mirror", "Couldn't: "+err.Error())
		return
	}
	done(w, r, "/code/"+rc.Repo.Name+"/settings#mirror", rc.Repo.Name+" is no longer a mirror. You can push to it now.")
}
