package portal

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"postern/internal/notify"
	"postern/internal/repos"
	"postern/internal/store"
)

func (s *Server) notifyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/settings", s.admin(s.settingsPage))
	mux.HandleFunc("POST /admin/settings/notifications", s.admin(s.notifySave))
	mux.HandleFunc("POST /admin/settings/notifications/test", s.admin(s.notifyTest))
	mux.HandleFunc("POST /account/email", s.signedIn(s.accountEmail))
}

// rememberBase keeps the address people use for Postern, for links in notifications.
func (s *Server) rememberBase(r *http.Request) {
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	s.publicBase.Store(scheme + "://" + r.Host)
}

func (s *Server) link(path string) string {
	if b, ok := s.publicBase.Load().(string); ok {
		return b + path
	}
	return path
}

// notify sends in the background; failures are logged, never shown to whoever triggered it.
func (s *Server) notify(m notify.Message) {
	st := s.Store.View().Notify
	if !st.Enabled(m.Kind) || (!st.HasNtfy() && !st.HasEmail()) {
		return
	}
	var to []string
	for _, addr := range m.To {
		if addr != "" {
			to = append(to, addr)
		}
	}
	m.To = to
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := notify.Send(ctx, st, m); err != nil {
			log.Printf("notify: %v", err)
		}
	}()
}

// emailsFor looks up the people who should get an email, skipping whoever acted.
func (s *Server) emailsFor(ids []string, except string) []string {
	off := s.Store.View().Notify.EmailOff
	seen := map[string]bool{except: true}
	var out []string
	for _, id := range ids {
		if seen[id] || off[id] {
			continue
		}
		seen[id] = true
		if u := s.loadUser(context.Background(), id); u != nil && u.Email != "" {
			out = append(out, u.Email)
		}
	}
	return out
}

// notifyIssue tells the people taking part in an issue or pull request.
func (s *Server) notifyIssue(rc *repoCtx, is *repos.Issue, actor *user, kind, title, body string) {
	ids := []string{is.Author}
	for _, e := range is.Events {
		ids = append(ids, e.Author)
	}
	tags := map[string]string{"pr_opened": "arrow_right", "pr_merged": "tada", "review": "eyes", "comment": "speech_balloon", "issue_opened": "memo"}[kind]
	s.notify(notify.Message{Kind: kind, Title: rc.Repo.Name + ": " + title, Body: trimBody(body), Tags: tags,
		URL: s.link(issueURL(rc.Repo.Name, is)), To: s.emailsFor(ids, actor.ID)})
}

func trimBody(b string) string {
	if len(b) > 600 {
		b = b[:600] + "…"
	}
	return b
}

// runFinished is called by the Actions runner when a run ends.
func (s *Server) RunFinished(repo string, run *repos.Run) {
	if run.Status != "failure" {
		return
	}
	s.notify(notify.Message{Kind: "run_failed", Tags: "x",
		Title: fmt.Sprintf("%s: %s failed", repo, run.Name),
		Body:  fmt.Sprintf("%s on %s (%s) by %s", run.Title, run.Ref, shortSHA(run.SHA), run.Actor),
		URL:   s.link(fmt.Sprintf("/code/%s/actions/runs/%d", repo, run.ID)), To: s.emailsFor([]string{run.Actor}, "")})
}

func shortSHA(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

// ---- settings page ----

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	s.render(w, r, u, http.StatusOK, "settings.html", map[string]any{"N": st.Notify, "Kinds": notify.Kinds})
}

func (s *Server) notifySave(w http.ResponseWriter, r *http.Request, u *user) {
	back := "/admin/settings"
	port, _ := strconv.Atoi(r.FormValue("smtp_port"))
	ntfy := strings.TrimSpace(r.FormValue("ntfy_url"))
	if ntfy != "" && !strings.HasPrefix(ntfy, "https://") && !strings.HasPrefix(ntfy, "http://") {
		fail(w, r, back, "The ntfy address should look like https://ntfy.sh/your-topic.")
		return
	}
	err := s.Store.Update(func(st *store.State) error {
		n := &st.Notify
		n.NtfyURL = ntfy
		if t := r.FormValue("ntfy_token"); t != "" {
			n.NtfyToken = t
		}
		if r.FormValue("ntfy_token_clear") == "1" {
			n.NtfyToken = ""
		}
		n.SMTPHost = strings.TrimSpace(r.FormValue("smtp_host"))
		n.SMTPPort = port
		n.SMTPUser = strings.TrimSpace(r.FormValue("smtp_user"))
		if p := r.FormValue("smtp_pass"); p != "" {
			n.SMTPPass = p
		}
		n.From = strings.TrimSpace(r.FormValue("from"))
		r.ParseForm()
		on := map[string]bool{}
		for _, k := range r.Form["on"] {
			on[k] = true
		}
		n.Off = map[string]bool{}
		for _, k := range notify.Kinds {
			if !on[k.ID] {
				n.Off[k.ID] = true
			}
		}
		return nil
	})
	if err != nil {
		fail(w, r, back, "Couldn't save: "+err.Error())
		return
	}
	done(w, r, back, "Saved.")
}

func (s *Server) notifyTest(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View().Notify
	if !st.HasNtfy() && !st.HasEmail() {
		fail(w, r, "/admin/settings", "Set up ntfy or email first.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var to []string
	if u.Email != "" {
		to = []string{u.Email}
	}
	err := notify.Send(ctx, st, notify.Message{Kind: "test", Title: "Postern test notification", Tags: "wave",
		Body: "If you can read this, Postern can reach you. 👋", URL: s.link("/admin/settings"), To: to})
	if err != nil {
		fail(w, r, "/admin/settings", "That didn't work: "+err.Error())
		return
	}
	where := []string{}
	if st.HasNtfy() {
		where = append(where, "ntfy")
	}
	if st.HasEmail() && len(to) > 0 {
		where = append(where, "email to "+u.Email)
	}
	done(w, r, "/admin/settings", "Sent a test to "+strings.Join(where, " and ")+".")
}

func (s *Server) accountEmail(w http.ResponseWriter, r *http.Request, u *user) {
	off := r.FormValue("email") != "1"
	s.Store.Update(func(st *store.State) error {
		if st.Notify.EmailOff == nil {
			st.Notify.EmailOff = map[string]bool{}
		}
		if off {
			st.Notify.EmailOff[u.ID] = true
		} else {
			delete(st.Notify.EmailOff, u.ID)
		}
		return nil
	})
	done(w, r, "/account", map[bool]string{true: "You won't get emails from Postern.", false: "You'll get emails about your issues, pull requests and workflows."}[off])
}
