package portal

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"postern/internal/repos"
	"postern/internal/store"
)

func (s *Server) accountRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /account", s.signedIn(s.accountPage))
	mux.HandleFunc("POST /account/tokens", s.signedIn(s.tokenCreate))
	mux.HandleFunc("POST /account/tokens/{id}/revoke", s.signedIn(s.tokenRevoke))
	mux.HandleFunc("POST /account/ssh", s.signedIn(s.sshKeyAdd))
	mux.HandleFunc("POST /account/ssh/{id}/delete", s.signedIn(s.sshKeyDelete))
	mux.HandleFunc("POST /code/settings", s.admin(s.codeSettings))
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, u *user) {
	s.renderAccount(w, r, u, http.StatusOK, nil)
}

func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, u *user, status int, extra map[string]any) {
	data := map[string]any{
		"Tokens": s.Keys.Tokens(u.ID), "SSHKeys": s.Keys.SSHKeys(u.ID),
		"TokensOnly": s.Store.View().Code.TokensOnly, "Host": requestHost(r), "EmailOff": s.Store.View().Notify.EmailOff[u.ID],
	}
	if s.SSH != nil {
		if addr, problem := s.SSH.Status(); problem == "" && addr != "" {
			data["SSHPort"] = portOf(addr)
			data["HostKey"] = s.SSH.HostFingerprint()
		}
	}
	for k, v := range extra {
		data[k] = v
	}
	s.render(w, r, u, status, "account.html", data)
}

func requestHost(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		return h
	}
	return r.Host
}

func portOf(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

func (s *Server) tokenCreate(w http.ResponseWriter, r *http.Request, u *user) {
	var exp time.Time
	if d, _ := strconv.Atoi(r.FormValue("days")); d > 0 {
		exp = time.Now().AddDate(0, 0, d)
	}
	plain, t, err := s.Keys.NewToken(u.ID, r.FormValue("name"), r.FormValue("access") != "read", exp)
	if err != nil {
		s.renderAccount(w, r, u, http.StatusBadRequest, map[string]any{"Error": err.Error()})
		return
	}
	// Shown once, on this page only (not in a redirect or cookie).
	w.Header().Set("Cache-Control", "no-store")
	s.renderAccount(w, r, u, http.StatusOK, map[string]any{"NewToken": plain, "NewTokenName": t.Name})
}

func (s *Server) tokenRevoke(w http.ResponseWriter, r *http.Request, u *user) {
	if err := s.Keys.RevokeToken(u.ID, r.PathValue("id")); err != nil {
		fail(w, r, "/account", "That token was already removed.")
		return
	}
	done(w, r, "/account", "Token revoked. Anything still using it can no longer reach your repositories.")
}

func (s *Server) sshKeyAdd(w http.ResponseWriter, r *http.Request, u *user) {
	k, err := s.Keys.AddSSHKey(u.ID, r.FormValue("name"), r.FormValue("key"))
	if err != nil {
		fail(w, r, "/account#ssh", err.Error()+".")
		return
	}
	done(w, r, "/account#ssh", "Added "+k.Name+" ("+k.Fingerprint+").")
}

func (s *Server) sshKeyDelete(w http.ResponseWriter, r *http.Request, u *user) {
	if err := s.Keys.RemoveSSHKey(u.ID, r.PathValue("id")); err != nil {
		fail(w, r, "/account#ssh", "That key was already removed.")
		return
	}
	done(w, r, "/account#ssh", "Removed the SSH key.")
}

func (s *Server) codeSettings(w http.ResponseWriter, r *http.Request, u *user) {
	only := r.FormValue("tokens_only") == "1"
	s.Store.Update(func(st *store.State) error { st.Code.TokensOnly = only; return nil })
	if only {
		done(w, r, "/code", "Git now only accepts access tokens and SSH keys, not passwords.")
		return
	}
	done(w, r, "/code", "Git accepts passwords again, as well as tokens and SSH keys.")
}

// sshAuthorize decides SSH access, the same way as HTTP.
func (s *Server) SSHAuthorize(uid, repo string, write bool) (bool, string) {
	u := s.loadUser(context.Background(), uid)
	if u == nil {
		return false, "Your Postern account no longer exists."
	}
	rp, err := s.Repos.Get(context.Background(), repo)
	if err != nil || !canUseRepo(u, rp) {
		return false, "Repository not found (or it isn't shared with any of your groups)."
	}
	return true, ""
}

// sshAfterPush runs workflows and updates pull requests after an SSH push.
func (s *Server) SSHAfterPush(repo, uid string, changes []repos.RefChange) {
	if u := s.loadUser(context.Background(), uid); u != nil {
		s.afterPush(repo, changes, u)
	}
}

// sshURL is the SSH clone address, or "" when SSH isn't running.
func (s *Server) sshURL(r *http.Request, name string) string {
	if s.SSH == nil {
		return ""
	}
	addr, problem := s.SSH.Status()
	if problem != "" || addr == "" {
		return ""
	}
	host := requestHost(r)
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return "ssh://git@" + host + ":" + portOf(addr) + "/" + name + ".git"
}
