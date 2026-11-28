package portal

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net/http"
	"net/http/cgi"
	"strings"
	"time"

	"postern/internal/keys"
	"postern/internal/repos"
)

// gitHTTP serves clone, fetch and push over HTTP ("smart HTTP") by handing the
// request to git's own http-backend. People sign in with their Postern
// username and password; only groups allowed on the repo get in.
//
//	git clone http://<postern>/git/<name>.git
func (s *Server) gitHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.Repos.Available() {
		http.Error(w, "git is not installed on the Postern server", http.StatusServiceUnavailable)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/git/")
	seg, sub, _ := strings.Cut(rest, "/")
	name := strings.TrimSuffix(seg, ".git")
	sub = "/" + sub
	service := r.URL.Query().Get("service")
	var push bool
	switch {
	case r.Method == http.MethodGet && sub == "/info/refs" && service == "git-upload-pack":
	case r.Method == http.MethodGet && sub == "/info/refs" && service == "git-receive-pack":
		push = true
	case r.Method == http.MethodPost && sub == "/git-upload-pack":
	case r.Method == http.MethodPost && sub == "/git-receive-pack":
		push = true
	case r.Method == http.MethodGet && (sub == "/" || sub == "/HEAD"):
		// someone opened the clone URL in a browser
		http.Redirect(w, r, "/code/"+name, http.StatusFound)
		return
	default:
		http.Error(w, "Postern only speaks git's smart HTTP protocol. Update git if you see this.", http.StatusNotFound)
		return
	}

	u := s.gitUser(r)
	if u == nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="Postern", charset="UTF-8"`)
		http.Error(w, "Sign in with your Postern username and password.", http.StatusUnauthorized)
		return
	}
	repo, err := s.Repos.Get(r.Context(), name)
	if err != nil || !canUseRepo(u, repo) {
		// Same answer whether it doesn't exist or you can't see it.
		http.Error(w, "Repository not found.", http.StatusNotFound)
		return
	}
	if push && u.ReadOnly {
		http.Error(w, "This access token can only read. Make one that can push on your Postern Account page.", http.StatusForbidden)
		return
	}
	if push {
		log.Printf("git: %s pushing to %s from %s", u.ID, name, clientIP(r))
	}
	s.Identities.Seen(clientIP(r), u.ID)

	// http-backend wants the real repo directory name (<name>.git).
	r2 := r.Clone(r.Context())
	r2.URL.Path = "/git/" + name + ".git" + sub
	email := u.Email
	if email == "" {
		email = u.ID + "@postern"
	}
	h := &cgi.Handler{
		Path: s.Repos.Git(),
		Args: []string{"http-backend"},
		Root: "/git",
		Dir:  s.Repos.Root,
		Env: append(repos.BaseEnv(),
			"GIT_PROJECT_ROOT="+s.Repos.Root,
			"GIT_HTTP_EXPORT_ALL=1",
			"REMOTE_USER="+u.ID,
			// shown in the reflog for pushes
			"GIT_COMMITTER_NAME="+u.Name, "GIT_COMMITTER_EMAIL="+email,
		),
		InheritEnv: []string{"HOME", "TMP", "TEMP", "TMPDIR", "SYSTEMROOT", "PATH"},
	}
	var before map[string]string
	if push && r.Method == http.MethodPost {
		before = s.Repos.Heads(r.Context(), name)
	}
	h.ServeHTTP(w, r2)
	if before != nil {
		// Start workflows and update pull requests for the branches that moved.
		s.afterPush(name, repos.Changed(before, s.Repos.Heads(r.Context(), name)), u)
	}
}

// gitUser checks HTTP Basic credentials against the directory. A git clone
// makes several requests, so a correct password is remembered for a minute.
func (s *Server) gitUser(r *http.Request) *user {
	uid, pass, ok := r.BasicAuth()
	uid = strings.ToLower(strings.TrimSpace(uid))
	if !ok || pass == "" || !strings.HasPrefix(pass, keys.TokenPrefix) && (!validUID(uid) || isService(uid)) {
		return nil
	}
	if owner, write, ok := s.Keys.CheckToken(pass); ok {
		u := s.loadUser(r.Context(), owner)
		if u != nil {
			u.ReadOnly = !write
		}
		return u
	}
	if s.Store.View().Code.TokensOnly {
		log.Printf("git: %q tried a password from %s, but only tokens are allowed", uid, clientIP(r))
		return nil
	}
	sum := sha256.Sum256([]byte(uid + "\x00" + pass))
	key := hex.EncodeToString(sum[:])
	if exp, ok := s.gitAuth.Load(key); !ok || time.Now().After(exp.(time.Time)) {
		if _, locked := s.locks.locked(uid, clientIP(r), time.Now()); locked {
			return nil
		}
		if err := s.Pw.CheckPassword(s.userDN(uid), pass); err != nil {
			log.Printf("git: sign-in failed for %q from %s", uid, clientIP(r))
			s.signInFailed(uid, clientIP(r), "git over HTTPS")
			time.Sleep(400 * time.Millisecond)
			return nil
		}
		s.locks.succeed(uid)
		s.gitAuth.Store(key, time.Now().Add(time.Minute))
	}
	return s.loadUser(r.Context(), uid)
}
