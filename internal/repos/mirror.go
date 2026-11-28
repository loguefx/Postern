package repos

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CheckRemote accepts https:// (and http://) git addresses only, so a
// mirror can't be pointed at files on the Postern machine itself.
func CheckRemote(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", errors.New("use an https:// address, like https://github.com/you/project.git")
	}
	if u.User != nil {
		return "", errors.New("put the username and token in their own boxes, not in the address")
	}
	return u.String(), nil
}

// authArgs sends credentials as a header, so they never land in git's config or logs.
func authArgs(m Mirror) []string {
	if m.Token == "" {
		return nil
	}
	user := m.Username
	if user == "" {
		user = "git"
	}
	cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + m.Token))
	return []string{"-c", "http.extraHeader=Authorization: Basic " + cred}
}

// scrub keeps a token out of error messages shown on the page.
func scrub(err error, m Mirror) string {
	msg := err.Error()
	if m.Token != "" {
		msg = strings.ReplaceAll(msg, m.Token, "***")
	}
	return msg
}

const mirrorRefs = "+refs/heads/*:refs/heads/*"
const mirrorTags = "+refs/tags/*:refs/tags/*"

// Import copies a repository from elsewhere. With keepSynced it becomes a
// read-only mirror that Postern updates on a schedule.
func (s *Store) Import(ctx context.Context, name, desc string, groups []int, src Mirror, keepSynced bool) error {
	if !ValidName(name) {
		return errors.New("invalid name")
	}
	if _, err := s.Get(ctx, name); err == nil {
		return ErrExists
	}
	b := make([]byte, 4)
	rand.Read(b)
	tmp := filepath.Join(s.Root, ".import-"+name+"-"+hex.EncodeToString(b))
	defer os.RemoveAll(tmp)
	args := append(authArgs(src), "clone", "--bare", "--quiet", src.URL, tmp)
	if _, _, err := s.exec(ctx, gitCmd{}, args...); err != nil {
		return errors.New(scrub(err, src))
	}
	if err := os.Rename(tmp, s.dir(name)); err != nil {
		return err
	}
	if _, err := s.git1(ctx, name, "config", "http.receivepack", "true"); err != nil {
		return err
	}
	// a bare clone keeps the source as "origin"; Postern passes the address itself instead
	s.git1(ctx, name, "remote", "remove", "origin")
	if err := s.SetMeta(ctx, name, desc, groups); err != nil {
		return err
	}
	if !keepSynced {
		return s.InstallHooks(name, nil)
	}
	src.LastSync, src.Interval = time.Now(), 60
	if err := s.UpdateMeta(name, func(m *Meta) error { m.PullMirror = &src; return nil }); err != nil {
		return err
	}
	return s.setMirrorFlag(name, src.URL)
}

// setMirrorFlag makes pushes to a pull mirror fail with a clear message.
func (s *Store) setMirrorFlag(name, from string) error {
	if err := s.InstallHooks(name, nil); err != nil {
		return err
	}
	p := filepath.Join(s.dir(name), "postern-mirror")
	if from == "" {
		os.Remove(p)
		return nil
	}
	return os.WriteFile(p, []byte(from+"\n"), 0o644)
}

// StopPullMirror turns a mirror into an ordinary repository.
func (s *Store) StopPullMirror(name string) error {
	if err := s.UpdateMeta(name, func(m *Meta) error { m.PullMirror = nil; return nil }); err != nil {
		return err
	}
	m, _ := s.ReadMeta(name)
	s.setMirrorFlag(name, "")
	return s.InstallHooks(name, m.Protections)
}

// SyncPull fetches every branch and tag from a pull mirror's source.
func (s *Store) SyncPull(ctx context.Context, name string) error {
	meta, err := s.ReadMeta(name)
	if err != nil || meta.PullMirror == nil {
		return errors.New("not a mirror")
	}
	src := *meta.PullMirror
	args := append(authArgs(src), "fetch", "--prune", "--quiet", src.URL, mirrorRefs, mirrorTags)
	_, _, ferr := s.exec(ctx, gitCmd{repo: name}, args...)
	s.UpdateMeta(name, func(m *Meta) error {
		if m.PullMirror != nil {
			m.PullMirror.LastSync, m.PullMirror.LastErr = time.Now(), ""
			if ferr != nil {
				m.PullMirror.LastErr = scrub(ferr, src)
			}
		}
		return nil
	})
	if ferr != nil {
		return errors.New(scrub(ferr, src))
	}
	return nil
}

// SyncPush sends every branch and tag to the push mirror (deleting ones removed here).
func (s *Store) SyncPush(ctx context.Context, name string) error {
	meta, err := s.ReadMeta(name)
	if err != nil || meta.PushMirror == nil {
		return errors.New("no push mirror")
	}
	dst := *meta.PushMirror
	args := append(authArgs(dst), "push", "--prune", "--quiet", dst.URL, mirrorRefs, mirrorTags)
	_, _, perr := s.exec(ctx, gitCmd{repo: name}, args...)
	s.UpdateMeta(name, func(m *Meta) error {
		if m.PushMirror != nil {
			m.PushMirror.LastSync, m.PushMirror.LastErr = time.Now(), ""
			if perr != nil {
				m.PushMirror.LastErr = scrub(perr, dst)
			}
		}
		return nil
	})
	if perr != nil {
		return errors.New(scrub(perr, dst))
	}
	return nil
}

// DuePullMirrors lists mirrors whose next sync is due.
func (s *Store) DuePullMirrors(ctx context.Context, now time.Time) []string {
	list, _ := s.List(ctx)
	var out []string
	for _, r := range list {
		m, err := s.ReadMeta(r.Name)
		if err != nil || m.PullMirror == nil {
			continue
		}
		every := time.Duration(m.PullMirror.Interval) * time.Minute
		if every <= 0 {
			every = time.Hour
		}
		if now.Sub(m.PullMirror.LastSync) >= every {
			out = append(out, r.Name)
		}
	}
	return out
}
