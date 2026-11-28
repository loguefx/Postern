// Package repos hosts git repositories: bare repos under data/repos, read and
// written with the git command-line tool. People clone and push over HTTP
// (see portal/githttp.go); the web UI browses files, history and diffs.
package repos

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EmptyTree is git's hash of a tree with nothing in it (SHA-1 repos).
const EmptyTree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

const zeroSHA = "0000000000000000000000000000000000000000"

var (
	ErrNoGit    = errors.New("git is not installed on this machine")
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("a repository with that name already exists")
)

type Store struct {
	Root string // absolute path holding <name>.git directories
	git  string

	metaMu sync.Mutex // guards every <name>.git/postern.json
}

// Open prepares the repository folder. A missing git binary is not an error:
// the Code pages explain it instead.
func Open(root string) (*Store, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o750); err != nil {
		return nil, err
	}
	s := &Store{Root: abs}
	if g, err := exec.LookPath("git"); err == nil {
		s.git = g
	}
	return s, nil
}

func (s *Store) Available() bool { return s.git != "" }
func (s *Store) Git() string     { return s.git }

// BaseEnv is what every git process gets: never prompt, and trust repos owned
// by another user (common with Docker volumes).
func BaseEnv() []string {
	return []string{
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=safe.directory", "GIT_CONFIG_VALUE_0=*",
	}
}

type Repo struct {
	Name        string
	Description string
	Groups      []int // LLDAP group ids that can view and push (admins always can)
	Updated     time.Time
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

func ValidName(n string) bool {
	return nameRe.MatchString(n) && !strings.HasSuffix(strings.ToLower(n), ".git") && !strings.Contains(n, "..")
}

func (s *Store) dir(name string) string { return filepath.Join(s.Root, name+".git") }

// ---- running git ----

// limitWriter keeps the first max bytes and quietly drops the rest.
type limitWriter struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room < len(p) {
		l.truncated = true
		if room > 0 {
			l.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return l.buf.Write(p)
}

type gitCmd struct {
	repo  string // repo name; "" = no GIT_DIR
	stdin io.Reader
	env   []string
	max   int // stdout limit; 0 = 32 MB
}

func (s *Store) exec(ctx context.Context, c gitCmd, args ...string) (out []byte, truncated bool, err error) {
	if s.git == "" {
		return nil, false, ErrNoGit
	}
	cmd := exec.CommandContext(ctx, s.git, append([]string{"-c", "core.quotePath=false"}, args...)...)
	cmd.Env = append(append(os.Environ(), BaseEnv()...), c.env...)
	cmd.Dir = s.Root
	if c.repo != "" {
		cmd.Env = append(cmd.Env, "GIT_DIR="+s.dir(c.repo))
	}
	cmd.Stdin = c.stdin
	max := c.max
	if max == 0 {
		max = 32 << 20
	}
	stdout := &limitWriter{max: max}
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		ge := &GitError{Cmd: args[0], Msg: msg, Code: -1}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			ge.Code = ee.ExitCode()
		}
		return stdout.buf.Bytes(), stdout.truncated, ge
	}
	return stdout.buf.Bytes(), stdout.truncated, nil
}

func (s *Store) git1(ctx context.Context, repo string, args ...string) (string, error) {
	out, _, err := s.exec(ctx, gitCmd{repo: repo}, args...)
	return strings.TrimSpace(string(out)), err
}

// GitError is a git command that failed, with its exit code.
type GitError struct {
	Cmd, Msg string
	Code     int
}

func (e *GitError) Error() string { return "git " + e.Cmd + ": " + e.Msg }

// ---- repositories ----

func (s *Store) List(ctx context.Context) ([]Repo, error) {
	ents, err := os.ReadDir(s.Root)
	if err != nil {
		return nil, err
	}
	var out []Repo
	for _, e := range ents {
		name, ok := strings.CutSuffix(e.Name(), ".git")
		if !e.IsDir() || !ok || !ValidName(name) {
			continue
		}
		if r, err := s.Get(ctx, name); err == nil {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

func (s *Store) Get(ctx context.Context, name string) (Repo, error) {
	if !ValidName(name) {
		return Repo{}, ErrNotFound
	}
	st, err := os.Stat(filepath.Join(s.dir(name), "HEAD"))
	if err != nil {
		return Repo{}, ErrNotFound
	}
	r := Repo{Name: name, Updated: st.ModTime()}
	if b, err := os.ReadFile(filepath.Join(s.dir(name), "description")); err == nil {
		if d := strings.TrimSpace(string(b)); !strings.HasPrefix(d, "Unnamed repository") {
			r.Description = d
		}
	}
	if !s.Available() {
		return r, nil
	}
	if g, _ := s.git1(ctx, name, "config", "--get", "postern.groups"); g != "" {
		for _, f := range strings.Split(g, ",") {
			if n, err := strconv.Atoi(strings.TrimSpace(f)); err == nil {
				r.Groups = append(r.Groups, n)
			}
		}
	}
	if t, _ := s.git1(ctx, name, "for-each-ref", "--sort=-committerdate", "--count=1", "--format=%(committerdate:unix)", "refs/heads"); t != "" {
		if n, err := strconv.ParseInt(t, 10, 64); err == nil {
			r.Updated = time.Unix(n, 0)
		}
	}
	return r, nil
}

func (s *Store) Create(ctx context.Context, name, desc string, groups []int) error {
	if !ValidName(name) {
		return fmt.Errorf("invalid name")
	}
	for _, e := range mustReadDir(s.Root) {
		if strings.EqualFold(e, name+".git") {
			return ErrExists
		}
	}
	if _, _, err := s.exec(ctx, gitCmd{}, "init", "--bare", "--initial-branch=main", s.dir(name)); err != nil {
		return err
	}
	if _, err := s.git1(ctx, name, "config", "http.receivepack", "true"); err != nil {
		return err
	}
	if err := s.InstallHooks(name, nil); err != nil {
		return err
	}
	return s.SetMeta(ctx, name, desc, groups)
}

func mustReadDir(dir string) []string {
	ents, _ := os.ReadDir(dir)
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func (s *Store) SetMeta(ctx context.Context, name, desc string, groups []int) error {
	if err := os.WriteFile(filepath.Join(s.dir(name), "description"), []byte(desc+"\n"), 0o644); err != nil {
		return err
	}
	var ids []string
	for _, g := range groups {
		ids = append(ids, strconv.Itoa(g))
	}
	_, err := s.git1(ctx, name, "config", "postern.groups", strings.Join(ids, ","))
	return err
}

func (s *Store) Delete(name string) error {
	if !ValidName(name) {
		return ErrNotFound
	}
	return os.RemoveAll(s.dir(name))
}

// ---- refs ----

var refRe = regexp.MustCompile(`^[A-Za-z0-9._/@+-]{1,200}$`)

// ValidRef rejects anything git could read as an option or a range.
func ValidRef(ref string) bool {
	return refRe.MatchString(ref) && !strings.HasPrefix(ref, "-") && !strings.Contains(ref, "..")
}

// Branches lists branch names, the default branch first.
func (s *Store) Branches(ctx context.Context, name string) ([]string, error) {
	out, err := s.git1(ctx, name, "for-each-ref", "--format=%(refname:short)", "refs/heads")
	if err != nil || out == "" {
		return nil, err
	}
	bs := strings.Split(out, "\n")
	head, _ := s.git1(ctx, name, "symbolic-ref", "--short", "HEAD")
	sort.SliceStable(bs, func(i, j int) bool {
		if (bs[i] == head) != (bs[j] == head) {
			return bs[i] == head
		}
		return bs[i] < bs[j]
	})
	return bs, nil
}

// DefaultBranch is HEAD's branch if it exists, else the first branch, else "main".
func (s *Store) DefaultBranch(ctx context.Context, name string) string {
	bs, _ := s.Branches(ctx, name)
	head, _ := s.git1(ctx, name, "symbolic-ref", "--short", "HEAD")
	for _, b := range bs {
		if b == head {
			return b
		}
	}
	if len(bs) > 0 {
		return bs[0]
	}
	if head != "" {
		return head
	}
	return "main"
}

// Resolve turns a branch, tag or hash into a commit hash.
func (s *Store) Resolve(ctx context.Context, name, ref string) (string, error) {
	if !ValidRef(ref) {
		return "", ErrNotFound
	}
	sha, err := s.git1(ctx, name, "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	if err != nil || sha == "" {
		return "", ErrNotFound
	}
	return sha, nil
}

// BranchExists reports whether refs/heads/<b> exists, and its hash.
func (s *Store) BranchExists(ctx context.Context, name, b string) (string, bool) {
	sha, err := s.git1(ctx, name, "rev-parse", "--verify", "--quiet", "--end-of-options", "refs/heads/"+b)
	return sha, err == nil && sha != ""
}

// ---- trees and files ----

type Entry struct {
	Name, Path string
	Type       string // "tree", "blob" or "commit" (submodule)
	Mode       string
	Size       int64
}

func (e Entry) IsDir() bool { return e.Type == "tree" }

// CleanPath normalizes a repo path; ok is false for anything escaping the repo.
func CleanPath(p string) (string, bool) {
	p = strings.Trim(strings.ReplaceAll(p, "\\", "/"), "/")
	if p == "" {
		return "", true
	}
	c := path.Clean(p)
	if c == "." || c == ".." || strings.HasPrefix(c, "../") {
		return "", false
	}
	for _, seg := range strings.Split(c, "/") {
		if strings.EqualFold(seg, ".git") || strings.ContainsAny(seg, "\x00\n\r") {
			return "", false
		}
	}
	return c, true
}

// Type says what is at path in a commit: "tree", "blob", or "" if nothing.
func (s *Store) Type(ctx context.Context, name, sha, p string) string {
	if p == "" {
		return "tree"
	}
	t, err := s.git1(ctx, name, "cat-file", "-t", sha+":"+p)
	if err != nil {
		return ""
	}
	return t
}

func (s *Store) Entries(ctx context.Context, name, sha, dir string) ([]Entry, error) {
	args := []string{"ls-tree", "-z", "--long", sha}
	if dir != "" {
		args = append(args, "--", dir+"/")
	}
	out, _, err := s.exec(ctx, gitCmd{repo: name}, args...)
	if err != nil {
		return nil, err
	}
	var es []Entry
	for _, rec := range strings.Split(string(out), "\x00") {
		meta, p, ok := strings.Cut(rec, "\t")
		if !ok {
			continue
		}
		f := strings.Fields(meta)
		if len(f) < 4 {
			continue
		}
		size, _ := strconv.ParseInt(f[3], 10, 64)
		es = append(es, Entry{Name: path.Base(p), Path: p, Type: f[1], Mode: f[0], Size: size})
	}
	sort.SliceStable(es, func(i, j int) bool {
		if es[i].IsDir() != es[j].IsDir() {
			return es[i].IsDir()
		}
		return strings.ToLower(es[i].Name) < strings.ToLower(es[j].Name)
	})
	return es, nil
}

// Blob reads a file. If it is larger than max, data is nil and size says how big.
func (s *Store) Blob(ctx context.Context, name, sha, p string, max int64) (data []byte, size int64, err error) {
	sz, err := s.git1(ctx, name, "cat-file", "-s", sha+":"+p)
	if err != nil {
		return nil, 0, ErrNotFound
	}
	size, _ = strconv.ParseInt(sz, 10, 64)
	if max > 0 && size > max {
		return nil, size, nil
	}
	out, _, err := s.exec(ctx, gitCmd{repo: name, max: int(size) + 1}, "cat-file", "blob", sha+":"+p)
	return out, size, err
}

// FileMode is the mode of path in a commit ("100644", "100755", ...), or "".
func (s *Store) FileMode(ctx context.Context, name, sha, p string) string {
	out, _ := s.git1(ctx, name, "ls-tree", sha, "--", p)
	if f := strings.Fields(out); len(f) > 0 {
		return f[0]
	}
	return ""
}

// IsBinary uses git's own rule: a NUL byte in the first 8000 bytes.
func IsBinary(b []byte) bool {
	if len(b) > 8000 {
		b = b[:8000]
	}
	return bytes.IndexByte(b, 0) >= 0
}

// ---- history ----

type Commit struct {
	Hash, Short   string
	Parents       []string
	Author, Email string
	When          time.Time
	Committer     string
	CommitWhen    time.Time
	Subject, Body string
}

const logFormat = "%H%x1f%P%x1f%an%x1f%ae%x1f%at%x1f%cn%x1f%ct%x1f%s%x1f%b%x1e"

func parseCommits(out []byte) []Commit {
	var cs []Commit
	for _, rec := range strings.Split(string(out), "\x1e") {
		rec = strings.TrimLeft(rec, "\n")
		f := strings.Split(rec, "\x1f")
		if len(f) < 9 {
			continue
		}
		at, _ := strconv.ParseInt(f[4], 10, 64)
		ct, _ := strconv.ParseInt(f[6], 10, 64)
		c := Commit{Hash: f[0], Author: f[2], Email: f[3], When: time.Unix(at, 0), Committer: f[5],
			CommitWhen: time.Unix(ct, 0), Subject: f[7], Body: strings.TrimSpace(f[8])}
		if len(c.Hash) >= 8 {
			c.Short = c.Hash[:8]
		}
		if f[1] != "" {
			c.Parents = strings.Fields(f[1])
		}
		cs = append(cs, c)
	}
	return cs
}

// Log lists commits reachable from sha, newest first, optionally only those touching p.
func (s *Store) Log(ctx context.Context, name, sha, p string, skip, n int) ([]Commit, error) {
	args := []string{"log", "--format=" + logFormat, "--skip=" + strconv.Itoa(skip), "-n", strconv.Itoa(n), sha}
	if p != "" {
		args = append(args, "--", p)
	}
	out, _, err := s.exec(ctx, gitCmd{repo: name}, args...)
	if err != nil {
		return nil, err
	}
	return parseCommits(out), nil
}

func (s *Store) Commit(ctx context.Context, name, sha string) (Commit, error) {
	out, _, err := s.exec(ctx, gitCmd{repo: name}, "show", "-s", "--format="+logFormat, sha)
	if err != nil {
		return Commit{}, ErrNotFound
	}
	cs := parseCommits(out)
	if len(cs) == 0 {
		return Commit{}, ErrNotFound
	}
	return cs[0], nil
}

// CommitCount counts commits reachable from sha.
func (s *Store) CommitCount(ctx context.Context, name, sha string) int {
	out, _ := s.git1(ctx, name, "rev-list", "--count", sha)
	n, _ := strconv.Atoi(out)
	return n
}

// MergeBase is where head branched off base (or base itself if unrelated).
func (s *Store) MergeBase(ctx context.Context, name, base, head string) string {
	if mb, err := s.git1(ctx, name, "merge-base", base, head); err == nil && mb != "" {
		return mb
	}
	return base
}
