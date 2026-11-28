package repos

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Tag struct {
	Name      string
	Commit    string // the commit it points at
	When      time.Time
	Subject   string // tag message (annotated) or commit subject
	Annotated bool
}

// Tags lists tags, newest first.
func (s *Store) Tags(ctx context.Context, name string) ([]Tag, error) {
	out, _, err := s.exec(ctx, gitCmd{repo: name}, "for-each-ref", "--sort=-creatordate",
		"--format=%(refname:short)%1f%(objecttype)%1f%(*objectname)%1f%(objectname)%1f%(creatordate:unix)%1f%(contents:subject)%1e", "refs/tags")
	if err != nil {
		return nil, err
	}
	var tags []Tag
	for _, rec := range strings.Split(string(out), "\x1e") {
		f := strings.Split(strings.TrimLeft(rec, "\n"), "\x1f")
		if len(f) < 6 || f[0] == "" {
			continue
		}
		t := Tag{Name: f[0], Commit: f[3], Annotated: f[1] == "tag", Subject: f[5]}
		if t.Annotated {
			t.Commit = f[2]
		}
		if n, err := strconv.ParseInt(f[4], 10, 64); err == nil {
			t.When = time.Unix(n, 0)
		}
		tags = append(tags, t)
	}
	return tags, nil
}

// ValidTag asks git whether name is a legal tag name.
func (s *Store) ValidTag(ctx context.Context, name string) bool {
	if !ValidRef(name) {
		return false
	}
	_, err := s.git1(ctx, "", "check-ref-format", "refs/tags/"+name)
	return err == nil
}

// CreateTag makes an annotated tag at a commit (lightweight if message is empty).
func (s *Store) CreateTag(ctx context.Context, name, tag, commit, message string, a Author) error {
	if !s.ValidTag(ctx, tag) {
		return errors.New(tag + " isn't a valid tag name (try something like v1.0.0)")
	}
	if _, err := s.git1(ctx, name, "rev-parse", "--verify", "--quiet", "refs/tags/"+tag); err == nil {
		return errors.New("there's already a tag called " + tag)
	}
	if strings.TrimSpace(message) == "" {
		_, err := s.git1(ctx, name, "update-ref", "refs/tags/"+tag, commit, zeroSHA)
		return err
	}
	env := []string{"GIT_COMMITTER_NAME=" + a.Name, "GIT_COMMITTER_EMAIL=" + a.Email}
	_, _, err := s.exec(ctx, gitCmd{repo: name, env: env, stdin: strings.NewReader(message)}, "tag", "-a", "-F", "-", "--", tag, commit)
	return err
}

func (s *Store) DeleteTag(ctx context.Context, name, tag string) error {
	if !ValidRef(tag) {
		return ErrNotFound
	}
	_, err := s.git1(ctx, name, "update-ref", "-d", "refs/tags/"+tag)
	return err
}

// Archive streams a .zip or .tar.gz of the files at a commit.
func (s *Store) Archive(ctx context.Context, name, commit, format, prefix string, w io.Writer) error {
	if format != "zip" && format != "tar.gz" {
		return errors.New("unknown format")
	}
	cmd := exec.CommandContext(ctx, s.git, "archive", "--format="+format, "--prefix="+prefix+"/", commit)
	cmd.Env = append(append(os.Environ(), BaseEnv()...), "GIT_DIR="+s.dir(name))
	cmd.Stdout = w
	return cmd.Run()
}

// ---- release files ----

func (s *Store) assetDir(name string, release int) string {
	return filepath.Join(s.dir(name), "postern-assets", strconv.Itoa(release))
}

// SaveAsset stores an uploaded release file; it returns the size written.
func (s *Store) SaveAsset(name string, release int, file string, r io.Reader, max int64) (int64, error) {
	file = filepath.Base(strings.ReplaceAll(file, "\\", "/"))
	if file == "." || file == "/" || file == "" || strings.HasPrefix(file, ".") {
		return 0, errors.New("that file name won't do")
	}
	dir := s.assetDir(name, release)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(dir, ".upload-")
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(tmp, io.LimitReader(r, max+1))
	tmp.Close()
	if err == nil && n > max {
		err = errors.New("that file is too big")
	}
	if err != nil {
		os.Remove(tmp.Name())
		return 0, err
	}
	return n, os.Rename(tmp.Name(), filepath.Join(dir, file))
}

// AssetPath is where a release file lives (it may not exist).
func (s *Store) AssetPath(name string, release int, file string) string {
	return filepath.Join(s.assetDir(name, release), filepath.Base(file))
}

func (s *Store) DeleteAssets(name string, release int) {
	os.RemoveAll(s.assetDir(name, release))
}
