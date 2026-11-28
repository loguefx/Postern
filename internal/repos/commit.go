package repos

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrStale means the branch moved (someone pushed) since the page was loaded.
var ErrStale = errors.New("the branch changed since you opened this page")

// ErrNoChange means the commit would not change anything.
var ErrNoChange = errors.New("nothing changed")

type Change struct {
	Path    string
	Content []byte
	Delete  bool
}

type Author struct{ Name, Email string }

type CommitRequest struct {
	Branch    string // branch to update or create
	Parent    string // commit the change is based on; "" for the first commit
	ExpectOld string // branch's current hash; "" = the branch must not exist yet
	Changes   []Change
	Message   string
	Author    Author
}

// ValidBranch asks git whether name is a legal branch name.
func (s *Store) ValidBranch(ctx context.Context, name string) bool {
	if !ValidRef(name) {
		return false
	}
	_, err := s.git1(ctx, "", "check-ref-format", "refs/heads/"+name)
	return err == nil
}

// CommitFiles makes a commit from the browser without a working copy:
// it builds a tree in a temporary index and moves the branch only if
// nobody else moved it first.
func (s *Store) CommitFiles(ctx context.Context, name string, req CommitRequest) (string, error) {
	if !s.ValidBranch(ctx, req.Branch) {
		return "", fmt.Errorf("%q isn't a valid branch name", req.Branch)
	}
	if strings.TrimSpace(req.Message) == "" {
		return "", errors.New("write a commit message")
	}
	tmp, err := os.MkdirTemp("", "postern-commit-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	env := []string{"GIT_INDEX_FILE=" + filepath.Join(tmp, "index")}
	run := func(stdin []byte, args ...string) (string, error) {
		c := gitCmd{repo: name, env: env}
		if stdin != nil {
			c.stdin = bytes.NewReader(stdin)
		}
		out, _, err := s.exec(ctx, c, args...)
		return strings.TrimSpace(string(out)), err
	}

	if req.Parent != "" {
		if _, err := run(nil, "read-tree", req.Parent); err != nil {
			return "", err
		}
	}
	for _, c := range req.Changes {
		p, ok := CleanPath(c.Path)
		if !ok || p == "" {
			return "", fmt.Errorf("%q isn't a valid file path", c.Path)
		}
		if c.Delete {
			// mode 0 removes the entry; works without a working tree (bare repo)
			if _, err := run([]byte("0 "+zeroSHA+"\t"+p+"\n"), "update-index", "--index-info"); err != nil {
				return "", err
			}
			continue
		}
		blob, err := run(c.Content, "hash-object", "-w", "--stdin")
		if err != nil {
			return "", err
		}
		mode := "100644"
		if req.Parent != "" && s.FileMode(ctx, name, req.Parent, p) == "100755" {
			mode = "100755"
		}
		if _, err := run(nil, "update-index", "--add", "--cacheinfo", mode+","+blob+","+p); err != nil {
			return "", err
		}
	}
	tree, err := run(nil, "write-tree")
	if err != nil {
		return "", err
	}
	if req.Parent != "" {
		if old, _ := run(nil, "rev-parse", req.Parent+"^{tree}"); old == tree {
			return "", ErrNoChange
		}
	}
	args := []string{"commit-tree", tree}
	if req.Parent != "" {
		args = append(args, "-p", req.Parent)
	}
	cenv := append(env,
		"GIT_AUTHOR_NAME="+req.Author.Name, "GIT_AUTHOR_EMAIL="+req.Author.Email,
		"GIT_COMMITTER_NAME="+req.Author.Name, "GIT_COMMITTER_EMAIL="+req.Author.Email)
	out, _, err := s.exec(ctx, gitCmd{repo: name, env: cenv, stdin: strings.NewReader(strings.TrimSpace(req.Message) + "\n")}, args...)
	if err != nil {
		return "", err
	}
	sha := strings.TrimSpace(string(out))
	old := req.ExpectOld
	if old == "" {
		old = zeroSHA
	}
	if _, err := run(nil, "update-ref", "-m", "postern: web edit", "refs/heads/"+req.Branch, sha, old); err != nil {
		return "", ErrStale
	}
	return sha, nil
}
