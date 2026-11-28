package repos

import (
	"context"
	"errors"
	"strconv"
	"strings"
)

// ErrConflict means the branches change the same lines and can't be merged here.
var ErrConflict = errors.New("these branches have conflicts")

// MergeCheck says whether head can be merged into base without conflicts.
type MergeCheck struct {
	Clean     bool
	Conflicts []string // files that conflict
	Merged    bool     // head is already part of base
	Tree      string   // the merged tree, when clean
	Ahead     int      // commits on head not on base
	Behind    int      // commits on base not on head
}

func (s *Store) CheckMerge(ctx context.Context, name, baseSHA, headSHA string) (MergeCheck, error) {
	var mc MergeCheck
	if out, err := s.git1(ctx, name, "rev-list", "--left-right", "--count", baseSHA+"..."+headSHA); err == nil {
		if f := strings.Fields(out); len(f) == 2 {
			mc.Behind, _ = strconv.Atoi(f[0])
			mc.Ahead, _ = strconv.Atoi(f[1])
		}
	}
	if mc.Ahead == 0 {
		mc.Merged, mc.Clean = true, true
		return mc, nil
	}
	out, _, err := s.exec(ctx, gitCmd{repo: name}, "merge-tree", "--write-tree", "--name-only", "--no-messages", baseSHA, headSHA)
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	var ge *GitError
	switch {
	case err == nil:
		mc.Clean, mc.Tree = true, strings.TrimSpace(lines[0])
	case errors.As(err, &ge) && ge.Code == 1:
		for _, l := range lines[1:] {
			if l = strings.TrimSpace(l); l != "" {
				mc.Conflicts = append(mc.Conflicts, l)
			}
		}
	default:
		return mc, err
	}
	return mc, nil
}

type MergeRequest struct {
	Base, Head       string // branch names
	BaseSHA, HeadSHA string // what the person saw; the merge fails if either moved
	Squash           bool
	Message          string
	Author           Author
}

// Merge lands head on base, as a merge commit or one squashed commit.
func (s *Store) Merge(ctx context.Context, name string, req MergeRequest) (string, error) {
	if cur, ok := s.BranchExists(ctx, name, req.Base); !ok || cur != req.BaseSHA {
		return "", ErrStale
	}
	if cur, ok := s.BranchExists(ctx, name, req.Head); !ok || cur != req.HeadSHA {
		return "", ErrStale
	}
	mc, err := s.CheckMerge(ctx, name, req.BaseSHA, req.HeadSHA)
	if err != nil {
		return "", err
	}
	if mc.Merged {
		return "", ErrNoChange
	}
	if !mc.Clean {
		return "", ErrConflict
	}
	args := []string{"commit-tree", mc.Tree, "-p", req.BaseSHA}
	if !req.Squash {
		args = append(args, "-p", req.HeadSHA)
	}
	env := []string{
		"GIT_AUTHOR_NAME=" + req.Author.Name, "GIT_AUTHOR_EMAIL=" + req.Author.Email,
		"GIT_COMMITTER_NAME=" + req.Author.Name, "GIT_COMMITTER_EMAIL=" + req.Author.Email,
	}
	out, _, err := s.exec(ctx, gitCmd{repo: name, env: env, stdin: strings.NewReader(strings.TrimSpace(req.Message) + "\n")}, args...)
	if err != nil {
		return "", err
	}
	sha := strings.TrimSpace(string(out))
	if _, err := s.git1(ctx, name, "update-ref", "-m", "postern: merge "+req.Head, "refs/heads/"+req.Base, sha, req.BaseSHA); err != nil {
		return "", ErrStale
	}
	return sha, nil
}

// DeleteBranch removes a branch, only if it still points at expect.
func (s *Store) DeleteBranch(ctx context.Context, name, branch, expect string) error {
	if !ValidRef(branch) {
		return ErrNotFound
	}
	_, err := s.git1(ctx, name, "update-ref", "-d", "refs/heads/"+branch, expect)
	return err
}

// Heads maps every branch to the commit it points at.
func (s *Store) Heads(ctx context.Context, name string) map[string]string {
	out, _ := s.git1(ctx, name, "for-each-ref", "--format=%(refname:short) %(objectname)", "refs/heads")
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if b, sha, ok := strings.Cut(l, " "); ok {
			m[b] = sha
		}
	}
	return m
}

// RefChange is a branch that moved, appeared (Old == "") or was deleted (New == "").
type RefChange struct {
	Branch, Old, New string
}

// Changed compares two Heads snapshots.
func Changed(before, after map[string]string) []RefChange {
	var out []RefChange
	for b, sha := range after {
		if before[b] != sha {
			out = append(out, RefChange{b, before[b], sha})
		}
	}
	for b, sha := range before {
		if _, ok := after[b]; !ok {
			out = append(out, RefChange{b, sha, ""})
		}
	}
	return out
}

// ReadFile returns a file's content at a commit, or nil if it isn't there.
func (s *Store) ReadFile(ctx context.Context, name, sha, p string) []byte {
	b, _, err := s.Blob(ctx, name, sha, p, 1<<20)
	if err != nil {
		return nil
	}
	return b
}
