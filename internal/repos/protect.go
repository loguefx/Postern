package repos

import (
	"context"
	"os"
	"path/filepath"
	"strings"
)

// Protection guards branches matching Pattern ("main", "release/*").
type Protection struct {
	Pattern         string `json:"pattern"`
	RequirePR       bool   `json:"require_pr"`       // no direct pushes or web edits; changes land through pull requests
	RequireChecks   bool   `json:"require_checks"`   // pull requests need passing Actions checks to merge
	RequireApproval bool   `json:"require_approval"` // pull requests need an approving review (and no "changes requested")
	BlockForce      bool   `json:"block_force"`      // no force-pushes (history can't be rewritten)
	BlockDelete     bool   `json:"block_delete"`     // the branch can't be deleted
}

// Protected returns the rule for a branch, if any.
func (m *Meta) Protected(branch string) *Protection {
	for i := range m.Protections {
		if matchBranch(m.Protections[i].Pattern, branch) {
			return &m.Protections[i]
		}
	}
	return nil
}

func matchBranch(pattern, branch string) bool {
	if pattern == branch {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(branch, strings.TrimSuffix(pattern, "*"))
	}
	return false
}

// The pre-receive hook enforces protection for every push, over HTTPS or SSH.
// It reads the rules Postern writes next to it, so it needs nothing but sh and git.
const preReceive = `#!/bin/sh
# Installed by Postern: enforces branch protection. Rules live in postern-protect.
if [ -f "$GIT_DIR/postern-mirror" ]; then
	echo "Postern: this repository is a read-only mirror of $(cat "$GIT_DIR/postern-mirror")."
	echo "Postern: push there instead, or stop mirroring in the repository's settings."
	exit 1
fi
rules="$GIT_DIR/postern-protect"
[ -f "$rules" ] || exit 0
zero=0000000000000000000000000000000000000000
status=0
while read old new ref; do
	case "$ref" in refs/heads/*) branch=${ref#refs/heads/} ;; *) continue ;; esac
	while IFS='	' read -r pattern flags; do
		[ -n "$pattern" ] || continue
		case "$branch" in $pattern) ;; *) continue ;; esac
		if [ "$new" = "$zero" ]; then
			case " $flags " in *" nodelete "*)
				echo "Postern: $branch is a protected branch and can't be deleted."; status=1 ;; esac
			break
		fi
		case " $flags " in *" pr "*)
			echo "Postern: $branch is protected. Push your changes to another branch and open a pull request:"
			echo "Postern:   git push origin HEAD:my-change"
			status=1; break ;; esac
		if [ "$old" != "$zero" ]; then
			case " $flags " in *" noforce "*)
				if ! git merge-base --is-ancestor "$old" "$new" 2>/dev/null; then
					echo "Postern: $branch is protected against force-pushes. Pull, merge, and push again."
					status=1
				fi ;; esac
		fi
		break
	done < "$rules"
done
exit $status
`

// InstallHooks writes the pre-receive hook and the current protection rules.
func (s *Store) InstallHooks(name string, rules []Protection) error {
	if !ValidName(name) {
		return ErrNotFound
	}
	dir := s.dir(name)
	if err := os.MkdirAll(filepath.Join(dir, "hooks"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "hooks", "pre-receive"), []byte(preReceive), 0o755); err != nil {
		return err
	}
	var b strings.Builder
	for _, p := range rules {
		var flags []string
		if p.RequirePR {
			flags = append(flags, "pr")
		}
		if p.BlockForce {
			flags = append(flags, "noforce")
		}
		if p.BlockDelete {
			flags = append(flags, "nodelete")
		}
		if len(flags) == 0 {
			flags = []string{"none"}
		}
		// shell case pattern: "release/*" matches "release/1.0"
		b.WriteString(p.Pattern + "\t" + strings.Join(flags, " ") + "\n")
	}
	path := filepath.Join(dir, "postern-protect")
	if b.Len() == 0 {
		os.Remove(path)
		return nil
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

// EnsureHooks installs hooks in every repository (run at startup, so
// repositories made by older versions are protected too).
func (s *Store) EnsureHooks(ctx context.Context) {
	list, _ := s.List(ctx)
	for _, r := range list {
		if m, err := s.ReadMeta(r.Name); err == nil {
			s.InstallHooks(r.Name, m.Protections)
		}
	}
}

// ValidPattern accepts a branch name, optionally ending in *.
func ValidPattern(p string) bool {
	base := strings.TrimSuffix(p, "*")
	return p != "" && len(p) <= 100 && (base == "" && p == "*" || ValidRef(strings.TrimSuffix(base, "/"))) &&
		!strings.ContainsAny(p, " \t\n'\"`$\\")
}
