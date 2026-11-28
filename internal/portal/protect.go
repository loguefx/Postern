package portal

import (
	"fmt"
	"net/http"
	"strings"

	"postern/internal/repos"
)

func (s *Server) protectRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /code/{repo}/settings/protection", s.admin(s.withRepo(s.protectionSave)))
	mux.HandleFunc("POST /code/{repo}/settings/protection/delete", s.admin(s.withRepo(s.protectionDelete)))
}

func (s *Server) protectionSave(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	back := "/code/" + rc.Repo.Name + "/settings#protection"
	p := repos.Protection{
		Pattern:         strings.TrimSpace(r.FormValue("pattern")),
		RequirePR:       r.FormValue("require_pr") == "1",
		RequireChecks:   r.FormValue("require_checks") == "1",
		RequireApproval: r.FormValue("require_approval") == "1",
		BlockForce:      r.FormValue("block_force") == "1",
		BlockDelete:     r.FormValue("block_delete") == "1",
	}
	if !repos.ValidPattern(p.Pattern) {
		fail(w, r, back, "Use a branch name like main, or a prefix like release/*.")
		return
	}
	var rules []repos.Protection
	err := s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
		replaced := false
		for i := range m.Protections {
			if m.Protections[i].Pattern == p.Pattern {
				m.Protections[i], replaced = p, true
			}
		}
		if !replaced {
			m.Protections = append(m.Protections, p)
		}
		rules = m.Protections
		return nil
	})
	if err == nil {
		err = s.Repos.InstallHooks(rc.Repo.Name, rules)
	}
	if err != nil {
		fail(w, r, back, "Couldn't save: "+err.Error())
		return
	}
	done(w, r, back, p.Pattern+" is protected.")
}

func (s *Server) protectionDelete(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	pattern := r.FormValue("pattern")
	var rules []repos.Protection
	s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
		var keep []repos.Protection
		for _, p := range m.Protections {
			if p.Pattern != pattern {
				keep = append(keep, p)
			}
		}
		m.Protections, rules = keep, keep
		return nil
	})
	s.Repos.InstallHooks(rc.Repo.Name, rules)
	done(w, r, "/code/"+rc.Repo.Name+"/settings#protection", pattern+" is no longer protected.")
}

// mergeBlockers lists what stops a pull request from merging into a protected branch.
func mergeBlockers(m *repos.Meta, is *repos.Issue, headSHA string) []string {
	p := m.Protected(is.PR.Base)
	if p == nil {
		return nil
	}
	var out []string
	if p.RequireChecks {
		switch m.CheckStatus(headSHA) {
		case "success":
		case "":
			out = append(out, "Checks must pass first, and no workflow has run on the latest commit.")
		case "pending":
			out = append(out, "Checks must pass first. They're still running.")
		default:
			out = append(out, "Checks must pass first. Some failed.")
		}
	}
	if p.RequireApproval {
		ok, changes := is.Approved()
		switch {
		case changes:
			out = append(out, "Someone asked for changes. They need to approve before this can merge.")
		case !ok:
			out = append(out, "It needs an approving review from someone other than its author.")
		}
	}
	return out
}

// suggestBranch proposes a new branch name for edits to a protected branch.
func suggestBranch(rc *repoCtx, u *user) string {
	for i := 1; ; i++ {
		b := fmt.Sprintf("%s-patch-%d", u.ID, i)
		found := false
		for _, x := range rc.Branches {
			if x == b {
				found = true
			}
		}
		if !found {
			return b
		}
	}
}
