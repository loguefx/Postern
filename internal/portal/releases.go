package portal

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"postern/internal/repos"
)

const maxAsset = 500 << 20 // 500 MB per release file

func (s *Server) releaseRoutes(mux *http.ServeMux) {
	r := func(p string, h repoHandler) { mux.HandleFunc(p, s.signedIn(s.withRepo(h))) }
	r("GET /code/{repo}/archive/{file}", s.repoArchive)
	r("GET /code/{repo}/tags", s.tagsPage)
	r("POST /code/{repo}/tags", s.tagCreate)
	mux.HandleFunc("POST /code/{repo}/tags/delete", s.admin(s.withRepo(s.tagDelete)))
	r("GET /code/{repo}/releases", s.releasesPage)
	r("GET /code/{repo}/releases/new", s.releaseNew)
	r("POST /code/{repo}/releases", s.releaseCreate)
	r("GET /code/{repo}/releases/{id}/files/{file}", s.releaseFile)
	r("POST /code/{repo}/releases/{id}/delete", s.releaseDelete)
}

// repoArchive serves /code/<repo>/archive/<ref>.zip (or .tar.gz).
func (s *Server) repoArchive(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	file := r.PathValue("file")
	var ref, format string
	switch {
	case strings.HasSuffix(file, ".zip"):
		ref, format = strings.TrimSuffix(file, ".zip"), "zip"
	case strings.HasSuffix(file, ".tar.gz"):
		ref, format = strings.TrimSuffix(file, ".tar.gz"), "tar.gz"
	default:
		http.NotFound(w, r)
		return
	}
	if q := r.URL.Query().Get("ref"); q != "" {
		ref = q // branch names with slashes come as ?ref=
	}
	sha, err := s.Repos.Resolve(r.Context(), rc.Repo.Name, ref)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	name := rc.Repo.Name + "-" + strings.ReplaceAll(ref, "/", "-")
	ct := map[string]string{"zip": "application/zip", "tar.gz": "application/gzip"}[format]
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.%s"`, name, format))
	if err := s.Repos.Archive(r.Context(), rc.Repo.Name, sha, format, name, w); err != nil {
		// headers are gone by now; the download just ends early
		return
	}
}

// ---- tags ----

func (s *Server) tagsPage(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "releases"
	tags, _ := s.Repos.Tags(r.Context(), rc.Repo.Name)
	s.renderRepo(w, r, u, rc, http.StatusOK, "tags.html", map[string]any{"Tags": tags})
}

func (s *Server) tagCreate(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	back := "/code/" + rc.Repo.Name + "/tags"
	tag := strings.TrimSpace(r.FormValue("tag"))
	sha, err := s.Repos.Resolve(r.Context(), rc.Repo.Name, r.FormValue("target"))
	if err != nil {
		fail(w, r, back, "Pick a branch or commit to tag.")
		return
	}
	if err := s.Repos.CreateTag(r.Context(), rc.Repo.Name, tag, sha, r.FormValue("message"), s.author(u)); err != nil {
		fail(w, r, back, err.Error()+".")
		return
	}
	done(w, r, back, "Tagged "+shortSHA(sha)+" as "+tag+".")
}

func (s *Server) tagDelete(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	tag := r.FormValue("tag")
	for _, rel := range rc.Meta.Releases {
		if rel.Tag == tag {
			fail(w, r, "/code/"+rc.Repo.Name+"/tags", "The release "+rel.Title+" uses this tag. Delete the release first.")
			return
		}
	}
	if err := s.Repos.DeleteTag(r.Context(), rc.Repo.Name, tag); err != nil {
		fail(w, r, "/code/"+rc.Repo.Name+"/tags", "Couldn't delete it: "+err.Error())
		return
	}
	done(w, r, "/code/"+rc.Repo.Name+"/tags", "Deleted the tag "+tag+".")
}

// ---- releases ----

type releaseView struct {
	*repos.Release
	Commit string
	Latest bool
}

func (s *Server) releasesPage(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "releases"
	tags, _ := s.Repos.Tags(r.Context(), rc.Repo.Name)
	commit := map[string]string{}
	for _, t := range tags {
		commit[t.Name] = t.Commit
	}
	var rels []releaseView
	latest := false
	for i := len(rc.Meta.Releases) - 1; i >= 0; i-- {
		rel := rc.Meta.Releases[i]
		v := releaseView{Release: rel, Commit: commit[rel.Tag]}
		if !rel.Prerelease && !latest {
			v.Latest, latest = true, true
		}
		rels = append(rels, v)
	}
	s.renderRepo(w, r, u, rc, http.StatusOK, "releases.html", map[string]any{"Releases": rels, "TagCount": len(tags)})
}

func (s *Server) releaseNew(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	rc.Tab = "releases"
	tags, _ := s.Repos.Tags(r.Context(), rc.Repo.Name)
	s.renderRepo(w, r, u, rc, http.StatusOK, "release_new.html", map[string]any{"Tags": tags, "Suggest": nextVersion(tags)})
}

// nextVersion suggests v1.2.4 after v1.2.3.
func nextVersion(tags []repos.Tag) string {
	for _, t := range tags {
		v := strings.TrimPrefix(t.Name, "v")
		parts := strings.Split(v, ".")
		if n, err := strconv.Atoi(parts[len(parts)-1]); err == nil && len(parts) >= 2 {
			parts[len(parts)-1] = strconv.Itoa(n + 1)
			return "v" + strings.Join(parts, ".")
		}
	}
	return "v1.0.0"
}

func (s *Server) releaseCreate(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	back := "/code/" + rc.Repo.Name + "/releases/new"
	if err := r.ParseMultipartForm(32 << 20); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		fail(w, r, back, "That upload didn't arrive in one piece. Try again.")
		return
	}
	ctx := r.Context()
	tag := strings.TrimSpace(r.FormValue("tag"))
	title, msg := cleanTitle(r.FormValue("title"))
	if title == "" {
		title, msg = tag, ""
	}
	notes := strings.TrimSpace(r.FormValue("notes"))
	if msg != "" || tag == "" {
		fail(w, r, back, "Give the release a tag, like v1.0.0.")
		return
	}
	for _, rel := range rc.Meta.Releases {
		if rel.Tag == tag {
			fail(w, r, back, "There's already a release for "+tag+".")
			return
		}
	}
	tags, _ := s.Repos.Tags(ctx, rc.Repo.Name)
	if !slices.ContainsFunc(tags, func(t repos.Tag) bool { return t.Name == tag }) {
		sha, err := s.Repos.Resolve(ctx, rc.Repo.Name, r.FormValue("target"))
		if err != nil {
			fail(w, r, back, "Pick the branch to make the release from.")
			return
		}
		if err := s.Repos.CreateTag(ctx, rc.Repo.Name, tag, sha, title, s.author(u)); err != nil {
			fail(w, r, back, err.Error()+".")
			return
		}
	}
	var id int
	err := s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
		m.NextRelease++
		id = m.NextRelease
		m.Releases = append(m.Releases, &repos.Release{ID: id, Tag: tag, Title: title, Notes: notes, Author: u.ID,
			AuthorName: u.Name, Prerelease: r.FormValue("prerelease") == "1", Created: time.Now()})
		return nil
	})
	if err != nil {
		fail(w, r, back, "Couldn't save: "+err.Error())
		return
	}
	var assets []repos.Asset
	if r.MultipartForm != nil {
		for _, fh := range r.MultipartForm.File["files"] {
			f, err := fh.Open()
			if err != nil {
				continue
			}
			n, err := s.Repos.SaveAsset(rc.Repo.Name, id, fh.Filename, f, maxAsset)
			f.Close()
			if err == nil {
				assets = append(assets, repos.Asset{Name: filepath.Base(strings.ReplaceAll(fh.Filename, "\\", "/")), Size: n})
			}
		}
	}
	if len(assets) > 0 {
		s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
			m.Release(id).Assets = assets
			return nil
		})
	}
	done(w, r, "/code/"+rc.Repo.Name+"/releases#r"+strconv.Itoa(id), "Published "+title+".")
}

func (s *Server) releaseFile(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	rel := rc.Meta.Release(id)
	file := r.PathValue("file")
	if rel == nil || !slices.ContainsFunc(rel.Assets, func(a repos.Asset) bool { return a.Name == file }) {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(s.Repos.AssetPath(rc.Repo.Name, id, file))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(file))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, "", st.ModTime(), f)
}

func (s *Server) releaseDelete(w http.ResponseWriter, r *http.Request, u *user, rc *repoCtx) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	back := "/code/" + rc.Repo.Name + "/releases"
	rel := rc.Meta.Release(id)
	if rel == nil {
		http.NotFound(w, r)
		return
	}
	if rel.Author != u.ID && !u.IsAdmin() {
		fail(w, r, back, "Only whoever published it (or an admin) can delete it.")
		return
	}
	s.Repos.UpdateMeta(rc.Repo.Name, func(m *repos.Meta) error {
		m.Releases = slices.DeleteFunc(m.Releases, func(x *repos.Release) bool { return x.ID == id })
		return nil
	})
	s.Repos.DeleteAssets(rc.Repo.Name, id)
	done(w, r, back, "Deleted the release "+rel.Title+". Its tag "+rel.Tag+" is still there.")
}
