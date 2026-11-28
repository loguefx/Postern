package portal

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"postern/internal/directory"
	"postern/internal/store"
)

// A backup is one .tar.gz with everything Postern needs to come back on a new
// machine: its settings, repositories (with issues, pull requests and
// releases), access tokens and SSH keys, invites, app sign-in secrets, the
// audit log, and a list of users and groups. LLDAP doesn't hand out password
// hashes, so restored people get new passwords set by an admin.

const backupFormat = "postern-backup"

type backupManifest struct {
	Format  string    `json:"format"`
	Version int       `json:"version"`
	Created time.Time `json:"created"`
	By      string    `json:"by"`
	Repos   int       `json:"repos"`
	Users   int       `json:"users"`
	Groups  int       `json:"groups"`
	Apps    int       `json:"apps"`
	Devices int       `json:"devices"`
}

type backupDir struct {
	Groups []backupGroup `json:"groups"`
	Users  []backupUser  `json:"users"`
}

type backupGroup struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

type backupUser struct {
	ID          string   `json:"id"`
	Email       string   `json:"email"`
	DisplayName string   `json:"display_name"`
	Groups      []string `json:"groups"`
}

func (s *Server) opsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/settings/activity", s.admin(s.auditPage))
	mux.HandleFunc("GET /admin/settings/activity.csv", s.admin(s.auditCSV))
	mux.HandleFunc("GET /admin/settings/backup", s.admin(s.backupPage))
	mux.HandleFunc("POST /admin/settings/backup", s.admin(s.backupSettings))
	mux.HandleFunc("GET /admin/settings/backup/download", s.admin(s.backupDownload))
	mux.HandleFunc("POST /admin/settings/backup/now", s.admin(s.backupNow))
	mux.HandleFunc("POST /admin/settings/restore", s.admin(s.restoreSubmit))
	s.welcomeRoutes(mux)
	mux.HandleFunc("GET /netstatus.json", s.signedIn(s.netStatusJSON))
}

// ---- making a backup ----

// writeBackup streams a backup to w.
func (s *Server) writeBackup(ctx context.Context, w io.Writer, by string) error {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	st := s.Store.View()
	dir := backupDir{}
	if gs, err := s.Dir.Groups(ctx); err == nil {
		for _, g := range gs {
			if !directory.IsSystemGroup(g.DisplayName) {
				dir.Groups = append(dir.Groups, backupGroup{g.ID, g.DisplayName})
			}
		}
	} else {
		return fmt.Errorf("reading groups from LLDAP: %w", err)
	}
	if us, err := s.Dir.Users(ctx); err == nil {
		for _, u := range us {
			if u.ID == "admin" {
				continue // LLDAP's own built-in account
			}
			bu := backupUser{ID: u.ID, Email: u.Email, DisplayName: u.DisplayName}
			for _, g := range u.Groups {
				if !directory.IsSystemGroup(g.DisplayName) {
					bu.Groups = append(bu.Groups, g.DisplayName)
				}
			}
			dir.Users = append(dir.Users, bu)
		}
	} else {
		return fmt.Errorf("reading users from LLDAP: %w", err)
	}
	man := backupManifest{Format: backupFormat, Version: 1, Created: time.Now().UTC(), By: by,
		Users: len(dir.Users), Groups: len(dir.Groups), Apps: len(st.Apps), Devices: len(st.Devices)}
	if s.Repos != nil {
		if rs, err := s.Repos.List(ctx); err == nil {
			man.Repos = len(rs)
		}
	}

	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	addJSON := func(name string, v any) error {
		raw, _ := json.MarshalIndent(v, "", "  ")
		if err := tw.WriteHeader(&tar.Header{Name: "postern/" + name, Mode: 0o600, Size: int64(len(raw)), ModTime: time.Now()}); err != nil {
			return err
		}
		_, err := tw.Write(raw)
		return err
	}
	if err := addJSON("manifest.json", man); err != nil {
		return err
	}
	if err := addJSON("directory.json", dir); err != nil {
		return err
	}
	// The state as it is in memory, so a half-written file is never copied.
	if err := addJSON("state.json", st); err != nil {
		return err
	}
	files := map[string]string{}
	if s.Keys != nil {
		files["keys.json"] = s.Keys.Path()
	}
	if s.Invites != nil {
		files["invites.json"] = s.Invites.Path()
	}
	if s.SSH != nil && s.SSH.HostKey != "" {
		files["ssh_host_ed25519"] = s.SSH.HostKey
	}
	if s.audit.path != "" {
		files["audit.jsonl"] = s.audit.path
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := addFile(tw, "postern/"+n, files[n]); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := addTree(ctx, tw, "postern/secrets", s.cfg.SecretsDir(), nil); err != nil {
		return err
	}
	if s.Repos != nil {
		skip := func(rel string) bool { return strings.HasPrefix(rel, ".") } // imports in progress
		if err := addTree(ctx, tw, "postern/repos", s.Repos.Root, skip); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func addFile(tw *tar.Writer, name, src string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: int64(fi.Mode().Perm()), Size: fi.Size(), ModTime: fi.ModTime()}); err != nil {
		return err
	}
	_, err = io.CopyN(tw, f, fi.Size())
	return err
}

// addTree adds a folder's regular files (no links) under prefix.
func addTree(ctx context.Context, tw *tar.Writer, prefix, root string, skip func(rel string) bool) error {
	if root == "" {
		return nil
	}
	if _, err := os.Stat(root); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // removed while we walked (git cleans up as it goes)
			}
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if skip != nil && skip(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return tw.WriteHeader(&tar.Header{Name: prefix + "/" + rel + "/", Typeflag: tar.TypeDir, Mode: 0o700, ModTime: time.Now()})
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if err := addFile(tw, prefix+"/"+rel, p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	})
}

func backupName(t time.Time) string {
	return "postern-backup-" + t.Local().Format("2006-01-02-1504") + ".tar.gz"
}

func (s *Server) backupDownload(w http.ResponseWriter, r *http.Request, u *user) {
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+backupName(time.Now())+`"`)
	w.Header().Set("Cache-Control", "no-store")
	if err := s.writeBackup(r.Context(), w, u.ID); err != nil {
		// Headers are gone already; the download ends early and the archive won't open.
		log.Printf("backup download: %v", err)
		s.audit.add(auditEntry{User: u.ID, IP: clientIP(r), Area: "settings", Action: "Downloaded a backup", Detail: err.Error()})
		return
	}
	s.audit.add(auditEntry{User: u.ID, IP: clientIP(r), Area: "settings", Action: "Downloaded a backup", OK: true})
}

// backupToFolder writes a backup into the chosen folder and removes old ones.
func (s *Server) backupToFolder(ctx context.Context, by string) (string, error) {
	b := s.Store.View().Backup
	file, err := func() (string, error) {
		if b.Folder == "" {
			return "", errors.New("choose a folder first")
		}
		if fi, err := os.Stat(b.Folder); err != nil || !fi.IsDir() {
			return "", fmt.Errorf("can't find the folder %s (is the share mounted?)", b.Folder)
		}
		name := backupName(time.Now())
		dst := filepath.Join(b.Folder, name)
		tmp := dst + ".partial"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return "", fmt.Errorf("can't write to %s: %w", b.Folder, err)
		}
		werr := s.writeBackup(ctx, f, by)
		cerr := f.Close()
		if werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(tmp)
			return "", werr
		}
		if err := os.Rename(tmp, dst); err != nil {
			os.Remove(tmp)
			return "", err
		}
		pruneBackups(b.Folder, b.KeepCount())
		return name, nil
	}()
	s.Store.Update(func(st *store.State) error {
		st.Backup.LastAt = time.Now()
		st.Backup.LastErr = ""
		st.Backup.LastFile = file
		if err != nil {
			st.Backup.LastErr = err.Error()
			st.Backup.LastFile = ""
		}
		return nil
	})
	return file, err
}

func pruneBackups(folder string, keep int) {
	ents, err := os.ReadDir(folder)
	if err != nil {
		return
	}
	var names []string
	for _, e := range ents {
		if n := e.Name(); strings.HasPrefix(n, "postern-backup-") && strings.HasSuffix(n, ".tar.gz") && e.Type().IsRegular() {
			names = append(names, n)
		}
	}
	sort.Strings(names) // dates sort in order
	for len(names) > keep {
		os.Remove(filepath.Join(folder, names[0]))
		names = names[1:]
	}
}

// RunBackups makes the daily backup into the chosen folder.
func (s *Server) RunBackups(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		b := s.Store.View().Backup
		if b.Daily && b.Folder != "" && time.Since(b.LastAt) > 24*time.Hour {
			c, cancel := context.WithTimeout(ctx, 2*time.Hour)
			name, err := s.backupToFolder(c, "daily backup")
			cancel()
			if err != nil {
				log.Printf("backup: %v", err)
				s.audit.add(auditEntry{User: "postern", Area: "settings", Action: "Daily backup failed", Detail: err.Error()})
			} else {
				s.audit.add(auditEntry{User: "postern", Area: "settings", Action: "Made the daily backup", Target: name, OK: true})
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) backupPage(w http.ResponseWriter, r *http.Request, u *user) {
	s.render(w, r, u, http.StatusOK, "backup.html", map[string]any{"B": s.Store.View().Backup, "KeepOpts": []int{3, 7, 14, 30}})
}

func (s *Server) backupSettings(w http.ResponseWriter, r *http.Request, u *user) {
	folder := strings.TrimSpace(r.FormValue("folder"))
	keep := 7
	fmt.Sscan(r.FormValue("keep"), &keep)
	if keep < 1 || keep > 365 {
		keep = 7
	}
	if folder != "" {
		if !filepath.IsAbs(folder) {
			fail(w, r, "/admin/settings/backup", "Use the folder's full path, like /mnt/nas/postern.")
			return
		}
		folder = filepath.Clean(folder)
		if fi, err := os.Stat(folder); err != nil || !fi.IsDir() {
			fail(w, r, "/admin/settings/backup", "Postern can't find "+folder+". Create it, or mount your network share there first.")
			return
		}
	}
	daily := r.FormValue("daily") == "1" && folder != ""
	s.Store.Update(func(st *store.State) error {
		st.Backup.Folder, st.Backup.Daily, st.Backup.Keep = folder, daily, keep
		return nil
	})
	switch {
	case folder == "":
		done(w, r, "/admin/settings/backup", "Backups to a folder are off. You can still download one.")
	case daily:
		done(w, r, "/admin/settings/backup", fmt.Sprintf("Postern backs up to %s every day and keeps the last %d.", folder, keep))
	default:
		done(w, r, "/admin/settings/backup", "Saved the backup folder.")
	}
}

func (s *Server) backupNow(w http.ResponseWriter, r *http.Request, u *user) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	name, err := s.backupToFolder(ctx, u.ID)
	if err != nil {
		fail(w, r, "/admin/settings/backup", "Backup failed: "+err.Error())
		return
	}
	done(w, r, "/admin/settings/backup", "Saved "+name+".")
}

// ---- restoring ----

type restoreResult struct {
	Users, Groups, Repos int
	NeedPassword         []string
	Notes                []string
}

func (s *Server) restoreSubmit(w http.ResponseWriter, r *http.Request, u *user) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<30)
	mr, err := r.MultipartReader()
	if err != nil {
		fail(w, r, "/admin/settings/backup", "Choose a backup file to restore.")
		return
	}
	var confirmed bool
	var tmp string
	defer func() {
		if tmp != "" {
			os.Remove(tmp)
		}
	}()
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			fail(w, r, "/admin/settings/backup", "The upload didn't finish. Try again.")
			return
		}
		switch part.FormName() {
		case "confirm":
			b, _ := io.ReadAll(io.LimitReader(part, 64))
			confirmed = string(b) == "replace"
		case "backup":
			f, err := os.CreateTemp(s.scratchDir(), "restore-*.tar.gz")
			if err != nil {
				fail(w, r, "/admin/settings/backup", "Couldn't save the upload: "+err.Error())
				return
			}
			tmp = f.Name()
			_, err = io.Copy(f, part)
			f.Close()
			if err != nil {
				fail(w, r, "/admin/settings/backup", "The upload didn't finish. Try again.")
				return
			}
		}
	}
	if tmp == "" {
		fail(w, r, "/admin/settings/backup", "Choose a backup file to restore.")
		return
	}
	if !confirmed {
		fail(w, r, "/admin/settings/backup", "Tick the box to confirm. Restoring replaces Postern's current settings.")
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Minute)
	defer cancel()
	res, err := s.restoreFrom(ctx, tmp)
	if err != nil {
		log.Printf("restore: %v", err)
		fail(w, r, "/admin/settings/backup", "Restore failed: "+err.Error())
		return
	}
	msg := fmt.Sprintf("Restored: %d repositories, %d groups and %d new users.", res.Repos, res.Groups, res.Users)
	if len(res.NeedPassword) > 0 {
		msg += " Set new passwords for " + strings.Join(res.NeedPassword, ", ") + " on the Users page (or send them an invite)."
	}
	for _, n := range res.Notes {
		msg += " " + n
	}
	done(w, r, "/admin/settings/backup", msg)
}

// scratchDir is where uploads wait while being restored: inside the data
// folder when there is one, so moving files into place is a quick rename.
func (s *Server) scratchDir() string {
	if d := s.cfg.Server.DataDir; d != "" {
		p := filepath.Join(d, "tmp")
		if os.MkdirAll(p, 0o700) == nil {
			return p
		}
	}
	return os.TempDir()
}

// extractBackup unpacks a backup into dir, refusing anything that isn't a
// plain file or folder inside "postern/".
func extractBackup(src, dir string) (backupManifest, backupDir, error) {
	var man backupManifest
	var bd backupDir
	f, err := os.Open(src)
	if err != nil {
		return man, bd, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return man, bd, errors.New("that isn't a Postern backup (not a .tar.gz file)")
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return man, bd, errors.New("the backup file is damaged or incomplete")
		}
		name := path.Clean(h.Name)
		rel, ok := strings.CutPrefix(name, "postern/")
		if !ok || rel == "" || strings.HasPrefix(rel, "../") || strings.Contains(rel, "/../") || path.IsAbs(rel) {
			continue
		}
		dst := filepath.Join(dir, filepath.FromSlash(rel))
		if !strings.HasPrefix(dst, filepath.Clean(dir)+string(filepath.Separator)) {
			continue
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, 0o700); err != nil {
				return man, bd, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return man, bd, err
			}
			out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
			if err != nil {
				return man, bd, err
			}
			_, err = io.Copy(out, tr)
			out.Close()
			if err != nil {
				return man, bd, errors.New("the backup file is damaged or incomplete")
			}
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil || json.Unmarshal(raw, &man) != nil || man.Format != backupFormat {
		return man, bd, errors.New("that isn't a Postern backup")
	}
	if man.Version > 1 {
		return man, bd, errors.New("this backup is from a newer Postern; update Postern first")
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "directory.json")); err == nil {
		json.Unmarshal(raw, &bd)
	}
	return man, bd, nil
}

func (s *Server) restoreFrom(ctx context.Context, src string) (restoreResult, error) {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	var res restoreResult
	stage, err := os.MkdirTemp(s.scratchDir(), "restore-")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(stage)
	_, bd, err := extractBackup(src, stage)
	if err != nil {
		return res, err
	}
	var st store.State
	raw, err := os.ReadFile(filepath.Join(stage, "state.json"))
	if err != nil || json.Unmarshal(raw, &st) != nil {
		return res, errors.New("the backup has no settings in it")
	}

	// 1. Users and groups. Groups are matched by name, since LLDAP numbers them itself.
	groupMap, err := s.restoreDirectory(ctx, bd, filepath.Join(stage, "secrets"), &res)
	if err != nil {
		return res, err
	}
	mapGroups := func(ids []int) []int {
		var out []int
		for _, id := range ids {
			if n, ok := groupMap[id]; ok {
				out = append(out, n)
			}
		}
		return out
	}

	// 2. App sign-in secrets, then settings.
	if err := copyTree(filepath.Join(stage, "secrets"), s.cfg.SecretsDir()); err != nil {
		return res, fmt.Errorf("app secrets: %w", err)
	}
	for i := range st.Apps {
		st.Apps[i].Groups = mapGroups(st.Apps[i].Groups)
	}
	if err := s.Store.Replace(st); err != nil {
		return res, fmt.Errorf("saving settings: %w", err)
	}

	// 3. Tokens, SSH keys and invites.
	if s.Keys != nil {
		if err := replaceFile(filepath.Join(stage, "keys.json"), s.Keys.Path()); err == nil {
			s.Keys.Reload()
		}
	}
	if s.Invites != nil {
		if raw, err := os.ReadFile(filepath.Join(stage, "invites.json")); err == nil {
			var list []map[string]any
			if json.Unmarshal(raw, &list) == nil {
				for _, inv := range list {
					if g, ok := inv["group_id"].(float64); ok {
						if n, ok := groupMap[int(g)]; ok {
							inv["group_id"] = n
						}
					}
				}
				out, _ := json.MarshalIndent(list, "", " ")
				if os.WriteFile(s.Invites.Path(), out, 0o600) == nil {
					s.Invites.Reload()
				}
			}
		}
	}

	// 4. Repositories: each one in the backup replaces the one with the same name.
	if s.Repos != nil {
		ents, _ := os.ReadDir(filepath.Join(stage, "repos"))
		for _, e := range ents {
			name, ok := strings.CutSuffix(e.Name(), ".git")
			if !e.IsDir() || !ok {
				continue
			}
			if err := s.restoreRepo(ctx, filepath.Join(stage, "repos", e.Name()), name, mapGroups); err != nil {
				res.Notes = append(res.Notes, "Couldn't restore "+name+": "+err.Error()+".")
				continue
			}
			res.Repos++
		}
	}

	// 5. The SSH host key (git over SSH picks it up after a restart) and the audit log.
	if s.SSH != nil && s.SSH.HostKey != "" {
		if replaceFile(filepath.Join(stage, "ssh_host_ed25519"), s.SSH.HostKey) == nil {
			res.Notes = append(res.Notes, "Restart Postern so git over SSH uses the restored host key.")
		}
	}
	s.applyDNS()
	return res, nil
}

// restoreDirectory recreates missing groups and users and their memberships.
// It returns old group id -> group id in this LLDAP.
func (s *Server) restoreDirectory(ctx context.Context, bd backupDir, secrets string, res *restoreResult) (map[int]int, error) {
	m := map[int]int{}
	have, err := s.Dir.Groups(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading groups from LLDAP: %w", err)
	}
	byName := map[string]int{}
	for _, g := range have {
		byName[g.DisplayName] = g.ID
	}
	for _, g := range bd.Groups {
		id, ok := byName[g.Name]
		if !ok {
			ng, err := s.Dir.CreateGroup(ctx, g.Name)
			if err != nil {
				return nil, fmt.Errorf("creating group %s: %w", g.Name, err)
			}
			id = ng.ID
			byName[g.Name] = id
			res.Groups++
		}
		m[g.ID] = id
	}
	users, err := s.Dir.Users(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading users from LLDAP: %w", err)
	}
	current := map[string]map[string]bool{}
	for _, u := range users {
		gs := map[string]bool{}
		for _, g := range u.Groups {
			gs[g.DisplayName] = true
		}
		current[u.ID] = gs
	}
	for _, u := range bd.Users {
		if !validUID(u.ID) && !isService(u.ID) {
			continue
		}
		gs, exists := current[u.ID]
		if !exists {
			email := u.Email
			if email == "" {
				email = u.ID + "@postern.invalid"
			}
			if err := s.Dir.CreateUser(ctx, directory.NewUser{ID: u.ID, Email: email, DisplayName: u.DisplayName}); err != nil {
				return nil, fmt.Errorf("creating user %s: %w", u.ID, err)
			}
			pass := directory.RandomPassword()
			if isService(u.ID) {
				if p, err := directory.BindSecret(secrets, u.ID); err == nil && p != "" {
					pass = p
				}
			} else {
				res.NeedPassword = append(res.NeedPassword, u.ID)
			}
			if err := s.Pw.SetPassword(s.userDN(u.ID), pass); err != nil {
				log.Printf("restore: password for %s: %v", u.ID, err)
			}
			gs = map[string]bool{}
			res.Users++
		}
		for _, g := range u.Groups {
			if id, ok := byName[g]; ok && !gs[g] {
				if err := s.Dir.AddUserToGroup(ctx, u.ID, id); err != nil {
					return nil, fmt.Errorf("adding %s to %s: %w", u.ID, g, err)
				}
			}
		}
	}
	return m, nil
}

func (s *Server) restoreRepo(ctx context.Context, from, name string, mapGroups func([]int) []int) error {
	dst := filepath.Join(s.Repos.Root, name+".git")
	old := ""
	if _, err := os.Stat(dst); err == nil {
		old = filepath.Join(s.Repos.Root, ".replaced-"+name+"-"+store.NewID())
		if err := os.Rename(dst, old); err != nil {
			return err
		}
	}
	if err := os.Rename(from, dst); err != nil {
		if cerr := copyTree(from, dst); cerr != nil {
			os.RemoveAll(dst)
			if old != "" {
				os.Rename(old, dst)
			}
			return cerr
		}
	}
	if old != "" {
		os.RemoveAll(old)
	}
	if rp, err := s.Repos.Get(ctx, name); err == nil {
		s.Repos.SetMeta(ctx, name, rp.Description, mapGroups(rp.Groups))
	}
	return nil
}

func replaceFile(src, dst string) error {
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func copyTree(src, dst string) error {
	if _, err := os.Stat(src); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		return replaceFile(p, target)
	})
}
