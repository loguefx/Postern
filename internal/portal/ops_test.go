package portal

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"postern/internal/firewall"
	"postern/internal/store"
)

func TestAuditLog(t *testing.T) {
	e := newCodeEnv(t)
	e.req("alice", "POST", "/admin/categories", url.Values{"name": {"Kids"}, "policy": {"full"}})
	e.req("alice", "POST", "/admin/settings/features", url.Values{"vlans": {"1"}})
	e.req("alice", "POST", "/admin/network/zones", url.Values{"name": {"IoT"}, "subnet": {"not a range"}}) // fails
	e.req("bob", "POST", "/admin/categories", url.Values{"name": {"Nope"}, "policy": {"full"}})            // not an admin

	if l := e.s.audit.list("bob", "", ""); len(l) != 1 || l[0].OK || l[0].Detail != "Not allowed: admins only." {
		t.Fatalf("bob: %+v", l)
	}
	list := e.s.audit.list("alice", "", "")
	if len(list) < 3 {
		t.Fatalf("entries: %+v", list)
	}
	if l := list[0]; l.Action != "Created a network" || l.OK || l.User != "alice" || l.Detail == "" {
		t.Fatalf("failed change: %+v", l)
	}
	if l := list[2]; l.Action != "Created a device category" || !l.OK || !strings.Contains(l.Detail, "Kids") {
		t.Fatalf("category: %+v", l)
	}
	// Survives a restart.
	if again := openAudit(e.s.cfg.Server.DataDir).list("alice", "", ""); len(again) != len(list) {
		t.Fatalf("after reopening: %d entries, want %d", len(again), len(list))
	}

	st, body := e.req("alice", "GET", "/admin/settings/activity", nil)
	must(t, st, body, 200, "Activity log", "Created a device category", "Kids", "Created a network")
	st, body = e.req("alice", "GET", "/admin/settings/activity?area=settings", nil)
	must(t, st, body, 200, "Turned a feature on or off")
	if strings.Contains(body, "Created a device category") {
		t.Fatal("filter by area didn't filter")
	}
	st, body = e.req("alice", "GET", "/admin/settings/activity.csv", nil)
	must(t, st, body, 200, "time,user,address", "Created a device category")
	if st, _ := e.req("bob", "GET", "/admin/settings/activity", nil); st != http.StatusForbidden {
		t.Fatalf("bob saw the activity log: %d", st)
	}
	if cell("=HYPERLINK()") != "'=HYPERLINK()" {
		t.Fatal("CSV formulas not escaped")
	}
}

func TestBackupAndRestore(t *testing.T) {
	e := newCodeEnv(t)
	e.req("alice", "POST", "/code", url.Values{"name": {"homelab"}, "group": {"2"}})
	e.s.Store.Update(func(st *store.State) error {
		st.Apps = append(st.Apps, store.App{ID: "jf", Name: "Jellyfin", URL: "http://192.168.1.50:8096", Groups: []int{2}})
		return nil
	})
	e.s.Keys.NewToken("alice", "laptop", true, time.Time{})

	// Download.
	st, body := e.req("alice", "GET", "/admin/settings/backup/download", nil)
	if st != 200 {
		t.Fatalf("download: %d %s", st, body)
	}
	backup := []byte(body)
	names := tarNames(t, backup)
	for _, want := range []string{"postern/manifest.json", "postern/directory.json", "postern/state.json", "postern/keys.json", "postern/repos/homelab.git/HEAD"} {
		if !names[want] {
			t.Fatalf("backup is missing %s; has %v", want, names)
		}
	}

	// Lose things, then restore.
	e.req("alice", "POST", "/code/homelab/settings/delete", url.Values{"confirm": {"homelab"}})
	e.s.Store.Update(func(st *store.State) error { st.Apps = nil; return nil })
	if _, err := e.s.Repos.Get(context.Background(), "homelab"); err == nil {
		t.Fatal("repository not deleted")
	}
	if st, loc := e.upload("/admin/settings/restore", backup, false); st != http.StatusSeeOther || !strings.Contains(loc, "backup") {
		t.Fatalf("restore without confirming: %d %s", st, loc)
	}
	if len(e.s.Store.View().Apps) != 0 {
		t.Fatal("restored without the box ticked")
	}
	st, loc := e.upload("/admin/settings/restore", backup, true)
	if st != http.StatusSeeOther {
		t.Fatalf("restore: %d %s", st, loc)
	}
	after := e.s.Store.View()
	if a := after.App("jf"); a == nil || len(a.Groups) != 1 || a.Groups[0] != 2 {
		t.Fatalf("app after restore: %+v", e.s.Store.View().Apps)
	}
	r, err := e.s.Repos.Get(context.Background(), "homelab")
	if err != nil || len(r.Groups) != 1 || r.Groups[0] != 2 {
		t.Fatalf("repository after restore: %+v %v", r, err)
	}
	if len(e.s.Keys.Tokens("alice")) != 1 {
		t.Fatal("token not restored")
	}
	if l := e.s.audit.list("", "settings", ""); len(l) == 0 || l[0].Action != "Restored a backup" || !l[0].OK {
		t.Fatalf("restore not in the activity log: %+v", l)
	}

	// Not a backup.
	if st, _ := e.upload("/admin/settings/restore", []byte("hello"), true); st != http.StatusSeeOther {
		t.Fatal("expected a redirect with an error")
	}
	if l := e.s.audit.list("", "settings", ""); l[0].OK {
		t.Fatalf("bad file recorded as restored: %+v", l[0])
	}

	// A folder, with old backups pruned.
	dir := filepath.Join(t.TempDir(), "nas")
	os.MkdirAll(dir, 0o700)
	for _, old := range []string{"postern-backup-2020-01-01-0000.tar.gz", "postern-backup-2020-01-02-0000.tar.gz", "postern-backup-2020-01-03-0000.tar.gz"} {
		os.WriteFile(filepath.Join(dir, old), []byte("x"), 0o600)
	}
	e.req("alice", "POST", "/admin/settings/backup", url.Values{"folder": {dir}, "daily": {"1"}, "keep": {"3"}})
	if b := e.s.Store.View().Backup; b.Folder != dir || !b.Daily || b.Keep != 3 {
		t.Fatalf("settings: %+v", b)
	}
	e.req("alice", "POST", "/admin/settings/backup/now", url.Values{})
	ents, _ := os.ReadDir(dir)
	if len(ents) != 3 || ents[0].Name() != "postern-backup-2020-01-02-0000.tar.gz" {
		t.Fatalf("folder: %v", ents)
	}
	if b := e.s.Store.View().Backup; b.LastErr != "" || b.LastFile == "" {
		t.Fatalf("last backup: %+v", b)
	}
	st, body = e.req("alice", "GET", "/admin/settings/backup", nil)
	must(t, st, body, 200, "Download backup", "Restore a backup", dir)
	e.req("alice", "POST", "/admin/settings/backup", url.Values{"folder": {"relative/path"}})
	if e.s.Store.View().Backup.Folder != dir {
		t.Fatal("a relative folder was accepted")
	}
}

func tarNames(t *testing.T, b []byte) map[string]bool {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("not gzip: %v", err)
	}
	tr := tar.NewReader(gz)
	out := map[string]bool{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = true
	}
}

func (e *codeEnv) upload(path string, file []byte, confirm bool) (int, string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if confirm {
		mw.WriteField("confirm", "replace")
	}
	fw, _ := mw.CreateFormFile("backup", "backup.tar.gz")
	fw.Write(file)
	mw.Close()
	r, _ := http.NewRequest("POST", e.srv.URL+path, &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.AddCookie(e.cookies["alice"])
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(r)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location")
}

func TestSetupGuide(t *testing.T) {
	e := newCodeEnv(t)
	st, body := e.req("alice", "GET", "/", nil)
	must(t, st, body, 200, "Finish setting up Postern", "1 of 5 steps done")
	st, body = e.req("alice", "GET", "/admin/welcome", nil)
	must(t, st, body, 200, "How does Postern fit on your network?", "Watch and filter")

	if st, loc := e.req("alice", "POST", "/admin/welcome/network", url.Values{"mode": {"gateway"}}); st != http.StatusSeeOther || !strings.Contains(loc, "step=blocking") {
		t.Fatalf("network step: %d %s", st, loc)
	}
	_, body = e.req("alice", "GET", "/admin/welcome?step=network", nil)
	must(t, 200, body, 200, "Making Postern your router", "enforce: true")
	e.req("alice", "POST", "/admin/welcome/blocking", url.Values{"level": {"off"}})
	e.req("alice", "POST", "/admin/welcome/family", url.Values{"skip": {"1"}})
	st, loc := e.req("alice", "POST", "/admin/welcome/app", url.Values{"name": {"Jellyfin"}, "url": {"http://127.0.0.1:1"}, "group": {"2"}})
	if st != http.StatusSeeOther || !strings.Contains(loc, "finished") {
		t.Fatalf("app step: %d %s", st, loc)
	}
	v := e.s.Store.View()
	if v.Setup.Mode != "gateway" || len(v.Apps) != 1 || v.Apps[0].Groups[0] != 2 {
		t.Fatalf("setup: %+v apps %+v", v.Setup, v.Apps)
	}
	_, body = e.req("alice", "GET", "/", nil)
	if strings.Contains(body, "Finish setting up") {
		t.Fatal("banner still shown after finishing")
	}
	_, body = e.req("alice", "GET", "/admin/welcome", nil)
	must(t, 200, body, 200, "You're all set")
	if st, _ := e.req("bob", "GET", "/admin/welcome", nil); st != http.StatusForbidden {
		t.Fatal("bob opened the setup guide")
	}

	// Blocking levels.
	var s store.State
	if blockingLevel(s) != "off" {
		t.Fatal("no lists should be off")
	}
	s.DNS.Lists = s.DNS.ListSubs()
	for i := range s.DNS.Lists {
		s.DNS.Lists[i].Enabled = s.DNS.Lists[i].ID == "hagezi-light"
	}
	if blockingLevel(s) != "standard" {
		t.Fatalf("level = %s", blockingLevel(s))
	}
}

func TestNetStatusAndFirewallPage(t *testing.T) {
	e := newCodeEnv(t)
	st, body := e.req("bob", "GET", "/netstatus.json", nil)
	must(t, st, body, 200, `"state":"checking"`)
	e.s.checkNet(context.Background())
	if n := e.s.netNow(); n.State == "checking" || n.Label == "" || n.Detail == "" {
		t.Fatalf("after a check: %+v", n)
	}
	st, body = e.req("alice", "GET", "/admin/network", nil)
	must(t, st, body, 200, `id="netpill"`)

	st, body = e.req("alice", "GET", "/admin/firewall", nil)
	must(t, st, body, 200, "Preview only", "Why \"preview only\"?", "What the rules do", "Always on", "Show technical details")

	g := groupRules([]firewall.Rule{
		{Explain: "a", Nft: "ct state invalid drop"},
		{Explain: "b", Nft: `ip saddr @zone_iot ip daddr @zone_main drop comment "IoT to Main"`},
		{Explain: "c", Nft: `ip daddr { 10.0.0.5 } tcp dport 8096 drop comment "Jellyfin: everyone else"`},
		{Explain: "d", Nft: `ip saddr 10.0.0.9 ip daddr @home drop comment "Cam: nothing else at home"`},
		{Explain: "e", Nft: `ip saddr { 10.0.0.7 } drop comment "Blocked devices"`},
	})
	got := map[string]string{}
	for _, x := range g {
		for _, r := range x.Rules {
			got[r.Explain] = x.ID
		}
	}
	want := map[string]string{"a": "basics", "b": "networks", "c": "apps", "d": "limits", "e": "devices"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("rule %s in %s, want %s", k, got[k], v)
		}
	}
}
