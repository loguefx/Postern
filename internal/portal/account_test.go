package portal

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestTokensAndSSH(t *testing.T) {
	e := newCodeEnv(t)
	os.MkdirAll(e.work, 0o755)
	e.req("alice", "POST", "/code", url.Values{"name": {"keyed"}, "group": {"2"}})

	// Bob makes a push token and a read-only token.
	st, body := e.req("bob", "POST", "/account/tokens", url.Values{"name": {"laptop"}, "access": {"write"}, "days": {"90"}})
	must(t, st, body, 200, "Copy it now")
	push := regexp.MustCompile(`pst_[a-z2-7]+`).FindString(body)
	_, body = e.req("bob", "POST", "/account/tokens", url.Values{"name": {"ci"}, "access": {"read"}, "days": {"0"}})
	read := regexp.MustCompile(`pst_[a-z2-7]+`).FindString(body)
	if push == "" || read == "" || push == read {
		t.Fatalf("tokens %q %q", push, read)
	}
	st, body = e.req("bob", "GET", "/account", nil)
	must(t, st, body, 200, "laptop", "read and push", "read only", "never used")
	if strings.Contains(body, push) {
		t.Fatal("token shown again")
	}

	// Push with the token (any username works with a token).
	clone := filepath.Join(e.work, "keyed")
	e.mustGit(e.work, "clone", e.gitURL("whoever", push, "keyed"), clone)
	e.mustGit(clone, "switch", "-c", "main")
	os.WriteFile(filepath.Join(clone, "a.txt"), []byte("a\n"), 0o644)
	e.mustGit(clone, "add", ".")
	e.mustGit(clone, "commit", "-m", "First")
	e.mustGit(clone, "push", "-u", "origin", "main")

	// The read-only token clones but can't push.
	ro := filepath.Join(e.work, "ro")
	e.mustGit(e.work, "clone", e.gitURL("bob", read, "keyed"), ro)
	os.WriteFile(filepath.Join(ro, "b.txt"), []byte("b\n"), 0o644)
	e.mustGit(ro, "add", ".")
	e.mustGit(ro, "commit", "-m", "Sneaky")
	if out, err := e.git(ro, "push"); err == nil {
		t.Fatalf("read-only token pushed:\n%s", out)
	}

	// Tokens-only mode refuses passwords; tokens still work.
	e.req("alice", "POST", "/code/settings", url.Values{"tokens_only": {"1"}})
	if out, err := e.git(e.work, "clone", e.gitURL("bob", testPassword, "keyed"), filepath.Join(e.work, "pw")); err == nil {
		t.Fatalf("password accepted in tokens-only mode:\n%s", out)
	}
	e.mustGit(clone, "pull")

	// Revoke the push token.
	ids := regexp.MustCompile(`/account/tokens/([0-9a-f]+)/revoke`).FindAllStringSubmatch(body, -1)
	for _, id := range ids {
		e.req("bob", "POST", "/account/tokens/"+id[1]+"/revoke", nil)
	}
	if out, err := e.git(clone, "pull"); err == nil {
		t.Fatalf("revoked token still works:\n%s", out)
	}
	if st, _ := e.req("carol", "POST", "/account/tokens/"+ids[0][1]+"/revoke", nil); st != http.StatusSeeOther {
		t.Fatalf("revoking someone else's token: %d", st)
	}

	// SSH: add a key, then clone and push with it.
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("no ssh client")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "bob@test")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(e.work, "id_ed25519")
	os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600)
	spub, _ := ssh.NewPublicKey(pub)
	st, loc := e.req("bob", "POST", "/account/ssh", url.Values{"name": {"desk"}, "key": {string(ssh.MarshalAuthorizedKey(spub))}})
	must(t, st, loc, http.StatusSeeOther)
	if st, _ := e.req("carol", "POST", "/account/ssh", url.Values{"key": {string(ssh.MarshalAuthorizedKey(spub))}}); st != http.StatusSeeOther {
		t.Fatal("expected a redirect")
	}
	if len(e.s.Keys.SSHKeys("carol")) != 0 {
		t.Fatal("the same key was added to a second account")
	}
	addr, _ := e.s.SSH.Status()
	sshURL := "ssh://git@127.0.0.1:" + portOf(addr) + "/keyed.git"
	gitSSH := "ssh -i '" + filepath.ToSlash(keyFile) + "' -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o LogLevel=ERROR"
	sshGit := func(dir string, args ...string) (string, error) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_SSH_COMMAND="+gitSSH, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull,
			"GIT_AUTHOR_NAME=Bob", "GIT_AUTHOR_EMAIL=b@x", "GIT_COMMITTER_NAME=Bob", "GIT_COMMITTER_EMAIL=b@x")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	viaSSH := filepath.Join(e.work, "viassh")
	if out, err := sshGit(e.work, "clone", sshURL, viaSSH); err != nil {
		t.Fatalf("ssh clone: %v\n%s", err, out)
	}
	os.WriteFile(filepath.Join(viaSSH, "c.txt"), []byte("c\n"), 0o644)
	sshGit(viaSSH, "add", ".")
	sshGit(viaSSH, "commit", "-m", "Over SSH")
	if out, err := sshGit(viaSSH, "push"); err != nil {
		t.Fatalf("ssh push: %v\n%s", err, out)
	}
	st, body = e.req("bob", "GET", "/code/keyed/commits", nil)
	must(t, st, body, 200, "Over SSH")
	st, body = e.req("bob", "GET", "/code/keyed", nil)
	must(t, st, body, 200, sshURL)
	// Carol has no key and no access.
	if out, err := sshGit(e.work, "clone", "ssh://git@127.0.0.1:"+portOf(addr)+"/nope.git", filepath.Join(e.work, "nope")); err == nil {
		t.Fatalf("clone of a missing repo worked:\n%s", out)
	}
}
