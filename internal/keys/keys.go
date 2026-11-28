// Package keys stores the credentials people use for git instead of their
// password: personal access tokens (for HTTP) and SSH public keys.
// Tokens are kept only as SHA-256 hashes; the token itself is shown once.
package keys

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// TokenPrefix starts every token, so they're easy to spot (and to scan for if leaked).
const TokenPrefix = "pst_"

type Token struct {
	ID       string    `json:"id"`
	User     string    `json:"user"`
	Name     string    `json:"name"`
	Hash     string    `json:"hash"`
	Hint     string    `json:"hint"`  // last 4 characters
	Write    bool      `json:"write"` // can push (otherwise clone/fetch only)
	Created  time.Time `json:"created"`
	Expires  time.Time `json:"expires,omitempty"`
	LastUsed time.Time `json:"last_used,omitempty"`
}

func (t Token) Expired() bool { return !t.Expires.IsZero() && time.Now().After(t.Expires) }

type SSHKey struct {
	ID          string    `json:"id"`
	User        string    `json:"user"`
	Name        string    `json:"name"`
	Key         string    `json:"key"` // authorized_keys format
	Type        string    `json:"type"`
	Fingerprint string    `json:"fingerprint"` // SHA256:...
	Created     time.Time `json:"created"`
	LastUsed    time.Time `json:"last_used,omitempty"`
}

type data struct {
	Tokens []Token  `json:"tokens"`
	SSH    []SSHKey `json:"ssh"`
}

type Store struct {
	path string
	mu   sync.Mutex
	d    data
}

func Open(path string) (*Store, error) {
	s := &Store{path: path}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	return s, json.Unmarshal(raw, &s.d)
}

func (s *Store) save() error {
	raw, err := json.MarshalIndent(s.d, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(s.path+".tmp", raw, 0o600); err != nil {
		return err
	}
	return os.Rename(s.path+".tmp", s.path)
}

func randomID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func hash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// ---- tokens ----

// NewToken makes a token and returns it in full. It can't be shown again.
func (s *Store) NewToken(user, name string, write bool, expires time.Time) (string, Token, error) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" || len(name) > 60 {
		return "", Token{}, errors.New("give the token a name (up to 60 characters), like \"laptop\"")
	}
	b := make([]byte, 25)
	if _, err := rand.Read(b); err != nil {
		return "", Token{}, err
	}
	plain := TokenPrefix + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
	t := Token{ID: randomID(), User: user, Name: name, Hash: hash(plain), Hint: plain[len(plain)-4:], Write: write,
		Created: time.Now(), Expires: expires}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d.Tokens = append(s.d.Tokens, t)
	return plain, t, s.save()
}

// CheckToken returns the token's owner and whether it may push.
func (s *Store) CheckToken(plain string) (user string, write, ok bool) {
	if !strings.HasPrefix(plain, TokenPrefix) {
		return "", false, false
	}
	h := hash(plain)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.d.Tokens {
		t := &s.d.Tokens[i]
		if subtle.ConstantTimeCompare([]byte(t.Hash), []byte(h)) == 1 {
			if t.Expired() {
				return "", false, false
			}
			if time.Since(t.LastUsed) > 5*time.Minute {
				t.LastUsed = time.Now()
				s.save()
			}
			return t.User, t.Write, true
		}
	}
	return "", false, false
}

func (s *Store) Tokens(user string) []Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Token
	for _, t := range s.d.Tokens {
		if t.User == user {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// RevokeToken deletes one of user's tokens.
func (s *Store) RevokeToken(user, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, t := range s.d.Tokens {
		if t.ID == id && t.User == user {
			s.d.Tokens = append(s.d.Tokens[:i], s.d.Tokens[i+1:]...)
			return s.save()
		}
	}
	return errors.New("no such token")
}

// ---- SSH keys ----

// AddSSHKey stores a public key ("ssh-ed25519 AAAA... me@laptop").
func (s *Store) AddSSHKey(user, name, line string) (SSHKey, error) {
	pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(line)))
	if err != nil {
		return SSHKey{}, errors.New("that doesn't look like an SSH public key. Paste the contents of a file like ~/.ssh/id_ed25519.pub")
	}
	if pub.Type() == ssh.KeyAlgoDSA {
		return SSHKey{}, errors.New("DSA keys are too weak; use an ed25519 key (ssh-keygen -t ed25519)")
	}
	name = strings.Join(strings.Fields(name), " ")
	if name == "" {
		name = comment
	}
	if name == "" {
		name = "SSH key"
	}
	if len(name) > 60 {
		name = name[:60]
	}
	k := SSHKey{ID: randomID(), User: user, Name: name, Type: pub.Type(), Fingerprint: ssh.FingerprintSHA256(pub),
		Key: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), Created: time.Now()}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.d.SSH {
		if o.Fingerprint == k.Fingerprint {
			if o.User == user {
				return SSHKey{}, fmt.Errorf("you've already added this key (%s)", o.Name)
			}
			return SSHKey{}, errors.New("this key belongs to someone else's account")
		}
	}
	s.d.SSH = append(s.d.SSH, k)
	return k, s.save()
}

func (s *Store) SSHKeys(user string) []SSHKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []SSHKey
	for _, k := range s.d.SSH {
		if k.User == user {
			out = append(out, k)
		}
	}
	return out
}

func (s *Store) RemoveSSHKey(user, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, k := range s.d.SSH {
		if k.ID == id && k.User == user {
			s.d.SSH = append(s.d.SSH[:i], s.d.SSH[i+1:]...)
			return s.save()
		}
	}
	return errors.New("no such key")
}

// SSHUser finds whose key this is.
func (s *Store) SSHUser(pub ssh.PublicKey) (string, bool) {
	fp := ssh.FingerprintSHA256(pub)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.d.SSH {
		k := &s.d.SSH[i]
		if k.Fingerprint == fp {
			if time.Since(k.LastUsed) > 5*time.Minute {
				k.LastUsed = time.Now()
				s.save()
			}
			return k.User, true
		}
	}
	return "", false
}

// Path is the file tokens and keys are saved in.
func (s *Store) Path() string { return s.path }

// Reload reads the file again (after a backup is restored).
func (s *Store) Reload() error {
	n, err := Open(s.path)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.d = n.d
	s.mu.Unlock()
	return nil
}
