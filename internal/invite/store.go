// Package invite stores invite links: signed-up-by-link accounts that land in a group.
package invite

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type Invite struct {
	Token     string    `json:"token"`
	GroupID   int       `json:"group_id"` // LLDAP group id
	Note      string    `json:"note,omitempty"`
	CreatedBy string    `json:"created_by"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires"`
	MaxUses   int       `json:"max_uses"` // 0 = unlimited
	Uses      int       `json:"uses"`
	UsedBy    []string  `json:"used_by,omitempty"`
}

func (i Invite) Valid(now time.Time) bool {
	return now.Before(i.Expires) && (i.MaxUses == 0 || i.Uses < i.MaxUses)
}

var ErrInvalid = errors.New("invite expired, used up, or unknown")

// Store is a small JSON-file-backed invite list. Writes are atomic (tmp + rename).
type Store struct {
	mu    sync.Mutex
	path  string
	items map[string]*Invite
}

func Open(path string) (*Store, error) {
	s := &Store{path: path, items: map[string]*Invite{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*Invite
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, i := range list {
		s.items[i.Token] = i
	}
	return s, nil
}

func (s *Store) sortedLocked() []*Invite {
	list := make([]*Invite, 0, len(s.items))
	for _, i := range s.items {
		list = append(list, i)
	}
	sort.Slice(list, func(a, b int) bool { return list[a].Created.After(list[b].Created) })
	return list
}

func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(s.sortedLocked(), "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) Create(groupID int, note, by string, ttl time.Duration, maxUses int) (Invite, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return Invite{}, err
	}
	now := time.Now()
	inv := &Invite{
		Token: base64.RawURLEncoding.EncodeToString(b), GroupID: groupID, Note: note,
		CreatedBy: by, Created: now, Expires: now.Add(ttl), MaxUses: maxUses,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[inv.Token] = inv
	return *inv, s.saveLocked()
}

func (s *Store) Get(token string) (Invite, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.items[token]
	if !ok {
		return Invite{}, false
	}
	return *i, true
}

func (s *Store) List() []Invite {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Invite
	for _, i := range s.sortedLocked() {
		out = append(out, *i)
	}
	return out
}

// Consume takes one use of the invite. Call it before creating the account,
// and Refund if creation fails, so two people can't race past MaxUses.
func (s *Store) Consume(token, user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.items[token]
	if !ok || !i.Valid(time.Now()) {
		return ErrInvalid
	}
	i.Uses++
	i.UsedBy = append(i.UsedBy, user)
	return s.saveLocked()
}

func (s *Store) Refund(token, user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.items[token]
	if !ok {
		return
	}
	if i.Uses > 0 {
		i.Uses--
	}
	for k := len(i.UsedBy) - 1; k >= 0; k-- {
		if i.UsedBy[k] == user {
			i.UsedBy = append(i.UsedBy[:k], i.UsedBy[k+1:]...)
			break
		}
	}
	_ = s.saveLocked()
}

func (s *Store) Revoke(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, token)
	return s.saveLocked()
}

// Path is the file invites are saved in.
func (s *Store) Path() string { return s.path }

// Reload reads the file again (after a backup is restored).
func (s *Store) Reload() error {
	n, err := Open(s.path)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.items = n.items
	s.mu.Unlock()
	return nil
}
