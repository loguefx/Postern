// Package store keeps Postern's own state (apps, device categories, devices)
// in one JSON file, written atomically. People and groups live in LLDAP.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"postern/internal/dns"
	"postern/internal/notify"
)

type App struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	URL    string `json:"url"`
	Kind   string `json:"kind,omitempty"` // "jellyfin", or "" for anything else (picks the setup guide)
	Groups []int  `json:"groups"`         // LLDAP group ids allowed to see and reach it
	// ServiceLogin is the directory account this app signs in with, if you made one.
	ServiceLogin string    `json:"service_login,omitempty"`
	Created      time.Time `json:"created"`
	// Public: shown on the status page anyone can open without signing in.
	Public bool `json:"public,omitempty"`
	// Widget: how Postern reads the app for home page widgets (now playing,
	// downloads). Kind says which API; the key or login is kept here.
	WidgetKind string `json:"widget_kind,omitempty"` // jellyfin, qbittorrent, sabnzbd
	APIKey     string `json:"api_key,omitempty"`
	APIUser    string `json:"api_user,omitempty"`
	// Subdomain: Postern answers https://<subdomain>.<your domain> and passes it to the app.
	Subdomain string `json:"subdomain,omitempty"`
}

// Policy is what a device category may do on the network.
type Policy string

const (
	PolicyFull     Policy = "full"     // internet + everything on the LAN (subject to app rules)
	PolicyInternet Policy = "internet" // internet only, no LAN
	PolicyLAN      Policy = "lan"      // LAN only, no internet
	PolicyBlocked  Policy = "blocked"  // nothing
)

var Policies = []Policy{PolicyFull, PolicyInternet, PolicyLAN, PolicyBlocked}

func (p Policy) Valid() bool {
	for _, q := range Policies {
		if p == q {
			return true
		}
	}
	return false
}

func (p Policy) Label() string {
	switch p {
	case PolicyFull:
		return "Internet and home network"
	case PolicyInternet:
		return "Internet only"
	case PolicyLAN:
		return "Home network only"
	case PolicyBlocked:
		return "Blocked"
	}
	return string(p)
}

type Category struct {
	ID     string        `json:"id"`
	Name   string        `json:"name"`
	Policy Policy        `json:"policy"`
	Rules  CategoryRules `json:"rules,omitempty"`
}

type Device struct {
	MAC       string    `json:"mac"`
	IP        string    `json:"ip"`
	Hostname  string    `json:"hostname,omitempty"` // from reverse DNS
	Name      string    `json:"name,omitempty"`     // your label
	Category  string    `json:"category,omitempty"` // category id; "" = uncategorized
	Owner     string    `json:"owner,omitempty"`    // directory user id
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	// PausedUntil turns the device's internet off until then (Forever = until turned back on).
	PausedUntil time.Time `json:"paused_until,omitempty"`
	// Zone is the network (VLAN) the device belongs on; "" = the main network.
	Zone string `json:"zone,omitempty"`
	// OnlySee, if set, limits which devices (by MAC) this one may reach at home.
	OnlySee []string `json:"only_see,omitempty"`
	// Names the device gives itself: in its DHCP request (what your router
	// shows), in mDNS announcements, and as a Windows computer name.
	DHCPName  string `json:"dhcp_name,omitempty"`
	Announced string `json:"announced,omitempty"`
	NetBIOS   string `json:"netbios,omitempty"`
	Model     string `json:"model,omitempty"` // e.g. "Google TV Streamer"
	// Vendor is the maker, from the first half of the MAC address.
	Vendor string `json:"vendor,omitempty"`
	// Wake shows a Wake-on-LAN button on the home page (for admins).
	Wake bool `json:"wake,omitempty"`
	// Allowed: an admin looked at this device and said it belongs here.
	Allowed bool `json:"allowed,omitempty"`
}

func (d Device) Label() string {
	if d.Name != "" {
		return d.Name
	}
	host := cleanHost(d.Hostname)
	// Real names first, in the order your router would pick them…
	for _, n := range []string{d.DHCPName, d.Announced, d.NetBIOS, host} {
		if n != "" && !GenericName(n) {
			return n
		}
	}
	// …then what kind of device it is…
	switch {
	case d.Model != "" && d.Vendor != "" && !strings.Contains(strings.ToLower(d.Model), strings.ToLower(firstWord(d.Vendor))):
		return d.Vendor + " " + d.Model
	case d.Model != "":
		return d.Model
	}
	// …then generic names, the maker, or the address.
	for _, n := range []string{d.DHCPName, d.Announced, host} {
		if n != "" {
			return n
		}
	}
	if d.Vendor != "" && d.Vendor != "Private address" {
		return d.Vendor + " device"
	}
	if d.Vendor == "Private address" {
		return "Phone or laptop (" + d.IP + ")"
	}
	return d.IP
}

// AlsoKnownAs lists the other names the device goes by, for its page.
func (d Device) AlsoKnownAs() []string {
	label := d.Label()
	seen := map[string]bool{strings.ToLower(label): true}
	var out []string
	for _, n := range []string{d.DHCPName, d.Announced, d.NetBIOS, cleanHost(d.Hostname)} {
		if n != "" && !seen[strings.ToLower(n)] {
			seen[strings.ToLower(n)] = true
			out = append(out, n)
		}
	}
	return out
}

func cleanHost(h string) string {
	h = strings.TrimSuffix(h, ".")
	for _, suf := range []string{".local", ".lan", ".home", ".localdomain"} {
		h = strings.TrimSuffix(h, suf)
	}
	return h
}

func firstWord(s string) string {
	w, _, _ := strings.Cut(s, " ")
	return w
}

// GenericNameFunc decides whether a name says nothing ("Android-5"); set by
// the firewall package, which knows the patterns.
var GenericNameFunc func(string) bool

func GenericName(n string) bool { return GenericNameFunc != nil && GenericNameFunc(n) }

type State struct {
	Apps       []App      `json:"apps"`
	Categories []Category `json:"categories"`
	Devices    []Device   `json:"devices"`
	// Unknown is the policy for devices with no category.
	UnknownPolicy Policy          `json:"unknown_policy,omitempty"`
	DNS           DNSSettings     `json:"dns"`
	Code          CodeSettings    `json:"code"`
	Notify        notify.Settings `json:"notify"`
	// PausedPeople have no internet on any of their devices until the time given.
	PausedPeople map[string]time.Time `json:"paused_people,omitempty"`
	// Zones are your networks (VLANs); ZoneLinks say which may reach which.
	Zones     []Zone     `json:"zones,omitempty"`
	ZoneLinks []ZoneLink `json:"zone_links,omitempty"`

	Announcements []Announcement      `json:"announcements,omitempty"`
	Dismissed     map[string][]string `json:"dismissed,omitempty"` // user -> announcement ids
	Requests      []Request           `json:"requests,omitempty"`
	Maintenance   []Maintenance       `json:"maintenance,omitempty"`
	GameServers   []GameServer        `json:"game_servers,omitempty"`
	Agents        []AgentServer       `json:"agents,omitempty"`
	GuestWiFi     GuestWiFi           `json:"guest_wifi"`
	Report        WeeklyReport        `json:"report"`
	Widgets       Widgets             `json:"widgets"`
	Watch         Watch               `json:"watch"`
	HTTPS         HTTPS               `json:"https"`

	Features Features `json:"features"`
	Backup   Backup   `json:"backup"`
	Setup    Setup    `json:"setup"`
}

// Backup is where and how often Postern copies itself somewhere safe.
type Backup struct {
	Folder   string    `json:"folder,omitempty"` // a folder or mounted network share
	Daily    bool      `json:"daily,omitempty"`
	Keep     int       `json:"keep,omitempty"` // how many backups to keep in the folder; 0 = 7
	LastAt   time.Time `json:"last_at,omitempty"`
	LastFile string    `json:"last_file,omitempty"`
	LastErr  string    `json:"last_err,omitempty"`
}

// KeepCount is how many backups stay in the folder.
func (b Backup) KeepCount() int {
	if b.Keep <= 0 {
		return 7
	}
	return b.Keep
}

// Setup remembers the setup guide: which steps are done, and the choices made.
type Setup struct {
	Done    map[string]bool `json:"done,omitempty"`
	Skipped bool            `json:"skipped,omitempty"` // the guide was closed for good
	Mode    string          `json:"mode,omitempty"`    // "dns" (watch and filter) or "gateway" (Postern is the router)
}

// Features are optional parts of Postern, switched on in Settings.
type Features struct {
	VLANs bool `json:"vlans,omitempty"` // separate networks (VLANs) on the network map
}

// CodeSettings are choices for the Code section.
type CodeSettings struct {
	TokensOnly bool `json:"tokens_only,omitempty"` // git refuses passwords; tokens and SSH keys only
}

// DNSSettings are the network name server's choices, made on the Traffic page.
type DNSSettings struct {
	Upstreams []string `json:"upstreams,omitempty"` // where lookups go; empty = Postern's defaults
	Blocked   []string `json:"blocked,omitempty"`   // sites nobody on the network can look up
	Allowed   []string `json:"allowed,omitempty"`   // never blocked, whatever a list says

	Lists       []dns.List    `json:"lists,omitempty"`         // block list subscriptions
	Suffix      string        `json:"suffix,omitempty"`        // home domain for local names; "" = "home"
	NoAutoNames bool          `json:"no_auto_names,omitempty"` // don't name apps and devices automatically
	Records     []LocalRecord `json:"records,omitempty"`       // names you add yourself
}

// HomeSuffix is the domain local names end in ("jellyfin.home").
func (s DNSSettings) HomeSuffix() string {
	if s.Suffix == "" {
		return "home"
	}
	return s.Suffix
}

func (s *State) App(id string) *App {
	for i := range s.Apps {
		if s.Apps[i].ID == id {
			return &s.Apps[i]
		}
	}
	return nil
}

func (s *State) Category(id string) *Category {
	for i := range s.Categories {
		if s.Categories[i].ID == id {
			return &s.Categories[i]
		}
	}
	return nil
}

func (s *State) Device(mac string) *Device {
	for i := range s.Devices {
		if s.Devices[i].MAC == mac {
			return &s.Devices[i]
		}
	}
	return nil
}

// PolicyFor is the network policy that applies to a device.
func (s *State) PolicyFor(d Device) Policy {
	if c := s.Category(d.Category); c != nil {
		return c.Policy
	}
	if s.UnknownPolicy != "" {
		return s.UnknownPolicy
	}
	return PolicyFull
}

type Store struct {
	mu    sync.Mutex
	path  string
	state State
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
	if err := json.Unmarshal(raw, &s.state); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// View gives read access to a consistent copy of the state.
func (s *Store) View() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, _ := json.Marshal(s.state) // deep copy
	var c State
	_ = json.Unmarshal(raw, &c)
	return c
}

// Update changes the state and saves it; if fn returns an error nothing is saved.
func (s *Store) Update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, _ := json.Marshal(s.state)
	var draft State
	_ = json.Unmarshal(raw, &draft)
	if err := fn(&draft); err != nil {
		return err
	}
	out, err := json.MarshalIndent(draft, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.state = draft
	return nil
}

func NewID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Path is the file the state is saved in.
func (s *Store) Path() string { return s.path }

// Replace swaps in a whole state (used when restoring a backup) and saves it.
func (s *Store) Replace(st State) error {
	return s.Update(func(draft *State) error { *draft = st; return nil })
}
