package store

import "time"

// Homelab extras: things for the people using Postern (announcements,
// requests, status), and for the admin (maintenance, game servers, app
// servers with an agent, guest Wi-Fi, the weekly report, home widgets).

// Announcement is a banner on everyone's home page.
type Announcement struct {
	ID      string    `json:"id"`
	Text    string    `json:"text"`
	Level   string    `json:"level,omitempty"`  // "info" (default), "good", "warn"
	Groups  []int     `json:"groups,omitempty"` // who sees it; empty = everyone
	Until   time.Time `json:"until,omitempty"`  // hidden after this; zero = until removed
	Created time.Time `json:"created"`
	By      string    `json:"by"`
}

// Active says whether the banner still shows.
func (a Announcement) Active(now time.Time) bool { return a.Until.IsZero() || now.Before(a.Until) }

// Request is something a person asked the admins for.
type Request struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"` // media, account, help, other
	Text      string    `json:"text"`
	By        string    `json:"by"`
	Status    string    `json:"status"` // open, done, declined
	Reply     string    `json:"reply,omitempty"`
	RepliedBy string    `json:"replied_by,omitempty"`
	Created   time.Time `json:"created"`
	Updated   time.Time `json:"updated"`
}

// RequestKinds are the choices on the Requests page.
var RequestKinds = []struct{ ID, Label string }{
	{"media", "A movie, show or music"},
	{"account", "An account or access to an app"},
	{"help", "Help with something"},
	{"other", "Something else"},
}

// RequestKindLabel is the words for a request kind.
func RequestKindLabel(id string) string {
	for _, k := range RequestKinds {
		if k.ID == id {
			return k.Label
		}
	}
	return "Something else"
}

// Maintenance is planned downtime: checks during it don't count as outages,
// and people see a notice on their home page.
type Maintenance struct {
	ID      string    `json:"id"`
	Apps    []string  `json:"apps,omitempty"` // app ids; empty = every app
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Note    string    `json:"note,omitempty"`
	By      string    `json:"by"`
	Created time.Time `json:"created"`
}

// Covers says whether the window applies to an app at a time.
func (m Maintenance) Covers(app string, t time.Time) bool {
	if t.Before(m.From) || !t.Before(m.To) {
		return false
	}
	if len(m.Apps) == 0 {
		return true
	}
	for _, a := range m.Apps {
		if a == app {
			return true
		}
	}
	return false
}

// InMaintenance is the window covering an app right now, if any.
func (s *State) InMaintenance(app string, t time.Time) *Maintenance {
	for i := range s.Maintenance {
		if s.Maintenance[i].Covers(app, t) {
			return &s.Maintenance[i]
		}
	}
	return nil
}

// GameServer is a game server friends play on.
type GameServer struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Kind    string    `json:"kind"`    // minecraft, source, tcp, udp
	Address string    `json:"address"` // host:port
	Groups  []int     `json:"groups,omitempty"`
	Note    string    `json:"note,omitempty"` // how to join, shown to players
	Created time.Time `json:"created"`
}

// GameKinds are the game server types Postern can ask for players.
var GameKinds = []struct{ ID, Label, Port string }{
	{"minecraft", "Minecraft (Java)", "25565"},
	{"source", "Steam / Source games (Valheim, CS, Rust, ARK…)", "27015"},
	{"tcp", "Other: just check it answers (TCP)", ""},
}

// AgentServer is a machine running postern-agent, which reports disks,
// temperatures, backups and container updates.
type AgentServer struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	TokenHash string    `json:"token_hash"` // sha256 of the agent's token
	Created   time.Time `json:"created"`
	// Warn levels; zero = defaults (90 % disk, 80 °C, backups 2 days).
	DiskPct     int `json:"disk_pct,omitempty"`
	TempC       int `json:"temp_c,omitempty"`
	BackupHours int `json:"backup_hours,omitempty"`
}

func (a AgentServer) DiskWarn() int {
	if a.DiskPct <= 0 {
		return 90
	}
	return a.DiskPct
}

func (a AgentServer) TempWarn() int {
	if a.TempC <= 0 {
		return 80
	}
	return a.TempC
}

func (a AgentServer) BackupWarn() time.Duration {
	if a.BackupHours <= 0 {
		return 48 * time.Hour
	}
	return time.Duration(a.BackupHours) * time.Hour
}

// GuestWiFi is the guest network, shown as a QR code to scan.
type GuestWiFi struct {
	SSID     string `json:"ssid,omitempty"`
	Password string `json:"password,omitempty"`
	Security string `json:"security,omitempty"` // WPA (default), WEP, nopass
	Hidden   bool   `json:"hidden,omitempty"`
	// Devices found in this address range (e.g. 192.168.50.0/24) go into Category.
	Range    string `json:"range,omitempty"`
	Category string `json:"category,omitempty"`
	// Show on everyone's home page, not only for admins.
	Everyone bool `json:"everyone,omitempty"`
}

// WeeklyReport is the summary sent to admins once a week.
type WeeklyReport struct {
	Off      bool      `json:"off,omitempty"`
	Weekday  int       `json:"weekday"` // 0 = Sunday
	Hour     int       `json:"hour"`    // local time
	LastSent time.Time `json:"last_sent,omitempty"`
}

// Widgets are the extras on the home page.
type Widgets struct {
	WhoHome         bool `json:"who_home,omitempty"`
	WhoHomeEveryone bool `json:"who_home_everyone,omitempty"`
	NowPlaying      bool `json:"now_playing,omitempty"`
	Downloads       bool `json:"downloads,omitempty"`
	Games           bool `json:"games,omitempty"` // game servers (on by default once you add one)
}

// Watch is extra things Postern keeps an eye on.
type Watch struct {
	Hosts []string `json:"hosts,omitempty"` // HTTPS names and domains to check for expiry
	// Speed tests against Cloudflare's speed servers; zero = every 6 hours.
	SpeedHours int  `json:"speed_hours,omitempty"`
	SpeedOff   bool `json:"speed_off,omitempty"`
}

func (w Watch) SpeedEvery() time.Duration {
	if w.SpeedHours <= 0 {
		return 6 * time.Hour
	}
	return time.Duration(w.SpeedHours) * time.Hour
}

// HTTPS is Postern's own certificate (Let's Encrypt, checked through your
// DNS provider) and the names it answers on.
type HTTPS struct {
	On       bool              `json:"on,omitempty"`
	Domain   string            `json:"domain,omitempty"`   // example.com: Postern gets *.example.com
	Name     string            `json:"name,omitempty"`     // Postern's own name under it; "" = "postern"
	Provider string            `json:"provider,omitempty"` // dnsprov id
	Creds    map[string]string `json:"creds,omitempty"`
	Email    string            `json:"email,omitempty"`
	Port     int               `json:"port,omitempty"` // 0 = 443
	Staging  bool              `json:"staging,omitempty"`
	Redirect bool              `json:"redirect,omitempty"` // answer on port 80 and send people to HTTPS
	SetDNS   bool              `json:"set_dns,omitempty"`  // point the names at Postern at the DNS provider
	LastTry  time.Time         `json:"last_try,omitempty"`
	LastErr  string            `json:"last_err,omitempty"`
}

func (h HTTPS) Host() string {
	n := h.Name
	if n == "" {
		n = "postern"
	}
	return n + "." + h.Domain
}

func (h HTTPS) ListenPort() int {
	if h.Port <= 0 {
		return 443
	}
	return h.Port
}
