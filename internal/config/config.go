// Package config loads postern.yaml: how Postern connects to things.
// What Postern manages (groups, apps, devices, categories) lives in the UI,
// stored in LLDAP and data/state.json.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server    Server    `yaml:"server"`
	Directory Directory `yaml:"directory"`
	LDAPProxy LDAPProxy `yaml:"ldap_proxy"`
	Firewall  Firewall  `yaml:"firewall"`
	DNS       DNS       `yaml:"dns"`
	Actions   Actions   `yaml:"actions"`
	SSH       SSH       `yaml:"ssh"`
}

// SSH serves git clone and push over SSH, signed in with keys people add on their Account page.
type SSH struct {
	Enabled *bool  `yaml:"enabled"` // default true
	Listen  string `yaml:"listen"`  // default ":2222"
}

func (s SSH) On() bool { return s.Enabled == nil || *s.Enabled }

// Actions runs the CI workflows in .github/workflows of hosted repositories.
type Actions struct {
	// Executor: "auto" (Docker if installed, else off), "docker", "shell"
	// (runs steps directly on this machine; only for repositories you trust) or "off".
	Executor string `yaml:"executor"`
}

// DNS is Postern's name server for the network. Point your router's DHCP
// "DNS server" at Postern to see which sites each device looks up.
type DNS struct {
	Enabled  *bool  `yaml:"enabled"`   // default true
	Listen   string `yaml:"listen"`    // default ":53"
	KeepDays int    `yaml:"keep_days"` // how long to keep lookup history (default 30)
}

func (d DNS) On() bool { return d.Enabled == nil || *d.Enabled }

type Server struct {
	Listen  string `yaml:"listen"`
	DataDir string `yaml:"data_dir"`
}

type Directory struct {
	URL               string `yaml:"url"`     // LLDAP's LDAP port as Postern reaches it
	APIURL            string `yaml:"api_url"` // LLDAP's HTTP/GraphQL API
	BaseDN            string `yaml:"base_dn"`
	AdminUser         string `yaml:"admin_user"`
	AdminDN           string `yaml:"admin_dn"`
	AdminPasswordFile string `yaml:"admin_password_file"`
}

// LDAPProxy is the LDAP address your apps use. Postern forwards it to LLDAP and
// records which app signed whom in, so it can show directory usage per app.
type LDAPProxy struct {
	Listen        string `yaml:"listen"`         // e.g. ":3890"
	AdvertiseHost string `yaml:"advertise_host"` // shown to you as the server address; auto-detected if empty
}

type Firewall struct {
	// Enforce applies the generated nftables rules. Only turn this on when Postern
	// runs on the box that routes your network (gateway mode).
	Enforce bool   `yaml:"enforce"`
	LAN     string `yaml:"lan"`  // e.g. 192.168.0.0/24; auto-detected if empty
	Scan    *bool  `yaml:"scan"` // discover devices on the LAN (default true)
}

func (f Firewall) ScanEnabled() bool { return f.Scan == nil || *f.Scan }

func (d Directory) AdminPassword() (string, error) {
	b, err := os.ReadFile(d.AdminPasswordFile)
	return strings.TrimSpace(string(b)), err
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if c.Server.Listen == "" {
		c.Server.Listen = ":8088"
	}
	if c.Server.DataDir == "" {
		c.Server.DataDir = "./data"
	}
	if c.Directory.AdminUser == "" {
		c.Directory.AdminUser = "admin"
	}
	if c.SSH.Listen == "" {
		c.SSH.Listen = ":2222"
	}
	if c.DNS.Listen == "" {
		c.DNS.Listen = ":53"
	}
	if c.DNS.KeepDays <= 0 {
		c.DNS.KeepDays = 30
	}
	if c.LDAPProxy.Listen == "" {
		c.LDAPProxy.Listen = ":3890"
	}
	if c.Directory.APIURL == "" || c.Directory.URL == "" || c.Directory.BaseDN == "" {
		return nil, fmt.Errorf("%s: directory.url, directory.api_url and directory.base_dn are required", path)
	}
	return &c, nil
}

func (c *Config) SecretsDir() string { return filepath.Join(c.Server.DataDir, "secrets") }
func (c *Config) StatePath() string  { return filepath.Join(c.Server.DataDir, "state.json") }
