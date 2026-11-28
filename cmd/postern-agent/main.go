// postern-agent runs on a server that hosts your apps and reports its health
// to Postern every minute: disks, drive health (SMART), temperatures, memory,
// backups, and the containers it runs with any newer versions available.
//
// It only sends; Postern never logs in to the server.
//
//	postern-agent -config /etc/postern-agent.yaml
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"postern/internal/agent"
)

type config struct {
	Postern string `yaml:"postern"` // http://postern.home:8088
	Token   string `yaml:"token"`
	Every   string `yaml:"every"`   // 60s
	Docker  *bool  `yaml:"docker"`  // read containers from /var/run/docker.sock (default: if it exists)
	Updates *bool  `yaml:"updates"` // check registries for newer images (default true)
	SMART   *bool  `yaml:"smart"`   // run smartctl (default: if installed)
	// Controls: let Postern ask for restart/stop/start/update/logs of
	// containers (default true). Nothing else can be asked for.
	Controls *bool `yaml:"controls"`
	// Skip these mount points (in addition to system ones).
	SkipMounts []string       `yaml:"skip_mounts"`
	Backups    []backupConfig `yaml:"backups"`
}

type backupConfig struct {
	Name string `yaml:"name"`
	// One of these:
	Restic *struct {
		Repo         string `yaml:"repo"`
		PasswordFile string `yaml:"password_file"`
	} `yaml:"restic"`
	Borg *struct {
		Repo           string `yaml:"repo"`
		PassphraseFile string `yaml:"passphrase_file"`
	} `yaml:"borg"`
	Path string `yaml:"path"` // a folder (newest file inside) or a file (its time)
}

func on(b *bool, def bool) bool {
	if b == nil {
		return def
	}
	return *b
}

func main() {
	path := flag.String("config", "/etc/postern-agent.yaml", "config file")
	once := flag.Bool("once", false, "print one report and exit (for testing)")
	flag.Parse()
	raw, err := os.ReadFile(*path)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	var cfg config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("config: %v", err)
	}
	every := time.Minute
	if cfg.Every != "" {
		if d, err := time.ParseDuration(cfg.Every); err == nil && d >= 15*time.Second {
			every = d
		}
	}
	c := newCollector(cfg)
	if *once {
		r := c.collect(context.Background())
		out, _ := json.MarshalIndent(r, "", "  ")
		fmt.Println(string(out))
		return
	}
	if cfg.Postern == "" || !strings.HasPrefix(cfg.Token, agent.TokenPrefix) {
		log.Fatalf("config: set postern (Postern's address) and token (from Postern → Apps → Servers)")
	}
	log.Printf("postern-agent: reporting to %s every %s", cfg.Postern, every)
	if c.controls() {
		log.Printf("postern-agent: container controls on (set controls: false to turn off)")
		go runControls(cfg)
	}
	for {
		ctx, cancel := context.WithTimeout(context.Background(), every)
		r := c.collect(ctx)
		if err := send(ctx, cfg, r); err != nil {
			log.Printf("send: %v", err)
		}
		cancel()
		time.Sleep(every)
	}
}

var client = &http.Client{Timeout: 20 * time.Second}

func send(ctx context.Context, cfg config, r agent.Report) error {
	body, _ := json.Marshal(r)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(cfg.Postern, "/")+"/api/agent/report", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Postern answered HTTP %d", resp.StatusCode)
	}
	return nil
}
