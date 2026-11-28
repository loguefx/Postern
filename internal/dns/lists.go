package dns

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// List is a block list Postern downloads and keeps up to date.
type List struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	URL     string    `json:"url"`
	Kind    string    `json:"kind,omitempty"` // ads, threats, adult, gambling, custom
	Enabled bool      `json:"enabled"`
	Count   int       `json:"count,omitempty"`
	Updated time.Time `json:"updated,omitempty"`
	Err     string    `json:"error,omitempty"`
}

// PresetLists are ready to switch on. Big lists use a lot of memory, so they say so.
var PresetLists = []List{
	{ID: "hagezi-light", Name: "Ads and trackers, light (HaGeZi Light)", Kind: "ads",
		URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt"},
	{ID: "hagezi-pro", Name: "Ads, trackers and more (HaGeZi Pro)", Kind: "ads",
		URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"},
	{ID: "stevenblack", Name: "Ads and malware (StevenBlack)", Kind: "ads",
		URL: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"},
	{ID: "oisd-small", Name: "Ads, careful about false blocks (OISD small)", Kind: "ads",
		URL: "https://small.oisd.nl/domainswild2"},
	{ID: "hagezi-tif", Name: "Malware, phishing and scams (HaGeZi Threat Intelligence, large)", Kind: "threats",
		URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt"},
	{ID: "hagezi-nsfw", Name: "Adult sites (HaGeZi NSFW)", Kind: "adult",
		URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt"},
	{ID: "hagezi-gambling", Name: "Gambling (HaGeZi)", Kind: "gambling",
		URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling-onlydomains.txt"},
}

// Lists downloads block lists and keeps their domains on disk and in memory.
type Lists struct {
	dir    string
	client *http.Client

	mu      sync.Mutex
	domains map[string][]string // list id -> domains
}

func OpenLists(dir string) (*Lists, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Lists{dir: dir, client: &http.Client{Timeout: 2 * time.Minute}, domains: map[string][]string{}}, nil
}

var listIDRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

func (l *Lists) path(id string) string { return filepath.Join(l.dir, id+".txt") }

// Domains returns a list's domains, from memory or from the copy on disk.
func (l *Lists) Domains(id string) []string {
	if !listIDRe.MatchString(id) {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if d, ok := l.domains[id]; ok {
		return d
	}
	f, err := os.Open(l.path(id))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	l.domains[id] = out
	return out
}

// Forget drops a list that was switched off, to free memory.
func (l *Lists) Forget(id string) {
	l.mu.Lock()
	delete(l.domains, id)
	l.mu.Unlock()
}

// Update downloads a list and returns how many domains it has.
func (l *Lists) Update(ctx context.Context, id, url string) (int, error) {
	if !listIDRe.MatchString(id) {
		return 0, errors.New("bad list id")
	}
	if !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://") {
		return 0, errors.New("use an https:// address")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "Postern")
	resp, err := l.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	domains := ParseList(io.LimitReader(resp.Body, 100<<20))
	if len(domains) == 0 {
		return 0, errors.New("the list was empty, or not a list of domains")
	}
	tmp := l.path(id) + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return 0, err
	}
	w := bufio.NewWriter(f)
	for _, d := range domains {
		w.WriteString(d + "\n")
	}
	w.Flush()
	f.Close()
	if err := os.Rename(tmp, l.path(id)); err != nil {
		return 0, err
	}
	l.mu.Lock()
	l.domains[id] = domains
	l.mu.Unlock()
	return len(domains), nil
}

// ParseList reads hosts files ("0.0.0.0 ads.example"), plain domain lists,
// wildcard lists ("*.ads.example") and adblock-style rules ("||ads.example^").
func ParseList(r io.Reader) []string {
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '!' || line[0] == '[' {
			continue
		}
		if i := strings.IndexAny(line, "#"); i > 0 {
			line = strings.TrimSpace(line[:i])
		}
		if strings.HasPrefix(line, "@@") { // adblock exceptions aren't blocks
			continue
		}
		line = strings.TrimPrefix(line, "||")
		line = strings.TrimSuffix(line, "^")
		if f := strings.Fields(line); len(f) >= 2 {
			// hosts file: "0.0.0.0 name" (skip lines that map real hosts like localhost)
			line = f[1]
		}
		d, ok := NormalizeDomain(line)
		if !ok || d == "localhost" || strings.HasSuffix(d, ".localhost") || d == "localhost.localdomain" || d == "local" || d == "broadcasthost" {
			continue
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}
