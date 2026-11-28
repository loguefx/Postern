// Package dnsprov changes records at your DNS provider: the TXT record that
// proves to Let's Encrypt you own a domain, and A records that point names
// like jellyfin.example.com at Postern on your home network.
package dnsprov

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Provider is one DNS host. fqdn values have no trailing dot.
type Provider interface {
	SetTXT(ctx context.Context, fqdn, value string) error
	DeleteTXT(ctx context.Context, fqdn, value string) error
	SetA(ctx context.Context, fqdn, ip string) error
}

// Field is one setting a provider needs, shown on the HTTPS settings page.
type Field struct {
	Key, Label, Help string
	Secret           bool
}

// Info describes a provider for the settings page.
type Info struct {
	ID, Name, Help string
	Fields         []Field
	Auto           bool // renews on its own (false only for manual)
}

var Providers = []Info{
	{ID: "cloudflare", Name: "Cloudflare", Auto: true,
		Help:   "Cloudflare → My Profile → API Tokens → Create Token → \"Edit zone DNS\", for your domain's zone.",
		Fields: []Field{{Key: "token", Label: "API token", Secret: true}}},
	{ID: "porkbun", Name: "Porkbun", Auto: true,
		Help:   "Porkbun → Account → API Access: create keys, then turn on \"API Access\" for the domain.",
		Fields: []Field{{Key: "key", Label: "API key", Secret: true}, {Key: "secret", Label: "Secret API key", Secret: true}}},
	{ID: "digitalocean", Name: "DigitalOcean", Auto: true,
		Help:   "DigitalOcean → API → Generate New Token with write access to domains.",
		Fields: []Field{{Key: "token", Label: "API token", Secret: true}}},
	{ID: "hetzner", Name: "Hetzner DNS", Auto: true,
		Help:   "dns.hetzner.com → API tokens.",
		Fields: []Field{{Key: "token", Label: "API token", Secret: true}}},
	{ID: "desec", Name: "deSEC", Auto: true,
		Help:   "desec.io → Token management → Add token.",
		Fields: []Field{{Key: "token", Label: "Token", Secret: true}}},
	{ID: "gandi", Name: "Gandi", Auto: true,
		Help:   "Gandi → Organizations → Personal Access Token with \"Manage domain name technical configurations\".",
		Fields: []Field{{Key: "token", Label: "Personal access token", Secret: true}}},
	{ID: "duckdns", Name: "Duck DNS", Auto: true,
		Help:   "Your token is on duckdns.org after signing in. Use your-name.duckdns.org as the domain.",
		Fields: []Field{{Key: "token", Label: "Token", Secret: true}}},
	{ID: "manual", Name: "Another provider (add the record yourself)", Auto: false,
		Help: "Postern shows you a TXT record to add at your DNS host, then checks it. You'll need to do this again every couple of months; Postern reminds you."},
}

func InfoFor(id string) (Info, bool) {
	for _, p := range Providers {
		if p.ID == id {
			return p, true
		}
	}
	return Info{}, false
}

// New makes a provider for a domain (the zone, e.g. example.com) from its settings.
func New(id, domain string, creds map[string]string) (Provider, error) {
	need := func(keys ...string) error {
		for _, k := range keys {
			if strings.TrimSpace(creds[k]) == "" {
				return fmt.Errorf("fill in the %s", k)
			}
		}
		return nil
	}
	switch id {
	case "cloudflare":
		return &cloudflare{token: creds["token"], zone: domain}, need("token")
	case "porkbun":
		return &porkbun{key: creds["key"], secret: creds["secret"], domain: domain}, need("key", "secret")
	case "digitalocean":
		return &digitalocean{token: creds["token"], domain: domain}, need("token")
	case "hetzner":
		return &hetzner{token: creds["token"], zone: domain}, need("token")
	case "desec":
		return &desec{token: creds["token"], domain: domain}, need("token")
	case "gandi":
		return &gandi{token: creds["token"], domain: domain}, need("token")
	case "duckdns":
		if !strings.HasSuffix(domain, ".duckdns.org") {
			return nil, fmt.Errorf("with Duck DNS the domain is your-name.duckdns.org")
		}
		return &duckdns{token: creds["token"], name: strings.TrimSuffix(domain, ".duckdns.org")}, need("token")
	case "manual":
		return Manual{}, nil
	}
	return nil, fmt.Errorf("unknown DNS provider")
}

// Manual is for providers without an API: nothing is changed; the person adds the record.
type Manual struct{}

var ErrManual = errors.New("add this record yourself")

func (Manual) SetTXT(context.Context, string, string) error    { return ErrManual }
func (Manual) DeleteTXT(context.Context, string, string) error { return nil }
func (Manual) SetA(context.Context, string, string) error      { return ErrManual }

// ---- shared HTTP ----

var httpc = &http.Client{Timeout: 30 * time.Second}

type apiError struct {
	Provider string
	Status   int
	Msg      string
}

func (e *apiError) Error() string {
	switch e.Status {
	case 401, 403:
		return e.Provider + " didn't accept the token (" + e.Msg + "). Check it's right and allowed to edit DNS for this domain."
	}
	return fmt.Sprintf("%s answered HTTP %d: %s", e.Provider, e.Status, e.Msg)
}

func call(ctx context.Context, name, method, u string, hdr map[string]string, body, out any) error {
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return fmt.Errorf("couldn't reach %s: %w", name, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		var e struct {
			Errors []struct {
				Message string `json:"message"`
			} `json:"errors"`
			Message string `json:"message"`
			Detail  string `json:"detail"`
			Error   string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil {
			switch {
			case len(e.Errors) > 0:
				msg = e.Errors[0].Message
			case e.Message != "":
				msg = e.Message
			case e.Detail != "":
				msg = e.Detail
			case e.Error != "":
				msg = e.Error
			}
		}
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return &apiError{name, resp.StatusCode, msg}
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// sub is the part of fqdn before the zone ("_acme-challenge" for
// "_acme-challenge.example.com"), or "" / "@" at the apex.
func sub(fqdn, zone string) string {
	if fqdn == zone {
		return ""
	}
	return strings.TrimSuffix(fqdn, "."+zone)
}

// ---- Cloudflare ----

type cloudflare struct {
	token, zone string
	zoneID      string
}

var cfAPI = "https://api.cloudflare.com/client/v4" // a var for tests

func (c *cloudflare) do(ctx context.Context, method, path string, body, out any) error {
	return call(ctx, "Cloudflare", method, cfAPI+path, map[string]string{"Authorization": "Bearer " + c.token}, body, out)
}

func (c *cloudflare) id(ctx context.Context) (string, error) {
	if c.zoneID != "" {
		return c.zoneID, nil
	}
	var r struct {
		Result []struct{ ID, Name string } `json:"result"`
	}
	if err := c.do(ctx, "GET", "/zones?name="+url.QueryEscape(c.zone), nil, &r); err != nil {
		return "", err
	}
	if len(r.Result) == 0 {
		return "", fmt.Errorf("Cloudflare has no zone called %s for this token", c.zone)
	}
	c.zoneID = r.Result[0].ID
	return c.zoneID, nil
}

type cfRecord struct {
	ID      string `json:"id,omitempty"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied *bool  `json:"proxied,omitempty"`
}

func (c *cloudflare) find(ctx context.Context, typ, name string) ([]cfRecord, error) {
	zid, err := c.id(ctx)
	if err != nil {
		return nil, err
	}
	var r struct {
		Result []cfRecord `json:"result"`
	}
	err = c.do(ctx, "GET", "/zones/"+zid+"/dns_records?type="+typ+"&name="+url.QueryEscape(name), nil, &r)
	return r.Result, err
}

func (c *cloudflare) SetTXT(ctx context.Context, fqdn, value string) error {
	zid, err := c.id(ctx)
	if err != nil {
		return err
	}
	return c.do(ctx, "POST", "/zones/"+zid+"/dns_records", cfRecord{Type: "TXT", Name: fqdn, Content: value, TTL: 120}, nil)
}

func (c *cloudflare) DeleteTXT(ctx context.Context, fqdn, value string) error {
	recs, err := c.find(ctx, "TXT", fqdn)
	if err != nil {
		return err
	}
	for _, r := range recs {
		if strings.Trim(r.Content, `"`) == value {
			if err := c.do(ctx, "DELETE", "/zones/"+c.zoneID+"/dns_records/"+r.ID, nil, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *cloudflare) SetA(ctx context.Context, fqdn, ip string) error {
	recs, err := c.find(ctx, "A", fqdn)
	if err != nil {
		return err
	}
	off := false // a home address can't go through Cloudflare's proxy
	rec := cfRecord{Type: "A", Name: fqdn, Content: ip, TTL: 300, Proxied: &off}
	if len(recs) > 0 {
		if recs[0].Content == ip {
			return nil
		}
		return c.do(ctx, "PUT", "/zones/"+c.zoneID+"/dns_records/"+recs[0].ID, rec, nil)
	}
	return c.do(ctx, "POST", "/zones/"+c.zoneID+"/dns_records", rec, nil)
}

// ---- Porkbun ----

type porkbun struct{ key, secret, domain string }

const pbAPI = "https://api.porkbun.com/api/json/v3"

func (p *porkbun) do(ctx context.Context, path string, extra map[string]any, out any) error {
	body := map[string]any{"apikey": p.key, "secretapikey": p.secret}
	for k, v := range extra {
		body[k] = v
	}
	var r struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	if out == nil {
		out = &r
	}
	err := call(ctx, "Porkbun", "POST", pbAPI+path, nil, body, out)
	if err == nil && r.Status == "ERROR" {
		return fmt.Errorf("Porkbun: %s", r.Message)
	}
	return err
}

func (p *porkbun) SetTXT(ctx context.Context, fqdn, value string) error {
	return p.do(ctx, "/dns/create/"+p.domain, map[string]any{"name": sub(fqdn, p.domain), "type": "TXT", "content": value, "ttl": "600"}, nil)
}

func (p *porkbun) DeleteTXT(ctx context.Context, fqdn, value string) error {
	return p.do(ctx, "/dns/deleteByNameType/"+p.domain+"/TXT/"+sub(fqdn, p.domain), nil, nil)
}

func (p *porkbun) SetA(ctx context.Context, fqdn, ip string) error {
	s := sub(fqdn, p.domain)
	var r struct {
		Status  string `json:"status"`
		Records []struct {
			Content string `json:"content"`
		} `json:"records"`
	}
	if err := p.do(ctx, "/dns/retrieveByNameType/"+p.domain+"/A/"+s, nil, &r); err != nil {
		return err
	}
	if len(r.Records) > 0 {
		if r.Records[0].Content == ip {
			return nil
		}
		return p.do(ctx, "/dns/editByNameType/"+p.domain+"/A/"+s, map[string]any{"content": ip, "ttl": "600"}, nil)
	}
	return p.do(ctx, "/dns/create/"+p.domain, map[string]any{"name": s, "type": "A", "content": ip, "ttl": "600"}, nil)
}

// ---- DigitalOcean ----

type digitalocean struct{ token, domain string }

func (d *digitalocean) do(ctx context.Context, method, path string, body, out any) error {
	return call(ctx, "DigitalOcean", method, "https://api.digitalocean.com/v2/domains/"+d.domain+path,
		map[string]string{"Authorization": "Bearer " + d.token}, body, out)
}

type doRecord struct {
	ID   int    `json:"id,omitempty"`
	Type string `json:"type"`
	Name string `json:"name"`
	Data string `json:"data"`
	TTL  int    `json:"ttl"`
}

func (d *digitalocean) list(ctx context.Context, typ, fqdn string) ([]doRecord, error) {
	var r struct {
		Records []doRecord `json:"domain_records"`
	}
	err := d.do(ctx, "GET", "/records?type="+typ+"&name="+url.QueryEscape(fqdn), nil, &r)
	return r.Records, err
}

func atName(s string) string {
	if s == "" {
		return "@"
	}
	return s
}

func (d *digitalocean) SetTXT(ctx context.Context, fqdn, value string) error {
	return d.do(ctx, "POST", "/records", doRecord{Type: "TXT", Name: atName(sub(fqdn, d.domain)), Data: value, TTL: 60}, nil)
}

func (d *digitalocean) DeleteTXT(ctx context.Context, fqdn, value string) error {
	recs, err := d.list(ctx, "TXT", fqdn)
	if err != nil {
		return err
	}
	for _, r := range recs {
		if r.Data == value {
			d.do(ctx, "DELETE", fmt.Sprintf("/records/%d", r.ID), nil, nil)
		}
	}
	return nil
}

func (d *digitalocean) SetA(ctx context.Context, fqdn, ip string) error {
	recs, err := d.list(ctx, "A", fqdn)
	if err != nil {
		return err
	}
	rec := doRecord{Type: "A", Name: atName(sub(fqdn, d.domain)), Data: ip, TTL: 300}
	if len(recs) > 0 {
		if recs[0].Data == ip {
			return nil
		}
		return d.do(ctx, "PUT", fmt.Sprintf("/records/%d", recs[0].ID), rec, nil)
	}
	return d.do(ctx, "POST", "/records", rec, nil)
}

// ---- Hetzner DNS ----

type hetzner struct {
	token, zone string
	zoneID      string
}

func (h *hetzner) do(ctx context.Context, method, path string, body, out any) error {
	return call(ctx, "Hetzner DNS", method, "https://dns.hetzner.com/api/v1"+path, map[string]string{"Auth-API-Token": h.token}, body, out)
}

type hzRecord struct {
	ID     string `json:"id,omitempty"`
	ZoneID string `json:"zone_id"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Value  string `json:"value"`
	TTL    int    `json:"ttl"`
}

func (h *hetzner) id(ctx context.Context) (string, error) {
	if h.zoneID != "" {
		return h.zoneID, nil
	}
	var r struct {
		Zones []struct{ ID string } `json:"zones"`
	}
	if err := h.do(ctx, "GET", "/zones?name="+url.QueryEscape(h.zone), nil, &r); err != nil {
		return "", err
	}
	if len(r.Zones) == 0 {
		return "", fmt.Errorf("Hetzner DNS has no zone called %s", h.zone)
	}
	h.zoneID = r.Zones[0].ID
	return h.zoneID, nil
}

func (h *hetzner) records(ctx context.Context) ([]hzRecord, error) {
	zid, err := h.id(ctx)
	if err != nil {
		return nil, err
	}
	var r struct {
		Records []hzRecord `json:"records"`
	}
	err = h.do(ctx, "GET", "/records?zone_id="+zid, nil, &r)
	return r.Records, err
}

func (h *hetzner) SetTXT(ctx context.Context, fqdn, value string) error {
	zid, err := h.id(ctx)
	if err != nil {
		return err
	}
	return h.do(ctx, "POST", "/records", hzRecord{ZoneID: zid, Type: "TXT", Name: atName(sub(fqdn, h.zone)), Value: value, TTL: 60}, nil)
}

func (h *hetzner) DeleteTXT(ctx context.Context, fqdn, value string) error {
	recs, err := h.records(ctx)
	if err != nil {
		return err
	}
	for _, r := range recs {
		if r.Type == "TXT" && r.Name == atName(sub(fqdn, h.zone)) && strings.Trim(r.Value, `"`) == value {
			h.do(ctx, "DELETE", "/records/"+r.ID, nil, nil)
		}
	}
	return nil
}

func (h *hetzner) SetA(ctx context.Context, fqdn, ip string) error {
	recs, err := h.records(ctx)
	if err != nil {
		return err
	}
	name := atName(sub(fqdn, h.zone))
	for _, r := range recs {
		if r.Type == "A" && r.Name == name {
			if r.Value == ip {
				return nil
			}
			r.Value = ip
			return h.do(ctx, "PUT", "/records/"+r.ID, r, nil)
		}
	}
	return h.do(ctx, "POST", "/records", hzRecord{ZoneID: h.zoneID, Type: "A", Name: name, Value: ip, TTL: 300}, nil)
}

// ---- deSEC ----

type desec struct{ token, domain string }

func (d *desec) do(ctx context.Context, method, path string, body, out any) error {
	return call(ctx, "deSEC", method, "https://desec.io/api/v1/domains/"+d.domain+"/rrsets/"+path, map[string]string{"Authorization": "Token " + d.token}, body, out)
}

type rrset struct {
	Subname string   `json:"subname"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	Records []string `json:"records"`
}

func (d *desec) put(ctx context.Context, s, typ string, records []string) error {
	// PUT on the collection creates or replaces; an empty list deletes.
	return d.do(ctx, "PUT", "", []rrset{{Subname: s, Type: typ, TTL: 3600, Records: records}}, nil)
}

func (d *desec) SetTXT(ctx context.Context, fqdn, value string) error {
	return d.put(ctx, sub(fqdn, d.domain), "TXT", []string{`"` + value + `"`})
}

func (d *desec) DeleteTXT(ctx context.Context, fqdn, value string) error {
	return d.put(ctx, sub(fqdn, d.domain), "TXT", []string{})
}

func (d *desec) SetA(ctx context.Context, fqdn, ip string) error {
	return d.put(ctx, sub(fqdn, d.domain), "A", []string{ip})
}

// ---- Gandi LiveDNS ----

type gandi struct{ token, domain string }

func (g *gandi) do(ctx context.Context, method, s, typ string, body any) error {
	return call(ctx, "Gandi", method, "https://api.gandi.net/v5/livedns/domains/"+g.domain+"/records/"+url.PathEscape(atName(s))+"/"+typ,
		map[string]string{"Authorization": "Bearer " + g.token}, body, nil)
}

func (g *gandi) SetTXT(ctx context.Context, fqdn, value string) error {
	return g.do(ctx, "PUT", sub(fqdn, g.domain), "TXT", map[string]any{"rrset_values": []string{`"` + value + `"`}, "rrset_ttl": 300})
}

func (g *gandi) DeleteTXT(ctx context.Context, fqdn, value string) error {
	return g.do(ctx, "DELETE", sub(fqdn, g.domain), "TXT", nil)
}

func (g *gandi) SetA(ctx context.Context, fqdn, ip string) error {
	return g.do(ctx, "PUT", sub(fqdn, g.domain), "A", map[string]any{"rrset_values": []string{ip}, "rrset_ttl": 300})
}

// ---- Duck DNS ----

// Duck DNS has one TXT record and one address per name; every name under
// your-name.duckdns.org answers with that address, which suits Postern.
type duckdns struct{ token, name string }

func (d *duckdns) update(ctx context.Context, q url.Values) error {
	q.Set("domains", d.name)
	q.Set("token", d.token)
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://www.duckdns.org/update?"+q.Encode(), nil)
	resp, err := httpc.Do(req)
	if err != nil {
		return fmt.Errorf("couldn't reach Duck DNS: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if !strings.HasPrefix(string(b), "OK") {
		return fmt.Errorf("Duck DNS didn't accept the token or name")
	}
	return nil
}

func (d *duckdns) SetTXT(ctx context.Context, fqdn, value string) error {
	return d.update(ctx, url.Values{"txt": {value}})
}

func (d *duckdns) DeleteTXT(ctx context.Context, fqdn, value string) error {
	return d.update(ctx, url.Values{"txt": {"removed"}, "clear": {"true"}})
}

func (d *duckdns) SetA(ctx context.Context, fqdn, ip string) error {
	return d.update(ctx, url.Values{"ip": {ip}})
}
