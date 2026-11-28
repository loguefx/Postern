// Package notify sends Postern's notifications: to an ntfy topic (phone
// push) and by email.
package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// Settings say where notifications go. Kept in Postern's state; changed in Settings.
type Settings struct {
	NtfyURL   string `json:"ntfy_url,omitempty"`   // e.g. https://ntfy.sh/my-homelab
	NtfyToken string `json:"ntfy_token,omitempty"` // access token for protected topics

	SMTPHost string `json:"smtp_host,omitempty"`
	SMTPPort int    `json:"smtp_port,omitempty"` // 587 (STARTTLS), 465 (TLS) or 25
	SMTPUser string `json:"smtp_user,omitempty"`
	SMTPPass string `json:"smtp_pass,omitempty"`
	From     string `json:"from,omitempty"`

	Off      map[string]bool `json:"off,omitempty"`       // event kinds turned off
	EmailOff map[string]bool `json:"email_off,omitempty"` // people who don't want email
}

// Kinds of events, with the words shown in Settings.
var Kinds = []struct{ ID, Label string }{
	{"app_down", "An app goes down for 2 minutes, and when it's back"},
	{"pr_opened", "A pull request is opened"},
	{"pr_merged", "A pull request is merged"},
	{"review", "Someone reviews a pull request"},
	{"comment", "Someone comments on an issue or pull request"},
	{"issue_opened", "An issue is opened"},
	{"run_failed", "A workflow fails"},
	{"new_device", "A new device joins the network"},
	{"blocked_threat", "A device looks up a known malware site"},
	{"request_new", "Someone sends a request"},
	{"request_reply", "Email people when their request is answered"},
	{"signin_locked", "An account is locked after wrong passwords"},
	{"server_warn", "A server needs attention (disk, temperature, backups, agent silent)"},
	{"expiry", "A certificate or domain is about to expire"},
	{"updates", "New versions of your apps' containers (once a day)"},
	{"internet", "The internet goes down or comes back"},
	{"exposed", "A new port is open to the internet"},
	{"weekly", "The weekly report"},
}

func (s Settings) Enabled(kind string) bool { return !s.Off[kind] }
func (s Settings) HasNtfy() bool            { return s.NtfyURL != "" }
func (s Settings) HasEmail() bool           { return s.SMTPHost != "" && s.From != "" }

type Message struct {
	Kind  string
	Title string
	Body  string
	URL   string   // where to look (absolute if a base URL is known)
	To    []string // email addresses
	Tags  string   // ntfy tags/emoji, e.g. "white_check_mark"
	// Actions are buttons on the phone notification that open a page.
	Actions []Action
}

// Action is a button on an ntfy notification.
type Action struct{ Label, URL string }

// SendEmailOnly delivers by email, skipping the shared push topic (for
// messages meant for one person).
func SendEmailOnly(ctx context.Context, s Settings, m Message) error {
	if !s.Enabled(m.Kind) || !s.HasEmail() || len(m.To) == 0 {
		return nil
	}
	return sendMail(s, m)
}

// Send delivers a message everywhere it's configured to go.
func Send(ctx context.Context, s Settings, m Message) error {
	if !s.Enabled(m.Kind) {
		return nil
	}
	var errs []error
	if s.HasNtfy() {
		if err := sendNtfy(ctx, s, m); err != nil {
			errs = append(errs, fmt.Errorf("ntfy: %w", err))
		}
	}
	if s.HasEmail() && len(m.To) > 0 {
		if err := sendMail(s, m); err != nil {
			errs = append(errs, fmt.Errorf("email: %w", err))
		}
	}
	return errors.Join(errs...)
}

var httpClient = &http.Client{Timeout: 15 * time.Second}

func sendNtfy(ctx context.Context, s Settings, m Message) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.NtfyURL, strings.NewReader(m.Body))
	if err != nil {
		return err
	}
	// ntfy headers must be ASCII; it decodes RFC 2047 for anything else.
	req.Header.Set("Title", mime.QEncoding.Encode("utf-8", m.Title))
	if m.URL != "" {
		req.Header.Set("Click", m.URL)
	}
	if m.Tags != "" {
		req.Header.Set("Tags", m.Tags)
	}
	var acts []string
	for i, a := range m.Actions {
		if i == 3 { // ntfy shows at most three
			break
		}
		label := strings.NewReplacer(",", " ", ";", " ").Replace(a.Label)
		acts = append(acts, "view, "+label+", "+a.URL) // labels are ASCII
	}
	if len(acts) > 0 {
		req.Header.Set("Actions", strings.Join(acts, "; "))
	}
	if s.NtfyToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.NtfyToken)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func sendMail(s Settings, m Message) error {
	from, err := mail.ParseAddress(s.From)
	if err != nil {
		return fmt.Errorf("the From address isn't valid")
	}
	port := s.SMTPPort
	if port == 0 {
		port = 587
	}
	addr := net.JoinHostPort(s.SMTPHost, strconv.Itoa(port))
	var c *smtp.Client
	if port == 465 {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp", addr, &tls.Config{ServerName: s.SMTPHost})
		if err != nil {
			return err
		}
		if c, err = smtp.NewClient(conn, s.SMTPHost); err != nil {
			return err
		}
	} else {
		conn, err := net.DialTimeout("tcp", addr, 15*time.Second)
		if err != nil {
			return err
		}
		if c, err = smtp.NewClient(conn, s.SMTPHost); err != nil {
			return err
		}
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: s.SMTPHost}); err != nil {
				return err
			}
		}
	}
	defer c.Close()
	if s.SMTPUser != "" {
		if err := c.Auth(smtp.PlainAuth("", s.SMTPUser, s.SMTPPass, s.SMTPHost)); err != nil {
			return err
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	var to []string
	for _, t := range m.To {
		if a, err := mail.ParseAddress(t); err == nil {
			if err := c.Rcpt(a.Address); err != nil {
				return err
			}
			to = append(to, a.Address)
		}
	}
	if len(to) == 0 {
		return nil
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	body := m.Body
	if m.URL != "" {
		body += "\n\n" + m.URL
	}
	body += "\n\n-- \nSent by Postern. Turn these emails off on your Account page.\n"
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\nAuto-Submitted: auto-generated\r\n\r\n%s",
		from.String(), strings.Join(to, ", "), mime.QEncoding.Encode("utf-8", m.Title), time.Now().Format(time.RFC1123Z),
		strings.ReplaceAll(body, "\n", "\r\n"))
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
