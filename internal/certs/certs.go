// Package certs gets HTTPS certificates from Let's Encrypt with the DNS
// check (DNS-01): Postern adds a TXT record at your DNS provider, so it
// works even though Postern isn't reachable from the internet. One wildcard
// certificate (*.example.com) covers Postern and every app name.
package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"postern/internal/dnsprov"
)

const (
	LetsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// Store keeps the account key and the current certificate in a folder.
type Store struct {
	dir  string
	mu   sync.RWMutex
	cert *tls.Certificate
	leaf *x509.Certificate
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir}
	s.load()
	return s, nil
}

func (s *Store) load() {
	c, err := tls.LoadX509KeyPair(filepath.Join(s.dir, "cert.pem"), filepath.Join(s.dir, "key.pem"))
	if err != nil {
		return
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return
	}
	c.Leaf = leaf
	s.mu.Lock()
	s.cert, s.leaf = &c, leaf
	s.mu.Unlock()
}

// Current is the certificate in use, or nil.
func (s *Store) Current() *x509.Certificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.leaf
}

// GetCertificate serves the certificate to TLS clients.
func (s *Store) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.cert == nil {
		return nil, errors.New("no certificate yet")
	}
	return s.cert, nil
}

// Covers says whether the current certificate is for this domain's wildcard.
func (s *Store) Covers(domain string) bool {
	l := s.Current()
	return l != nil && l.VerifyHostname("postern."+domain) == nil
}

func (s *Store) accountKey() (crypto.Signer, error) {
	p := filepath.Join(s.dir, "account.key")
	if raw, err := os.ReadFile(p); err == nil {
		if b, _ := pem.Decode(raw); b != nil {
			if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
				return k, nil
			}
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, _ := x509.MarshalECPrivateKey(k)
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// Request is what to get and how.
type Request struct {
	Domain   string // example.com: the certificate is for *.example.com
	Email    string
	Staging  bool
	Provider dnsprov.Provider
	// Manual: called with the TXT record to add by hand; it returns when the
	// person says it's there (or the context ends).
	Manual func(ctx context.Context, name, value string) error
	Log    func(string)
}

func (r Request) log(f string, a ...any) {
	if r.Log != nil {
		r.Log(fmt.Sprintf(f, a...))
	}
}

// Obtain gets a new certificate and starts using it.
func (s *Store) Obtain(ctx context.Context, r Request) error {
	key, err := s.accountKey()
	if err != nil {
		return err
	}
	dir := LetsEncrypt
	if r.Staging {
		dir = LetsEncryptStaging
	}
	client := &acme.Client{Key: key, DirectoryURL: dir, UserAgent: "Postern"}
	acct := &acme.Account{}
	if r.Email != "" {
		acct.Contact = []string{"mailto:" + r.Email}
	}
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("Let's Encrypt account: %w", err)
	}
	r.log("Signed in to Let's Encrypt%s.", map[bool]string{true: " (staging, for testing)", false: ""}[r.Staging])

	name := "*." + r.Domain
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(name))
	if err != nil {
		return fmt.Errorf("asking for a certificate: %w", err)
	}
	txtName := "_acme-challenge." + r.Domain
	for _, u := range order.AuthzURLs {
		z, err := client.GetAuthorization(ctx, u)
		if err != nil {
			return err
		}
		if z.Status == acme.StatusValid {
			continue
		}
		var chal *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == "dns-01" {
				chal = c
			}
		}
		if chal == nil {
			return errors.New("Let's Encrypt didn't offer the DNS check")
		}
		value, err := client.DNS01ChallengeRecord(chal.Token)
		if err != nil {
			return err
		}
		if r.Manual != nil {
			r.log("Waiting for you to add the TXT record %s = %s", txtName, value)
			if err := r.Manual(ctx, txtName, value); err != nil {
				return err
			}
		} else {
			r.log("Adding the TXT record %s at your DNS provider.", txtName)
			if err := r.Provider.SetTXT(ctx, txtName, value); err != nil {
				return fmt.Errorf("adding the TXT record: %w", err)
			}
			defer func() {
				c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				if err := r.Provider.DeleteTXT(c, txtName, value); err == nil {
					r.log("Removed the TXT record again.")
				}
			}()
		}
		r.log("Waiting for the record to show up on the internet (this can take a minute or two)…")
		if err := waitTXT(ctx, txtName, value, 5*time.Minute); err != nil {
			return err
		}
		r.log("The record is visible. Asking Let's Encrypt to check it.")
		if _, err := client.Accept(ctx, chal); err != nil {
			return fmt.Errorf("Let's Encrypt check: %w", err)
		}
		if _, err := client.WaitAuthorization(ctx, z.URI); err != nil {
			return fmt.Errorf("Let's Encrypt couldn't confirm the record: %w", err)
		}
		r.log("Let's Encrypt confirmed you own %s.", r.Domain)
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		return err
	}
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}}, certKey)
	if err != nil {
		return err
	}
	der, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return fmt.Errorf("getting the certificate: %w", err)
	}
	var chain []byte
	for _, d := range der {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	kder, _ := x509.MarshalECPrivateKey(certKey)
	if err := writeAtomic(filepath.Join(s.dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(s.dir, "cert.pem"), chain); err != nil {
		return err
	}
	s.load()
	if l := s.Current(); l != nil {
		r.log("Done: certificate for %s, valid until %s.", name, l.NotAfter.Local().Format("Jan 2, 2006"))
	}
	return nil
}

func writeAtomic(p string, b []byte) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// waitTXT asks public resolvers until the record is there.
func waitTXT(ctx context.Context, name, value string, max time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, max)
	defer cancel()
	resolvers := []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}
	for {
		for _, srv := range resolvers {
			res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "udp", srv)
			}}
			c, cancel := context.WithTimeout(ctx, 4*time.Second)
			txts, _ := res.LookupTXT(c, name)
			cancel()
			for _, t := range txts {
				if strings.TrimSpace(t) == value {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the TXT record %s didn't show up on the internet within %s", name, max)
		case <-time.After(10 * time.Second):
		}
	}
}

// NeedsRenewal says whether to get a new certificate (none yet, wrong domain, or under 30 days left).
func (s *Store) NeedsRenewal(domain string) bool {
	l := s.Current()
	return l == nil || !s.Covers(domain) || time.Until(l.NotAfter) < 30*24*time.Hour
}
