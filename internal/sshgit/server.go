// Package sshgit serves git clone and push over SSH. People sign in with an
// SSH key they added to their Postern account; nothing else is allowed (no shell).
//
//	git clone ssh://git@<postern>:2222/<repo>.git
package sshgit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"postern/internal/keys"
	"postern/internal/repos"
)

type Server struct {
	Listen  string // e.g. ":2222"
	HostKey string // path of the host key (created on first start)
	Keys    *keys.Store
	Repos   *repos.Store
	// Authorize says whether user may read (write=false) or push to repo, and
	// returns a message for the person when not.
	Authorize func(user, repo string, write bool) (bool, string)
	// AfterPush runs once a push has moved branches.
	AfterPush func(repo, user string, changes []repos.RefChange)

	mu     sync.Mutex
	addr   string
	errMsg string
}

// Status reports where it listens, or why it isn't.
func (s *Server) Status() (addr, problem string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr, s.errMsg
}

func (s *Server) hostSigner() (ssh.Signer, error) {
	seed, err := os.ReadFile(s.HostKey)
	if errors.Is(err, os.ErrNotExist) {
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(s.HostKey), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(s.HostKey, seed, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s isn't a Postern host key", s.HostKey)
	}
	return ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
}

// HostFingerprint is shown to people so they can check it on first connect.
func (s *Server) HostFingerprint() string {
	sg, err := s.hostSigner()
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(sg.PublicKey())
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	signer, err := s.hostSigner()
	if err != nil {
		s.setErr(err.Error())
		return err
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if user, ok := s.Keys.SSHUser(key); ok {
				return &ssh.Permissions{Extensions: map[string]string{"user": user}}, nil
			}
			return nil, errors.New("unknown key")
		},
		ServerVersion: "SSH-2.0-Postern",
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", s.Listen)
	if err != nil {
		s.setErr(err.Error())
		return err
	}
	s.mu.Lock()
	s.addr, s.errMsg = ln.Addr().String(), ""
	s.mu.Unlock()
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		go s.serveConn(c, cfg)
	}
}

func (s *Server) setErr(msg string) {
	s.mu.Lock()
	s.errMsg = msg
	s.mu.Unlock()
}

func (s *Server) serveConn(c net.Conn, cfg *ssh.ServerConfig) {
	c.SetDeadline(time.Now().Add(30 * time.Second))
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		c.Close()
		return
	}
	c.SetDeadline(time.Time{})
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	user := conn.Permissions.Extensions["user"]
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go s.session(ch, creqs, user)
	}
}

type exitStatus struct{ Status uint32 }

func (s *Server) session(ch ssh.Channel, reqs <-chan *ssh.Request, user string) {
	defer ch.Close()
	var gitProtocol string
	for req := range reqs {
		switch req.Type {
		case "env":
			var kv struct{ Name, Value string }
			if ssh.Unmarshal(req.Payload, &kv) == nil && kv.Name == "GIT_PROTOCOL" {
				gitProtocol = kv.Value
			}
			req.Reply(true, nil)
		case "exec":
			var cmd struct{ Command string }
			ssh.Unmarshal(req.Payload, &cmd)
			req.Reply(true, nil)
			code := s.exec(ch, user, cmd.Command, gitProtocol)
			ch.SendRequest("exit-status", false, ssh.Marshal(exitStatus{uint32(code)}))
			return
		case "shell", "pty-req":
			if req.Type == "shell" {
				req.Reply(true, nil)
				fmt.Fprintf(ch.Stderr(), "Hi %s! You've signed in to Postern, which only does git over SSH (no shell).\r\n", user)
				ch.SendRequest("exit-status", false, ssh.Marshal(exitStatus{1}))
				return
			}
			req.Reply(false, nil)
		default:
			req.Reply(false, nil)
		}
	}
}

// parseCommand reads "git-upload-pack '/name.git'" (and the "git upload-pack" form).
func parseCommand(c string) (service, repo string, ok bool) {
	c = strings.TrimSpace(c)
	for _, svc := range []string{"git-upload-pack", "git-receive-pack", "git-upload-archive"} {
		alt := "git " + strings.TrimPrefix(svc, "git-")
		var rest string
		switch {
		case strings.HasPrefix(c, svc+" "):
			rest = c[len(svc)+1:]
		case strings.HasPrefix(c, alt+" "):
			rest = c[len(alt)+1:]
		default:
			continue
		}
		rest = strings.Trim(strings.TrimSpace(rest), `'"`)
		rest = strings.TrimPrefix(strings.TrimPrefix(rest, "/"), "~/")
		rest = strings.TrimSuffix(strings.TrimSuffix(rest, "/"), ".git")
		if !repos.ValidName(rest) {
			return "", "", false
		}
		return svc, rest, true
	}
	return "", "", false
}

func (s *Server) exec(ch ssh.Channel, user, command, gitProtocol string) int {
	svc, repo, ok := parseCommand(command)
	if !ok {
		fmt.Fprintf(ch.Stderr(), "Postern only runs git clone, fetch and push over SSH.\n")
		return 1
	}
	write := svc == "git-receive-pack"
	if allowed, msg := s.Authorize(user, repo, write); !allowed {
		fmt.Fprintf(ch.Stderr(), "%s\n", msg)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	var before map[string]string
	if write {
		before = s.Repos.Heads(ctx, repo)
	}
	cmd := exec.CommandContext(ctx, s.Repos.Git(), strings.TrimPrefix(svc, "git-"), s.Repos.Dir(repo))
	cmd.Env = append(os.Environ(), repos.BaseEnv()...)
	if gitProtocol != "" {
		cmd.Env = append(cmd.Env, "GIT_PROTOCOL="+gitProtocol)
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
	err := cmd.Run()
	if write {
		log.Printf("ssh: %s pushed to %s", user, repo)
		if s.AfterPush != nil {
			if ch := repos.Changed(before, s.Repos.Heads(ctx, repo)); len(ch) > 0 {
				s.AfterPush(repo, user, ch)
			}
		}
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	if err != nil {
		return 1
	}
	return 0
}
