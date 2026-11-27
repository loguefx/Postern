// Package health checks whether each app answers, every 30 seconds.
package health

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"
	"net/http"
	"sync"
	"time"
)

type State string

const (
	Unknown  State = "unknown"
	Up       State = "up"
	Slow     State = "slow"     // answered, but took over SlowAfter
	Degraded State = "degraded" // answered with a 5xx error
	Down     State = "down"     // no answer
)

const SlowAfter = 1500 * time.Millisecond

type Status struct {
	State   State
	Code    int
	Latency time.Duration
	Checked time.Time
	Detail  string
}

func (s Status) Label() string {
	switch s.State {
	case Up:
		return "Up"
	case Slow:
		return "Slow"
	case Degraded:
		return "Having problems"
	case Down:
		return "Down"
	}
	return "Checking…"
}

type Target struct{ ID, URL string }

type Checker struct {
	// OnResult, if set, receives every check result (used to record history).
	OnResult func(id string, s Status)

	client *http.Client
	mu     sync.RWMutex
	status map[string]Status
}

func New() *Checker {
	return &Checker{
		status: map[string]Status{},
		client: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				// Homelab apps often use self-signed certs; this is only a "does it answer" probe.
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (c *Checker) Get(id string) Status {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if s, ok := c.status[id]; ok {
		return s
	}
	return Status{State: Unknown}
}

// Run checks targets() now and then every interval until ctx ends.
func (c *Checker) Run(ctx context.Context, interval time.Duration, targets func() []Target) {
	for {
		c.CheckAll(ctx, targets())
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

func (c *Checker) CheckAll(ctx context.Context, ts []Target) {
	var wg sync.WaitGroup
	for _, t := range ts {
		wg.Add(1)
		go func(t Target) {
			defer wg.Done()
			s := c.check(ctx, t.URL)
			c.mu.Lock()
			c.status[t.ID] = s
			c.mu.Unlock()
			if c.OnResult != nil {
				c.OnResult(t.ID, s)
			}
		}(t)
	}
	wg.Wait()
}

func (c *Checker) check(ctx context.Context, url string) Status {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Status{State: Down, Checked: start, Detail: "invalid address"}
	}
	req.Header.Set("User-Agent", "Postern-health/1")
	resp, err := c.client.Do(req)
	lat := time.Since(start)
	if err != nil {
		return Status{State: Down, Latency: lat, Checked: start, Detail: Explain(err)}
	}
	resp.Body.Close()
	s := Status{State: Up, Code: resp.StatusCode, Latency: lat, Checked: start}
	switch {
	case resp.StatusCode >= 500:
		s.State = Degraded
		s.Detail = fmt.Sprintf("Answered with an error (HTTP %d)", resp.StatusCode)
	case lat > SlowAfter:
		s.State = Slow
	}
	return s
}

// Explain turns a connection error into plain words.
func Explain(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "connection refused"):
		return "Connection refused: the server is on, but the app isn't running"
	case strings.Contains(msg, "no route to host"), strings.Contains(msg, "host is down"):
		return "Server unreachable: it may be off or disconnected"
	case strings.Contains(msg, "Client.Timeout"), strings.Contains(msg, "i/o timeout"), strings.Contains(msg, "deadline exceeded"):
		return "No answer within 5 seconds"
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "server misbehaving"):
		return "Couldn't look up the app's address"
	case strings.Contains(msg, "certificate"), strings.Contains(msg, "tls:"):
		return "Secure connection failed"
	case strings.Contains(msg, "connection reset"), strings.Contains(msg, "EOF"):
		return "The connection was cut off"
	}
	return msg
}
