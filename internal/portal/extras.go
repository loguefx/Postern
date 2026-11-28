package portal

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Routes and template helpers for the homelab extras.

func init() {
	// appsTab: the Apps tab is current on the list and on each app's own pages.
	funcs["appsTab"] = func(p string) bool {
		for _, sub := range []string{"/admin/apps/maintenance", "/admin/apps/games", "/admin/apps/expiry", "/admin/apps/updates"} {
			if strings.HasPrefix(p, sub) {
				return false
			}
		}
		return p == "/admin/apps" || strings.HasPrefix(p, "/admin/apps/")
	}
	funcs["lower"] = func(s string) string {
		var b strings.Builder
		for _, r := range strings.ToLower(s) {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	funcs["sub"] = func(a, b int) int { return a - b }
	funcs["since"] = func(t time.Time) int { return int(time.Since(t).Seconds()) }
	funcs["hoursToSec"] = func(d time.Duration) int { return int(d.Seconds()) }
	funcs["hours64"] = func(d time.Duration) int { return int(d.Hours()) }
	funcs["size64"] = func(n uint64) string { return humanSize(int64(n)) }
	funcs["hours"] = func() []int {
		out := make([]int, 24)
		for i := range out {
			out[i] = i
		}
		return out
	}
	funcs["uptime"] = func(sec int64) string {
		d := time.Duration(sec) * time.Second
		if d >= 48*time.Hour {
			return fmt.Sprintf("%d days", int(d.Hours()/24))
		}
		return human(d)
	}
}

func (s *Server) extrasRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/internet", s.admin(s.internetPage))
	mux.HandleFunc("POST /admin/internet/test", s.admin(s.internetTest))
	mux.HandleFunc("POST /admin/internet/settings", s.admin(s.internetSettings))
	mux.HandleFunc("GET /admin/exposure", s.admin(s.exposurePage))
	mux.HandleFunc("POST /admin/exposure/scan", s.admin(s.exposureScan))
	mux.HandleFunc("GET /admin/apps/expiry", s.admin(s.expiryPage))
	mux.HandleFunc("POST /admin/apps/expiry/hosts", s.admin(s.expiryHosts))
	mux.HandleFunc("POST /admin/apps/expiry/check", s.admin(s.expiryRecheck))
	s.agentRoutes(mux)
	s.reportRoutes(mux)
}
