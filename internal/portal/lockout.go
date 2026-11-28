package portal

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"postern/internal/notify"
)

// Failed sign-in watch: too many wrong passwords for one account locks it
// for a while (on Postern's sign-in page and git over HTTP), and the admins
// and the account's owner hear about it. Addresses that guess at many
// accounts are slowed down the same way.

const (
	lockAfter  = 5                // wrong passwords…
	lockWithin = 15 * time.Minute // …within this long
	lockFor    = 15 * time.Minute
	ipAfter    = 20 // wrong passwords from one address, any accounts
)

type lockouts struct {
	mu       sync.Mutex
	fails    map[string][]time.Time // "u:<uid>" or "ip:<addr>" -> recent failures
	until    map[string]time.Time
	notified map[string]time.Time
}

func newLockouts() *lockouts {
	return &lockouts{fails: map[string][]time.Time{}, until: map[string]time.Time{}, notified: map[string]time.Time{}}
}

// locked says whether uid or ip may not try right now, and until when.
func (l *lockouts) locked(uid, ip string, now time.Time) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range []string{"u:" + uid, "ip:" + ip} {
		if t, ok := l.until[k]; ok {
			if now.Before(t) {
				return t, true
			}
			delete(l.until, k)
		}
	}
	return time.Time{}, false
}

// fail records a wrong password; it returns which keys just got locked.
func (l *lockouts) fail(uid, ip string, now time.Time) (userLocked, ipLocked bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	check := func(k string, max int) bool {
		recent := l.fails[k][:0]
		for _, t := range l.fails[k] {
			if now.Sub(t) < lockWithin {
				recent = append(recent, t)
			}
		}
		recent = append(recent, now)
		l.fails[k] = recent
		if len(recent) >= max {
			l.until[k] = now.Add(lockFor)
			l.fails[k] = nil
			return true
		}
		return false
	}
	if uid != "" {
		userLocked = check("u:"+uid, lockAfter)
	}
	ipLocked = check("ip:"+ip, ipAfter)
	return
}

func (l *lockouts) succeed(uid string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, "u:"+uid)
}

func (l *lockouts) unlock(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.until, key)
	delete(l.fails, key)
}

type lockRow struct {
	Key, What string
	Until     time.Time
}

func (l *lockouts) list(now time.Time) []lockRow {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []lockRow
	for k, t := range l.until {
		if now.Before(t) {
			what := "Account " + k[2:]
			if k[:3] == "ip:" {
				what = "Address " + k[3:]
			}
			out = append(out, lockRow{Key: k, What: what, Until: t})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Until.Before(out[j].Until) })
	return out
}

// shouldNotify limits alerts to one per key per lock period.
func (l *lockouts) shouldNotify(k string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if t, ok := l.notified[k]; ok && now.Sub(t) < lockFor {
		return false
	}
	l.notified[k] = now
	return true
}

// signInFailed is called for every wrong password, from any sign-in route.
func (s *Server) signInFailed(uid, ip, where string) {
	now := time.Now()
	userLocked, ipLocked := s.locks.fail(uid, ip, now)
	if userLocked {
		s.audit.add(auditEntry{User: "postern", IP: ip, Area: "sign-in", Action: "Locked an account", Target: uid,
			Detail: fmt.Sprintf("%d wrong passwords in %d minutes (%s). Locked for %d minutes.", lockAfter, int(lockWithin.Minutes()), where, int(lockFor.Minutes()))})
		if s.locks.shouldNotify("u:"+uid, now) {
			body := fmt.Sprintf("%d wrong passwords for %s in %d minutes, the last from %s (%s). Postern locked the account for %d minutes. If this wasn't them, change their password.",
				lockAfter, uid, int(lockWithin.Minutes()), ip, where, int(lockFor.Minutes()))
			to := s.emailsFor([]string{uid}, "")
			to = append(to, s.adminEmails(context.Background(), uid)...)
			s.notify(notify.Message{Kind: "signin_locked", Tags: "lock", Title: "Account locked: " + uid, Body: body,
				URL: s.link("/admin/settings/activity"), To: to})
		}
	}
	if ipLocked {
		s.audit.add(auditEntry{User: "postern", IP: ip, Area: "sign-in", Action: "Blocked an address from signing in",
			Detail: fmt.Sprintf("%d wrong passwords from %s. Blocked for %d minutes.", ipAfter, ip, int(lockFor.Minutes()))})
		if s.locks.shouldNotify("ip:"+ip, now) {
			s.notify(notify.Message{Kind: "signin_locked", Tags: "lock", Title: "Sign-ins blocked from " + ip,
				Body: fmt.Sprintf("%d wrong passwords from %s, for different accounts. Postern stopped accepting sign-ins from it for %d minutes.", ipAfter, ip, int(lockFor.Minutes())),
				URL:  s.link("/admin/settings/activity"), To: s.adminEmails(context.Background(), "")})
		}
	}
}

func (s *Server) unlockSubmit(w http.ResponseWriter, r *http.Request, u *user) {
	key := r.FormValue("key")
	s.locks.unlock(key)
	s.audit.add(auditEntry{User: u.ID, IP: clientIP(r), Area: "sign-in", Action: "Unlocked", Target: key, OK: true})
	done(w, r, "/admin/settings/activity", "Unlocked.")
}
