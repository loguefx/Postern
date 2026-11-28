package portal

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"postern/internal/agent"
	"postern/internal/store"
)

// Container controls: an admin presses Restart (or Logs, Update…) on a
// server's page; Postern queues the request and the agent, which keeps a
// request open to /api/agent/commands, picks it up within a second, does
// it, and posts the result back. Postern never connects to the server.

type cmdQueue struct {
	mu      sync.Mutex
	pending map[string][]agent.Command // agent id -> waiting
	wake    map[string]chan struct{}   // agent id -> poke a waiting poll
	results map[string]*cmdState       // command id
}

type cmdState struct {
	Agent, Action, Container, By string
	Asked                        time.Time
	Picked                       bool
	Done                         bool
	Result                       agent.Result
}

func (q *cmdQueue) init() {
	if q.pending == nil {
		q.pending, q.wake, q.results = map[string][]agent.Command{}, map[string]chan struct{}{}, map[string]*cmdState{}
	}
}

func (s *Server) cmdRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/agent/commands", s.agentPoll)
	mux.HandleFunc("POST /api/agent/result", s.agentResult)
	mux.HandleFunc("POST /admin/servers/{id}/containers", s.admin(s.containerAction))
	mux.HandleFunc("GET /admin/servers/{id}/commands/{cmd}", s.admin(s.commandStatus))
}

// agentPoll hands the agent its waiting commands, waiting up to 25 s for one.
func (s *Server) agentPoll(w http.ResponseWriter, r *http.Request) {
	a := s.agentFor(r)
	if a == nil {
		time.Sleep(300 * time.Millisecond)
		http.Error(w, "unknown token", http.StatusUnauthorized)
		return
	}
	q := &s.cmds
	take := func() []agent.Command {
		q.mu.Lock()
		defer q.mu.Unlock()
		q.init()
		out := q.pending[a.ID]
		delete(q.pending, a.ID)
		for _, c := range out {
			if st := q.results[c.ID]; st != nil {
				st.Picked = true
			}
		}
		return out
	}
	cmds := take()
	if len(cmds) == 0 {
		q.mu.Lock()
		q.init()
		ch := make(chan struct{}, 1)
		q.wake[a.ID] = ch
		q.mu.Unlock()
		select {
		case <-ch:
		case <-time.After(25 * time.Second):
		case <-r.Context().Done():
		}
		q.mu.Lock()
		if q.wake[a.ID] == ch {
			delete(q.wake, a.ID)
		}
		q.mu.Unlock()
		cmds = take()
	}
	if cmds == nil {
		cmds = []agent.Command{}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(cmds)
}

func (s *Server) agentResult(w http.ResponseWriter, r *http.Request) {
	a := s.agentFor(r)
	if a == nil {
		http.Error(w, "unknown token", http.StatusUnauthorized)
		return
	}
	var res agent.Result
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&res); err != nil {
		http.Error(w, "bad result", http.StatusBadRequest)
		return
	}
	q := &s.cmds
	q.mu.Lock()
	q.init()
	st := q.results[res.ID]
	if st != nil && st.Agent == a.ID {
		st.Done, st.Result = true, res
	}
	q.mu.Unlock()
	if st != nil && st.Action != "logs" {
		s.audit.add(auditEntry{User: st.By, Area: "apps", Action: "Container " + st.Action, Target: a.Name + "/" + st.Container,
			Detail: clip(strings.TrimSpace(res.Output), 300), OK: res.OK})
	}
	w.WriteHeader(http.StatusNoContent)
}

// containerAction queues a command and answers with its id (JSON).
func (s *Server) containerAction(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	action, name := r.FormValue("action"), r.FormValue("container")
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	var srv *store.AgentServer
	for _, a := range s.Store.View().Agents {
		if a.ID == id {
			a := a
			srv = &a
		}
	}
	if srv == nil || !slices.Contains(agent.Actions, action) {
		reply(http.StatusBadRequest, map[string]string{"error": "Unknown server or action."})
		return
	}
	s.agents.mu.Lock()
	rep, ok := s.agents.reports[id]
	got := s.agents.received[id]
	s.agents.mu.Unlock()
	known := false
	if ok {
		for _, c := range rep.Containers {
			known = known || c.Name == name
		}
	}
	switch {
	case !ok || time.Since(got) > 5*time.Minute:
		reply(http.StatusConflict, map[string]string{"error": "The agent isn't reporting right now."})
		return
	case !rep.Controls:
		reply(http.StatusConflict, map[string]string{"error": "This agent doesn't accept controls. Reinstall it from this page to update it, and check controls isn't set to false in /etc/postern-agent.yaml."})
		return
	case !known:
		reply(http.StatusBadRequest, map[string]string{"error": "No container by that name on this server."})
		return
	}
	cmd := agent.Command{ID: store.NewID() + store.NewID(), Action: action, Container: name, Lines: 300}
	q := &s.cmds
	q.mu.Lock()
	q.init()
	// Forget finished commands older than an hour.
	for k, v := range q.results {
		if time.Since(v.Asked) > time.Hour {
			delete(q.results, k)
		}
	}
	q.pending[id] = append(q.pending[id], cmd)
	q.results[cmd.ID] = &cmdState{Agent: id, Action: action, Container: name, By: u.ID, Asked: time.Now()}
	if ch := q.wake[id]; ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	q.mu.Unlock()
	if action != "logs" {
		s.audit.add(auditEntry{User: u.ID, IP: clientIP(r), Area: "apps", Action: "Asked to " + action + " a container", Target: srv.Name + "/" + name, OK: true})
	}
	reply(http.StatusAccepted, map[string]string{"cmd": cmd.ID})
}

func (s *Server) commandStatus(w http.ResponseWriter, r *http.Request, u *user) {
	q := &s.cmds
	q.mu.Lock()
	q.init()
	st := q.results[r.PathValue("cmd")]
	var out map[string]any
	if st != nil && st.Agent == r.PathValue("id") {
		state := "waiting"
		switch {
		case st.Done:
			state = "done"
		case st.Picked:
			state = "running"
		case time.Since(st.Asked) > 90*time.Second:
			state = "lost"
		}
		out = map[string]any{"state": state, "ok": st.Result.OK, "output": st.Result.Output}
	}
	q.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if out == nil {
		w.WriteHeader(http.StatusNotFound)
		out = map[string]any{"state": "gone"}
	}
	json.NewEncoder(w).Encode(out)
}
