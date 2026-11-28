package portal

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"postern/internal/games"
	"postern/internal/store"
)

// Game servers: Postern asks each one every minute whether it's up and how
// many people are playing, and shows them on the home page of the people
// who may play.

type gameState struct {
	mu sync.RWMutex
	by map[string]games.Status
}

func (g *gameState) get(id string) (games.Status, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	st, ok := g.by[id]
	return st, ok
}

func (g *gameState) set(id string, st games.Status) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.by == nil {
		g.by = map[string]games.Status{}
	}
	g.by[id] = st
}

func (s *Server) gameRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/apps/games", s.admin(s.gamesPage))
	mux.HandleFunc("POST /admin/apps/games", s.admin(s.gameCreate))
	mux.HandleFunc("POST /admin/apps/games/{id}/delete", s.admin(s.gameDelete))
}

func (s *Server) RunGames(ctx context.Context) {
	for {
		s.checkGames(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

func (s *Server) checkGames(ctx context.Context) {
	var wg sync.WaitGroup
	for _, g := range s.Store.View().GameServers {
		wg.Add(1)
		go func(g store.GameServer) {
			defer wg.Done()
			s.games.set(g.ID, games.Query(ctx, g.Kind, g.Address))
		}(g)
	}
	wg.Wait()
}

type gameRow struct {
	store.GameServer
	KindLabel  string
	Status     games.Status
	Checked    bool
	GroupNames []string
}

func (s *Server) gameRows(u *user, names map[int]string) []gameRow {
	var out []gameRow
	for _, g := range s.Store.View().GameServers {
		if !u.IsAdmin() && len(g.Groups) > 0 {
			ok := false
			for _, id := range g.Groups {
				ok = ok || u.Groups[id]
			}
			if !ok {
				continue
			}
		}
		row := gameRow{GameServer: g}
		for _, k := range store.GameKinds {
			if k.ID == g.Kind {
				row.KindLabel = k.Label
			}
		}
		row.Status, row.Checked = s.games.get(g.ID)
		for _, id := range g.Groups {
			row.GroupNames = append(row.GroupNames, names[id])
		}
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b gameRow) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}

func (s *Server) gamesPage(w http.ResponseWriter, r *http.Request, u *user) {
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	s.render(w, r, u, http.StatusOK, "games.html", map[string]any{
		"Rows": s.gameRows(u, v.names()), "Kinds": store.GameKinds, "Groups": v.Groups,
	})
}

func (s *Server) gameCreate(w http.ResponseWriter, r *http.Request, u *user) {
	back := "/admin/apps/games"
	name := strings.Join(strings.Fields(r.FormValue("name")), " ")
	addr := strings.TrimSpace(r.FormValue("address"))
	kind := r.FormValue("kind")
	note := strings.TrimSpace(r.FormValue("note"))
	if name == "" || utf8.RuneCountInString(name) > 40 {
		fail(w, r, back, "Give it a name of up to 40 characters.")
		return
	}
	known := false
	for _, k := range store.GameKinds {
		if k.ID == kind {
			known = true
			if _, _, err := net.SplitHostPort(addr); err != nil && k.Port != "" {
				addr = net.JoinHostPort(addr, k.Port)
			}
		}
	}
	if !known {
		kind = "tcp"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" || strings.ContainsAny(host, "/ ") {
		fail(w, r, back, "Use an address like 192.168.0.20:25565 or games.home:27015.")
		return
	}
	if utf8.RuneCountInString(note) > 200 {
		fail(w, r, back, "Keep the note under 200 characters.")
		return
	}
	groups, err := s.validGroups(r.Context(), formInts(r, "group"))
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	g := store.GameServer{ID: store.NewID(), Name: name, Kind: kind, Address: addr, Groups: groups, Note: note, Created: time.Now()}
	s.Store.Update(func(st *store.State) error {
		st.GameServers = append(st.GameServers, g)
		st.Widgets.Games = true
		return nil
	})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s.games.set(g.ID, games.Query(ctx, g.Kind, g.Address))
	}()
	done(w, r, back, "Added "+name+". It shows on the home page of the people who may play.")
}

func (s *Server) gameDelete(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.PathValue("id")
	s.Store.Update(func(st *store.State) error {
		st.GameServers = slices.DeleteFunc(st.GameServers, func(g store.GameServer) bool { return g.ID == id })
		return nil
	})
	done(w, r, "/admin/apps/games", "Removed.")
}
