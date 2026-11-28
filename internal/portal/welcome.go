package portal

import (
	"context"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"postern/internal/directory"
	"postern/internal/store"
)

// The setup guide walks a new admin through the few choices that matter,
// in plain words: how Postern fits on the network, ad blocking, the people
// they share with, and their first app.

type welcomeStep struct {
	ID, Title, Blurb string
}

var welcomeSteps = []welcomeStep{
	{"account", "Your admin account", "The account you use to manage Postern."},
	{"network", "How Postern fits on your network", "Watch and filter, or be your router."},
	{"blocking", "Block ads and bad sites", "Pick how strict to be. You can change it any time."},
	{"family", "Add the people you share with", "Send them a link, or add them yourself."},
	{"app", "Add your first app", "Jellyfin, Home Assistant, Nextcloud, anything you host."},
}

// blockingLevels: what each choice turns on.
var blockingLevels = []struct {
	ID, Label, Blurb string
	Lists            []string
}{
	{"off", "Off", "Don't block anything.", nil},
	{"standard", "Standard (recommended)", "Ads and trackers. Rarely breaks a site.", []string{"hagezi-light"}},
	{"strict", "Strict", "More ads and trackers, plus malware and scams.", []string{"hagezi-pro", "hagezi-tif"}},
	{"family", "Family", "Strict, plus adult and gambling sites.", []string{"hagezi-pro", "hagezi-tif", "hagezi-nsfw", "hagezi-gambling"}},
}

func (s *Server) welcomeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/welcome", s.admin(s.welcomePage))
	mux.HandleFunc("POST /admin/welcome/{step}", s.admin(s.welcomeSubmit))
}

// welcomeProgress: steps done, and the first one that isn't.
func welcomeProgress(st store.State) (done int, next string) {
	for _, w := range welcomeSteps {
		if w.ID == "account" || st.Setup.Done[w.ID] {
			done++
		} else if next == "" {
			next = w.ID
		}
	}
	return done, next
}

// welcomeBanner is shown on Home until the guide is finished or closed.
func (s *Server) welcomeBanner(u *user) map[string]any {
	if !u.IsAdmin() {
		return nil
	}
	st := s.Store.View()
	done, next := welcomeProgress(st)
	if st.Setup.Skipped || next == "" {
		return nil
	}
	return map[string]any{"Done": done, "Total": len(welcomeSteps), "Next": next, "Pct": done * 100 / len(welcomeSteps)}
}

func (s *Server) welcomePage(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	done, next := welcomeProgress(st)
	step := r.URL.Query().Get("step")
	if !slices.ContainsFunc(welcomeSteps, func(w welcomeStep) bool { return w.ID == step }) {
		step = next
		if step == "" {
			step = "finished"
		}
	}
	data := map[string]any{
		"Steps": welcomeSteps, "Step": step, "DoneSteps": st.Setup.Done, "DoneCount": done, "Total": len(welcomeSteps),
		"Mode": st.Setup.Mode, "Enforce": s.cfg.Firewall.Enforce, "Levels": blockingLevels, "Level": blockingLevel(st),
		"Self": s.Self, "Suffix": st.DNS.HomeSuffix(),
	}
	if s.Self.IsValid() {
		data["SelfIP"] = s.Self.String()
	}
	if s.DNSActivity != nil {
		sum := s.DNSActivity.Summarize(time.Now(), 1, "")
		data["Lookups"] = sum.Total
	}
	switch step {
	case "family":
		if v, err := s.loadDir(r.Context()); err == nil {
			data["People"] = v.people()
			data["Groups"] = v.Groups
			data["AdminsID"] = v.Admins
		}
		if t := r.URL.Query().Get("invite"); t != "" && s.Invites != nil {
			if inv, ok := s.Invites.Get(t); ok {
				data["InviteURL"] = inviteLink(r, inv.Token)
			}
		}
	case "app":
		if v, err := s.loadDir(r.Context()); err == nil {
			data["Groups"] = v.Groups
			data["AdminsID"] = v.Admins
		}
		data["Apps"] = st.Apps
	}
	s.render(w, r, u, http.StatusOK, "welcome.html", data)
}

func blockingLevel(st store.State) string {
	on := map[string]bool{}
	for _, l := range st.DNS.ListSubs() {
		if l.Enabled {
			on[l.ID] = true
		}
	}
	for i := len(blockingLevels) - 1; i >= 1; i-- {
		all := true
		for _, id := range blockingLevels[i].Lists {
			all = all && on[id]
		}
		if all {
			return blockingLevels[i].ID
		}
	}
	if len(on) > 0 {
		return "custom"
	}
	return "off"
}

func (s *Server) markStep(id string) {
	s.Store.Update(func(st *store.State) error {
		if st.Setup.Done == nil {
			st.Setup.Done = map[string]bool{}
		}
		st.Setup.Done[id] = true
		return nil
	})
}

// nextStepURL is where to go after finishing a step.
func (s *Server) nextStepURL() string {
	if _, next := welcomeProgress(s.Store.View()); next != "" {
		return "/admin/welcome?step=" + next
	}
	return "/admin/welcome?step=finished"
}

func (s *Server) welcomeSubmit(w http.ResponseWriter, r *http.Request, u *user) {
	step := r.PathValue("step")
	back := "/admin/welcome?step=" + step
	switch step {
	case "skip":
		s.Store.Update(func(st *store.State) error { st.Setup.Skipped = r.FormValue("undo") != "1"; return nil })
		if r.FormValue("undo") == "1" {
			http.Redirect(w, r, "/admin/welcome", http.StatusSeeOther)
			return
		}
		done(w, r, "/", "Closed the setup guide. It's under Settings if you want it again.")
		return

	case "network":
		mode := r.FormValue("mode")
		if mode != "dns" && mode != "gateway" {
			fail(w, r, back, "Pick one of the two.")
			return
		}
		s.Store.Update(func(st *store.State) error { st.Setup.Mode = mode; return nil })
		s.markStep("network")
		done(w, r, s.nextStepURL(), "Saved. You can come back to these instructions any time.")
		return

	case "blocking":
		level := r.FormValue("level")
		idx := -1
		for i, l := range blockingLevels {
			if l.ID == level {
				idx = i
			}
		}
		if idx < 0 {
			fail(w, r, back, "Pick a level.")
			return
		}
		want := blockingLevels[idx].Lists
		var fetch []string
		s.Store.Update(func(st *store.State) error {
			st.DNS.Lists = st.DNS.ListSubs()
			for i := range st.DNS.Lists {
				l := &st.DNS.Lists[i]
				if l.Kind == "custom" {
					continue
				}
				l.Enabled = slices.Contains(want, l.ID)
				if l.Enabled && l.Updated.IsZero() {
					fetch = append(fetch, l.ID)
				}
			}
			return nil
		})
		s.applyDNS()
		if len(fetch) > 0 {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				defer cancel()
				for _, id := range fetch {
					if err := s.updateList(ctx, id); err != nil {
						log.Printf("setup: list %s: %v", id, err)
					}
				}
				s.applyDNS()
			}()
		}
		s.markStep("blocking")
		msg := "Blocking is off."
		if len(want) > 0 {
			msg = "Blocking turned on (" + blockingLevels[idx].Label + "). Lists download in the background."
		}
		done(w, r, s.nextStepURL(), msg)
		return

	case "family":
		s.welcomeFamily(w, r, u, back)
		return

	case "app":
		if r.FormValue("skip") == "1" {
			s.markStep("app")
			http.Redirect(w, r, s.nextStepURL(), http.StatusSeeOther)
			return
		}
		name, addr, msg := cleanApp(r.FormValue("name"), r.FormValue("url"))
		if msg != "" {
			fail(w, r, back, msg)
			return
		}
		groups, err := s.validGroups(r.Context(), formInts(r, "group"))
		if err != nil {
			s.dirError(w, r, u, err)
			return
		}
		a := store.App{ID: store.NewID(), Name: name, URL: addr, Groups: groups, Created: time.Now(), Kind: detectKind(r.Context(), addr)}
		if err := s.Store.Update(func(st *store.State) error { st.Apps = append(st.Apps, a); return nil }); err != nil {
			fail(w, r, back, "Couldn't save the app.")
			return
		}
		s.checkSoon(a)
		s.markStep("app")
		done(w, r, s.nextStepURL(), "Added "+name+". Its page has a step-by-step guide to sign in with Postern accounts.")
		return
	}
	http.NotFound(w, r)
}

// welcomeFamily: make a Family group, then an invite link or an account.
func (s *Server) welcomeFamily(w http.ResponseWriter, r *http.Request, u *user, back string) {
	ctx := r.Context()
	if r.FormValue("skip") == "1" || r.FormValue("finish") == "1" {
		s.markStep("family")
		http.Redirect(w, r, s.nextStepURL(), http.StatusSeeOther)
		return
	}
	groupName := strings.Join(strings.Fields(r.FormValue("group_name")), " ")
	if groupName == "" {
		groupName = "Family"
	}
	if len(groupName) > 40 || directory.IsSystemGroup(groupName) || groupName == directory.AdminsGroup {
		fail(w, r, back, "Pick another name for the group.")
		return
	}
	groups, err := s.Dir.Groups(ctx)
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	gid := -1
	for _, g := range groups {
		if strings.EqualFold(g.DisplayName, groupName) {
			gid = g.ID
		}
	}
	if gid < 0 {
		g, err := s.Dir.CreateGroup(ctx, groupName)
		if err != nil {
			fail(w, r, back, "Couldn't create the group: "+friendlyErr(err))
			return
		}
		gid = g.ID
	}
	switch r.FormValue("how") {
	case "invite":
		if s.Invites == nil {
			fail(w, r, back, "Invites aren't available.")
			return
		}
		inv, err := s.Invites.Create(gid, "Setup guide", u.ID, 7*24*time.Hour, 10)
		if err != nil {
			fail(w, r, back, "Couldn't make the invite.")
			return
		}
		s.markStep("family")
		done(w, r, back+"&invite="+inv.Token, "Here's your invite link. Send it to the people in "+groupName+".")
	case "add":
		uid := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
		pass := r.FormValue("password")
		if msg := checkNewAccount(uid, pass); msg != "" {
			fail(w, r, back, msg)
			return
		}
		if err := s.createPerson(ctx, uid, strings.TrimSpace(r.FormValue("display")), "", pass, []int{gid}); err != nil {
			fail(w, r, back, "Couldn't add them: "+friendlyErr(err))
			return
		}
		s.markStep("family")
		done(w, r, back, "Added "+uid+" to "+groupName+". Add someone else, or go on.")
	default:
		fail(w, r, back, "Pick how to add them.")
	}
}
