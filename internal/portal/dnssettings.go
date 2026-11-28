package portal

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"postern/internal/dns"
	"postern/internal/store"
)

func (s *Server) dnsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/traffic/settings", s.admin(s.dnsSettingsPage))
	mux.HandleFunc("POST /admin/traffic/lists", s.admin(s.listToggle))
	mux.HandleFunc("POST /admin/traffic/lists/add", s.admin(s.listAdd))
	mux.HandleFunc("POST /admin/traffic/lists/update", s.admin(s.listUpdateNow))
	mux.HandleFunc("POST /admin/traffic/lists/delete", s.admin(s.listDelete))
	mux.HandleFunc("POST /admin/traffic/allow", s.admin(s.allowAdd))
	mux.HandleFunc("POST /admin/traffic/unallow", s.admin(s.allowRemove))
	mux.HandleFunc("POST /admin/traffic/names", s.admin(s.namesSave))
	mux.HandleFunc("POST /admin/traffic/records", s.admin(s.recordAdd))
	mux.HandleFunc("POST /admin/traffic/records/delete", s.admin(s.recordDelete))
	mux.HandleFunc("POST /admin/traffic/cache/flush", s.admin(s.cacheFlush))
	mux.HandleFunc("POST /admin/devices/{mac}/pause", s.admin(s.devicePause))
	mux.HandleFunc("POST /admin/people/{id}/pause", s.admin(s.personPause))
	mux.HandleFunc("GET /admin/categories/{id}/rules", s.admin(s.categoryRulesPage))
	mux.HandleFunc("POST /admin/categories/{id}/rules", s.admin(s.categoryRulesSave))
}

type localName struct {
	Name, IP, From string
}

func (s *Server) dnsSettingsPage(w http.ResponseWriter, r *http.Request, u *user) {
	st := s.Store.View()
	// The names Postern answers right now, and where each came from.
	var names []localName
	custom := map[string]bool{}
	for _, rec := range st.DNS.Records {
		custom[slug(rec.Name)+"."+st.DNS.HomeSuffix()] = true
	}
	if s.DNS != nil {
		if r := s.DNS.Rules(); r != nil {
			for name, addrs := range r.Local {
				from := "app or device"
				if custom[name] {
					from = "added by you"
				}
				for _, a := range addrs {
					names = append(names, localName{name, a.String(), from})
				}
			}
		}
	}
	slices.SortFunc(names, func(a, b localName) int { return strings.Compare(a.Name, b.Name) })
	var ups []dns.Upstream
	var cache dns.CacheStats
	if s.DNS != nil {
		ups, cache = s.DNS.Upstreams(), s.DNS.CacheStats()
	}
	encrypted := len(ups) > 0
	for _, u := range ups {
		encrypted = encrypted && u.Encrypted()
	}
	s.render(w, r, u, http.StatusOK, "traffic_settings.html", map[string]any{
		"Lists": st.DNS.ListSubs(), "Allowed": st.DNS.Allowed, "Upstreams": upstreamsText(st.DNS.Upstreams),
		"Presets": dns.Presets, "Encrypted": encrypted, "Suffix": st.DNS.HomeSuffix(), "AutoNames": !st.DNS.NoAutoNames,
		"Records": st.DNS.Records, "Names": names, "Cache": cache, "Status": s.DNS.Status(),
	})
}

const settingsBack = "/admin/traffic/settings"

func (s *Server) listToggle(w http.ResponseWriter, r *http.Request, u *user) {
	id, on := r.FormValue("id"), r.FormValue("enabled") == "1"
	var name string
	var needsDownload bool
	s.Store.Update(func(st *store.State) error {
		st.DNS.Lists = st.DNS.ListSubs()
		for i := range st.DNS.Lists {
			if st.DNS.Lists[i].ID == id {
				st.DNS.Lists[i].Enabled, name = on, st.DNS.Lists[i].Name
				needsDownload = on && st.DNS.Lists[i].Updated.IsZero()
			}
		}
		return nil
	})
	if name == "" {
		fail(w, r, settingsBack+"#lists", "That list doesn't exist.")
		return
	}
	if needsDownload {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
		err := s.updateList(ctx, id)
		cancel()
		if err != nil {
			s.applyDNS()
			fail(w, r, settingsBack+"#lists", "Turned on "+name+", but downloading it failed: "+err.Error()+". Postern will try again later.")
			return
		}
	}
	s.applyDNS()
	if on {
		done(w, r, settingsBack+"#lists", "Blocking with "+name+".")
	} else {
		done(w, r, settingsBack+"#lists", "Stopped using "+name+".")
	}
}

func (s *Server) listAdd(w http.ResponseWriter, r *http.Request, u *user) {
	name := strings.Join(strings.Fields(r.FormValue("name")), " ")
	addr := strings.TrimSpace(r.FormValue("url"))
	if name == "" || len(name) > 60 || !(strings.HasPrefix(addr, "https://") || strings.HasPrefix(addr, "http://")) {
		fail(w, r, settingsBack+"#lists", "Give the list a name and a web address (https://…).")
		return
	}
	id := "custom-" + store.NewID()
	s.Store.Update(func(st *store.State) error {
		st.DNS.Lists = append(st.DNS.ListSubs(), dns.List{ID: id, Name: name, URL: addr, Kind: "custom", Enabled: true})
		return nil
	})
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	err := s.updateList(ctx, id)
	cancel()
	s.applyDNS()
	if err != nil {
		fail(w, r, settingsBack+"#lists", "Added "+name+", but downloading it failed: "+err.Error()+".")
		return
	}
	done(w, r, settingsBack+"#lists", "Added "+name+".")
}

func (s *Server) listUpdateNow(w http.ResponseWriter, r *http.Request, u *user) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if id := r.FormValue("id"); id != "" {
		if err := s.updateList(ctx, id); err != nil {
			fail(w, r, settingsBack+"#lists", "Update failed: "+err.Error())
			return
		}
	} else {
		s.updateLists(ctx, true)
	}
	s.applyDNS()
	done(w, r, settingsBack+"#lists", "Lists updated.")
}

func (s *Server) listDelete(w http.ResponseWriter, r *http.Request, u *user) {
	id := r.FormValue("id")
	if !strings.HasPrefix(id, "custom-") {
		fail(w, r, settingsBack+"#lists", "Built-in lists can be turned off, not deleted.")
		return
	}
	s.Store.Update(func(st *store.State) error {
		st.DNS.Lists = slices.DeleteFunc(st.DNS.ListSubs(), func(l dns.List) bool { return l.ID == id })
		return nil
	})
	if s.DNSLists != nil {
		s.DNSLists.Forget(id)
	}
	s.applyDNS()
	done(w, r, settingsBack+"#lists", "Deleted the list.")
}

func (s *Server) allowAdd(w http.ResponseWriter, r *http.Request, u *user) {
	back := backTo(r)
	d, ok := dns.NormalizeDomain(r.FormValue("domain"))
	if !ok {
		fail(w, r, back, "Type a site like example.com.")
		return
	}
	s.Store.Update(func(st *store.State) error {
		if !slices.Contains(st.DNS.Allowed, d) {
			st.DNS.Allowed = append(st.DNS.Allowed, d)
			slices.Sort(st.DNS.Allowed)
		}
		st.DNS.Blocked = slices.DeleteFunc(st.DNS.Blocked, func(x string) bool { return x == d })
		return nil
	})
	s.applyDNS()
	done(w, r, back, d+" is always allowed now, even if a block list includes it.")
}

func (s *Server) allowRemove(w http.ResponseWriter, r *http.Request, u *user) {
	d, _ := dns.NormalizeDomain(r.FormValue("domain"))
	s.Store.Update(func(st *store.State) error {
		st.DNS.Allowed = slices.DeleteFunc(st.DNS.Allowed, func(x string) bool { return x == d })
		return nil
	})
	s.applyDNS()
	done(w, r, settingsBack+"#allow", d+" follows the block lists again.")
}

var suffixRe = func(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" || slug(part) != part {
			return false
		}
	}
	return true
}

func (s *Server) namesSave(w http.ResponseWriter, r *http.Request, u *user) {
	suffix := strings.Trim(strings.ToLower(strings.TrimSpace(r.FormValue("suffix"))), ".")
	if !suffixRe(suffix) {
		fail(w, r, settingsBack+"#names", "Use a simple name like home or lan.")
		return
	}
	if suffix == "local" {
		fail(w, r, settingsBack+"#names", ".local is used by Apple devices and printers to find each other. Pick another, like home.")
		return
	}
	s.Store.Update(func(st *store.State) error {
		st.DNS.Suffix, st.DNS.NoAutoNames = suffix, r.FormValue("auto") != "1"
		return nil
	})
	s.applyDNS()
	done(w, r, settingsBack+"#names", "Saved. Names end in ."+suffix+".")
}

func (s *Server) recordAdd(w http.ResponseWriter, r *http.Request, u *user) {
	name := slug(r.FormValue("name"))
	ip, err := netip.ParseAddr(strings.TrimSpace(r.FormValue("ip")))
	if name == "" || err != nil {
		fail(w, r, settingsBack+"#names", "Give it a name (like nas) and an address (like 192.168.1.10).")
		return
	}
	s.Store.Update(func(st *store.State) error {
		st.DNS.Records = slices.DeleteFunc(st.DNS.Records, func(x store.LocalRecord) bool { return slug(x.Name) == name })
		st.DNS.Records = append(st.DNS.Records, store.LocalRecord{Name: name, IP: ip.String()})
		return nil
	})
	s.applyDNS()
	done(w, r, settingsBack+"#names", name+"."+s.Store.View().DNS.HomeSuffix()+" now points at "+ip.String()+".")
}

func (s *Server) recordDelete(w http.ResponseWriter, r *http.Request, u *user) {
	name := slug(r.FormValue("name"))
	s.Store.Update(func(st *store.State) error {
		st.DNS.Records = slices.DeleteFunc(st.DNS.Records, func(x store.LocalRecord) bool { return slug(x.Name) == name })
		return nil
	})
	s.applyDNS()
	done(w, r, settingsBack+"#names", "Removed "+name+".")
}

func (s *Server) cacheFlush(w http.ResponseWriter, r *http.Request, u *user) {
	if s.DNS != nil {
		s.DNS.FlushCache()
	}
	done(w, r, settingsBack+"#cache", "Cleared. The next lookup of every site goes out to the internet again.")
}
