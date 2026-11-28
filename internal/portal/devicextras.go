package portal

import (
	"bufio"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"postern/internal/notify"
	"postern/internal/store"
)

// Device extras: who made a device (from its MAC address), Wake-on-LAN, and
// the "allow / block / whose is it?" buttons on new-device alerts.

func (s *Server) deviceExtraRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /admin/devices/{mac}/wake", s.admin(s.deviceWake))
	mux.HandleFunc("POST /admin/devices/{mac}/wakebutton", s.admin(s.deviceWakeButton))
	mux.HandleFunc("GET /admin/devices/{mac}/quick", s.admin(s.deviceQuickPage))
	mux.HandleFunc("POST /admin/devices/{mac}/quick", s.admin(s.deviceQuick))
}

// ---- makers (IEEE OUI list) ----

type vendors struct {
	mu   sync.RWMutex
	byID map[string]string // "A4C361" -> "Apple"
	path string
}

const ouiURL = "https://standards-oui.ieee.org/oui/oui.csv"

func (v *vendors) lookup(mac string) string {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) < 3 {
		return ""
	}
	if hw[0]&0x02 != 0 {
		return "Private address" // randomized MAC (phones and laptops do this per network)
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.byID[fmt.Sprintf("%02X%02X%02X", hw[0], hw[1], hw[2])]
}

func (v *vendors) load() error {
	f, err := os.Open(v.path)
	if err != nil {
		return err
	}
	defer f.Close()
	m, err := parseOUI(f)
	if err != nil {
		return err
	}
	v.mu.Lock()
	v.byID = m
	v.mu.Unlock()
	return nil
}

func parseOUI(r io.Reader) (map[string]string, error) {
	cr := csv.NewReader(bufio.NewReader(r))
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	m := map[string]string{}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		if len(rec) < 3 || len(rec[1]) != 6 {
			continue
		}
		m[strings.ToUpper(rec[1])] = shortVendor(rec[2])
	}
	if len(m) < 1000 {
		return nil, fmt.Errorf("the maker list looks incomplete (%d entries)", len(m))
	}
	return m, nil
}

// shortVendor turns "Samsung Electronics Co.,Ltd" into "Samsung".
func shortVendor(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, ",("); i > 0 {
		s = s[:i]
	}
	suffixes := []string{" electronics", " corporation", " corp.", " corp", " co.", " co", " inc.", " inc", " ltd.", " ltd", " llc",
		" technologies", " technology", " communications", " international", " limited", " gmbh", " ag", " s.a.", " b.v."}
	for changed := true; changed; {
		changed = false
		s = strings.TrimSpace(s)
		low := strings.ToLower(s)
		for _, suf := range suffixes {
			if strings.HasSuffix(low, suf) && len(s) > len(suf) {
				s, changed = s[:len(s)-len(suf)], true
				break
			}
		}
	}
	// IEEE writes many names in capitals: "SAMSUNG" reads better as "Samsung".
	if len(s) > 4 && strings.ToUpper(s) == s && !strings.ContainsAny(s, "0123456789-&.") {
		words := strings.Fields(strings.ToLower(s))
		for i, w := range words {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
		s = strings.Join(words, " ")
	}
	return s
}

// RunVendors keeps the maker list (downloaded monthly from the IEEE) and
// fills in makers for devices that don't have one.
func (s *Server) RunVendors(ctx context.Context) {
	s.vendors.path = filepath.Join(s.cfg.Server.DataDir, "oui.csv")
	for {
		fi, err := os.Stat(s.vendors.path)
		if err != nil || time.Since(fi.ModTime()) > 30*24*time.Hour {
			if err := downloadOUI(ctx, s.vendors.path); err != nil {
				log.Printf("device makers: %v", err)
			}
		}
		if err := s.vendors.load(); err != nil && !os.IsNotExist(err) {
			log.Printf("device makers: %v", err)
		}
		s.fillVendors()
		select {
		case <-ctx.Done():
			return
		case <-time.After(24 * time.Hour):
		}
	}
}

func downloadOUI(ctx context.Context, path string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ouiURL, nil)
	req.Header.Set("User-Agent", "Postern")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, io.LimitReader(resp.Body, 32<<20)); err != nil {
		f.Close()
		return err
	}
	f.Close()
	g, _ := os.Open(tmp)
	_, perr := parseOUI(g)
	g.Close()
	if perr != nil {
		os.Remove(tmp)
		return perr
	}
	return os.Rename(tmp, path)
}

func (s *Server) fillVendors() {
	s.Store.Update(func(st *store.State) error {
		for i := range st.Devices {
			if st.Devices[i].Vendor == "" {
				st.Devices[i].Vendor = s.vendors.lookup(st.Devices[i].MAC)
			}
		}
		return nil
	})
}

// ---- new devices ----

// NewDevice is called when the network scan finds a device for the first time.
func (s *Server) NewDevice(d store.Device) {
	vendor := s.vendors.lookup(d.MAC)
	var guestCat string
	s.Store.Update(func(st *store.State) error {
		p := st.Device(d.MAC)
		if p == nil {
			return nil
		}
		p.Vendor = vendor
		// Devices on the guest network go into the guest category.
		g := st.GuestWiFi
		if pfx, err := netip.ParsePrefix(g.Range); err == nil && g.Category != "" && p.Category == "" && st.Category(g.Category) != nil {
			if ip, err := netip.ParseAddr(p.IP); err == nil && pfx.Contains(ip) {
				p.Category = g.Category
				guestCat = st.Category(g.Category).Name
			}
		}
		d = *p
		return nil
	})
	who := "An unknown device"
	switch {
	case d.Name != "" || d.Hostname != "":
		who = d.Label()
	case vendor == "Private address":
		who = "A phone or laptop (private address)"
	case vendor != "":
		who = "An unknown " + vendor + " device"
	}
	body := fmt.Sprintf("%s joined your network at %s (%s).", who, d.IP, d.MAC)
	if guestCat != "" {
		body += " It's on the guest network, so it went into " + guestCat + "."
	}
	base := "/admin/devices/" + d.MAC
	s.notify(notify.Message{Kind: "new_device", Tags: "new", Title: "New device: " + strings.TrimPrefix(strings.TrimPrefix(who, "An "), "A "),
		Body: body, URL: s.link(base),
		Actions: []notify.Action{
			{Label: "Allow", URL: s.link(base + "/quick?do=allow")},
			{Label: "Block", URL: s.link(base + "/quick?do=block")},
			{Label: "Whose is it?", URL: s.link(base + "/quick?do=assign")},
		}})
	s.audit.add(auditEntry{User: "postern", Area: "network", Action: "New device joined", Target: d.Label(), Detail: body, OK: true})
}

func (s *Server) deviceQuickPage(w http.ResponseWriter, r *http.Request, u *user) {
	d, ok := s.deviceFrom(w, r, u)
	if !ok {
		return
	}
	v, err := s.loadDir(r.Context())
	if err != nil {
		s.dirError(w, r, u, err)
		return
	}
	type person struct{ ID, Name string }
	var people []person
	for _, p := range v.people() {
		people = append(people, person{p.ID, displayName(p)})
	}
	do := r.URL.Query().Get("do")
	if do != "block" && do != "assign" {
		do = "allow"
	}
	st := s.Store.View()
	s.render(w, r, u, http.StatusOK, "device_quick.html", map[string]any{
		"Device": d, "Do": do, "People": people, "Categories": st.Categories, "Policy": st.PolicyFor(d),
	})
}

func (s *Server) deviceQuick(w http.ResponseWriter, r *http.Request, u *user) {
	d, ok := s.deviceFrom(w, r, u)
	if !ok {
		return
	}
	back := "/admin/devices/" + d.MAC
	var msg string
	err := s.Store.Update(func(st *store.State) error {
		p := st.Device(d.MAC)
		if p == nil {
			return fmt.Errorf("that device is gone")
		}
		switch r.FormValue("do") {
		case "block":
			cat := blockedCategory(st)
			p.Category, p.Allowed = cat, false
			msg = p.Label() + " is blocked: it can't reach the internet or your home network."
		case "assign":
			owner := r.FormValue("owner")
			if owner != "" && (!validUID(owner) || isService(owner)) {
				return fmt.Errorf("pick a person")
			}
			p.Owner, p.Allowed = owner, true
			if c := r.FormValue("category"); c != "" && st.Category(c) != nil {
				p.Category = c
			}
			if n := strings.Join(strings.Fields(r.FormValue("name")), " "); n != "" && len([]rune(n)) <= 40 {
				p.Name = n
			}
			msg = "Saved."
		default:
			p.Allowed = true
			msg = p.Label() + " is allowed. It keeps the rules of its category."
		}
		return nil
	})
	if err != nil {
		fail(w, r, back, "Couldn't save: "+err.Error()+".")
		return
	}
	done(w, r, back, msg)
}

// blockedCategory finds (or makes) a category whose rule is "Blocked".
func blockedCategory(st *store.State) string {
	for _, c := range st.Categories {
		if c.Policy == store.PolicyBlocked {
			return c.ID
		}
	}
	c := store.Category{ID: store.NewID(), Name: "Blocked", Policy: store.PolicyBlocked}
	st.Categories = append(st.Categories, c)
	return c.ID
}

// ---- Wake-on-LAN ----

func magicPacket(mac string) ([]byte, error) {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return nil, fmt.Errorf("not a MAC address")
	}
	p := make([]byte, 0, 102)
	for i := 0; i < 6; i++ {
		p = append(p, 0xff)
	}
	for i := 0; i < 16; i++ {
		p = append(p, hw...)
	}
	return p, nil
}

// wake sends the magic packet to the LAN's broadcast address and to
// 255.255.255.255, on the usual ports 9 and 7.
func (s *Server) wake(mac string) error {
	pkt, err := magicPacket(mac)
	if err != nil {
		return err
	}
	targets := []string{"255.255.255.255"}
	if s.LAN.IsValid() && s.LAN.Addr().Is4() {
		b := s.LAN.Masked().Addr().As4()
		bits := s.LAN.Bits()
		for i := bits; i < 32; i++ {
			b[i/8] |= 1 << (7 - i%8)
		}
		targets = append(targets, netip.AddrFrom4(b).String())
	}
	var sent int
	var last error
	for _, t := range targets {
		for _, port := range []int{9, 7} {
			c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(t), Port: port})
			if err != nil {
				last = err
				continue
			}
			if _, err := c.Write(pkt); err != nil {
				last = err
			} else {
				sent++
			}
			c.Close()
		}
	}
	if sent == 0 {
		return last
	}
	return nil
}

func (s *Server) deviceWake(w http.ResponseWriter, r *http.Request, u *user) {
	d, ok := s.deviceFrom(w, r, u)
	if !ok {
		return
	}
	back := r.FormValue("back")
	if back != "/" {
		back = "/admin/devices/" + d.MAC
	}
	if err := s.wake(d.MAC); err != nil {
		fail(w, r, back, "Couldn't send the wake-up: "+err.Error())
		return
	}
	s.audit.add(auditEntry{User: u.ID, IP: clientIP(r), Area: "network", Action: "Woke a device", Target: d.Label(), OK: true})
	done(w, r, back, "Sent a wake-up to "+d.Label()+". It usually takes 10–60 seconds to come up. (Wake-on-LAN has to be on in its BIOS or network settings.)")
}

func (s *Server) deviceWakeButton(w http.ResponseWriter, r *http.Request, u *user) {
	d, ok := s.deviceFrom(w, r, u)
	if !ok {
		return
	}
	on := r.FormValue("on") == "1"
	s.Store.Update(func(st *store.State) error {
		if p := st.Device(d.MAC); p != nil {
			p.Wake = on
		}
		return nil
	})
	done(w, r, "/admin/devices/"+d.MAC, map[bool]string{true: "There's a Wake button for it on your home page now.", false: "Removed from your home page."}[on])
}
