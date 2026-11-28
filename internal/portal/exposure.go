package portal

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"postern/internal/notify"
)

// Port exposure: which ports your router forwards from the internet into
// your home, read from the router itself over UPnP (the same way games and
// apps open ports). Postern then connects to each one from inside to say
// what's answering. Nothing is sent to an outside scanner, so forwards you
// set by hand in the router's own settings may not show up.

type portForward struct {
	External  int
	Internal  int
	Protocol  string // TCP or UDP
	Client    string // inside address
	Desc      string
	Enabled   bool
	Lease     int // seconds; 0 = permanent
	Device    string
	Answer    string // what answers inside
	Risk      string // "high", "medium", "low"
	Advice    string
	Key       string
	FirstSeen time.Time
}

type exposureState struct {
	mu        sync.Mutex
	checked   time.Time
	err       string
	router    string // router model, from UPnP
	public    string // public address the router reports
	forwards  []portForward
	natpmp    bool
	known     map[string]time.Time // forward key -> first seen
	firstScan bool
}

type watchState struct {
	exposure exposureState
	expiry   expiryState
}

func (s *Server) RunExposure(ctx context.Context) {
	s.watch.exposure.known = map[string]time.Time{}
	s.watch.exposure.firstScan = true
	for {
		s.scanExposure(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Minute):
		}
	}
}

func (s *Server) scanExposure(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	e := &s.watch.exposure
	igd, err := discoverIGD(ctx)
	var fwd []portForward
	var public, model string
	if err == nil {
		model = igd.model
		public, _ = igd.externalIP(ctx)
		fwd, err = igd.forwards(ctx)
	}
	natpmp := natPMPSupported(s.routerAddr())

	st := s.Store.View()
	byIP := map[string]string{}
	for _, d := range st.Devices {
		byIP[d.IP] = d.Label()
	}
	if s.Self.IsValid() {
		byIP[s.Self.String()] = "Postern (this machine)"
	}
	var wg sync.WaitGroup
	for i := range fwd {
		f := &fwd[i]
		f.Key = fmt.Sprintf("%s/%d->%s:%d", f.Protocol, f.External, f.Client, f.Internal)
		f.Device = byIP[f.Client]
		if f.Device == "" {
			f.Device = f.Client
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.Answer = probeInside(ctx, f.Protocol, f.Client, f.Internal)
			f.Risk, f.Advice = portRisk(f.Protocol, f.Internal, f.Answer)
		}()
	}
	wg.Wait()
	sort.Slice(fwd, func(i, j int) bool {
		return riskRank(fwd[i].Risk) > riskRank(fwd[j].Risk) || (fwd[i].Risk == fwd[j].Risk && fwd[i].External < fwd[j].External)
	})

	e.mu.Lock()
	var fresh []portForward
	now := time.Now()
	for i := range fwd {
		if t, ok := e.known[fwd[i].Key]; ok {
			fwd[i].FirstSeen = t
		} else {
			e.known[fwd[i].Key] = now
			fwd[i].FirstSeen = now
			if !e.firstScan && fwd[i].Enabled {
				fresh = append(fresh, fwd[i])
			}
		}
	}
	e.checked, e.forwards, e.public, e.router, e.natpmp = now, fwd, public, model, natpmp
	e.err = ""
	if err != nil {
		e.err = err.Error()
	}
	e.firstScan = false
	e.mu.Unlock()

	for _, f := range fresh {
		s.notify(notify.Message{Kind: "exposed", Tags: "warning",
			Title: fmt.Sprintf("New port open to the internet: %s %d", f.Protocol, f.External),
			Body:  fmt.Sprintf("Your router now forwards %s port %d to %s (port %d)%s. %s", f.Protocol, f.External, f.Device, f.Internal, descPart(f.Desc), f.Advice),
			URL:   s.link("/admin/exposure")})
		s.audit.add(auditEntry{User: "postern", Area: "network", Action: "New port forward on the router", Target: f.Key, Detail: f.Advice})
	}
}

func descPart(d string) string {
	if d == "" {
		return ""
	}
	return ", opened by “" + d + "”"
}

func riskRank(r string) int { return map[string]int{"high": 3, "medium": 2, "low": 1}[r] }

// portRisk explains a forwarded port in plain words.
func portRisk(proto string, port int, answer string) (string, string) {
	known := map[int][2]string{
		21:    {"high", "FTP sends passwords unencrypted. Close it, or use SFTP over a VPN."},
		22:    {"medium", "SSH: bots try passwords on it all day. Use keys only (no passwords), or reach it over a VPN."},
		23:    {"high", "Telnet is unencrypted and a favourite of botnets. Close it."},
		445:   {"high", "Windows file sharing should never be open to the internet. Close it."},
		139:   {"high", "Windows file sharing should never be open to the internet. Close it."},
		3389:  {"high", "Remote Desktop is attacked constantly. Close it and use a VPN instead."},
		5900:  {"high", "VNC screen sharing is often weakly protected. Close it and use a VPN."},
		3306:  {"high", "A database (MySQL) shouldn't be reachable from the internet."},
		5432:  {"high", "A database (PostgreSQL) shouldn't be reachable from the internet."},
		6379:  {"high", "Redis has no password by default. Close it."},
		27017: {"high", "MongoDB shouldn't be reachable from the internet."},
		8080:  {"medium", "A web app without HTTPS: passwords travel unencrypted. Put it behind HTTPS or a VPN."},
		80:    {"low", "Web (HTTP). Fine if it only redirects to HTTPS."},
		443:   {"low", "Web (HTTPS). Make sure everything behind it asks for a sign-in."},
		32400: {"low", "Plex. Normal if you share Plex outside your home."},
		8096:  {"medium", "Jellyfin without HTTPS. Put it behind HTTPS (a reverse proxy) before sharing it."},
		8920:  {"low", "Jellyfin over HTTPS."},
		51820: {"low", "WireGuard VPN. This is the safe way in."},
		1194:  {"low", "OpenVPN. This is a safe way in."},
		25565: {"low", "Minecraft. Normal for a server friends join; keep it updated and use a whitelist."},
		27015: {"low", "A Steam game server. Normal if friends play on it."},
		3074:  {"low", "Xbox Live / game traffic, usually opened by a console."},
		3478:  {"low", "Game and voice chat traffic (STUN), usually opened by a console or app."},
	}
	if k, ok := known[port]; ok {
		return k[0], k[1]
	}
	switch {
	case strings.HasPrefix(answer, "Nothing answers"):
		return "low", "Nothing answers inside, so this forward does nothing right now. Remove it if you don't need it."
	case strings.HasPrefix(answer, "Web page (HTTP"):
		return "medium", "A web page without HTTPS. Make sure it asks for a sign-in, and add HTTPS."
	case strings.HasPrefix(answer, "Web page (HTTPS"):
		return "low", "A web page over HTTPS. Make sure it asks for a sign-in."
	case strings.HasPrefix(answer, "SSH"):
		return "medium", "SSH: use keys only, or reach it over a VPN."
	case proto == "UDP":
		return "low", "Probably a game, a console or a voice app. Remove it if you don't recognise it."
	}
	return "medium", "Something you may not recognise. If you don't know what it is, remove the forward in your router."
}

// probeInside connects to the forwarded address from inside and says what answers.
func probeInside(ctx context.Context, proto, host string, port int) string {
	if proto == "UDP" {
		return "UDP (can't be tested safely)"
	}
	addr := net.JoinHostPort(host, fmt.Sprint(port))
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "Nothing answers inside"
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	// Some services talk first (SSH, FTP, mail).
	buf := make([]byte, 256)
	if n, _ := c.Read(buf); n > 0 {
		c.Close()
		line := strings.TrimSpace(strings.SplitN(string(buf[:n]), "\n", 2)[0])
		switch {
		case strings.HasPrefix(line, "SSH-"):
			return "SSH (" + line + ")"
		case strings.HasPrefix(line, "220"):
			return "FTP or mail server"
		}
		return "Something that talks first: " + clip(line, 60)
	}
	c.Close()
	// TLS?
	tc, err := tls.DialWithDialer(&d, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err == nil {
		tc.Close()
		if srv := httpServer(ctx, "https://"+addr); srv != "" {
			return "Web page (HTTPS, " + srv + ")"
		}
		return "Web page (HTTPS)"
	}
	if srv := httpServer(ctx, "http://"+addr); srv != "" {
		return "Web page (HTTP, " + srv + ")"
	}
	return "Something answers (unknown)"
}

func httpServer(ctx context.Context, u string) string {
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	if t := htmlTitle(body); t != "" {
		return clip(t, 40)
	}
	if sv := resp.Header.Get("Server"); sv != "" {
		return clip(sv, 40)
	}
	return fmt.Sprintf("HTTP %d", resp.StatusCode)
}

func htmlTitle(b []byte) string {
	low := bytes.ToLower(b)
	i := bytes.Index(low, []byte("<title"))
	if i < 0 {
		return ""
	}
	j := bytes.IndexByte(low[i:], '>')
	if j < 0 {
		return ""
	}
	k := bytes.Index(low[i+j:], []byte("</title>"))
	if k < 0 {
		return ""
	}
	return strings.Join(strings.Fields(string(b[i+j+1:i+j+k])), " ")
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// ---- UPnP Internet Gateway Device ----

type igd struct {
	control string // SOAP control URL
	service string // service type
	model   string
}

func discoverIGD(ctx context.Context) (*igd, error) {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	for _, st := range []string{"urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"} {
		msg := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + st + "\r\n\r\n"
		conn.WriteToUDP([]byte(msg), dst)
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	seen := map[string]bool{}
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(buf[:n])), nil)
		if err != nil {
			continue
		}
		loc := resp.Header.Get("Location")
		if loc == "" || seen[loc] {
			continue
		}
		seen[loc] = true
		if g, err := describeIGD(ctx, loc); err == nil {
			return g, nil
		}
	}
	return nil, fmt.Errorf("your router didn't answer over UPnP (it may be turned off in the router's settings)")
}

type upnpDevice struct {
	ModelName    string        `xml:"modelName"`
	FriendlyName string        `xml:"friendlyName"`
	Services     []upnpService `xml:"serviceList>service"`
	Devices      []upnpDevice  `xml:"deviceList>device"`
}

type upnpService struct {
	Type       string `xml:"serviceType"`
	ControlURL string `xml:"controlURL"`
}

func describeIGD(ctx context.Context, loc string) (*igd, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, loc, nil)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var root struct {
		URLBase string     `xml:"URLBase"`
		Device  upnpDevice `xml:"device"`
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&root); err != nil {
		return nil, err
	}
	base, _ := url.Parse(loc)
	if root.URLBase != "" {
		if b, err := url.Parse(root.URLBase); err == nil {
			base = b
		}
	}
	var find func(d upnpDevice) *upnpService
	find = func(d upnpDevice) *upnpService {
		for i := range d.Services {
			t := d.Services[i].Type
			if strings.Contains(t, "WANIPConnection") || strings.Contains(t, "WANPPPConnection") {
				return &d.Services[i]
			}
		}
		for _, c := range d.Devices {
			if s := find(c); s != nil {
				return s
			}
		}
		return nil
	}
	svc := find(root.Device)
	if svc == nil {
		return nil, fmt.Errorf("no WAN connection service")
	}
	ctl, err := base.Parse(svc.ControlURL)
	if err != nil {
		return nil, err
	}
	model := root.Device.FriendlyName
	if model == "" {
		model = root.Device.ModelName
	}
	return &igd{control: ctl.String(), service: svc.Type, model: model}, nil
}

func (g *igd) soap(ctx context.Context, action, args string) ([]byte, int, error) {
	body := `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>` +
		`<u:` + action + ` xmlns:u="` + g.service + `">` + args + `</u:` + action + `></s:Body></s:Envelope>`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, g.control, strings.NewReader(body))
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+g.service+"#"+action+`"`)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return b, resp.StatusCode, err
}

// xmlValue pulls <name>value</name> out of a SOAP answer.
func xmlValue(b []byte, name string) string {
	open := "<" + name + ">"
	i := bytes.Index(b, []byte(open))
	if i < 0 {
		return ""
	}
	rest := b[i+len(open):]
	j := bytes.Index(rest, []byte("</"+name+">"))
	if j < 0 {
		return ""
	}
	return strings.TrimSpace(string(rest[:j]))
}

func (g *igd) externalIP(ctx context.Context) (string, error) {
	b, code, err := g.soap(ctx, "GetExternalIPAddress", "")
	if err != nil || code != 200 {
		return "", fmt.Errorf("no answer")
	}
	return xmlValue(b, "NewExternalIPAddress"), nil
}

func (g *igd) forwards(ctx context.Context) ([]portForward, error) {
	var out []portForward
	for i := 0; i < 256; i++ {
		b, code, err := g.soap(ctx, "GetGenericPortMappingEntry", fmt.Sprintf("<NewPortMappingIndex>%d</NewPortMappingIndex>", i))
		if err != nil {
			return out, err
		}
		if code != 200 {
			break // past the last entry (error 713)
		}
		var f portForward
		fmt.Sscan(xmlValue(b, "NewExternalPort"), &f.External)
		fmt.Sscan(xmlValue(b, "NewInternalPort"), &f.Internal)
		fmt.Sscan(xmlValue(b, "NewLeaseDuration"), &f.Lease)
		f.Protocol = strings.ToUpper(xmlValue(b, "NewProtocol"))
		f.Client = xmlValue(b, "NewInternalClient")
		f.Desc = xmlValue(b, "NewPortMappingDescription")
		f.Enabled = xmlValue(b, "NewEnabled") != "0"
		out = append(out, f)
	}
	return out, nil
}

// natPMPSupported asks the router for its public address over NAT-PMP. It
// can't list forwards that way, but it's worth knowing apps can open ports.
func natPMPSupported(router interface{ String() string }) bool {
	addr := router.String()
	if addr == "" || addr == "invalid IP" {
		return false
	}
	c, err := net.DialTimeout("udp4", net.JoinHostPort(addr, "5351"), 2*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte{0, 0}); err != nil {
		return false
	}
	buf := make([]byte, 12)
	n, err := c.Read(buf)
	return err == nil && n >= 8 && buf[1] == 128 && binary.BigEndian.Uint16(buf[2:4]) == 0
}

func (s *Server) exposurePage(w http.ResponseWriter, r *http.Request, u *user) {
	e := &s.watch.exposure
	e.mu.Lock()
	data := map[string]any{"Checked": e.checked, "Err": e.err, "Router": e.router, "Public": e.public,
		"Forwards": append([]portForward(nil), e.forwards...), "NATPMP": e.natpmp}
	e.mu.Unlock()
	high := 0
	for _, f := range data["Forwards"].([]portForward) {
		if f.Risk == "high" && f.Enabled {
			high++
		}
	}
	data["High"] = high
	s.render(w, r, u, http.StatusOK, "exposure.html", data)
}

func (s *Server) exposureScan(w http.ResponseWriter, r *http.Request, u *user) {
	s.scanExposure(r.Context())
	done(w, r, "/admin/exposure", "Checked your router again.")
}
