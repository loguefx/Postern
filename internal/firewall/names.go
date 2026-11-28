package firewall

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"postern/internal/store"
)

// Device names, found the ways your router and your phone find them:
//
//   - DHCP: when a device joins, it sends its name (option 12) in a broadcast
//     to the router. Postern listens for those broadcasts; it never answers.
//   - mDNS (Bonjour): TVs, speakers, phones and computers announce friendly
//     names for their services ("Living Room TV", "Logue's iPad").
//   - NetBIOS: Windows PCs answer with their computer name.

// Found is what Postern learned about one device's name.
type Found struct {
	Name   string // the best friendly name from this source
	Model  string // e.g. "Google TV Streamer"
	Source string // dhcp, mdns, netbios
	rank   int
}

// ---- generic names ----

var genericRe = regexp.MustCompile(`(?i)^(android|samsung|iphone|ipad|ipod|macbook|amazon|kindle|echo|esp|espressif|esp32|esp8266|wlan|wifi|localhost|unknown|device|client|host|mobile|phone|tablet|tv|smarttv|lgwebostv|chromecast|roku|google|nest|ring|tuya|shelly|tasmota|wled|hs\d+|kp\d+|ep\d+|lwip\d*|linux|ubuntu|debian|raspberrypi|pi|dhcp|none|null)` +
	`([-_ ]?[0-9a-z]{0,40})?$`)

var hexish = regexp.MustCompile(`(?i)^[0-9a-f]{8,}$|^[0-9a-f]{2}([-:]?[0-9a-f]{2}){5}$`)

func init() { store.GenericNameFunc = Generic }

// Generic says whether a name tells you nothing about which device it is
// ("Android-5", "ESP_3A2F1B", "c4299665c4a6").
func Generic(name string) bool {
	n := strings.TrimSuffix(strings.TrimSpace(name), ".local")
	if n == "" {
		return true
	}
	return genericRe.MatchString(n) || hexish.MatchString(n) || strings.HasPrefix(strings.ToLower(n), "linux-standard-pc")
}

// CleanName tidies a name for display: no ".local", no trailing MAC.
func CleanName(name string) string {
	n := strings.TrimSpace(name)
	n = strings.TrimSuffix(n, ".")
	n = strings.TrimSuffix(n, ".local")
	n = strings.TrimSuffix(n, ".lan")
	n = strings.TrimSuffix(n, ".home")
	n = macSuffix.ReplaceAllString(n, "")
	return strings.TrimSpace(n)
}

var macSuffix = regexp.MustCompile(`\s*\[([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\]$`)

// ---- DHCP (listen only) ----

// ListenDHCP hears devices asking the router for an address and reports the
// name each one sends. It never replies, so it can't disturb your router.
func ListenDHCP(ctx context.Context, onName func(mac, name, vendor string)) error {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			if serr == nil {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
			}
		})
		return serr
	}}
	pc, err := lc.ListenPacket(ctx, "udp4", ":67")
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); pc.Close() }()
	buf := make([]byte, 1500)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if mac, name, vendor, ok := parseDHCP(buf[:n]); ok {
			onName(mac, name, vendor)
		}
	}
}

func parseDHCP(b []byte) (mac, name, vendor string, ok bool) {
	if len(b) < 240 || b[0] != 1 || b[1] != 1 || b[2] != 6 { // BOOTREQUEST, Ethernet
		return
	}
	if binary.BigEndian.Uint32(b[236:240]) != 0x63825363 {
		return
	}
	mac = net.HardwareAddr(b[28:34]).String()
	for i := 240; i < len(b); {
		code := b[i]
		if code == 255 {
			break
		}
		if code == 0 {
			i++
			continue
		}
		if i+1 >= len(b) {
			break
		}
		l := int(b[i+1])
		if i+2+l > len(b) {
			break
		}
		v := b[i+2 : i+2+l]
		switch code {
		case 12: // host name
			name = printable(string(v))
		case 81: // client FQDN: flags, rcode1, rcode2, name
			if name == "" && len(v) > 3 {
				name = printable(fqdnName(v[3:]))
			}
		case 60:
			vendor = printable(string(v))
		}
		i += 2 + l
	}
	return mac, name, vendor, name != ""
}

// fqdnName reads option 81's name, which may be wire-format labels or plain text.
func fqdnName(v []byte) string {
	if len(v) > 0 && int(v[0]) < len(v) && v[0] < 64 && v[0] > 0 {
		var labels []string
		for i := 0; i < len(v) && v[i] != 0; {
			l := int(v[i])
			if i+1+l > len(v) {
				break
			}
			labels = append(labels, string(v[i+1:i+1+l]))
			i += 1 + l
		}
		if len(labels) > 0 {
			return labels[0]
		}
	}
	s, _, _ := strings.Cut(string(v), ".")
	return s
}

func printable(s string) string {
	s = strings.TrimRight(s, "\x00")
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r != 127 {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

// ---- mDNS ----

// Service types worth asking about, best names first.
var mdnsServices = []struct {
	Type string
	Rank int // lower is better
}{
	{"_companion-link._tcp.local", 1}, // Apple devices: "Logue's iPhone"
	{"_googlecast._tcp.local", 1},     // fn= friendly name, md= model
	{"_amzn-wplay._tcp.local", 1},     // Fire TV: n= friendly name
	{"_androidtvremote2._tcp.local", 1},
	{"_airplay._tcp.local", 2},
	{"_raop._tcp.local", 2}, // "AABBCCDDEEFF@Kitchen"
	{"_sonos._tcp.local", 2},
	{"_hap._tcp.local", 2}, // HomeKit accessories
	{"_spotify-connect._tcp.local", 4},
	{"_device-info._tcp.local", 3},
	{"_workstation._tcp.local", 3},
	{"_smb._tcp.local", 3},
	{"_dosvc._tcp.local", 3}, // Windows computer name
	{"_ipp._tcp.local", 3},
	{"_printer._tcp.local", 3},
	{"_hue._tcp.local", 3},
	{"_huesync._tcp.local", 3},
	{"_arlo-video._tcp.local", 3},
	{"_ssh._tcp.local", 4},
	{"_http._tcp.local", 5},
}

func rankOf(service string) (int, bool) {
	for _, s := range mdnsServices {
		if strings.EqualFold(s.Type, service) {
			return s.Rank, true
		}
	}
	return 9, false
}

type rr struct {
	name  string
	typ   uint16
	data  []byte // raw rdata
	msg   []byte // whole message, for names inside rdata
	start int    // offset of rdata in msg
}

const (
	typeA   = 1
	typePTR = 12
	typeTXT = 16
	typeSRV = 33
)

func buildQuery(names []string, typ uint16) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[4:], uint16(len(names)))
	for _, n := range names {
		for _, l := range strings.Split(strings.TrimSuffix(n, "."), ".") {
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
		b = append(b, 0)
		b = binary.BigEndian.AppendUint16(b, typ)
		b = binary.BigEndian.AppendUint16(b, 1) // IN
	}
	return b
}

func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	jumped, end := false, off
	for hops := 0; hops < 64; hops++ {
		if off >= len(msg) {
			return "", 0, errors.New("short name")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if !jumped {
				end = off + 1
			}
			return strings.Join(labels, "."), end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) {
				return "", 0, errors.New("short pointer")
			}
			if !jumped {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3fff)
			jumped = true
		default:
			if off+1+l > len(msg) {
				return "", 0, errors.New("short label")
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
	return "", 0, errors.New("name loop")
}

func parseRRs(msg []byte) []rr {
	if len(msg) < 12 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	total := int(binary.BigEndian.Uint16(msg[6:])) + int(binary.BigEndian.Uint16(msg[8:])) + int(binary.BigEndian.Uint16(msg[10:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := readName(msg, off)
		if err != nil {
			return nil
		}
		off = n + 4
	}
	var out []rr
	for i := 0; i < total && off < len(msg); i++ {
		name, n, err := readName(msg, off)
		if err != nil || n+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[n:])
		l := int(binary.BigEndian.Uint16(msg[n+8:]))
		start := n + 10
		if start+l > len(msg) {
			break
		}
		out = append(out, rr{name: name, typ: typ, data: msg[start : start+l], msg: msg, start: start})
		off = start + l
	}
	return out
}

func txtMap(data []byte) map[string]string {
	m := map[string]string{}
	for i := 0; i < len(data); {
		l := int(data[i])
		if i+1+l > len(data) {
			break
		}
		k, v, _ := strings.Cut(string(data[i+1:i+1+l]), "=")
		m[strings.ToLower(k)] = v
		i += 1 + l
	}
	return m
}

type mdnsInstance struct {
	instance, service string
	target            string
	txt               map[string]string
	from              netip.Addr // who answered
}

// ScanMDNS asks the network who offers the services above and returns the
// best friendly name per address.
func ScanMDNS(ctx context.Context, wait time.Duration) map[string]Found {
	// One question per packet: some devices only read the first.
	var queries [][]byte
	for _, s := range mdnsServices {
		queries = append(queries, buildQuery([]string{s.Type}, typePTR))
	}
	dst := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	sendAll := func(pc net.PacketConn) {
		for _, q := range queries {
			pc.WriteTo(q, dst)
			time.Sleep(15 * time.Millisecond)
		}
	}

	var mu sync.Mutex
	var msgs []struct {
		from netip.Addr
		b    []byte
	}
	collect := func(pc net.PacketConn) {
		buf := make([]byte, 9000)
		pc.SetReadDeadline(time.Now().Add(wait))
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			ua, _ := addr.(*net.UDPAddr)
			if ua == nil {
				continue
			}
			a, _ := netip.AddrFromSlice(ua.IP.To4())
			mu.Lock()
			msgs = append(msgs, struct {
				from netip.Addr
				b    []byte
			}{a, append([]byte(nil), buf[:n]...)})
			mu.Unlock()
		}
	}
	var wg sync.WaitGroup
	// Legacy one-shot query from a random port: devices answer us directly.
	// Some devices only answer to the group: listen there (shared with avahi)
	// and ask from port 5353 too, as a regular mDNS client would.
	mc, mcErr := listenMulticast5353(ctx)
	if mcErr == nil {
		defer mc.Close()
		wg.Add(1)
		go func() { defer wg.Done(); collect(mc) }()
	} else if !mdnsWarned {
		mdnsWarned = true
		log.Printf("device names: can't listen for mDNS answers on port 5353 (%v)", mcErr)
	}
	if pc, err := net.ListenPacket("udp4", ":0"); err == nil {
		defer pc.Close()
		wg.Add(1)
		go func() { defer wg.Done(); collect(pc) }()
		go func() {
			sendAll(pc)
			if mc != nil {
				sendAll(mc)
			}
			time.Sleep(wait / 3)
			sendAll(pc) // once more for sleepy devices
		}()
	}
	wg.Wait()

	// Put the records together.
	ptrs := map[string]string{} // instance -> service
	srv := map[string]string{}  // instance -> target host
	txt := map[string]map[string]string{}
	addrs := map[string]netip.Addr{} // host -> address
	from := map[string]netip.Addr{}  // instance -> who sent it
	for _, m := range msgs {
		for _, r := range parseRRs(m.b) {
			switch r.typ {
			case typePTR:
				inst, _, err := readName(r.msg, r.start)
				if err == nil {
					if _, ok := rankOf(r.name); ok {
						ptrs[inst] = r.name
						from[inst] = m.from
					}
				}
			case typeSRV:
				if len(r.data) > 6 {
					t, _, err := readName(r.msg, r.start+6)
					if err == nil {
						srv[r.name] = strings.ToLower(t)
					}
				}
			case typeTXT:
				txt[r.name] = txtMap(r.data)
			case typeA:
				if len(r.data) == 4 {
					addrs[strings.ToLower(r.name)] = netip.AddrFrom4([4]byte(r.data))
				}
			}
		}
	}
	out := map[string]Found{}
	for inst, service := range ptrs {
		ip := from[inst]
		if a, ok := addrs[srv[inst]]; ok {
			ip = a
		}
		if !ip.IsValid() || !ip.IsPrivate() {
			continue
		}
		f := friendly(inst, service, txt[inst])
		if f.Name == "" && f.Model == "" {
			continue
		}
		key := ip.String()
		cur, ok := out[key]
		if !ok || f.rank < cur.rank || (f.rank == cur.rank && Generic(cur.Name) && !Generic(f.Name)) {
			if cur.Model != "" && f.Model == "" {
				f.Model = cur.Model
			}
			out[key] = f
		} else if cur.Model == "" && f.Model != "" {
			cur.Model = f.Model
			out[key] = cur
		}
	}
	return out
}

var mdnsWarned bool

func listenMulticast5353(ctx context.Context) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			if serr == nil {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, 0xf /* SO_REUSEPORT */, 1)
			}
		})
		return serr
	}}
	pc, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:5353")
	if err != nil {
		return nil, err
	}
	// Join 224.0.0.251 on every real interface.
	uc := pc.(*net.UDPConn)
	raw, err := uc.SyscallConn()
	if err == nil {
		ifaces, _ := net.Interfaces()
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagMulticast == 0 || ifc.Flags&net.FlagUp == 0 || virtual(ifc.Name) || ifc.Flags&net.FlagLoopback != 0 {
				continue
			}
			mreq := &syscall.IPMreqn{Multiaddr: [4]byte{224, 0, 0, 251}, Ifindex: int32(ifc.Index)}
			raw.Control(func(fd uintptr) {
				syscall.SetsockoptIPMreqn(int(fd), syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, mreq)
			})
		}
	}
	return pc, nil
}

// friendly picks a name from one mDNS service instance.
func friendly(instance, service string, txt map[string]string) Found {
	rank, _ := rankOf(service)
	label := strings.TrimSuffix(strings.TrimSuffix(instance, "."+service), ".")
	f := Found{Source: "mdns", rank: rank}
	switch strings.ToLower(service) {
	case "_googlecast._tcp.local":
		f.Name, f.Model = txt["fn"], txt["md"]
	case "_amzn-wplay._tcp.local":
		f.Name, f.Model = txt["n"], "Fire TV"
	case "_raop._tcp.local":
		if _, after, ok := strings.Cut(label, "@"); ok {
			label = after
		}
		f.Name, f.Model = label, txt["am"]
	case "_airplay._tcp.local", "_hap._tcp.local", "_device-info._tcp.local":
		f.Name, f.Model = label, firstNonEmpty(txt["model"], txt["md"])
	case "_spotify-connect._tcp.local":
		if !hexish.MatchString(strings.TrimPrefix(label, "SpZc-")) && !strings.HasPrefix(label, "SpZc-") {
			f.Name = label
		}
	case "_ipp._tcp.local", "_printer._tcp.local":
		f.Name, f.Model = label, txt["ty"]
	default:
		f.Name = label
	}
	f.Name = CleanName(f.Name)
	if f.Model == "Xserve" || f.Model == "MacSamba" { // what Samba claims to be
		f.Model = ""
	}
	if Generic(f.Name) {
		f.rank += 5
	}
	return f
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

// ---- NetBIOS (Windows computer names) ----

// NetBIOSName asks a device for its Windows computer name.
func NetBIOSName(ctx context.Context, ip string) string {
	d := net.Dialer{Timeout: time.Second}
	c, err := d.DialContext(ctx, "udp4", net.JoinHostPort(ip, "137"))
	if err != nil {
		return ""
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(1200 * time.Millisecond))
	q := []byte{0x13, 0x37, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20}
	q = append(q, 'C', 'K')
	for i := 0; i < 15; i++ {
		q = append(q, 'A', 'A')
	}
	q = append(q, 0, 0, 0x21, 0, 1) // NBSTAT, IN
	if _, err := c.Write(q); err != nil {
		return ""
	}
	b := make([]byte, 1024)
	n, err := c.Read(b)
	if err != nil || n < 57 {
		return ""
	}
	b = b[:n]
	off := 12
	_, next, err := readName(b, off)
	if err != nil {
		return ""
	}
	off = next + 10 // type, class, ttl, rdlength
	if off >= len(b) {
		return ""
	}
	count := int(b[off])
	off++
	for i := 0; i < count && off+18 <= len(b); i++ {
		name := strings.TrimSpace(string(b[off : off+15]))
		suffix, flags := b[off+15], binary.BigEndian.Uint16(b[off+16:])
		off += 18
		if suffix == 0 && flags&0x8000 == 0 && name != "" { // unique workstation name
			return name
		}
	}
	return ""
}

// ---- putting it together ----

// NameFinder runs the DHCP listener and periodic mDNS/NetBIOS scans and
// keeps what it learned, by MAC (DHCP) and by address (the others).
type NameFinder struct {
	mu     sync.Mutex
	byMAC  map[string]Found
	byIP   map[string]Found
	nb     map[string]string // ip -> NetBIOS name
	nbWhen map[string]time.Time
}

func NewNameFinder() *NameFinder {
	return &NameFinder{byMAC: map[string]Found{}, byIP: map[string]Found{}, nb: map[string]string{}, nbWhen: map[string]time.Time{}}
}

// Run starts listening for DHCP requests. It returns at once.
func (nf *NameFinder) Run(ctx context.Context) {
	go func() {
		err := ListenDHCP(ctx, func(mac, name, vendor string) {
			nf.mu.Lock()
			nf.byMAC[strings.ToLower(mac)] = Found{Name: CleanName(name), Source: "dhcp", Model: vendorModel(vendor)}
			nf.mu.Unlock()
		})
		if err != nil {
			log.Printf("device names: can't hear DHCP requests (%v); names come from mDNS and NetBIOS only", err)
		}
	}()
}

// vendorModel turns a DHCP vendor class into words ("android-dhcp-14" → "Android").
func vendorModel(v string) string {
	low := strings.ToLower(v)
	switch {
	case strings.HasPrefix(low, "android"):
		return "Android"
	case strings.HasPrefix(low, "msft"):
		return "Windows"
	case strings.HasPrefix(low, "dhcpcd"), strings.HasPrefix(low, "udhcp"):
		return ""
	}
	return ""
}

// Scan refreshes mDNS names for the network, and NetBIOS names for
// addresses that still have no good name.
func (nf *NameFinder) Scan(ctx context.Context, seen []Neighbor) {
	found := ScanMDNS(ctx, 3*time.Second)
	nf.mu.Lock()
	for ip, f := range found {
		nf.byIP[ip] = f
	}
	var ask []string
	now := time.Now()
	for _, n := range seen {
		d, ok := nf.byMAC[n.MAC]
		m, ok2 := nf.byIP[n.IP]
		if (ok && !Generic(d.Name)) || (ok2 && !Generic(m.Name)) {
			continue
		}
		if now.Sub(nf.nbWhen[n.IP]) > 6*time.Hour || nf.nb[n.IP] != "" && now.Sub(nf.nbWhen[n.IP]) > time.Hour {
			ask = append(ask, n.IP)
			nf.nbWhen[n.IP] = now
		}
	}
	nf.mu.Unlock()
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, ip := range ask {
		wg.Add(1)
		sem <- struct{}{}
		go func(ip string) {
			defer func() { <-sem; wg.Done() }()
			if name := NetBIOSName(ctx, ip); name != "" {
				nf.mu.Lock()
				nf.nb[ip] = name
				nf.mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()
}

// For returns what's known for a device.
func (nf *NameFinder) For(mac, ip string) (dhcp, mdns Found, netbios string) {
	nf.mu.Lock()
	defer nf.mu.Unlock()
	return nf.byMAC[strings.ToLower(mac)], nf.byIP[ip], nf.nb[ip]
}

// String is for debugging.
func (f Found) String() string { return fmt.Sprintf("%s (%s, %s)", f.Name, f.Model, f.Source) }
