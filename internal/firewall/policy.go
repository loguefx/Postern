package firewall

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"postern/internal/store"
)

// Input is everything the compiler needs, gathered by the caller.
type Input struct {
	LAN        netip.Prefix
	Self       netip.Addr // Postern's own address: always allowed (health checks, LDAP)
	State      store.State
	GroupNames map[int]string   // group id -> name
	Members    map[string][]int // user id -> group ids
	AdminGroup int
	Identity   func(ip string) (user string, at time.Time, ok bool)
	Now        time.Time // for pauses and bedtimes; zero = now
}

type Rule struct {
	Explain string // plain English
	Nft     string
}

type AppAccess struct {
	AppID, Name string
	Allowed     bool
	Reason      string
}

type DeviceAccess struct {
	Device     store.Device
	User       string // "" = unknown person
	UserSource string // "owner" or "signed in"
	Policy     store.Policy
	Apps       []AppAccess
	Restricted string // "Paused", "Bedtime (Kids)": no internet right now
}

type Target struct {
	App   store.App
	IPs   []string
	Port  int
	Error string
}

type Plan struct {
	Rules   []Rule
	Ruleset string
	Access  []DeviceAccess
	Targets []Target
	Notes   []string
}

// ResolveTarget turns an app URL into the address and port the firewall guards.
func ResolveTarget(ctx context.Context, a store.App) Target {
	t := Target{App: a}
	u, err := url.Parse(a.URL)
	if err != nil || u.Hostname() == "" {
		t.Error = "address isn't a valid URL"
		return t
	}
	t.Port = 80
	if u.Scheme == "https" {
		t.Port = 443
	}
	if p := u.Port(); p != "" {
		t.Port, _ = strconv.Atoi(p)
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			t.IPs = []string{ip.String()}
		}
		return t
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(addrs) == 0 {
		t.Error = "couldn't look up " + host
		return t
	}
	for _, a := range addrs {
		t.IPs = append(t.IPs, a.Unmap().String())
	}
	return t
}

// Compile turns devices, categories, people, groups and apps into rules.
func Compile(ctx context.Context, in Input) Plan {
	var p Plan
	st := in.State

	for _, a := range st.Apps {
		p.Targets = append(p.Targets, ResolveTarget(ctx, a))
	}

	// Who is behind each device, and what may it do?
	for _, d := range st.Devices {
		da := DeviceAccess{Device: d, Policy: st.PolicyFor(d)}
		switch {
		case d.Owner != "":
			da.User, da.UserSource = d.Owner, "owner"
		case in.Identity != nil:
			if u, _, ok := in.Identity(d.IP); ok {
				da.User, da.UserSource = u, "signed in"
			}
		}
		now := in.Now
		if now.IsZero() {
			now = time.Now()
		}
		da.Restricted = st.Restriction(d, da.User, now)
		for _, t := range p.Targets {
			da.Apps = append(da.Apps, decide(in, da, t.App))
		}
		p.Access = append(p.Access, da)
	}
	sort.Slice(p.Access, func(i, j int) bool { return ipLess(p.Access[i].Device.IP, p.Access[j].Device.IP) })

	p.Rules, p.Ruleset = rules(in, p)

	for _, t := range p.Targets {
		if t.Error != "" {
			p.Notes = append(p.Notes, fmt.Sprintf("%s: %s, so no rule protects it yet.", t.App.Name, t.Error))
			continue
		}
		for _, ip := range t.IPs {
			if a, err := netip.ParseAddr(ip); err == nil && in.LAN.Contains(a) {
				p.Notes = append(p.Notes, fmt.Sprintf(
					"%s (%s) is on the same network as your devices. Traffic between devices on one network doesn't pass through a gateway, so app rules for it only take effect once apps sit on their own network (VLAN) behind Postern.",
					t.App.Name, ip))
				break
			}
		}
	}
	return p
}

func (in Input) userGroups(user string) map[int]bool {
	m := map[int]bool{}
	for _, g := range in.Members[user] {
		m[g] = true
	}
	return m
}

// decide explains, in plain words, whether a device may reach an app.
func decide(in Input, da DeviceAccess, a store.App) AppAccess {
	r := AppAccess{AppID: a.ID, Name: a.Name}
	switch da.Policy {
	case store.PolicyBlocked:
		r.Reason = "This device's category is Blocked."
		return r
	case store.PolicyInternet:
		r.Reason = "This device's category only allows the internet, not your home network."
		return r
	}
	if da.User == "" {
		r.Reason = "Postern doesn't know who uses this device. Give it an owner, or sign in to Postern from it."
		return r
	}
	groups := in.userGroups(da.User)
	if groups[in.AdminGroup] {
		r.Allowed, r.Reason = true, da.User+" is an admin."
		return r
	}
	var need []string
	for _, g := range a.Groups {
		if groups[g] {
			r.Allowed, r.Reason = true, fmt.Sprintf("%s is in %s.", da.User, in.GroupNames[g])
			return r
		}
		need = append(need, in.GroupNames[g])
	}
	if len(need) == 0 {
		r.Reason = a.Name + " is admins only."
	} else {
		r.Reason = fmt.Sprintf("%s isn't in %s.", da.User, strings.Join(need, " or "))
	}
	return r
}

var unsafe = regexp.MustCompile(`[^A-Za-z0-9 ._:/()'-]`)

func comment(s string) string { return `comment "` + unsafe.ReplaceAllString(s, "") + `"` }

func set(items []string) string { return "{ " + strings.Join(items, ", ") + " }" }

func rules(in Input, p Plan) ([]Rule, string) {
	var rs []Rule
	add := func(explain, nft string) { rs = append(rs, Rule{explain, nft}) }

	byPolicy := map[store.Policy][]string{}
	var restricted []string
	for _, da := range p.Access {
		if da.Device.IP != in.Self.String() {
			byPolicy[da.Policy] = append(byPolicy[da.Policy], da.Device.IP)
			if da.Restricted != "" {
				restricted = append(restricted, da.Device.IP)
			}
		}
	}

	add("Let replies to existing connections through.", "ct state established,related accept")
	add("Drop broken or spoofed packets.", "ct state invalid drop")
	if in.Self.IsValid() {
		add("Postern itself can always reach your apps (status checks, directory).",
			"ip saddr "+in.Self.String()+" accept "+comment("Postern"))
	}
	if len(restricted) > 0 {
		add(fmt.Sprintf("%d device(s) are paused or in bedtime: no internet until it ends (home network still works).", len(restricted)),
			"ip saddr "+set(restricted)+" ip daddr != @lan drop "+comment("Paused or bedtime"))
	}
	if ips := byPolicy[store.PolicyBlocked]; len(ips) > 0 {
		add(fmt.Sprintf("Block all traffic from %d device(s) in a Blocked category.", len(ips)),
			"ip saddr "+set(ips)+" drop "+comment("Blocked devices"))
	}
	if ips := byPolicy[store.PolicyInternet]; len(ips) > 0 {
		add(fmt.Sprintf("%d device(s) may use the internet but not your home network.", len(ips)),
			"ip saddr "+set(ips)+" ip daddr @lan drop "+comment("Internet-only devices"))
	}
	if ips := byPolicy[store.PolicyLAN]; len(ips) > 0 {
		add(fmt.Sprintf("%d device(s) may use your home network but not the internet.", len(ips)),
			"ip saddr "+set(ips)+" ip daddr != @lan drop "+comment("Home-network-only devices"))
	}

	// Networks (VLANs) come before apps: a network that can't reach another
	// stays apart even for people allowed to use an app over there.
	sets := zoneRules(in, add)
	for _, t := range p.Targets {
		if t.Error != "" || len(t.IPs) == 0 {
			continue
		}
		var allowed, names []string
		for _, da := range p.Access {
			for _, aa := range da.Apps {
				if aa.AppID == t.App.ID && aa.Allowed {
					allowed = append(allowed, da.Device.IP)
					names = append(names, da.Device.Label())
				}
			}
		}
		setName := "app_" + t.App.ID
		def := "\tset " + setName + " {\n\t\ttype ipv4_addr\n"
		if len(allowed) > 0 {
			def += "\t\telements = " + set(allowed) + "\n"
		}
		sets = append(sets, def+"\t}")
		dst := fmt.Sprintf("ip daddr %s tcp dport %d", set(t.IPs), t.Port)
		who := "nobody yet"
		if len(names) > 0 {
			who = strings.Join(names, ", ")
		}
		add(fmt.Sprintf("%s: allow devices of people who may use it (%s).", t.App.Name, who),
			dst+" ip saddr @"+setName+" accept "+comment(t.App.Name+": allowed"))
		add(fmt.Sprintf("%s: everyone else is turned away.", t.App.Name),
			dst+" drop "+comment(t.App.Name+": everyone else"))
	}

	var b strings.Builder
	b.WriteString("# Generated by Postern. Applied atomically; replaces only the postern table.\n")
	b.WriteString("table inet postern {}\ndelete table inet postern\n\ntable inet postern {\n")
	fmt.Fprintf(&b, "\tset lan {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { %s }\n\t}\n", in.LAN.String())
	fmt.Fprintf(&b, "\tset home {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = %s\n\t}\n", set(homeElems(in)))
	for _, s := range sets {
		b.WriteString(s + "\n")
	}
	b.WriteString("\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n")
	for _, r := range rs {
		b.WriteString("\t\t" + r.Nft + "\n")
	}
	b.WriteString("\t}\n")
	var counted []string
	for _, da := range p.Access {
		if da.Device.IP != "" && da.Device.IP != in.Self.String() {
			counted = append(counted, da.Device.IP)
		}
	}
	b.WriteString(accountChain(counted))
	b.WriteString("}\n")
	return rs, b.String()
}

func ipLess(a, b string) bool {
	x, e1 := netip.ParseAddr(a)
	y, e2 := netip.ParseAddr(b)
	if e1 != nil || e2 != nil {
		return a < b
	}
	return x.Less(y)
}

// Apply loads the ruleset into the kernel (gateway mode only). It needs the nft
// binary and CAP_NET_ADMIN in the host's network namespace.
func Apply(ctx context.Context, ruleset string) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
