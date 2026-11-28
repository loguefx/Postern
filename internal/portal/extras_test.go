package portal

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"postern/internal/agent"
	"postern/internal/games"
	"postern/internal/health"
	"postern/internal/history"
	"postern/internal/ldapproxy"
	"postern/internal/notify"
	"postern/internal/store"
)

func extrasEnv(t *testing.T) *codeEnv {
	e := newCodeEnv(t)
	h, err := history.Open(filepath.Join(e.s.cfg.Server.DataDir, "history"), 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e.s.History = h
	e.s.Activity = ldapproxy.NewActivity()
	e.s.Store.Update(func(st *store.State) error {
		st.Apps = append(st.Apps,
			store.App{ID: "aa11", Name: "Jellyfin", URL: "http://192.168.1.50:8096", Groups: []int{2}},
			store.App{ID: "bb22", Name: "Secret", URL: "https://secret.example.com", Groups: []int{99}})
		st.Devices = append(st.Devices, store.Device{MAC: "aa:bb:cc:dd:ee:ff", IP: "192.168.1.77", Owner: "bob", LastSeen: time.Now(), FirstSeen: time.Now()})
		return nil
	})
	return e
}

func TestExtrasPagesRender(t *testing.T) {
	e := extrasEnv(t)
	for _, p := range []struct {
		user, path string
		want       []string
	}{
		{"alice", "/", []string{"Jellyfin", "/go/aa11", "status page"}},
		{"bob", "/", []string{"Jellyfin"}},
		{"bob", "/status", []string{"Is it down, or is it me?", "Jellyfin"}},
		{"bob", "/requests", []string{"New request"}},
		{"alice", "/requests", []string{"Requests"}},
		{"bob", "/account/usage", []string{"Your usage", "192.168.1.77"}},
		{"alice", "/admin/apps/maintenance", []string{"Plan maintenance", "Jellyfin"}},
		{"alice", "/admin/apps/games", []string{"Add a game server"}},
		{"alice", "/admin/apps/expiry", []string{"Certificates and domains"}},
		{"alice", "/admin/apps/updates", []string{"App updates"}},
		{"alice", "/admin/servers", []string{"Add a server"}},
		{"alice", "/admin/internet", []string{"Your internet line"}},
		{"alice", "/admin/exposure", []string{"open to the internet"}},
		{"alice", "/admin/settings/home", []string{"Guest Wi-Fi", "Weekly report"}},
		{"alice", "/admin/settings/announcements", []string{"New announcement"}},
		{"alice", "/admin/settings/report", []string{"Your week in Postern", "Jellyfin"}},
		{"alice", "/admin/devices/aa:bb:cc:dd:ee:ff/quick?do=assign", []string{"Whose device is this?"}},
		{"alice", "/admin/devices/aa:bb:cc:dd:ee:ff", []string{"Wake"}},
		{"alice", "/widgets", nil},
	} {
		st, body := e.req(p.user, "GET", p.path, nil)
		must(t, st, body, 200, p.want...)
	}
	// bob can't see apps outside his groups.
	if _, body := e.req("bob", "GET", "/status", nil); strings.Contains(body, "Secret") {
		t.Fatal("bob sees an app he can't use")
	}
	if st, _ := e.req("bob", "GET", "/admin/servers", nil); st != http.StatusForbidden {
		t.Fatalf("bob reached servers: %d", st)
	}
}

func TestPublicStatus(t *testing.T) {
	e := extrasEnv(t)
	resp, err := http.Get(e.srv.URL + "/status/public")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("public status: %d", resp.StatusCode)
	}
	e.req("alice", "POST", "/admin/apps/aa11/public", url.Values{"public": {"1"}})
	resp, _ = http.Get(e.srv.URL + "/status/public")
	var b bytes.Buffer
	b.ReadFrom(resp.Body)
	resp.Body.Close()
	body := b.String()
	if !strings.Contains(body, "Jellyfin") || strings.Contains(body, "Secret") || strings.Contains(body, "192.168.1.50") {
		t.Fatalf("public status shows the wrong things:\n%s", body)
	}
}

func TestRequestsFlow(t *testing.T) {
	e := extrasEnv(t)
	e.req("bob", "POST", "/requests", url.Values{"kind": {"media"}, "text": {"The Bear, season 3"}})
	q := e.s.Store.View().Requests
	if len(q) != 1 || q[0].By != "bob" || q[0].Status != "open" {
		t.Fatalf("request: %+v", q)
	}
	if st, _ := e.req("bob", "POST", "/requests/"+q[0].ID, url.Values{"action": {"done"}}); st != http.StatusSeeOther {
		t.Fatalf("bob marking done: %d", st)
	}
	if e.s.Store.View().Requests[0].Status != "open" {
		t.Fatal("bob closed his own request")
	}
	e.req("alice", "POST", "/requests/"+q[0].ID, url.Values{"action": {"done"}, "reply": {"Added it!"}})
	got := e.s.Store.View().Requests[0]
	if got.Status != "done" || got.Reply != "Added it!" || got.RepliedBy != "alice" {
		t.Fatalf("after reply: %+v", got)
	}
	_, body := e.req("bob", "GET", "/requests", nil)
	must(t, 200, body, 200, "Added it!", "The Bear")
}

func TestAnnouncements(t *testing.T) {
	e := extrasEnv(t)
	e.req("alice", "POST", "/admin/settings/announcements", url.Values{"text": {"New app: Immich"}, "level": {"good"}, "days": {"7"}})
	_, body := e.req("bob", "GET", "/", nil)
	must(t, 200, body, 200, "New app: Immich")
	id := e.s.Store.View().Announcements[0].ID
	e.req("bob", "POST", "/announcements/"+id+"/dismiss", nil)
	if _, body := e.req("bob", "GET", "/", nil); strings.Contains(body, "New app: Immich") {
		t.Fatal("dismissed banner still shows")
	}
	if _, body := e.req("alice", "GET", "/", nil); !strings.Contains(body, "New app: Immich") {
		t.Fatal("alice lost the banner bob closed")
	}
}

func TestMaintenanceIsNotAnOutage(t *testing.T) {
	e := extrasEnv(t)
	now := time.Now()
	e.req("alice", "POST", "/admin/apps/maintenance", url.Values{
		"from": {now.Add(-time.Minute).Format(dtLocal)}, "to": {now.Add(time.Hour).Format(dtLocal)},
		"app": {"aa11"}, "note": {"Updating"}})
	st := e.s.Store.View()
	if len(st.Maintenance) != 1 || st.InMaintenance("aa11", now) == nil || st.InMaintenance("bb22", now) != nil {
		t.Fatalf("maintenance: %+v", st.Maintenance)
	}
	_, body := e.req("bob", "GET", "/", nil)
	must(t, 200, body, 200, "Maintenance now", "Updating")
	// Down samples recorded as maintenance don't count.
	from := now.Add(-10 * time.Minute)
	var samples []history.Sample
	for t0 := from; t0.Before(now); t0 = t0.Add(30 * time.Second) {
		samples = append(samples, history.Sample{T: t0.Unix(), S: history.Maint})
	}
	_, sum, inc := history.Analyze(samples, from, now, now)
	if len(inc) != 0 || sum.Uptime != 100 {
		t.Fatalf("maintenance counted as outage: %+v %+v", sum, inc)
	}
}

func TestLaunchCounting(t *testing.T) {
	e := extrasEnv(t)
	for i := 0; i < 3; i++ {
		st, _ := e.req("bob", "GET", "/go/aa11", nil)
		if st != http.StatusFound {
			t.Fatalf("launch: %d", st)
		}
	}
	if st, _ := e.req("bob", "GET", "/go/bb22", nil); st != http.StatusSeeOther {
		t.Fatalf("bob launched an app he can't use: %d", st)
	}
	u := e.s.launches.use(time.Now(), 30)
	if u["aa11"] == nil || u["aa11"].Opens != 3 || u["aa11"].People != 1 || u["bb22"] != nil {
		t.Fatalf("counts: %+v", u)
	}
	e.s.launches.save(time.Now())
	if again := openLaunches(e.s.cfg.Server.DataDir).use(time.Now(), 30); again["aa11"] == nil || again["aa11"].Opens != 3 {
		t.Fatal("launches not saved")
	}
}

func TestSignInLockout(t *testing.T) {
	l := newLockouts()
	now := time.Now()
	for i := 0; i < lockAfter-1; i++ {
		if u, _ := l.fail("bob", "10.0.0.9", now); u {
			t.Fatal("locked too early")
		}
	}
	if _, locked := l.locked("bob", "10.0.0.8", now); locked {
		t.Fatal("locked before the limit")
	}
	if u, _ := l.fail("bob", "10.0.0.9", now); !u {
		t.Fatal("not locked at the limit")
	}
	if _, locked := l.locked("bob", "10.0.0.8", now); !locked {
		t.Fatal("lock doesn't apply from another address")
	}
	l.fail("carol", "10.0.0.5", now)
	l.unlock("u:carol")
	if rows := l.list(now); len(rows) != 1 || rows[0].Key != "u:bob" {
		t.Fatalf("list: %+v", rows)
	}
	if _, locked := l.locked("bob", "", now.Add(lockFor+time.Second)); locked {
		t.Fatal("lock never ends")
	}
}

func TestAgentReports(t *testing.T) {
	e := extrasEnv(t)
	_, body := e.req("alice", "POST", "/admin/servers", url.Values{"name": {"App server"}})
	i := strings.Index(body, agent.TokenPrefix)
	if i < 0 {
		t.Fatalf("no token shown:\n%s", body)
	}
	tok := body[i : i+len(agent.TokenPrefix)+48]
	rep := agent.Report{Host: "apps", At: time.Now(), MemTotal: 8 << 30, MemAvail: 4 << 30,
		Disks:      []agent.Disk{{Mount: "/", Total: 100 << 30, Used: 95 << 30}},
		Backups:    []agent.Backup{{Name: "Photos", Kind: "restic", Last: time.Now().Add(-72 * time.Hour)}},
		Containers: []agent.Container{{Name: "jellyfin", Image: "lscr.io/linuxserver/jellyfin:latest", State: "running", Update: &agent.Update{Available: true, Checked: time.Now()}}},
	}
	post := func(token string) int {
		raw, _ := json.Marshal(rep)
		req, _ := http.NewRequest("POST", e.srv.URL+"/api/agent/report", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if st := post("pa_wrong"); st != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", st)
	}
	if st := post(tok); st != http.StatusNoContent {
		t.Fatalf("report: %d", st)
	}
	rows := e.s.serverRows()
	if len(rows) != 1 || rows[0].Report == nil || rows[0].Updates != 1 {
		t.Fatalf("rows: %+v", rows)
	}
	var keys []string
	for _, p := range rows[0].Problems {
		keys = append(keys, p.Key)
	}
	if got := strings.Join(keys, ","); got != "disk:/,backup:Photos" {
		t.Fatalf("problems: %s", got)
	}
	id := rows[0].ID
	_, body = e.req("alice", "GET", "/admin/servers/"+id, nil)
	must(t, 200, body, 200, "95%", "Photos", "jellyfin")
	_, body = e.req("alice", "GET", "/admin/apps/updates", nil)
	must(t, 200, body, 200, "jellyfin", "github.com/linuxserver/docker-jellyfin/releases")
	// Silent agent.
	if p := agentProblems(e.s.Store.View().Agents[0], rep, time.Now().Add(-10*time.Minute), time.Now()); len(p) != 1 || p[0].Key != "silent" {
		t.Fatalf("silent: %+v", p)
	}
}

func TestWidgetsAndWiFi(t *testing.T) {
	e := extrasEnv(t)
	jf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Authorization"), `Token="k123"`) {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `[{"UserName":"bob","DeviceName":"TV","NowPlayingItem":{"Name":"Pilot","SeriesName":"Lost","ParentIndexNumber":1,"IndexNumber":1,"RunTimeTicks":100},"PlayState":{"PositionTicks":50}}]`)
	}))
	defer jf.Close()
	e.s.Store.Update(func(st *store.State) error {
		st.Apps[0].URL = jf.URL
		return nil
	})
	e.req("alice", "POST", "/admin/apps/aa11/widget", url.Values{"widget_kind": {"jellyfin"}, "api_key": {"k123"}})
	_, body := e.req("alice", "GET", "/widgets", nil)
	must(t, 200, body, 200, "Now playing on Jellyfin", "Lost", "S1·E1 Pilot", "bob on TV")

	e.req("alice", "POST", "/admin/settings/home", url.Values{"part": {"wifi"}, "ssid": {"Guests;1"}, "password": {"letmein123"}, "security": {"WPA"}, "everyone": {"1"}})
	if got := wifiString(e.s.Store.View().GuestWiFi); got != `WIFI:T:WPA;S:Guests\;1;P:letmein123;;` {
		t.Fatalf("wifi string: %s", got)
	}
	st, svg := e.req("bob", "GET", "/wifi.svg", nil)
	must(t, st, svg, 200, "<svg", "<path")
	_, body = e.req("bob", "GET", "/", nil)
	must(t, 200, body, 200, "Guest Wi-Fi", "letmein123")
}

func TestGameQueries(t *testing.T) {
	// A fake Minecraft server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 512)
		c.Read(buf)
		js := `{"version":{"name":"1.21"},"players":{"max":20,"online":2,"sample":[{"name":"Steve"},{"name":"Alex"}]},"description":{"text":"§aHi"}}`
		var inner bytes.Buffer
		inner.WriteByte(0)
		writeVarIntT(&inner, len(js))
		inner.WriteString(js)
		var out bytes.Buffer
		writeVarIntT(&out, inner.Len())
		out.Write(inner.Bytes())
		c.Write(out.Bytes())
	}()
	st := games.Query(context.Background(), "minecraft", ln.Addr().String())
	if !st.Up || st.Players != 2 || st.Max != 20 || st.Version != "1.21" || len(st.Names) != 2 || st.MOTD != "Hi" {
		t.Fatalf("minecraft: %+v", st)
	}
	// A fake Source server with a challenge.
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pc.Close()
	go func() {
		buf := make([]byte, 1400)
		for i := 0; i < 2; i++ {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n == 25 { // no challenge yet
				pc.WriteTo([]byte{0xff, 0xff, 0xff, 0xff, 'A', 1, 2, 3, 4}, addr)
				continue
			}
			resp := []byte{0xff, 0xff, 0xff, 0xff, 'I', 17}
			resp = append(resp, "Valheim\x00world\x00valheim\x00Valheim\x00"...)
			resp = append(resp, 0, 0, 3, 10)
			pc.WriteTo(resp, addr)
		}
	}()
	st = games.Query(context.Background(), "source", pc.LocalAddr().String())
	if !st.Up || st.Players != 3 || st.Max != 10 || st.MOTD != "Valheim" {
		t.Fatalf("source: %+v", st)
	}
	if st := games.Query(context.Background(), "tcp", "127.0.0.1:1"); st.Up {
		t.Fatal("closed port is up")
	}
}

func writeVarIntT(b *bytes.Buffer, v int) {
	for {
		if v&^0x7f == 0 {
			b.WriteByte(byte(v))
			return
		}
		b.WriteByte(byte(v&0x7f | 0x80))
		v >>= 7
	}
}

func TestUPnPForwards(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			fmt.Fprint(w, `<?xml version="1.0"?><root><device><friendlyName>Test Router</friendlyName><deviceList><device><deviceList><device>
<serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL></service></serviceList>
</device></deviceList></device></deviceList></device></root>`)
			return
		}
		var body bytes.Buffer
		body.ReadFrom(r.Body)
		switch {
		case strings.Contains(r.Header.Get("SOAPAction"), "GetExternalIPAddress"):
			fmt.Fprint(w, `<s:Envelope><s:Body><u:R><NewExternalIPAddress>203.0.113.7</NewExternalIPAddress></u:R></s:Body></s:Envelope>`)
		case strings.Contains(body.String(), "<NewPortMappingIndex>0<"):
			fmt.Fprint(w, `<r><NewExternalPort>3389</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>3389</NewInternalPort><NewInternalClient>192.168.1.20</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>RDP</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration></r>`)
		default:
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	g, err := describeIGD(context.Background(), srv.URL+"/desc.xml")
	if err != nil || g.model != "Test Router" || !strings.HasSuffix(g.control, "/ctl") {
		t.Fatalf("describe: %+v %v", g, err)
	}
	ip, _ := g.externalIP(context.Background())
	fw, err := g.forwards(context.Background())
	if ip != "203.0.113.7" || err != nil || len(fw) != 1 || fw[0].External != 3389 || fw[0].Client != "192.168.1.20" || fw[0].Desc != "RDP" {
		t.Fatalf("forwards: %s %+v %v", ip, fw, err)
	}
	if risk, _ := portRisk("TCP", 3389, ""); risk != "high" {
		t.Fatalf("RDP risk: %s", risk)
	}
}

func TestSmallHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"jellyfin.example.co.uk": "example.co.uk", "photos.example.com": "example.com", "jellyfin.home": "",
		"192.168.1.5": "", "me.duckdns.org": "", "example.org": "example.org",
	} {
		if got := registrable(in); got != want {
			t.Errorf("registrable(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"Samsung Electronics Co.,Ltd": "Samsung", "Apple, Inc.": "Apple", "TP-LINK TECHNOLOGIES CO.,LTD.": "TP-LINK", "Raspberry Pi Trading Ltd": "Raspberry Pi Trading",
	} {
		if got := shortVendor(in); got != want {
			t.Errorf("shortVendor(%q) = %q, want %q", in, got, want)
		}
	}
	p, err := magicPacket("aa:bb:cc:dd:ee:ff")
	if err != nil || len(p) != 102 || !bytes.Equal(p[:6], []byte{255, 255, 255, 255, 255, 255}) || !bytes.Equal(p[96:], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}) {
		t.Fatalf("magic packet: %x %v", p, err)
	}
	var v vendors
	if v.lookup("02:00:00:00:00:01") != "Private address" {
		t.Fatal("randomized MAC not recognised")
	}
	if got := releaseNotes(agent.Container{Image: "nginx:1.27"}); got != "https://hub.docker.com/_/nginx?tab=tags" {
		t.Fatalf("release notes: %s", got)
	}
	if got := releaseNotes(agent.Container{Image: "x", Source: "https://github.com/immich-app/immich.git"}); got != "https://github.com/immich-app/immich/releases" {
		t.Fatalf("release notes: %s", got)
	}
	_ = binary.BigEndian
	_ = notify.Action{}
}

func TestAppDownAlerts(t *testing.T) {
	e := extrasEnv(t)
	start := time.Now()
	check := func(after time.Duration, st health.State) {
		e.s.AppChecked("aa11", health.Status{State: st, Checked: start.Add(after), Detail: "No answer (timed out)"})
	}
	alerted := func() bool {
		e.s.appAlerts.mu.Lock()
		defer e.s.appAlerts.mu.Unlock()
		a := e.s.appAlerts.by["aa11"]
		return a != nil && a.alerted
	}
	check(0, health.Down)
	check(time.Minute, health.Down)
	if alerted() {
		t.Fatal("alerted before 2 minutes")
	}
	check(2*time.Minute, health.Down)
	if !alerted() {
		t.Fatal("no alert after 2 minutes")
	}
	check(3*time.Minute, health.Up)
	if l := e.s.audit.list("postern", "apps", ""); len(l) != 2 || l[0].Action != "App is back" || l[1].Action != "App went down" {
		t.Fatalf("audit: %+v", l)
	}
	// A blip doesn't alert.
	check(10*time.Minute, health.Down)
	check(11*time.Minute, health.Up)
	if l := e.s.audit.list("postern", "apps", ""); len(l) != 2 {
		t.Fatalf("blip alerted: %+v", l)
	}
	// Planned maintenance stays quiet.
	e.s.Store.Update(func(st *store.State) error {
		st.Maintenance = append(st.Maintenance, store.Maintenance{ID: "m1", From: start.Add(19 * time.Minute), To: start.Add(time.Hour)})
		return nil
	})
	check(20*time.Minute, health.Down)
	check(25*time.Minute, health.Down)
	if alerted() {
		t.Fatal("alerted during maintenance")
	}
}

func TestContainerControlsAndHistory(t *testing.T) {
	e := extrasEnv(t)
	_, body := e.req("alice", "POST", "/admin/servers", url.Values{"name": {"Apps"}})
	i := strings.Index(body, agent.TokenPrefix)
	tok := body[i : i+len(agent.TokenPrefix)+48]
	id := e.s.Store.View().Agents[0].ID
	agentDo := func(method, path string, v any) (int, []byte) {
		var rd *bytes.Reader
		if v != nil {
			raw, _ := json.Marshal(v)
			rd = bytes.NewReader(raw)
		} else {
			rd = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, e.srv.URL+path, rd)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var b bytes.Buffer
		b.ReadFrom(resp.Body)
		return resp.StatusCode, b.Bytes()
	}
	rep := agent.Report{Host: "apps", At: time.Now(), CPUPct: 12, MemTotal: 100, MemAvail: 40, Controls: true,
		Containers: []agent.Container{{Name: "jellyfin", Image: "jellyfin/jellyfin:latest", State: "running"}}}
	agentDo("POST", "/api/agent/report", rep)

	// Not a known container: refused.
	if st, _ := e.req("alice", "POST", "/admin/servers/"+id+"/containers", url.Values{"container": {"other"}, "action": {"logs"}}); st != 400 {
		t.Fatalf("unknown container: %d", st)
	}
	if st, _ := e.req("alice", "POST", "/admin/servers/"+id+"/containers", url.Values{"container": {"jellyfin"}, "action": {"rm"}}); st != 400 {
		t.Fatalf("unknown action: %d", st)
	}
	st, body := e.req("alice", "POST", "/admin/servers/"+id+"/containers", url.Values{"container": {"jellyfin"}, "action": {"logs"}})
	if st != http.StatusAccepted {
		t.Fatalf("queue: %d %s", st, body)
	}
	var q struct{ Cmd string }
	json.Unmarshal([]byte(body), &q)
	// The agent picks it up…
	st, raw := agentDo("GET", "/api/agent/commands", nil)
	var cmds []agent.Command
	json.Unmarshal(raw, &cmds)
	if st != 200 || len(cmds) != 1 || cmds[0].Action != "logs" || cmds[0].Container != "jellyfin" || cmds[0].ID != q.Cmd {
		t.Fatalf("poll: %d %s", st, raw)
	}
	// …and answers.
	agentDo("POST", "/api/agent/result", agent.Result{ID: q.Cmd, OK: true, Output: "hello from jellyfin"})
	_, body = e.req("alice", "GET", "/admin/servers/"+id+"/commands/"+q.Cmd, nil)
	if !strings.Contains(body, `"state":"done"`) || !strings.Contains(body, "hello from jellyfin") {
		t.Fatalf("status: %s", body)
	}
	// An agent with controls off is refused.
	rep.Controls = false
	agentDo("POST", "/api/agent/report", rep)
	if st, _ := e.req("alice", "POST", "/admin/servers/"+id+"/containers", url.Values{"container": {"jellyfin"}, "action": {"restart"}}); st != http.StatusConflict {
		t.Fatalf("controls off: %d", st)
	}
	// History was recorded and drawn.
	if m := e.s.readMetrics(id, time.Now().Add(-time.Hour), time.Now().Add(time.Minute)); len(m) != 2 || m[0].CPU != 12 || m[0].Mem != 60 {
		t.Fatalf("metrics: %+v", m)
	}
	_, body = e.req("alice", "GET", "/admin/servers/"+id+"?range=7d", nil)
	must(t, 200, body, 200, "History", "CPU busy", "now 12%", `class="srvsvg"`, "reinstall the agent")
}

func TestHTTPSRouting(t *testing.T) {
	e := extrasEnv(t)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "jellyfin here, host=%s path=%s xff=%v", r.Host, r.URL.Path, r.Header.Get("X-Forwarded-Proto") != "")
	}))
	defer app.Close()
	e.s.Store.Update(func(st *store.State) error {
		st.Apps[0].URL = app.URL
		return nil
	})
	// Settings: bad domain refused, good one saved.
	e.req("alice", "POST", "/admin/settings/https", url.Values{"domain": {"not a domain"}, "provider": {"cloudflare"}})
	if e.s.Store.View().HTTPS.Domain != "" {
		t.Fatal("saved a bad domain")
	}
	e.req("alice", "POST", "/admin/settings/https", url.Values{"domain": {"Example.com"}, "provider": {"cloudflare"}, "cred_token": {"tok"}, "port": {"8443"}})
	h := e.s.Store.View().HTTPS
	if h.Domain != "example.com" || h.Creds["token"] != "tok" || h.Host() != "postern.example.com" || h.ListenPort() != 8443 {
		t.Fatalf("https settings: %+v", h)
	}
	st, body := e.req("alice", "GET", "/admin/settings/https", nil)
	must(t, st, body, 200, "Your domain", "saved, leave empty to keep", "Test the connection")
	if strings.Contains(body, "tok\"") {
		t.Fatal("token shown on the page")
	}
	// An app gets a name; names can't clash.
	e.req("alice", "POST", "/admin/apps/aa11/https", url.Values{"subdomain": {"jellyfin"}})
	e.req("alice", "POST", "/admin/apps/bb22/https", url.Values{"subdomain": {"jellyfin"}})
	if v := e.s.Store.View(); v.Apps[0].Subdomain != "jellyfin" || v.Apps[1].Subdomain != "" {
		t.Fatalf("subdomains: %q %q", v.Apps[0].Subdomain, v.Apps[1].Subdomain)
	}
	router := httptest.NewServer(e.s.hostRouter(e.s.Handler()))
	defer router.Close()
	get := func(host string) (int, string) {
		req, _ := http.NewRequest("GET", router.URL+"/web/index.html", nil)
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var b bytes.Buffer
		b.ReadFrom(resp.Body)
		return resp.StatusCode, b.String()
	}
	if code, body := get("jellyfin.example.com"); code != 200 || !strings.Contains(body, "host=jellyfin.example.com path=/web/index.html xff=true") {
		t.Fatalf("proxy: %d %s", code, body)
	}
	if code, _ := get("nothing.example.com"); code != 404 {
		t.Fatalf("unknown name: %d", code)
	}
	if code, _ := get("postern.example.com"); code != 404 && code != 303 { // the portal (no such page / sign in)
		t.Fatalf("postern name went elsewhere: %d", code)
	}
}
