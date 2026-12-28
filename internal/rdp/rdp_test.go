package rdp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xiaoxin2016/wvpn/internal/store"
	"golang.org/x/net/websocket"
)

// ---------------------------------------------------------------- protocol ---

// oneByte hands out its data a byte at a time, so every element and every
// multi-byte character is split across reads.
type oneByte struct{ r io.Reader }

func (o oneByte) Read(p []byte) (int, error) { return o.r.Read(p[:1]) }

func TestInstructionsRoundTrip(t *testing.T) {
	in := encode("clipboard", "7", "text/plain")
	if string(in) != "9.clipboard,1.7,10.text/plain;" {
		t.Fatalf("encode: %s", in)
	}
	// Lengths count characters, not bytes.
	if got := string(encode("blob", "剪贴板😀")); got != "4.blob,4.剪贴板😀;" {
		t.Fatalf("lengths in code points: %s", got)
	}
	stream := bytes.Join([][]byte{
		encode("blob", "剪贴板😀,;."), encode("size", "1024", "768"), encode("", "ping", "123"),
	}, nil)
	r := newReader(oneByte{bytes.NewReader(stream)})
	want := [][]string{{"blob", "剪贴板😀,;."}, {"size", "1024", "768"}, {"", "ping", "123"}}
	for _, w := range want {
		got, err := r.read()
		if err != nil {
			t.Fatal(err)
		}
		if got.opcode != w[0] || strings.Join(got.args, "|") != strings.Join(w[1:], "|") {
			t.Errorf("read %q %q, want %q", got.opcode, got.args, w)
		}
		if !bytes.Equal(got.raw, encode(w[0], w[1:]...)) {
			t.Errorf("raw %q", got.raw)
		}
	}
	if _, err := r.read(); !errors.Is(err, io.EOF) {
		t.Errorf("after the last instruction: %v", err)
	}
}

func TestMalformedInstructionsAreRefused(t *testing.T) {
	for _, bad := range []string{
		"4.size,4.1024",                      // never ends
		"x.size;",                            // not a length
		"5.size;",                            // longer than what follows
		"4.siz\xff;",                         // not UTF-8
		"99999999999.a;",                     // absurd length
		strings.Repeat("1.a,", 200) + "1.a;", // too many elements
	} {
		if _, err := parseMessage(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// ---------------------------------------------------------------- handshake ---

// fakeGuacd answers like guacd: args for select, ready for connect, and then
// whatever the test scripts.
type fakeGuacd struct {
	ln      net.Listener
	args    []string
	mu      sync.Mutex
	connect map[string]string // the values the gateway sent, by name
	before  []string          // opcodes the gateway sent before connect
	got     []*instruction    // what reached guacd after the handshake
	send    [][]byte          // sent to the browser once ready
}

func newFakeGuacd(t *testing.T, args ...string) *fakeGuacd {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeGuacd{ln: ln, args: args}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeGuacd) serve(c net.Conn) {
	defer c.Close()
	r := newReader(c)
	for {
		in, err := r.read()
		if err != nil {
			return
		}
		switch in.opcode {
		case "select":
			c.Write(encode("args", f.args...))
		case "connect":
			f.mu.Lock()
			f.connect = map[string]string{}
			for i, name := range f.args {
				if i < len(in.args) {
					f.connect[name] = in.args[i]
				}
			}
			send := f.send
			f.mu.Unlock()
			// guacd buffers what it sends and writes it out at once when it
			// flushes, as one frame; so does the fake, so that whether the
			// relay batches does not hang on how the writes are scheduled.
			frame := encode("ready", "$conn-1")
			for _, b := range send {
				frame = append(frame, b...)
			}
			c.Write(frame)
			for {
				in, err := r.read()
				if err != nil {
					return
				}
				f.mu.Lock()
				f.got = append(f.got, in)
				f.mu.Unlock()
			}
		default:
			f.mu.Lock()
			f.before = append(f.before, in.opcode)
			f.mu.Unlock()
		}
	}
}

func (f *fakeGuacd) values() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connect
}

func (f *fakeGuacd) received() []*instruction {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*instruction(nil), f.got...)
}

var guacdArgs = []string{"VERSION_1_5_0", "hostname", "port", "domain", "username", "password", "width", "height",
	"dpi", "security", "ignore-cert", "cert-name", "server-layout", "disable-copy", "disable-paste", "enable-drive", "drive-path",
	"enable-printing", "recording-path", "enable-sftp", "remote-app", "static-channels", "initial-program"}

func TestHandshakeSendsWhatTheGatewayDecided(t *testing.T) {
	f := newFakeGuacd(t, guacdArgs...)
	conn, err := net.Dial("tcp", f.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	target := store.RDPTarget{Host: "jump01.corp.test", Port: 3390, Security: "nla", Clipboard: store.RDPClipboardIn}
	p := connectParams{Username: "alice", Password: "s3cret,;.", Domain: "CORP", Layout: "de-de-qwertz",
		Width: 1600, Height: 900, DPI: 120, ColorDepth: 24, Timezone: "Asia/Shanghai"}
	id, missing, err := handshake(conn, newReader(conn), target, p)
	if err != nil || id != "$conn-1" || len(missing) != 0 {
		t.Fatalf("handshake: %q %v %v", id, missing, err)
	}
	v := f.values()
	want := map[string]string{
		"VERSION_1_5_0": "VERSION_1_5_0", "hostname": "jump01.corp.test", "port": "3390", "username": "alice",
		"password": "s3cret,;.", "domain": "CORP", "security": "nla", "server-layout": "de-de-qwertz",
		"width": "1600", "height": "900", "dpi": "120", "ignore-cert": "", "cert-name": "",
		// Text may come in, but not go out.
		"disable-copy": "true", "disable-paste": "",
		// Whatever else guacd offers stays off.
		"enable-drive": "", "drive-path": "", "enable-printing": "", "recording-path": "", "enable-sftp": "",
		"remote-app": "", "static-channels": "", "initial-program": "",
	}
	for k, w := range want {
		if v[k] != w {
			t.Errorf("%s = %q, want %q", k, v[k], w)
		}
	}
	f.mu.Lock()
	before := strings.Join(f.before, ",")
	f.mu.Unlock()
	if before != "size,audio,video,image,timezone" {
		t.Errorf("handshake instructions: %s", before)
	}
}

func TestHandshakeReportsWhatGuacdCannotEnforce(t *testing.T) {
	f := newFakeGuacd(t, "hostname", "port", "username", "password") // a guacd too old to know disable-copy
	conn, _ := net.Dial("tcp", f.ln.Addr().String())
	defer conn.Close()
	_, missing, err := handshake(conn, newReader(conn), store.RDPTarget{Host: "h", Clipboard: "none"},
		connectParams{Username: "u", Width: 800, Height: 600, DPI: 96, ColorDepth: 16, Timezone: "UTC"})
	if err != nil || strings.Join(missing, ",") != "disable-copy,disable-paste" {
		t.Fatalf("%v %v", missing, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.Contains(strings.Join(f.before, ","), "timezone") {
		t.Error("timezone sent to a guacd that predates it")
	}
}

// ------------------------------------------------------------------- filter ---

func TestTheRelayKeepsTheClipboardToItsDirection(t *testing.T) {
	for _, c := range []struct {
		policy     string
		copy, past bool
	}{{"both", true, true}, {"in", false, true}, {"out", true, false}, {"none", false, false}} {
		rl := &relay{target: store.RDPTarget{Clipboard: c.policy}, paste: map[string]int{}, blocked: map[string]bool{}, copying: map[string]bool{}}

		// From the desktop: a clipboard stream and its data.
		down := []*instruction{inst("clipboard", "3", "text/plain"), inst("blob", "3", "aGk="), inst("end", "3"), inst("img", "4", "image/png")}
		var passed []string
		for _, in := range down {
			if rl.allowDown(in) {
				passed = append(passed, in.opcode)
			}
		}
		wantDown := "img"
		if c.copy {
			wantDown = "clipboard,blob,end,img"
		}
		if strings.Join(passed, ",") != wantDown {
			t.Errorf("%s: from the desktop %v", c.policy, passed)
		}

		// From the browser.
		ok, reply := rl.allowUp(inst("clipboard", "5", "text/plain"))
		okBlob, _ := rl.allowUp(inst("blob", "5", "aGk="))
		if ok != c.past || okBlob != c.past {
			t.Errorf("%s: paste allowed %v/%v", c.policy, ok, okBlob)
		}
		if !c.past && !bytes.HasPrefix(reply, []byte("3.ack,1.5,")) {
			t.Errorf("%s: a refused paste was not acknowledged: %s", c.policy, reply)
		}
	}
}

func TestTheRelayDropsWhatABrowserHasNoBusinessSending(t *testing.T) {
	rl := &relay{target: store.RDPTarget{Clipboard: "both"}, paste: map[string]int{}, blocked: map[string]bool{}, copying: map[string]bool{}}
	for _, in := range []*instruction{
		inst("file", "1", "application/octet-stream", "x.exe"), inst("pipe", "1", "text/plain", "x"),
		inst("put", "1", "1", "text/plain", "x"), inst("argv", "1", "text/plain", "password"),
		inst("blob", "9", "aGk="), inst("end", "9"), // a stream the browser never opened
		inst("clipboard", "2", "image/png"), // not text
		inst("size", "99999", "10"), inst("key", "x", "1"), inst("mouse", "1"),
	} {
		if ok, _ := rl.allowUp(in); ok {
			t.Errorf("%s %v reached guacd", in.opcode, in.args)
		}
	}
	for _, in := range []*instruction{inst("key", "65", "1"), inst("mouse", "10", "20", "1"), inst("size", "1280", "720"),
		inst("sync", "123"), inst("ack", "1", "OK", "0"), inst("disconnect")} {
		if ok, _ := rl.allowUp(in); !ok {
			t.Errorf("%s %v was dropped", in.opcode, in.args)
		}
	}
	if ok, reply := rl.allowUp(inst("", "ping", "42")); ok || string(reply) != "0.,4.ping,2.42;" {
		t.Errorf("ping: %v %q", ok, reply)
	}
	for _, in := range []*instruction{inst("file", "7", "text/plain", "x"), inst("blob", "7", "aGk="), inst("end", "7")} {
		if rl.allowDown(in) {
			t.Errorf("%s from guacd reached the browser", in.opcode)
		}
	}
}

func inst(opcode string, args ...string) *instruction {
	return &instruction{opcode: opcode, args: args, raw: encode(opcode, args...)}
}

// ------------------------------------------------------------------ handler ---

// who signs the test's requests in, by header.
type headerIdentity struct {
	mu      sync.Mutex
	revoked map[string]bool
}

func (h *headerIdentity) User(r *http.Request) (string, bool, bool) {
	u := r.Header.Get("X-Test-User")
	if u == "" {
		if c, err := r.Cookie("u"); err == nil {
			u = c.Value
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return u, u == "root@corp.test", u != "" && !h.revoked[u]
}

type rig struct {
	srv   *httptest.Server
	cfg   *store.Store
	id    *headerIdentity
	guacd *fakeGuacd
	logs  *lockedBuffer
	mu    sync.Mutex
	deny  map[string]bool
}

func (r *rig) denyHost(host string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deny[host] = true
}

// lockedBuffer is a log the handler writes while the test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func newRig(t *testing.T) *rig {
	t.Helper()
	cfg, err := store.LoadStore(filepath.Join(t.TempDir(), "cfg.json"), store.Config{DefaultDomain: "corp.test", AllowedUsers: []string{"*@corp.test"}})
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Get()
	c.RDP = []store.RDPTarget{{ID: "fin", Name: "财务", Host: "fin.corp.test", Users: []string{"alice@corp.test"}, Clipboard: "in"}}
	if err := cfg.Set(c); err != nil {
		t.Fatal(err)
	}
	f := newFakeGuacd(t, guacdArgs...)
	logs := &lockedBuffer{}
	r := &rig{cfg: cfg, id: &headerIdentity{revoked: map[string]bool{}}, guacd: f, logs: logs, deny: map[string]bool{}}
	h := New(Options{
		Store:    cfg,
		Daemon:   NewDaemon(DaemonOptions{Addr: f.ln.Addr().String()}),
		Identity: r.id,
		ResolveDirect: func(_ context.Context, host string) (netip.Addr, error) {
			r.mu.Lock()
			denied := r.deny[host]
			r.mu.Unlock()
			if denied {
				return netip.Addr{}, errors.New("denied by policy")
			}
			if a, err := netip.ParseAddr(host); err == nil {
				return a, nil
			}
			return netip.MustParseAddr("192.0.2.10"), nil
		},
		Logger: log.New(logs, "", 0),
	})
	mux := http.NewServeMux()
	h.Routes(mux, func(h http.Handler) http.Handler { return h })
	r.srv = httptest.NewServer(mux)
	t.Cleanup(r.srv.Close)
	return r
}

func (r *rig) connect(t *testing.T, user string, body map[string]any) (int, map[string]any) {
	t.Helper()
	req := map[string]any{"username": "win-user", "password": "Win-P@ss-123", "layout": "en-us-qwerty",
		"width": 1280, "height": 720, "dpi": 96, "color_depth": 24}
	for k, v := range body {
		req[k] = v
	}
	data, _ := json.Marshal(req)
	hr, _ := http.NewRequest("POST", r.srv.URL+"/rdp/api/connect", bytes.NewReader(data))
	hr.Header.Set("X-Test-User", user)
	hr.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(hr)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (r *rig) tunnel(t *testing.T, user, ticket, origin string) (*websocket.Conn, error) {
	t.Helper()
	cfg, _ := websocket.NewConfig(strings.Replace(r.srv.URL, "http", "ws", 1)+"/rdp/tunnel?ticket="+ticket, origin)
	cfg.Protocol = []string{"guacamole"}
	cfg.Header = http.Header{"X-Test-User": {user}}
	return websocket.DialConfig(cfg)
}

// readUntil collects what the browser receives until an instruction with the
// opcode arrives.
func readUntil(t *testing.T, ws *websocket.Conn, opcode string) []*instruction {
	t.Helper()
	var all []*instruction
	ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		var msg string
		if err := websocket.Message.Receive(ws, &msg); err != nil {
			t.Fatalf("waiting for %q: %v (got %v)", opcode, err, opcodes(all))
		}
		ins, err := parseMessage(msg)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, ins...)
		for _, in := range ins {
			if in.opcode == opcode {
				return all
			}
		}
	}
}

func opcodes(ins []*instruction) []string {
	var out []string
	for _, in := range ins {
		out = append(out, in.opcode)
	}
	return out
}

func TestOnlyPermittedDesktopsAndHostsGetATicket(t *testing.T) {
	r := newRig(t)
	if status, _ := r.connect(t, "bob@corp.test", map[string]any{"target": "fin"}); status != http.StatusNotFound {
		t.Errorf("bob opened alice's desktop: %d", status)
	}
	if status, out := r.connect(t, "alice@corp.test", map[string]any{"target": "fin"}); status != http.StatusOK || out["ticket"] == "" {
		t.Errorf("alice: %d %v", status, out)
	}
	r.denyHost("db.corp.test")
	if status, _ := r.connect(t, "bob@corp.test", map[string]any{"host": "db.corp.test"}); status != http.StatusForbidden {
		t.Errorf("a host the access policy denies: %d", status)
	}
	if status, _ := r.connect(t, "bob@corp.test", map[string]any{"host": "web:99999"}); status != http.StatusBadRequest {
		t.Errorf("a bad port: %d", status)
	}
	if status, _ := r.connect(t, "bob@corp.test", map[string]any{"host": "app.corp.test:3390"}); status != http.StatusOK {
		t.Errorf("a typed host: %d", status)
	}
	c := r.cfg.Get()
	c.RDPDirect.Off = true
	r.cfg.Set(c)
	if status, _ := r.connect(t, "bob@corp.test", map[string]any{"host": "app.corp.test"}); status != http.StatusForbidden {
		t.Errorf("typing hosts is off, yet: %d", status)
	}
	if status, _ := r.connect(t, "bob@corp.test", map[string]any{"host": "app.corp.test", "layout": "xx"}); status == http.StatusOK {
		t.Error("an unknown layout was accepted")
	}
}

func TestATunnelCarriesTheSessionUnderThePolicy(t *testing.T) {
	r := newRig(t)
	// The desktop puts text on its clipboard; the policy for "fin" is "in".
	r.guacd.send = [][]byte{encode("sync", "1"), encode("clipboard", "1", "text/plain"), encode("blob", "1", "c2VjcmV0"),
		encode("end", "1"), encode("sync", "2")}
	_, out := r.connect(t, "alice@corp.test", map[string]any{"target": "fin"})
	ticket := out["ticket"].(string)

	if _, err := r.tunnel(t, "alice@corp.test", ticket, "https://evil.example"); err == nil {
		t.Fatal("a tunnel opened from another origin")
	}
	_, out = r.connect(t, "alice@corp.test", map[string]any{"target": "fin"})
	ticket = out["ticket"].(string)
	if _, err := r.tunnel(t, "bob@corp.test", ticket, r.srv.URL); err == nil {
		t.Fatal("another account used alice's ticket")
	}
	_, out = r.connect(t, "alice@corp.test", map[string]any{"target": "fin"})
	ticket = out["ticket"].(string)
	ws, err := r.tunnel(t, "alice@corp.test", ticket, r.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	defer func() {
		if t.Failed() {
			t.Log(r.logs.String())
		}
	}()
	got := readUntil(t, ws, "sync")
	if got[0].opcode != "" || got[0].args[0] != "$conn-1" {
		t.Errorf("the tunnel did not open with the connection id: %v", got[0])
	}
	// guacd's two syncs arrive in one message, batched; the clipboard stream
	// between them must not.
	if n := strings.Count(strings.Join(opcodes(got), ","), "sync"); n != 2 {
		t.Errorf("expected both syncs, got %v", opcodes(got))
	}
	if strings.Contains(strings.Join(opcodes(got), ","), "clipboard") {
		t.Error("text left the desktop against the policy")
	}
	if _, err := r.tunnel(t, "alice@corp.test", ticket, r.srv.URL); err == nil {
		t.Error("a ticket opened a second tunnel")
	}

	// Into the desktop: a paste is let through, a file is not.
	msg := string(encode("clipboard", "4", "text/plain")) + string(encode("blob", "4", "aGk=")) + string(encode("end", "4")) +
		string(encode("file", "5", "application/octet-stream", "x.exe")) + string(encode("key", "65", "1"))
	websocket.Message.Send(ws, msg)
	deadline := time.Now().Add(3 * time.Second)
	for len(r.guacd.received()) < 4 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := strings.Join(opcodes(r.guacd.received()), ","); got != "clipboard,blob,end,key" {
		t.Errorf("guacd received %s", got)
	}
	if v := r.guacd.values(); v["password"] != "Win-P@ss-123" || v["disable-copy"] != "true" || v["disable-paste"] != "" {
		t.Errorf("connect values: %v", v)
	}
	ws.Close()
	time.Sleep(200 * time.Millisecond)
	logs := r.logs.String()
	if strings.Contains(logs, "Win-P@ss-123") {
		t.Error("the Windows password reached the log")
	}
	if !strings.Contains(logs, `connected as "win-user"`) || !strings.Contains(logs, "disconnected after") {
		t.Errorf("the session was not logged:\n%s", logs)
	}
}

func TestSigningOutEndsTheDesktop(t *testing.T) {
	liveCheck.Store(int64(100 * time.Millisecond))
	t.Cleanup(func() { liveCheck.Store(int64(liveCheckDefault)) })
	r := newRig(t)
	_, out := r.connect(t, "alice@corp.test", map[string]any{"host": "app.corp.test"})
	ws, err := r.tunnel(t, "alice@corp.test", out["ticket"].(string), r.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	r.id.mu.Lock()
	r.id.revoked["alice@corp.test"] = true
	r.id.mu.Unlock()
	got := readUntil(t, ws, "error")
	last := got[len(got)-1]
	if last.args[1] != statusSessionClosed {
		t.Errorf("error: %v", last.args)
	}

	// Access withdrawn mid-session ends it as well.
	r.id.mu.Lock()
	r.id.revoked["alice@corp.test"] = false
	r.id.mu.Unlock()
	_, out = r.connect(t, "alice@corp.test", map[string]any{"host": "app.corp.test"})
	ws2, err := r.tunnel(t, "alice@corp.test", out["ticket"].(string), r.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer ws2.Close()
	r.denyHost("app.corp.test")
	got = readUntil(t, ws2, "error")
	if got[len(got)-1].args[1] != statusForbidden {
		t.Errorf("error: %v", got[len(got)-1].args)
	}
}

func TestParseRDPAddress(t *testing.T) {
	for in, want := range map[string]string{
		"10.1.2.3": "10.1.2.3:0", "rdp://JUMP01.corp.test/": "jump01.corp.test:0", "jump01:3390": "jump01:3390",
		"[fd00::1]:3389": "fd00::1:0", "host:3389": "host:0",
	} {
		h, p, err := store.ParseRDPAddress(in)
		if err != nil || h+":"+itoa(p) != want {
			t.Errorf("%q → %q %d %v", in, h, p, err)
		}
	}
	for _, bad := range []string{"", "http://x", "a b", "x:0", "x:70000", "x/y"} {
		if _, _, err := store.ParseRDPAddress(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// The session page names the port it connects to, so an unreachable host is
// reported with its own port rather than RDP's default.
func TestTheSessionPageKnowsThePort(t *testing.T) {
	r := newRig(t)
	for host, want := range map[string]string{"app.corp.test:5200": "5200", "app.corp.test": "3389"} {
		status, out := r.connect(t, "bob@corp.test", map[string]any{"host": host})
		if status != http.StatusOK {
			t.Fatalf("%s: %d %v", host, status, out)
		}
		hr, _ := http.NewRequest("GET", r.srv.URL+"/rdp/?ticket="+out["ticket"].(string), nil)
		hr.Header.Set("X-Test-User", "bob@corp.test")
		resp, err := http.DefaultClient.Do(hr)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		m := regexp.MustCompile(`data-config="([^"]*)"`).FindSubmatch(body)
		if m == nil {
			t.Fatalf("%s: no data-config in the page", host)
		}
		var cfg map[string]any
		if err := json.Unmarshal([]byte(html.UnescapeString(string(m[1]))), &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg["port"] != want {
			t.Errorf("%s: port = %v, want %s", host, cfg["port"], want)
		}
	}
}

// A typed host is reached at the address the policy checked, not looked up
// again by guacd; its certificate is still held to the name. A listed desktop
// is reached by its name, as configured.
func TestATypedHostIsReachedAtTheAddressItWasCheckedAt(t *testing.T) {
	for _, tc := range []struct {
		body                 map[string]any
		host, port, certName string
	}{
		{map[string]any{"host": "app.corp.test:3390"}, "192.0.2.10", "3390", "app.corp.test"},
		{map[string]any{"host": "192.0.2.20"}, "192.0.2.20", "3389", ""},
		{map[string]any{"target": "fin"}, "fin.corp.test", "3389", ""},
	} {
		r := newRig(t)
		r.guacd.send = [][]byte{encode("sync", "1")}
		user := "alice@corp.test"
		status, out := r.connect(t, user, tc.body)
		if status != http.StatusOK {
			t.Fatalf("%v: %d %v", tc.body, status, out)
		}
		ws, err := r.tunnel(t, user, out["ticket"].(string), r.srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		readUntil(t, ws, "sync")
		ws.Close()
		v := r.guacd.values()
		if v["hostname"] != tc.host || v["port"] != tc.port || v["cert-name"] != tc.certName {
			t.Errorf("%v: guacd was sent hostname %q port %q cert-name %q, want %q %q %q",
				tc.body, v["hostname"], v["port"], v["cert-name"], tc.host, tc.port, tc.certName)
		}
	}
}

// A guacd that cannot take a certificate name still gets the checked address,
// and the log says the certificate is checked against it.
func TestAGuacdWithoutCertNameStillGetsTheAddress(t *testing.T) {
	r := newRig(t)
	var args []string
	for _, a := range guacdArgs {
		if a != "cert-name" {
			args = append(args, a)
		}
	}
	r.guacd.args = args
	r.guacd.send = [][]byte{encode("sync", "1")}
	_, out := r.connect(t, "alice@corp.test", map[string]any{"host": "app.corp.test"})
	ws, err := r.tunnel(t, "alice@corp.test", out["ticket"].(string), r.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	readUntil(t, ws, "sync")
	ws.Close()
	if v := r.guacd.values(); v["hostname"] != "192.0.2.10" {
		t.Errorf("hostname = %q", v["hostname"])
	}
	if !strings.Contains(r.logs.String(), "does not know cert-name") {
		t.Errorf("no warning in the log:\n%s", r.logs)
	}
}
