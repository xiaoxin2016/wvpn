package main

import (
	"bytes"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a log the gateway writes while the test reads it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// startGateway runs the gateway as the binary would, on a free loopback port,
// and returns its base URL.
func startGateway(t *testing.T, extra ...string) (string, *syncBuffer) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	dir := t.TempDir()
	args := append([]string{
		"-addr", addr, "-config", filepath.Join(dir, "config.json"), "-ignore-email",
		"-default-domain", "corp.test", "-allow-user", "*@corp.test", "-admin", "root@corp.test",
	}, extra...)
	c, _, err := parseFlags(flag.NewFlagSet("webvpn", flag.ContinueOnError), args)
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	go func() { _ = run(c, log.New(logs, "", 0)) }()
	for i := 0; i < 100; i++ {
		if conn, err := net.Dial("tcp", addr); err == nil {
			conn.Close()
			return "http://" + addr, logs
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the gateway did not start:\n%s", logs)
	return "", nil
}

// gatewayPaths are the gateway's own paths outside the identity routes: the
// portal, its helpers, proxied sites and the remote desktops. All of them
// need a signed-in account.
var gatewayPaths = []string{
	"GET /",
	"GET /index.html",
	"GET /_wv/go?url=example.com",
	"POST /_wv/trust",
	"GET /_wv/cookie",
	"POST /_wv/cookie",
	"GET /_wv/shim.js",
	"GET /_wv/anything",
	"GET /p/https/example.com/",
	"GET /some/stray/path",
	"GET /rdp/",
	"GET /rdp/api/targets",
	"POST /rdp/api/connect",
	"GET /rdp/api/status",
	"GET /rdp/tunnel",
	"GET /rdp/assets/rdp.js",
	"GET /rdp/assets/connect.js",
	"GET /rdp/assets/guacamole-common.js",
}

// TestNothingIsServedWithoutSigningIn holds every gateway path to a refusal
// when nobody is signed in: a browser is sent to sign in, anything else gets
// a bare 401, and neither says anything about what is behind it.
func TestNothingIsServedWithoutSigningIn(t *testing.T) {
	base, _ := startGateway(t)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, p := range gatewayPaths {
		method, path, _ := strings.Cut(p, " ")
		for _, browser := range []bool{true, false} {
			req, _ := http.NewRequest(method, base+path, strings.NewReader("{}"))
			if browser {
				req.Header.Set("Accept", "text/html")
				req.Header.Set("Sec-Fetch-Dest", "document")
			} else {
				req.Header.Set("Accept", "application/json")
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			switch {
			case resp.StatusCode == http.StatusFound:
				if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "/login") {
					t.Errorf("%s (browser %v): sent to %q, not to sign in", p, browser, loc)
				}
			case resp.StatusCode == http.StatusUnauthorized:
				if len(body) > 64 {
					t.Errorf("%s (browser %v): the refusal says too much: %q", p, browser, body)
				}
			default:
				t.Errorf("%s (browser %v): %d %s, want a refusal", p, browser, resp.StatusCode, strconv.Quote(string(body[:min(len(body), 80)])))
			}
		}
	}
}

// signIn signs an account in through the e-mail code the gateway prints with
// -ignore-email, and returns a client that carries the session.
func signIn(t *testing.T, base string, logs *syncBuffer, email string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	post := func(path, body string) int {
		req, _ := http.NewRequest("POST", base+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", base)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	mark := len(logs.String())
	if s := post("/auth/code", `{"email":"`+email+`"}`); s != http.StatusOK {
		t.Fatalf("code for %s: %d", email, s)
	}
	var code string
	for i := 0; i < 50 && code == ""; i++ {
		if m := regexp.MustCompile(`\b(\d{6})\b`).FindStringSubmatch(logs.String()[mark:]); m != nil {
			code = m[1]
		}
		time.Sleep(20 * time.Millisecond)
	}
	if s := post("/auth/verify", `{"email":"`+email+`","code":"`+code+`"}`); s != http.StatusOK {
		t.Fatalf("sign-in for %s: %d", email, s)
	}
	return c
}

// servedAssets are the gateway's own pages and scripts, with the files they
// are made from.
var servedAssets = []struct{ path, source string }{
	{"/login", "internal/auth/assets/login.html"},
	{"/account", "internal/auth/assets/account.html"},
	{"/admin", "internal/auth/assets/admin.html"},
	{"/", "internal/webvpn/assets/portal.html"},
	{"/_wv/shim.js", "internal/webvpn/assets/shim.js"},
	{"/rdp/", "internal/rdp/assets/rdp.html"},
	{"/rdp/assets/rdp.js", "internal/rdp/assets/rdp.js"},
	{"/rdp/assets/connect.js", "internal/rdp/assets/connect.js"},
}

// commentTexts pulls the comments out of a page or script: the text of each
// // line comment, /* */ block and <!-- --> comment that says something.
func commentTexts(src string) []string {
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(strings.Trim(strings.TrimSpace(s), "-*/ "))
		if len([]rune(s)) >= 16 {
			out = append(out, s)
		}
	}
	for _, line := range strings.Split(src, "\n") {
		if l := strings.TrimSpace(line); strings.HasPrefix(l, "//") {
			add(strings.TrimPrefix(l, "//"))
		}
	}
	for _, re := range []*regexp.Regexp{regexp.MustCompile(`(?s)/\*(.*?)\*/`), regexp.MustCompile(`(?s)<!--(.*?)-->`)} {
		for _, m := range re.FindAllStringSubmatch(src, -1) {
			for _, l := range strings.Split(m[1], "\n") {
				add(l)
			}
		}
	}
	return out
}

// TestServedAssetsCarryNoComments fetches each page and script as the
// gateway serves it and finds none of its source's comments there: whatever
// a browser receives can be read by whoever opens the page.
func TestServedAssetsCarryNoComments(t *testing.T) {
	base, logs := startGateway(t)
	admin := signIn(t, base, logs, "root")
	for _, a := range servedAssets {
		src, err := os.ReadFile(filepath.Join("..", "..", a.source))
		if err != nil {
			t.Fatal(err)
		}
		comments := commentTexts(string(src))
		if len(comments) == 0 && a.path != "/rdp/" {
			t.Errorf("%s: found no comments in the source, so the check proves nothing", a.source)
		}
		client := admin
		if a.path == "/login" {
			// What anyone at all is served.
			client = http.DefaultClient
		}
		resp, err := client.Get(base + a.path)
		if err != nil {
			t.Fatal(err)
		}
		served, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", a.path, resp.StatusCode)
		}
		if bytes.Contains(served, []byte("<!--")) {
			t.Errorf("%s: an HTML comment is served", a.path)
		}
		for _, c := range comments {
			if bytes.Contains(served, []byte(c)) {
				t.Errorf("%s: a source comment is served: %q", a.path, c)
			}
		}
	}
}
