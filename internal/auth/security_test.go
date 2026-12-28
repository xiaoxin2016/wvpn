package auth

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/xiaoxin2016/wvpn/internal/store"
)

// approvedRoutes is the reviewed inventory of identity endpoints. A route
// added, removed or given other access fails TestRouteInventory until it is
// reviewed and listed here.
var approvedRoutes = map[string]Access{
	"GET /setup":                        AccessPublic,
	"POST /setup":                       AccessPublic,
	"POST /setup/test":                  AccessPublic,
	"GET /login":                        AccessPublic,
	"POST /auth/code":                   AccessPublic,
	"POST /auth/verify":                 AccessPublic,
	"POST /auth/passkey/options":        AccessPublic,
	"POST /auth/passkey/verify":         AccessPublic,
	"POST /auth/fallback":               AccessPublic,
	"/logout":                           AccessPublic,
	"GET /account":                      AccessSession,
	"GET /account/api/passkeys":         AccessSession,
	"POST /account/api/code":            AccessSession,
	"POST /account/api/passkeys/begin":  AccessSession,
	"POST /account/api/passkeys/finish": AccessSession,
	"POST /account/api/passkeys/delete": AccessSession,
	"POST /account/api/passkeys/rename": AccessSession,
	"GET /admin":                        AccessAdmin,
	"GET /admin/api/config":             AccessAdmin,
	"POST /admin/api/config":            AccessAdmin,
	"GET /admin/api/sessions":           AccessAdmin,
	"POST /admin/api/sessions/revoke":   AccessAdmin,
	"POST /admin/api/smtp/test":         AccessAdmin,
	RenewPath:                           AccessPublic,
}

func TestRouteInventory(t *testing.T) {
	m, _ := newManager(t, store.Config{})
	seen := map[string]bool{}
	for _, r := range m.RouteTable() {
		seen[r.Pattern] = true
		want, ok := approvedRoutes[r.Pattern]
		switch {
		case !ok:
			t.Errorf("route %q (%s) is not in the reviewed inventory", r.Pattern, r.Access)
		case want != r.Access:
			t.Errorf("route %q is %s, reviewed as %s", r.Pattern, r.Access, want)
		}
	}
	for p := range approvedRoutes {
		if !seen[p] {
			t.Errorf("reviewed route %q is no longer registered", p)
		}
	}
}

// TestEveryRouteEnforcesItsAccess sends each registered route a request from
// nobody, from an ordinary account and from an administrator, and holds the
// answer to the route's declared access: nothing is served to a caller below
// it, and a refusal says no more than that.
func TestEveryRouteEnforcesItsAccess(t *testing.T) {
	m, mailer := newManager(t, store.Config{
		DefaultDomain: "test.com",
		AllowedUsers:  []string{"*@test.com"},
		Admins:        []string{"root@test.com"},
	})
	srv, anon := newServer(t, m)
	user, admin := newClient(), newClient()
	signIn(t, user, srv, mailer, "alice")
	signIn(t, admin, srv, mailer, "root")

	call := func(c *http.Client, pattern string) (int, string) {
		t.Helper()
		method, path := "GET", pattern
		if i := strings.IndexByte(pattern, ' '); i >= 0 {
			method, path = pattern[:i], pattern[i+1:]
		}
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", srv.URL)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	// A refusal is a bare status: a redirect to sign in, or {"ok":false,
	// "error":...} with nothing else in it.
	terse := func(pattern, who string, status int, body string) {
		t.Helper()
		if status == http.StatusFound || status == http.StatusSeeOther {
			return
		}
		if status != http.StatusUnauthorized && status != http.StatusForbidden {
			t.Errorf("%s as %s: status %d, want a refusal", pattern, who, status)
			return
		}
		var out map[string]any
		if json.Unmarshal([]byte(body), &out) == nil {
			for k := range out {
				if k != "ok" && k != "error" {
					t.Errorf("%s as %s: the refusal carries %q", pattern, who, k)
				}
			}
			return
		}
		if len(strings.TrimSpace(body)) > 32 {
			t.Errorf("%s as %s: the refusal says too much: %q", pattern, who, body)
		}
	}

	for _, r := range m.RouteTable() {
		switch r.Access {
		case AccessSession:
			status, body := call(anon, r.Pattern)
			terse(r.Pattern, "nobody", status, body)
		case AccessAdmin:
			status, body := call(anon, r.Pattern)
			terse(r.Pattern, "nobody", status, body)
			status, body = call(user, r.Pattern)
			terse(r.Pattern, "an ordinary account", status, body)
			if status, _ := call(admin, r.Pattern); status == http.StatusUnauthorized || status == http.StatusForbidden {
				t.Errorf("%s refuses an administrator: %d", r.Pattern, status)
			}
		}
	}
}

// fieldPaths lists every field a JSON document carries, nested fields as
// a.b and array elements as a[].b.
func fieldPaths(v any, prefix string, out map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			out[p] = true
			fieldPaths(e, p, out)
		}
	case []any:
		for _, e := range x {
			fieldPaths(e, prefix+"[]", out)
		}
	}
}

func getJSON(t *testing.T, c *http.Client, url string) (int, map[string]any) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func sameFields(t *testing.T, what string, doc map[string]any, approved []string) {
	t.Helper()
	got := map[string]bool{}
	fieldPaths(doc, "", got)
	want := map[string]bool{}
	for _, f := range approved {
		want[f] = true
	}
	for f := range got {
		if !want[f] {
			t.Errorf("%s returns %q, which is not an approved field", what, f)
		}
	}
	for f := range want {
		if !got[f] {
			t.Errorf("%s no longer returns %q (approved; drop it from the list if that is intended)", what, f)
		}
	}
}

// TestResponsesCarryOnlyApprovedFields holds each API's answer to the
// fields reviewed for it, with every kind of entry present so that nested
// fields show.
func TestResponsesCarryOnlyApprovedFields(t *testing.T) {
	m, mailer := newManager(t, store.Config{
		DefaultDomain: "test.com",
		AllowedUsers:  []string{"*@test.com"},
		Admins:        []string{"root@test.com"},
		Access:        store.Access{Mode: store.AccessDenylist, Sites: []string{"bad.test"}},
		Bookmarks:     []store.Group{{Name: "g", Items: []store.Bookmark{{Name: "b", URL: "https://b.test/", Note: "n"}}}},
		SMTP:          store.SMTP{Addr: "mail.test:25", From: "vpn@test.com", Username: "u", Password: "smtp-secret"},
		Headers:       []store.HeaderRule{{Site: "h.test", Name: "X-Env", Value: "dev"}},
		RDP: []store.RDPTarget{{ID: "d", Name: "D", Host: "d.test", Port: 3390, Users: []string{"*"}, Domain: "CORP",
			Security: "nla", Clipboard: "both", Layout: "en-us-qwerty", Note: "n"}},
	})
	srv, _ := newServer(t, m)
	admin := newClient()
	signIn(t, admin, srv, mailer, "root")

	status, cfg := getJSON(t, admin, srv.URL+"/admin/api/config")
	if status != http.StatusOK {
		t.Fatalf("config: %d", status)
	}
	sameFields(t, "/admin/api/config", cfg, []string{
		"ok", "rdp_layouts", "rdp_layouts[].id", "rdp_layouts[].name", "config",
		"config.site_title", "config.default_domain", "config.allowed_users", "config.admins",
		"config.access", "config.access.mode", "config.access.sites",
		"config.bookmarks", "config.bookmarks[].name", "config.bookmarks[].items",
		"config.bookmarks[].items[].name", "config.bookmarks[].items[].url", "config.bookmarks[].items[].note",
		"config.smtp", "config.smtp.addr", "config.smtp.from", "config.smtp.username", "config.smtp.tls_mode",
		"config.smtp.allow_plaintext_auth", "config.smtp.helo", "config.smtp.insecure_skip_verify",
		"config.smtp.password", "config.smtp.clear_password", "config.smtp.password_set",
		"config.gateway", "config.gateway.url_mode", "config.gateway.base_domain", "config.gateway.host",
		"config.gateway.public_port", "config.gateway.public_scheme",
		"config.tls", "config.tls.cert", "config.tls.key", "config.tls.clear", "config.tls.key_set",
		"config.sso", "config.sso.mode", "config.sso.hosts",
		"config.headers", "config.headers[].site", "config.headers[].name", "config.headers[].value",
		"config.rdp", "config.rdp[].id", "config.rdp[].name", "config.rdp[].host", "config.rdp[].port",
		"config.rdp[].users", "config.rdp[].domain", "config.rdp[].security", "config.rdp[].ignore_cert",
		"config.rdp[].clipboard", "config.rdp[].layout", "config.rdp[].note",
		"config.rdp_direct", "config.rdp_direct.off", "config.rdp_direct.security", "config.rdp_direct.ignore_cert",
		"config.rdp_direct.clipboard", "config.rdp_direct.layout",
		"config.policy", "config.policy.session_minutes", "config.policy.forward_for",
	})
	// The secrets themselves never come back.
	if c := cfg["config"].(map[string]any); c["smtp"].(map[string]any)["password"] != "" || c["tls"].(map[string]any)["key"] != "" {
		t.Error("a secret came back in the configuration")
	}

	status, sessions := getJSON(t, admin, srv.URL+"/admin/api/sessions")
	if status != http.StatusOK {
		t.Fatalf("sessions: %d", status)
	}
	sameFields(t, "/admin/api/sessions", sessions, []string{
		"ok", "total", "limit", "offset", "sessions", "sessions[].id", "sessions[].email", "sessions[].admin",
		"sessions[].created", "sessions[].expires", "sessions[].ip",
	})

	status, passkeys := getJSON(t, admin, srv.URL+"/account/api/passkeys")
	if status != http.StatusOK {
		t.Fatalf("passkeys: %d", status)
	}
	sameFields(t, "/account/api/passkeys", passkeys, []string{"ok", "available", "passkeys", "reason"})
}

// TestSessionListPagingIsBounded refuses paging that is malformed, negative
// or past its bounds, and pages within them.
func TestSessionListPagingIsBounded(t *testing.T) {
	m, mailer := newManager(t, store.Config{DefaultDomain: "test.com", AllowedUsers: []string{"*@test.com"}, Admins: []string{"root@test.com"}})
	srv, _ := newServer(t, m)
	admin := newClient()
	signIn(t, admin, srv, mailer, "root")
	for _, name := range []string{"alice", "bob"} {
		signIn(t, newClient(), srv, mailer, name)
	}
	for _, q := range []string{"limit=0", "limit=-1", "limit=201", "limit=abc", "limit=1.5", "limit=", "limit=1&limit=2",
		"offset=-1", "offset=100001", "offset=x", "offset=1&offset=2", "limit=99999999999999999999"} {
		if status, _ := getJSON(t, admin, srv.URL+"/admin/api/sessions?"+q); status != http.StatusBadRequest {
			t.Errorf("?%s: %d, want 400", q, status)
		}
	}
	status, out := getJSON(t, admin, srv.URL+"/admin/api/sessions?limit=1&offset=1")
	if status != http.StatusOK || out["total"] != float64(3) || len(out["sessions"].([]any)) != 1 {
		t.Errorf("limit=1&offset=1: %d %v", status, out)
	}
	if _, out := getJSON(t, admin, srv.URL+"/admin/api/sessions?offset=50"); len(out["sessions"].([]any)) != 0 {
		t.Errorf("offset past the end: %v", out)
	}
	if _, out := getJSON(t, admin, srv.URL+"/admin/api/sessions"); out["limit"] != float64(defaultSessionPage) {
		t.Errorf("default limit: %v", out["limit"])
	}
}
