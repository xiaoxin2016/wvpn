package rdp

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// approvedRoutes is the reviewed inventory of remote desktop paths. A path
// added, removed or given other access fails until it is reviewed here.
var approvedRoutes = map[string]Access{
	"GET /rdp/{$}":                        AccessSession,
	"GET /rdp/api/targets":                AccessSession,
	"POST /rdp/api/connect":               AccessSession,
	"GET /rdp/api/status":                 AccessAdmin,
	"GET /rdp/tunnel":                     AccessSession,
	"GET /rdp/assets/rdp.js":              AccessSession,
	"GET /rdp/assets/connect.js":          AccessSession,
	"GET /rdp/assets/guacamole-common.js": AccessSession,
}

func TestRouteInventory(t *testing.T) {
	r := newRig(t)
	h := New(Options{Store: r.cfg, Daemon: NewDaemon(DaemonOptions{}), Identity: r.id})
	seen := map[string]bool{}
	for _, rt := range h.RouteTable() {
		seen[rt.Pattern] = true
		want, ok := approvedRoutes[rt.Pattern]
		switch {
		case !ok:
			t.Errorf("route %q (%s) is not in the reviewed inventory", rt.Pattern, rt.Access)
		case want != rt.Access:
			t.Errorf("route %q is %s, reviewed as %s", rt.Pattern, rt.Access, want)
		}
	}
	for p := range approvedRoutes {
		if !seen[p] {
			t.Errorf("reviewed route %q is no longer registered", p)
		}
	}
}

// TestEveryRouteEnforcesItsAccess calls each path with nobody signed in and,
// for administrators' paths, as an ordinary account. The rig registers the
// paths with no wrapper, so each refusal comes from the handler itself.
func TestEveryRouteEnforcesItsAccess(t *testing.T) {
	r := newRig(t)
	h := New(Options{Store: r.cfg, Daemon: NewDaemon(DaemonOptions{}), Identity: r.id})
	call := func(pattern, user string) (int, string) {
		t.Helper()
		method, path := "GET", pattern
		if i := strings.IndexByte(pattern, ' '); i >= 0 {
			method, path = pattern[:i], pattern[i+1:]
		}
		path = strings.TrimSuffix(path, "{$}")
		req, _ := http.NewRequest(method, r.srv.URL+path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", r.srv.URL)
		if user != "" {
			req.Header.Set("X-Test-User", user)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	for _, rt := range h.RouteTable() {
		status, body := call(rt.Pattern, "")
		if status != http.StatusUnauthorized && status != http.StatusForbidden {
			t.Errorf("%s with nobody signed in: %d", rt.Pattern, status)
		} else if len(body) > 64 {
			t.Errorf("%s with nobody signed in: the refusal says too much: %q", rt.Pattern, body)
		}
		if rt.Access == AccessAdmin {
			if status, _ := call(rt.Pattern, "alice@corp.test"); status != http.StatusForbidden {
				t.Errorf("%s as an ordinary account: %d", rt.Pattern, status)
			}
			if status, _ := call(rt.Pattern, "root@corp.test"); status != http.StatusOK {
				t.Errorf("%s as an administrator: %d", rt.Pattern, status)
			}
		}
	}
}
