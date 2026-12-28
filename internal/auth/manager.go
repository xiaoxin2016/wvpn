package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xiaoxin2016/wvpn/internal/store"
	"github.com/xiaoxin2016/wvpn/internal/webasset"
)

// sessionCookie is deliberately anonymous: the sign-in surface should not name
// the product behind it.
const sessionCookie = "wvsid"

// Options configures a Manager. Zero values fall back to the defaults below.
type Options struct {
	Store  *store.Store
	Mailer Mailer

	MailSubject string
	// MailBody is a text/template rendered with .Code, .Minutes and .Email.
	MailBody string

	SessionTTL     time.Duration // default 1h
	CodeTTL        time.Duration // default 5m
	ResendInterval time.Duration // default 60s
	MaxAttempts    int           // default 5

	// Secure marks the session cookie Secure; set it when the gateway is
	// served over TLS.
	Secure bool
	// Site reports how the gateway is addressed right now. It is consulted per
	// request, so the admin console can switch URL mode without a restart.
	// When nil, the static fields below are used.
	Site func() SiteInfo
	// CookieDomain widens the session cookie to a wildcard domain, which the
	// subdomain URL mode needs. Leave empty for host-only cookies.
	CookieDomain string
	// LoginOrigin is the absolute origin serving the sign-in page, e.g.
	// "https://webvpn.example.com". Set it when the gateway answers on more
	// than one host — under the subdomain URL mode a relative redirect would
	// send the browser to /login on a proxied host, where the route does not
	// exist, and the guard would bounce it forever.
	LoginOrigin string
	// NextDomain is the domain whose sub-domains may appear in an absolute
	// ?next= parameter. Everything else falls back to the portal.
	NextDomain string
	// TrustProxyHeaders makes the gateway believe X-Real-IP and
	// X-Forwarded-For from any peer. Without it the headers are still read,
	// but only when the connection comes from a loopback address — which is
	// where a reverse proxy on the same host sits, and which a remote client
	// cannot forge.
	TrustProxyHeaders bool
	// AdminNotice is shown on the admin page's access section. The gateway uses
	// it to spell out the command-line limits the console cannot widen.
	AdminNotice string
	// MailNotice is shown on the admin page's mail section, for when the
	// command line overrides what the console configures.
	MailNotice string
	// SetupToken enables the first-run setup page while the configuration has
	// no administrator. The gateway prints it to its own log, so holding it
	// means having read the console.
	SetupToken string

	// PasskeyPath is the file passkeys are kept in. Empty keeps them in
	// memory only, which is for tests.
	PasskeyPath string
	// PasskeyKey seals the passkey file: DataKeySize bytes, required with
	// PasskeyPath.
	PasskeyKey []byte
	// MagicFile holds the word that reopens e-mail sign-in for an account
	// with a passkey. It is read on every attempt; absent or empty, there is
	// no way back to e-mail sign-in for such an account.
	MagicFile string
	// PublicHTTPS reports whether browsers reach the gateway over https even
	// though this process serves plain http, which a passkey's origin check
	// has to know.
	PublicHTTPS func() bool

	Logger *log.Logger
	// Now is overridable for tests.
	Now func() time.Time
}

// SiteInfo describes how the gateway is addressed, which changes with the URL
// mode chosen in the console.
type SiteInfo struct {
	// GatewayHost is the host name the portal and the sign-in pages answer on.
	// Empty means every host is the gateway's, which is the case for the URL
	// modes that keep the target in the path.
	GatewayHost string
	// CookieDomain widens the session cookie so one sign-in covers every
	// proxied sub-domain. Empty keeps the cookie host-only.
	CookieDomain string
	// LoginOrigin is the absolute origin serving the sign-in page, for when a
	// relative redirect would land on a proxied host that has no /login.
	LoginOrigin string
	// NextDomain is the domain whose sub-domains may appear in ?next=.
	NextDomain string
}

func (m *Manager) site() SiteInfo {
	if m.opts.Site != nil {
		return m.opts.Site()
	}
	return SiteInfo{
		CookieDomain: m.opts.CookieDomain,
		LoginOrigin:  m.opts.LoginOrigin,
		NextDomain:   m.opts.NextDomain,
	}
}

// onGatewayHost reports whether a request is addressed to the gateway itself
// rather than to a site it proxies. Under the subdomain URL mode /login and
// /admin exist only on the gateway's own host; on every other host those paths
// belong to the proxied site.
func (m *Manager) onGatewayHost(r *http.Request) bool {
	host := m.site().GatewayHost
	if host == "" {
		return true
	}
	name := r.Host
	if h, _, err := net.SplitHostPort(name); err == nil {
		name = h
	}
	return strings.EqualFold(strings.TrimSuffix(name, "."), host)
}

// SetFallback names the handler that serves requests the identity routes do not
// own, which is how a proxied site keeps its own /login.
func (m *Manager) SetFallback(h http.Handler) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fallback = h
}

// GatewayOnly serves h on the gateway's own host only; anywhere else the
// request goes where gatewayOnly sends it.
func (m *Manager) GatewayOnly(h http.Handler) http.Handler { return m.gatewayOnly(h.ServeHTTP) }

func (m *Manager) gatewayOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !m.onGatewayHost(r) {
			m.mu.Lock()
			fallback := m.fallback
			m.mu.Unlock()
			if fallback != nil {
				fallback.ServeHTTP(w, r)
				return
			}
		}
		next(w, r)
	}
}

// sessionTTL is how long a sign-in survives without use. The console owns it so
// an operator can tighten it without a restart; the command line supplies the
// value until they do.
func (m *Manager) sessionTTL() time.Duration {
	if n := m.store.SessionMinutes(); n > 0 {
		return time.Duration(n) * time.Minute
	}
	return m.opts.SessionTTL
}

// Session is a signed-in browser.
type Session struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Admin     bool      `json:"admin"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires"`
	IP        string    `json:"ip"`
	UserAgent string    `json:"user_agent"`

	token string
}

type codeState struct {
	hash     [32]byte
	expires  time.Time
	sentAt   time.Time
	attempts int
	// action is the one passkey change a change code confirms; empty for
	// sign-in codes.
	action string
}

// Manager owns sessions, pending codes and the HTTP surface for both.
type Manager struct {
	opts  Options
	store *store.Store
	log   *log.Logger

	mu       sync.Mutex
	sessions map[string]*Session // token -> session
	codes    map[string]*codeState
	ipHits   map[string][]time.Time

	// passkeys are the accounts' registered passkeys, kept in a file of
	// their own.
	passkeys *passkeyStore
	// logins are passkey sign-ins awaiting the authenticator, by ceremony id.
	logins map[string]*ceremony
	// registrations are passkeys being added, by session token.
	registrations map[string]*ceremony
	// fallbacks are browsers that reopened e-mail sign-in with the magic
	// word, by ticket.
	fallbacks map[string]fallbackTicket
	// attempts are the addresses passkey sign-ins were started for, by
	// ceremony id.
	attempts map[string]attempt
	// wordHits counts what the failure page sends while someone types on it,
	// one request per key, by IP.
	wordHits map[string][]time.Time

	tmplLogin   *template.Template
	tmplAdmin   *template.Template
	tmplSetup   *template.Template
	tmplAccount *template.Template

	// setupOpen is true while the gateway still needs an administrator, and
	// until one has actually signed in.
	setupOpen bool
	// fallback serves paths that look like identity routes but arrived on a
	// proxied host.
	fallback http.Handler

	stop chan struct{}
	once sync.Once
}

// New builds a Manager and starts its janitor.
func New(opts Options) (*Manager, error) {
	if opts.Store == nil {
		return nil, errors.New("auth: Store is required")
	}
	if opts.Mailer == nil {
		return nil, errors.New("auth: Mailer is required")
	}
	if opts.SessionTTL <= 0 {
		opts.SessionTTL = time.Hour
	}
	if opts.CodeTTL <= 0 {
		opts.CodeTTL = 5 * time.Minute
	}
	if opts.ResendInterval <= 0 {
		opts.ResendInterval = 60 * time.Second
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = 5
	}
	if opts.MailSubject == "" {
		opts.MailSubject = "登录验证码 / Login verification code"
	}
	if opts.MailBody == "" {
		opts.MailBody = defaultMailBody
	}
	if opts.Logger == nil {
		opts.Logger = log.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	login, err := webasset.Template(assetsFS, "assets/login.html")
	if err != nil {
		return nil, err
	}
	admin, err := webasset.Template(assetsFS, "assets/admin.html")
	if err != nil {
		return nil, err
	}
	setup, err := webasset.Template(assetsFS, "assets/setup.html")
	if err != nil {
		return nil, err
	}
	account, err := webasset.Template(assetsFS, "assets/account.html")
	if err != nil {
		return nil, err
	}
	passkeys, err := loadPasskeys(opts.PasskeyPath, opts.PasskeyKey)
	if err != nil {
		return nil, err
	}

	m := &Manager{
		opts:      opts,
		store:     opts.Store,
		log:       opts.Logger,
		sessions:  map[string]*Session{},
		codes:     map[string]*codeState{},
		ipHits:    map[string][]time.Time{},
		tmplLogin: login,
		tmplAdmin: admin,
		tmplSetup: setup,

		passkeys:      passkeys,
		logins:        map[string]*ceremony{},
		registrations: map[string]*ceremony{},
		fallbacks:     map[string]fallbackTicket{},
		wordHits:      map[string][]time.Time{},
		attempts:      map[string]attempt{},
		tmplAccount:   account,
		setupOpen:     opts.SetupToken != "" && len(opts.Store.Get().Admins) == 0,
		stop:          make(chan struct{}),
	}
	go m.janitor()
	return m, nil
}

const defaultMailBody = `验证码：{{.Code}}

有效期 {{.Minutes}} 分钟，请勿向任何人转发。
如果这不是您本人的操作，请忽略本邮件。

Your verification code is {{.Code}}. It expires in {{.Minutes}} minutes.
`

// Close stops the janitor.
func (m *Manager) Close() { m.once.Do(func() { close(m.stop) }) }

func (m *Manager) now() time.Time { return m.opts.Now() }

func (m *Manager) janitor() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
			m.sweep()
		}
	}
}

func (m *Manager) sweep() {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for tok, s := range m.sessions {
		if now.After(s.Expires) {
			delete(m.sessions, tok)
		}
	}
	for email, c := range m.codes {
		if now.After(c.expires) {
			delete(m.codes, email)
		}
	}
	for _, table := range []map[string][]time.Time{m.ipHits, m.wordHits} {
		for ip, hits := range table {
			if kept := trimHits(hits, now.Add(-rateWindow)); len(kept) == 0 {
				delete(table, ip)
			} else {
				table[ip] = kept
			}
		}
	}
	for id, c := range m.logins {
		if now.After(c.expires) {
			delete(m.logins, id)
		}
	}
	for tok, c := range m.registrations {
		if now.After(c.expires) {
			delete(m.registrations, tok)
		}
	}
	for t, f := range m.fallbacks {
		if now.After(f.until) {
			delete(m.fallbacks, t)
		}
	}
	for id, a := range m.attempts {
		if now.After(a.until) {
			delete(m.attempts, id)
		}
	}
}

// CookieName is the name of the session cookie, which the proxy must strip from
// upstream requests.
func (m *Manager) CookieName() string { return sessionCookie }

// Access is who may use a route, as the route itself enforces it.
type Access string

const (
	// AccessPublic routes serve anyone: signing in, setup (which checks its
	// own token), signing out and renewal.
	AccessPublic Access = "public"
	// AccessSession routes need a signed-in account.
	AccessSession Access = "session"
	// AccessAdmin routes need an administrator.
	AccessAdmin Access = "admin"
)

// RouteInfo is one endpoint and who may use it.
type RouteInfo struct {
	Pattern string
	Access  Access
}

type route struct {
	RouteInfo
	h http.HandlerFunc
	// any host, rather than only the gateway's own.
	anyHost bool
}

// routes is every identity endpoint. Each enforces its access itself; the
// table says what that is, so it can be checked (see RouteTable).
func (m *Manager) routes() []route {
	pub := func(p string, h http.HandlerFunc) route { return route{RouteInfo{p, AccessPublic}, h, false} }
	ses := func(p string, h func(http.ResponseWriter, *http.Request, *Session)) route {
		return route{RouteInfo{p, AccessSession}, m.requireSessionAPI(h), false}
	}
	adm := func(p string, h http.HandlerFunc) route {
		return route{RouteInfo{p, AccessAdmin}, m.requireAdminAPI(h), false}
	}
	return []route{
		pub("GET /setup", m.handleSetupPage),
		pub("POST /setup", m.handleSetup),
		pub("POST /setup/test", m.handleSetupTest),
		pub("GET /login", m.handleLoginPage),
		pub("POST /auth/code", m.handleRequestCode),
		pub("POST /auth/verify", m.handleVerify),
		pub("POST /auth/passkey/options", m.handlePasskeyOptions),
		pub("POST /auth/passkey/verify", m.handlePasskeyVerify),
		pub("POST /auth/fallback", m.handleFallback),
		pub("/logout", m.handleLogout),
		{RouteInfo{"GET /account", AccessSession}, m.handleAccountPage, false},
		ses("GET /account/api/passkeys", m.handleListPasskeys),
		ses("POST /account/api/code", m.handleChangeCode),
		ses("POST /account/api/passkeys/begin", m.handleRegisterBegin),
		ses("POST /account/api/passkeys/finish", m.handleRegisterFinish),
		ses("POST /account/api/passkeys/delete", m.handleDeletePasskey),
		ses("POST /account/api/passkeys/rename", m.handleRenamePasskey),
		{RouteInfo{"GET /admin", AccessAdmin}, m.handleAdminPage, false},
		adm("GET /admin/api/config", m.handleGetConfig),
		adm("POST /admin/api/config", m.handleSetConfig),
		adm("GET /admin/api/sessions", m.handleListSessions),
		adm("POST /admin/api/sessions/revoke", m.handleRevokeSession),
		adm("POST /admin/api/smtp/test", m.handleTestMail),
		// Renewal answers on every host the gateway serves, not just the
		// portal: a page open on a proxied site has to be able to keep the
		// sign-in alive too, and under the sub-domain codec that page is on a
		// host of its own. It extends only the session it is sent with.
		{RouteInfo{RenewPath, AccessPublic}, m.handleRenew, true},
	}
}

// RouteTable lists the identity endpoints and who may use each.
func (m *Manager) RouteTable() []RouteInfo {
	var out []RouteInfo
	for _, r := range m.routes() {
		out = append(out, r.RouteInfo)
	}
	return out
}

// Routes registers the identity endpoints. Everything else is expected to be
// wrapped in Require. Under the subdomain URL mode these paths belong to the
// gateway only on its own host; anywhere else they are handed to the fallback,
// so a proxied site keeps its own /login.
func (m *Manager) Routes(mux *http.ServeMux) {
	for _, r := range m.routes() {
		if r.anyHost {
			mux.HandleFunc(r.Pattern, r.h)
		} else {
			mux.HandleFunc(r.Pattern, m.gatewayOnly(r.h))
		}
	}
}

// RenewPath is where a page asks for its sign-in to be extended. It sits under
// the prefix the gateway reserves on every host it answers.
const RenewPath = "POST /_wv/session/renew"

// handleRenew pushes a live session's expiry out to a full lifetime and
// re-issues the cookie with it.
//
// Sliding the session server-side is not enough on its own: the cookie carries
// its own lifetime, and a browser that has been told the cookie expires in an
// hour discards it on the hour no matter what the gateway thinks. So the answer
// re-sets the cookie, and tells the page how long it has, which is what lets the
// page come back before that runs out.
func (m *Manager) handleRenew(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "跨站请求"})
		return
	}
	s, ok := m.SessionFor(r) // slides the expiry when it is running down
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "登录态已失效"})
		return
	}
	ttl := m.sessionTTL()
	now := m.now()
	m.mu.Lock()
	if live, found := m.sessions[s.token]; found {
		live.Expires = now.Add(ttl)
		s = live
	}
	m.mu.Unlock()

	http.SetCookie(w, m.cookie(s.token, ttl))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"expires_in": int(s.Expires.Sub(now).Seconds()),
	})
}

// Require rejects unauthenticated requests: browsers are sent to the sign-in
// page, everything else gets a 401.
func (m *Manager) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := m.SessionFor(r); ok {
			next.ServeHTTP(w, r)
			return
		}
		if m.NeedsSetup() && wantsHTML(r) {
			// Nobody can sign in yet; point the browser at the thing that fixes
			// that rather than at a login page that cannot work.
			http.Redirect(w, r, "/setup", http.StatusFound)
			return
		}
		if wantsHTML(r) {
			http.Redirect(w, r, m.loginURL(r), http.StatusFound)
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthenticated"})
	})
}

func wantsHTML(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if strings.EqualFold(r.Header.Get("X-Requested-With"), "XMLHttpRequest") {
		return false
	}
	if dest := r.Header.Get("Sec-Fetch-Dest"); dest != "" {
		return dest == "document" || dest == "iframe" || dest == "frame"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// SessionFor returns the session attached to a request, if any. Several cookies
// may carry the session name — a proxied origin is free to set one — so every
// candidate is tried.
func (m *Manager) SessionFor(r *http.Request) (*Session, bool) {
	now := m.now()
	for _, c := range r.Cookies() {
		if c.Name != sessionCookie || c.Value == "" {
			continue
		}
		m.mu.Lock()
		s, ok := m.sessions[c.Value]
		if ok && now.After(s.Expires) {
			delete(m.sessions, c.Value)
			ok = false
		}
		if ok {
			// Sliding expiry: an active browser is not logged out mid-session.
			ttl := m.sessionTTL()
			if remaining := s.Expires.Sub(now); remaining < ttl/2 {
				s.Expires = now.Add(ttl)
			}
			s.Admin = m.store.IsAdmin(s.Email)
			cp := *s
			m.mu.Unlock()
			return &cp, true
		}
		m.mu.Unlock()
	}
	return nil, false
}

// ---------------------------------------------------------------- sign-in ---

// loginPageData deliberately carries no configuration. The sign-in page names
// neither the product nor the default e-mail domain, so scanning it tells an
// outsider nothing about the organisation behind the gateway.
type loginPageData struct {
	Next string
	// Passkey says whether the page offers passkey sign-in. It reveals only
	// the URL mode, which the address bar already shows.
	Passkey bool
}

func (m *Manager) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if m.NeedsSetup() {
		// Nobody can sign in yet, so the login form would be a dead end.
		http.Redirect(w, r, "/setup", http.StatusFound)
		return
	}
	if _, ok := m.SessionFor(r); ok {
		http.Redirect(w, r, m.safeNext(r.URL.Query().Get("next")), http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	data := loginPageData{Next: m.safeNext(r.URL.Query().Get("next")), Passkey: m.passkeysAvailable()}
	if err := m.tmplLogin.Execute(w, data); err != nil {
		m.log.Printf("auth: rendering login page: %v", err)
	}
}

// loginURL builds the redirect that sends an unauthenticated browser to the
// sign-in page, remembering where it was headed.
func (m *Manager) loginURL(r *http.Request) string {
	origin := m.site().LoginOrigin
	if origin == "" {
		return "/login?next=" + url.QueryEscape(r.URL.RequestURI())
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	here := scheme + "://" + r.Host + r.URL.RequestURI()
	return origin + "/login?next=" + url.QueryEscape(here)
}

// safeNext keeps post-login redirects inside the gateway. Relative paths are
// always fine; an absolute URL is only honoured on the configured domain, which
// is what lets the subdomain URL mode send a user back to the proxied host they
// came from.
func (m *Manager) safeNext(next string) string {
	site := m.site()
	home := "/"
	if site.LoginOrigin != "" {
		home = site.LoginOrigin + "/"
	}
	if next == "" || strings.HasPrefix(next, "//") {
		return home
	}
	if strings.HasPrefix(next, "/") {
		if u, err := url.Parse(next); err == nil && u.Host == "" && u.Scheme == "" {
			return next
		}
		return home
	}
	if site.NextDomain == "" {
		return home
	}
	u, err := url.Parse(next)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return home
	}
	host := u.Hostname()
	if host == site.NextDomain || strings.HasSuffix(host, "."+site.NextDomain) {
		return next
	}
	return home
}

const (
	rateWindow = 15 * time.Minute
	rateBurst  = 30
)

func trimHits(hits []time.Time, cutoff time.Time) []time.Time {
	out := hits[:0]
	for _, h := range hits {
		if h.After(cutoff) {
			out = append(out, h)
		}
	}
	return out
}

// rateLimited records one hit for ip and reports whether it is over budget.
func (m *Manager) rateLimited(ip string) bool { return m.limited(m.ipHits, ip, rateBurst) }

func (m *Manager) limited(table map[string][]time.Time, ip string, burst int) bool {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	hits := trimHits(table[ip], now.Add(-rateWindow))
	if len(hits) >= burst {
		table[ip] = hits
		return true
	}
	table[ip] = append(hits, now)
	return false
}

// clientIP reports who the request is really from.
//
// Behind nginx every connection arrives from 127.0.0.1, which makes both the
// session list and the rate limiter useless. The forwarding headers are
// therefore honoured when the immediate peer is loopback — a local reverse
// proxy — or when the operator has said to trust them outright. A client that
// reaches the gateway directly cannot talk its way into a different address.
// ClientIP is the address the gateway holds a request's browser at, after the
// trust rules for a proxy in front have been applied.
func (m *Manager) ClientIP(r *http.Request) string { return m.clientIP(r) }

func (m *Manager) clientIP(r *http.Request) string {
	peer := peerIP(r)
	if !m.opts.TrustProxyHeaders && !isLoopbackAddr(peer) {
		return peer
	}
	if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
		return ip
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		// The left-most entry is the original client; the rest are proxies.
		if first, _, _ := strings.Cut(xff, ","); strings.TrimSpace(first) != "" {
			return strings.TrimSpace(first)
		}
	}
	return peer
}

func peerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func isLoopbackAddr(host string) bool {
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

type codeRequest struct {
	Email string `json:"email"`
}

type verifyRequest struct {
	Email string `json:"email"`
	Code  string `json:"code"`
	Next  string `json:"next"`
}

func (m *Manager) handleRequestCode(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "bad origin"})
		return
	}
	var req codeRequest
	if err := decodeBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}
	if m.rateLimited(m.clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "请求过于频繁，请稍后再试"})
		return
	}
	email, err := m.store.NormalizeEmail(req.Email)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	if m.store.Allowed(email) && m.codeWithheld(email, r) {
		// A passkey account signs in with its passkey. The answer is the same
		// as for an address that may not sign in at all, so it says nothing
		// about which kind this one is.
		m.log.Printf("auth: no code for %s from %s: the account signs in with a passkey", email, m.clientIP(r))
		writeJSON(w, http.StatusOK, m.codeAnswer(int(m.opts.ResendInterval.Seconds())))
		return
	}
	writeJSON(w, http.StatusOK, m.codeAnswer(m.offerCode(email, m.clientIP(r))))
}

// codeAnswer is the response to every request for a sign-in code, whether one
// was sent or not.
func (m *Manager) codeAnswer(resendAfter int) map[string]any {
	return map[string]any{
		"ok":           true,
		"resend_after": resendAfter,
		"expires_in":   int(m.opts.CodeTTL.Seconds()),
	}
}

// offerCode mails a sign-in code to an address that may sign in, unless one
// went out too recently, and says how long until another may be asked for.
// Whether the address may sign in is not observable from what it returns.
func (m *Manager) offerCode(email, ip string) (resendAfter int) {
	now := m.now()
	m.mu.Lock()
	if c, ok := m.codes[email]; ok && now.Sub(c.sentAt) < m.opts.ResendInterval {
		m.mu.Unlock()
		return int((m.opts.ResendInterval - now.Sub(c.sentAt)).Seconds())
	}
	m.mu.Unlock()

	if !m.store.Allowed(email) {
		m.log.Printf("auth: rejected sign-in attempt for %s from %s", email, ip)
		return int(m.opts.ResendInterval.Seconds())
	}
	code, err := newCode()
	if err != nil {
		m.log.Printf("auth: generating a code: %v", err)
		return int(m.opts.ResendInterval.Seconds())
	}
	m.mu.Lock()
	m.codes[email] = &codeState{
		hash:    hashCode(email, code),
		expires: now.Add(m.opts.CodeTTL),
		sentAt:  now,
	}
	m.mu.Unlock()
	// Delivery can be slow; doing it off the request also keeps the response
	// time from telling an attacker whether mail was actually sent.
	go m.deliver(email, code)
	return int(m.opts.ResendInterval.Seconds())
}

func (m *Manager) deliver(email, code string) {
	body, err := renderMailBody(m.opts.MailBody, email, code, int(m.opts.CodeTTL.Minutes()))
	if err != nil {
		m.log.Printf("auth: rendering mail body: %v", err)
		return
	}
	if err := m.opts.Mailer.Send(email, m.opts.MailSubject, body); err != nil {
		m.log.Printf("auth: sending code to %s: %v", email, err)
	}
}

func (m *Manager) handleVerify(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "bad origin"})
		return
	}
	var req verifyRequest
	if err := decodeBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}
	if m.rateLimited(m.clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "请求过于频繁，请稍后再试"})
		return
	}
	email, err := m.store.NormalizeEmail(req.Email)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	code := strings.TrimSpace(req.Code)
	// A code issued before the account had a passkey is no way around it.
	if m.codeWithheld(email, r) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "验证码不正确或已过期"})
		return
	}
	ticket, reopened := m.fallbackOpen(r, email)

	now := m.now()
	m.mu.Lock()
	c, ok := m.codes[email]
	switch {
	case !ok || now.After(c.expires):
		delete(m.codes, email)
		m.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "验证码不正确或已过期"})
		return
	case c.attempts >= m.opts.MaxAttempts:
		delete(m.codes, email)
		m.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "尝试次数过多，请重新获取验证码"})
		return
	}
	got := hashCode(email, code)
	if subtle.ConstantTimeCompare(c.hash[:], got[:]) != 1 {
		c.attempts++
		m.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "验证码不正确或已过期"})
		return
	}
	delete(m.codes, email)
	m.mu.Unlock()

	// The allowlist may have changed while the code was in flight.
	if !m.store.Allowed(email) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "该账号无权登录"})
		return
	}

	s, err := m.newSession(email, r)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "服务暂时不可用"})
		return
	}
	http.SetCookie(w, m.cookie(s.token, m.sessionTTL()))
	m.rememberAccount(w, r, email)
	if s.Admin {
		// The gateway has now been shown to work end to end, so the one-time
		// setup link can stop working.
		m.closeSetup()
	}
	how := ""
	if reopened && m.passkeys.has(email) {
		// The magic word opens e-mail sign-in once.
		m.closeFallback(w, ticket)
		how = " by e-mail code after the magic word"
	}
	m.log.Printf("auth: %s signed in%s from %s", email, how, m.clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": m.safeNext(req.Next), "admin": s.Admin})
}

func (m *Manager) newSession(email string, r *http.Request) (*Session, error) {
	token, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	id, err := randomToken(8)
	if err != nil {
		return nil, err
	}
	now := m.now()
	s := &Session{
		ID:        id,
		Email:     email,
		Admin:     m.store.IsAdmin(email),
		Created:   now,
		Expires:   now.Add(m.sessionTTL()),
		IP:        m.clientIP(r),
		UserAgent: truncate(r.UserAgent(), 200),
		token:     token,
	}
	m.mu.Lock()
	m.sessions[token] = s
	m.mu.Unlock()
	return s, nil
}

func (m *Manager) cookie(value string, ttl time.Duration) *http.Cookie {
	c := &http.Cookie{
		Name:     sessionCookie,
		Value:    value,
		Path:     "/",
		Domain:   m.site().CookieDomain,
		HttpOnly: true,
		Secure:   m.opts.Secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(ttl.Seconds()),
	}
	if ttl <= 0 {
		c.MaxAge = -1
	}
	return c
}

func (m *Manager) handleLogout(w http.ResponseWriter, r *http.Request) {
	for _, c := range r.Cookies() {
		if c.Name == sessionCookie {
			m.mu.Lock()
			delete(m.sessions, c.Value)
			delete(m.registrations, c.Value)
			m.mu.Unlock()
		}
	}
	http.SetCookie(w, m.cookie("", -1))
	http.Redirect(w, r, "/login", http.StatusFound)
}

// ------------------------------------------------------------------ admin ---

func (m *Manager) handleAdminPage(w http.ResponseWriter, r *http.Request) {
	s, ok := m.SessionFor(r)
	if !ok {
		http.Redirect(w, r, m.loginURL(r), http.StatusFound)
		return
	}
	if !s.Admin {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	data := map[string]any{
		"Email":      s.Email,
		"Notice":     m.opts.AdminNotice,
		"MailNotice": m.opts.MailNotice,
	}
	if err := m.tmplAdmin.Execute(w, data); err != nil {
		m.log.Printf("auth: rendering admin page: %v", err)
	}
}

func (m *Manager) requireAdminAPI(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := m.SessionFor(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthenticated"})
			return
		}
		if !s.Admin {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "forbidden"})
			return
		}
		if r.Method == http.MethodPost && !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "bad origin"})
			return
		}
		next(w, r)
	}
}

// adminConfig is the wire shape of /admin/api/config. It is deliberately not
// store.Config: the SMTP password goes in through this struct but never comes
// back out of it.
type adminConfig struct {
	SiteTitle     string        `json:"site_title"`
	DefaultDomain string        `json:"default_domain"`
	AllowedUsers  []string      `json:"allowed_users"`
	Admins        []string      `json:"admins"`
	Access        accessView    `json:"access"`
	Bookmarks     []groupView   `json:"bookmarks"`
	SMTP          adminSMTP     `json:"smtp"`
	Gateway       gatewayView   `json:"gateway"`
	TLS           adminTLS      `json:"tls"`
	SSO           ssoView       `json:"sso"`
	Headers       []headerView  `json:"headers"`
	RDP           []desktopView `json:"rdp"`
	RDPDirect     directView    `json:"rdp_direct"`
	Policy        policyView    `json:"policy"`
}

// adminTLS carries the gateway's certificate. The certificate itself is public
// and comes back out; the private key only ever goes in.
type adminTLS struct {
	Cert string `json:"cert"`
	// Key is write-only: empty means "keep the stored one".
	Key string `json:"key"`
	// Clear removes both halves.
	Clear bool `json:"clear"`
	// KeySet and Summary are read-only.
	KeySet  bool               `json:"key_set"`
	Summary *store.CertSummary `json:"summary,omitempty"`
}

type adminSMTP struct {
	Addr     string `json:"addr"`
	From     string `json:"from"`
	Username string `json:"username"`
	// TLSMode is one of store.TLSAuto, TLSRequire, TLSNone, TLSImplicit.
	TLSMode string `json:"tls_mode"`
	// AllowPlaintext permits AUTH on a connection with no encryption, which an
	// internal relay on port 25 may be the only way to use.
	AllowPlaintext bool   `json:"allow_plaintext_auth"`
	HELO           string `json:"helo"`
	Insecure       bool   `json:"insecure_skip_verify"`
	// Password is write-only. Empty means "keep the stored one", which is what
	// lets the page save the section without ever holding the secret.
	Password string `json:"password"`
	// ClearPassword removes the stored password.
	ClearPassword bool `json:"clear_password"`
	// PasswordSet is read-only: whether a password is stored at all.
	PasswordSet bool `json:"password_set"`
}

// viewOf builds the response shape, with the password reduced to a flag.
func viewOf(c store.Config) adminConfig {
	return adminConfig{
		SiteTitle:     c.SiteTitle,
		DefaultDomain: c.DefaultDomain,
		AllowedUsers:  c.AllowedUsers,
		Admins:        c.Admins,
		Access:        accessView{Mode: c.Access.Mode, Sites: c.Access.Sites},
		Bookmarks:     groupsView(c.Bookmarks),
		Gateway: gatewayView{URLMode: c.Gateway.URLMode, BaseDomain: c.Gateway.BaseDomain, Host: c.Gateway.Host,
			PublicPort: c.Gateway.PublicPort, PublicScheme: c.Gateway.PublicScheme},
		TLS:     tlsView(c.TLS),
		SSO:     ssoView{Mode: c.SSO.Mode, Hosts: c.SSO.Hosts},
		Headers: headersView(c.Headers),
		RDP:     desktopsView(c.RDP),
		RDPDirect: directView{Off: c.RDPDirect.Off, Security: c.RDPDirect.Security, IgnoreCert: c.RDPDirect.IgnoreCert,
			Clipboard: c.RDPDirect.Clipboard, Layout: c.RDPDirect.Layout},
		Policy: policyView{SessionMinutes: c.Policy.SessionMinutes, ForwardFor: c.Policy.ForwardFor},
		SMTP: adminSMTP{
			Addr:           c.SMTP.Addr,
			From:           c.SMTP.From,
			Username:       c.SMTP.Username,
			TLSMode:        c.SMTP.Mode(),
			AllowPlaintext: c.SMTP.AllowPlaintextAuth,
			HELO:           c.SMTP.HELO,
			Insecure:       c.SMTP.InsecureSkipVerify,
			PasswordSet:    c.SMTP.Password != "",
		},
	}
}

// merge folds a submitted configuration onto the stored one, carrying the
// existing SMTP password over unless the request replaces or clears it.
func merge(in adminConfig, current store.Config) store.Config {
	out := store.Config{
		SiteTitle:     in.SiteTitle,
		DefaultDomain: in.DefaultDomain,
		AllowedUsers:  in.AllowedUsers,
		Admins:        in.Admins,
		Access:        store.Access{Mode: in.Access.Mode, Sites: in.Access.Sites},
		Bookmarks:     groupsIn(in.Bookmarks),
		Gateway: store.Gateway{URLMode: in.Gateway.URLMode, BaseDomain: in.Gateway.BaseDomain, Host: in.Gateway.Host,
			PublicPort: in.Gateway.PublicPort, PublicScheme: in.Gateway.PublicScheme},
		TLS:     mergeTLS(in.TLS, current.TLS),
		SSO:     store.SSO{Mode: in.SSO.Mode, Hosts: in.SSO.Hosts},
		Headers: headersIn(in.Headers),
		RDP:     desktopsIn(in.RDP),
		RDPDirect: store.RDPDirect{Off: in.RDPDirect.Off, Security: in.RDPDirect.Security, IgnoreCert: in.RDPDirect.IgnoreCert,
			Clipboard: in.RDPDirect.Clipboard, Layout: in.RDPDirect.Layout},
		Policy: store.Policy{SessionMinutes: in.Policy.SessionMinutes, ForwardFor: in.Policy.ForwardFor},
		SMTP: store.SMTP{
			Addr:               in.SMTP.Addr,
			From:               in.SMTP.From,
			Username:           in.SMTP.Username,
			TLSMode:            in.SMTP.TLSMode,
			AllowPlaintextAuth: in.SMTP.AllowPlaintext,
			HELO:               in.SMTP.HELO,
			InsecureSkipVerify: in.SMTP.Insecure,
			Password:           in.SMTP.Password,
		},
	}
	switch {
	case in.SMTP.ClearPassword:
		out.SMTP.Password = ""
	case in.SMTP.Password == "":
		out.SMTP.Password = current.SMTP.Password
	}
	return out
}

// tlsView shows what is configured without handing the key back.
func tlsView(t store.TLS) adminTLS {
	out := adminTLS{Cert: t.Cert, KeySet: t.Key != ""}
	if t.Configured() {
		if summary, err := t.Summary(); err == nil {
			out.Summary = &summary
		}
	}
	return out
}

// mergeTLS folds a submitted certificate onto the stored one, carrying the key
// over unless the request replaces or clears it.
func mergeTLS(in adminTLS, current store.TLS) store.TLS {
	if in.Clear {
		return store.TLS{}
	}
	out := store.TLS{Cert: in.Cert, Key: in.Key}
	if in.Key == "" {
		out.Key = current.Key
	}
	return out
}

func (m *Manager) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": viewOf(m.store.Get()), "rdp_layouts": store.RDPLayouts})
}

func (m *Manager) handleSetConfig(w http.ResponseWriter, r *http.Request) {
	var in adminConfig
	if err := decodeBody(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}
	s, _ := m.SessionFor(r)
	if s != nil && !store.MatchAny(store.CleanPatterns(in.Admins), s.Email) {
		// Locking yourself out of the admin page is not a recoverable mistake
		// through this UI.
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "管理员列表必须仍然包含你自己（" + s.Email + "）"})
		return
	}
	if err := m.store.Set(merge(in, m.store.Get())); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	m.log.Printf("auth: configuration updated by %s", s.Email)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": viewOf(m.store.Get())})
}

// handleTestMail sends a message through whatever path a verification code
// would take. The recipient is always the signed-in administrator: a form that
// mails an arbitrary address would turn the console into a relay.
func (m *Manager) handleTestMail(w http.ResponseWriter, r *http.Request) {
	s, _ := m.SessionFor(r)
	if s == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthenticated"})
		return
	}
	if m.rateLimited(m.clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "请求过于频繁，请稍后再试"})
		return
	}
	body := "这是一封测试邮件，说明网关的邮件发送配置可用。\n\nThis is a test message from your gateway."
	if err := m.opts.Mailer.Send(s.Email, m.opts.MailSubject, body); err != nil {
		m.log.Printf("auth: test mail to %s failed: %v", s.Email, err)
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "发送失败：" + err.Error()})
		return
	}
	m.log.Printf("auth: test mail sent to %s", s.Email)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sent_to": s.Email})
}

// sessionView is a session as the console lists it.
type sessionView struct {
	ID      string    `json:"id"`
	Email   string    `json:"email"`
	Admin   bool      `json:"admin"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	IP      string    `json:"ip"`
}

// Paging of the session list.
const (
	defaultSessionPage = 50
	maxSessionPage     = 200
	maxSessionOffset   = 100000
)

// pageArgs reads limit and offset, refusing anything malformed, negative or
// out of bounds rather than guessing.
func pageArgs(r *http.Request, def, max, maxOffset int) (limit, offset int, err error) {
	limit, offset = def, 0
	q := r.URL.Query()
	if v, ok := q["limit"]; ok {
		if len(v) != 1 {
			return 0, 0, errors.New("limit")
		}
		n, err := strconv.Atoi(v[0])
		if err != nil || n < 1 || n > max {
			return 0, 0, errors.New("limit")
		}
		limit = n
	}
	if v, ok := q["offset"]; ok {
		if len(v) != 1 {
			return 0, 0, errors.New("offset")
		}
		n, err := strconv.Atoi(v[0])
		if err != nil || n < 0 || n > maxOffset {
			return 0, 0, errors.New("offset")
		}
		offset = n
	}
	return limit, offset, nil
}

func (m *Manager) handleListSessions(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := pageArgs(r, defaultSessionPage, maxSessionPage, maxSessionOffset)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "分页参数不合法"})
		return
	}
	now := m.now()
	m.mu.Lock()
	all := make([]sessionView, 0, len(m.sessions))
	for _, s := range m.sessions {
		if now.After(s.Expires) {
			continue
		}
		all = append(all, sessionView{ID: s.ID, Email: s.Email, Admin: s.Admin, Created: s.Created, Expires: s.Expires, IP: s.IP})
	}
	m.mu.Unlock()
	sort.Slice(all, func(i, j int) bool {
		if !all[i].Created.Equal(all[j].Created) {
			return all[i].Created.After(all[j].Created)
		}
		return all[i].ID < all[j].ID
	})
	page := []sessionView{}
	if offset < len(all) {
		page = all[offset:min(offset+limit, len(all))]
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sessions": page, "total": len(all), "limit": limit, "offset": offset})
}

func (m *Manager) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeBody(r, &req); err != nil || req.ID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}
	m.mu.Lock()
	for tok, s := range m.sessions {
		if s.ID == req.ID {
			delete(m.sessions, tok)
			delete(m.registrations, tok)
		}
	}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ----------------------------------------------------------------- helpers ---

func newCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func hashCode(email, code string) [32]byte {
	return sha256.Sum256([]byte(email + ":" + code))
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	if n <= 8 {
		return hex.EncodeToString(b), nil
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// sameOrigin is a lightweight CSRF check: a cross-site form post carries an
// Origin that does not match the gateway's own host.
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		// No Origin on a same-origin fetch from older browsers; SameSite=Lax
		// already blocks cross-site cookie replay for these.
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func decodeBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
