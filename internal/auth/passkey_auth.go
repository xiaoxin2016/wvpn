package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// An account with a passkey signs in with the passkey and nothing else. The
// e-mail code, which is all an account without one has, is withheld from it:
// otherwise whoever reads the mailbox could sign in regardless, and the passkey
// would add a way in rather than replace the weaker one.
//
// When a passkey cannot be used — a lost phone, a new computer — the page says
// only that the sign-in failed. Typed on that page, with nothing on screen to
// type into, the operator's magic word reopens e-mail sign-in for that browser
// for a few minutes: the moment the last letter is typed, a code goes to the
// account this browser last signed in to, and the page asks for it. It does not
// sign anyone in: the code still has to arrive at the account's mailbox. It
// only lifts the passkey-only rule, for someone who knows a word the operator
// handed out.
//
// Passkeys exist only under the sub-domain URL mode. Under the path modes every
// proxied page shares the sign-in page's origin, so any site behind the gateway
// could ask the browser for a signature in the gateway's name and pass it on;
// with a portal host of its own, no proxied page can.

const (
	// ceremonyTTL bounds how long a passkey prompt may take.
	ceremonyTTL = 5 * time.Minute
	// fallbackTTL is how long the magic word keeps e-mail sign-in open.
	fallbackTTL = 10 * time.Minute
	// maxPending caps unfinished ceremonies, which anyone can start.
	maxPending = 5000

	fallbackCookie = "wvfb"
	// accountCookie remembers, by its passkey user handle, which account this
	// browser signs in to, so the magic word knows where to send the code.
	accountCookie    = "wvpk"
	accountCookieTTL = 400 * 24 * time.Hour
	// wordBurst bounds what the failure page may send per IP in a rate
	// window. It sends one request per key pressed, so the budget is in keys,
	// not attempts; each request still tests a single candidate.
	wordBurst = 200
	// maxTyped bounds how much of what was typed the page sends.
	maxTyped = 256
	// passkeyDenied is all a failed passkey sign-in is told, whatever failed.
	passkeyDenied = "登录失败：您没有权限登录，请检查确认 Passkey 状态。"
)

var errPasskeyUnavailable = errors.New("Passkey 仅在子域名模式下可用：登录页需要一个不与任何被代理站点共用的源")

type ceremony struct {
	session webauthn.SessionData
	expires time.Time
	email   string
}

// passkeysAvailable reports whether the sign-in page has an origin of its own.
func (m *Manager) passkeysAvailable() bool { return m.site().GatewayHost != "" }

// requestScheme is what the browser used to reach this request, which a proxy
// in front of the gateway tells it, or the console states outright.
func (m *Manager) requestScheme(r *http.Request) string {
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") ||
		(m.opts.PublicHTTPS != nil && m.opts.PublicHTTPS()) {
		return "https"
	}
	return "http"
}

// relyingParty describes the gateway to WebAuthn for one request. The relying
// party is the portal host itself, not the wildcard domain: a passkey scoped to
// the domain could be asked for by every proxied sub-domain. The origin is the
// portal's own — gatewayOnly has already made sure this request is addressed
// to it.
func (m *Manager) relyingParty(r *http.Request) (*webauthn.WebAuthn, error) {
	host := m.site().GatewayHost
	if host == "" {
		return nil, errPasskeyUnavailable
	}
	return webauthn.New(&webauthn.Config{
		RPID:          host,
		RPDisplayName: host,
		RPOrigins:     []string{m.requestScheme(r) + "://" + strings.ToLower(r.Host)},
	})
}

// ---------------------------------------------------------------- sign-in ---

type passkeyOptionsRequest struct {
	// Email is the address entered on the sign-in form, which a browser that
	// has not signed in here before must give. A browser that has may leave
	// it out.
	Email string `json:"email"`
}

func (m *Manager) handlePasskeyOptions(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "bad origin"})
		return
	}
	var req passkeyOptionsRequest
	if err := decodeBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}
	email := ""
	if strings.TrimSpace(req.Email) != "" {
		e, err := m.store.NormalizeEmail(req.Email)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		email = e
	}
	if m.rateLimited(m.clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "请求过于频繁，请稍后再试"})
		return
	}
	rp, err := m.relyingParty(r)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	// The prompt names no account even when an address was entered: the
	// authenticator offers the passkeys it holds for this site, and the gateway
	// never answers whether an address has one. The address is kept with the
	// ceremony, for the passkey to match and for the magic word.
	assertion, session, err := rp.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		m.log.Printf("auth: starting a passkey sign-in: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "服务暂时不可用"})
		return
	}
	id, err := randomToken(16)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "服务暂时不可用"})
		return
	}
	now := m.now()
	m.mu.Lock()
	if len(m.logins) >= maxPending || len(m.attempts) >= maxPending {
		m.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "服务繁忙，请稍后再试"})
		return
	}
	m.logins[id] = &ceremony{session: *session, expires: now.Add(ceremonyTTL), email: email}
	if email != "" {
		// Should the passkey fail, the magic word typed on the failure page
		// sends this address its code. The prompt may fail in the browser
		// without the gateway ever hearing of it, so this is kept from now.
		m.attempts[id] = attempt{email: email, until: now.Add(ceremonyTTL + fallbackTTL)}
	}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "options": assertion})
}

type passkeyVerifyRequest struct {
	ID         string          `json:"id"`
	Credential json.RawMessage `json:"credential"`
	Next       string          `json:"next"`
}

func (m *Manager) handlePasskeyVerify(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "bad origin"})
		return
	}
	var req passkeyVerifyRequest
	if err := decodeBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}
	ip := m.clientIP(r)
	if m.rateLimited(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "请求过于频繁，请稍后再试"})
		return
	}
	// Whatever went wrong, the page learns only that it did; the log says why.
	// If the authenticator named an account, this browser remembers it, so
	// the magic word can send that account its code.
	tried := ""
	deny := func(why string) {
		if tried != "" {
			m.rememberAccount(w, r, tried)
		}
		m.log.Printf("auth: passkey sign-in refused from %s: %s", ip, why)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": passkeyDenied})
	}

	now := m.now()
	m.mu.Lock()
	c, ok := m.logins[req.ID]
	delete(m.logins, req.ID) // one attempt per challenge
	m.mu.Unlock()
	if !ok || now.After(c.expires) {
		deny("no pending sign-in for this challenge")
		return
	}
	rp, err := m.relyingParty(r)
	if err != nil {
		deny(err.Error())
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		deny("unreadable response: " + protocolDetail(err))
		return
	}
	if u, ok := m.passkeys.byHandle(parsed.Response.UserHandle); ok {
		tried = u.email
	}
	user, cred, err := rp.ValidatePasskeyLogin(func(_, handle []byte) (webauthn.User, error) {
		u, ok := m.passkeys.byHandle(handle)
		if !ok {
			return nil, errUnknownPasskey
		}
		return u, nil
	}, c.session, parsed)
	if err != nil {
		deny(protocolDetail(err))
		return
	}
	email := user.(*passkeyUser).email
	if c.email != "" && c.email != email {
		// The address entered is who is signing in; another account's passkey
		// on the same device is not.
		deny(email + ": passkey offered for the address " + c.email)
		return
	}
	if cred.Authenticator.CloneWarning {
		// The authenticator's signature counter went backwards: two copies of
		// one key may exist. The spec leaves the response to the relying party;
		// for a gateway the answer is no.
		deny(email + ": signature counter went backwards, the authenticator may have been cloned")
		return
	}
	// The allowlist decides who may sign in at all, however they prove it.
	if !m.store.Allowed(email) {
		deny(email + ": not on the allowlist")
		return
	}
	note, err := m.passkeys.used(email, *cred, now)
	if err != nil {
		m.log.Printf("auth: recording passkey use for %s: %v", email, err)
	}

	s, err := m.newSession(email, r)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "服务暂时不可用"})
		return
	}
	http.SetCookie(w, m.cookie(s.token, m.sessionTTL()))
	m.rememberAccount(w, r, email)
	m.mu.Lock()
	delete(m.attempts, req.ID)
	m.mu.Unlock()
	if s.Admin {
		m.closeSetup()
	}
	m.log.Printf("auth: %s signed in with passkey %q from %s", email, note, ip)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": m.safeNext(req.Next), "admin": s.Admin})
}

// protocolDetail gets the useful part out of a WebAuthn error for the log.
func protocolDetail(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) {
		if pe.DevInfo != "" && pe.DevInfo != "<nil>" {
			return pe.Details + ": " + pe.DevInfo
		}
		return pe.Details
	}
	return err.Error()
}

// ---------------------------------------------------- e-mail fallback -------

// magicWord reads the operator's word fresh each time, so replacing the file
// takes effect at once. An absent or empty file means there is no way back to
// e-mail sign-in for an account with a passkey.
func (m *Manager) magicWord() (string, bool) {
	if m.opts.MagicFile == "" {
		return "", false
	}
	data, err := os.ReadFile(m.opts.MagicFile)
	if err != nil {
		return "", false
	}
	word := strings.TrimSpace(string(data))
	return word, word != ""
}

// attempt is the address a passkey sign-in was started for, kept so that the
// magic word on its failure page knows where to send the code.
type attempt struct {
	email string
	until time.Time
}

// fallbackTicket is a browser that typed the magic word. When the browser was
// known to sign in to an account, the ticket opens e-mail sign-in for that
// account alone.
type fallbackTicket struct {
	until time.Time
	email string
}

// rememberAccount tells this browser which passkey account it signs in to.
// The cookie holds the account's passkey user handle — random, not the
// address — and only the sign-in endpoints ever see it.
func (m *Manager) rememberAccount(w http.ResponseWriter, r *http.Request, email string) {
	handle, ok := m.passkeys.handleOf(email)
	if !ok {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     accountCookie,
		Value:    base64.RawURLEncoding.EncodeToString(handle),
		Path:     "/auth/",
		HttpOnly: true,
		Secure:   m.opts.Secure || m.requestScheme(r) == "https",
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(accountCookieTTL.Seconds()),
	})
}

// rememberedAccount is the passkey account this browser signs in to, if any.
func (m *Manager) rememberedAccount(r *http.Request) (string, bool) {
	c, err := r.Cookie(accountCookie)
	if err != nil || c.Value == "" {
		return "", false
	}
	handle, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return "", false
	}
	u, ok := m.passkeys.byHandle(handle)
	if !ok {
		return "", false
	}
	return u.email, true
}

type fallbackRequest struct {
	// Typed is what has been typed on the failure page so far. The page sends
	// it after every key, so the word takes effect the moment it is complete.
	Typed string `json:"typed"`
	// Attempt is the passkey sign-in that failed, by ceremony id.
	Attempt string `json:"attempt"`
}

// endsWith reports, in time that depends only on the lengths, whether typed
// ends with word.
func endsWith(typed, word string) bool {
	if len(typed) < len(word) {
		return false
	}
	a, b := sha256.Sum256([]byte(typed[len(typed)-len(word):])), sha256.Sum256([]byte(word))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// handleFallback watches for the magic word. The failure page sends what has
// been typed after every key and shows nothing either way. Once it ends with
// the word, a code goes at once to the address the failed passkey sign-in was
// started for, or, when none was entered, to the account this browser is known
// to sign in to; e-mail sign-in opens for that account alone, and the page
// moves straight to asking for the code. With neither, the word does nothing.
func (m *Manager) handleFallback(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false})
		return
	}
	var req fallbackRequest
	if err := decodeBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false})
		return
	}
	ip := m.clientIP(r)
	if m.limited(m.wordHits, ip, wordBurst) {
		m.log.Printf("auth: magic word guesses from %s are over the limit", ip)
		writeJSON(w, http.StatusOK, map[string]any{"ok": false})
		return
	}
	typed := req.Typed
	if len(typed) > maxTyped {
		typed = typed[len(typed)-maxTyped:]
	}
	word, ok := m.magicWord()
	if !ok || !endsWith(typed, word) {
		// Not logged: this is every key anyone presses on the failure page.
		writeJSON(w, http.StatusOK, map[string]any{"ok": false})
		return
	}
	// Whose code: the address the passkey was tried for, which says who this
	// is more plainly than a browser someone else may have signed in on; else
	// the account this browser signs in to.
	now := m.now()
	email, entered := "", false
	m.mu.Lock()
	if a, ok := m.attempts[req.Attempt]; ok && req.Attempt != "" && now.Before(a.until) {
		email, entered = a.email, true
	}
	m.mu.Unlock()
	if !entered {
		var known bool
		if email, known = m.rememberedAccount(r); !known {
			// No address, on a browser that has not signed in with a passkey:
			// nobody to send a code to. The page stays as it is.
			m.log.Printf("auth: magic word typed from %s, but with no address to send a code to", ip)
			writeJSON(w, http.StatusOK, map[string]any{"ok": false})
			return
		}
	}
	ticket, err := randomToken(32)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false})
		return
	}
	m.mu.Lock()
	delete(m.attempts, req.Attempt) // one code per failed attempt
	if prev, err := r.Cookie(fallbackCookie); err == nil {
		delete(m.fallbacks, prev.Value) // the new ticket replaces it
	}
	m.fallbacks[ticket] = fallbackTicket{until: now.Add(fallbackTTL), email: email}
	m.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     fallbackCookie,
		Value:    ticket,
		Path:     "/auth/",
		HttpOnly: true,
		Secure:   m.opts.Secure || m.requestScheme(r) == "https",
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(fallbackTTL.Seconds()),
	})
	m.log.Printf("auth: e-mail sign-in opened with the magic word for %s from %s", email, ip)
	// Whether a code actually went out is no more observable here than from
	// /auth/code: an address that may not sign in gets the same answer.
	out := m.codeAnswer(m.offerCode(email, ip))
	out["sent"] = true
	if !entered {
		// The page knows the address it was given; the remembered one it is
		// told, so that it can show where the code went.
		out["email"] = email
	}
	writeJSON(w, http.StatusOK, out)
}

// fallbackOpen reports whether this browser has opened e-mail sign-in with the
// magic word, for email, and returns the ticket that did it.
func (m *Manager) fallbackOpen(r *http.Request, email string) (string, bool) {
	c, err := r.Cookie(fallbackCookie)
	if err != nil || c.Value == "" {
		return "", false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.fallbacks[c.Value]
	if !ok || m.now().After(f.until) {
		delete(m.fallbacks, c.Value)
		return "", false
	}
	if f.email != "" && f.email != email {
		return "", false
	}
	return c.Value, true
}

// closeFallback spends a ticket once it has been used to sign in.
func (m *Manager) closeFallback(w http.ResponseWriter, ticket string) {
	m.mu.Lock()
	delete(m.fallbacks, ticket)
	m.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: fallbackCookie, Value: "", Path: "/auth/", MaxAge: -1, HttpOnly: true})
}

// codeWithheld reports whether an e-mail code must not be issued to or
// accepted from this address: it has a passkey, and this browser has not
// reopened e-mail sign-in.
func (m *Manager) codeWithheld(email string, r *http.Request) bool {
	if !m.passkeys.has(email) {
		return false
	}
	_, open := m.fallbackOpen(r, email)
	return !open
}

// ----------------------------------------------------------- account page ---

func (m *Manager) handleAccountPage(w http.ResponseWriter, r *http.Request) {
	s, ok := m.SessionFor(r)
	if !ok {
		http.Redirect(w, r, m.loginURL(r), http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	data := map[string]any{"Email": s.Email, "Admin": s.Admin}
	if err := m.tmplAccount.Execute(w, data); err != nil {
		m.log.Printf("auth: rendering account page: %v", err)
	}
}

// requireSessionAPI admits a signed-in browser, from the gateway's own pages.
func (m *Manager) requireSessionAPI(next func(http.ResponseWriter, *http.Request, *Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := m.SessionFor(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthenticated"})
			return
		}
		if r.Method == http.MethodPost && !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "bad origin"})
			return
		}
		next(w, r, s)
	}
}

func (m *Manager) passkeyState(s *Session) map[string]any {
	out := map[string]any{
		"ok":        true,
		"available": m.passkeysAvailable(),
		"passkeys":  m.passkeys.list(s.Email),
	}
	if !m.passkeysAvailable() {
		out["reason"] = errPasskeyUnavailable.Error()
	}
	return out
}

func (m *Manager) handleListPasskeys(w http.ResponseWriter, r *http.Request, s *Session) {
	writeJSON(w, http.StatusOK, m.passkeyState(s))
}

// ---------------------------------------------- changing passkeys -----------
//
// Every addition and every removal is confirmed by an e-mail code of its own.
// The code is bound, when it is sent, to the one change it confirms — adding a
// passkey, or removing that particular one — and the mail names that change. It
// is spent by the change, so a confirmed session holds no lasting permission:
// the next change needs the next code.

// changeKey keeps codes for changing passkeys apart from sign-in codes: one
// cannot stand in for the other.
func changeKey(email string) string { return "passkey:" + email }

const (
	actionAdd    = "add"
	actionDelete = "delete:"
)

const changeMailSubject = "Passkey 变更验证码 / Passkey change verification code"

func changeMailBody(email, what, code string, minutes int) string {
	return fmt.Sprintf(`你正在为账号 %[1]s %[2]s。

验证码：%[3]s

这个验证码只能用于这一次操作，有效期 %[4]d 分钟，请勿向任何人转发。
如果这不是你本人的操作，说明有人正在使用你的账号，请立即联系管理员。

Someone signed in as %[1]s asked to change its passkeys (%[2]s).
The verification code is %[3]s. It confirms this one change and expires in %[4]d minutes.
If this was not you, contact your administrator now.
`, email, what, code, minutes)
}

type changeCodeRequest struct {
	Action string `json:"action"`
	ID     string `json:"id"`
	Note   string `json:"note"`
}

func (m *Manager) handleChangeCode(w http.ResponseWriter, r *http.Request, s *Session) {
	var req changeCodeRequest
	if err := decodeBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}
	if !m.passkeysAvailable() {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": errPasskeyUnavailable.Error()})
		return
	}
	if m.rateLimited(m.clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "请求过于频繁，请稍后再试"})
		return
	}

	var action, what string
	switch req.Action {
	case "add":
		note, err := cleanNote(req.Note)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		action, what = actionAdd, "新增 Passkey"
		if note != "" {
			what += "「" + note + "」"
		}
	case "delete":
		found := false
		for _, p := range m.passkeys.list(s.Email) {
			if p.ID == req.ID {
				found = true
				what = "删除 Passkey"
				if p.Note != "" {
					what += "「" + p.Note + "」"
				}
			}
		}
		if !found {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": errUnknownPasskey.Error()})
			return
		}
		action = actionDelete + req.ID
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}

	key := changeKey(s.Email)
	now := m.now()
	m.mu.Lock()
	// The same change asked for again within the resend interval gets the code
	// already on its way; asking for a different change replaces it.
	if c, ok := m.codes[key]; ok && c.action == action && now.Sub(c.sentAt) < m.opts.ResendInterval {
		wait := int((m.opts.ResendInterval - now.Sub(c.sentAt)).Seconds())
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "resend_after": wait})
		return
	}
	m.mu.Unlock()
	code, err := newCode()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "服务暂时不可用"})
		return
	}
	m.mu.Lock()
	m.codes[key] = &codeState{hash: hashCode(key, code), expires: now.Add(m.opts.CodeTTL), sentAt: now, action: action}
	m.mu.Unlock()
	body := changeMailBody(s.Email, what, code, int(m.opts.CodeTTL.Minutes()))
	go func() {
		if err := m.opts.Mailer.Send(s.Email, changeMailSubject, body); err != nil {
			m.log.Printf("auth: sending passkey change code to %s: %v", s.Email, err)
		}
	}()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"resend_after": int(m.opts.ResendInterval.Seconds()),
	})
}

// spendChangeCode checks a code against the change it was sent for and, if it
// matches, spends it. It writes the refusal itself and reports whether the
// change may go ahead.
func (m *Manager) spendChangeCode(w http.ResponseWriter, s *Session, action, code string) bool {
	key := changeKey(s.Email)
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.codes[key]
	switch {
	case !ok || now.After(c.expires):
		delete(m.codes, key)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "验证码不正确或已过期，请重新获取"})
		return false
	case c.action != action:
		// A code for another change confirms nothing here.
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "这个验证码不是为本次操作发送的，请重新获取"})
		return false
	case c.attempts >= m.opts.MaxAttempts:
		delete(m.codes, key)
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "尝试次数过多，请重新获取验证码"})
		return false
	}
	got := hashCode(key, strings.TrimSpace(code))
	if subtle.ConstantTimeCompare(c.hash[:], got[:]) != 1 {
		c.attempts++
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "验证码不正确或已过期，请重新获取"})
		return false
	}
	delete(m.codes, key)
	return true
}

type registerBeginRequest struct {
	Code string `json:"code"`
}

// handleRegisterBegin spends the code for adding a passkey and starts the
// ceremony. The ceremony is the only thing the code buys: it is one-shot, and
// abandoning it — closing the prompt — means asking for a new code.
func (m *Manager) handleRegisterBegin(w http.ResponseWriter, r *http.Request, s *Session) {
	var req registerBeginRequest
	if err := decodeBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}
	rp, err := m.relyingParty(r)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if m.rateLimited(m.clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "请求过于频繁，请稍后再试"})
		return
	}
	user, err := m.passkeys.user(s.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "服务暂时不可用"})
		return
	}
	if len(user.creds) >= maxPasskeysPerUser {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": errTooManyPasskeys.Error()})
		return
	}
	if !m.spendChangeCode(w, s, actionAdd, req.Code) {
		return
	}
	creation, session, err := rp.BeginRegistration(user,
		// Discoverable, so that signing in never needs the address typed.
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		}),
		// The same authenticator twice is one passkey, not two.
		webauthn.WithExclusions(user.exclusions()),
	)
	if err != nil {
		m.log.Printf("auth: starting passkey registration for %s: %v", s.Email, err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "服务暂时不可用"})
		return
	}
	m.mu.Lock()
	m.registrations[s.token] = &ceremony{session: *session, expires: m.now().Add(ceremonyTTL), email: s.Email}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "options": creation})
}

type registerFinishRequest struct {
	Credential json.RawMessage `json:"credential"`
	Note       string          `json:"note"`
}

func (m *Manager) handleRegisterFinish(w http.ResponseWriter, r *http.Request, s *Session) {
	var req registerFinishRequest
	if err := decodeBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}
	now := m.now()
	m.mu.Lock()
	c, ok := m.registrations[s.token]
	delete(m.registrations, s.token) // one finish per confirmed code
	m.mu.Unlock()
	if !ok || now.After(c.expires) || c.email != s.Email {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "添加已超时或未经验证，请重新获取验证码"})
		return
	}
	note, err := cleanNote(req.Note)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	rp, err := m.relyingParty(r)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
	if err != nil {
		m.log.Printf("auth: passkey registration for %s: %s", s.Email, protocolDetail(err))
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "无法识别该 Passkey"})
		return
	}
	user, err := m.passkeys.user(s.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "服务暂时不可用"})
		return
	}
	cred, err := rp.CreateCredential(user, c.session, parsed)
	if err != nil {
		m.log.Printf("auth: passkey registration for %s refused: %s", s.Email, protocolDetail(err))
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Passkey 校验未通过"})
		return
	}
	if err := m.passkeys.add(s.Email, *cred, note, now); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	m.rememberAccount(w, r, s.Email)
	m.log.Printf("auth: %s added passkey %q from %s", s.Email, note, m.clientIP(r))
	writeJSON(w, http.StatusOK, m.passkeyState(s))
}

type passkeyIDRequest struct {
	ID   string `json:"id"`
	Note string `json:"note"`
	Code string `json:"code"`
}

// handleDeletePasskey spends the code sent for removing this passkey, and
// removes it, in one step.
func (m *Manager) handleDeletePasskey(w http.ResponseWriter, r *http.Request, s *Session) {
	var req passkeyIDRequest
	if err := decodeBody(r, &req); err != nil || req.ID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}
	if !m.passkeysAvailable() {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": errPasskeyUnavailable.Error()})
		return
	}
	if m.rateLimited(m.clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "请求过于频繁，请稍后再试"})
		return
	}
	if !m.spendChangeCode(w, s, actionDelete+req.ID, req.Code) {
		return
	}
	if err := m.passkeys.remove(s.Email, req.ID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	m.log.Printf("auth: %s removed a passkey from %s", s.Email, m.clientIP(r))
	writeJSON(w, http.StatusOK, m.passkeyState(s))
}

// handleRenamePasskey changes only a label, which grants nothing, so it needs
// no e-mail code.
func (m *Manager) handleRenamePasskey(w http.ResponseWriter, r *http.Request, s *Session) {
	var req passkeyIDRequest
	if err := decodeBody(r, &req); err != nil || req.ID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}
	note, err := cleanNote(req.Note)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if err := m.passkeys.rename(s.Email, req.ID, note); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, m.passkeyState(s))
}
