package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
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
// for a few minutes. It does not sign anyone in: the code still has to arrive
// at the account's mailbox. It only lifts the passkey-only rule, for someone
// who knows a word the operator handed out.
//
// Passkeys exist only under the sub-domain URL mode. Under the path modes every
// proxied page shares the sign-in page's origin, so any site behind the gateway
// could ask the browser for a signature in the gateway's name and pass it on;
// with a portal host of its own, no proxied page can.

const (
	// ceremonyTTL bounds how long a passkey prompt may take.
	ceremonyTTL = 5 * time.Minute
	// stepUpTTL is how long a confirmed e-mail code lets the account page add
	// and remove passkeys.
	stepUpTTL = 5 * time.Minute
	// fallbackTTL is how long the magic word keeps e-mail sign-in open.
	fallbackTTL = 10 * time.Minute
	// maxPending caps unfinished ceremonies, which anyone can start.
	maxPending = 5000

	fallbackCookie = "wvfb"
	// passkeyDenied is all a failed passkey sign-in is told, whatever failed.
	passkeyDenied = "登录失败，无权限"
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

func (m *Manager) handlePasskeyOptions(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "bad origin"})
		return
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
	// No account is named: the authenticator offers the passkeys it holds for
	// this site, so the page never has to ask who someone is — and the gateway
	// never answers whether an address has a passkey.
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
	m.mu.Lock()
	if len(m.logins) >= maxPending {
		m.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "服务繁忙，请稍后再试"})
		return
	}
	m.logins[id] = &ceremony{session: *session, expires: m.now().Add(ceremonyTTL)}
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
	deny := func(why string) {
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

type fallbackRequest struct {
	Word string `json:"word"`
}

// handleFallback checks a magic word. The page sends whatever was typed and
// shows nothing either way; only a match changes anything, by opening e-mail
// sign-in for this browser.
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
	if m.rateLimited(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false})
		return
	}
	word, ok := m.magicWord()
	typed := strings.TrimSpace(req.Word)
	a, b := sha256.Sum256([]byte(typed)), sha256.Sum256([]byte(word))
	if !ok || typed == "" || subtle.ConstantTimeCompare(a[:], b[:]) != 1 {
		m.log.Printf("auth: e-mail fallback refused from %s", ip)
		writeJSON(w, http.StatusOK, map[string]any{"ok": false})
		return
	}
	ticket, err := randomToken(32)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false})
		return
	}
	m.mu.Lock()
	m.fallbacks[ticket] = m.now().Add(fallbackTTL)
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
	m.log.Printf("auth: e-mail sign-in opened with the magic word from %s", ip)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// fallbackOpen reports whether this browser has opened e-mail sign-in with the
// magic word, and returns the ticket that did it.
func (m *Manager) fallbackOpen(r *http.Request) (string, bool) {
	c, err := r.Cookie(fallbackCookie)
	if err != nil || c.Value == "" {
		return "", false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	until, ok := m.fallbacks[c.Value]
	if !ok || m.now().After(until) {
		delete(m.fallbacks, c.Value)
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
	_, open := m.fallbackOpen(r)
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

// stepUpLeft is how long this session may still add and remove passkeys.
func (m *Manager) stepUpLeft(s *Session) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	left := m.stepUps[s.token].Sub(m.now())
	if left < 0 {
		return 0
	}
	return left
}

func (m *Manager) passkeyState(s *Session) map[string]any {
	out := map[string]any{
		"ok":        true,
		"available": m.passkeysAvailable(),
		"passkeys":  m.passkeys.list(s.Email),
		"verified":  int(m.stepUpLeft(s).Seconds()),
	}
	if !m.passkeysAvailable() {
		out["reason"] = errPasskeyUnavailable.Error()
	}
	return out
}

func (m *Manager) handleListPasskeys(w http.ResponseWriter, r *http.Request, s *Session) {
	writeJSON(w, http.StatusOK, m.passkeyState(s))
}

// stepUpKey keeps codes for changing passkeys apart from sign-in codes: one
// cannot stand in for the other, and the mail says which it is for.
func stepUpKey(email string) string { return "passkey:" + email }

const stepUpMailSubject = "Passkey 变更验证码 / Passkey change verification code"

const stepUpMailBody = `你正在为账号 {{.Email}} 新增或删除 Passkey。

验证码：{{.Code}}

有效期 {{.Minutes}} 分钟，请勿向任何人转发。
如果这不是你本人的操作，说明有人正在使用你的账号，请立即联系管理员。

Someone signed in as {{.Email}} is adding or removing a passkey.
The verification code is {{.Code}}. It expires in {{.Minutes}} minutes.
If this was not you, contact your administrator now.
`

func (m *Manager) handleStepUpCode(w http.ResponseWriter, r *http.Request, s *Session) {
	if !m.passkeysAvailable() {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": errPasskeyUnavailable.Error()})
		return
	}
	if m.rateLimited(m.clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "请求过于频繁，请稍后再试"})
		return
	}
	key := stepUpKey(s.Email)
	now := m.now()
	m.mu.Lock()
	if c, ok := m.codes[key]; ok && now.Sub(c.sentAt) < m.opts.ResendInterval {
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
	m.codes[key] = &codeState{hash: hashCode(key, code), expires: now.Add(m.opts.CodeTTL), sentAt: now}
	m.mu.Unlock()
	go func() {
		body, err := renderMailBody(stepUpMailBody, s.Email, code, int(m.opts.CodeTTL.Minutes()))
		if err == nil {
			err = m.opts.Mailer.Send(s.Email, stepUpMailSubject, body)
		}
		if err != nil {
			m.log.Printf("auth: sending passkey change code to %s: %v", s.Email, err)
		}
	}()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"resend_after": int(m.opts.ResendInterval.Seconds()),
	})
}

type stepUpVerifyRequest struct {
	Code string `json:"code"`
}

func (m *Manager) handleStepUpVerify(w http.ResponseWriter, r *http.Request, s *Session) {
	var req stepUpVerifyRequest
	if err := decodeBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}
	if m.rateLimited(m.clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "请求过于频繁，请稍后再试"})
		return
	}
	key := stepUpKey(s.Email)
	now := m.now()
	m.mu.Lock()
	c, ok := m.codes[key]
	switch {
	case !ok || now.After(c.expires):
		delete(m.codes, key)
		m.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "验证码不正确或已过期"})
		return
	case c.attempts >= m.opts.MaxAttempts:
		delete(m.codes, key)
		m.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "尝试次数过多，请重新获取验证码"})
		return
	}
	got := hashCode(key, strings.TrimSpace(req.Code))
	if subtle.ConstantTimeCompare(c.hash[:], got[:]) != 1 {
		c.attempts++
		m.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "验证码不正确或已过期"})
		return
	}
	delete(m.codes, key)
	m.stepUps[s.token] = now.Add(stepUpTTL)
	m.mu.Unlock()
	m.log.Printf("auth: %s confirmed an e-mail code to change passkeys", s.Email)
	writeJSON(w, http.StatusOK, m.passkeyState(s))
}

// requireStepUp refuses a passkey change the e-mail code has not cleared.
func (m *Manager) requireStepUp(w http.ResponseWriter, s *Session) bool {
	if !m.passkeysAvailable() {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": errPasskeyUnavailable.Error()})
		return false
	}
	if m.stepUpLeft(s) <= 0 {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "请先完成邮箱验证", "need_verify": true})
		return false
	}
	return true
}

func (m *Manager) handleRegisterBegin(w http.ResponseWriter, r *http.Request, s *Session) {
	if !m.requireStepUp(w, s) {
		return
	}
	rp, err := m.relyingParty(r)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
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
	if !m.requireStepUp(w, s) {
		return
	}
	note, err := cleanNote(req.Note)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	now := m.now()
	m.mu.Lock()
	c, ok := m.registrations[s.token]
	delete(m.registrations, s.token)
	m.mu.Unlock()
	if !ok || now.After(c.expires) || c.email != s.Email {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "添加已超时，请重新开始"})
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
	m.log.Printf("auth: %s added passkey %q from %s", s.Email, note, m.clientIP(r))
	writeJSON(w, http.StatusOK, m.passkeyState(s))
}

type passkeyIDRequest struct {
	ID   string `json:"id"`
	Note string `json:"note"`
}

func (m *Manager) handleDeletePasskey(w http.ResponseWriter, r *http.Request, s *Session) {
	var req passkeyIDRequest
	if err := decodeBody(r, &req); err != nil || req.ID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}
	if !m.requireStepUp(w, s) {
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
