package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/xiaoxin2016/wvpn/internal/store"
)

// The portal host the tests sign in on, as the sub-domain URL mode gives it.
const (
	testPortal = "app.wp.corp.test"
	testOrigin = "https://" + testPortal
)

var b64 = base64.RawURLEncoding

// softAuthenticator is a passkey held in memory: it makes and signs exactly
// what a platform authenticator would, so the gateway's real WebAuthn checks
// run against it.
type softAuthenticator struct {
	key    *ecdsa.PrivateKey
	id     []byte
	handle []byte
	count  uint32
	origin string
}

func newSoftAuthenticator(t *testing.T) *softAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &softAuthenticator{key: key, id: id, origin: testOrigin}
}

func (a *softAuthenticator) authData(rpID string, flags byte, attested []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append([]byte{}, h[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, a.count)
	return append(out, attested...)
}

func (a *softAuthenticator) clientData(kind, challenge string) []byte {
	data, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": a.origin, "crossOrigin": false})
	return data
}

const (
	flagUP = 0x01
	flagUV = 0x04
	flagAT = 0x40
)

// create answers navigator.credentials.create with a "none" attestation.
func (a *softAuthenticator) create(t *testing.T, options map[string]any) map[string]any {
	t.Helper()
	pk := options["publicKey"].(map[string]any)
	rp := pk["rp"].(map[string]any)["id"].(string)
	handle, err := b64.DecodeString(pk["user"].(map[string]any)["id"].(string))
	if err != nil {
		t.Fatalf("user id: %v", err)
	}
	a.handle = handle

	x, y := a.key.PublicKey.X.FillBytes(make([]byte, 32)), a.key.PublicKey.Y.FillBytes(make([]byte, 32))
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		t.Fatal(err)
	}
	attested := make([]byte, 16) // AAGUID: none
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(a.id)))
	attested = append(attested, a.id...)
	attested = append(attested, cose...)
	att, err := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": a.authData(rp, flagUP|flagUV|flagAT, attested),
	})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(a.clientData("webauthn.create", pk["challenge"].(string))),
			"attestationObject": b64.EncodeToString(att),
			"transports":        []string{"internal"},
		},
		"clientExtensionResults": map[string]any{},
	}
}

// get answers navigator.credentials.get, signing the server's challenge.
func (a *softAuthenticator) get(t *testing.T, options map[string]any) map[string]any {
	t.Helper()
	pk := options["publicKey"].(map[string]any)
	a.count++
	auth := a.authData(pk["rpId"].(string), flagUP|flagUV, nil)
	cd := a.clientData("webauthn.get", pk["challenge"].(string))
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, auth...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cd),
			"authenticatorData": b64.EncodeToString(auth),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(a.handle),
		},
		"clientExtensionResults": map[string]any{},
	}
}

// passkeyRig is a gateway in the sub-domain URL mode, which is the one that
// offers passkeys, with a magic word on disk.
type passkeyRig struct {
	m      *Manager
	srv    *httptest.Server
	mailer captureMailer
	cfg    *store.Store
	magic  string
}

func newPasskeyRig(t *testing.T) *passkeyRig {
	t.Helper()
	dir := t.TempDir()
	magic := filepath.Join(dir, "magic.txt")
	if err := os.WriteFile(magic, []byte("open sesame 芝麻开门\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := newStore(t, store.Config{DefaultDomain: "corp.test", AllowedUsers: []string{"*@corp.test"}})
	mailer := captureMailer{ch: make(chan [3]string, 8)}
	m, err := New(Options{
		Store:       cfg,
		Mailer:      mailer,
		Logger:      log.New(os.Stderr, "test ", 0),
		PasskeyPath: filepath.Join(dir, "passkeys.json"),
		PasskeyKey:  testDataKey,
		MagicFile:   magic,
		Site: func() SiteInfo {
			return SiteInfo{GatewayHost: testPortal, CookieDomain: ".wp.corp.test", LoginOrigin: testOrigin, NextDomain: "wp.corp.test"}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	srv, _ := newServer(t, m)
	return &passkeyRig{m: m, srv: srv, mailer: mailer, cfg: cfg, magic: magic}
}

// call makes a request the way the browser does behind nginx: to the portal
// host, over https.
func (rig *passkeyRig) call(t *testing.T, c *http.Client, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var r io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, rig.srv.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = testPortal
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	data, _ := io.ReadAll(resp.Body)
	json.Unmarshal(data, &out)
	if out["body"] == nil {
		out["body"] = string(data)
	}
	return resp.StatusCode, out
}

// mail waits for one message, or fails.
func (rig *passkeyRig) mail(t *testing.T) [3]string {
	t.Helper()
	select {
	case m := <-rig.mailer.ch:
		return m
	case <-time.After(2 * time.Second):
		t.Fatal("no mail was sent")
	}
	return [3]string{}
}

// noMail checks nothing is sent for a while.
func (rig *passkeyRig) noMail(t *testing.T) {
	t.Helper()
	select {
	case m := <-rig.mailer.ch:
		t.Fatalf("mail was sent to %s: %s", m[0], m[1])
	case <-time.After(200 * time.Millisecond):
	}
}

func (rig *passkeyRig) signInByCode(t *testing.T, c *http.Client, local string) {
	t.Helper()
	rig.call(t, c, "POST", "/auth/code", map[string]string{"email": local})
	code := codeRe.FindStringSubmatch(rig.mail(t)[2])
	if status, out := rig.call(t, c, "POST", "/auth/verify", map[string]string{"email": local, "code": code[1]}); status != http.StatusOK {
		t.Fatalf("e-mail sign-in for %s: %d %v", local, status, out)
	}
}

// changeCode asks for a code bound to one change and returns it from the mail.
func (rig *passkeyRig) changeCode(t *testing.T, c *http.Client, body map[string]string, mentions string) string {
	t.Helper()
	if status, out := rig.call(t, c, "POST", "/account/api/code", body); status != http.StatusOK {
		t.Fatalf("asking for a change code: %d %v", status, out)
	}
	sent := rig.mail(t)
	if !strings.Contains(sent[1], "Passkey") || !strings.Contains(sent[2], mentions) {
		t.Errorf("the change code mail does not name the change %q: %s", mentions, sent[2])
	}
	return codeRe.FindStringSubmatch(sent[2])[1]
}

// addPasskey goes through the account page: a code for this addition first,
// then the authenticator.
func (rig *passkeyRig) addPasskey(t *testing.T, c *http.Client, a *softAuthenticator, note string) map[string]any {
	t.Helper()
	if status, out := rig.call(t, c, "POST", "/account/api/passkeys/begin", map[string]string{"code": ""}); status != http.StatusUnauthorized {
		t.Fatalf("adding a passkey without a code: %d %v", status, out)
	}
	code := rig.changeCode(t, c, map[string]string{"action": "add", "note": note}, "新增 Passkey")
	status, begin := rig.call(t, c, "POST", "/account/api/passkeys/begin", map[string]string{"code": code})
	if status != http.StatusOK {
		t.Fatalf("begin: %d %v", status, begin)
	}
	options := begin["options"].(map[string]any)
	sel := options["publicKey"].(map[string]any)["authenticatorSelection"].(map[string]any)
	if sel["residentKey"] != "required" || sel["userVerification"] != "required" {
		t.Errorf("registration does not demand a discoverable, user-verified passkey: %v", sel)
	}
	status, done := rig.call(t, c, "POST", "/account/api/passkeys/finish", map[string]any{"credential": a.create(t, options), "note": note})
	if status != http.StatusOK {
		t.Fatalf("finish: %d %v", status, done)
	}
	return done
}

func (rig *passkeyRig) passkeySignIn(t *testing.T, c *http.Client, a *softAuthenticator) (int, map[string]any) {
	t.Helper()
	status, out, _ := rig.passkeySignInAs(t, c, a, "")
	return status, out
}

// passkeySignInAs signs in with a passkey after entering an address in the
// form, and returns the ceremony id the failure page goes on to send.
func (rig *passkeyRig) passkeySignInAs(t *testing.T, c *http.Client, a *softAuthenticator, email string) (int, map[string]any, string) {
	t.Helper()
	status, opts := rig.call(t, c, "POST", "/auth/passkey/options", map[string]any{"email": email})
	if status != http.StatusOK {
		t.Fatalf("options: %d %v", status, opts)
	}
	id := opts["id"].(string)
	status, out := rig.call(t, c, "POST", "/auth/passkey/verify", map[string]any{
		"id": id, "credential": a.get(t, opts["options"].(map[string]any)),
	})
	return status, out, id
}

// typeOn types on the failure page the way the page sends it: what has been
// typed so far, after every key. Nothing may happen before the last key; what
// the last one gets back is returned.
func (rig *passkeyRig) typeOn(t *testing.T, c *http.Client, text string) map[string]any {
	t.Helper()
	return rig.typeOnAs(t, c, text, "")
}

// typeOnAs is typeOn on the failure page of a given passkey attempt.
func (rig *passkeyRig) typeOnAs(t *testing.T, c *http.Client, text, attempt string) map[string]any {
	t.Helper()
	keys := []rune(text)
	var out map[string]any
	for i := range keys {
		var status int
		status, out = rig.call(t, c, "POST", "/auth/fallback", map[string]string{"typed": string(keys[:i+1]), "attempt": attempt})
		if status != http.StatusOK {
			t.Fatalf("typing %q: %d %v", string(keys[:i+1]), status, out)
		}
		if i < len(keys)-1 && out["ok"] != false {
			t.Fatalf("something happened at %q, before the word was complete: %v", string(keys[:i+1]), out)
		}
	}
	return out
}

func whoAmI(t *testing.T, rig *passkeyRig, c *http.Client) string {
	t.Helper()
	_, out := rig.call(t, c, "GET", "/", nil)
	return out["body"].(string)
}

func TestPasskeyRegistrationAndSignIn(t *testing.T) {
	rig := newPasskeyRig(t)
	alice := newClient()
	rig.signInByCode(t, alice, "alice")

	_, state := rig.call(t, alice, "GET", "/account/api/passkeys", nil)
	if state["available"] != true || len(state["passkeys"].([]any)) != 0 {
		t.Fatalf("account page before any passkey: %v", state)
	}

	key := newSoftAuthenticator(t)
	done := rig.addPasskey(t, alice, key, "  办公室   电脑 ")
	list := done["passkeys"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["note"] != "办公室 电脑" {
		t.Fatalf("passkeys after adding one: %v", list)
	}

	// A different browser now: the passkey signs in, without an address.
	laptop := newClient()
	if status, out := rig.passkeySignIn(t, laptop, key); status != http.StatusOK {
		t.Fatalf("passkey sign-in: %d %v", status, out)
	}
	if got := whoAmI(t, rig, laptop); got != "hello alice@corp.test" {
		t.Errorf("signed in as %q", got)
	}
	_, state = rig.call(t, alice, "GET", "/account/api/passkeys", nil)
	if used := state["passkeys"].([]any)[0].(map[string]any)["last_used"]; used == nil {
		t.Error("the sign-in was not recorded against the passkey")
	}

	// The same authenticator cannot be added twice.
	code := rig.changeCode(t, alice, map[string]string{"action": "add"}, "新增 Passkey")
	status, begin := rig.call(t, alice, "POST", "/account/api/passkeys/begin", map[string]string{"code": code})
	excluded := begin["options"].(map[string]any)["publicKey"].(map[string]any)["excludeCredentials"].([]any)
	if status != http.StatusOK || len(excluded) != 1 {
		t.Errorf("the existing passkey is not excluded: %d %v", status, excluded)
	}

	// Passkeys survive a restart: they are in their own file.
	reloaded, err := loadPasskeys(rig.m.opts.PasskeyPath, testDataKey)
	if err != nil || !reloaded.has("alice@corp.test") {
		t.Errorf("passkeys did not reach the file: %v", err)
	}
}

func TestPasskeySignInRefusals(t *testing.T) {
	rig := newPasskeyRig(t)
	alice := newClient()
	rig.signInByCode(t, alice, "alice")
	key := newSoftAuthenticator(t)
	rig.addPasskey(t, alice, key, "phone")

	denied := func(t *testing.T, status int, out map[string]any) {
		t.Helper()
		if status != http.StatusUnauthorized || out["error"] != passkeyDenied {
			t.Errorf("want 401 %q, got %d %v", passkeyDenied, status, out)
		}
	}

	t.Run("signature from another key", func(t *testing.T) {
		forger := newSoftAuthenticator(t)
		forger.id, forger.handle = key.id, key.handle // claims to be the registered passkey
		status, out := rig.passkeySignIn(t, newClient(), forger)
		denied(t, status, out)
	})

	t.Run("challenge used twice", func(t *testing.T) {
		c := newClient()
		_, opts := rig.call(t, c, "POST", "/auth/passkey/options", map[string]any{})
		body := map[string]any{"id": opts["id"], "credential": key.get(t, opts["options"].(map[string]any))}
		if status, out := rig.call(t, c, "POST", "/auth/passkey/verify", body); status != http.StatusOK {
			t.Fatalf("first use: %d %v", status, out)
		}
		status, out := rig.call(t, newClient(), "POST", "/auth/passkey/verify", body)
		denied(t, status, out)
	})

	t.Run("another site's origin", func(t *testing.T) {
		// What a proxied page under the same wildcard domain would produce.
		evil := *key
		evil.origin = "https://evil-example-com.wp.corp.test"
		status, out := rig.passkeySignIn(t, newClient(), &evil)
		denied(t, status, out)
	})

	t.Run("counter going backwards", func(t *testing.T) {
		clone := *key
		clone.count = 0 // a copy of the key that has not kept up
		status, out := rig.passkeySignIn(t, newClient(), &clone)
		denied(t, status, out)
	})

	t.Run("account taken off the allowlist", func(t *testing.T) {
		cfg := rig.cfg.Get()
		cfg.AllowedUsers = []string{"bob@corp.test"}
		if err := rig.cfg.Set(cfg); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cfg.AllowedUsers = []string{"*@corp.test"}
			rig.cfg.Set(cfg)
		})
		status, out := rig.passkeySignIn(t, newClient(), key)
		denied(t, status, out)
	})
}

// An account with a passkey gets no e-mail code — not by asking for one, and
// not with a code issued before the passkey existed — until this browser has
// typed the magic word. Even then the code still has to arrive.
func TestPasskeyAccountsSignInOnlyWithThePasskey(t *testing.T) {
	rig := newPasskeyRig(t)
	alice := newClient()

	// A code is issued while the account still signs in by e-mail…
	rig.call(t, alice, "POST", "/auth/code", map[string]string{"email": "alice"})
	early := codeRe.FindStringSubmatch(rig.mail(t)[2])[1]

	// …and then the account gets a passkey from another browser.
	owner := newClient()
	rig.m.mu.Lock()
	delete(rig.m.codes, "alice@corp.test")
	rig.m.mu.Unlock()
	rig.signInByCode(t, owner, "alice")
	rig.addPasskey(t, owner, newSoftAuthenticator(t), "phone")

	if status, _ := rig.call(t, alice, "POST", "/auth/verify", map[string]string{"email": "alice", "code": early}); status != http.StatusUnauthorized {
		t.Errorf("a code from before the passkey still signed in: %d", status)
	}

	stranger := newClient()
	status, out := rig.call(t, stranger, "POST", "/auth/code", map[string]string{"email": "alice"})
	if status != http.StatusOK || out["ok"] != true {
		t.Errorf("the answer for a passkey account differs from any other: %d %v", status, out)
	}
	rig.noMail(t)

	// The wrong word: nothing happens, and nothing says so.
	if out := rig.typeOn(t, stranger, "open sesame"); out["ok"] != false {
		t.Errorf("wrong word: %v", out)
	}
	rig.call(t, stranger, "POST", "/auth/code", map[string]string{"email": "alice"})
	rig.noMail(t)

	// The right word, with no address entered and no account remembered:
	// there is nobody to send a code to, and nothing happens.
	if out := rig.typeOn(t, stranger, "open sesame 芝麻开门"); out["ok"] != false {
		t.Errorf("the word did something with no address: %v", out)
	}
	rig.noMail(t)

	// A passkey tried for Alice's address fails on this browser; the word,
	// after whatever was typed before it, sends her the code — the only way
	// in is still through her mailbox.
	_, _, id := rig.passkeySignInAs(t, stranger, newSoftAuthenticator(t), "alice")
	out = rig.typeOnAs(t, stranger, "xx open sesame 芝麻开门", id)
	if out["ok"] != true || out["sent"] != true {
		t.Fatalf("right word: %v", out)
	}
	code := codeRe.FindStringSubmatch(rig.mail(t)[2])[1]
	rig.call(t, newClient(), "POST", "/auth/code", map[string]string{"email": "alice"})
	rig.noMail(t) // another browser is not affected
	if status, out := rig.call(t, stranger, "POST", "/auth/verify", map[string]string{"email": "alice", "code": code}); status != http.StatusOK {
		t.Fatalf("signing in with the code: %d %v", status, out)
	}
	if got := whoAmI(t, rig, stranger); got != "hello alice@corp.test" {
		t.Errorf("signed in as %q", got)
	}

	// The word opens it once.
	logout, _ := http.NewRequest("GET", rig.srv.URL+"/logout", nil)
	logout.Host = testPortal
	stranger.Do(logout)
	rig.m.mu.Lock()
	delete(rig.m.codes, "alice@corp.test")
	rig.m.mu.Unlock()
	rig.call(t, stranger, "POST", "/auth/code", map[string]string{"email": "alice"})
	rig.noMail(t)

	// Accounts without a passkey are untouched by any of it.
	rig.signInByCode(t, newClient(), "bob")
}

func TestMagicWordFileGoneClosesTheWayBack(t *testing.T) {
	rig := newPasskeyRig(t)
	if err := os.Remove(rig.magic); err != nil {
		t.Fatal(err)
	}
	c := newClient()
	for _, word := range []string{"open sesame 芝麻开门", "", " "} {
		if _, out := rig.call(t, c, "POST", "/auth/fallback", map[string]string{"typed": word}); out["ok"] != false {
			t.Errorf("word %q opened e-mail sign-in with no magic file", word)
		}
	}
	// An empty file is the same as none.
	os.WriteFile(rig.magic, []byte("\n  \n"), 0o600)
	for _, word := range []string{"", "x"} {
		if _, out := rig.call(t, c, "POST", "/auth/fallback", map[string]string{"typed": word}); out["ok"] != false {
			t.Errorf("an empty magic file matched %q", word)
		}
	}
}

// Codes for changing passkeys and codes for signing in are not interchangeable.
func TestChangeCodesAreNotSignInCodes(t *testing.T) {
	rig := newPasskeyRig(t)
	alice := newClient()
	rig.signInByCode(t, alice, "alice")

	change := rig.changeCode(t, alice, map[string]string{"action": "add"}, "新增 Passkey")
	if status, _ := rig.call(t, newClient(), "POST", "/auth/verify", map[string]string{"email": "alice", "code": change}); status == http.StatusOK {
		t.Error("a passkey change code signed in")
	}

	rig.call(t, newClient(), "POST", "/auth/code", map[string]string{"email": "alice"})
	login := codeRe.FindStringSubmatch(rig.mail(t)[2])[1]
	if status, _ := rig.call(t, alice, "POST", "/account/api/passkeys/begin", map[string]string{"code": login}); status == http.StatusOK {
		t.Error("a sign-in code cleared adding a passkey")
	}
}

// Every addition and every removal takes a code of its own: confirming one
// change leaves no permission behind for the next.
func TestEveryChangeNeedsItsOwnCode(t *testing.T) {
	rig := newPasskeyRig(t)
	alice := newClient()
	rig.signInByCode(t, alice, "alice")
	rig.addPasskey(t, alice, newSoftAuthenticator(t), "phone")

	// The code that added the first passkey is spent.
	code := rig.changeCode(t, alice, map[string]string{"action": "add"}, "新增 Passkey")
	if status, _ := rig.call(t, alice, "POST", "/account/api/passkeys/begin", map[string]string{"code": code}); status != http.StatusOK {
		t.Fatal("a fresh code did not start an addition")
	}
	if status, _ := rig.call(t, alice, "POST", "/account/api/passkeys/begin", map[string]string{"code": code}); status != http.StatusUnauthorized {
		t.Errorf("a code started a second addition: %d", status)
	}

	// An addition abandoned at the prompt cannot be finished later by anyone,
	// and finishing needs a begun addition at all.
	rig.call(t, alice, "POST", "/account/api/passkeys/finish", map[string]any{"credential": map[string]any{}, "note": ""})
	if status, out := rig.call(t, alice, "POST", "/account/api/passkeys/finish", map[string]any{"credential": map[string]any{}, "note": ""}); status != http.StatusBadRequest ||
		!strings.Contains(out["error"].(string), "重新获取验证码") {
		t.Errorf("finish without a confirmed addition: %d %v", status, out)
	}

	// No session state stands in for a code: right after a confirmed change,
	// the next one is still refused without its own.
	rig.addPasskey(t, alice, newSoftAuthenticator(t), "laptop")
	_, state := rig.call(t, alice, "GET", "/account/api/passkeys", nil)
	id := state["passkeys"].([]any)[0].(map[string]any)["id"].(string)
	if status, _ := rig.call(t, alice, "POST", "/account/api/passkeys/delete", map[string]string{"id": id, "code": ""}); status != http.StatusUnauthorized {
		t.Errorf("a removal went through without a code: %d", status)
	}
}

func TestDeletingAPasskeyNeedsTheCodeAndRestoresEmail(t *testing.T) {
	rig := newPasskeyRig(t)
	alice := newClient()
	rig.signInByCode(t, alice, "alice")
	rig.addPasskey(t, alice, newSoftAuthenticator(t), "phone")
	done := rig.addPasskey(t, alice, newSoftAuthenticator(t), "YubiKey")
	ids := map[string]string{}
	for _, p := range done["passkeys"].([]any) {
		ids[p.(map[string]any)["note"].(string)] = p.(map[string]any)["id"].(string)
	}
	phone, key := ids["phone"], ids["YubiKey"]

	// Renaming changes a label and needs no code.
	if status, out := rig.call(t, alice, "POST", "/account/api/passkeys/rename", map[string]string{"id": phone, "note": "旧手机"}); status != http.StatusOK {
		t.Errorf("rename: %d %v", status, out)
	}
	if status, _ := rig.call(t, alice, "POST", "/account/api/passkeys/rename", map[string]string{"id": phone, "note": strings.Repeat("长", 41)}); status != http.StatusBadRequest {
		t.Errorf("an over-long note was accepted: %d", status)
	}

	// A code for adding removes nothing.
	add := rig.changeCode(t, alice, map[string]string{"action": "add"}, "新增 Passkey")
	if status, out := rig.call(t, alice, "POST", "/account/api/passkeys/delete", map[string]string{"id": phone, "code": add}); status != http.StatusUnauthorized {
		t.Errorf("an addition code removed a passkey: %d %v", status, out)
	}

	// A code for removing one passkey removes that one and no other, once.
	code := rig.changeCode(t, alice, map[string]string{"action": "delete", "id": phone}, "删除 Passkey「旧手机」")
	if status, out := rig.call(t, alice, "POST", "/account/api/passkeys/delete", map[string]string{"id": key, "code": code}); status != http.StatusUnauthorized {
		t.Errorf("a code for one passkey removed another: %d %v", status, out)
	}
	if status, out := rig.call(t, alice, "POST", "/account/api/passkeys/delete", map[string]string{"id": phone, "code": code}); status != http.StatusOK || len(out["passkeys"].([]any)) != 1 {
		t.Fatalf("delete: %d %v", status, out)
	}
	if status, _ := rig.call(t, alice, "POST", "/account/api/passkeys/delete", map[string]string{"id": key, "code": code}); status != http.StatusUnauthorized {
		t.Errorf("a spent code removed a second passkey: %d", status)
	}

	// Removing the last one takes its own code, and gives e-mail sign-in back.
	code = rig.changeCode(t, alice, map[string]string{"action": "delete", "id": key}, "删除 Passkey「YubiKey」")
	if status, out := rig.call(t, alice, "POST", "/account/api/passkeys/delete", map[string]string{"id": key, "code": code}); status != http.StatusOK || len(out["passkeys"].([]any)) != 0 {
		t.Fatalf("delete the last: %d %v", status, out)
	}
	rig.signInByCode(t, newClient(), "alice")

	// A code cannot be asked for a passkey that is not this account's.
	if status, _ := rig.call(t, alice, "POST", "/account/api/code", map[string]string{"action": "delete", "id": "AAAA"}); status != http.StatusBadRequest {
		t.Errorf("a code was sent for a passkey that does not exist: %d", status)
	}
}

// Under the path URL modes every proxied page shares the sign-in page's origin,
// so passkeys are not offered at all.
func TestPasskeysNeedAPortalHostOfTheirOwn(t *testing.T) {
	m, mailer := newManager(t, store.Config{DefaultDomain: "corp.test", AllowedUsers: []string{"*@corp.test"}})
	srv, c := newServer(t, m)
	signIn(t, c, srv, mailer, "alice")

	resp, err := c.Get(srv.URL + "/account/api/passkeys")
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	json.NewDecoder(resp.Body).Decode(&state)
	resp.Body.Close()
	if state["available"] != false || !strings.Contains(state["reason"].(string), "子域名模式") {
		t.Errorf("account page under the path mode: %v", state)
	}
	if status, _ := postJSON(t, c, srv.URL+"/auth/passkey/options", map[string]any{}); status != http.StatusNotFound {
		t.Errorf("passkey sign-in offered under the path mode: %d", status)
	}
	page, _ := c.Get(srv.URL + "/login")
	body, _ := io.ReadAll(page.Body)
	page.Body.Close()
	if strings.Contains(string(body), `data-passkey="1"`) {
		t.Error("the sign-in page offers passkeys under the path mode")
	}
}

var testDataKey = bytes.Repeat([]byte{7}, DataKeySize)

// The store keeps what it is given and nothing it should not.
func TestPasskeyStoreRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pk.json")
	s, err := loadPasskeys(path, testDataKey)
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.user("alice@corp.test")
	if err != nil || len(u.WebAuthnID()) != 32 {
		t.Fatalf("handle: %v %d", err, len(u.WebAuthnID()))
	}
	if s.has("alice@corp.test") {
		t.Error("an account with only a handle counts as having a passkey")
	}
	if err := s.add("alice@corp.test", webauthn.Credential{ID: []byte{1, 2, 3}}, "phone", time.Now()); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("passkey file mode %v, want 0600", info.Mode().Perm())
	}
	again, err := loadPasskeys(path, testDataKey)
	if err != nil {
		t.Fatal(err)
	}
	if back, ok := again.byHandle(u.WebAuthnID()); !ok || back.email != "alice@corp.test" || len(back.creds) != 1 {
		t.Errorf("after reload: %+v %v", back, ok)
	}
}

// On disk the file says nothing: no address, no note, no key material. It
// opens only with its key, and not at all once altered.
func TestPasskeyFileIsSealed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pk.json")
	s, _ := loadPasskeys(path, testDataKey)
	s.user("alice@corp.test")
	if err := s.add("alice@corp.test", webauthn.Credential{ID: []byte{1, 2, 3}, PublicKey: []byte("public-key-bytes")}, "办公室电脑", time.Now()); err != nil {
		t.Fatal(err)
	}
	disk := mustRead(t, path)
	for _, leak := range []string{"alice", "corp.test", "办公室", "public", "handle", "credential"} {
		if strings.Contains(disk, leak) {
			t.Errorf("the file on disk shows %q:\n%s", leak, disk)
		}
	}
	if !PasskeyFileSealed(path) {
		t.Error("the file is not recognised as sealed")
	}

	if _, err := loadPasskeys(path, bytes.Repeat([]byte{8}, DataKeySize)); err == nil {
		t.Error("the file opened with another key")
	}
	if _, err := loadPasskeys(path, nil); err == nil {
		t.Error("the file opened without a key")
	}

	// Change one byte of the ciphertext.
	var f sealedFile
	json.Unmarshal([]byte(disk), &f)
	f.Ciphertext[len(f.Ciphertext)/2] ^= 1
	altered, _ := json.Marshal(f)
	os.WriteFile(path, altered, 0o600)
	if _, err := loadPasskeys(path, testDataKey); err == nil {
		t.Error("an altered file was accepted")
	}
}

// A file written before sealing is read once and sealed in place.
func TestPlainPasskeyFileIsSealedOnLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pk.json")
	plain := `{"version":1,"accounts":{"alice@corp.test":{"handle":"AQID","keys":[{"credential":{"id":"AQID"},"note":"phone","created":"2026-01-01T00:00:00Z"}]}}}`
	os.WriteFile(path, []byte(plain), 0o600)
	s, err := loadPasskeys(path, testDataKey)
	if err != nil {
		t.Fatal(err)
	}
	if !s.has("alice@corp.test") {
		t.Fatal("the plain file's passkeys were lost")
	}
	if !PasskeyFileSealed(path) || strings.Contains(mustRead(t, path), "alice") {
		t.Errorf("the plain file was not sealed: %s", mustRead(t, path))
	}
	again, err := loadPasskeys(path, testDataKey)
	if err != nil || !again.has("alice@corp.test") {
		t.Errorf("after sealing: %v", err)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// On a browser that signs in to a passkey account, the magic word sends that
// account its code the moment its last letter is typed: no Enter, no address.
func TestMagicWordSendsTheCodeAtOnce(t *testing.T) {
	rig := newPasskeyRig(t)
	owner := newClient()
	rig.signInByCode(t, owner, "alice")
	phone := newSoftAuthenticator(t)
	rig.addPasskey(t, owner, phone, "phone")

	laptop := newClient()
	if status, out := rig.passkeySignIn(t, laptop, phone); status != http.StatusOK {
		t.Fatalf("passkey sign-in: %d %v", status, out)
	}
	logout, _ := http.NewRequest("GET", rig.srv.URL+"/logout", nil)
	logout.Host = testPortal
	laptop.Do(logout)

	// Bob has a passkey too, on a browser of his own.
	bob := newClient()
	rig.signInByCode(t, bob, "bob")
	rig.addPasskey(t, bob, newSoftAuthenticator(t), "bob's")

	// The phone is lost; another device has no passkey for the gateway.
	if status, _ := rig.passkeySignIn(t, laptop, newSoftAuthenticator(t)); status != http.StatusUnauthorized {
		t.Fatal("an unknown passkey signed in")
	}
	out := rig.typeOn(t, laptop, "open sesame 芝麻开门")
	if out["ok"] != true || out["sent"] != true || out["email"] != "alice@corp.test" || out["resend_after"] == nil {
		t.Fatalf("the word did not go straight to the code: %v", out)
	}
	sent := rig.mail(t)
	if sent[0] != "alice@corp.test" {
		t.Fatalf("the code went to %s", sent[0])
	}
	code := codeRe.FindStringSubmatch(sent[2])[1]

	// The browser was opened for Alice alone.
	rig.call(t, laptop, "POST", "/auth/code", map[string]string{"email": "bob"})
	rig.noMail(t)
	// Typing on is not another word: no second code.
	rig.typeOn(t, laptop, "open sesame 芝麻开门")
	rig.noMail(t)

	if status, out := rig.call(t, laptop, "POST", "/auth/verify", map[string]string{"email": "alice@corp.test", "code": code}); status != http.StatusOK {
		t.Fatalf("signing in with the code: %d %v", status, out)
	}
	if got := whoAmI(t, rig, laptop); got != "hello alice@corp.test" {
		t.Errorf("signed in as %q", got)
	}
}

// A browser that never signed in still learns whose passkey it tried, if the
// authenticator said: a passkey removed from the account, with the account
// still holding another, sends the account its code.
func TestMagicWordFollowsTheRefusedPasskey(t *testing.T) {
	rig := newPasskeyRig(t)
	owner := newClient()
	rig.signInByCode(t, owner, "alice")
	old := newSoftAuthenticator(t)
	rig.addPasskey(t, owner, old, "old")
	rig.addPasskey(t, owner, newSoftAuthenticator(t), "new")
	if err := rig.m.passkeys.remove("alice@corp.test", rig.m.passkeys.list("alice@corp.test")[0].ID); err != nil {
		t.Fatal(err)
	}

	fresh := newClient()
	if status, _ := rig.passkeySignIn(t, fresh, old); status != http.StatusUnauthorized {
		t.Fatal("a removed passkey signed in")
	}
	if out := rig.typeOn(t, fresh, "open sesame 芝麻开门"); out["email"] != "alice@corp.test" {
		t.Fatalf("the word did not send Alice's code: %v", out)
	}
	if sent := rig.mail(t); sent[0] != "alice@corp.test" {
		t.Fatalf("the code went to %s", sent[0])
	}
}

// What the failure page sends has a budget of its own, in keys: typing uses
// none of the sign-in budget, and guessing runs out.
func TestTypingOnTheFailurePageIsRateLimited(t *testing.T) {
	rig := newPasskeyRig(t)
	c := newClient()
	_, _, id := rig.passkeySignInAs(t, c, newSoftAuthenticator(t), "alice")
	for i := 0; i < wordBurst; i++ {
		rig.call(t, c, "POST", "/auth/fallback", map[string]string{"typed": "guess"})
	}
	if status, _ := rig.call(t, c, "POST", "/auth/code", map[string]string{"email": "bob"}); status != http.StatusOK {
		t.Errorf("typing used up the sign-in budget: %d", status)
	}
	rig.mail(t)
	if _, out := rig.call(t, c, "POST", "/auth/fallback", map[string]string{"typed": "open sesame 芝麻开门", "attempt": id}); out["ok"] != false {
		t.Errorf("the word still worked over the limit: %v", out)
	}
}

// On a new computer the form asks for the address before the passkey is tried.
// The gateway keeps it with the attempt: the magic word on the failure page
// sends that address its code, and the address wins over a browser that
// remembers someone else.
func TestMagicWordUsesTheAddressEntered(t *testing.T) {
	rig := newPasskeyRig(t)
	keys := map[string]*softAuthenticator{}
	for _, who := range []string{"alice", "bob"} {
		c := newClient()
		rig.signInByCode(t, c, who)
		keys[who] = newSoftAuthenticator(t)
		rig.addPasskey(t, c, keys[who], who+"'s")
	}

	if status, out := rig.call(t, newClient(), "POST", "/auth/passkey/options", map[string]string{"email": "not an address"}); status != http.StatusBadRequest {
		t.Errorf("a malformed address was accepted: %d %v", status, out)
	}

	// The address entered is who signs in: Bob's passkey on the same device
	// does not sign in as Bob when Alice's address was given.
	shared := newClient()
	if status, _, _ := rig.passkeySignInAs(t, shared, keys["bob"], "alice"); status != http.StatusUnauthorized {
		t.Error("another account's passkey signed in for the address entered")
	}
	if status, _, _ := rig.passkeySignInAs(t, shared, keys["alice"], "alice@corp.test"); status != http.StatusOK {
		t.Error("the passkey for the address entered did not sign in")
	}

	fresh := newClient()
	_, _, id := rig.passkeySignInAs(t, fresh, newSoftAuthenticator(t), "alice")
	out := rig.typeOnAs(t, fresh, "open sesame 芝麻开门", id)
	if out["sent"] != true || out["email"] != nil {
		// The page shows what was typed, not the domain the gateway adds.
		t.Fatalf("the word did not go straight to the code: %v", out)
	}
	sent := rig.mail(t)
	if sent[0] != "alice@corp.test" {
		t.Fatalf("the code went to %s", sent[0])
	}
	code := codeRe.FindStringSubmatch(sent[2])[1]
	// One code per failed attempt.
	if out := rig.typeOnAs(t, fresh, "open sesame 芝麻开门", id); out["email"] != nil && out["email"] != "alice@corp.test" {
		t.Errorf("the attempt was used again: %v", out)
	}
	// Opened for Alice alone.
	rig.call(t, fresh, "POST", "/auth/code", map[string]string{"email": "bob"})
	rig.noMail(t)
	if status, out := rig.call(t, fresh, "POST", "/auth/verify", map[string]string{"email": "alice", "code": code}); status != http.StatusOK {
		t.Fatalf("signing in with the code: %d %v", status, out)
	}

	// The browser that remembers Alice (shared signed in as her) sends Bob
	// his own code when it was his address that was entered.
	logout, _ := http.NewRequest("GET", rig.srv.URL+"/logout", nil)
	logout.Host = testPortal
	shared.Do(logout)
	_, _, id = rig.passkeySignInAs(t, shared, newSoftAuthenticator(t), "bob@corp.test")
	rig.typeOnAs(t, shared, "open sesame 芝麻开门", id)
	if sent := rig.mail(t); sent[0] != "bob@corp.test" {
		t.Fatalf("the code went to %s", sent[0])
	}

	// An address that may not sign in gets the same answer, and no mail.
	c := newClient()
	_, _, id = rig.passkeySignInAs(t, c, newSoftAuthenticator(t), "eve@elsewhere.test")
	if out := rig.typeOnAs(t, c, "open sesame 芝麻开门", id); out["sent"] != true {
		t.Errorf("an outside address was answered differently: %v", out)
	}
	rig.noMail(t)
}
