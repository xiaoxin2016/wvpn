package auth

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Passkeys live in a file of their own rather than in the configuration.
//
// The configuration is the operator's: the console rewrites it as a whole and
// a backup restores it as a whole. Passkeys are the users': they are added and
// removed from the account page, and every sign-in moves a signature counter.
// Keeping them apart means neither can overwrite the other.
//
// Nothing in the file is secret — a passkey's public half, its identifier and
// a note — but it decides who can sign in, so it is written 0600 like the rest.

// maxNoteRunes bounds the note a user gives a passkey.
const maxNoteRunes = 40

// maxPasskeysPerUser bounds how many passkeys one account may hold.
const maxPasskeysPerUser = 20

type passkey struct {
	Credential webauthn.Credential `json:"credential"`
	Note       string              `json:"note"`
	Created    time.Time           `json:"created"`
	LastUsed   time.Time           `json:"last_used,omitempty"`
}

type passkeyAccount struct {
	// Handle is the WebAuthn user handle: random, stable, and not the e-mail
	// address, which the authenticator would otherwise store and show.
	Handle []byte     `json:"handle"`
	Keys   []*passkey `json:"keys"`
}

type passkeyFile struct {
	Version  int                        `json:"version"`
	Accounts map[string]*passkeyAccount `json:"accounts"`
}

type passkeyStore struct {
	path     string
	mu       sync.Mutex
	accounts map[string]*passkeyAccount
}

func loadPasskeys(path string) (*passkeyStore, error) {
	s := &passkeyStore{path: path, accounts: map[string]*passkeyAccount{}}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, fmt.Errorf("auth: reading %s: %w", path, err)
	}
	var f passkeyFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("auth: parsing %s: %w", path, err)
	}
	for email, a := range f.Accounts {
		if a != nil && len(a.Handle) > 0 {
			s.accounts[strings.ToLower(email)] = a
		}
	}
	return s, nil
}

// save writes the file atomically. The caller holds the lock.
func (s *passkeyStore) save() error {
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(passkeyFile{Version: 1, Accounts: s.accounts}, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(s.path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// has reports whether an account has any passkey, which is what makes it a
// passkey-only account.
func (s *passkeyStore) has(email string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accounts[email]
	return a != nil && len(a.Keys) > 0
}

// passkeyView is what the account page shows about one passkey.
type passkeyView struct {
	ID       string    `json:"id"`
	Note     string    `json:"note"`
	Created  time.Time `json:"created"`
	LastUsed time.Time `json:"last_used,omitzero"`
	// Synced says the passkey can travel between devices (a password manager
	// or a platform keychain) rather than being bound to one authenticator.
	Synced bool `json:"synced"`
}

func credentialID(id []byte) string { return base64.RawURLEncoding.EncodeToString(id) }

func (s *passkeyStore) list(email string) []passkeyView {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accounts[email]
	if a == nil {
		return []passkeyView{}
	}
	out := make([]passkeyView, 0, len(a.Keys))
	for _, k := range a.Keys {
		out = append(out, passkeyView{
			ID:       credentialID(k.Credential.ID),
			Note:     k.Note,
			Created:  k.Created,
			LastUsed: k.LastUsed,
			Synced:   k.Credential.Flags.BackupEligible,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// user returns the WebAuthn view of an account, giving it a handle the first
// time it is needed.
func (s *passkeyStore) user(email string) (*passkeyUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accounts[email]
	if a == nil {
		handle := make([]byte, 32)
		if _, err := rand.Read(handle); err != nil {
			return nil, err
		}
		a = &passkeyAccount{Handle: handle}
		s.accounts[email] = a
		// Not saved until a passkey is added: a handle alone means nothing.
	}
	return a.view(email), nil
}

// handleOf returns the user handle of an account that has a passkey.
func (s *passkeyStore) handleOf(email string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accounts[email]
	if a == nil || len(a.Keys) == 0 {
		return nil, false
	}
	return append([]byte(nil), a.Handle...), true
}

// byHandle finds the account a discoverable credential belongs to.
func (s *passkeyStore) byHandle(handle []byte) (*passkeyUser, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for email, a := range s.accounts {
		if len(a.Keys) > 0 && bytes.Equal(a.Handle, handle) {
			return a.view(email), true
		}
	}
	return nil, false
}

func (a *passkeyAccount) view(email string) *passkeyUser {
	creds := make([]webauthn.Credential, 0, len(a.Keys))
	for _, k := range a.Keys {
		creds = append(creds, k.Credential)
	}
	return &passkeyUser{handle: append([]byte(nil), a.Handle...), email: email, creds: creds}
}

var (
	errTooManyPasskeys = errors.New("每个账号最多保存 20 个 Passkey")
	errUnknownPasskey  = errors.New("找不到这个 Passkey")
)

func (s *passkeyStore) add(email string, cred webauthn.Credential, note string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accounts[email]
	if a == nil {
		return errors.New("账号状态已变化，请刷新页面后重试")
	}
	if len(a.Keys) >= maxPasskeysPerUser {
		return errTooManyPasskeys
	}
	for _, k := range a.Keys {
		if bytes.Equal(k.Credential.ID, cred.ID) {
			return errors.New("这个 Passkey 已经添加过了")
		}
	}
	a.Keys = append(a.Keys, &passkey{Credential: cred, Note: note, Created: now})
	return s.save()
}

func (s *passkeyStore) remove(email, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accounts[email]
	if a == nil {
		return errUnknownPasskey
	}
	for i, k := range a.Keys {
		if credentialID(k.Credential.ID) == id {
			a.Keys = append(a.Keys[:i], a.Keys[i+1:]...)
			return s.save()
		}
	}
	return errUnknownPasskey
}

func (s *passkeyStore) rename(email, id, note string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accounts[email]
	if a == nil {
		return errUnknownPasskey
	}
	for _, k := range a.Keys {
		if credentialID(k.Credential.ID) == id {
			k.Note = note
			return s.save()
		}
	}
	return errUnknownPasskey
}

// used records a successful sign-in: the authenticator's new state, which
// carries the signature counter clone detection depends on, and when.
func (s *passkeyStore) used(email string, cred webauthn.Credential, now time.Time) (note string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.accounts[email]
	if a == nil {
		return "", errUnknownPasskey
	}
	for _, k := range a.Keys {
		if bytes.Equal(k.Credential.ID, cred.ID) {
			k.Credential.Authenticator = cred.Authenticator
			k.Credential.Flags.BackupState = cred.Flags.BackupState
			k.LastUsed = now
			return k.Note, s.save()
		}
	}
	return "", errUnknownPasskey
}

// cleanNote trims a note and holds it to a length a table cell can show.
func cleanNote(note string) (string, error) {
	note = strings.Join(strings.Fields(note), " ")
	if utf8.RuneCountInString(note) > maxNoteRunes {
		return "", fmt.Errorf("备注最多 %d 个字", maxNoteRunes)
	}
	return note, nil
}

// passkeyUser is an account as WebAuthn sees it.
type passkeyUser struct {
	handle []byte
	email  string
	creds  []webauthn.Credential
}

func (u *passkeyUser) WebAuthnID() []byte                         { return u.handle }
func (u *passkeyUser) WebAuthnName() string                       { return u.email }
func (u *passkeyUser) WebAuthnDisplayName() string                { return u.email }
func (u *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (u *passkeyUser) exclusions() []protocol.CredentialDescriptor {
	out := make([]protocol.CredentialDescriptor, 0, len(u.creds))
	for _, c := range u.creds {
		out = append(out, c.Descriptor())
	}
	return out
}
