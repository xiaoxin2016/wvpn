package store

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/xiaoxin2016/wvpn/internal/secret"
)

// Who may sign in, who administers the gateway, who may open each desktop and
// which mailbox sends the codes are sealed on disk too, so the file does not
// list the bank's staff. Each field is sealed whole — a list as one value, not
// entry by entry — and bound to its name, so no entry can be dropped, moved to
// another list or brought back from an old copy on its own, and a list cannot
// be grown without the data key.
//
// On disk such a field holds a string ("sealed:v1:…") in place of its JSON
// value; sealed, the value is that JSON text.
const (
	aadAllowedUsers = "webvpn-config:allowed_users"
	aadAdmins       = "webvpn-config:admins"
	aadSMTPUsername = "webvpn-config:smtp.username"
	aadSMTPFrom     = "webvpn-config:smtp.from"
	// The users of a desktop are bound to its id.
	aadRDPUsersPrefix = "webvpn-config:rdp.users:"
)

// userField is one sealed field: where it sits and what it is bound to.
type userField struct {
	obj map[string]json.RawMessage
	key string
	aad string
}

// userFields finds the user fields in a parsed file. set writes the objects
// back after their fields have been changed.
func userFields(top map[string]json.RawMessage) (fields []userField, set func() error, err error) {
	fields = append(fields,
		userField{top, "allowed_users", aadAllowedUsers},
		userField{top, "admins", aadAdmins})

	var smtp map[string]json.RawMessage
	if raw, ok := top["smtp"]; ok && !isNull(raw) {
		if err := json.Unmarshal(raw, &smtp); err != nil {
			return nil, nil, err
		}
		fields = append(fields,
			userField{smtp, "username", aadSMTPUsername},
			userField{smtp, "from", aadSMTPFrom})
	}

	var rdp []map[string]json.RawMessage
	if raw, ok := top["rdp"]; ok && !isNull(raw) {
		if err := json.Unmarshal(raw, &rdp); err != nil {
			return nil, nil, err
		}
		for _, t := range rdp {
			var id string
			if raw, ok := t["id"]; ok {
				if err := json.Unmarshal(raw, &id); err != nil {
					return nil, nil, err
				}
			}
			fields = append(fields, userField{t, "users", aadRDPUsersPrefix + id})
		}
	}

	set = func() error {
		if smtp != nil {
			b, err := json.Marshal(smtp)
			if err != nil {
				return err
			}
			top["smtp"] = b
		}
		if rdp != nil {
			b, err := json.Marshal(rdp)
			if err != nil {
				return err
			}
			top["rdp"] = b
		}
		return nil
	}
	return fields, set, nil
}

func isNull(raw json.RawMessage) bool { return bytes.Equal(bytes.TrimSpace(raw), []byte("null")) }

// sealedString returns the sealed value a raw field holds, if it holds one.
func sealedString(raw json.RawMessage) (string, bool) {
	var s string
	if json.Unmarshal(raw, &s) != nil || !secret.IsSealed(s) {
		return "", false
	}
	return s, true
}

// sealUserFields seals the user fields of a marshalled configuration.
func sealUserFields(data, key []byte) ([]byte, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, err
	}
	fields, set, err := userFields(top)
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		raw, ok := f.obj[f.key]
		if !ok {
			raw = json.RawMessage("null")
		}
		sealed, err := secret.SealString(key, string(raw), f.aad)
		if err != nil {
			return nil, err
		}
		if f.obj[f.key], err = json.Marshal(sealed); err != nil {
			return nil, err
		}
	}
	if err := set(); err != nil {
		return nil, err
	}
	return json.MarshalIndent(top, "", "  ")
}

// openUserFields opens the user fields of a file as read, and reports whether
// they were in plain text, as a file written before they were sealed has
// them. With no key, a file holding sealed fields is refused, and so is one
// that mixes the two: a plain list beside sealed ones was not written by the
// gateway, but put there by hand — an administrator slipped in, say.
func openUserFields(data, key []byte) (out []byte, plain bool, err error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, false, err
	}
	fields, set, err := userFields(top)
	if err != nil {
		return nil, false, err
	}
	var nPlain, nSealed int
	for _, f := range fields {
		raw, ok := f.obj[f.key]
		if !ok {
			continue
		}
		if _, sealed := sealedString(raw); sealed {
			nSealed++
		} else {
			nPlain++
		}
	}
	if nPlain > 0 && nSealed > 0 {
		return nil, false, errors.New("some user lists are sealed and others are not: the file has been altered by hand")
	}
	plain = nPlain > 0
	for _, f := range fields {
		raw, ok := f.obj[f.key]
		if !ok {
			continue
		}
		v, sealed := sealedString(raw)
		if !sealed {
			continue
		}
		if key == nil {
			return nil, false, errors.New("the user lists are sealed, but no data key was given")
		}
		opened, err := secret.OpenString(key, v, f.aad)
		if err != nil || !json.Valid([]byte(opened)) {
			return nil, false, errors.New("a sealed user list cannot be opened: the data key is not the one it was sealed with, or the value has been altered")
		}
		f.obj[f.key] = json.RawMessage(opened)
	}
	if err := set(); err != nil {
		return nil, false, err
	}
	out, err = json.Marshal(top)
	return out, plain, err
}

// hasSealedUserFields reports whether a file holds any sealed user field.
func hasSealedUserFields(data []byte) bool {
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil {
		return false
	}
	fields, _, err := userFields(top)
	if err != nil {
		return false
	}
	for _, f := range fields {
		if raw, ok := f.obj[f.key]; ok {
			if _, sealed := sealedString(raw); sealed {
				return true
			}
		}
	}
	return false
}
