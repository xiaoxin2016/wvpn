// Package secret seals data at rest with AES-256-GCM under the gateway's data
// key. GCM authenticates what it encrypts, so a sealed value that has been
// altered, or moved to a field it was not sealed for, does not open.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
)

// KeySize is the size of the data key.
const KeySize = 32

// Prefix marks a sealed string value, as stored in a configuration field.
const Prefix = "sealed:v1:"

var errBadKey = errors.New("secret: the data key must be 32 bytes")

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errBadKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts plain, bound to aad: it opens only with the same aad.
func Seal(key, plain, aad []byte) (nonce, ciphertext []byte, err error) {
	g, err := gcm(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, g.Seal(nil, nonce, plain, aad), nil
}

// Open reverses Seal.
func Open(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != g.NonceSize() {
		return nil, errors.New("secret: bad nonce")
	}
	return g.Open(nil, nonce, ciphertext, aad)
}

// SealString seals a string into the form a configuration field stores.
// The empty string stays empty: there is nothing to hide in "not set".
func SealString(key []byte, plain, aad string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce, ct, err := Seal(key, []byte(plain), []byte(aad))
	if err != nil {
		return "", err
	}
	return Prefix + base64.StdEncoding.EncodeToString(append(nonce, ct...)), nil
}

// IsSealed reports whether a stored value is sealed.
func IsSealed(v string) bool { return strings.HasPrefix(v, Prefix) }

// OpenString reverses SealString. A value that is not sealed is returned as
// it is, so a file written before sealing still loads.
func OpenString(key []byte, v, aad string) (string, error) {
	if !IsSealed(v) {
		return v, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, Prefix))
	if err != nil {
		return "", errors.New("secret: malformed sealed value")
	}
	const nonceSize = 12
	if len(raw) < nonceSize {
		return "", errors.New("secret: malformed sealed value")
	}
	plain, err := Open(key, raw[:nonceSize], raw[nonceSize:], []byte(aad))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
