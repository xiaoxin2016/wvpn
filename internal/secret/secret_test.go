package secret

import (
	"bytes"
	"strings"
	"testing"
)

var key = bytes.Repeat([]byte{3}, KeySize)

func TestSealedStringsOpenOnlyWhereTheyWereSealed(t *testing.T) {
	v, err := SealString(key, "smtp-p@ss", "smtp.password")
	if err != nil {
		t.Fatal(err)
	}
	if !IsSealed(v) || strings.Contains(v, "smtp-p@ss") {
		t.Fatalf("not sealed: %q", v)
	}
	if got, err := OpenString(key, v, "smtp.password"); err != nil || got != "smtp-p@ss" {
		t.Errorf("round trip: %q %v", got, err)
	}
	if _, err := OpenString(key, v, "tls.key"); err == nil {
		t.Error("a value opened in a field it was not sealed for")
	}
	if _, err := OpenString(bytes.Repeat([]byte{4}, KeySize), v, "smtp.password"); err == nil {
		t.Error("a value opened with another key")
	}
	altered := []byte(v)
	altered[len(altered)-3] ^= 1
	if _, err := OpenString(key, string(altered), "smtp.password"); err == nil {
		t.Error("an altered value opened")
	}
	if got, _ := OpenString(key, "plain", "smtp.password"); got != "plain" {
		t.Error("a plain value did not pass through")
	}
	if v, _ := SealString(key, "", "x"); v != "" {
		t.Error("an empty value was sealed")
	}
	if _, err := SealString(nil, "x", "x"); err == nil {
		t.Error("sealed without a key")
	}
}
