package main

// Reading identity files by the rules every reader shares (the Python
// reference KeyManager in vouch/keys.py, the TypeScript keystore and this
// sidecar), so the three never disagree on which key a file holds.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"unicode/utf8"
)

// maxIdentityFileBytes bounds an identity file. `vouch init` writes about 6 KB.
const maxIdentityFileBytes = 1 << 20

// readIdentityFile reads a regular file (not a link) of at most 1 MiB that
// holds UTF-8 JSON text, an object, with no lone surrogate escapes.
func readIdentityFile(path string) ([]byte, map[string]json.RawMessage, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, damaged("it is not a regular file")
	}
	if info.Size() > maxIdentityFileBytes {
		return nil, nil, damaged("it is too large")
	}
	// Open without blocking (a FIFO swapped in now would block a plain open),
	// then check that the open file is the regular file that was checked.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, nil, damaged("it is not a regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxIdentityFileBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(raw) > maxIdentityFileBytes {
		return nil, nil, damaged("it is too large")
	}
	top, err := parseIdentityJSON(raw)
	return raw, top, err
}

// parseIdentityJSON applies the text rules to bytes already read.
func parseIdentityJSON(raw []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) {
		return nil, damaged("it is not UTF-8 text")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, damaged("it is not valid JSON")
	}
	if top == nil {
		return nil, damaged("it is not a JSON object")
	}
	if repeatsMemberName(raw) {
		return nil, damaged("it repeats a member name")
	}
	if hasLoneSurrogateEscape(raw) {
		return nil, damaged("it holds text that is not valid Unicode")
	}
	return top, nil
}

// hasLoneSurrogateEscape reports whether JSON text escapes half of a UTF-16
// surrogate pair on its own (\ud800 with no \udc00..\udfff after it). Go's
// decoder would quietly turn it into U+FFFD; the reference reader refuses it.
func hasLoneSurrogateEscape(raw []byte) bool {
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 >= len(raw) {
				return false
			}
			if raw[i+1] != 'u' {
				i++
				continue
			}
			unit, ok := hexUnit(raw, i+2)
			if !ok {
				return false // malformed; the decoder already refused it
			}
			switch {
			case unit >= 0xD800 && unit <= 0xDBFF:
				low, ok := hexUnit(raw, i+8)
				if i+7 >= len(raw) || raw[i+6] != '\\' || raw[i+7] != 'u' || !ok || low < 0xDC00 || low > 0xDFFF {
					return true
				}
				i += 11
			case unit >= 0xDC00 && unit <= 0xDFFF:
				return true
			default:
				i += 5
			}
		}
	}
	return false
}

func hexUnit(raw []byte, at int) (int, bool) {
	if at+4 > len(raw) {
		return 0, false
	}
	unit := 0
	for _, c := range raw[at : at+4] {
		unit <<= 4
		switch {
		case c >= '0' && c <= '9':
			unit |= int(c - '0')
		case c >= 'a' && c <= 'f':
			unit |= int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			unit |= int(c-'A') + 10
		default:
			return 0, false
		}
	}
	return unit, true
}

// lockedState reads the "encrypted" member, which must be absent, true or
// false. Anything else is damage, never a guess.
func lockedState(top map[string]json.RawMessage) (bool, error) {
	raw, present := top["encrypted"]
	if !present {
		return false, nil
	}
	switch strings.TrimSpace(string(raw)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, damaged("its 'encrypted' member is not true or false")
}

// checkStatedPublicKey requires the top-level "public_key" of an identity file
// to be the Ed25519 public JWK the private key makes.
func checkStatedPublicKey(top map[string]json.RawMessage, seed []byte) error {
	text, ok := stringField(top, "public_key")
	if !ok || text == "" {
		return damaged("it has no public key")
	}
	var jwk map[string]json.RawMessage
	if json.Unmarshal([]byte(text), &jwk) != nil || jwk == nil {
		return damaged("its public key does not match its private key")
	}
	kty, _ := stringField(jwk, "kty")
	crv, _ := stringField(jwk, "crv")
	x, xOK := stringField(jwk, "x")
	if kty != "OKP" || crv != "Ed25519" || !xOK || x != ed25519X(seed) {
		return damaged("its public key does not match its private key")
	}
	return nil
}

var errNoPassphraseEntered = errors.New("no passphrase was entered")

// ed25519X is the JWK "x" (unpadded base64url) of the key a seed makes.
func ed25519X(seed []byte) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
}
