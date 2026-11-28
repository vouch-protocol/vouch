package main

// Opening identity files that `vouch init` locked with a passphrase.
//
// A locked file keeps its Ed25519 private key (a JWK) encrypted with
// ChaCha20-Poly1305 under a key that scrypt derives from the passphrase. Every
// further private key, such as the ML-DSA-44 key in "#key-2", is encrypted
// under the same derived key with its own nonce, and bound to the DID, the
// slot, the algorithm and the stated public key. This file mirrors the
// reference reader, KeyManager.load_identity in vouch/keys.py.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/term"
)

const passphraseEnv = "VOUCH_KEY_PASSPHRASE"

// Limits on the scrypt settings a file may ask for. `vouch init` writes
// N=16384, r=8, p=1. The limits stop a crafted file from making the sidecar
// spend gigabytes of memory or minutes of time before it can say no.
const (
	maxScryptN = 1 << 20
	maxScryptR = 32
	maxScryptP = 16
)

// errWrongPassphrase is returned when the passphrase does not open the file.
// A damaged main key looks the same as a wrong passphrase, as it does in the
// reference reader.
var errWrongPassphrase = errors.New("wrong passphrase, or the file is damaged")

// openLockedIdentity reads the keys of a locked identity file.
func openLockedIdentity(top map[string]json.RawMessage, did, passphrase string) ([]byte, *mldsa44.PrivateKey, error) {
	key, err := deriveFileKey(top, passphrase)
	if err != nil {
		return nil, nil, err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, nil, err
	}

	var box map[string]json.RawMessage
	if err := json.Unmarshal(top["cipher"], &box); err != nil || box == nil {
		return nil, nil, damaged("its locked key is missing")
	}
	nonceText, ok := stringField(box, "nonce")
	sealedText, sealedOK := stringField(box, "ciphertext")
	if !ok || !sealedOK {
		return nil, nil, damaged("its locked key is missing")
	}
	nonce, err := base64.StdEncoding.DecodeString(nonceText)
	if err != nil || len(nonce) != aead.NonceSize() {
		return nil, nil, errWrongPassphrase
	}
	sealed, err := base64.StdEncoding.DecodeString(sealedText)
	if err != nil {
		return nil, nil, errWrongPassphrase
	}
	plain, err := aead.Open(nil, nonce, sealed, nil)
	if err != nil {
		return nil, nil, errWrongPassphrase
	}

	// The plaintext is the private JWK. Read it through the same checks as an
	// unlocked file's "private_key" member.
	inner, err := json.Marshal(string(plain))
	if err != nil {
		return nil, nil, err
	}
	seed, err := ed25519FromKeyFile(map[string]json.RawMessage{"private_key": inner})
	if err != nil {
		return nil, nil, err
	}
	pq, err := postQuantumKey(top, aead)
	if err != nil {
		return nil, nil, err
	}
	return seed, pq, nil
}

// deriveFileKey runs scrypt with the settings the file names.
func deriveFileKey(top map[string]json.RawMessage, passphrase string) ([]byte, error) {
	var kdf struct {
		Params map[string]json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(top["kdf"], &kdf); err != nil || kdf.Params == nil {
		return nil, damaged("its passphrase settings are missing")
	}
	n, nOK := wholeNumber(kdf.Params, "n")
	r, rOK := wholeNumber(kdf.Params, "r")
	p, pOK := wholeNumber(kdf.Params, "p")
	saltText, saltOK := stringField(kdf.Params, "salt")
	if !nOK || !rOK || !pOK || !saltOK {
		return nil, damaged("its passphrase settings are missing")
	}
	if n < 2 || n > maxScryptN || n&(n-1) != 0 || r < 1 || r > maxScryptR || p < 1 || p > maxScryptP {
		return nil, damaged("its passphrase settings are out of range")
	}
	salt, err := base64.StdEncoding.DecodeString(saltText)
	if err != nil {
		return nil, damaged("its passphrase settings are missing")
	}
	return scrypt.Key([]byte(passphrase), salt, n, r, p, chacha20poly1305.KeySize)
}

// wholeNumber reads a member that must be written as a whole number, such as
// 16384. The reference reader refuses 16384.0 or "16384", and so does this.
func wholeNumber(object map[string]json.RawMessage, name string) (int, bool) {
	raw := strings.TrimSpace(string(object[name]))
	if raw == "" || len(raw) > 10 || strings.Trim(raw, "0123456789") != "" {
		return 0, false
	}
	number, err := strconv.Atoi(raw)
	if err != nil || number > math.MaxInt32 {
		return 0, false
	}
	return number, true
}

// rowBinding is what a locked key row is bound to. It is the exact bytes the
// reference writer feeds to ChaCha20-Poly1305 as associated data:
// json.dumps({"did", "id", "alg", "public_key"}, sort_keys=True,
// separators=(",", ":")), which escapes every character outside ASCII.
func rowBinding(did, id, alg, public string) []byte {
	var b strings.Builder
	b.WriteString(`{"alg":`)
	writePythonJSONString(&b, alg)
	b.WriteString(`,"did":`)
	writePythonJSONString(&b, did)
	b.WriteString(`,"id":`)
	writePythonJSONString(&b, id)
	b.WriteString(`,"public_key":`)
	writePythonJSONString(&b, public)
	b.WriteString(`}`)
	return []byte(b.String())
}

// writePythonJSONString writes s the way Python's json.dumps does with its
// default ensure_ascii=True. Go's encoding/json differs: it escapes <, > and &
// and leaves other characters as UTF-8.
func writePythonJSONString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r < 0x20 || (r >= 0x7f && r <= 0xffff):
			fmt.Fprintf(b, `\u%04x`, r)
		case r > 0xffff:
			first, second := utf16.EncodeRune(r)
			fmt.Fprintf(b, `\u%04x\u%04x`, first, second)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}

// terminalPassphrase asks for the passphrase of a locked identity on the
// terminal, without echoing it. It is nil when the sidecar has no terminal to
// ask on, as in a container or a service.
func terminalPassphrase() func(did string) (string, error) {
	in := int(os.Stdin.Fd())
	if !term.IsTerminal(in) {
		return nil
	}
	return func(did string) (string, error) {
		fmt.Fprintf(os.Stderr, "Passphrase for %s: ", did)
		typed, err := term.ReadPassword(in)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(typed), nil
	}
}
