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
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/term"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

const passphraseEnv = "VOUCH_KEY_PASSPHRASE"

// passphraseFromEnv is the passphrase of a locked identity set in the
// environment (VOUCH_KEY_PASSPHRASE). It is then dropped from the
// environment, so nothing started later inherits it. The old name,
// VOUCH_KEY_PASSWORD, is refused at start (checkRemovedEnv).
func passphraseFromEnv() string {
	passphrase := os.Getenv(passphraseEnv)
	os.Unsetenv(passphraseEnv)
	return passphrase
}

// Limits on the scrypt settings a file may ask for, the same in every reader.
// `vouch init` writes N=16384, r=8, p=1, which needs 16 MiB and well under a
// second. The limits keep a crafted file to at most 256 MiB of memory
// (128 * N * r) and a bounded amount of work (N * r * p) before the sidecar can
// say no.
const (
	maxScryptMemory = 256 << 20
	maxScryptWork   = 1 << 24
)

// errWrongPassphrase is returned when the passphrase does not open the file.
// A damaged main key looks the same as a wrong passphrase, as it does in the
// reference reader.
var errWrongPassphrase = errors.New("wrong passphrase, or the file is damaged")

// openLockedIdentity opens the private JWK of a locked identity file and
// returns it with the cipher that opens the file's further keys. The cheap
// checks come first, so a crafted file cannot make the sidecar run scrypt
// before it can say no.
func openLockedIdentity(top map[string]json.RawMessage, passphrase string) (cipher.AEAD, string, error) {
	salt, n, r, p, err := scryptSettings(top)
	if err != nil {
		return nil, "", err
	}
	nonce, sealed, err := lockedBox(top)
	if err != nil {
		return nil, "", err
	}
	key, err := scrypt.Key([]byte(passphrase), salt, n, r, p, chacha20poly1305.KeySize)
	if err != nil {
		return nil, "", err
	}
	defer clear(key)
	return openBox(key, nonce, sealed)
}

// vaultKDF is the "kdf" algorithm of an identity file whose lock the OS vault
// keeps (the macOS Keychain, Windows DPAPI, or the TPM or Secret Service on
// Linux). `vouch init` saves a new identity this way when no passphrase is
// given.
const vaultKDF = "os-vault"

// vaultParams is the "kdf" params of an identity file locked by the OS vault,
// or nil when the file is locked some other way.
func vaultParams(top map[string]json.RawMessage) json.RawMessage {
	var kdf map[string]json.RawMessage
	if json.Unmarshal(top["kdf"], &kdf) != nil || kdf == nil {
		return nil
	}
	if algo, ok := stringField(kdf, "algo"); !ok || algo != vaultKDF {
		return nil
	}
	if params, ok := kdf["params"]; ok {
		return params
	}
	return json.RawMessage("null")
}

// openVaultIdentity opens a locked identity file with the lock the OS vault
// keeps for it. The Rust core asks the vault, the same code every SDK runs;
// a refusal says why in plain words, such as a locked keyring.
func openVaultIdentity(top map[string]json.RawMessage, did string, params json.RawMessage) (cipher.AEAD, string, error) {
	nonce, sealed, err := lockedBox(top)
	if err != nil {
		return nil, "", err
	}
	answer, err := core.IdentityStore(map[string]any{"fn": "vaultGet", "did": did, "params": params})
	if err != nil {
		return nil, "", err
	}
	defer clear(answer)
	var got struct {
		KeyB64  string `json:"keyB64"`
		Refusal string `json:"refusal"`
	}
	if err := json.Unmarshal(answer, &got); err != nil {
		return nil, "", errors.New("the OS vault gave an answer this release cannot read")
	}
	if got.Refusal != "" {
		return nil, "", errors.New(got.Refusal)
	}
	key, err := base64.StdEncoding.DecodeString(got.KeyB64)
	got.KeyB64 = ""
	if err != nil || len(key) != chacha20poly1305.KeySize {
		return nil, "", errors.New("the OS vault gave back a lock that is not 32 bytes")
	}
	defer clear(key)
	aead, privateText, err := openBox(key, nonce, sealed)
	if errors.Is(err, errWrongPassphrase) {
		return nil, "", fmt.Errorf("the identity %s: the lock the OS vault keeps does not open it, so it "+
			"was changed, or its lock was replaced", shownDID(did))
	}
	return aead, privateText, err
}

// lockedBox reads the nonce and sealed text of a locked file's private key.
func lockedBox(top map[string]json.RawMessage) ([]byte, []byte, error) {
	var box map[string]json.RawMessage
	if err := json.Unmarshal(top["cipher"], &box); err != nil || box == nil {
		return nil, nil, damaged("its locked key is missing")
	}
	nonceText, ok := stringField(box, "nonce")
	sealedText, sealedOK := stringField(box, "ciphertext")
	if !ok || !sealedOK {
		return nil, nil, damaged("its locked key is missing")
	}
	nonce, nonceOK := canonicalBase64(nonceText)
	sealed, sealedOK := canonicalBase64(sealedText)
	if !nonceOK || !sealedOK {
		return nil, nil, damaged("its locked key is malformed")
	}
	return nonce, sealed, nil
}

// openBox opens a locked file's private key with key, and returns the cipher
// that opens its further keys.
func openBox(key, nonce, sealed []byte) (cipher.AEAD, string, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, "", err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, "", errWrongPassphrase
	}
	plain, err := aead.Open(nil, nonce, sealed, nil)
	// The plaintext is the private JWK as UTF-8 text; anything else reads as a
	// failed decryption, as in the reference reader.
	if err != nil || !utf8.Valid(plain) {
		return nil, "", errWrongPassphrase
	}
	return aead, string(plain), nil
}

// scryptSettings reads the salt and cost a locked file names, by exact member
// names, in the reference reader's order: n, r and p must be whole numbers
// (any size), n a power of two of at least 2, r and p at least 1, and n below
// 2^(16r) as scrypt (RFC 7914) requires, which OpenSSL and Node enforce and
// Go's scrypt does not; then the memory and work they ask for are limited.
func scryptSettings(top map[string]json.RawMessage) (salt []byte, n, r, p int, err error) {
	malformed := damaged("its passphrase settings are malformed")
	var kdf map[string]json.RawMessage
	if json.Unmarshal(top["kdf"], &kdf) != nil || kdf == nil {
		return nil, 0, 0, 0, malformed
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(kdf["params"], &params) != nil || params == nil {
		return nil, 0, 0, 0, malformed
	}
	bigN, nOK := wholeNumber(params, "n")
	bigR, rOK := wholeNumber(params, "r")
	bigP, pOK := wholeNumber(params, "p")
	if !nOK || !rOK || !pOK {
		return nil, 0, 0, 0, malformed
	}
	one := big.NewInt(1)
	two := big.NewInt(2)
	nMinusOne := new(big.Int).Sub(bigN, one)
	if bigN.Cmp(two) < 0 || new(big.Int).And(bigN, nMinusOne).Sign() != 0 || bigR.Cmp(one) < 0 || bigP.Cmp(one) < 0 {
		return nil, 0, 0, 0, malformed
	}
	// 16r < 64 and n >= 2^(16r).
	if bigR.Cmp(big.NewInt(4)) < 0 && bigN.Cmp(new(big.Int).Lsh(one, uint(16*bigR.Int64()))) >= 0 {
		return nil, 0, 0, 0, malformed
	}
	// scrypt keeps 128*N*r bytes for its table and 128*r*p for its blocks;
	// both are limited, and so is the work N*r*p.
	product := func(values ...*big.Int) *big.Int {
		out := big.NewInt(1)
		for _, v := range values {
			out.Mul(out, v)
		}
		return out
	}
	block := big.NewInt(128)
	if product(block, bigN, bigR).Cmp(big.NewInt(maxScryptMemory)) > 0 ||
		product(block, bigR, bigP).Cmp(big.NewInt(maxScryptMemory)) > 0 ||
		product(bigN, bigR, bigP).Cmp(big.NewInt(maxScryptWork)) > 0 {
		return nil, 0, 0, 0, damaged("its passphrase settings ask for too much memory or time")
	}
	saltText, ok := stringField(params, "salt")
	if !ok {
		return nil, 0, 0, 0, malformed
	}
	if salt, ok = canonicalBase64(saltText); !ok {
		return nil, 0, 0, 0, malformed
	}
	return salt, int(bigN.Int64()), int(bigR.Int64()), int(bigP.Int64()), nil
}

// canonicalBase64 decodes standard, padded base64 written the one canonical way.
func canonicalBase64(text string) ([]byte, bool) {
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != text {
		return nil, false
	}
	return raw, true
}

// wholeNumber reads a member that must be a JSON whole number, such as 16384,
// of any size, as Python's int. 16384.0, "16384" and true are refused, as the
// reference reader refuses them.
func wholeNumber(object map[string]json.RawMessage, name string) (*big.Int, bool) {
	text := strings.TrimSpace(string(object[name]))
	digits := strings.TrimPrefix(text, "-")
	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		return nil, false
	}
	return new(big.Int).SetString(text, 10)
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
// controlling terminal, without echoing it. It is nil when the sidecar has no
// terminal to ask on, as in a container or a service. Ctrl-C at the prompt
// puts the terminal back as it was.
func terminalPassphrase() func(did string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return nil
		}
		tty = os.Stdin
	}
	fd := int(tty.Fd())
	if !term.IsTerminal(fd) {
		return nil
	}
	return func(did string) (string, error) {
		state, err := term.GetState(fd)
		if err != nil {
			return "", err
		}
		interrupted := make(chan os.Signal, 1)
		signal.Notify(interrupted, os.Interrupt, syscall.SIGTERM)
		done := make(chan struct{})
		go func() {
			select {
			case <-interrupted:
				_ = term.Restore(fd, state)
				fmt.Fprintln(tty)
				fmt.Fprintln(os.Stderr, "vouch-sidecar:", errNoPassphraseEntered)
				fmt.Fprintln(os.Stderr, startupHelpLine(errNoPassphraseEntered.Error()))
				os.Exit(1)
			case <-done:
			}
		}()
		defer func() {
			signal.Stop(interrupted)
			close(done)
		}()
		fmt.Fprintf(tty, "Passphrase for %s: ", did)
		typed, err := term.ReadPassword(fd)
		fmt.Fprintln(tty)
		if err != nil {
			return "", err
		}
		return string(typed), nil
	}
}
