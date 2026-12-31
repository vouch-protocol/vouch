package main

// Reading identity files by the rules every reader shares (the Python
// reference KeyManager in vouch/keys.py, the TypeScript keystore and this
// sidecar), so the three never disagree on which key a file holds.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pyjson"
)

// maxIdentityFileBytes bounds an identity file. `vouch init` writes about 6 KB.
const maxIdentityFileBytes = 1 << 20

// maxJSONDepth is how deeply identity files, key files, the JWK texts inside
// them and allow-lists may nest objects and lists. Requests use the same limit.
const maxJSONDepth = 64

const (
	tooDeepFileText   = "it is nested too deeply (more than 64 levels)"
	numberTooLongText = "it holds a number that is too long"
	notJSONFileText   = "it is not valid JSON"
	notUTF8FileText   = "it is not UTF-8 text"
)

// identityFileRules are the JSON rules for identity and key files: no NaN or
// Infinity, no repeated member names, no whole number longer than 4300
// digits, at most 64 levels.
var identityFileRules = pyjson.Options{MaxDepth: maxJSONDepth, ShapeBeforeUnicode: true}

// jwkTextRules are the rules for a JWK held as text inside an identity file.
// The reference reads it with json.loads, where a repeated member keeps its
// last copy.
var jwkTextRules = pyjson.Options{MaxDepth: maxJSONDepth, AllowRepeats: true, ShapeBeforeUnicode: true}

// damageError says an identity file is damaged, in the reference reader's
// words: "identity file is damaged: <what>", or for a saved further key
// "saved <level> <what>", such as "saved ML-DSA-44 <what>".
type damageError struct{ text, what string }

func (e *damageError) Error() string { return e.text }

func damaged(what string) error { return &damageError{"identity file is damaged: " + what, what} }

// savedKeyDamaged is the reference reader's damage for a saved ML-DSA key of
// the level alg names.
func savedKeyDamaged(alg, what string) error { return &damageError{"saved " + alg + " " + what, what} }

// isDamage reports whether err says a file is damaged.
func isDamage(err error) bool {
	var damage *damageError
	return errors.As(err, &damage)
}

// identityError says what is wrong with the keystore identity for did, as the
// Python sidecar says it.
func identityError(did string, err error) error {
	if isDamage(err) {
		return fmt.Errorf("the identity for %s is damaged: %w", shownDID(did), err)
	}
	return fmt.Errorf("cannot read the identity for %s: %w", shownDID(did), plainError(err))
}

// keyFileError says what is wrong with the --key file, as the Python sidecar
// says it.
func keyFileError(err error) error {
	if isDamage(err) {
		return fmt.Errorf("the key file is damaged: %w", err)
	}
	return fmt.Errorf("cannot read the key file: %w", plainError(err))
}

// plainError drops the path an os error repeats, and writes a system error
// as Python's strerror does ("No such file or directory").
func plainError(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if text := errno.Error(); text != "" {
			return errors.New(strings.ToUpper(text[:1]) + text[1:])
		}
	}
	return err
}

// readIdentityFile reads a regular file (never through a link) of at most
// 1 MiB that holds UTF-8 JSON text, an object, by identityFileRules. When
// private is set, the open file must also pass checkOpenedPrivateFile
// before anything is read from it.
func readIdentityFile(path string, private bool) ([]byte, map[string]json.RawMessage, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		// Not even opened: opening a device or a FIFO can have effects.
		return nil, nil, damaged("it is not a regular file")
	}
	if info.Size() > maxIdentityFileBytes {
		return nil, nil, damaged("it is too large")
	}
	// Open without following a link and without blocking (a FIFO swapped in
	// now would block a plain open), then check that the open file is the
	// regular file that was checked.
	file, err := os.OpenFile(path, os.O_RDONLY|noFollowFlags, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, nil, damaged("it is not a regular file")
	}
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !opened.Mode().IsRegular() {
		return nil, nil, damaged("it is not a regular file")
	}
	if !os.SameFile(info, opened) {
		return nil, nil, damaged("it was replaced while it was being read")
	}
	if private {
		if err := checkOpenedPrivateFile(opened); err != nil {
			return nil, nil, err
		}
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

// parseIdentityJSON applies the text rules to bytes already read, with the
// reference reader's texts, in its order.
func parseIdentityJSON(raw []byte) (map[string]json.RawMessage, error) {
	switch pyjson.Check(raw, identityFileRules) {
	case pyjson.None:
	case pyjson.TooDeep:
		return nil, damaged(tooDeepFileText)
	case pyjson.NotUTF8:
		return nil, damaged(notUTF8FileText)
	case pyjson.NumberTooLong:
		return nil, damaged(numberTooLongText)
	case pyjson.Repeat:
		return nil, damaged("it repeats a member name")
	case pyjson.NotObject:
		return nil, damaged("it is not a JSON object")
	case pyjson.NotUnicode:
		return nil, damaged("it holds text that is not valid Unicode")
	default:
		return nil, damaged(notJSONFileText)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return nil, damaged(notJSONFileText)
	}
	return top, nil
}

// jwkTextProblem checks a JWK held as text by jwkTextRules. It returns the
// damage for text nested too deeply or holding a number too long to read,
// notJSON for text that is not JSON, and nil otherwise (the caller then reads
// the members).
func jwkTextProblem(text string, notJSON error) error {
	switch pyjson.Check([]byte(text), jwkTextRules) {
	case pyjson.TooDeep:
		return damaged(tooDeepFileText)
	case pyjson.NumberTooLong:
		return damaged(numberTooLongText)
	case pyjson.NotJSON, pyjson.NotUTF8, pyjson.Repeat, pyjson.NumberOutOfRange:
		return notJSON
	}
	return nil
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

// checkEd25519Halves is the reference reader's check of an identity file's
// Ed25519 key (vouch.keys._check_ed25519_halves): both JWK texts are read as
// strictly as the file, the private JWK's "d" must be a 32-byte seed, and the
// stated public JWK, and "x" in the private JWK when there is one, must be the
// key that seed makes. It returns the seed.
func checkEd25519Halves(privateText, publicText string) ([]byte, error) {
	cannotRead := damaged("its Ed25519 key cannot be read")
	if err := jwkTextProblem(privateText, cannotRead); err != nil {
		return nil, err
	}
	if err := jwkTextProblem(publicText, cannotRead); err != nil {
		return nil, err
	}
	var private, public map[string]json.RawMessage
	if json.Unmarshal([]byte(privateText), &private) != nil || private == nil {
		return nil, cannotRead
	}
	d, ok := stringField(private, "d")
	if !ok {
		return nil, cannotRead
	}
	seed, err := decodeBase64URL(d)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, cannotRead
	}
	x := ed25519X(seed)
	mismatch := damaged("its public key does not match its private key")
	if json.Unmarshal([]byte(publicText), &public) != nil || public == nil {
		return nil, mismatch
	}
	kty, _ := stringField(public, "kty")
	crv, _ := stringField(public, "crv")
	statedX, xOK := stringField(public, "x")
	if kty != "OKP" || crv != "Ed25519" || !xOK || statedX != x {
		return nil, mismatch
	}
	if _, present := private["x"]; present {
		if privateX, ok := stringField(private, "x"); !ok || privateX != x {
			return nil, mismatch
		}
	}
	return seed, nil
}

var errNoPassphraseEntered = errors.New("no passphrase was entered")

// ed25519X is the JWK "x" (unpadded base64url) of the key a seed makes.
func ed25519X(seed []byte) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
}
