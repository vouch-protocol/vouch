package main

import (
	"bytes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pyjson"
	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Where the signing key came from. Reported on /health and in the startup log.
const (
	keyFromFile     = "key file"
	keyFromEnv      = "environment"
	keyFromKeystore = "keystore"
	keyEphemeral    = "ephemeral"
)

// identity is the agent this sidecar signs as, and the key it signs with.
type identity struct {
	did    string
	seed   []byte
	source string

	// mldsa44 is the identity's saved post-quantum key, from the "#key-2" row
	// of its identity file. nil when the key source carries none.
	mldsa44 *mldsa44.PrivateKey

	// slhdsa128 is the identity's saved SLH-DSA-SHA2-128s secret key (64
	// bytes), from its "#key-3" key. nil when the key source carries none.
	slhdsa128 []byte

	// fileNamesIdentity is true when a --key file names its own DID (an
	// identity file from the keystore), false for a bare JWK.
	fileNamesIdentity bool

	// hasKeyList is true when the identity file has a key list. Such a file
	// without a post-quantum key has been altered, so the upgrade advice does
	// not apply to it.
	hasKeyList bool
}

// keyOptions is everything that can say which identity to use.
type keyOptions struct {
	did         string    // --did; may be empty when the key source names the DID
	envDID      string    // VOUCH_DID: the identity to use when --did is not given
	keyPath     string    // a key file, or keyring:<did> (--key or VOUCH_KEY)
	inlineKey   string    // a private Multikey or a key file given as VOUCH_KEY itself
	keystoreDir string    // where `vouch init` saves identities; "" when unknown
	random      io.Reader // source of the ephemeral key

	// ephemeral is true for a throwaway key (--key ephemeral or
	// VOUCH_KEY=ephemeral[:<domain>]): the DID is then --did, VOUCH_DID,
	// did:web:<ephemeralDomain>, or else the key's own did:key.
	ephemeral       bool
	ephemeralDomain string

	// passphrase is VOUCH_KEY_PASSPHRASE. It opens a locked identity in the
	// keystore. When it is set, an unlocked file is refused, so a locked file
	// swapped for an unlocked one is noticed instead of used.
	passphrase string
	// askPassphrase asks the person at the terminal for the passphrase of a
	// locked identity. nil when no one can be asked.
	askPassphrase func(did string) (string, error)
}

// resolveIdentity works out which agent to sign as and loads its key.
//
// With nothing configured it looks in the keystore, the folder where
// `vouch init` saves identities: the identity for --did, or the only identity
// there when --did is not given. A key named by --key or VOUCH_KEY (a key
// file, keyring:<did>, or the key itself) takes its place, and ephemeral
// swaps in a random key for one run. When none of
// these yields a key, startup fails: the sidecar never invents a lasting key.
func resolveIdentity(o keyOptions) (identity, error) {
	id, err := resolveIdentityKey(o)
	if err != nil {
		return identity{}, err
	}
	// A did:key names its own key. One that names a different key would make
	// every credential fail to verify.
	if strings.HasPrefix(id.did, "did:key:") {
		own, err := signer.DIDKeyFromEd25519(ed25519.NewKeyFromSeed(id.seed).Public().(ed25519.PublicKey))
		if err != nil {
			return identity{}, err
		}
		if id.did != own {
			return identity{}, fmt.Errorf("--did %s is the did:key of a different key; this key's did:key is %s", shownDID(id.did), own)
		}
	}
	return id, nil
}

// resolveIdentityKey finds the identity and its key; resolveIdentity checks it.
func resolveIdentityKey(o keyOptions) (identity, error) {
	switch {
	case o.keyPath != "" && o.inlineKey != "":
		return identity{}, fmt.Errorf("set only one of --key and %s", keyEnv)

	case strings.HasPrefix(o.keyPath, keyringPrefix):
		return identityFromKeyring(strings.TrimPrefix(o.keyPath, keyringPrefix), o.did)

	case o.keyPath != "":
		top, err := readKeyFile(o.keyPath)
		if err != nil {
			return identity{}, err
		}
		id, err := keyFileIdentity(top)
		if err != nil {
			return identity{}, err
		}
		if id.did, err = reconcileDID(o.did, id.did); err != nil {
			return identity{}, err
		}
		return id, nil

	case o.inlineKey != "":
		return inlineIdentity(o.inlineKey, chosenDID(o))

	case o.ephemeral:
		seed := make([]byte, ed25519.SeedSize)
		if _, err := io.ReadFull(o.random, seed); err != nil {
			return identity{}, fmt.Errorf("generate a random key: %w", err)
		}
		did, err := ephemeralDID(o, seed)
		if err != nil {
			return identity{}, err
		}
		return identity{did: did, seed: seed, source: keyEphemeral}, nil

	default:
		return identityFromKeystore(o.keystoreDir, chosenDID(o), o.passphrase, o.askPassphrase)
	}
}

// ephemeralDID is the DID a throwaway key signs as: --did, then VOUCH_DID,
// then did:web:<domain>, then the key's own did:key.
func ephemeralDID(o keyOptions, seed []byte) (string, error) {
	did := chosenDID(o)
	if o.ephemeralDomain != "" {
		web := "did:web:" + strings.ReplaceAll(o.ephemeralDomain, ":", "%3A")
		if did != "" && did != web {
			return "", fmt.Errorf("ephemeral:%s signs as %s, but the DID given is %s", o.ephemeralDomain, web, shownDID(did))
		}
		did = web
	}
	if did == "" {
		return signer.DIDKeyFromEd25519(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	}
	return did, nil
}

// inlineIdentity reads a key given as the value of VOUCH_KEY: a key file's
// JSON text, or a private Ed25519 Multikey ("z3u2..."). It signs as did (from
// --did or VOUCH_DID), else the DID the key file names, else the key's own
// did:key. Errors never echo the value.
func inlineIdentity(text, did string) (identity, error) {
	if strings.HasPrefix(text, "{") {
		id, err := parseKeyFile([]byte(text))
		if err != nil {
			return identity{}, fmt.Errorf("%s: the inline value is not a key file (%w)", keyEnv, err)
		}
		if id.did, err = reconcileDID(did, id.did); err != nil {
			return identity{}, err
		}
		id.source = keyFromEnv
		return id, nil
	}
	algorithm, seed, err := signer.DecodeSecretMultikey(text)
	if err != nil || algorithm != "Ed25519" {
		return identity{}, fmt.Errorf("%s holds no private Ed25519 Multikey: give a key file path, "+
			"keyring:<did>, kms:..., ephemeral, or the key itself (z3u2...)", keyEnv)
	}
	if did == "" {
		if did, err = signer.DIDKeyFromEd25519(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)); err != nil {
			return identity{}, err
		}
	}
	return identity{did: did, seed: seed, source: keyFromEnv}, nil
}

// chosenDID is --did, or VOUCH_DID when --did is not given. As in the Python
// sidecar, it names the saved identity and the DID of a key given inline in
// VOUCH_KEY; a --key file takes the DID from --did only.
func chosenDID(o keyOptions) string {
	if o.did != "" {
		return o.did
	}
	return o.envDID
}

// reconcileDID settles the DID when both the command line and the key file may
// name one. They have to agree.
func reconcileDID(flagDID, fileDID string) (string, error) {
	switch {
	case flagDID == "" && fileDID == "":
		return "", errors.New("--did is required: this key file does not name an identity")
	case flagDID == "":
		return fileDID, nil
	case fileDID == "" || fileDID == flagDID:
		return flagDID, nil
	default:
		return "", fmt.Errorf("the key file is for %s, but --did is %s", shownDID(fileDID), shownDID(flagDID))
	}
}

// ---------------------------------------------------------------------------
// Keystore
// ---------------------------------------------------------------------------

// defaultKeystoreDir is where `vouch init` and `vouch onboard` save identities:
// the folder keys in $VOUCH_DIR, default ~/.vouch.
func defaultKeystoreDir() string {
	dir, err := policy.VouchDir(os.Getenv)
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "keys")
}

// isFolder says whether path is a folder, or a link to one.
func isFolder(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// identityFromKeystore loads the identity for did, or the only identity in the
// keystore when did is empty. A locked identity is opened with passphrase, or
// with what ask returns when passphrase is empty.
func identityFromKeystore(dir, did, passphrase string, ask func(string) (string, error)) (identity, error) {
	if dir == "" {
		return identity{}, noKeyError(did, dir)
	}
	// As in the reference: something in the keystore's place that is not a
	// folder (a file, a link that leads nowhere or loops) is said so. A
	// folder that is not there yet holds no identity.
	if !isFolder(dir) {
		// Looked at once more: another process may have made it since.
		_, err := os.Lstat(dir)
		if err == nil && !isFolder(dir) {
			return identity{}, fmt.Errorf(
				"cannot use the keystore %s: it is not a folder, or it is a link that loops or leads nowhere", dir,
			)
		}
		if errors.Is(err, fs.ErrPermission) {
			return identity{}, fmt.Errorf("cannot use the keystore %s: %w", dir, plainError(err))
		}
	}
	if did == "" {
		found := listKeystore(dir)
		switch len(found) {
		case 0:
			if err := keystoreProblem(dir); err != nil {
				return identity{}, err
			}
			return identity{}, noKeyError("", dir)
		case 1:
			did = found[0]
		default:
			return identity{}, fmt.Errorf(
				"several identities found (%s): choose one with --did", strings.Join(found, ", "),
			)
		}
	}

	path, err := keystorePath(dir, did)
	if path != "" {
		if err := linkProblem(path); err != nil {
			return identity{}, err
		}
	}
	if err != nil {
		// A DID that makes no usable file name has no saved identity.
		return identity{}, noKeyError(did, dir)
	}
	// As in the reference (os.path.lexists), a path that cannot even be
	// looked at, such as a link inside a loop of links, holds no identity.
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrPermission) {
		return identity{}, identityError(did, err)
	} else if err != nil {
		return identity{}, noKeyError(did, dir)
	}
	_, top, err := readIdentityFile(path, true)
	if errors.Is(err, os.ErrNotExist) {
		return identity{}, noKeyError(did, dir)
	}
	var private *privateFileError
	if errors.As(err, &private) {
		return identity{}, errors.New(private.aboutIdentity(path))
	}
	if err != nil {
		return identity{}, identityError(did, err)
	}
	// Different DIDs can share a file name, so the file has to name this exact
	// DID before its key is used for it.
	if fileDID, _ := stringField(top, "id"); fileDID != did {
		return identity{}, fmt.Errorf("the keystore file for %s names a different identity", shownDID(did))
	}
	public, ok := stringField(top, "public_key")
	if !ok || public == "" {
		return identity{}, identityError(did, damaged("it has no public key"))
	}
	locked, err := lockedState(top)
	if err != nil {
		return identity{}, identityError(did, err)
	}

	// The reference reader's order: open the private JWK, check it against
	// the stated public key, then read the further keys.
	var privateText string
	var sealed cipher.AEAD
	if locked {
		if passphrase == "" && ask != nil {
			if passphrase, err = ask(did); err != nil {
				return identity{}, fmt.Errorf("read the passphrase for %s: %w", shownDID(did), err)
			}
		}
		if passphrase == "" {
			return identity{}, fmt.Errorf(
				"the identity for %s is locked with a passphrase. Run the sidecar in a terminal "+
					"to be asked for it, or set %s", did, passphraseEnv,
			)
		}
		sealed, privateText, err = openLockedIdentity(top, passphrase)
		if errors.Is(err, errWrongPassphrase) {
			return identity{}, fmt.Errorf("wrong passphrase for %s", shownDID(did))
		}
		if err != nil {
			return identity{}, identityError(did, err)
		}
	} else {
		if passphrase != "" {
			return identity{}, fmt.Errorf(
				"the identity file for %s is not locked, but a passphrase was given. If it was "+
					"saved without a passphrase, unset %s. Otherwise it may have been replaced; "+
					"check it before using it", did, passphraseEnv,
			)
		}
		if _, present := top["private_key"]; !present {
			return identity{}, identityError(did, damaged("it has no private key"))
		}
		// `vouch init` writes the private JWK as a JSON string; the reference
		// reader takes nothing else here.
		var isText bool
		if privateText, isText = stringField(top, "private_key"); !isText {
			return identity{}, identityError(did, damaged("its Ed25519 key cannot be read"))
		}
	}
	seed, err := checkEd25519Halves(privateText, public)
	if err != nil {
		return identity{}, identityError(did, err)
	}
	pq, err := postQuantumKey(top, sealed)
	if err != nil {
		return identity{}, identityError(did, err)
	}
	slh, err := slhdsa128SavedKey(top, sealed)
	if err != nil {
		return identity{}, identityError(did, err)
	}
	// Then the sidecar's own check of the private JWK, as in the reference.
	jwk, err := privateJWKFromText(privateText)
	if err == nil {
		_, err = checkedPrivateJWK(jwk)
	}
	if err != nil {
		return identity{}, err
	}
	_, hasKeyList := top["keys"]
	return identity{did: did, seed: seed, source: keyFromKeystore, mldsa44: pq, slhdsa128: slh, hasKeyList: hasKeyList}, nil
}

// didShape is the shape of a DID (W3C DID syntax, with a path or fragment
// allowed). privateKeyStart is how a private Multikey begins.
var (
	didShape        = regexp.MustCompile(`^did:[a-z0-9]+:[A-Za-z0-9._:%/#-]{1,512}$`)
	privateKeyStart = regexp.MustCompile(`(^|[^A-Za-z0-9])(z3u2|zHF[TU]|unS[YZab])`)
)

// shownDID is a DID as a message shows it. A value that is not shaped like a
// DID, such as a key pasted after --did by mistake, is never repeated: the
// message says what it is instead, as the Python sidecar hides it.
func shownDID(value string) string {
	if didShape.MatchString(value) && !privateKeyStart.MatchString(value) {
		return value
	}
	return "the value given (not a DID)"
}

// grantKeyShape is something in a setting that may be a key: the start of a
// private Multikey, the name of a seed setting, a run of 64 hex letters, a
// run of 43 base64url letters, JSON, or 43 base64 letters and "=".
var grantKeyShape = regexp.MustCompile(`(z3u2|zHF[TU]|unS[YZab])|(?i:seed|private)|[0-9a-fA-F]{64}|[A-Za-z0-9_-]{43}|[{\[]|[A-Za-z0-9+/]{43}=`)

// grantStdRun is a run of base64 letters. One with a "+" in it, which a path
// seldom has, may be a key.
var grantStdRun = regexp.MustCompile(`[A-Za-z0-9+/]{43,}`)

// grantWhole is a whole value as long as a key in base64 or base64url.
var grantWhole = regexp.MustCompile(`^(?:[A-Za-z0-9+/_=-]{86,88}|[A-Za-z0-9+/_=-]{43,44})$`)

// settingMayHoldKey is true when the value of a setting that names a file may
// be a key pasted in by mistake. The Python and TypeScript SDKs use the same
// rule.
func settingMayHoldKey(value string) bool {
	if grantKeyShape.MatchString(value) || grantWhole.MatchString(strings.TrimSpace(value)) {
		return true
	}
	for _, run := range grantStdRun.FindAllString(value, -1) {
		if strings.Contains(run, "+") {
			return true
		}
	}
	return false
}

// shownSetting is the value of a setting that names a file, such as
// VOUCH_GRANT, as the log shows it. A value that may hold a key pasted in by
// mistake is never repeated, as the Python SDK hides it.
func shownSetting(value string) string {
	if settingMayHoldKey(value) {
		return "the value given (it may hold a key, so it is not shown)"
	}
	return value
}

// quotedDID is shownDID in quotes when it is a DID.
func quotedDID(value string) string {
	shown := shownDID(value)
	if shown != value {
		return shown
	}
	return strconv.Quote(value)
}

func noKeyError(did, dir string) error {
	if dir != "" {
		dir = " in " + dir
	}
	if did == "" {
		return fmt.Errorf(
			"no signing key found%s: create an identity with `vouch init`, "+
				"or name a key with --key or VOUCH_KEY. For local testing, VOUCH_KEY=ephemeral uses a throwaway key", dir,
		)
	}
	return fmt.Errorf(
		"no signing key for %s%s: create it with `vouch init`, or name a key with --key or VOUCH_KEY. "+
			"For local testing, VOUCH_KEY=ephemeral uses a throwaway key", shownDID(did), dir,
	)
}

// keystorePath is the file `vouch init` uses for a DID: every character outside
// letters, digits, dot, underscore and hyphen becomes a hyphen. The name can
// therefore never contain a path separator. A path that leads elsewhere comes
// with the error, for telling what is there.
func keystorePath(dir, did string) (string, error) {
	var b strings.Builder
	for _, r := range did {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), ".")
	if name == "" {
		return "", fmt.Errorf("%s is not a usable identity name", quotedDID(did))
	}
	path := filepath.Join(dir, name+".json")
	// As in the reference reader, the file must resolve inside the keystore:
	// a link that leads elsewhere is not an identity saved there.
	if filepath.Dir(realpathLoose(path)) != realpathLoose(dir) {
		return path, fmt.Errorf("the keystore file for %s leads outside the keystore", quotedDID(did))
	}
	return path, nil
}

// realpathLoose finds a path's real path the way Python's os.path.realpath
// does (posixpath._joinrealpath): component by component, each link followed
// before the ".." after it applies, parts that do not exist kept as written,
// and a loop of links left as written from the link where it starts. hops
// bounds the links followed in all.
func realpathLoose(path string) string {
	hops := 0
	found, _ := joinRealpath("", path, map[string]*string{}, &hops)
	if abs, err := filepath.Abs(found); err == nil {
		return abs
	}
	return filepath.Clean(found)
}

const maxLinkHops = 255

func joinRealpath(path, rest string, seen map[string]*string, hops *int) (string, bool) {
	if strings.HasPrefix(rest, "/") {
		rest = rest[1:]
		path = "/"
	}
	for rest != "" {
		var name string
		name, rest, _ = strings.Cut(rest, "/")
		if name == "" || name == "." {
			continue
		}
		if name == ".." {
			if path != "" {
				var tail string
				path, tail = splitPath(path)
				if tail == ".." {
					path = joinPath(joinPath(path, ".."), "..")
				}
			} else {
				path = ".."
			}
			continue
		}
		next := joinPath(path, name)
		info, err := os.Lstat(next)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			path = next
			continue
		}
		if known, ok := seen[next]; ok {
			if known != nil {
				path = *known
				continue
			}
			return joinPath(next, rest), false // a loop
		}
		*hops++
		target, err := os.Readlink(next)
		if err != nil || *hops > maxLinkHops {
			return joinPath(next, rest), false
		}
		seen[next] = nil
		resolved, ok := joinRealpath(path, target, seen, hops)
		if !ok {
			return joinPath(resolved, rest), false
		}
		path = resolved
		seen[next] = &resolved
	}
	return path, true
}

// joinPath and splitPath are posixpath.join and posixpath.split.
func joinPath(a, b string) string {
	if strings.HasPrefix(b, "/") {
		return b
	}
	if a == "" || strings.HasSuffix(a, "/") {
		return a + b
	}
	return a + "/" + b
}

func splitPath(p string) (head, tail string) {
	at := strings.LastIndex(p, "/") + 1
	head, tail = p[:at], p[at:]
	if strings.Trim(head, "/") != "" {
		head = strings.TrimRight(head, "/")
	}
	return head, tail
}

// listKeystore returns the DIDs of the identities saved in dir, sorted.
func listKeystore(dir string) []string {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var dids []string
	for _, file := range files {
		// Hidden files are skipped, as the reference reader's glob skips them.
		if strings.HasPrefix(filepath.Base(file), ".") {
			continue
		}
		_, entry, err := readIdentityFile(file, false)
		if err != nil {
			continue
		}
		// The reference reader leaves out a file it cannot read, such as one
		// whose "encrypted" member is not true or false.
		if _, err := lockedState(entry); err != nil {
			continue
		}
		id, ok := stringField(entry, "id")
		if !ok || id == "" || seen[id] {
			continue
		}
		seen[id] = true
		dids = append(dids, id)
	}
	sort.Strings(dids)
	return dids
}

// linkProblem says that a saved identity is a link, or nil.
func linkProblem(path string) error {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return nil
	}
	// What it leads to is opened only when it is a regular file: opening a
	// device or a FIFO can have effects.
	target, err := os.Stat(path)
	if err == nil && target.Mode().IsRegular() {
		var file *os.File
		if file, err = os.Open(path); err == nil {
			file.Close()
		}
	}
	if err != nil {
		return fmt.Errorf("the identity file %s is a link that leads to no file that can be opened. "+
			"Put the file itself in its place, or remove the link", path)
	}
	return fmt.Errorf("the identity file %s is a link, and links are not followed there. "+
		"Put the file itself in its place, or convert it with `vouch keys convert <file> --out <key file>` "+
		"and set VOUCH_KEY to the new file, which has no passphrase", path)
}

// linkIsHarmless tells whether a link among the saved identities hides none:
// it leads to another file there, which counts itself, or to something that
// holds no private key, such as a note or a DID document. One that leads
// nowhere, to what cannot be opened, or to JSON text that cannot be read may
// hide one. The rule of the reference (_link_is_harmless).
func linkIsHarmless(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	if !info.Mode().IsRegular() {
		return true
	}
	target := realpathLoose(path)
	name := filepath.Base(target)
	if filepath.Dir(target) == realpathLoose(filepath.Dir(path)) &&
		strings.HasSuffix(name, ".json") && !strings.HasPrefix(name, ".") {
		return true
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer file.Close()
	text, err := io.ReadAll(io.LimitReader(file, maxIdentityFileBytes+1))
	if err != nil {
		return false
	}
	start := bytes.TrimLeft(bytes.TrimPrefix(text, []byte("\xef\xbb\xbf")), " \t\r\n")
	if len(start) == 0 || bytes.HasPrefix(start, []byte("\xff\xfe")) || bytes.HasPrefix(start, []byte("\xfe\xff")) {
		return false // emptied, or UTF-16: it may be a saved identity that was damaged
	}
	if start[0] != '{' {
		return true
	}
	if len(text) > maxIdentityFileBytes {
		return false
	}
	// Read as the reference reads it (_load_json_text), numbers kept as text.
	if p := pyjson.Check(text, jwkTextRules); p != pyjson.None && p != pyjson.NotUnicode {
		return false // a saved identity cut short, say
	}
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.UseNumber()
	var data any
	if decoder.Decode(&data) != nil {
		return false
	}
	return !holdsAPrivateKey(data)
}

// holdsAPrivateKey tells whether JSON data holds a private key at any depth:
// an identity file (open or locked), a key file, or a JWK.
func holdsAPrivateKey(data any) bool {
	waiting, seen := []any{data}, 0
	for len(waiting) > 0 {
		if seen == 100_000 {
			return true // too much to look through: it may hold one
		}
		item := waiting[len(waiting)-1]
		waiting = waiting[:len(waiting)-1]
		seen++
		switch v := item.(type) {
		case map[string]any:
			for _, name := range []string{"private_key", "cipher", "secretKeyMultibase", "privateKeyJwk"} {
				if _, ok := v[name]; ok {
					return true
				}
			}
			_, kty := v["kty"]
			_, d := v["d"]
			if kty && d {
				return true
			}
			for _, each := range v {
				waiting = append(waiting, each)
			}
		case []any:
			waiting = append(waiting, v...)
		}
	}
	return false
}

// keystoreProblem says why a keystore that seems empty may hold an identity
// all the same: the folder or a file in it cannot be opened, or a file is
// damaged, or a link. nil when there is none. As in the reference
// (KeyManager.file_problem), a damaged file is named first and a link last.
func keystoreProblem(dir string) error {
	entries, err := os.ReadDir(dir)
	if err == nil {
		// Without the right to pass through it, its files cannot be opened.
		_, err = os.Lstat(dir + string(os.PathSeparator) + ".")
	}
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("the folder %s cannot be opened: %w", dir, plainError(err))
	}
	var shut, link error
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		path := filepath.Join(dir, name)
		if entry.Type()&os.ModeSymlink != 0 {
			if link == nil && !linkIsHarmless(path) {
				link = linkProblem(path)
			}
			continue
		}
		if !entry.Type().IsRegular() {
			continue
		}
		_, _, err := readIdentityFile(path, false)
		var damage *damageError
		switch {
		case errors.As(err, &damage):
			if damage.what == notJSONFileText || damage.what == notUTF8FileText {
				return fmt.Errorf("the identity file %s cannot be read. Restore it from a backup", path)
			}
		case err != nil && !errors.Is(err, fs.ErrNotExist) && shut == nil:
			shut = fmt.Errorf("the identity file %s cannot be opened: %w", path, plainError(err))
		}
	}
	if shut != nil {
		return shut
	}
	return link
}

// ---------------------------------------------------------------------------
// Key files
// ---------------------------------------------------------------------------

// keyFile covers both accepted layouts: a bare private JWK, and the identity
// file `vouch init` writes, which carries the DID under "id" and the JWK under
// "private_key".
// keyRow is one further key of an identity, such as its ML-DSA-44 key, with
// every member kept as raw JSON so nothing is read under a different name.
type keyRow map[string]json.RawMessage

const (
	algMLDSA44     = "ML-DSA-44"
	mldsa44KeySlot = "#key-2"

	algSLHDSA128     = signer.AlgorithmSLHDSA128
	slhdsa128KeySlot = "#key-3"
)

// field decodes one member of a JSON object, matching its name exactly.
// ok is false when the member is absent.
func field(object map[string]json.RawMessage, name string) (value any, ok bool) {
	raw, ok := object[name]
	if !ok {
		return nil, false
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, true
	}
	return value, true
}

// stringField returns a member that must be a string, and whether it is one.
func stringField(object map[string]json.RawMessage, name string) (string, bool) {
	value, _ := field(object, name)
	text, ok := value.(string)
	return text, ok
}

// strictBase64 decodes standard base64 and refuses anything the reference
// reader refuses, such as embedded line breaks.
func strictBase64(text string) ([]byte, error) {
	if strings.ContainsAny(text, "\r\n\t ") {
		return nil, errors.New("not strict base64")
	}
	return base64.StdEncoding.Strict().DecodeString(text)
}

// postQuantumKey reads the saved ML-DSA-44 key from an identity file,
// following the same rules as the reference reader: a row that names the
// post-quantum slot or algorithm must be exactly that key, rows of other key
// types are left alone, and a damaged key is an error. The key is never
// quietly replaced with a new one.
//
// For a locked file, sealed is the cipher made from the passphrase, and every
// private key in the file must be sealed with it. For an unlocked file sealed
// is nil, and every private key must sit in the clear with its check value.
func postQuantumKey(top map[string]json.RawMessage, sealed cipher.AEAD) (*mldsa44.PrivateKey, error) {
	rawRows, present := top["keys"]
	if !present {
		if version, ok := top["v"]; ok && strings.TrimSpace(string(version)) != "1" {
			return nil, damaged("its key list is missing")
		}
		return nil, nil
	}
	if strings.TrimSpace(string(rawRows)) == "null" {
		return nil, damaged("its key list is missing")
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(rawRows, &rows); err != nil || rows == nil {
		return nil, damaged("its key list is not a list")
	}

	var found *mldsa44.PrivateKey
	for _, rawRow := range rows {
		var row keyRow
		if err := json.Unmarshal(rawRow, &row); err != nil || row == nil {
			return nil, damaged("a key entry is not an object")
		}
		alg, _ := field(row, "alg")
		id, _ := field(row, "id")
		if alg != algMLDSA44 && id != mldsa44KeySlot {
			// Another key type (slhdsa128SavedKey reads the SLH-DSA key), or
			// one this release does not know. Leave it alone.
			continue
		}
		public, publicOK := stringField(row, "public_key")
		if alg != algMLDSA44 || id != mldsa44KeySlot || !publicOK {
			return nil, damaged("its ML-DSA-44 entry is malformed")
		}
		if found != nil {
			return nil, damaged("it holds two ML-DSA-44 keys")
		}
		var raw []byte
		var err error
		if sealed != nil {
			did, _ := stringField(top, "id")
			raw, err = openSealedRow(row, sealed, did, mldsa44KeySlot, algMLDSA44, public)
		} else {
			raw, err = readClearRow(row)
		}
		if err != nil {
			return nil, damaged("its ML-DSA-44 key cannot be read")
		}
		// The same checks in the same order and words as the reference
		// reader: the public key, the private key's size, then the two halves
		// recomputed against each other (signer.MLDSA44KeysMatch, a port of
		// vouch/mldsa_check.py).
		algorithm, stated, err := signer.MultikeyDecode(signer.CurrentMLDSA44Multikey(public))
		if err != nil {
			return nil, savedKeyDamaged("public key is not a Multikey")
		}
		if algorithm != algMLDSA44 || len(stated) != mldsa44.PublicKeySize {
			return nil, savedKeyDamaged("public key is not an ML-DSA-44 key")
		}
		if len(raw) != mldsa44.PrivateKeySize {
			return nil, savedKeyDamaged("private key is the wrong size")
		}
		if !signer.MLDSA44KeysMatch(stated, raw) {
			return nil, savedKeyDamaged("public key does not match its private key")
		}
		var private mldsa44.PrivateKey
		if err := private.UnmarshalBinary(raw); err != nil {
			return nil, savedKeyDamaged("private key is damaged")
		}
		found = &private
	}
	return found, nil
}

// slhdsa128SavedKey reads the saved SLH-DSA-SHA2-128s secret key (the
// "#key-3" row) from an identity file: a row that names the algorithm must
// be exactly that key in that slot, and a damaged key is an error. A row in
// "#key-3" that names another algorithm is an unknown key and is left alone,
// as it was before that slot had an owner. nil when the file holds none.
func slhdsa128SavedKey(top map[string]json.RawMessage, sealed cipher.AEAD) ([]byte, error) {
	rawRows, present := top["keys"]
	if !present {
		return nil, nil
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(rawRows, &rows); err != nil || rows == nil {
		return nil, damaged("its key list is not a list")
	}
	slhDamaged := func(what string) error {
		return &damageError{"saved " + algSLHDSA128 + " " + what, what}
	}
	var found []byte
	for _, rawRow := range rows {
		var row keyRow
		if err := json.Unmarshal(rawRow, &row); err != nil || row == nil {
			return nil, damaged("a key entry is not an object")
		}
		alg, _ := field(row, "alg")
		id, _ := field(row, "id")
		if alg != algSLHDSA128 {
			continue
		}
		public, publicOK := stringField(row, "public_key")
		if alg != algSLHDSA128 || id != slhdsa128KeySlot || !publicOK {
			return nil, damaged("its " + algSLHDSA128 + " entry is malformed")
		}
		if found != nil {
			return nil, damaged("it holds two " + algSLHDSA128 + " keys")
		}
		var raw []byte
		var err error
		if sealed != nil {
			did, _ := stringField(top, "id")
			raw, err = openSealedRow(row, sealed, did, slhdsa128KeySlot, algSLHDSA128, public)
		} else {
			raw, err = readClearRow(row)
		}
		if err != nil {
			return nil, damaged("its " + algSLHDSA128 + " key cannot be read")
		}
		algorithm, stated, err := signer.MultikeyDecode(public)
		if err != nil {
			return nil, slhDamaged("public key is not a Multikey")
		}
		if algorithm != algSLHDSA128 || len(stated) != signer.SLHDSA128PublicKeySize {
			return nil, slhDamaged("public key is not an " + algSLHDSA128 + " key")
		}
		if len(raw) != signer.SLHDSA128SecretKeySize {
			return nil, slhDamaged("private key is the wrong size")
		}
		// The core derives the public key again from the secret key.
		made, err := signer.SLHDSA128PublicKey(raw)
		if err != nil || !bytes.Equal(made, stated) {
			return nil, slhDamaged("public key does not match its private key")
		}
		found = raw
	}
	return found, nil
}

// readClearRow reads the private key of an unlocked row: strict base64 with a
// SHA-256 check value beside it. A row that also carries a sealed key has been
// altered.
func readClearRow(row keyRow) ([]byte, error) {
	if _, locked := row["cipher"]; locked {
		return nil, errors.New("locked key in an unlocked file")
	}
	encoded, ok := stringField(row, "private_key")
	digest, digestOK := stringField(row, "private_key_sha256")
	if !ok || !digestOK {
		return nil, errors.New("no private key")
	}
	raw, err := strictBase64(encoded)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	if !strings.EqualFold(digest, hex.EncodeToString(sum[:])) {
		return nil, errors.New("check value does not match")
	}
	return raw, nil
}

// openSealedRow decrypts the private key of a locked row. The encryption is
// bound to the DID, the slot, the algorithm and the stated public key, so a row
// that was edited or moved from another identity's file does not open. A row
// that also carries a key in the clear has been altered.
func openSealedRow(row keyRow, sealed cipher.AEAD, did, slot, alg, public string) ([]byte, error) {
	if _, clear := row["private_key"]; clear {
		return nil, errors.New("unlocked key in a locked file")
	}
	if _, clear := row["private_key_sha256"]; clear {
		return nil, errors.New("unlocked key in a locked file")
	}
	var box map[string]json.RawMessage
	if err := json.Unmarshal(row["cipher"], &box); err != nil || box == nil {
		return nil, errors.New("no sealed key")
	}
	nonceText, ok := stringField(box, "nonce")
	sealedText, sealedOK := stringField(box, "ciphertext")
	if !ok || !sealedOK {
		return nil, errors.New("no sealed key")
	}
	nonce, err := strictBase64(nonceText)
	if err != nil || len(nonce) != sealed.NonceSize() {
		return nil, errors.New("bad nonce")
	}
	ciphertext, err := strictBase64(sealedText)
	if err != nil {
		return nil, err
	}
	return sealed.Open(nil, nonce, ciphertext, rowBinding(did, slot, alg, public))
}

// readKeyFile reads the file --key names. The path may be a link, as every
// file in a Kubernetes Secret volume is: each link on the way must be owned
// by this user or root, and the file it leads to gets the strict rules (a
// regular file of at most 1 MiB, opened without following a link or
// blocking, checked to be the file that was resolved, and owned by this user
// with no permission for anyone else, checked on the open descriptor).
func readKeyFile(path string) (map[string]json.RawMessage, error) {
	// Trailing slashes go first, as the operating system's realpath drops
	// them ("key.json/" is key.json).
	if trimmed := strings.TrimRight(path, "/"); trimmed != "" {
		path = trimmed
	}
	var private *privateFileError
	target, err := resolvePrivateLinks(path)
	if errors.As(err, &private) {
		return nil, private
	}
	if err != nil && (errors.Is(err, syscall.ELOOP) || linkLoop(path)) {
		return nil, keyFileError(damaged("it is not a regular file"))
	}
	if err == nil {
		_, top, readErr := readIdentityFile(target, true)
		if readErr == nil {
			return top, nil
		}
		if errors.As(readErr, &private) {
			return nil, private
		}
		err = readErr
	}
	return nil, keyFileError(err)
}

// keyFileReadable and keyFileWritable are the words every SDK uses for a key
// file other users can reach or change. Both refuse the file.
const (
	keyFileReadable = "the key file can be read by other users, so it is not used; make it private with chmod 600"
	keyFileWritable = "the key file can be changed by other users, so it is not used; make it private with chmod 600"
)

// linkLoop reports whether resolving path runs into a loop of links.
func linkLoop(path string) bool {
	_, err := os.Stat(path)
	return errors.Is(err, syscall.ELOOP)
}

// privateJWKFromText reads JWK text; nil when it is JSON but not an object.
func privateJWKFromText(text string) (map[string]json.RawMessage, error) {
	if err := jwkTextProblem(text, errors.New("the private key is not a JWK")); err != nil {
		var damage *damageError
		if errors.As(err, &damage) {
			return nil, fmt.Errorf("the private key is not a JWK: %s", damage.what)
		}
		return nil, err
	}
	var jwk map[string]json.RawMessage
	_ = json.Unmarshal([]byte(text), &jwk)
	return jwk, nil
}

// checkedPrivateJWK checks a private Ed25519 JWK and returns its seed, as the
// reference sidecar's _checked_private_jwk does: kty OKP and crv Ed25519, a
// "d" that is a 32-byte seed in base64url, and an "x", when there is one, that
// is exactly the unpadded base64url of the key the seed makes.
func checkedPrivateJWK(jwk map[string]json.RawMessage) ([]byte, error) {
	kty, _ := stringField(jwk, "kty")
	crv, _ := stringField(jwk, "crv")
	if jwk == nil || kty != "OKP" || crv != "Ed25519" {
		return nil, errors.New("the key must be an Ed25519 JWK (kty OKP, crv Ed25519)")
	}
	d := jwkD(jwk)
	if d == "" {
		return nil, errors.New(`the key has no private part (the JWK "d" member is missing)`)
	}
	seed, err := decodeBase64URL(d)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("the private key must be %d bytes, base64url-encoded", ed25519.SeedSize)
	}
	if _, present := jwk["x"]; present {
		if x, ok := stringField(jwk, "x"); !ok || x != ed25519X(seed) {
			return nil, errors.New("the public key in the key file does not match its private key")
		}
	}
	return seed, nil
}

// jwkD is the JWK's "d" member when it is a string.
func jwkD(jwk map[string]json.RawMessage) string {
	d, _ := stringField(jwk, "d")
	return d
}

// decodeBase64URL reads a JWK member: strict base64url, with or without
// padding, written the canonical way, as every reader takes it.
func decodeBase64URL(s string) ([]byte, error) {
	text := strings.TrimRight(s, "=")
	if text == "" {
		return nil, errors.New("not base64url")
	}
	// No padding, or exactly the padding the length needs: "==" after
	// 4n+2 characters, "=" after 4n+3.
	if padding := len(s) - len(text); padding > 0 && padding != (4-len(text)%4)%4 {
		return nil, errors.New("not canonically padded base64url")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != text {
		return nil, errors.New("not canonical base64url")
	}
	return raw, nil
}
