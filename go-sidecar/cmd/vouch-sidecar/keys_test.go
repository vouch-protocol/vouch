package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// identityFile is what `vouch init` writes for an unencrypted identity.
func identityFile(t *testing.T, did string, seed []byte) []byte {
	t.Helper()
	jwk := privateJWK(t, seed)
	return mustJSON(t, map[string]any{
		"v": 1, "id": did, "algo": "Ed25519", "encrypted": false,
		"public_key":  string(mustJSON(t, map[string]string{"kty": "OKP", "crv": "Ed25519", "x": jwk["x"]})),
		"private_key": string(mustJSON(t, jwk)),
	})
}

// saveIdentity writes an identity into a keystore folder under the file name
// `vouch init` would use.
func saveIdentity(t *testing.T, dir, did string, seed []byte) {
	t.Helper()
	path, err := keystorePath(dir, did)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, identityFile(t, did, seed), 0o600); err != nil {
		t.Fatal(err)
	}
}

func seedOf(b byte) []byte { return bytes.Repeat([]byte{b}, ed25519.SeedSize) }

// ---------------------------------------------------------------------------
// Keystore: the default, with nothing to pass
// ---------------------------------------------------------------------------

func TestKeystoreIdentityIsFoundByDID(t *testing.T) {
	dir := t.TempDir()
	saveIdentity(t, dir, testDID, seedOf(1))
	saveIdentity(t, dir, "did:web:other.example.com", seedOf(2))

	id, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if id.did != testDID || id.source != keyFromKeystore || !bytes.Equal(id.seed, seedOf(1)) {
		t.Fatalf("got %s from %q", id.did, id.source)
	}
}

func TestKeystoreWithOneIdentityNeedsNoFlags(t *testing.T) {
	dir := t.TempDir()
	saveIdentity(t, dir, testDID, seedOf(7))

	id, err := resolveIdentity(keyOptions{keystoreDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if id.did != testDID || !bytes.Equal(id.seed, seedOf(7)) {
		t.Fatalf("got %s", id.did)
	}
}

func TestKeystoreWithSeveralIdentitiesAsksWhichOne(t *testing.T) {
	dir := t.TempDir()
	saveIdentity(t, dir, "did:web:b.example.com", seedOf(1))
	saveIdentity(t, dir, "did:web:a.example.com", seedOf(2))

	_, err := resolveIdentity(keyOptions{keystoreDir: dir})
	if err == nil {
		t.Fatal("two identities and no --did must not pick one silently")
	}
	for _, want := range []string{"did:web:a.example.com", "did:web:b.example.com", "--did"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error should mention %q: %v", want, err)
		}
	}
}

func TestVouchDIDSelectsTheSavedIdentity(t *testing.T) {
	dir := t.TempDir()
	saveIdentity(t, dir, "did:web:b.example.com", seedOf(1))
	saveIdentity(t, dir, "did:web:a.example.com", seedOf(2))

	// VOUCH_DID alone picks one of several, as --did does.
	id, err := resolveIdentity(keyOptions{envDID: "did:web:a.example.com", keystoreDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if id.did != "did:web:a.example.com" || id.source != keyFromKeystore || !bytes.Equal(id.seed, seedOf(2)) {
		t.Fatalf("got %s from %q", id.did, id.source)
	}
	// --did wins over VOUCH_DID.
	id, err = resolveIdentity(keyOptions{did: "did:web:b.example.com", envDID: "did:web:a.example.com", keystoreDir: dir})
	if err != nil || id.did != "did:web:b.example.com" {
		t.Fatalf("--did must win: %v %s", err, id.did)
	}
	// A VOUCH_DID with no saved identity is refused, never swapped for another.
	if _, err := resolveIdentity(keyOptions{envDID: "did:web:nobody.example.com", keystoreDir: dir}); err == nil ||
		!strings.Contains(err.Error(), "no signing key for did:web:nobody.example.com") {
		t.Fatalf("unknown VOUCH_DID: %v", err)
	}
	// It also names the DID of a key given inline in VOUCH_KEY.
	id, err = resolveIdentity(keyOptions{envDID: "did:web:seed.example.com", inlineKey: secretMultikey(t, seedOf(7))})
	if err != nil || id.did != "did:web:seed.example.com" || id.source != keyFromEnv {
		t.Fatalf("VOUCH_DID with an inline key: %v %s %q", err, id.did, id.source)
	}
}

func TestVouchDIDIsReadByTheSidecar(t *testing.T) {
	home := t.TempDir()
	// The DID from the environment is used, so the refusal names it.
	out, err := runMainWithEnv(t, home, []string{"VOUCH_DID=did:web:nobody.example.com"})
	if err == nil || !strings.Contains(out, "no signing key for did:web:nobody.example.com") {
		t.Fatalf("VOUCH_DID must name the identity: %v %s", err, out)
	}
	if strings.Contains(out, "was removed in release 4.0") {
		t.Fatalf("VOUCH_DID alone is not refused: %s", out)
	}
}

func TestNoKeyAnywhereFails(t *testing.T) {
	cases := map[string]keyOptions{
		"empty keystore":           {keystoreDir: t.TempDir()},
		"empty keystore, with did": {did: testDID, keystoreDir: t.TempDir()},
		"missing keystore folder":  {did: testDID, keystoreDir: filepath.Join(t.TempDir(), "absent")},
		"no home folder":           {did: testDID},
	}
	for name, opts := range cases {
		id, err := resolveIdentity(opts)
		if err == nil || id.seed != nil {
			t.Fatalf("%s: a signing key appeared from nowhere", name)
		}
		if !strings.Contains(err.Error(), "no signing key") || !strings.Contains(err.Error(), "VOUCH_KEY=ephemeral") {
			t.Fatalf("%s: error should say how to get a key: %v", name, err)
		}
	}
}

func TestKeystoreFileMustNameTheRequestedDID(t *testing.T) {
	dir := t.TempDir()
	// These DIDs map to the same file name as testDID.
	lookalikes := []string{"did-web-agent.example.com", "did/web/agent.example.com", "did:web:agent.example.com/"}
	saveIdentity(t, dir, testDID, seedOf(3))
	for _, did := range lookalikes {
		if _, err := resolveIdentity(keyOptions{did: did, keystoreDir: dir}); err == nil {
			t.Fatalf("%q was served the key that belongs to %s", did, testDID)
		}
	}
}

func TestKeystorePathCannotLeaveTheFolder(t *testing.T) {
	dir := t.TempDir()
	for _, did := range []string{"../../etc/passwd", `..\..\secret`, "a/../../b", "/abs/path", "did:web:x/../../y"} {
		path, err := keystorePath(dir, did)
		if err != nil {
			continue
		}
		if filepath.Dir(path) != filepath.Clean(dir) {
			t.Fatalf("%q resolves outside the keystore: %s", did, path)
		}
	}
	for _, did := range []string{"", "..", "...", "."} {
		if _, err := keystorePath(dir, did); err == nil {
			t.Fatalf("%q should not yield a file name", did)
		}
	}
}

func TestTheKeystoreIsInVouchDir(t *testing.T) {
	// `vouch init` with VOUCH_DIR set saves the identity there, and the sidecar
	// line it prints carries the same setting.
	home := t.TempDir()
	t.Setenv("HOME", home)
	for set, want := range map[string]string{
		"":              filepath.Join(home, ".vouch", "keys"),
		"~/second":      filepath.Join(home, "second", "keys"),
		"/srv/vouch":    "/srv/vouch/keys",
		" /srv/vouch\n": "/srv/vouch/keys",
	} {
		t.Setenv("VOUCH_DIR", set)
		if got := defaultKeystoreDir(); got != want {
			t.Fatalf("VOUCH_DIR=%q: %s, want %s", set, got, want)
		}
	}
}

func TestKeystorePathMatchesVouchInit(t *testing.T) {
	// `vouch init` turns every character outside [A-Za-z0-9._-] into a hyphen.
	cases := map[string]string{
		"did:web:agent.example.com":     "did-web-agent.example.com.json",
		"did:web:localhost%3A8080":      "did-web-localhost-3A8080.json",
		"did:key:z6MkhaXgBZDvotDkL5257": "did-key-z6MkhaXgBZDvotDkL5257.json",
		"did:web:münchen.example":       "did-web-m-nchen.example.json",
	}
	for did, want := range cases {
		path, err := keystorePath("keys", did)
		if err != nil || filepath.Base(path) != want {
			t.Fatalf("%s -> %s (%v), want %s", did, filepath.Base(path), err, want)
		}
	}
}

func TestLockedIdentityIsRefusedWithAWayForward(t *testing.T) {
	dir := t.TempDir()
	path, _ := keystorePath(dir, testDID)
	locked := mustJSON(t, map[string]any{
		"v": 1, "id": testDID, "encrypted": true, "public_key": `{"kty":"OKP"}`,
		"cipher": map[string]string{"algo": "chacha20-poly1305", "ciphertext": "AAAA"},
	})
	if err := os.WriteFile(path, locked, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: dir})
	if err == nil || !strings.Contains(err.Error(), "passphrase") || !strings.Contains(err.Error(), passphraseEnv) {
		t.Fatalf("a locked identity should explain what to do: %v", err)
	}
}

func TestUnreadableKeystoreEntriesAreSkipped(t *testing.T) {
	dir := t.TempDir()
	saveIdentity(t, dir, testDID, seedOf(4))
	for name, content := range map[string]string{"broken.json": "{not json", "list.json": "[]", "noid.json": "{}", "notes.txt": "hello"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := listKeystore(dir); len(got) != 1 || got[0] != testDID {
		t.Fatalf("listKeystore = %v", got)
	}
}

func TestAnIdentityThatCannotBeReadIsNamed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens every file")
	}
	for how, want := range map[string]string{
		"cut short":   "the identity file FILE cannot be read. Restore it from a backup",
		"UTF-16":      "the identity file FILE cannot be read. Restore it from a backup",
		"shut file":   "the identity file FILE cannot be opened: Permission denied",
		"shut folder": "the folder DIR cannot be opened: Permission denied",
		"names only":  "the folder DIR cannot be opened: Permission denied",
		"shut home":   "cannot use the keystore DIR: Permission denied",
	} {
		t.Run(how, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, "keys")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			saveIdentity(t, dir, testDID, seedOf(4))
			file, _ := keystorePath(dir, testDID)
			var err error
			switch how {
			case "cut short":
				err = os.WriteFile(file, []byte(`{"id"`), 0o600)
			case "UTF-16":
				err = os.WriteFile(file, []byte("\xff\xfe{\x00}\x00"), 0o600)
			case "shut file":
				err = os.Chmod(file, 0)
			case "shut folder":
				err = os.Chmod(dir, 0)
			case "names only":
				err = os.Chmod(dir, 0o400)
			case "shut home":
				err = os.Chmod(home, 0)
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(home, 0o700); os.Chmod(dir, 0o700) })
			want := strings.NewReplacer("FILE", file, "DIR", dir).Replace(want)
			if _, err := resolveIdentity(keyOptions{keystoreDir: dir}); err == nil || err.Error() != want {
				t.Fatalf("got %v, want %s", err, want)
			}
			// Also when it is asked for by name.
			_, err = resolveIdentity(keyOptions{did: testDID, keystoreDir: dir})
			if err == nil || strings.Contains(err.Error(), "vouch init") {
				t.Fatalf("got %v", err)
			}
		})
	}
	// Other things in the folder are no identity.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "list.json"), []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("list.json", filepath.Join(dir, "link.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveIdentity(keyOptions{keystoreDir: dir}); err == nil || !strings.Contains(err.Error(), "vouch init") {
		t.Fatalf("got %v", err)
	}
}

// ---------------------------------------------------------------------------
// Explicit key sources
// ---------------------------------------------------------------------------

func TestKeyFileNamesItsOwnDID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.json")
	if err := os.WriteFile(path, multikeyFile(t, testDID, seedOf(5)), 0o600); err != nil {
		t.Fatal(err)
	}

	id, err := resolveIdentity(keyOptions{keyPath: path})
	if err != nil || id.did != testDID || id.source != keyFromFile || !bytes.Equal(id.seed, seedOf(5)) {
		t.Fatalf("got %+v, err %v", id.did, err)
	}
	if _, err := resolveIdentity(keyOptions{keyPath: path, did: "did:web:someone-else.example"}); err == nil {
		t.Fatal("a key file for one DID must not be used to sign as another")
	}
}

func TestExplicitKeyFileWinsOverTheKeystore(t *testing.T) {
	dir := t.TempDir()
	saveIdentity(t, dir, testDID, seedOf(1))
	path := filepath.Join(t.TempDir(), "agent.jwk")
	if err := os.WriteFile(path, multikeyFile(t, testDID, seedOf(9)), 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := resolveIdentity(keyOptions{keyPath: path, did: testDID, keystoreDir: dir})
	if err != nil || id.source != keyFromFile || !bytes.Equal(id.seed, seedOf(9)) {
		t.Fatalf("source %q, err %v", id.source, err)
	}
}

// secretMultikey is a private Ed25519 Multikey, the inline form of VOUCH_KEY.
func secretMultikey(t *testing.T, seed []byte) string {
	t.Helper()
	text, err := signer.EncodeSecretMultikey("Ed25519", seed)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func TestInlineKeyFromEnvironment(t *testing.T) {
	want := seedOf(0xAB)
	id, err := resolveIdentity(keyOptions{did: testDID, inlineKey: secretMultikey(t, want)})
	if err != nil || id.source != keyFromEnv || !bytes.Equal(id.seed, want) || id.did != testDID {
		t.Fatalf("got %x from %q as %s, err %v", id.seed, id.source, id.did, err)
	}
	// With no DID given, a bare key signs as its own did:key.
	own, _ := signer.DIDKeyFromEd25519(ed25519.NewKeyFromSeed(want).Public().(ed25519.PublicKey))
	if id, err := resolveIdentity(keyOptions{inlineKey: secretMultikey(t, want)}); err != nil || id.did != own {
		t.Fatalf("bare key: %s %v", id.did, err)
	}
	// A key file given inline signs as the DID it names.
	file := string(multikeyFile(t, "did:web:inline.example.com", want))
	if id, err := resolveIdentity(keyOptions{inlineKey: file}); err != nil || id.did != "did:web:inline.example.com" || id.source != keyFromEnv {
		t.Fatalf("inline key file: %s %q %v", id.did, id.source, err)
	}
	if _, err := resolveIdentity(keyOptions{did: testDID, inlineKey: file}); err == nil {
		t.Fatal("an inline key file for another DID must be refused")
	}
}

func TestBadInlineKeysAreRefusedWithoutEchoingThem(t *testing.T) {
	good := secretMultikey(t, seedOf(3))
	cases := map[string]string{
		"not base58":  "z" + strings.Repeat("0", 40),
		"truncated":   good[:20],
		"extra":       good + "1",
		"public key":  "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
		"hex seed":    "z" + strings.Repeat("ab", ed25519.SeedSize),
		"jwk":         `{"kty":"OKP","crv":"Ed25519","d":"secretpart","x":"x"}`,
		"broken json": `{"id": "did:web:x", "verificationMethod": [`,
	}
	for name, value := range cases {
		_, err := resolveIdentity(keyOptions{did: testDID, inlineKey: value, random: rand.Reader, keystoreDir: t.TempDir()})
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if strings.Contains(err.Error(), value) || strings.Contains(err.Error(), "secretpart") {
			t.Fatalf("%s: error echoes the secret: %v", name, err)
		}
	}
}

func TestTwoExplicitKeySourcesAreRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.jwk")
	if err := os.WriteFile(path, mustJSON(t, privateJWK(t, seedOf(1))), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveIdentity(keyOptions{did: testDID, keyPath: path, inlineKey: secretMultikey(t, seedOf(1))}); err == nil {
		t.Fatal("a key file and an inline key together must be refused")
	}
}

// ---------------------------------------------------------------------------
// ephemeral keys (--key ephemeral, VOUCH_KEY=ephemeral)
// ---------------------------------------------------------------------------

func TestEphemeralKeyIsFreshAndRandom(t *testing.T) {
	dir := t.TempDir()
	saveIdentity(t, dir, testDID, seedOf(1))

	first, err := resolveIdentity(keyOptions{did: testDID, ephemeral: true, random: rand.Reader, keystoreDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	second, err := resolveIdentity(keyOptions{did: testDID, ephemeral: true, random: rand.Reader, keystoreDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if first.source != keyEphemeral || bytes.Equal(first.seed, second.seed) {
		t.Fatal("an ephemeral key should be different on every run")
	}

	counting := make([]byte, ed25519.SeedSize)
	for i := range counting {
		counting[i] = byte(i)
	}
	for _, seed := range [][]byte{first.seed, second.seed} {
		if len(seed) != ed25519.SeedSize || bytes.Equal(seed, counting) ||
			bytes.Equal(seed, make([]byte, ed25519.SeedSize)) || bytes.Equal(seed, seedOf(1)) {
			t.Fatal("the ephemeral key is fixed, guessable, or the saved identity's key")
		}
	}
}

func TestEphemeralKeyNeedsRealRandomness(t *testing.T) {
	if _, err := resolveIdentity(keyOptions{did: testDID, ephemeral: true, random: strings.NewReader("too short")}); err == nil {
		t.Fatal("a short random source must not yield a key")
	}
}

// ---------------------------------------------------------------------------
// Key file parsing
// ---------------------------------------------------------------------------

func TestIdentityFileLayouts(t *testing.T) {
	seed := seedOf(9)
	got, did, _, err := identityFromKeyFile(identityFile(t, testDID, seed))
	if err != nil || did != testDID || !bytes.Equal(got, seed) {
		t.Fatalf("did %q, err %v", did, err)
	}
}

func TestBadKeyFilesAreRefused(t *testing.T) {
	seed, other := seedOf(3), seedOf(4)

	wrongCurve := privateJWK(t, seed)
	wrongCurve["crv"] = "X25519"
	wrongType := privateJWK(t, seed)
	wrongType["kty"] = "EC"
	publicOnly := privateJWK(t, seed)
	delete(publicOnly, "d")
	shortKey := privateJWK(t, seed)
	shortKey["d"] = base64.RawURLEncoding.EncodeToString(seed[:16])
	mismatched := privateJWK(t, seed)
	mismatched["x"] = privateJWK(t, other)["x"]

	cases := map[string][]byte{
		"not json":          []byte("not json"),
		"wrong curve":       mustJSON(t, wrongCurve),
		"wrong key type":    mustJSON(t, wrongType),
		"public key only":   mustJSON(t, publicOnly),
		"short private key": mustJSON(t, shortKey),
		"mismatched public": mustJSON(t, mismatched),
		"locked":            mustJSON(t, map[string]any{"encrypted": true, "cipher": map[string]string{"ciphertext": "AAAA"}}),
		"empty object":      []byte("{}"),
	}
	for name, raw := range cases {
		if _, _, _, err := identityFromKeyFile(raw); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

// ---------------------------------------------------------------------------
// The real binary
// ---------------------------------------------------------------------------

// runMain runs the real main() in a child process with a private home folder
// and stdin closed, the way a container starts it.
func runMain(t *testing.T, home string, args ...string) (string, error) {
	t.Helper()
	return runMainWithEnv(t, home, nil, args...)
}

// runMainWithEnv is runMain with extra environment entries for the child.
func runMainWithEnv(t *testing.T, home string, extra []string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMainProcess$")
	// Start from this process's environment, so the child finds the same
	// libraries, and take out every setting the sidecar itself reads.
	own := []string{"HOME=", "USERPROFILE=", keyEnv + "=", tokenEnv + "=", hostEnv + "=", portEnv + "=",
		otelEndpointEnv + "=", passphraseEnv + "=", didEnv + "=", policyEnv + "="}
	for _, old := range removedEnv {
		own = append(own, old.name+"=")
	}
	for _, entry := range os.Environ() {
		keep := true
		for _, prefix := range own {
			if strings.HasPrefix(entry, prefix) {
				keep = false
			}
		}
		if keep {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	// Every start needs a policy file; unless the test names one, it gets a
	// policy that signs anything.
	if !hasEntry(extra, policyEnv) {
		cmd.Env = append(cmd.Env, policyEnv+"="+openPolicyFile(t))
	}
	cmd.Env = append(cmd.Env,
		"VOUCH_SIDECAR_TEST_MAIN=1",
		"VOUCH_SIDECAR_TEST_ARGS="+strings.Join(args, "\x1f"),
		"HOME="+home, "USERPROFILE="+home,
	)
	cmd.Env = append(cmd.Env, extra...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

const policyEnv = "VOUCH_POLICY"

func hasEntry(env []string, name string) bool {
	for _, entry := range env {
		if strings.HasPrefix(entry, name+"=") {
			return true
		}
	}
	return false
}

// openPolicyFile is a policy file that lets the sidecar sign anything.
func openPolicyFile(t *testing.T) string {
	t.Helper()
	return writePolicy(t, `{"version": 1, "signing": {"allowAnyAction": true}}`)
}

// TestMainProcess is the child half of runMain. It does nothing on its own.
func TestMainProcess(t *testing.T) {
	if os.Getenv("VOUCH_SIDECAR_TEST_MAIN") != "1" {
		t.Skip("helper process for the startup tests")
	}
	os.Args = []string{"vouch-sidecar"}
	if raw := os.Getenv("VOUCH_SIDECAR_TEST_ARGS"); raw != "" {
		os.Args = append(os.Args, strings.Split(raw, "\x1f")...)
	}
	main()
}

func TestStartupWithoutAKeyExitsNonZero(t *testing.T) {
	out, err := runMain(t, t.TempDir(), "--did", testDID, "--port", "0")

	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() <= 0 {
		t.Fatalf("startup without a key should exit non-zero; err=%v output=%s", err, out)
	}
	if strings.Contains(out, "listening") {
		t.Fatalf("the sidecar started serving without a key: %s", out)
	}
	if !strings.Contains(out, "no signing key") {
		t.Fatalf("output should explain the missing key: %s", out)
	}
}

func TestStartupRefusesBadSettings(t *testing.T) {
	home := t.TempDir()
	cases := map[string][]string{
		"exposed without a token": {"--did", testDID, "--key", "ephemeral", "--host", "0.0.0.0", "--port", "0"},
		"bad tracing address":     {"--did", testDID, "--key", "ephemeral", "--otel-endpoint", "collector:4318", "--port", "0"},
		"policy does not exist":   {"--did", testDID, "--key", "ephemeral", "--policy", filepath.Join(home, "missing.json"), "--port", "0"},
		"removed flag":            {"--did", testDID, "--key", "ephemeral", "--allowlist", filepath.Join(home, "x.json"), "--port", "0"},
		"removed --dev":           {"--did", testDID, "--dev", "--port", "0"},
		"removed --kms":           {"--kms", "aws:alias/agent", "--port", "0"},
		"--kms beside a key":      {"--key", "ephemeral", "--did", testDID, "--kms", "aws:alias/agent", "--port", "0"},
		"bad --key form":          {"--key", "kms:azure:k", "--port", "0"},
	}
	for name, args := range cases {
		out, err := runMain(t, home, args...)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() <= 0 {
			t.Fatalf("%s: should exit non-zero; err=%v output=%s", name, err, out)
		}
		if strings.Contains(out, "listening") {
			t.Fatalf("%s: the sidecar started anyway: %s", name, out)
		}
	}
}

func TestPassphraseIsReadOnceAndDropped(t *testing.T) {
	t.Setenv(passphraseEnv, "first")
	if got := passphraseFromEnv(); got != "first" {
		t.Fatalf("VOUCH_KEY_PASSPHRASE was not read: %q", got)
	}
	if os.Getenv(passphraseEnv) != "" {
		t.Fatal("the passphrase was left in the environment")
	}
	if got := passphraseFromEnv(); got != "" {
		t.Fatalf("nothing should be left to read: %q", got)
	}
}

// VOUCH_KEY_PASSPHRASE set for an identity saved without a passphrase is
// refused.
func TestStartupRefusesAPassphraseForAnUnlockedIdentity(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".vouch", "keys")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	saveIdentity(t, dir, testDID, seedOf(5))
	out, err := runMainWithEnv(t, home, []string{passphraseEnv + "=some passphrase"}, "--port", "0")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() <= 0 || !strings.Contains(out, "not locked") {
		t.Fatalf("an unlocked identity with a passphrase set should be refused: %v %s", err, out)
	}
}

// Every setting release 4.0 removed is refused by name, with what to use
// instead, and the start stops before anything is served.
func TestStartupRefusesRemovedSettingsByName(t *testing.T) {
	home := t.TempDir()
	for _, old := range removedEnv {
		out, err := runMainWithEnv(t, home, []string{old.name + "=something secret"}, "--did", testDID, "--key", "ephemeral", "--port", "0")
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() <= 0 || strings.Contains(out, "listening") {
			t.Fatalf("%s: should stop the start: %v %s", old.name, err, out)
		}
		want := old.name + " was removed in release 4.0: use " + old.instead
		if !strings.Contains(out, want) || strings.Contains(out, "something secret") {
			t.Fatalf("%s: got %s", old.name, out)
		}
	}
}

// Without a policy file the sidecar does not start, and says so in one line.
func TestStartupWithoutAPolicyFileExitsNonZero(t *testing.T) {
	home := t.TempDir()
	out, err := runMainWithEnv(t, home, []string{policyEnv + "="}, "--did", testDID, "--key", "ephemeral", "--port", "0")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() <= 0 || strings.Contains(out, "listening") {
		t.Fatalf("startup without a policy should exit non-zero; err=%v output=%s", err, out)
	}
	// The refusal is one line, followed by one line of help.
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 2 || !strings.HasPrefix(lines[len(lines)-1], "What to do: ") {
		t.Fatalf("the refusal should end with a What to do line: %q", out)
	}
	line := strings.TrimSpace(lines[len(lines)-2])
	if !strings.HasPrefix(line, "vouch-sidecar: no policy file") || !strings.Contains(line, "VOUCH_POLICY") ||
		!strings.Contains(line, "vouch policy init") {
		t.Fatalf("the refusal should be one line naming VOUCH_POLICY and vouch policy init: %q", out)
	}
}

// A policy with no rules for the sidecar's DID (and no allowAnyAction) stops
// the start.
func TestStartupRefusesAPolicyWithoutRulesForItsDID(t *testing.T) {
	home := t.TempDir()
	path := writePolicy(t, `{"version": 1, "rules": [{"did": "did:web:someone-else.example", "allow": [{"action": "a", "target": "t", "resource": "**"}]}]}`)
	out, err := runMainWithEnv(t, home, []string{policyEnv + "=" + path}, "--did", testDID, "--key", "ephemeral", "--port", "0")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() <= 0 || !strings.Contains(out, "the signer has no rules for its own DID "+testDID) {
		t.Fatalf("a policy without rules for the sidecar should stop it: %v %s", err, out)
	}
}

// VOUCH_KEY names the key, in the same forms as --key.
func TestStartupReadsVouchKey(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "agent.key.json")
	if err := os.WriteFile(path, multikeyFile(t, testDID, seedOf(4)), 0o600); err != nil {
		t.Fatal(err)
	}
	// A key file that names another DID than --did: the refusal shows the file
	// was read.
	out, err := runMainWithEnv(t, home, []string{keyEnv + "=" + path}, "--did", "did:web:other.example", "--port", "0")
	if err == nil || !strings.Contains(out, "the key file is for "+testDID) {
		t.Fatalf("VOUCH_KEY file: %v %s", err, out)
	}
	// --key wins over VOUCH_KEY.
	out, err = runMainWithEnv(t, home, []string{keyEnv + "=" + path}, "--key", "kms:nowhere", "--port", "0")
	if err == nil || !strings.Contains(out, "--key=kms: needs kms:aws:<key-arn> or kms:gcp:<resource>") {
		t.Fatalf("--key should win: %v %s", err, out)
	}
	for value, want := range map[string]string{
		"ephemeral:":   "VOUCH_KEY=ephemeral: needs a domain after the colon",
		"keyring:nope": "VOUCH_KEY=keyring: needs a DID",
		"kms:azure:k":  "VOUCH_KEY=kms: needs kms:aws:<key-arn> or kms:gcp:<resource>",
	} {
		out, err := runMainWithEnv(t, home, []string{keyEnv + "=" + value}, "--port", "0")
		if err == nil || !strings.Contains(out, want) {
			t.Fatalf("%s: %v %s", value, err, out)
		}
	}
}

func TestKeySpecForms(t *testing.T) {
	for value, want := range map[string]keySpec{
		"ephemeral":                   {kind: specEphemeral},
		" ephemeral:agent.example ":   {kind: specEphemeral, value: "agent.example"},
		"keyring:did:web:a.example":   {kind: specKeyring, value: "did:web:a.example"},
		"kms:aws:alias/agent":         {kind: specKMS, value: "aws:alias/agent"},
		"kms:gcp:projects/p/x":        {kind: specKMS, value: "gcp:projects/p/x"},
		`{"id": "did:web:a.example"}`: {kind: specInline, value: `{"id": "did:web:a.example"}`},
		"z3u2SomeKey":                 {kind: specInline, value: "z3u2SomeKey"},
		"/etc/vouch/agent.json":       {kind: specFile, value: "/etc/vouch/agent.json"},
		"agent.json":                  {kind: specFile, value: "agent.json"},
	} {
		got, err := parseKeySpec(value, keyEnv)
		if err != nil || got != want {
			t.Fatalf("%q: %+v %v", value, got, err)
		}
	}
	for _, bad := range []string{"", "  ", "ephemeral:", "keyring:", "keyring:web:a", "kms:", "kms:aws:", "kms:azure:k"} {
		if _, err := parseKeySpec(bad, keyEnv); err == nil {
			t.Fatalf("%q: accepted", bad)
		}
	}
}

func TestEphemeralKeysTakeTheirDID(t *testing.T) {
	random := func() io.Reader { return strings.NewReader(strings.Repeat("k", 64)) }
	id, err := resolveIdentity(keyOptions{ephemeral: true, random: random()})
	if err != nil || !strings.HasPrefix(id.did, "did:key:z6Mk") || id.source != keyEphemeral {
		t.Fatalf("plain ephemeral: %s %v", id.did, err)
	}
	id, err = resolveIdentity(keyOptions{ephemeral: true, ephemeralDomain: "localhost:8877", random: random()})
	if err != nil || id.did != "did:web:localhost%3A8877" {
		t.Fatalf("ephemeral with a domain: %s %v", id.did, err)
	}
	id, err = resolveIdentity(keyOptions{ephemeral: true, envDID: testDID, random: random()})
	if err != nil || id.did != testDID {
		t.Fatalf("ephemeral with VOUCH_DID: %s %v", id.did, err)
	}
	if _, err := resolveIdentity(keyOptions{ephemeral: true, ephemeralDomain: "a.example", did: testDID, random: random()}); err == nil {
		t.Fatal("ephemeral:<domain> with another --did must be refused")
	}
}

func TestKeySettingsFoldKMSAndEphemeral(t *testing.T) {
	if got, err := keySettings("", "kms:aws:alias/a"); err != nil || got.kms != "aws:alias/a" || got.ephemeral {
		t.Fatalf("kms: %+v %v", got, err)
	}
	if got, err := keySettings("kms:gcp:projects/p/x", ""); err != nil || got.kms != "gcp:projects/p/x" {
		t.Fatalf("--key kms: %+v %v", got, err)
	}
	got, err := keySettings("", "ephemeral:a.example")
	if err != nil || got.kms != "" || !got.ephemeral || got.ephemeralDomain != "a.example" {
		t.Fatalf("ephemeral: %+v %v", got, err)
	}
	if got, err := keySettings("ephemeral", ""); err != nil || !got.ephemeral || got.ephemeralDomain != "" {
		t.Fatalf("--key ephemeral: %+v %v", got, err)
	}
	if got, err := keySettings("keyring:did:web:a.example", "/somewhere/else.json"); err != nil || got.path != "keyring:did:web:a.example" {
		t.Fatalf("--key wins: %+v %v", got, err)
	}
	if got, err := keySettings("ephemeral", "kms:aws:alias/a"); err != nil || got.kms != "" || !got.ephemeral {
		t.Fatalf("--key wins over a kms: VOUCH_KEY: %+v %v", got, err)
	}
	if got, err := keySettings("", ""); err != nil || got != (keyChoice{}) {
		t.Fatalf("nothing set: %+v %v", got, err)
	}
}

func multikeyFile(t *testing.T, did string, seed []byte) []byte {
	t.Helper()
	raw, err := encodeKeyFile(did, seed, nil)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// --dev and --kms are gone: VOUCH_KEY (or --key) says ephemeral or kms:...
// The help lists one way to name each key source, and says -s is not
// available.
func TestRemovedKeyFlagsAreUnknownAndLeftOutOfTheHelp(t *testing.T) {
	home := t.TempDir()
	for _, flagName := range []string{"dev", "kms"} {
		args := []string{"--did", testDID, "--" + flagName, "--port", "0"}
		if flagName == "kms" {
			args = []string{"--kms", "aws:alias/agent", "--port", "0"}
		}
		out, err := runMain(t, home, args...)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() <= 0 || strings.Contains(out, "listening") {
			t.Fatalf("--%s: should stop the start: %v %s", flagName, err, out)
		}
		if !strings.Contains(out, "flag provided but not defined: -"+flagName) {
			t.Fatalf("--%s: the refusal should name the flag: %s", flagName, out)
		}
	}
	out, _ := runMain(t, home, "-h")
	for _, gone := range []string{"  -dev", "  -kms"} {
		if strings.Contains(out, gone) {
			t.Fatalf("the help still lists %q: %s", strings.TrimSpace(gone), out)
		}
	}
	for _, kept := range []string{"  -key file", "kms:aws:<key>", "ephemeral[:<domain>]", "  -s\tSensitive mode. Not available in this release", "  -sensitive\n"} {
		if !strings.Contains(out, kept) {
			t.Fatalf("the help should list %q: %s", strings.TrimSpace(kept), out)
		}
	}
}

// -s and --sensitive stop the start with one clear line, whatever else is
// set, and nothing is served.
func TestSensitiveModeIsAStartupError(t *testing.T) {
	home := t.TempDir()
	for _, args := range [][]string{
		{"-s", "--did", testDID, "--key", "ephemeral", "--port", "0"},
		{"--sensitive", "--did", testDID, "--key", "ephemeral", "--port", "0"},
		{"-s=true", "--port", "0"},
		{"--sensitive", "--key", "kms:aws:alias/agent", "--port", "0"},
	} {
		out, err := runMain(t, home, args...)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() <= 0 || strings.Contains(out, "listening") {
			t.Fatalf("%v: should stop the start: %v %s", args, err, out)
		}
		if !strings.Contains(out, "vouch-sidecar: sensitive mode is not available in this release") {
			t.Fatalf("%v: the refusal should say sensitive mode is not available: %s", args, out)
		}
	}
	// -s=false is the default and starts as usual (checked up to the key).
	out, _ := runMain(t, home, "-s=false", "--did", testDID, "--port", "0")
	if strings.Contains(out, "sensitive mode is not available") {
		t.Fatalf("-s=false should not be refused: %s", out)
	}
}
