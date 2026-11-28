package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// The rules every reader of identity files shares: what Python's KeyManager
// refuses, this sidecar refuses too.

func writeRaw(t *testing.T, dir, did string, raw []byte) {
	t.Helper()
	path, _ := keystorePath(dir, did)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func editedIdentity(t *testing.T, edit func(map[string]any)) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(identityFile(t, testDID, seedOf(5)), &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	return mustJSON(t, doc)
}

func TestEncryptedMustBeTrueOrFalse(t *testing.T) {
	for _, value := range []string{`1`, `"yes"`, `[]`, `null`, `1e400`, `0`} {
		raw := []byte(strings.Replace(string(identityFile(t, testDID, seedOf(5))), `"encrypted":false`, `"encrypted":`+value, 1))
		dir := t.TempDir()
		writeRaw(t, dir, testDID, raw)
		_, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: dir})
		if err == nil || !strings.Contains(err.Error(), "true or false") {
			t.Fatalf("encrypted %s: %v", value, err)
		}
	}
}

func TestStatedPublicKeyMustMatch(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"missing":  func(d map[string]any) { delete(d, "public_key") },
		"empty":    func(d map[string]any) { d["public_key"] = "" },
		"number":   func(d map[string]any) { d["public_key"] = 7 },
		"other":    func(d map[string]any) { d["public_key"] = `{"kty":"OKP","crv":"Ed25519","x":"AAAA"}` },
		"not JSON": func(d map[string]any) { d["public_key"] = "x" },
	} {
		dir := t.TempDir()
		writeRaw(t, dir, testDID, editedIdentity(t, edit))
		if _, err := resolveIdentity(keyOptions{keystoreDir: dir}); err == nil {
			t.Fatalf("%s public key was accepted", name)
		}
	}
}

func TestKeystoreFileWithoutPrivateKeyIsDamaged(t *testing.T) {
	jwk := privateJWK(t, seedOf(5))
	raw := mustJSON(t, map[string]any{
		"id": testDID, "encrypted": false, "kty": "OKP", "crv": "Ed25519", "d": jwk["d"], "x": jwk["x"],
		"public_key": string(mustJSON(t, map[string]string{"kty": "OKP", "crv": "Ed25519", "x": jwk["x"]})),
	})
	dir := t.TempDir()
	writeRaw(t, dir, testDID, raw)
	if _, err := resolveIdentity(keyOptions{keystoreDir: dir}); err == nil || !strings.Contains(err.Error(), "no private key") {
		t.Fatalf("a keystore file without private_key must be damaged: %v", err)
	}
}

func TestOnlyRegularSmallValidFilesAreRead(t *testing.T) {
	good := identityFile(t, testDID, seedOf(5))
	cases := map[string]func(dir, path string){
		"symlink": func(dir, path string) {
			real := filepath.Join(t.TempDir(), "real.json")
			os.WriteFile(real, good, 0o600)
			os.Symlink(real, path)
		},
		"too large": func(dir, path string) {
			os.WriteFile(path, append(good[:len(good)-1], append([]byte(strings.Repeat(" ", 1<<20)), '}')...), 0o600)
		},
		"not UTF-8": func(dir, path string) {
			os.WriteFile(path, []byte(strings.Replace(string(good), `"algo"`, "\"\xffalgo\"", 1)), 0o600)
		},
		"lone surrogate": func(dir, path string) {
			os.WriteFile(path, []byte(strings.Replace(string(good), `"algo":"Ed25519"`, `"algo":"Ed\ud800"`, 1)), 0o600)
		},
	}
	for name, make := range cases {
		dir := t.TempDir()
		path, _ := keystorePath(dir, testDID)
		make(dir, path)
		if _, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: dir}); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestLoneSurrogateEscapesAreFound(t *testing.T) {
	for text, want := range map[string]bool{
		`"😀"`: false, `"\ud800"`: true, `"\udc00"`: true, `"\ud800x"`: true,
		`"\\ud800"`: false, `"plain"`: false, `"\ud800A"`: true, `"é"`: false,
	} {
		if got := hasLoneSurrogateEscape([]byte(text)); got != want {
			t.Fatalf("%s: %v, want %v", text, got, want)
		}
	}
}

func TestScryptSettingsAreCheckedBeforeScryptRuns(t *testing.T) {
	fixtures, _ := loadFixtures(t)
	want := fixtures["locked-identity.json"]
	params := func(d map[string]any) map[string]any {
		return d["kdf"].(map[string]any)["params"].(map[string]any)
	}
	for name, edit := range map[string]func(map[string]any){
		"too much memory": func(d map[string]any) { params(d)["n"] = 1 << 20; params(d)["r"] = 32 },
		"too much work":   func(d map[string]any) { params(d)["p"] = 16000 },
		"Params in capitals": func(d map[string]any) {
			kdf := d["kdf"].(map[string]any)
			kdf["Params"] = kdf["params"]
			delete(kdf, "params")
		},
		"no sealed key": func(d map[string]any) { delete(d, "cipher") },
		"loose base64 nonce": func(d map[string]any) {
			c := d["cipher"].(map[string]any)
			c["nonce"] = " " + c["nonce"].(string)
		},
	} {
		dir := keystoreWith(t, "locked-identity.json", want.DID, edit)
		started := time.Now()
		_, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: fixturePassphrase})
		if err == nil || !strings.Contains(err.Error(), "damaged") {
			t.Fatalf("%s: %v", name, err)
		}
		if time.Since(started) > time.Second {
			t.Fatalf("%s: took %v, scrypt ran before the cheap checks", name, time.Since(started))
		}
	}
}

func TestNonStringJWKXIsRefused(t *testing.T) {
	jwk := privateJWK(t, seedOf(5))
	raw := mustJSON(t, map[string]any{"kty": "OKP", "crv": "Ed25519", "d": jwk["d"], "x": 5})
	if _, _, _, err := identityFromKeyFile(raw); err == nil {
		t.Fatal("a JWK whose x is not a string was accepted")
	}
}

func TestHiddenFilesAreNotIdentities(t *testing.T) {
	dir := t.TempDir()
	saveIdentity(t, dir, testDID, seedOf(5))
	os.WriteFile(filepath.Join(dir, ".backup.json"), identityFile(t, "did:web:other.example", seedOf(6)), 0o600)
	id, err := resolveIdentity(keyOptions{keystoreDir: dir})
	if err != nil || id.did != testDID {
		t.Fatalf("a hidden file must not count as an identity: %v", err)
	}
}

func TestAlteredKeyListGetsTheDamageMessage(t *testing.T) {
	dir := t.TempDir()
	writeRaw(t, dir, testDID, editedIdentity(t, func(d map[string]any) { d["v"] = 2; d["keys"] = []any{} }))
	id, err := resolveIdentity(keyOptions{keystoreDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := newSigner(id, 300, true); err == nil || !strings.Contains(err.Error(), "so it was altered") {
		t.Fatalf("an altered key list must not get upgrade advice: %v", err)
	}
}

func TestRequestsNoSidecarCanSignExactlyAreRefused(t *testing.T) {
	h := localHandler(t, newTestSigner(t), serverConfig{postQuantum: pqNone})
	for _, literal := range []string{"1e21", "1e300", "12345678901234567890", "9007199254740993", "-9007199254740992"} {
		body := `{"intent":{"action":"a","target":"t","resource":"r","n":` + literal + `}}`
		rec := do(t, h, http.MethodPost, "/sign", body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "numbers in an intent") {
			t.Fatalf("%s: %d %s", literal, rec.Code, rec.Body.String())
		}
	}
	if rec := do(t, h, http.MethodPost, "/sign", `{"intent":{"action":"a","target":"t","resource":"r","n":9007199254740991}}`); rec.Code != http.StatusOK {
		t.Fatalf("the largest safe integer must be signed: %d %s", rec.Code, rec.Body.String())
	}
	rec := do(t, h, http.MethodPost, "/sign", `{"intent":{"action":"a","target":"\ud800","resource":"r"}}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "not valid Unicode") {
		t.Fatalf("lone surrogate: %d %s", rec.Code, rec.Body.String())
	}
}

func TestPythonOnlyKeySettingsAreRefused(t *testing.T) {
	home := t.TempDir()
	out, err := runMainWithEnv(t, home, []string{"VOUCH_PRIVATE_KEY={}", "VOUCH_DID=did:web:env.example"}, "--dev", "--did", testDID)
	if err == nil || !strings.Contains(out, "read by the Python sidecar only") {
		t.Fatalf("must refuse to start: %v %s", err, out)
	}
}

func TestNestingLimitIsShared(t *testing.T) {
	h := localHandler(t, newTestSigner(t), serverConfig{postQuantum: pqNone})
	nest := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	// The intent object is level 2 and its data level 3.
	ok := `{"intent":{"action":"a","target":"t","resource":"r","data":` + nest(62) + `}}`
	if rec := do(t, h, http.MethodPost, "/sign", ok); rec.Code != http.StatusOK {
		t.Fatalf("64 levels must be signed: %d %s", rec.Code, rec.Body.String())
	}
	deep := `{"intent":{"action":"a","target":"t","resource":"r","data":` + nest(63) + `}}`
	if rec := do(t, h, http.MethodPost, "/sign", deep); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "nested too deeply") {
		t.Fatalf("65 levels: %d %s", rec.Code, rec.Body.String())
	}
}

func TestDIDKeyOfAnotherKeyIsRefusedForLocalKeys(t *testing.T) {
	other, _ := signer.DIDKeyFromEd25519(ed25519.NewKeyFromSeed(seedOf(9)).Public().(ed25519.PublicKey))
	if _, err := resolveIdentity(keyOptions{did: other, dev: true, random: rand.Reader}); err == nil || !strings.Contains(err.Error(), "different key") {
		t.Fatalf("--dev with another key's did:key: %v", err)
	}
	if _, err := resolveIdentity(keyOptions{did: other, seedHex: strings.Repeat("05", 32)}); err == nil {
		t.Fatal("seed with another key's did:key was accepted")
	}
}

func TestJWKTextMustBeStrictBase64URL(t *testing.T) {
	jwk := privateJWK(t, seedOf(5))
	for name, d := range map[string]string{
		"standard alphabet": strings.NewReplacer("-", "+", "_", "/").Replace(jwk["d"]) + "+",
		"junk":              jwk["d"][:10] + "!." + jwk["d"][10:],
		"padding three":     jwk["d"] + "===",
	} {
		raw := mustJSON(t, map[string]any{"kty": "OKP", "crv": "Ed25519", "d": d})
		if _, _, _, err := identityFromKeyFile(raw); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestRepeatedMemberNamesAreFound(t *testing.T) {
	for text, want := range map[string]bool{
		`{"a":1,"a":2}`:                 true,
		`{"a":{"b":1,"b":2}}`:           true,
		`{"a":[{"x":1},{"x":2}]}`:       false,
		`{"a":[{"x":1,"x":2}]}`:         true,
		`{"a":1,"b":{"a":1}}`:           false,
		`{"a":"b","b":"a"}`:             false,
		`{"k":["a","a"],"a":1}`:         false,
		`{"intent":{},"intent":{}}`:     true,
		`[1,2,{"q":1}]`:                 false,
		`{"a":{"c":[1,{"d":2}]},"b":3}`: false,
		`{"a":{"c":[1,{"d":2}]},"a":3}`: true,
	} {
		if got := repeatsMemberName([]byte(text)); got != want {
			t.Fatalf("%s: %v, want %v", text, got, want)
		}
	}
}

func TestSignRequestsAreReadByExactNames(t *testing.T) {
	h := localHandler(t, newTestSigner(t), serverConfig{postQuantum: pqNone, defaultValidSeconds: 300, maxValidSeconds: 3600})
	for name, body := range map[string]string{
		"repeated intent":    `{"intent":{"action":"read","target":"t","resource":"r","n":9007199254740993},"intent":{"action":"read","target":"t","resource":"r"}}`,
		"merged intent":      `{"intent":{"action":"admin","target":"t","resource":"r"},"intent":{"target":"t2"}}`,
		"capital INTENT":     `{"INTENT":{"action":"read","target":"t","resource":"r"}}`,
		"not UTF-8":          "{\"intent\":{\"action\":\"read\",\"target\":\"\xff\",\"resource\":\"r\"}}",
		"surrogate bytes":    "{\"intent\":{\"action\":\"read\",\"target\":\"\xed\xa0\x80\",\"resource\":\"r\"}}",
		"seconds as decimal": `{"intent":{"action":"read","target":"t","resource":"r"},"validSeconds":60.0}`,
		"seconds as text":    `{"intent":{"action":"read","target":"t","resource":"r"},"validSeconds":"60"}`,
		"huge number":        `{"intent":{"action":"read","target":"t","resource":"r","n":1e400}}`,
	} {
		rec := do(t, h, http.MethodPost, "/sign", body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	// ValidSeconds in another case is not the member.
	rec := do(t, h, http.MethodPost, "/sign", `{"intent":{"action":"read","target":"t","resource":"r"},"ValidSeconds":3599}`)
	var credential map[string]any
	json.Unmarshal(rec.Body.Bytes(), &credential)
	from, _ := time.Parse(time.RFC3339, credential["validFrom"].(string))
	until, _ := time.Parse(time.RFC3339, credential["validUntil"].(string))
	if rec.Code != http.StatusOK || until.Sub(from) != 300*time.Second {
		t.Fatalf("ValidSeconds must be ignored: %d %v", rec.Code, until.Sub(from))
	}
	rec = do(t, h, http.MethodPost, "/sign", `{"intent":{"action":"read","target":"t","resource":"r"},"validSeconds":0,"valid_seconds":30}`)
	json.Unmarshal(rec.Body.Bytes(), &credential)
	from, _ = time.Parse(time.RFC3339, credential["validFrom"].(string))
	until, _ = time.Parse(time.RFC3339, credential["validUntil"].(string))
	if until.Sub(from) != 30*time.Second {
		t.Fatalf("valid_seconds when validSeconds is 0: %v", until.Sub(from))
	}
}

func TestContentTypeParametersAreIgnored(t *testing.T) {
	h := localHandler(t, newTestSigner(t), serverConfig{postQuantum: pqNone})
	req := httptest.NewRequest(http.MethodPost, "/sign", strings.NewReader(goodIntent))
	req.Header.Set("Content-Type", "application/json; foo")
	req.Host = "127.0.0.1:8877"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}

// Without --did, a file the reference reader cannot read is not counted as an
// identity, as in Python.
func TestUnreadableFilesAreNotCountedAsIdentities(t *testing.T) {
	dir := t.TempDir()
	saveIdentity(t, dir, testDID, seedOf(5))
	bad := []byte(strings.Replace(string(identityFile(t, "did:web:zother.example", seedOf(6))), `"encrypted":false`, `"encrypted":"yes"`, 1))
	writeRaw(t, dir, "did:web:zother.example", bad)
	id, err := resolveIdentity(keyOptions{keystoreDir: dir})
	if err != nil || id.did != testDID {
		t.Fatalf("the damaged file must not count: %v", err)
	}
}

func TestReaderParityDetails(t *testing.T) {
	jwk := privateJWK(t, seedOf(5))
	// A keystore file must carry its private JWK as text, as `vouch init` writes it.
	dir := t.TempDir()
	writeRaw(t, dir, testDID, editedIdentity(t, func(d map[string]any) { d["private_key"] = jwk }))
	if _, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: dir}); err == nil {
		t.Fatal("a private_key object in a keystore file was accepted")
	}
	// A repeated member is damage.
	dir = t.TempDir()
	writeRaw(t, dir, testDID, []byte(strings.Replace(string(identityFile(t, testDID, seedOf(5))), `"algo":"Ed25519"`, `"algo":"Ed25519","algo":"x"`, 1)))
	if _, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: dir}); err == nil || !strings.Contains(err.Error(), "repeats a member name") {
		t.Fatalf("repeated member: %v", err)
	}
	// "keys": null reads as a missing key list.
	dir = t.TempDir()
	writeRaw(t, dir, testDID, editedIdentity(t, func(d map[string]any) { d["v"] = 2; d["keys"] = nil }))
	if _, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: dir}); err == nil || !strings.Contains(err.Error(), "key list is missing") {
		t.Fatalf("null key list: %v", err)
	}
	// A --key identity file states its own public key.
	other := privateJWK(t, seedOf(6))
	raw := editedIdentity(t, func(d map[string]any) {
		d["public_key"] = string(mustJSON(t, map[string]string{"kty": "OKP", "crv": "Ed25519", "x": other["x"]}))
	})
	if _, _, _, err := identityFromKeyFile(raw); err == nil {
		t.Fatal("a --key identity file with another key's public key was accepted")
	}
}

func TestWrongPassphraseNamesTheIdentity(t *testing.T) {
	fixtures, _ := loadFixtures(t)
	want := fixtures["locked-identity.json"]
	dir := keystoreWith(t, "locked-identity.json", want.DID, nil)
	_, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: "not it"})
	if err == nil || err.Error() != "wrong passphrase for "+want.DID {
		t.Fatalf("%v", err)
	}
}

func TestScryptBlockMemoryIsLimitedToo(t *testing.T) {
	fixtures, _ := loadFixtures(t)
	want := fixtures["locked-identity.json"]
	dir := keystoreWith(t, "locked-identity.json", want.DID, func(d map[string]any) {
		p := d["kdf"].(map[string]any)["params"].(map[string]any)
		p["n"], p["r"], p["p"] = 4, 1, 1<<22
	})
	started := time.Now()
	_, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: fixturePassphrase})
	if err == nil || !strings.Contains(err.Error(), "too much memory or time") || time.Since(started) > time.Second {
		t.Fatalf("%v after %v", err, time.Since(started))
	}
}
