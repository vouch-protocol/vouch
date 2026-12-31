package signer

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// ---------------------------------------------------------------------------
// Strict Ed25519: small-order keys and R values are computed, not copied.
// ---------------------------------------------------------------------------

// leBytes writes v as 32 little-endian bytes.
func leBytes(v *big.Int) []byte {
	be := v.FillBytes(make([]byte, 32))
	out := make([]byte, 32)
	for i := range be {
		out[31-i] = be[i]
	}
	return out
}

// smallOrderYs computes the y coordinates of the eight points of small order:
// the identity (y=1), the point of order 2 (y=-1), the two of order 4 (y=0),
// and the four of order 8, whose y satisfies d*y^4 + 2*y^2 - 1 = 0 (from
// x^2 = -y^2, the condition for 2P to have order 4).
func smallOrderYs(t *testing.T) []*big.Int {
	t.Helper()
	ys := []*big.Int{big.NewInt(1), new(big.Int).Sub(edP, big.NewInt(1)), big.NewInt(0)}
	onePlusD := new(big.Int).Add(edD, big.NewInt(1))
	root := new(big.Int).ModSqrt(onePlusD.Mod(onePlusD, edP), edP)
	if root == nil {
		t.Fatal("1 + d has no square root")
	}
	dInv := new(big.Int).ModInverse(edD, edP)
	found := 0
	for _, r := range []*big.Int{root, new(big.Int).Sub(edP, root)} {
		y2 := new(big.Int).Sub(r, big.NewInt(1))
		y2.Mul(y2, dInv).Mod(y2, edP)
		y := new(big.Int).ModSqrt(y2, edP)
		if y == nil {
			continue
		}
		for _, cand := range []*big.Int{y, new(big.Int).Sub(edP, y)} {
			pt, err := decodeEdPoint(leBytes(cand))
			if err != nil {
				continue
			}
			if pt.double().double().isIdentity() || !pt.double().double().double().isIdentity() {
				t.Fatalf("computed y does not give a point of order 8")
			}
			ys = append(ys, cand)
			found++
		}
	}
	if found != 2 {
		t.Fatalf("expected two order-8 y values, found %d", found)
	}
	return ys
}

// smallOrderEncodings returns every 32-byte encoding of a small-order point:
// both sign bits, and y + p where that still fits in 255 bits.
func smallOrderEncodings(t *testing.T) [][]byte {
	limit := new(big.Int).Lsh(big.NewInt(1), 255)
	var out [][]byte
	for _, y := range smallOrderYs(t) {
		for _, v := range []*big.Int{y, new(big.Int).Add(y, edP)} {
			if v.Cmp(limit) >= 0 {
				continue
			}
			for _, sign := range []byte{0, 0x80} {
				enc := leBytes(v)
				enc[31] |= sign
				out = append(out, enc)
			}
		}
	}
	return out
}

func TestSmallOrderPublicKeysAreRefused(t *testing.T) {
	encodings := smallOrderEncodings(t)
	if len(encodings) < 14 {
		t.Fatalf("only %d small-order encodings computed", len(encodings))
	}
	for _, enc := range encodings {
		if CheckEd25519PublicKey(enc) == nil {
			t.Errorf("small-order key %x accepted", enc)
		}
		mk := "z" + b58Encode(append(append([]byte{}, Ed25519PubPrefix...), enc...))
		if _, _, err := MultikeyDecode(mk); err == nil {
			t.Errorf("small-order key %x decoded as a Multikey", enc)
		}
	}
	for i := 0; i < 64; i++ {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		if err := CheckEd25519PublicKey(pub); err != nil {
			t.Fatalf("honest key refused: %v", err)
		}
	}
}

func TestNonCanonicalPublicKeyIsRefused(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	y := new(big.Int).SetBytes(reverse(pub))
	y.SetBit(y, 255, 0)
	if y.Cmp(new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), edP)) < 0 {
		// y + p fits in 255 bits: that is a second spelling of the same point.
		alias := leBytes(new(big.Int).Add(y, edP))
		alias[31] |= pub[31] & 0x80
		if CheckEd25519PublicKey(alias) == nil {
			t.Fatal("non-canonical alias accepted")
		}
	}
	if CheckEd25519PublicKey(leBytes(edP)) == nil {
		t.Fatal("y = p accepted")
	}
}

func reverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

// A signature with R = identity and S = 0 verifies for every message under
// the identity key in crypto/ed25519; the strict check refuses it.
func TestForgedSignatureUnderWeakKeyIsRefused(t *testing.T) {
	weak := leBytes(big.NewInt(1))
	sig := make([]byte, 64)
	sig[0] = 1 // R = identity encoding
	msg := []byte("any message at all")
	if !ed25519.Verify(ed25519.PublicKey(weak), msg, sig) {
		t.Skip("this Go version already refuses the identity key")
	}
	if verifyEd25519Strict(weak, msg, sig) {
		t.Fatal("strict verify accepted a forged signature under the identity key")
	}
}

// An honest key can make a signature whose R is the identity (S = k*a): the
// stdlib accepts it, the strict check (like Rust's verify_strict) refuses it.
func TestSignatureWithSmallOrderRIsRefused(t *testing.T) {
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	h := sha512.Sum512(seed)
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	a := new(big.Int).SetBytes(reverse(h[:32]))
	order := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 252), mustBig("27742317777372353535851937790883648493"))
	R := leBytes(big.NewInt(1))
	msg := []byte("signed with R at the identity")
	kh := sha512.New()
	kh.Write(R)
	kh.Write(pub)
	kh.Write(msg)
	k := new(big.Int).SetBytes(reverse(kh.Sum(nil)))
	k.Mod(k, order)
	S := new(big.Int).Mul(k, a)
	S.Mod(S, order)
	sig := append(append([]byte{}, R...), leBytes(S)...)
	if !ed25519.Verify(pub, msg, sig) {
		t.Fatal("test construction is wrong: stdlib refuses the identity-R signature")
	}
	if verifyEd25519Strict(pub, msg, sig) {
		t.Fatal("strict verify accepted a small-order R")
	}
}

func mustBig(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic(s)
	}
	return v
}

func TestStrictVerifyNeverPanicsOnLengths(t *testing.T) {
	for _, n := range []int{0, 1, 31, 33, 64} {
		if verifyEd25519Strict(make([]byte, n), []byte("m"), make([]byte, 64)) {
			t.Fatalf("key of %d bytes verified", n)
		}
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig := ed25519.Sign(priv, []byte("m"))
	for _, n := range []int{0, 63, 65} {
		if verifyEd25519Strict(pub, []byte("m"), make([]byte, n)) {
			t.Fatalf("signature of %d bytes verified", n)
		}
	}
	if !verifyEd25519Strict(pub, []byte("m"), sig) {
		t.Fatal("honest signature refused")
	}
}

// ---------------------------------------------------------------------------
// Multikey and base58 (D7, D8, D26)
// ---------------------------------------------------------------------------

func TestMulticodecPrefixesAreTheVarintOfTheirCodes(t *testing.T) {
	for _, c := range []struct {
		prefix []byte
		code   uint64
	}{
		{Ed25519PubPrefix, 0xed}, {Ed25519PrivPrefix, 0x1300},
		{MLDSA44PubPrefix, 0x1210}, {MLDSA44PrivPrefix, 0x1317},
	} {
		got, n := binary.Uvarint(c.prefix)
		if n != len(c.prefix) || got != c.code {
			t.Errorf("prefix %x decodes to %#x, want %#x", c.prefix, got, c.code)
		}
	}
}

func TestMultikeyDecodeRefusesPrivateCodecsWrongLengthsAndTheRetiredCode(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	ml, _, _ := mldsa44.GenerateKey(rand.Reader)
	mlRaw, _ := ml.MarshalBinary()
	enc := func(prefix, body []byte) string {
		return "z" + b58Encode(append(append([]byte{}, prefix...), body...))
	}
	bad := map[string]string{
		"ed25519 private codec": enc(Ed25519PrivPrefix, pub),
		"ml-dsa private codec":  enc(MLDSA44PrivPrefix, make([]byte, 2560)),
		"ed25519 31 bytes":      enc(Ed25519PubPrefix, pub[:31]),
		"ed25519 33 bytes":      enc(Ed25519PubPrefix, append(append([]byte{}, pub...), 0)),
		"ml-dsa 1311 bytes":     enc(MLDSA44PubPrefix, mlRaw[:1311]),
		"ml-dsa 1313 bytes":     enc(MLDSA44PubPrefix, append(append([]byte{}, mlRaw...), 0)),
		"retired 0x1207 code":   enc(binary.AppendUvarint(nil, 0x1207), mlRaw),
		"retired 0x1208 code":   enc(binary.AppendUvarint(nil, 0x1208), mlRaw),
		"prefix only":           enc(Ed25519PubPrefix, nil),
		"empty":                 "z",
		"not base58btc":         "u" + base64.RawURLEncoding.EncodeToString(pub),
		"invalid character":     "z0OIl",
		"non-ASCII":             "z6Mké",
	}
	for name, mk := range bad {
		if _, _, err := MultikeyDecode(mk); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	// An ML-DSA key in base58btc ("z") is refused by name, with no fallback;
	// the retired 0x1207 code is no key at all.
	if _, _, err := MultikeyDecode(enc(MLDSA44PubPrefix, mlRaw)); err == nil || !strings.Contains(err.Error(), ReasonPQKeyNotBase64URL) {
		t.Fatalf("a z ML-DSA-44 key: %v", err)
	}
	if _, _, err := MultikeyDecode(enc(binary.AppendUvarint(nil, 0x1207), mlRaw)); err == nil {
		t.Fatal("the retired ML-DSA-44 code decoded")
	}
	mk, _ := EncodeMLDSAPublic(mlRaw)
	if alg, raw, err := MultikeyDecode(mk); !strings.HasPrefix(mk, "u") || err != nil || alg != "ML-DSA-44" || len(raw) != 1312 {
		t.Fatalf("ML-DSA-44 key: %s %s %d %v", mk[:1], alg, len(raw), err)
	}
}

func TestBase58IsBoundedBeforeDecoding(t *testing.T) {
	start := time.Now()
	if _, err := b58Decode(strings.Repeat("2", MaxBase58Len+1)); err == nil {
		t.Fatal("over-long base58 decoded")
	}
	if _, err := Ed25519FromDIDKey("did:key:z" + strings.Repeat("2", 1<<20)); err == nil {
		t.Fatal("over-long did:key decoded")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("refusing long input took %v", time.Since(start))
	}
	if _, err := b58Decode(strings.Repeat("2", MaxBase58Len)); err != nil {
		t.Fatalf("base58 at the limit refused: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Verifier binding, version, keys, time (D1, D4, D6, D13)
// ---------------------------------------------------------------------------

func didKeySigner(t *testing.T) *Signer {
	t.Helper()
	id, err := GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{DID: id.DID, Ed25519Seed: id.Seed, MLDSAPrivateKey: testMLDSAKey(t), DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// resign replaces the proof after edit changes the credential, so a check
// other than the signature is what refuses it.
func resign(t *testing.T, s *Signer, cred map[string]any, edit func(cred, proof map[string]any)) map[string]any {
	t.Helper()
	out := unsecuredDocument(deepCopy(t, cred))
	proofMap := proofToMap(DataIntegrityProof{
		Type: ProofTypeDataIntegrity, Cryptosuite: CryptosuiteEddsaJcs2022,
		Created: formatISO8601(time.Now()), VerificationMethod: s.VerificationMethodID(), ProofPurpose: "assertionMethod",
	})
	edit(out, proofMap)
	input, err := HashData(out, proofMap)
	if err != nil {
		t.Fatal(err)
	}
	proofMap["proofValue"] = "z" + b58Encode(ed25519.Sign(s.ed25519Private, input))
	out["proof"] = proofMap
	return out
}

func deepCopy(t *testing.T, v map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerifierRefusesProofsNotBoundToTheIssuer(t *testing.T) {
	s := didKeySigner(t)
	other := didKeySigner(t)
	cred, err := s.Sign(SignOptions{Intent: validIntent()})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, err := verifyAnyDidKey(cred, nil, 30); !ok || err != nil {
		t.Fatalf("baseline: %v %v", ok, err)
	}
	cases := map[string]func(cred, proof map[string]any){
		"purpose authentication":       func(_, p map[string]any) { p["proofPurpose"] = "authentication" },
		"purpose capabilityInvocation": func(_, p map[string]any) { p["proofPurpose"] = "capabilityInvocation" },
		"purpose missing":              func(_, p map[string]any) { delete(p, "proofPurpose") },
		"vm of another did":            func(_, p map[string]any) { p["verificationMethod"] = other.VerificationMethodID() },
		"vm missing":                   func(_, p map[string]any) { delete(p, "verificationMethod") },
		"vm prefix trick":              func(c, p map[string]any) { p["verificationMethod"] = s.DID() + "x#key-1" },
		"no vouchVersion": func(c, _ map[string]any) {
			delete(c["credentialSubject"].(map[string]any), "vouchVersion")
		},
		"unsupported vouchVersion": func(c, _ map[string]any) {
			c["credentialSubject"].(map[string]any)["vouchVersion"] = "2.0"
		},
		"numeric vouchVersion": func(c, _ map[string]any) {
			c["credentialSubject"].(map[string]any)["vouchVersion"] = 1.0
		},
		"resource number": func(c, _ map[string]any) {
			c["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"] = 7.0
		},
		"resource empty": func(c, _ map[string]any) {
			c["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"] = ""
		},
		"inverted window": func(c, _ map[string]any) {
			c["validFrom"], c["validUntil"] = c["validUntil"], c["validFrom"]
		},
		"single-digit hour": func(c, _ map[string]any) { c["validUntil"] = "2099-01-01T1:00:00Z" },
		"offset 24:00":      func(c, _ map[string]any) { c["validUntil"] = "2099-01-01T10:00:00+24:00" },
		"leap second":       func(c, _ map[string]any) { c["validUntil"] = "2098-12-31T23:59:60Z" },
		"no offset":         func(c, _ map[string]any) { c["validUntil"] = "2099-01-01T10:00:00" },
		"proof expired":     func(_, p map[string]any) { p["expires"] = "2020-01-01T00:00:00Z" },
		"proof expires bad": func(_, p map[string]any) { p["expires"] = "soon" },
	}
	for name, edit := range cases {
		tampered := resign(t, s, cred, edit)
		if ok, _, err := verifyAnyDidKey(tampered, nil, 30); ok {
			t.Errorf("%s: accepted (err %v)", name, err)
		}
	}
	// The same re-signing with no edit still verifies, so each refusal above
	// is the check, not the signature.
	if ok, _, err := verifyAnyDidKey(resign(t, s, cred, func(_, _ map[string]any) {}), nil, 30); !ok || err != nil {
		t.Fatalf("re-signed baseline refused: %v", err)
	}
	// A did:key signer names its key by its value or the earlier #key-1;
	// a VM with no fragment, another key's value or any other label is not
	// bound to the issuer.
	mb := strings.TrimPrefix(s.DID(), "did:key:")
	for _, vm := range []string{s.DID() + "#" + mb, s.DID() + "#key-1"} {
		named := resign(t, s, cred, func(_, p map[string]any) { p["verificationMethod"] = vm })
		if ok, _, err := verifyAnyDidKey(named, nil, 30); !ok {
			t.Fatalf("%s refused: %v", vm, err)
		}
	}
	otherKey := didKeySigner(t)
	for _, vm := range []string{
		s.DID(),
		s.DID() + "#" + strings.TrimPrefix(otherKey.DID(), "did:key:"),
		s.DID() + "#primary",
	} {
		named := resign(t, s, cred, func(_, p map[string]any) { p["verificationMethod"] = vm })
		if ok, _, _ := verifyAnyDidKey(named, nil, 30); ok {
			t.Fatalf("%s accepted", vm)
		}
	}
}

func TestVerifierKeyRules(t *testing.T) {
	s := didKeySigner(t)
	cred, _ := s.Sign(SignOptions{Intent: validIntent()})
	other := didKeySigner(t)

	// A did:key issuer's key comes from the DID; another key cannot stand in.
	if ok, _, _ := Verify(cred, other.PublicKeyEd25519(), 30); ok {
		t.Fatal("a key other than the did:key's own verified")
	}
	// No key and an issuer that cannot be resolved offline: refused, never passed.
	web := newTestSigner(t, "did:web:agent.example.com")
	webCred, _ := web.Sign(SignOptions{Intent: validIntent()})
	if ok, _, err := verifyAnyDidKey(webCred, nil, 30); ok || !errors.Is(err, ErrNoVerificationKey) {
		t.Fatalf("no key: ok=%v err=%v", ok, err)
	}
	if ok, _, err := verifyCredentialAnyDidKey(webCred, nil, formatISO8601(time.Now()), 30); ok || !errors.Is(err, ErrNoVerificationKey) {
		t.Fatalf("VerifyCredential without a key: ok=%v err=%v", ok, err)
	}
	// Hostile key lengths never panic.
	for _, n := range []int{0, 1, 31, 33, 64} {
		if ok, _, _ := Verify(webCred, make([]byte, n), 30); ok {
			t.Fatalf("a %d-byte key verified", n)
		}
	}
	// A did:key that does not decode is refused cleanly.
	broken := deepCopy(t, cred)
	broken["issuer"] = "did:key:z" + b58Encode(append(append([]byte{}, Ed25519PubPrefix...), make([]byte, 31)...))
	if ok, _, _ := verifyAnyDidKey(broken, nil, 30); ok {
		t.Fatal("a 31-byte did:key verified")
	}
}

func TestVerifierRefusesBadSkewAndNow(t *testing.T) {
	s := didKeySigner(t)
	cred, _ := s.Sign(SignOptions{Intent: validIntent()})
	now := formatISO8601(time.Now())
	for _, skew := range []int64{-1, 121, 1 << 62, -(1 << 62)} {
		if ok, _, err := verifyCredentialAnyDidKey(cred, nil, now, skew); ok || err == nil {
			t.Errorf("skew %d: ok=%v err=%v", skew, ok, err)
		}
	}
	for _, n := range []string{"2026-11-29T10:00:00", "garbage", "2026-11-29 10:00:00Z", "2026-11-29T10:00:00z"} {
		if ok, _, err := verifyCredentialAnyDidKey(cred, nil, n, 30); ok || err == nil {
			t.Errorf("now %q: ok=%v err=%v", n, ok, err)
		}
	}
	if ok, _, err := verifyCredentialAnyDidKey(cred, nil, now, 120); !ok || err != nil {
		t.Fatalf("skew 120: %v %v", ok, err)
	}
}

func TestVerifierKeepsFractionalSeconds(t *testing.T) {
	s := didKeySigner(t)
	cred, _ := s.Sign(SignOptions{Intent: validIntent()})
	until := asString(cred["validUntil"])
	edited := resign(t, s, cred, func(c, _ map[string]any) {
		c["validUntil"] = strings.TrimSuffix(until, "Z") + ".000001Z"
	})
	// Times are read to the microsecond, as the reference reads them.
	if ok, _, _ := verifyCredentialAnyDidKey(edited, nil, until, 0); !ok {
		t.Fatal("now equal to a validUntil one microsecond later was refused")
	}
	after := strings.TrimSuffix(until, "Z") + ".000002Z"
	if ok, _, _ := verifyCredentialAnyDidKey(edited, nil, after, 0); ok {
		t.Fatal("now one microsecond past validUntil was accepted")
	}
}

// ---------------------------------------------------------------------------
// proofValue strictness and proof sets (D12, D22)
// ---------------------------------------------------------------------------

func hybridSigner(t *testing.T) *Signer {
	t.Helper()
	id, _ := GenerateIdentity("")
	s, err := New(Config{DID: id.DID, Ed25519Seed: id.Seed, MLDSAPrivateKey: testMLDSAKey(t), DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestProofValueDecodingIsStrict(t *testing.T) {
	s := hybridSigner(t)
	cred, err := s.SignPostQuantum(SignOptions{Intent: validIntent()})
	if err != nil {
		t.Fatal(err)
	}
	ml := s.PublicKeyMLDSA()
	if ok, _, err := verifyAnyDidKey(cred, nil, 30, ml); !ok || err != nil {
		t.Fatalf("baseline: %v %v", ok, err)
	}
	mlIndex := 1
	pv := cred["proof"].([]any)[mlIndex].(map[string]any)["proofValue"].(string)
	raw, _ := base64.RawURLEncoding.DecodeString(pv[1:])
	mutations := map[string]string{
		"padding":         pv + "==",
		"newline":         pv[:100] + "\n" + pv[100:],
		"carriage return": pv[:100] + "\r" + pv[100:],
		"space":           pv[:100] + " " + pv[100:],
		"std alphabet":    "u" + base64.RawStdEncoding.EncodeToString(raw),
		"trailing byte":   "u" + base64.RawURLEncoding.EncodeToString(append(append([]byte{}, raw...), 0)),
		"truncated":       "u" + base64.RawURLEncoding.EncodeToString(raw[:len(raw)-1]),
	}
	// Non-canonical trailing bits: 2420 bytes leave two unused bits in the
	// last character, zero in the canonical spelling; set one of them.
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	idx := strings.IndexByte(alphabet, pv[len(pv)-1])
	mutations["non-canonical trailing bits"] = pv[:len(pv)-1] + string(alphabet[idx|1])
	for name, value := range mutations {
		tampered := deepCopy(t, cred)
		tampered["proof"].([]any)[mlIndex].(map[string]any)["proofValue"] = value
		if ok, _, _ := verifyAnyDidKey(tampered, nil, 30, ml); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	// A base58btc spelling of the same signature is refused: base58 is only
	// read inside the earlier composite profile (D34).
	legacy := deepCopy(t, cred)
	legacy["proof"].([]any)[mlIndex].(map[string]any)["proofValue"] = "z" + b58Encode(raw)
	if ok, _, _ := verifyAnyDidKey(legacy, nil, 30, ml); ok {
		t.Fatal("a base58 ML-DSA proofValue in a proof set verified")
	}
	// Ed25519 proofValue that is not 64 bytes.
	single, _ := s.Sign(SignOptions{Intent: validIntent()})
	edPV := single["proof"].(map[string]any)["proofValue"].(string)
	sig, _ := b58Decode(edPV[1:])
	for name, value := range map[string]string{
		"leading zero byte": "z1" + edPV[1:],
		"63 bytes":          "z" + b58Encode(sig[:63]),
		"65 bytes":          "z" + b58Encode(append(append([]byte{}, sig...), 1)),
		"too long":          "z" + strings.Repeat("2", MaxBase58Len+1),
	} {
		tampered := deepCopy(t, single)
		tampered["proof"].(map[string]any)["proofValue"] = value
		if ok, _, _ := verifyAnyDidKey(tampered, nil, 30); ok {
			t.Errorf("ed25519 %s: accepted", name)
		}
	}
}

func TestProofSetChecksTypeAndEveryMember(t *testing.T) {
	s := hybridSigner(t)
	cred, _ := s.SignPostQuantum(SignOptions{Intent: validIntent()})
	ml := s.PublicKeyMLDSA()
	other := hybridSigner(t)
	edits := map[string]func(proofs []any) []any{
		"ml-dsa type wrong": func(p []any) []any {
			p[1].(map[string]any)["type"] = "Ed25519Signature2020"
			return p
		},
		"ml-dsa purpose authentication": func(p []any) []any {
			p[1].(map[string]any)["proofPurpose"] = "authentication"
			return p
		},
		"ml-dsa vm of another did": func(p []any) []any {
			p[1].(map[string]any)["verificationMethod"] = other.MLDSAVerificationMethodID()
			return p
		},
		"ed vm of another did": func(p []any) []any {
			p[0].(map[string]any)["verificationMethod"] = other.VerificationMethodID()
			return p
		},
		"ml-dsa member dropped":     func(p []any) []any { return p[:1] },
		"non-object member":         func(p []any) []any { return append(p, "junk") },
		"unbound extra member":      func(p []any) []any { return append(p, map[string]any{"type": "X"}) },
		"set turned into an object": nil,
	}
	for name, edit := range edits {
		tampered := deepCopy(t, cred)
		if edit == nil {
			tampered["proof"] = tampered["proof"].([]any)[0]
		} else {
			tampered["proof"] = edit(tampered["proof"].([]any))
		}
		if ok, _, _ := verifyAnyDidKey(tampered, nil, 30, ml); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	// VerifyDualProof on its own also checks the ML-DSA type exactly.
	tampered := deepCopy(t, cred)
	tampered["proof"].([]any)[1].(map[string]any)["type"] = "Other"
	if ok, _ := VerifyDualProof(tampered, s.PublicKeyEd25519(), ml); ok {
		t.Fatal("VerifyDualProof accepted a wrong ML-DSA proof type")
	}
	// A nil ML-DSA key is an error, never a panic.
	if _, err := VerifyDualProof(cred, s.PublicKeyEd25519(), nil); !errors.Is(err, ErrMissingMLDSAKey) {
		t.Fatalf("nil key: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Chains: trusted roots, size guard, signed links, post-quantum grants
// (D10, D20, D25)
// ---------------------------------------------------------------------------

func chainFixture(t *testing.T) (root, leaf *Signer, cred map[string]any) {
	t.Helper()
	root = didKeySigner(t)
	leaf = didKeySigner(t)
	grant, err := root.Sign(SignOptions{Intent: map[string]any{
		"action": "read", "target": "t", "resource": "https://x/a", "delegatee": leaf.DID(),
	}, ValidSeconds: 600})
	if err != nil {
		t.Fatal(err)
	}
	cred, err = leaf.Sign(SignOptions{Intent: map[string]any{
		"action": "read", "target": "t", "resource": "https://x/a/b",
	}, ParentCredential: grant})
	if err != nil {
		t.Fatal(err)
	}
	return root, leaf, cred
}

func TestChainNeedsTrustedRoots(t *testing.T) {
	root, _, cred := chainFixture(t)
	if ok, _, err := verifyAnyDidKey(cred, nil, 30); ok || !errors.Is(err, ErrChainRootsRequired) {
		t.Fatalf("no roots: ok=%v err=%v", ok, err)
	}
	if err := ErrChainRootsRequired.Error(); err != "the chain's starting point is not trusted: pass trusted roots" {
		t.Fatalf("reason text changed: %q", err)
	}
	ok, passport, err := VerifyWith(cred, WithoutPinnedDidKey(), WithTrustedRoot(root.DID()))
	if !ok || err != nil {
		t.Fatalf("with roots: %v %v", ok, err)
	}
	if len(passport.DelegationChain) != 1 || passport.DelegationChain[0].Issuer != root.DID() {
		t.Fatalf("passport chain: %+v", passport.DelegationChain)
	}
	if ok, _, _ := VerifyWith(cred, WithoutPinnedDidKey(), WithTrustedRoot("did:key:z6MkSomeoneElse")); ok {
		t.Fatal("a chain from an untrusted root verified")
	}
	// A credential with no chain needs no roots.
	plain, _ := root.Sign(SignOptions{Intent: validIntent()})
	if ok, _, err := verifyAnyDidKey(plain, nil, 30); !ok || err != nil {
		t.Fatalf("plain credential: %v %v", ok, err)
	}
}

func TestPassportChainComesFromTheSignedGrant(t *testing.T) {
	root, leaf, cred := chainFixture(t)
	// The unsigned link fields beside the grant are not covered by the grant's
	// signature; rewrite them and re-sign the leaf.
	forged := resign(t, leaf, cred, func(c, _ map[string]any) {
		link := c["credentialSubject"].(map[string]any)["delegationChain"].([]any)[0].(map[string]any)
		link["intent"] = map[string]any{"action": "delete", "resource": "https://x"}
		link["validUntil"] = "2099-01-01T00:00:00Z"
	})
	ok, passport, err := VerifyWith(forged, WithoutPinnedDidKey(), WithTrustedRoot(root.DID()))
	if !ok || err != nil {
		t.Fatalf("verify: %v %v", ok, err)
	}
	got := passport.DelegationChain[0]
	if got.Intent["action"] != "read" || got.ValidUntil == "2099-01-01T00:00:00Z" {
		t.Fatalf("passport chain was built from unsigned link fields: %+v", got)
	}
}

func TestOversizedChainIsRefusedBeforeSignatures(t *testing.T) {
	root, leaf, cred := chainFixture(t)
	big := resign(t, leaf, cred, func(c, _ map[string]any) {
		link := c["credentialSubject"].(map[string]any)["delegationChain"].([]any)[0].(map[string]any)
		link["note"] = strings.Repeat("a", MaxEncodedChainBytes)
	})
	if ok, _, _ := VerifyWith(big, WithoutPinnedDidKey(), WithTrustedRoot(root.DID())); ok {
		t.Fatal("an over-1 MiB chain verified")
	}
	if got := VerifyDelegationChain(big, formatISO8601(time.Now()), 30, nil, nil); got != ReasonBudgetExceeded {
		t.Fatalf("chain reason %q", got)
	}
}

// The leaf's ML-DSA-44 key applies to the leaf only (D33, L6). Grants need a
// post-quantum proof with WithRequirePostQuantum, and their ML-DSA member is
// checked whenever the grant issuer's key is known.
func TestPostQuantumRequirementCoversEveryGrant(t *testing.T) {
	root := hybridSigner(t)
	leaf := hybridSigner(t)
	classicalGrant, _ := root.Sign(SignOptions{Intent: map[string]any{
		"action": "read", "target": "t", "resource": "https://x/a", "delegatee": leaf.DID(),
	}, ValidSeconds: 600})
	cred, err := leaf.SignPostQuantum(SignOptions{Intent: map[string]any{
		"action": "read", "target": "t", "resource": "https://x/a",
	}, ParentCredential: classicalGrant})
	if err != nil {
		t.Fatal(err)
	}
	mlKeys := map[string]sign.PublicKey{root.DID(): root.PublicKeyMLDSA()}
	resolver := WithMLDSAKeyResolver(func(did string) (sign.PublicKey, error) {
		if k, ok := mlKeys[did]; ok {
			return k, nil
		}
		return nil, nil
	})
	leafKey := WithMLDSAPublicKey(leaf.PublicKeyMLDSA())
	roots := WithTrustedRoot(root.DID())
	// The leaf's key alone does not make a classical grant post-quantum.
	if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), leafKey, roots, WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("classical grant under a post-quantum leaf: %v %v", ok, err)
	}
	// A resolver that knows the root's ML-DSA-44 key makes that proof
	// required on the root's grants: the classical grant is refused.
	if ok, _, _ := VerifyWith(cred, WithoutPinnedDidKey(), leafKey, roots, resolver, WithoutReplayStore()); ok {
		t.Fatal("a classical grant from a root whose ML-DSA-44 key the resolver knows was accepted")
	}
	// Required everywhere, a classical grant is refused.
	if ok, _, _ := VerifyWith(cred, WithoutPinnedDidKey(), leafKey, roots, resolver, WithRequirePostQuantum(true), WithoutReplayStore()); ok {
		t.Fatal("a classical grant passed under WithRequirePostQuantum")
	}
	// The leaf's own proof is still post-quantum checked.
	if ok, _, _ := VerifyWith(classicalGrant, WithoutPinnedDidKey(), WithMLDSAPublicKey(root.PublicKeyMLDSA()), WithoutReplayStore()); ok {
		t.Fatal("a classical credential passed with an ML-DSA-44 key supplied")
	}

	pqGrant, _ := root.SignPostQuantum(SignOptions{Intent: map[string]any{
		"action": "read", "target": "t", "resource": "https://x/a", "delegatee": leaf.DID(),
	}, ValidSeconds: 600})
	pqCred, err := leaf.SignPostQuantum(SignOptions{Intent: map[string]any{
		"action": "read", "target": "t", "resource": "https://x/a",
	}, ParentCredential: pqGrant})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, err := VerifyWith(pqCred, WithoutPinnedDidKey(), leafKey, roots, resolver, WithRequirePostQuantum(true), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("post-quantum chain refused: %v", err)
	}
	// Required everywhere, a grant whose issuer's ML-DSA key is unknown fails.
	if ok, _, _ := VerifyWith(pqCred, WithoutPinnedDidKey(), leafKey, roots, WithRequirePostQuantum(true), WithoutReplayStore()); ok {
		t.Fatal("a grant verified without its issuer's ML-DSA-44 key")
	}
	// A known grant ML key is checked: a broken ML member refuses.
	broken := deepCopy(t, pqGrant)
	broken["proof"].([]any)[1].(map[string]any)["proofValue"] = "uAAAA"
	brokenCred, err := leaf.SignPostQuantum(SignOptions{Intent: map[string]any{
		"action": "read", "target": "t", "resource": "https://x/a",
	}, ParentCredential: broken})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := VerifyWith(brokenCred, WithoutPinnedDidKey(), leafKey, roots, resolver, WithoutReplayStore()); ok {
		t.Fatal("a broken ML member passed with its key known")
	}
	// Every proof on a grant verifies with a key the verifier knows, so an
	// ML member whose key is not known refuses the grant.
	if ok, _, _ := VerifyWith(brokenCred, WithoutPinnedDidKey(), leafKey, roots, WithoutReplayStore()); ok {
		t.Fatal("a grant ML member passed with no key known")
	}
}

// ---------------------------------------------------------------------------
// Replay store (D3)
// ---------------------------------------------------------------------------

type failingStore struct{}

func (failingStore) CheckAndMark(string, time.Time) (bool, error) { return false, errors.New("down") }

func TestReplayStoreRefusesASecondPresentation(t *testing.T) {
	s := didKeySigner(t)
	cred, _ := s.Sign(SignOptions{Intent: validIntent()})
	store := NewMemoryReplayStore(10)
	if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), WithReplayStore(store)); !ok || err != nil {
		t.Fatalf("first: %v %v", ok, err)
	}
	if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), WithReplayStore(store)); ok || !errors.Is(err, ErrCredentialAlreadyUsed) {
		t.Fatalf("replayed credential: ok=%v err=%v", ok, err)
	}
	if ErrCredentialAlreadyUsed.Error() != "this credential was already used" {
		t.Fatalf("refusal text changed: %q", ErrCredentialAlreadyUsed)
	}
	// Turned off, there is no replay tracking.
	for i := 0; i < 2; i++ {
		if ok, _, _ := VerifyWith(cred, WithoutPinnedDidKey(), WithoutReplayStore()); !ok {
			t.Fatal("verification without a store refused")
		}
	}
	// A store that cannot answer refuses.
	if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), WithReplayStore(failingStore{})); ok || !errors.Is(err, ErrReplayStore) {
		t.Fatalf("failing store: ok=%v err=%v", ok, err)
	}
	// An invalid credential does not use up a slot.
	tampered := deepCopy(t, cred)
	tampered["credentialSubject"].(map[string]any)["intent"].(map[string]any)["action"] = "x"
	fresh := NewMemoryReplayStore(10)
	_, _, _ = VerifyWith(tampered, WithoutPinnedDidKey(), WithReplayStore(fresh))
	if fresh.Len() != 0 {
		t.Fatal("a refused credential was marked")
	}
}

func TestMemoryReplayStoreIsAtomicAndNeverEvictsLiveEntries(t *testing.T) {
	store := NewMemoryReplayStore(2)
	exp := time.Now().Add(time.Hour)
	var wg sync.WaitGroup
	wins := make(chan bool, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fresh, err := store.CheckAndMark("same", exp)
			wins <- fresh && err == nil
		}()
	}
	wg.Wait()
	close(wins)
	n := 0
	for w := range wins {
		if w {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d presentations accepted, want 1", n)
	}
	if fresh, err := store.CheckAndMark("second", exp); !fresh || err != nil {
		t.Fatalf("second key: %v %v", fresh, err)
	}
	if _, err := store.CheckAndMark("third", exp); !errors.Is(err, ErrReplayStoreFull) {
		t.Fatalf("full store: %v", err)
	}
	if fresh, _ := store.CheckAndMark("same", exp); fresh {
		t.Fatal("a live entry was forgotten")
	}
	// Expired entries are purged to make room.
	store.now = func() time.Time { return exp.Add(time.Second) }
	if fresh, err := store.CheckAndMark("third", exp.Add(time.Hour)); !fresh || err != nil {
		t.Fatalf("after expiry: %v %v", fresh, err)
	}
}

// ---------------------------------------------------------------------------
// Status check wired into VerifyWith (D2)
// ---------------------------------------------------------------------------

func TestVerifyWithStatusFetcher(t *testing.T) {
	s := didKeySigner(t)
	lst, _ := NewStatusList("https://issuer.example/status/1", StatusPurposeRevocation, 0)
	idx, _ := lst.AllocateIndex()
	entry, _ := BuildStatusListEntry(BuildStatusListEntryOptions{StatusListCredential: lst.StatusListID(), StatusListIndex: idx})
	cred, _ := s.Sign(SignOptions{Intent: validIntent(), CredentialStatus: entry})
	publish := func() map[string]any {
		listCred, _ := BuildStatusListCredential(BuildStatusListCredentialOptions{IssuerDID: s.DID(), StatusList: lst})
		signed, err := s.AttachProof(listCred)
		if err != nil {
			t.Fatal(err)
		}
		return deepCopy(t, signed)
	}
	published := publish()
	fetch := WithStatusFetcher(func(url string) (map[string]any, error) {
		if url == lst.StatusListID() {
			return published, nil
		}
		return nil, errors.New("not found")
	})
	if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), fetch, WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("not revoked: %v %v", ok, err)
	}
	_ = lst.Revoke(idx)
	published = publish()
	if ok, _, _ := VerifyWith(cred, WithoutPinnedDidKey(), fetch, WithoutReplayStore()); ok {
		t.Fatal("revoked credential accepted")
	}
	// A list signed by someone else is unavailable, so the credential is refused.
	other := didKeySigner(t)
	listCred, _ := BuildStatusListCredential(BuildStatusListCredentialOptions{IssuerDID: s.DID(), StatusList: lst})
	_ = lst.Reinstate(idx)
	forged, _ := other.AttachProof(listCred)
	published = deepCopy(t, forged)
	if ok, _, _ := VerifyWith(cred, WithoutPinnedDidKey(), fetch, WithoutReplayStore()); ok {
		t.Fatal("a status list signed by another key was trusted")
	}
}

// ---------------------------------------------------------------------------
// Trusted root shorthand (D27)
// ---------------------------------------------------------------------------

func TestTrustedRootShorthand(t *testing.T) {
	good := map[string]string{
		"yourcompany.com":            "did:web:yourcompany.com",
		"yourcompany.com:8443":       "did:web:yourcompany.com%3A8443",
		"xn--bcher-kva.example":      "did:web:xn--bcher-kva.example",
		"did:web:yourcompany.com":    "did:web:yourcompany.com",
		"did:web:a.example:users:al": "did:web:a.example:users:al",
	}
	didKey := didKeySigner(t).DID()
	good[didKey] = didKey
	for in, want := range good {
		got, err := NormalizeTrustedRoot(in)
		if err != nil || got != want {
			t.Errorf("%q -> %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"", " yourcompany.com", "yourcompany.com ", "did:", "did:web", "did:web:", "1.2.3.4",
		"user@yourcompany.com", "yourcompany.com:0", "yourcompany.com:65536", "yourcompany.com:x",
		"did:web:a.example:..", "did:web:a.example::x", "did:web:-a.example", "did:web:a_b.example",
		"did:web:a.example%2Fadmin", "did:web:[::1]", "https://yourcompany.com",
	} {
		if got, err := NormalizeTrustedRoot(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func TestVerifyWithAcceptsADomainAsATrustedRoot(t *testing.T) {
	root := newTestSigner(t, "did:web:yourcompany.com")
	leaf := didKeySigner(t)
	grant, err := root.Sign(SignOptions{Intent: map[string]any{
		"action": "read", "target": "t", "resource": "https://x/a", "delegatee": leaf.DID(),
	}, ValidSeconds: 600})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := leaf.Sign(SignOptions{Intent: map[string]any{
		"action": "read", "target": "t", "resource": "https://x/a",
	}, ParentCredential: grant})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{"yourcompany.com": root.PublicKeyEd25519()}
	if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), WithTrustedRootKeys(keys)); !ok || err != nil {
		t.Fatalf("domain root: %v %v", ok, err)
	}
	if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), WithTrustedRoot("not a domain")); ok || !errors.Is(err, ErrTrustedRoot) {
		t.Fatalf("bad root: ok=%v err=%v", ok, err)
	}
}

// A proof carrying an @context other than the document's is refused: that
// value would not be covered by the signature.
func TestProofContextMustBeTheDocuments(t *testing.T) {
	s := didKeySigner(t)
	cred, _ := s.Sign(SignOptions{Intent: validIntent()})
	same := deepCopy(t, cred)
	same["proof"].(map[string]any)["@context"] = same["@context"]
	if ok, err := VerifyDataIntegrityProof(same, s.PublicKeyEd25519()); !ok || err != nil {
		t.Fatalf("proof restating the document @context: %v %v", ok, err)
	}
	other := deepCopy(t, cred)
	other["proof"].(map[string]any)["@context"] = []any{"https://example.com/other"}
	if ok, _ := VerifyDataIntegrityProof(other, s.PublicKeyEd25519()); ok {
		t.Fatal("a proof with a different @context verified")
	}
}

// ---------------------------------------------------------------------------
// Replay protection on by default (D3 revised, D36)
// ---------------------------------------------------------------------------

func TestVerifyWithRemembersCredentialsByDefault(t *testing.T) {
	s := didKeySigner(t)
	cred, _ := s.Sign(SignOptions{Intent: validIntent()})
	if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey()); !ok || err != nil {
		t.Fatalf("first presentation: %v %v", ok, err)
	}
	if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey()); ok || !errors.Is(err, ErrCredentialAlreadyUsed) {
		t.Fatalf("second presentation: ok=%v err=%v", ok, err)
	}
	// The older entry points keep no replay store.
	if ok, _, err := verifyAnyDidKey(cred, nil, 30); !ok || err != nil {
		t.Fatalf("Verify: %v %v", ok, err)
	}
}

func TestLongLivedCredentialsAreNotTracked(t *testing.T) {
	s := didKeySigner(t)
	store := NewMemoryReplayStore(10)
	// Over 12 hours (a badge): shown many times, never remembered.
	long, _ := s.Sign(SignOptions{Intent: validIntent(), ValidSeconds: 12*3600 + 1})
	for i := 0; i < 3; i++ {
		if ok, _, err := VerifyWith(long, WithoutPinnedDidKey(), WithReplayStore(store)); !ok || err != nil {
			t.Fatalf("long-lived presentation %d: %v %v", i, ok, err)
		}
	}
	if store.Len() != 0 {
		t.Fatalf("a long-lived credential was tracked: %d entries", store.Len())
	}
	// Exactly 12 hours is still single use.
	exact, _ := s.Sign(SignOptions{Intent: validIntent(), ValidSeconds: 12 * 3600})
	if ok, _, err := VerifyWith(exact, WithoutPinnedDidKey(), WithReplayStore(store)); !ok || err != nil {
		t.Fatalf("12-hour credential: %v %v", ok, err)
	}
	if ok, _, err := VerifyWith(exact, WithoutPinnedDidKey(), WithReplayStore(store)); ok || !errors.Is(err, ErrCredentialAlreadyUsed) {
		t.Fatalf("12-hour credential twice: ok=%v err=%v", ok, err)
	}
	// The threshold is configurable: raised, the long credential is single use.
	raised := NewMemoryReplayStore(10)
	if ok, _, err := VerifyWith(long, WithoutPinnedDidKey(), WithReplayStore(raised), WithMaxReplayWindow(24*time.Hour)); !ok || err != nil {
		t.Fatalf("raised window: %v %v", ok, err)
	}
	if ok, _, err := VerifyWith(long, WithoutPinnedDidKey(), WithReplayStore(raised), WithMaxReplayWindow(24*time.Hour)); ok || !errors.Is(err, ErrCredentialAlreadyUsed) {
		t.Fatalf("raised window twice: ok=%v err=%v", ok, err)
	}
}

func TestReplayKeyFormula(t *testing.T) {
	issuer, pv := "did:key:z6MkExample", "z3abc"
	inner := sha256.Sum256([]byte(pv))
	h := sha256.Sum256(append(append([]byte(issuer), 0), inner[:]...))
	if got := ReplayKey(issuer, pv); got != hex.EncodeToString(h[:]) || len(got) != 64 {
		t.Fatalf("replay key %s", got)
	}
	if ReplayKey("", pv) != "" || ReplayKey(issuer, "") != "" {
		t.Fatal("an empty part gave a key")
	}
	if ReplayKey("did:a", "bc") == ReplayKey("did:ab", "c") {
		t.Fatal("the two parts ran together")
	}
}
