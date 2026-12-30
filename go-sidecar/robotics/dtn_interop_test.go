// Cross-language interop for the disconnected-edge (DTN) robotics primitives.
//
// Loads the shared vector at test-vectors/robotics/dtn_vector.json (Python-signed,
// PAD-106 to PAD-124) and proves the Go SDK verifies every credential and reproduces
// the sparse-Merkle revocation root byte-for-byte — the same vector the Rust core and
// TypeScript SDK interop tests use.
package robotics

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func loadDTNVector(t *testing.T) map[string]any {
	t.Helper()
	classicalFor(t)
	path := filepath.Join("..", "..", "test-vectors", "robotics", "dtn_vector.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read dtn_vector.json: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse dtn_vector.json: %v", err)
	}
	return doc
}

func dtnPubKey(t *testing.T, doc map[string]any) ed25519.PublicKey {
	t.Helper()
	x, _ := doc["issuerPublicKeyRawB64Url"].(string)
	b, err := base64.RawURLEncoding.DecodeString(x)
	if err != nil || len(b) != ed25519.PublicKeySize {
		t.Fatalf("decode pubkey: %v", err)
	}
	return ed25519.PublicKey(b)
}

func v3(v any) [3]float64 {
	a := v.([]any)
	return [3]float64{a[0].(float64), a[1].(float64), a[2].(float64)}
}

var dtnNow = time.Date(2026, 7, 19, 12, 0, 0, 0, time.UTC)

func i64(v any) int64 { return int64(v.(float64)) }

func TestDTNInterop_PythonSignedCredentialsVerify(t *testing.T) {
	doc := loadDTNVector(t)
	pk := dtnPubKey(t, doc)
	keys := KeyFor(doc["issuerDid"].(string), pk)
	creds := doc["credentials"].([]any)
	if VerifyConditionalRevocation(creds[3].(map[string]any)["credential"].(map[string]any), BareKey(pk), dtnNow) != nil {
		t.Fatal("a bare key must not verify a did:web issuer")
	}

	for _, e := range creds {
		entry := e.(map[string]any)
		name := entry["name"].(string)
		cred := entry["credential"].(map[string]any)
		v := entry["verify"].(map[string]any)
		kind := v["kind"].(string)
		sub, _ := cred["credentialSubject"].(map[string]any)

		var ok bool
		var err error
		var got map[string]any
		switch kind {
		case "freshness_token":
			r := ExpectingNonce(i64(v["verifierEpoch"]), "fx")
			r.Tier = v["tier"].(string)
			got, err = VerifyFreshnessToken(cred, keys, sub["id"].(string), r, dtnNow)
			ok = got != nil
		case "presence":
			got, err = VerifyPresenceAttestation(cred, keys, v3(v["verifierPosition"]), DefaultMaxToleranceM, ExpectingNonce(0, v["expectedNonce"].(string)), dtnNow)
			ok = got != nil
		case "geoscope":
			got = VerifyGeoscopedGrant(cred, keys, nil, dtnNow)
			ok = got != nil && GeoscopePermits(got, v3(v["position"]))
		case "conditional_revocation":
			ok = VerifyConditionalRevocation(cred, keys, dtnNow) != nil
		case "range_observation":
			ok = VerifyRangeObservation(cred, keys, dtnNow) != nil
		case "beam_presence":
			got, err = VerifyBeamPresence(cred, keys, v3(v["peerDirection"]), DefaultMaxBeamwidthRad, ExpectingNonce(0, v["expectedNonce"].(string)), dtnNow)
			ok = got != nil
		case "distress":
			ok = VerifyDistressAttestation(cred, keys, dtnNow) != nil
		case "trust_state_update":
			ok = VerifyTrustStateUpdate(cred, keys, dtnNow) != nil
		case "time_quality":
			got, err = VerifyTimeQualityAttestation(cred, keys, ExpectingNonce(i64(sub["epoch"]), sub["nonce"].(string)), "", dtnNow)
			ok = got != nil && TimeQualityPermits(got, v["tier"].(string), nil)
		case "integrity_risk":
			got, err = VerifyIntegrityRiskAttestation(cred, keys, ExpectingNonce(i64(sub["epoch"]), sub["nonce"].(string)), "", dtnNow)
			ok = got != nil
		case "perception_claim":
			ok = VerifyPerceptionClaim(cred, keys, dtnNow) != nil
		case "bundle":
			r := ExpectingNonce(i64(sub["epoch"]), sub["nonce"].(string))
			r.Tier = ConsequenceRoutine
			got, err = VerifyBundleTrust(cred, keys, v["payloadHash"].(string), r, dtnNow)
			ok = got != nil
		default:
			t.Fatalf("unknown verify kind: %s", kind)
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !ok {
			t.Errorf("Go failed to verify Python-signed credential: %s", name)
		}
	}
}

func TestDTNInterop_AccumulatorRootAndProofs(t *testing.T) {
	doc := loadDTNVector(t)
	pk := dtnPubKey(t, doc)
	keys := KeyFor(doc["issuerDid"].(string), pk)
	acc := doc["accumulator"].(map[string]any)

	tree := NewSparseMerkleTree()
	for _, cid := range acc["revokedIds"].([]any) {
		tree.Revoke(cid.(string))
	}
	if got, want := tree.RootMultibase(), acc["rootMultibase"].(string); got != want {
		t.Fatalf("sparse-Merkle root mismatch:\n got %s\nwant %s", got, want)
	}

	signed := acc["signedRoot"].(map[string]any)
	opts := VerifyNonRevocationOptions{VerifierEpoch: 42, Tier: ConsequenceCritical, Now: dtnNow}
	ok, epoch, err := VerifyNonRevocation(acc["nonRevokedId"].(string), acc["nonRevokedProof"].(map[string]any), signed, keys, opts)
	if err != nil || !ok {
		t.Errorf("a non-revoked credential's Python proof must verify in Go: %v", err)
	}
	if epoch != i64(signed["credentialSubject"].(map[string]any)["epoch"]) {
		t.Errorf("root epoch = %d", epoch)
	}
	if ok, _, _ := VerifyNonRevocation(acc["revokedId"].(string), acc["revokedProof"].(map[string]any), signed, keys, opts); ok {
		t.Error("a revoked credential's proof must NOT verify")
	}
	seen := epoch + 1
	opts.SeenEpoch = &seen
	if ok, _, _ := VerifyNonRevocation(acc["nonRevokedId"].(string), acc["nonRevokedProof"].(map[string]any), signed, keys, opts); ok {
		t.Error("a root older than one already accepted must NOT verify (rollback)")
	}
}
