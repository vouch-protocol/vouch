package robotics

import (
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// TestVerifyPqInteropVector is the cross-language PQ interop proof: Go verifies
// the hybrid-signed RobotIdentityCredential minted by the Python module and
// pinned in the shared interop vector.
func TestVerifyPqInteropVector(t *testing.T) {
	v := loadVector(t)
	pub := ed25519FromJWK(t, v["robot_public_key_jwk"].(map[string]any))
	cred := v["pq_robot_identity_credential"].(map[string]any)
	mlMultikey := v["robot_mldsa_public_multikey"].(string)

	if !IsPostQuantum(cred) {
		t.Fatal("expected the pinned PQ credential to report IsPostQuantum true")
	}
	ok := VerifyRobotCredential(cred, kd(cred, pub), VerifyRobotCredentialOptions{MldsaPublicKey: mlMultikey})
	if !ok {
		t.Fatal("expected the Python-minted hybrid interop vector to verify in Go")
	}
}

func TestSignPqRoundTrip(t *testing.T) {
	s := newRobot(t, "did:web:robot.example.com")
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", RobotIdentityType},
		"issuer":            s.DID(),
		"validFrom":         "2026-01-01T00:00:00Z",
		"credentialSubject": map[string]any{"id": s.DID(), "make": "Acme"},
	}
	signed, err := SignRobotPostQuantum(cred, s)
	if err != nil {
		t.Fatal(err)
	}
	if !IsPostQuantum(signed) {
		t.Fatal("SignRobotPostQuantum output should report IsPostQuantum true")
	}

	mlMultikey, err := s.PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}

	// Verify with a Multikey string.
	if !VerifyRobotPostQuantum(signed, s.PublicKeyEd25519(), mlMultikey) {
		t.Fatal("round-trip VerifyRobotPostQuantum (multikey) failed")
	}
	// Verify with the raw ML-DSA-44 public key too.
	if !VerifyRobotCredential(signed, kd(signed, s.PublicKeyEd25519()), VerifyRobotCredentialOptions{MldsaPublicKey: s.PublicKeyMLDSA()}) {
		t.Fatal("round-trip VerifyRobotCredential (raw key) failed")
	}
}

func TestSignPqStripsExistingProof(t *testing.T) {
	s := newRobot(t, "did:web:robot.example.com")
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", RobotIdentityType},
		"issuer":            s.DID(),
		"validFrom":         "2026-01-01T00:00:00Z",
		"credentialSubject": map[string]any{"id": s.DID()},
	}
	classical, err := s.AttachProof(cred)
	if err != nil {
		t.Fatal(err)
	}
	if IsPostQuantum(classical) {
		t.Fatal("classical credential should not report IsPostQuantum")
	}
	signed, err := SignRobotPostQuantum(classical, s)
	if err != nil {
		t.Fatal(err)
	}
	if !IsPostQuantum(signed) {
		t.Fatal("re-signed credential should be hybrid")
	}
	if !VerifyRobotPostQuantum(signed, s.PublicKeyEd25519(), s.PublicKeyMLDSA()) {
		t.Fatal("re-signed credential should verify")
	}
}

func TestVerifyPqTamperedRejected(t *testing.T) {
	s := newRobot(t, "did:web:robot.example.com")
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", RobotIdentityType},
		"issuer":            s.DID(),
		"validFrom":         "2026-01-01T00:00:00Z",
		"credentialSubject": map[string]any{"id": s.DID(), "make": "Acme"},
	}
	signed, err := SignRobotPostQuantum(cred, s)
	if err != nil {
		t.Fatal(err)
	}
	// Tamper with the body after signing.
	signed["credentialSubject"].(map[string]any)["make"] = "Evil Corp"
	if VerifyRobotPostQuantum(signed, s.PublicKeyEd25519(), s.PublicKeyMLDSA()) {
		t.Fatal("expected a tampered hybrid credential to fail verification")
	}
}

func TestVerifyPqWrongKeyRejected(t *testing.T) {
	s := newRobot(t, "did:web:robot.example.com")
	other := newRobot(t, "did:web:other.example.com")
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", RobotIdentityType},
		"issuer":            s.DID(),
		"validFrom":         "2026-01-01T00:00:00Z",
		"credentialSubject": map[string]any{"id": s.DID()},
	}
	signed, err := SignRobotPostQuantum(cred, s)
	if err != nil {
		t.Fatal(err)
	}
	// Wrong Ed25519 key.
	if VerifyRobotPostQuantum(signed, other.PublicKeyEd25519(), s.PublicKeyMLDSA()) {
		t.Fatal("expected the wrong Ed25519 key to fail verification")
	}
	// Wrong ML-DSA-44 key.
	if VerifyRobotPostQuantum(signed, s.PublicKeyEd25519(), other.PublicKeyMLDSA()) {
		t.Fatal("expected the wrong ML-DSA-44 key to fail verification")
	}
}

func TestClassicalPassesDualVerify(t *testing.T) {
	realDefaults(t)
	s := newRobot(t, "did:web:robot.example.com")
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", RobotIdentityType},
		"issuer":            s.DID(),
		"validFrom":         "2026-01-01T00:00:00Z",
		"credentialSubject": map[string]any{"id": s.DID()},
	}
	classical, err := s.AttachProof(cred)
	if err != nil {
		t.Fatal(err)
	}
	// Since 5.0 a classical credential is refused by default, and verifies
	// without any ML-DSA key only with the opt-out.
	if VerifyRobotCredential(classical, kd(classical, s.PublicKeyEd25519()), VerifyRobotCredentialOptions{}) {
		t.Fatal("a classical credential passed under the post-quantum default")
	}
	optOut := VerifyRobotCredentialOptions{RequirePostQuantum: signer.Bool(false)}
	if !VerifyRobotCredential(classical, kd(classical, s.PublicKeyEd25519()), optOut) {
		t.Fatal("expected a classical credential to pass with the opt-out")
	}
}

func TestHybridWithoutKeyRejected(t *testing.T) {
	s := newRobot(t, "did:web:robot.example.com")
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", RobotIdentityType},
		"issuer":            s.DID(),
		"validFrom":         "2026-01-01T00:00:00Z",
		"credentialSubject": map[string]any{"id": s.DID()},
	}
	signed, err := SignRobotPostQuantum(cred, s)
	if err != nil {
		t.Fatal(err)
	}
	// A hybrid credential without an ML-DSA-44 key must not verify.
	if VerifyRobotCredential(signed, kd(signed, s.PublicKeyEd25519()), VerifyRobotCredentialOptions{}) {
		t.Fatal("expected a hybrid credential without an ML-DSA-44 key to fail")
	}
}

func TestMigrateToPq(t *testing.T) {
	s := newRobot(t, "did:web:robot.example.com")
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", RobotIdentityType},
		"issuer":            s.DID(),
		"validFrom":         "2026-01-01T00:00:00Z",
		"credentialSubject": map[string]any{"id": s.DID()},
	}
	classical, err := s.AttachProof(cred)
	if err != nil {
		t.Fatal(err)
	}
	migrated, err := MigrateToPostQuantum(classical, s)
	if err != nil {
		t.Fatal(err)
	}
	if !IsPostQuantum(migrated) {
		t.Fatal("migrated credential should be hybrid")
	}
	if !VerifyRobotCredential(migrated, kd(migrated, s.PublicKeyEd25519()), VerifyRobotCredentialOptions{MldsaPublicKey: s.PublicKeyMLDSA()}) {
		t.Fatal("migrated credential should verify hybrid")
	}
}
