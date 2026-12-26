package robotics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildSamplePassport(t *testing.T) (map[string]any, []byte) {
	t.Helper()
	robot := newRobot(t, "did:web:robot.example.com")
	pass, err := BuildPassport(robot, BuildPassportOptions{
		RobotDID:          "did:web:robot.example.com",
		Make:              "Acme Robotics",
		Model:             "AR-7",
		Owner:             "did:web:owner.example.com",
		AuthorizedActions: []string{"lift", "carry"},
		Certification:     "ISO-10218",
	})
	if err != nil {
		t.Fatal(err)
	}
	return pass, robot.PublicKeyEd25519()
}

func TestPassportBuildVerify(t *testing.T) {
	pass, pub := buildSamplePassport(t)
	ok, summary := VerifyPassport(pass, kd(pass, pub), VerifyPassportOptions{Now: time.Time{}})
	if !ok {
		t.Fatal("passport should verify")
	}
	if summary.Owner != "did:web:owner.example.com" || summary.Make != "Acme Robotics" {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if len(summary.AuthorizedActions) != 2 || summary.AuthorizedActions[0] != "lift" {
		t.Fatalf("unexpected actions: %v", summary.AuthorizedActions)
	}
	if summary.Status != StatusActive {
		t.Fatalf("default status should be active, got %s", summary.Status)
	}
}

// TestPassportEncodeDecodeVerify is the offline-scan path and the cross-language
// shape check in one: encode to a vouch-passport: URI, decode it (JSON-decoded,
// so authorizedActions is []any), and verify the decoded form.
func TestPassportEncodeDecodeVerify(t *testing.T) {
	pass, pub := buildSamplePassport(t)
	uri, err := EncodePassport(pass)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(uri, PassportURIScheme+"u") {
		t.Fatalf("URI missing scheme/multibase prefix: %s", uri[:20])
	}
	decoded, err := DecodePassport(uri)
	if err != nil {
		t.Fatal(err)
	}
	ok, summary := VerifyPassport(decoded, kd(decoded, pub), VerifyPassportOptions{Now: time.Time{}})
	if !ok {
		t.Fatal("decoded passport should verify")
	}
	if len(summary.AuthorizedActions) != 2 {
		t.Fatalf("actions lost across decode: %v", summary.AuthorizedActions)
	}
	// And the convenience URI verifier agrees.
	if ok, _ := VerifyPassportURI(uri, AnyDID(pub), VerifyPassportOptions{Now: time.Time{}}); !ok {
		t.Fatal("VerifyPassportURI should verify a freshly encoded passport")
	}
}

func TestPassportExpired(t *testing.T) {
	robot := newRobot(t, "did:web:robot.example.com")
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	pass, err := BuildPassport(robot, BuildPassportOptions{
		RobotDID: "did:web:robot.example.com", Make: "Acme", Model: "AR-7",
		Owner: "did:web:owner.example.com", AuthorizedActions: []string{"lift"},
		ValidSeconds: 60, ValidFrom: issued,
	})
	if err != nil {
		t.Fatal(err)
	}
	pub := robot.PublicKeyEd25519()
	// Within the window: valid.
	if ok, _ := VerifyPassport(pass, kd(pass, pub), VerifyPassportOptions{Now: issued.Add(30 * time.Second)}); !ok {
		t.Fatal("passport should be valid inside its window")
	}
	// Past validUntil: expired.
	if ok, _ := VerifyPassport(pass, kd(pass, pub), VerifyPassportOptions{Now: issued.Add(120 * time.Second)}); ok {
		t.Fatal("expired passport should fail")
	}
}

func TestPassportSuspendedStillVerifies(t *testing.T) {
	robot := newRobot(t, "did:web:robot.example.com")
	pass, err := BuildPassport(robot, BuildPassportOptions{
		RobotDID: "did:web:robot.example.com", Make: "Acme", Model: "AR-7",
		Owner: "did:web:owner.example.com", AuthorizedActions: []string{"lift"},
		Status: StatusSuspended,
	})
	if err != nil {
		t.Fatal(err)
	}
	ok, summary := VerifyPassport(pass, kd(pass, robot.PublicKeyEd25519()), VerifyPassportOptions{Now: time.Time{}})
	if !ok {
		t.Fatal("a suspended passport still verifies (status surfaced, not rejected)")
	}
	if summary.Status != StatusSuspended {
		t.Fatalf("status should be surfaced as suspended, got %s", summary.Status)
	}
}

func TestPassportTamperRejected(t *testing.T) {
	pass, pub := buildSamplePassport(t)
	// Change the owner after signing.
	pass["credentialSubject"].(map[string]any)["owner"] = "did:web:attacker.example.com"
	if ok, _ := VerifyPassport(pass, kd(pass, pub), VerifyPassportOptions{Now: time.Time{}}); ok {
		t.Fatal("a tampered passport must fail verification")
	}
}

func TestPassportWrongTypeRejected(t *testing.T) {
	pass, pub := buildSamplePassport(t)
	pass["type"] = []any{"VerifiableCredential"}
	if ok, _ := VerifyPassport(pass, kd(pass, pub), VerifyPassportOptions{Now: time.Time{}}); ok {
		t.Fatal("a non-passport type must be rejected")
	}
}

func TestDecodePassportRejectsBadURI(t *testing.T) {
	if _, err := DecodePassport("https://example.com/not-a-passport"); err == nil {
		t.Fatal("expected a non-vouch-passport URI to be rejected")
	}
}

// A passport URI reads its numbers exactly (test-vectors/exact-numbers): a
// whole number outside the 64-bit range is refused with the core's message.
func TestPassportURIReadsNumbersExactly(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "exact-numbers", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		PassportURIs []struct {
			Name     string `json:"name"`
			URI      string `json:"uri"`
			Accepted bool   `json:"accepted"`
			Message  string `json:"message"`
		} `json:"passportUris"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.PassportURIs) < 3 {
		t.Fatal("the vector lists no passport URIs")
	}
	for _, p := range v.PassportURIs {
		_, err := DecodePassport(p.URI)
		if p.Accepted {
			if err != nil {
				t.Fatalf("%s: %v", p.Name, err)
			}
			continue
		}
		if err == nil || !strings.HasSuffix(err.Error(), p.Message) {
			t.Fatalf("%s: got %v", p.Name, err)
		}
	}
}

// A robotics request goes through the signer's walk: a typed slice or a
// struct that holds a whole float outside the 64-bit range is refused, and
// so is text that is not UTF-8.
func TestARoboticsRequestIsWalkedLikeASignedDocument(t *testing.T) {
	type sample struct {
		T float64 `json:"t"`
	}
	for i, given := range []any{[]float64{1e21}, sample{T: 1e21}, []any{map[string]any{"t": 1e21}}} {
		_, err := rcall("motion_digest", map[string]any{"params": map[string]any{"samples": given}})
		if err == nil || !strings.Contains(err.Error(), "is outside the 64-bit range") {
			t.Fatalf("case %d: %v", i, err)
		}
	}
	_, err := rcall("motion_digest", map[string]any{"params": map[string]any{"samples": []string{"\xff"}}})
	if err == nil || err.Error() != "robotics: a string is not UTF-8" {
		t.Fatalf("text: %v", err)
	}
}
