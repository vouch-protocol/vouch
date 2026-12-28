package proofrule

import "testing"

// BoundToIssuer is NamesIssuer plus the assertionMethod purpose.
func TestBoundToIssuer(t *testing.T) {
	did := "did:web:agent.example"
	good := map[string]any{"verificationMethod": did + "#key-1", "proofPurpose": "assertionMethod"}
	if !BoundToIssuer(good, did) {
		t.Fatal("a proof for assertionMethod that names the issuer must be bound")
	}
	for name, proof := range map[string]map[string]any{
		"made for authentication":   {"verificationMethod": did + "#key-1", "proofPurpose": "authentication"},
		"made for no purpose":       {"verificationMethod": did + "#key-1"},
		"a purpose that is no text": {"verificationMethod": did + "#key-1", "proofPurpose": []any{"assertionMethod"}},
		"naming another DID":        {"verificationMethod": "did:web:other.example#key-1", "proofPurpose": "assertionMethod"},
		"with no method":            {"proofPurpose": "assertionMethod"},
		"nil":                       nil,
	} {
		if BoundToIssuer(proof, did) {
			t.Errorf("%s: bound, want refused", name)
		}
	}
	if BoundToIssuer(good, "") {
		t.Error("an empty issuer must bind nothing")
	}
	// The issuer is a DID, as the full check needs.
	for issuer, vm := range map[string]string{
		"https://a.example": "https://a.example#key-1",
		"did:":              "did:#key-1",
		"":                  "#key-1",
		"a":                 "a",
		" ":                 " #k",
	} {
		proof := map[string]any{"verificationMethod": vm, "proofPurpose": "assertionMethod"}
		if BoundToIssuer(proof, issuer) {
			t.Errorf("issuer %q: bound, want refused", issuer)
		}
	}
	// Text that is not valid UTF-8 binds nothing, and names no issuer.
	bad := map[string]any{"verificationMethod": did + "#key-1\xff", "proofPurpose": "assertionMethod"}
	if BoundToIssuer(bad, did) || NamesIssuer(bad, did) {
		t.Error("a method that is not valid UTF-8 must bind nothing")
	}
	if BoundToIssuer(good, did+"\xff") || NamesIssuer(good, did+"\xff") {
		t.Error("an issuer that is not valid UTF-8 must bind nothing")
	}
	if BoundToIssuer(map[string]any{"verificationMethod": did + "#key-1", "proofPurpose": "assertionMethod\xff"}, did) {
		t.Error("a purpose that is not valid UTF-8 must bind nothing")
	}
}
