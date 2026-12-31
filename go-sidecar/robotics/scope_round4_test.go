// Robot limits: each part of a check has one job, and nothing is read past.
// Mirrors tests/test_robot_scope_round4.py.
package robotics

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func TestASubGrantKeepsRootKeysAndHolderKeysApart(t *testing.T) {
	auth := didKeySigner(t, 0x6b)
	holder := didKeySigner(t, 0x6c)
	roots := KeyFor(auth.DID(), auth.PublicKeyEd25519())
	big := map[string]any{"type": "sphere", "centerM": []any{0.0, 0.0, 0.0}, "radiusM": 100.0}
	small := map[string]any{"type": "sphere", "centerM": []any{0.0, 0.0, 0.0}, "radiusM": 50.0}
	huge := map[string]any{"type": "sphere", "centerM": []any{0.0, 0.0, 0.0}, "radiusM": 1e7}
	// One clock for every grant and check: a sub-grant may not outlive its
	// parent, so a second that ticks between two grants would refuse it.
	at := time.Now().UTC().Truncate(time.Second)
	grant := func(s *signer.Signer, holderDID, id string, region, scope map[string]any, parentID string) map[string]any {
		g, err := BuildGeoscopedGrant(s, BuildGeoscopedGrantOptions{HolderDID: holderDID, GrantID: id, Region: region, PhysicalScope: scope, ParentGrantID: parentID, ValidSeconds: 600, ValidFrom: at})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	parent := grant(auth, holder.DID(), "g1", big, map[string]any{"maxForceN": 50.0, "maxSpeedMps": 2.0}, "")
	good := grant(holder, "did:web:helper", "g2", small, map[string]any{"maxForceN": 20.0, "maxSpeedMps": 1.0}, "g1")
	if got := VerifyGeoscopedSubGrant(good, parent, roots, Keys{}, at); got == nil || got["id"] != "did:web:helper" {
		t.Fatalf("the holder's sub-grant was refused: %v", got)
	}
	fakeRoot := grant(holder, holder.DID(), "g1", huge, nil, "")
	wide := grant(holder, "did:web:helper", "g2", huge, nil, "g1")
	holders := KeyFor(holder.DID(), holder.PublicKeyEd25519())
	if VerifyGeoscopedSubGrant(wide, fakeRoot, roots, Keys{}, at) != nil {
		t.Fatal("a root grant the holder signed for herself counted as a parent")
	}
	if VerifyGeoscopedSubGrant(wide, fakeRoot, roots, holders, at) != nil {
		t.Fatal("a holder key made a root grant")
	}
	if VerifyGeoscopedSubGrant(wide, parent, roots, Keys{}, at) != nil {
		t.Fatal("a sub-grant wider than its parent verified")
	}
	selfish := grant(holder, holder.DID(), "g1", huge, nil, "g1")
	both := KeyMap(map[string]ed25519.PublicKey{auth.DID(): auth.PublicKeyEd25519(), holder.DID(): holder.PublicKeyEd25519()})
	if VerifyGeoscopedSubGrant(selfish, selfish, both, Keys{}, at) != nil {
		t.Fatal("a grant verified as its own parent")
	}
	if VerifyGeoscopedSubGrant(good, parent, Keys{}, Keys{}, at) != nil {
		t.Fatal("a sub-grant verified with no root keys")
	}
}

func TestARoboticsRequestMemberACallDoesNotReadIsRefused(t *testing.T) {
	_, err := rcall("verify_physical_scope_credential", map[string]any{"credential": map[string]any{}, "publicKey": "", "subjectDID": "did:web:x"})
	if err == nil || !strings.Contains(err.Error(), "subjectDID") {
		t.Fatalf("a misspelt subjectDid was not refused: %v", err)
	}
	_, err = rcall("motion_digest", map[string]any{"params": map[string]any{"scopee": map[string]any{"maxSpeedMps": 1.0}, "samples": []any{map[string]any{"speedMps": 5.0}}}})
	if err == nil || !strings.Contains(err.Error(), "scopee") {
		t.Fatalf("a misspelt motion scope was not refused: %v", err)
	}
}

func TestAReissueReadsNumbersByValue(t *testing.T) {
	base := func(sub map[string]any) map[string]any {
		return map[string]any{"type": []any{"VerifiableCredential", "X"}, "issuer": "did:web:a", "credentialSubject": sub}
	}
	var whole, float map[string]any
	if err := json.Unmarshal([]byte(`{"type":["VerifiableCredential","X"],"issuer":"did:web:a","credentialSubject":{"id":"did:web:r","radiusM":100}}`), &whole); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"type":["VerifiableCredential","X"],"issuer":"did:web:a","credentialSubject":{"id":"did:web:r","radiusM":100.0}}`), &float); err != nil {
		t.Fatal(err)
	}
	if !PreservesOrNarrows(whole, float, "") || !PreservesOrNarrows(float, whole, "") {
		t.Fatal("100 and 100.0 must be one value")
	}
	if PreservesOrNarrows(base(map[string]any{"id": "did:web:r", "tier": 1.0}), base(map[string]any{"id": "did:web:r", "tier": true}), "") {
		t.Fatal("true must never stand in for 1")
	}
}

func TestAGeoscopeSubjectWithAnUnknownMemberPermitsNothing(t *testing.T) {
	region := map[string]any{"type": "sphere", "centerM": []any{0.0, 0.0, 0.0}, "radiusM": 10.0}
	if !GeoscopePermits(map[string]any{"id": "did:web:r", "region": region}, [3]float64{0, 0, 0}) {
		t.Fatal("a real grant must permit inside its region")
	}
	for _, extra := range []string{"physicalScopee", "zones"} {
		if GeoscopePermits(map[string]any{"id": "did:web:r", "region": region, extra: []any{"A"}}, [3]float64{0, 0, 0}) {
			t.Fatalf("a subject with %q permitted a move", extra)
		}
	}
}
