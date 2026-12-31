// Cross-language interop for robotics issuer binding.
//
// Runs every case of test-vectors/robotics/binding_vector.json (Python-signed,
// with the verdict the Python reference computed) through the Go SDK and
// requires the same verdict: proofs bound to the issuer DID, strict windows,
// and threshold predicates that count verified issuers. The Rust core and the
// TypeScript SDK run the same vector.
package robotics

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func bindingRaw(t *testing.T, v any) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(v.(string))
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}
	return b
}

func bindingKeyMap(t *testing.T, v any) map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{}
	for did, x := range v.(map[string]any) {
		out[did] = ed25519.PublicKey(bindingRaw(t, x))
	}
	return out
}

func bindingList(v any) []map[string]any {
	var out []map[string]any
	for _, x := range v.([]any) {
		m, _ := x.(map[string]any)
		out = append(out, m)
	}
	return out
}

func bindingWindow(v any) Window {
	switch v {
	case "required":
		return WindowRequired
	case "from_required":
		return WindowFromRequired
	}
	return WindowIfPresent
}

// bindingTrusted turns an optional list of DIDs into a trusted set (nil when
// absent, an empty non-nil set for []).
func bindingTrusted(v any) map[string]bool {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	out := map[string]bool{}
	for _, d := range list {
		if s, ok := d.(string); ok {
			out[s] = true
		}
	}
	return out
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func runBindingCase(t *testing.T, c map[string]any) map[string]any {
	nowStr, _ := c["now"].(string)
	if nowStr == "" {
		nowStr = "2026-01-01T00:02:00Z"
	}
	now, ok := TimeOf(nowStr)
	if !ok {
		t.Fatalf("bad now %q", nowStr)
	}
	// trustedIssuers (when present) is the member set the core verifies the
	// predicates' credentials against.
	trusted := bindingTrusted(c["trustedIssuers"])
	// The vector's cases collect with no member set when trustedIssuers is
	// absent (Python's collect_verified with trusted=None). With no keys
	// either, that is an empty set here; the core's own fallback to the
	// predicate's member list would otherwise apply.
	evidence := func(list any, keys map[string]ed25519.PublicKey) Evidence {
		set := trusted
		if set == nil && len(keys) == 0 {
			set = map[string]bool{}
		}
		return Evidence{Credentials: bindingList(list), Keys: KeyMap(keys), TrustedIssuers: set, Now: now}
	}
	switch c["kind"] {
	case "credential":
		var keys Keys
		switch c["keysMode"] {
		case "map":
			keys = KeyMap(bindingKeyMap(t, c["keys"]))
		case "bare":
			keys = BareKey(bindingRaw(t, c["keys"]))
		}
		keys.Pinned, _ = c["issuerDid"].(string)
		cred, _ := c["credential"].(map[string]any)
		expected, _ := c["expectedType"].(string)
		r := VerifyRoboticsCredential(cred, keys, expected, VerifyOptions{Window: bindingWindow(c["window"]), Now: now, TrustedIssuers: trusted})
		if r.OK {
			return map[string]any{"ok": true, "issuer": r.Issuer}
		}
		return map[string]any{"ok": false, "issuer": nil}
	case "quarantine":
		keys := bindingKeyMap(t, c["keys"])
		p := evidence(c["credentials"], keys)
		members := map[string]bool{}
		for _, m := range c["members"].([]any) {
			members[m.(string)] = true
		}
		w := c["window"].([]any)
		q, err := IsQuarantined(p, c["targetDid"].(string), int(c["threshold"].(float64)), members, [2]int64{i64(w[0]), i64(w[1])}, c["dedupeByKey"].(bool))
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"quarantined": q}
	case "trust_update":
		var anchors []TrustAnchor
		for did, a := range c["anchors"].(map[string]any) {
			am := a.(map[string]any)
			anchors = append(anchors, TrustAnchor{DID: did, PublicKey: bindingRaw(t, am["x"]), FailureDomain: am["domain"].(string)})
		}
		ok, err := AcceptTrustStateUpdate(bindingList(c["updates"]), anchors, i64(c["currentEpoch"]), int(c["threshold"].(float64)), nil, now)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"accepted": ok}
	case "key_continuity":
		sup, _ := c["supersededCredential"].(map[string]any)
		re, _ := c["reissuedCredential"].(map[string]any)
		ok := VerifyKeyContinuity(KeyContinuityCheck{
			Predelegation:        c["predelegation"].(map[string]any),
			AuthorityKeys:        KeyMap(bindingKeyMap(t, c["authorityKeys"])),
			ReissuanceID:         c["reissuanceId"].(string),
			Supersedes:           c["supersedes"].(string),
			Approvals:            bindingList(c["approvals"]),
			MemberKeys:           bindingKeyMap(t, c["memberKeys"]),
			SupersededCredential: sup,
			ReissuedCredential:   re,
			Now:                  now,
		})
		return map[string]any{"confirmed": ok}
	case "perception_cross_check":
		p := evidence(c["claims"], bindingKeyMap(t, c["keys"]))
		corr, flag, err := CrossCheckPerception(p, c["tolerance"].(float64), int(c["threshold"].(float64)), "", "")
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"corroborated": corr, "flagged": flag}
	case "location":
		p := evidence(c["observations"], bindingKeyMap(t, c["keys"]))
		pos := v3(c["claimedPosition"])
		target, _ := c["targetDid"].(string)
		tol := c["toleranceM"].(float64)
		confirmed, err := LocationConfirmed(p, pos, tol, int(c["threshold"].(float64)), target)
		if err != nil {
			t.Fatal(err)
		}
		count, _ := CountConsistent(p, pos, tol, target)
		return map[string]any{"confirmed": confirmed, "count": count}
	case "bundle_custody":
		p := evidence(c["transfers"], bindingKeyMap(t, c["keys"]))
		return map[string]any{"ok": BundleCustodyChainOk(p, c["bundleId"].(string), c["originator"].(string))}
	case "physical_quorum":
		keys := map[string]any{}
		for did, k := range bindingKeyMap(t, c["keys"]) {
			keys[did] = k
		}
		ok, who, err := VerifyActionAuthorization(bindingList(c["approvals"]), VerifyAuthorizationOptions{
			ActionID: c["actionId"].(string), RobotDID: c["robotDid"].(string),
			ApproverKeys: keys, Threshold: int(c["threshold"].(float64)), Now: now,
			ApproverSet: bindingTrusted(c["approverSet"]),
		})
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"authorized": ok, "approvers": who}
	case "handoff_chain":
		origin, _ := c["originActor"].(string)
		ok, holder := VerifyHandoffChain(bindingList(c["handoffs"]), bindingKeyMap(t, c["keys"]), VerifyHandoffChainOptions{
			TaskID: c["taskId"].(string), OriginActor: origin, RequireRelease: c["requireRelease"].(bool), Now: now,
		})
		return map[string]any{"ok": ok, "currentHolder": nilIfEmpty(holder)}
	case "ownership_chain":
		origin, _ := c["originOwner"].(string)
		head, _ := c["custodyHead"].(map[string]any)
		historyOnly, _ := c["historyOnly"].(bool)
		ok, res := VerifyOwnershipChain(bindingList(c["transfers"]), bindingKeyMap(t, c["keys"]), VerifyOwnershipChainOptions{
			RobotDID: c["robotDid"].(string), OriginOwner: origin, CustodyHead: head, HistoryOnly: historyOnly, Now: now,
		})
		return map[string]any{"ok": ok, "currentOwner": nilIfEmpty(res.CurrentOwner), "lastOwner": nilIfEmpty(res.LastOwner)}
	case "key_rotation":
		robot, _ := c["robotDid"].(string)
		ok, _ := VerifyKeyRotation(c["credential"].(map[string]any), BareKey(bindingRaw(t, c["trustedKey"])), robot, now)
		return map[string]any{"ok": ok}
	case "blackbox_head":
		res := VerifyBlackboxHead(c["head"].(map[string]any), KeyMap(bindingKeyMap(t, c["keys"])), bindingList(c["entries"]), "", now)
		return map[string]any{"ok": res.OK}
	case "authority":
		// No key source at all: only a trusted set can name the issuer.
		cred, _ := c["credential"].(map[string]any)
		robot, _ := c["robotDid"].(string)
		var ok bool
		switch c["fn"] {
		case "killswitch":
			ok, _ = VerifyKillswitchCredential(cred, Keys{}, trusted, now)
		case "decommission":
			ok, _ = VerifyDecommission(cred, Keys{}, VerifyDecommissionOptions{TrustedAuthorities: trusted, RobotDID: robot, Now: now})
		case "access_grant":
			ok, _ = VerifyAccessGrant(cred, Keys{}, VerifyAccessGrantOptions{Now: now, TrustedOperators: trusted})
		case "lease":
			ok, _ = VerifyDelegationLease(cred, Keys{}, VerifyLeaseOptions{ExpectedRobot: robot, Now: now, TrustedIssuers: trusted})
		case "physical_scope":
			ok, _ = VerifyPhysicalScopeCredential(cred, Keys{}, robot, now)
		case "conformance_attestation":
			ok, _ = VerifyConformanceAttestation(cred, Keys{}, VerifyConformanceAttestationOptions{RobotDID: robot, TrustedIssuers: trusted, Now: now})
		default:
			t.Fatalf("unknown authority fn %v", c["fn"])
		}
		return map[string]any{"ok": ok}
	case "blackbox_open":
		payload, err := OpenEntry(c["entry"].(map[string]any), bindingRaw(t, c["aesKeyB64Url"]))
		if err != nil {
			return map[string]any{"opens": false}
		}
		return map[string]any{"opens": true, "payload": payload}
	}
	t.Fatalf("unknown case kind %v", c["kind"])
	return nil
}

func TestBindingVectorMatchesPython(t *testing.T) {
	classicalFor(t)
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "robotics", "binding_vector.json"))
	if err != nil {
		t.Fatalf("read binding_vector.json: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	cases := doc["cases"].([]any)
	if len(cases) < 100 {
		t.Fatalf("the vector carries %d cases, want the full set", len(cases))
	}
	for _, raw := range cases {
		c := raw.(map[string]any)
		got := runBindingCase(t, c)
		for k, want := range c["expect"].(map[string]any) {
			g, err1 := signer.Canonicalize(got[k])
			w, err2 := signer.Canonicalize(want)
			if err1 != nil || err2 != nil || string(g) != string(w) {
				t.Errorf("%v: field %s = %s, Python says %s", c["name"], k, g, w)
			}
		}
	}
}
