// Cross-embodiment identity continuity: one accountable agent across robot
// bodies, Go.
//
// Mirrors vouch/robotics/embodiment.py and the TypeScript SDK. An AI agent (a
// "mind": a policy with its own Vouch identity) can run on one robot body today
// and a different body tomorrow. This makes that continuous and accountable. An
// embodiment credential binds the agent identity to a specific body (a
// hardware-rooted robot identity) and that body's hardware root for a period,
// signed by the agent's own persistent key. Linking each embodiment to the
// previous forms a continuity chain a verifier walks to confirm the same
// accountable agent persisted across bodies, re-binding to each body's hardware
// root as it moved. A fork check confirms the agent was never actively embodied
// in two bodies at once.
//
// This is the inverse of the ownership custody chain: there one body passes
// between owners; here one mind passes between bodies, and the constant that
// signs every link is the agent identity itself.
//
// This is the open layer: plain signed embodiment credentials, continuity-chain
// verification, and software fork detection. Managed key custody and fleet-scale
// migration are out of scope for the open layer.
package robotics

import (
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// EmbodimentType is the embodiment credential type.
const EmbodimentType = "AgentEmbodimentCredential"

// ---------------------------------------------------------------------------
// Embodiment credential + continuity chain
// ---------------------------------------------------------------------------

// BuildEmbodimentOptions configures BuildEmbodiment. An empty FromBody omits the
// field (set it when linking to the body the agent left); a zero EmbodiedAt uses
// now; a zero ValidSeconds omits validUntil.
type BuildEmbodimentOptions struct {
	AgentDID         string
	BodyDID          string
	BodyHardwareRoot string
	FromBody         string
	EmbodiedAt       time.Time
	ValidSeconds     int
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildEmbodiment builds a signed embodiment credential: the agent AgentDID
// authorizes running on BodyDID, re-binding to that body's hardware root
// BodyHardwareRoot. Signed by the agent's own persistent key, so the whole
// continuity chain is signed by one accountable identity. FromBody links this
// embodiment to the body the agent left, forming the chain. ValidSeconds, when
// positive, bounds the active window (used by fork detection).
func BuildEmbodiment(agentSigner *signer.Signer, opts BuildEmbodimentOptions) (map[string]any, error) {
	p := map[string]any{
		"agentDid": opts.AgentDID, "body": opts.BodyDID, "bodyHardwareRoot": opts.BodyHardwareRoot,
		"fromBody": optStr(opts.FromBody),
	}
	if _, err := windowArgs(p, opts.EmbodiedAt, opts.ValidSeconds, "embodiedAt"); err != nil {
		return nil, err
	}
	return build(agentSigner, "build_embodiment", withParams(p), opts.PostQuantum)
}

// VerifyEmbodimentOptions configures VerifyEmbodiment. A non-nil
// BodyHardwareRoots pins each body DID to its hardware root; a zero Now uses
// the host clock.
type VerifyEmbodimentOptions struct {
	BodyHardwareRoots map[string]string
	Now               time.Time
}

// VerifyEmbodiment verifies an embodiment credential: the proof bound to the
// agent as issuer (a mind authorizes its own embodiment, so the issuer is
// credentialSubject.id), validFrom present and the window current, and body
// and bodyHardwareRoot non-empty (and pinned, when BodyHardwareRoots is given).
// Returns (ok, subject).
func VerifyEmbodiment(cred map[string]any, agentKeys Keys, opts VerifyEmbodimentOptions) (bool, map[string]any) {
	extra := map[string]any{}
	if opts.BodyHardwareRoots != nil {
		roots := map[string]any{}
		for b, r := range opts.BodyHardwareRoots {
			roots[b] = r
		}
		extra["bodyHardwareRoots"] = roots
	}
	return paramsSubject("verify_embodiment_params", cred, agentKeys, opts.Now, extra)
}

// VerifyContinuityChainOptions configures VerifyContinuityChain. An empty
// OriginBody skips the first-fromBody check; BodyHardwareRoots pins bodies; a
// zero Now uses the host clock.
type VerifyContinuityChainOptions struct {
	OriginBody        string
	BodyHardwareRoots map[string]string
	Now               time.Time
}

// VerifyContinuityChain verifies an ordered list of embodiment credentials forms
// a valid continuity chain: every link verifies under the same agent (the
// persistent mind), each link's fromBody matches the previous link's body, and
// (when given) the first fromBody is OriginBody. Links start in order; each
// earlier link must still have been valid when the next one started, and the
// last link at Now. The verified links are then checked for forks. Returns
// (ok, currentBody).
func VerifyContinuityChain(embodiments []map[string]any, agentKeys Keys, opts VerifyContinuityChainOptions) (bool, string) {
	var first map[string]any
	if len(embodiments) > 0 {
		first = embodiments[0]
	}
	req, ok := singleKey(first, agentKeys, "agentPublicKey")
	if !ok {
		return false, ""
	}
	params := map[string]any{"embodiments": anyMaps(embodiments), "originBody": optStr(opts.OriginBody)}
	if did, ok := req["issuerDid"]; ok {
		params["agentDid"] = did
	}
	if opts.BodyHardwareRoots != nil {
		roots := map[string]any{}
		for b, r := range opts.BodyHardwareRoots {
			roots[b] = r
		}
		params["bodyHardwareRoots"] = roots
	}
	res, err := rcallObject("verify_continuity_chain", withRule(map[string]any{
		"params": params, "agentPublicKey": req["agentPublicKey"], "now": nowArg(opts.Now),
	}, agentKeys))
	if err != nil || res["ok"] != true {
		return false, ""
	}
	body, _ := res["currentBody"].(string)
	return true, body
}

// ---------------------------------------------------------------------------
// Fork detection (a mind cannot be actively embodied in two bodies at once)
// ---------------------------------------------------------------------------

// ForkConflict names the two bodies whose active windows overlap.
type ForkConflict struct {
	BodyA string
	BodyB string
}

// CheckNoFork confirms no two embodiments place the agent in different bodies
// with overlapping active windows. Each embodiment is active from validFrom to
// validUntil (a missing validUntil is treated as open-ended). Two embodiments on
// different bodies whose windows overlap are a fork. Returns (ok, conflict) where
// conflict, when non-nil, names the two conflicting bodies.
//
// Optional limits raise or lower the input limit; a longer history is checked
// with ForkSegmentChecker.
func CheckNoFork(embodiments []map[string]any, limits ...Limits) (bool, *ForkConflict) {
	res, err := rcallObjectLimited("check_no_fork", map[string]any{"params": map[string]any{"embodiments": anyMaps(embodiments)}}, firstLimits(limits))
	if err != nil {
		return false, nil
	}
	if c, ok := res["conflict"].(map[string]any); ok {
		a, _ := c["bodyA"].(string)
		b, _ := c["bodyB"].(string)
		return false, &ForkConflict{BodyA: a, BodyB: b}
	}
	return res["ok"] == true, nil
}
