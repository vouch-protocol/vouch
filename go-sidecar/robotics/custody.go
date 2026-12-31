// Physical custody handoff: an accountable chain for a task or object across
// actors, Go.
//
// Mirrors vouch/robotics/custody.py and the other SDKs. A physical task or
// object passes across a chain of actors, human and robot: a person picks an
// item, hands it to a robot, that robot hands it to another robot, which places
// it. Each handoff is a signed custody transition, so a physical-world incident
// (damage, loss, mis-delivery) traces to the exact hop and the actor
// responsible.
//
// A custody handoff credential records that a receiving actor accepted custody
// of a task or object from a releasing actor, signed by the receiver. Linking
// each handoff to the previous forms a chain a verifier walks to establish who
// held the task at any time. A condition attested at each handoff lets a
// physical state change be localized to the specific hop whose holder was
// responsible.
//
// This is the open layer: signed handoff credentials, chain verification, a
// holder-at-time helper, and software condition localization. Managed logistics
// custody orchestration and fleet-scale tracking are out of scope for the open
// layer.
package robotics

import (
	"crypto/ed25519"
	"time"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// CustodyHandoffType is the custody handoff credential type.
const CustodyHandoffType = "CustodyHandoffCredential"

// ---------------------------------------------------------------------------
// Handoff credential + custody chain
// ---------------------------------------------------------------------------

// CustodyReleaseType is the releasing actor's signed release of a task.
const CustodyReleaseType = "CustodyReleaseCredential"

// BuildRelease builds a signed custody release by the signer (the releasing
// actor) of taskID to toActor, dated releasedAt (zero = now).
func BuildRelease(releaserSigner *signer.Signer, taskID, toActor string, releasedAt time.Time, how ...Signing) (map[string]any, error) {
	if releasedAt.IsZero() {
		releasedAt = time.Now().UTC()
	}
	return build(releaserSigner, "build_release", withParams(map[string]any{
		"releaserDid": releaserSigner.DID(), "taskId": taskID, "toActor": toActor, "releasedAt": iso(releasedAt),
	}), signing(how))
}

// BuildHandoffOptions configures BuildHandoff. An empty Condition omits the
// field; a zero HandoffAt uses now; a zero ValidSeconds omits validUntil.
// Release is the releasing actor's signed BuildRelease credential (a chain
// verifier requires it); PrevHandoffID is the previous handoff's id; an empty
// CredentialID generates a urn:uuid.
type BuildHandoffOptions struct {
	TaskID        string
	FromActor     string
	ToActor       string
	Condition     string
	HandoffAt     time.Time
	ValidSeconds  int
	Release       map[string]any
	PrevHandoffID string
	CredentialID  string
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildHandoff builds a signed custody handoff: the receiving actor ToActor
// accepts custody of TaskID from FromActor, signed by the receiver (the party
// taking responsibility). Condition optionally attests the state of the task or
// object as received, which lets a later state change be localized to a hop.
// The issuer is ToActor.
func BuildHandoff(receiverSigner *signer.Signer, opts BuildHandoffOptions) (map[string]any, error) {
	id, err := credentialIDOr(opts.CredentialID)
	if err != nil {
		return nil, err
	}
	p := map[string]any{
		"taskId": opts.TaskID, "fromActor": opts.FromActor, "toActor": opts.ToActor,
		"condition": optStr(opts.Condition), "release": jsonOrEmpty(opts.Release),
		"prevHandoffId": optStr(opts.PrevHandoffID), "credentialId": id,
	}
	if _, err := windowArgs(p, opts.HandoffAt, opts.ValidSeconds, "handoffAt"); err != nil {
		return nil, err
	}
	return build(receiverSigner, "build_handoff", withParams(p), opts.PostQuantum)
}

// VerifyHandoffOptions configures VerifyHandoff. TaskID, when not "", pins the
// task. RequireRelease (or a non-nil ReleaserKeys) requires the embedded
// release signed by the fromActor (keys from ReleaserKeys, else the receiver
// keys). A zero Now uses the host clock. FromActor, when set, is the releasing
// actor the caller expects: the release must be signed by it (with no releaser
// key a did:key releaser verifies only when it is FromActor), the handoff's
// fromActor must be it, and with no receiver key the receiver is pinned to the
// toActor that verified release names.
type VerifyHandoffOptions struct {
	TaskID         string
	ReleaserKeys   *Keys
	RequireRelease bool
	Now            time.Time
	FromActor      string
}

// VerifyHandoff verifies a custody handoff: the receiver's proof bound to the
// issuer, the issuer is the receiving actor (toActor), id / fromActor / toActor
// are non-empty strings, and the window is current (validFrom required).
// Returns (ok, subject).
func VerifyHandoff(cred map[string]any, receiverKeys Keys, opts VerifyHandoffOptions) (bool, map[string]any) {
	extra := map[string]any{
		"taskId": optStr(opts.TaskID), "fromActor": optStr(opts.FromActor),
		"requireRelease": opts.RequireRelease || opts.ReleaserKeys != nil || opts.FromActor != "",
	}
	if opts.ReleaserKeys != nil {
		var rel map[string]any
		if raw, ok := cred["credentialSubject"].(map[string]any); ok {
			rel, _ = raw["release"].(map[string]any)
		}
		if m := keyMap(*opts.ReleaserKeys, rel); m != nil {
			extra["releaserKeys"] = m
		}
	}
	return paramsSubject("verify_handoff_params", cred, receiverKeys, opts.Now, extra)
}

// VerifyHandoffChainOptions configures VerifyHandoffChain. TaskID and
// OriginActor are required: with no known first holder, anyone could sign a
// first link handing the task from themselves. RequireRelease requires each
// link's release; a zero Now uses the host clock.
type VerifyHandoffChainOptions struct {
	TaskID         string
	OriginActor    string
	RequireRelease bool
	Now            time.Time
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A credential
	// from one of these DIDs must carry a good ML-DSA proof under that key,
	// even with RequirePostQuantum false.
	MLDSAKeys map[string]sign.PublicKey
	// RequirePostQuantum: nil, the default, means true: a credential with the
	// Ed25519 proof alone is refused, and so is a proof set whose issuer has
	// no key in MLDSAKeys. signer.Bool(false) lets the Ed25519 proof decide
	// when the issuer's ML-DSA key is not known.
	RequirePostQuantum *bool
}

// VerifyHandoffChain verifies an ordered list of handoff credentials forms a
// valid custody chain for TaskID: every handoff verifies under its receiver's
// key and (with RequireRelease) carries a release signed by its releasing actor
// (keys for both from publicKeys); each toActor matches the next link's
// fromActor; each link after the first names the previous link's id as
// prevHandoffId; links are in time order; and the first fromActor is
// OriginActor. Each earlier link must still have been valid when the next
// began, and the last at Now. With RequireRelease each link's releaser is
// pinned (OriginActor, then each toActor), so did:key actors verify under
// their own keys even when publicKeys has no entry for them. Returns (ok,
// currentHolder).
func VerifyHandoffChain(handoffs []map[string]any, publicKeys map[string]ed25519.PublicKey, opts VerifyHandoffChainOptions) (bool, string) {
	if opts.TaskID == "" || opts.OriginActor == "" {
		return false, ""
	}
	res, err := rcallObject("verify_handoff_chain", withRule(map[string]any{"now": nowArg(opts.Now), "params": map[string]any{
		"handoffs": anyMaps(handoffs), "publicKeys": pubMap(publicKeys), "taskId": opts.TaskID,
		"originActor": opts.OriginActor, "requireRelease": opts.RequireRelease,
	}}, optRule(opts.MLDSAKeys, opts.RequirePostQuantum)))
	if err != nil || res["ok"] != true {
		return false, ""
	}
	holder, _ := res["currentHolder"].(string)
	return true, holder
}

// ---------------------------------------------------------------------------
// Holder-at-time and condition localization
// ---------------------------------------------------------------------------

// HolderAt returns the actor holding the task at ISO time at: the receiver
// (toActor) of the most recent handoff whose handoff time is at or before at.
// Returns "" if no handoff had occurred yet or at is unparsable. handoffs is
// assumed in chain order.
func HolderAt(handoffs []map[string]any, at string) string {
	res, err := rcallObject("holder_at", map[string]any{"params": map[string]any{"handoffs": anyMaps(handoffs), "at": at}})
	if err != nil {
		return ""
	}
	holder, _ := res["holder"].(string)
	return holder
}

// ConditionChange names the hop where the attested condition changed and the
// holder responsible for it.
type ConditionChange struct {
	ResponsibleHolder string
	FromCondition     string
	ToCondition       string
}

// LocateConditionChange finds the first hop where the attested condition differs
// from the previous handoff. The holder responsible for the change is the actor
// who held the task during it (the previous handoff's receiver). Returns a
// *ConditionChange, or nil if the condition never changed. Handoffs without a
// condition are skipped for the comparison.
func LocateConditionChange(handoffs []map[string]any) *ConditionChange {
	res, err := rcallObject("locate_condition_change", map[string]any{"params": map[string]any{"handoffs": anyMaps(handoffs)}})
	if err != nil {
		return nil
	}
	c, ok := res["change"].(map[string]any)
	if !ok {
		return nil
	}
	str := func(k string) string { v, _ := c[k].(string); return v }
	return &ConditionChange{ResponsibleHolder: str("responsibleHolder"), FromCondition: str("fromCondition"), ToCondition: str("toCondition")}
}
