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
	"errors"
	"time"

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
func BuildRelease(releaserSigner *signer.Signer, taskID, toActor string, releasedAt time.Time) (map[string]any, error) {
	if taskID == "" || toActor == "" {
		return nil, errors.New("robotics: task_id and to_actor are required")
	}
	if releasedAt.IsZero() {
		releasedAt = time.Now().UTC()
	}
	cred := map[string]any{
		"@context":  []any{vcContextV2, vouchContextV1},
		"type":      []any{"VerifiableCredential", CustodyReleaseType},
		"issuer":    releaserSigner.DID(),
		"validFrom": iso(releasedAt),
		"credentialSubject": map[string]any{
			"id": taskID, "fromActor": releaserSigner.DID(), "toActor": toActor,
		},
	}
	return releaserSigner.AttachProof(cred)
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
}

// BuildHandoff builds a signed custody handoff: the receiving actor ToActor
// accepts custody of TaskID from FromActor, signed by the receiver (the party
// taking responsibility). Condition optionally attests the state of the task or
// object as received, which lets a later state change be localized to a hop.
// The issuer is ToActor.
func BuildHandoff(receiverSigner *signer.Signer, opts BuildHandoffOptions) (map[string]any, error) {
	if opts.TaskID == "" || opts.FromActor == "" || opts.ToActor == "" {
		return nil, errors.New("robotics: task_id, from_actor, and to_actor are required")
	}
	issued := opts.HandoffAt
	if issued.IsZero() {
		issued = time.Now().UTC()
	}
	id, err := credentialIDOr(opts.CredentialID)
	if err != nil {
		return nil, err
	}
	subject := map[string]any{
		"id":        opts.TaskID,
		"fromActor": opts.FromActor,
		"toActor":   opts.ToActor,
	}
	if opts.Condition != "" {
		subject["condition"] = opts.Condition
	}
	if opts.Release != nil {
		subject["release"] = opts.Release
	}
	if opts.PrevHandoffID != "" {
		subject["prevHandoffId"] = opts.PrevHandoffID
	}
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"id":                id,
		"type":              []any{"VerifiableCredential", CustodyHandoffType},
		"issuer":            opts.ToActor,
		"validFrom":         iso(issued),
		"credentialSubject": subject,
	}
	if err := signer.CheckLifetime(opts.ValidSeconds); err != nil {
		return nil, err
	}
	if opts.ValidSeconds > 0 {
		cred["validUntil"] = iso(issued.Add(time.Duration(opts.ValidSeconds) * time.Second))
	}
	return receiverSigner.AttachProof(cred)
}

// releaseOK reports whether the handoff subject embeds a release signed by its
// fromActor that names the same task and receiver.
func releaseOK(subject map[string]any, releaserKeys Keys, now time.Time) bool {
	release, ok := subject["release"].(map[string]any)
	if !ok {
		return false
	}
	r := verifyBound(release, releaserKeys, CustodyReleaseType, WindowFromRequired, now)
	if !r.OK {
		return false
	}
	return subject["fromActor"] == r.Issuer && r.Subject["fromActor"] == r.Issuer &&
		r.Subject["id"] == subject["id"] && r.Subject["toActor"] == subject["toActor"]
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
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	releaserKeys := receiverKeys
	if opts.ReleaserKeys != nil {
		releaserKeys = *opts.ReleaserKeys
	}
	if opts.FromActor != "" {
		releaserKeys.Pinned = opts.FromActor
		if NoKeySource(receiverKeys) && receiverKeys.Pinned == "" {
			raw, _ := cred["credentialSubject"].(map[string]any)
			if rel, ok := raw["release"].(map[string]any); ok {
				rr := verifyBound(rel, releaserKeys, CustodyReleaseType, WindowFromRequired, now)
				if rr.OK && rr.Subject["fromActor"] == rr.Issuer {
					receiverKeys.Pinned, _ = rr.Subject["toActor"].(string)
				}
			}
		}
	}
	r := verifyBound(cred, receiverKeys, CustodyHandoffType, WindowFromRequired, now)
	if !r.OK {
		return false, nil
	}
	for _, f := range []string{"id", "fromActor", "toActor"} {
		if nonEmptyStr(r.Subject, f) == "" {
			return false, nil
		}
	}
	if r.Subject["toActor"] != r.Issuer {
		return false, nil
	}
	if opts.TaskID != "" && r.Subject["id"] != opts.TaskID {
		return false, nil
	}
	if opts.FromActor != "" && r.Subject["fromActor"] != opts.FromActor {
		return false, nil
	}
	if opts.RequireRelease || opts.ReleaserKeys != nil || opts.FromActor != "" {
		if !releaseOK(r.Subject, releaserKeys, now) {
			return false, nil
		}
	}
	return true, r.Subject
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
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	keys := KeyMap(publicKeys)
	expectedFrom := opts.OriginActor
	currentHolder := opts.OriginActor
	prevID := ""
	var prevTime *time.Time
	for i, handoff := range handoffs {
		at := now
		if i+1 < len(handoffs) {
			t, ok := TimeOf(handoffs[i+1]["validFrom"])
			if !ok {
				return false, ""
			}
			at = t
		}
		check := VerifyHandoffOptions{TaskID: opts.TaskID, RequireRelease: opts.RequireRelease, Now: at}
		if opts.RequireRelease {
			check.ReleaserKeys = &keys
			check.FromActor = expectedFrom
		}
		ok, subject := VerifyHandoff(handoff, keys, check)
		if !ok {
			return false, ""
		}
		if subject["fromActor"] != expectedFrom {
			return false, ""
		}
		t, ok := TimeOf(handoff["validFrom"])
		if !ok || (prevTime != nil && t.Before(*prevTime)) {
			return false, ""
		}
		prevTime = &t
		if i > 0 && (prevID == "" || subject["prevHandoffId"] != prevID) {
			return false, ""
		}
		prevID = nonEmptyStr(handoff, "id")
		currentHolder, _ = subject["toActor"].(string)
		expectedFrom = currentHolder
	}
	return true, currentHolder
}

// ---------------------------------------------------------------------------
// Holder-at-time and condition localization
// ---------------------------------------------------------------------------

// HolderAt returns the actor holding the task at ISO time at: the receiver
// (toActor) of the most recent handoff whose handoff time is at or before at.
// Returns "" if no handoff had occurred yet or at is unparsable. handoffs is
// assumed in chain order.
func HolderAt(handoffs []map[string]any, at string) string {
	when, ok := TimeOf(at)
	if !ok {
		return ""
	}
	holder := ""
	for _, handoff := range handoffs {
		subject, _ := handoff["credentialSubject"].(map[string]any)
		start, ok := TimeOf(handoff["validFrom"])
		if ok && !start.After(when) {
			holder, _ = subject["toActor"].(string)
		}
	}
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
	prevCondition := ""
	prevHolder := ""
	havePrev := false
	for _, handoff := range handoffs {
		subject, _ := handoff["credentialSubject"].(map[string]any)
		condition, ok := subject["condition"].(string)
		if !ok {
			continue
		}
		if havePrev && condition != prevCondition {
			return &ConditionChange{
				ResponsibleHolder: prevHolder,
				FromCondition:     prevCondition,
				ToCondition:       condition,
			}
		}
		prevCondition = condition
		prevHolder, _ = subject["toActor"].(string)
		havePrev = true
	}
	return nil
}
