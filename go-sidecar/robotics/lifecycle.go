// Robot lifecycle (Phase 5.x), Go.
//
// Mirrors vouch/robotics/lifecycle.py and the TypeScript SDK. A robot outlives
// its first owner: it is commissioned, resold, repurposed, and eventually
// scrapped, and each of those transitions needs to be cryptographically
// accountable so the chain of custody, the key history, and the end of life are
// verifiable.
//
//   - Ownership transfer: the current owner signs a transfer of the robot to a
//     new owner. Linking each transfer to the previous one forms a chain of
//     custody.
//   - Key rotation: the robot's current key authorizes a new key, forming a key
//     history (for a routine rotation or after a compromise).
//   - Decommission: an owner or authority signs the retirement of the robot,
//     after which a verifier should refuse to trust it.
//
// This is the open layer: plain, signed lifecycle credentials. Hosted ownership
// registries, managed rotation pipelines, and fleet decommissioning services are
// out of scope for the open layer.
package robotics

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Lifecycle credential types.
const (
	OwnershipTransferType = "RobotOwnershipTransferCredential"
	KeyRotationType       = "RobotKeyRotationCredential"
	DecommissionType      = "RobotDecommissionCredential"
)

// ---------------------------------------------------------------------------
// Ownership transfer (chain of custody)
// ---------------------------------------------------------------------------

// BuildOwnershipTransferOptions configures BuildOwnershipTransfer. An empty
// FromOwner defaults to the signer's DID; an empty PrevTransferID omits the
// field (set it to the previous transfer's id when linking a chain); an empty
// CredentialID generates a urn:uuid; a zero TransferredAt uses now.
type BuildOwnershipTransferOptions struct {
	RobotDID       string
	ToOwner        string
	FromOwner      string
	PrevTransferID string
	CredentialID   string
	TransferredAt  time.Time
}

func credentialIDOr(id string) (string, error) {
	if id != "" {
		return id, nil
	}
	u, err := uuidV4()
	if err != nil {
		return "", err
	}
	return "urn:uuid:" + u, nil
}

// BuildOwnershipTransfer builds a signed transfer of RobotDID from the current
// owner to ToOwner. The signer is the current owner; FromOwner defaults to the
// signer's DID. PrevTransferID links this transfer to the previous one's id.
func BuildOwnershipTransfer(s *signer.Signer, opts BuildOwnershipTransferOptions) (map[string]any, error) {
	if opts.RobotDID == "" || opts.ToOwner == "" {
		return nil, errors.New("robotics: robot_did and to_owner are required")
	}
	issued := opts.TransferredAt
	if issued.IsZero() {
		issued = time.Now().UTC()
	}
	seller := opts.FromOwner
	if seller == "" {
		seller = s.DID()
	}
	id, err := credentialIDOr(opts.CredentialID)
	if err != nil {
		return nil, err
	}
	subject := map[string]any{
		"id":        opts.RobotDID,
		"fromOwner": seller,
		"toOwner":   opts.ToOwner,
	}
	if opts.PrevTransferID != "" {
		subject["prevTransferId"] = opts.PrevTransferID
	}
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"id":                id,
		"type":              []any{"VerifiableCredential", OwnershipTransferType},
		"issuer":            s.DID(),
		"validFrom":         iso(issued),
		"credentialSubject": subject,
	}
	return s.AttachProof(cred)
}

// VerifyOwnershipTransfer verifies a transfer: the proof bound to the issuer,
// the issuer is the fromOwner (only the current owner can transfer the robot),
// toOwner and the robot id are non-empty, validFrom no later than now (zero =
// host clock), and, when robotDID is not "", the transfer is for that robot.
// ownerKeys is a {owner DID: key} source (or the bare key of a did:key owner).
func VerifyOwnershipTransfer(cred map[string]any, ownerKeys Keys, robotDID string, now time.Time) (bool, map[string]any) {
	r := verifyBound(cred, ownerKeys, OwnershipTransferType, WindowFromRequired, now)
	if !r.OK {
		return false, nil
	}
	sub := r.Subject
	if nonEmptyStr(sub, "toOwner") == "" || nonEmptyStr(sub, "fromOwner") != r.Issuer || nonEmptyStr(sub, "id") == "" {
		return false, nil
	}
	if robotDID != "" && sub["id"] != robotDID {
		return false, nil
	}
	return true, sub
}

// VerifyCustodyChainOptions configures VerifyCustodyChain. RobotDID and
// OriginOwner are required: a chain with no known starting owner proves
// nothing, since anyone can sign a first transfer of any robot from themselves
// to themselves. A zero Now uses the host clock.
type VerifyCustodyChainOptions struct {
	RobotDID    string
	OriginOwner string
	Now         time.Time
}

// VerifyCustodyChain verifies an ordered list of transfer credentials forms a
// valid chain of custody for RobotDID: every link verifies under the owner who
// signed it (keys from publicKeys), names the previous link's id as its
// prevTransferId, is dated no earlier than the previous link, each toOwner is
// the next link's fromOwner, and the first fromOwner is OriginOwner. Each
// link's issuer is pinned (OriginOwner, then each toOwner), so a did:key owner
// verifies under its own key even when publicKeys has no entry for it.
// Returns (ok, currentOwner).
func VerifyCustodyChain(transfers []map[string]any, publicKeys map[string]ed25519.PublicKey, opts VerifyCustodyChainOptions) (bool, string) {
	if opts.RobotDID == "" || opts.OriginOwner == "" {
		return false, ""
	}
	expectedFrom := opts.OriginOwner
	currentOwner := opts.OriginOwner
	prevID := ""
	var prevTime *time.Time
	for i, transfer := range transfers {
		keys := KeyMap(publicKeys)
		keys.Pinned = expectedFrom
		ok, subject := VerifyOwnershipTransfer(transfer, keys, opts.RobotDID, opts.Now)
		if !ok {
			return false, ""
		}
		if subject["fromOwner"] != expectedFrom {
			return false, ""
		}
		t, ok := TimeOf(transfer["validFrom"])
		if !ok || (prevTime != nil && t.Before(*prevTime)) {
			return false, ""
		}
		if i > 0 && (prevID == "" || subject["prevTransferId"] != prevID) {
			return false, ""
		}
		prevID = nonEmptyStr(transfer, "id")
		prevTime = &t
		currentOwner, _ = subject["toOwner"].(string)
		expectedFrom = currentOwner
	}
	return true, currentOwner
}

// ---------------------------------------------------------------------------
// Key rotation (key history)
// ---------------------------------------------------------------------------

// BuildKeyRotationOptions configures BuildKeyRotation. An empty Reason omits the
// field; a zero RotatedAt uses now.
type BuildKeyRotationOptions struct {
	RobotDID        string
	NewKeyMultibase string
	Reason          string
	RotatedAt       time.Time
}

// BuildKeyRotation builds a key-rotation credential in which the robot's current
// (old) key authorizes a new key. Signed by the old key, so anyone trusting the
// old key can trust the new one. The issuer is the robot DID.
func BuildKeyRotation(oldKeySigner *signer.Signer, opts BuildKeyRotationOptions) (map[string]any, error) {
	if opts.NewKeyMultibase == "" {
		return nil, errors.New("robotics: new_key_multibase is required")
	}
	issued := opts.RotatedAt
	if issued.IsZero() {
		issued = time.Now().UTC()
	}
	previousKey, err := oldKeySigner.PublicKeyMultikey()
	if err != nil {
		return nil, err
	}
	subject := map[string]any{
		"id":          opts.RobotDID,
		"previousKey": previousKey,
		"newKey":      opts.NewKeyMultibase,
	}
	if opts.Reason != "" {
		subject["reason"] = opts.Reason
	}
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", KeyRotationType},
		"issuer":            opts.RobotDID,
		"validFrom":         iso(issued),
		"credentialSubject": subject,
	}
	return oldKeySigner.AttachProof(cred)
}

func multikeyRaw(v any) []byte {
	s, ok := v.(string)
	if !ok || !strings.HasPrefix(s, "z") {
		return nil
	}
	alg, raw, err := signer.MultikeyDecode(s)
	if err != nil || alg != "Ed25519" || len(raw) != ed25519.PublicKeySize {
		return nil
	}
	return raw
}

// trustedKeyFor picks the key keys trust for did without the did:key rules
// (a key rotation names the robot DID while signing with its old key).
func trustedKeyFor(keys Keys, did string) ed25519.PublicKey {
	switch {
	case keys.Map != nil:
		return keys.Map[did]
	case keys.Resolver != nil:
		return keys.Resolver(did)
	default:
		return keys.Bare
	}
}

// VerifyKeyRotation verifies a key rotation: the robot's OLD key signed it,
// binding the new key. The rotation is a self-attestation: the issuer must be
// the robot (credentialSubject.id), previousKey must decode to exactly the key
// the caller trusts as the robot's current key (oldKeys: a bare key, or a
// {robot DID: key} source), the proof is checked under that key, and newKey
// must decode and differ. When robotDID is not "", the rotation must be for
// that robot. Returns (ok, subject) with newKey the authorized successor.
func VerifyKeyRotation(cred map[string]any, oldKeys Keys, robotDID string, now time.Time) (bool, map[string]any) {
	issuer := IssuerID(cred["issuer"])
	if issuer == "" {
		return false, nil
	}
	trusted := trustedKeyFor(oldKeys, issuer)
	if len(trusted) != ed25519.PublicKeySize {
		return false, nil
	}
	sub, _ := cred["credentialSubject"].(map[string]any)
	if !bytes.Equal(multikeyRaw(sub["previousKey"]), trusted) {
		return false, nil
	}
	r := verifyBound(cred, KeyFor(issuer, trusted), KeyRotationType, WindowFromRequired, now)
	if !selfAttested(r) {
		return false, nil
	}
	if robotDID != "" && robotDID != r.Issuer {
		return false, nil
	}
	next := multikeyRaw(r.Subject["newKey"])
	if next == nil || bytes.Equal(next, trusted) {
		return false, nil
	}
	return true, r.Subject
}

// VerifyKeyHistory verifies an ordered list of key rotations forms one linear
// key history from originKeyMultibase. Each rotation must be signed by the key
// it rotates from, decoded from the multibase itself; every rotation is for the
// same robot (robotDID when not "", else the first rotation's robot) and dated
// no earlier than the one before; a key that appears twice (a fork or a cycle)
// is refused. Returns (ok, currentKey).
func VerifyKeyHistory(rotations []map[string]any, originKeyMultibase string, robotDID string, now time.Time) (bool, string) {
	origin := multikeyRaw(originKeyMultibase)
	if origin == nil {
		return false, ""
	}
	currentKey := originKeyMultibase
	currentRaw := origin
	seen := map[string]bool{string(origin): true}
	pinned := robotDID
	var prevTime *time.Time
	for _, rotation := range rotations {
		ok, subject := VerifyKeyRotation(rotation, BareKey(currentRaw), pinned, now)
		if !ok {
			return false, ""
		}
		if pinned == "" {
			pinned, _ = subject["id"].(string)
		}
		t, ok := TimeOf(rotation["validFrom"])
		if !ok || (prevTime != nil && t.Before(*prevTime)) {
			return false, ""
		}
		prevTime = &t
		next := multikeyRaw(subject["newKey"])
		if next == nil || seen[string(next)] {
			return false, ""
		}
		seen[string(next)] = true
		currentRaw = next
		currentKey, _ = subject["newKey"].(string)
	}
	return true, currentKey
}

// ---------------------------------------------------------------------------
// Decommission (retirement)
// ---------------------------------------------------------------------------

// BuildDecommissionOptions configures BuildDecommission. An empty FinalDisposition
// omits the field; a zero DecommissionedAt uses now; a zero ValidSeconds omits
// validUntil.
type BuildDecommissionOptions struct {
	RobotDID         string
	Reason           string
	FinalDisposition string
	DecommissionedAt time.Time
	ValidSeconds     int
}

// BuildDecommission builds a signed decommission credential retiring RobotDID.
// After decommissioning, a verifier should refuse to trust the robot. The signer
// is the owner or an authority; FinalDisposition records the outcome (for example
// recycled, destroyed, or transferred to parts).
func BuildDecommission(s *signer.Signer, opts BuildDecommissionOptions) (map[string]any, error) {
	if opts.Reason == "" {
		return nil, errors.New("robotics: reason is required")
	}
	issued := opts.DecommissionedAt
	if issued.IsZero() {
		issued = time.Now().UTC()
	}
	subject := map[string]any{
		"id":               opts.RobotDID,
		"reason":           opts.Reason,
		"decommissionedBy": s.DID(),
	}
	if opts.FinalDisposition != "" {
		subject["finalDisposition"] = opts.FinalDisposition
	}
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", DecommissionType},
		"issuer":            s.DID(),
		"validFrom":         iso(issued),
		"credentialSubject": subject,
	}
	if err := signer.CheckLifetime(opts.ValidSeconds); err != nil {
		return nil, err
	}
	if opts.ValidSeconds > 0 {
		cred["validUntil"] = iso(issued.Add(time.Duration(opts.ValidSeconds) * time.Second))
	}
	return s.AttachProof(cred)
}

// VerifyDecommissionOptions configures VerifyDecommission. A nil
// TrustedAuthorities skips the authority check; when supplied, the issuer DID
// MUST be in it. RobotDID, when not "", pins the retired robot. A zero Now uses
// the host clock.
type VerifyDecommissionOptions struct {
	TrustedAuthorities map[string]bool
	RobotDID           string
	Now                time.Time
}

// VerifyDecommission verifies a decommission credential bound to its issuer,
// with decommissionedBy (when present) equal to the issuer. Returns (ok, subject).
func VerifyDecommission(cred map[string]any, keys Keys, opts VerifyDecommissionOptions) (bool, map[string]any) {
	r := VerifyRoboticsCredential(cred, keys, DecommissionType, VerifyOptions{
		Window: WindowFromRequired, Now: opts.Now, TrustedIssuers: opts.TrustedAuthorities,
	})
	if !r.OK {
		return false, nil
	}
	if by, present := r.Subject["decommissionedBy"]; present && by != r.Issuer {
		return false, nil
	}
	if opts.RobotDID != "" && r.Subject["id"] != opts.RobotDID {
		return false, nil
	}
	return true, r.Subject
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

// verifyTyped verifies cred as expectedType bound to its issuer (see
// VerifyRoboticsCredential) and returns (ok, credentialSubject).
func verifyTyped(cred map[string]any, keys Keys, expectedType string, window Window, now time.Time) (bool, map[string]any) {
	r := verifyBound(cred, keys, expectedType, window, now)
	if !r.OK {
		return false, nil
	}
	return true, r.Subject
}

func nonEmptyStr(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}
