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
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/cloudflare/circl/sign"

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
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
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
	id, err := credentialIDOr(opts.CredentialID)
	if err != nil {
		return nil, err
	}
	issued := opts.TransferredAt
	if issued.IsZero() {
		issued = time.Now().UTC()
	}
	return build(s, "build_ownership_transfer", withParams(map[string]any{
		"issuerDid": s.DID(), "robotDid": opts.RobotDID, "toOwner": opts.ToOwner,
		"fromOwner": optStr(opts.FromOwner), "prevTransferId": optStr(opts.PrevTransferID),
		"credentialId": id, "validFrom": iso(issued),
	}), opts.PostQuantum)
}

// VerifyOwnershipTransfer verifies a transfer: the proof bound to the issuer,
// the issuer is the fromOwner (only the current owner can transfer the robot),
// toOwner and the robot id are non-empty, validFrom no later than now (zero =
// host clock), and, when robotDID is not "", the transfer is for that robot.
// ownerKeys is a {owner DID: key} source (or the bare key of a did:key owner).
func VerifyOwnershipTransfer(cred map[string]any, ownerKeys Keys, robotDID string, now time.Time) (bool, map[string]any) {
	req, ok := singleKey(cred, ownerKeys, "publicKey")
	if !ok {
		return false, nil
	}
	return verifiedSubject("verify_ownership_transfer", with(req,
		"credential", jsonOrEmpty(cred), "robotDid", optStr(robotDID), "now", nowArg(now)), cred)
}

// BuildOwnershipHeadOptions configures BuildOwnershipHead. Owner is the toOwner of
// the newest transfer the robot accepted, or the origin owner before any
// transfer. An empty HeadTransferID omits the field (none before any
// transfer); an empty Challenge omits the field; a zero AttestedAt uses now.
type BuildOwnershipHeadOptions struct {
	RobotDID       string
	Owner          string
	HeadTransferID string
	Challenge      string
	AttestedAt     time.Time
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildOwnershipHead builds a RobotCustodyHead: the robot signs who owns it now
// and which transfer it follows. The robot signs this when it accepts a
// transfer, and again whenever a verifier asks (pass the verifier's Challenge so
// the answer can't be replayed). A former owner no longer holds the robot, so it
// can't get a fresh head that names itself after a sale. The issuer is RobotDID.
func BuildOwnershipHead(robotSigner *signer.Signer, opts BuildOwnershipHeadOptions) (map[string]any, error) {
	if opts.RobotDID == "" || opts.Owner == "" {
		return nil, errors.New("robotics: robot_did and owner are required")
	}
	return build(robotSigner, "build_custody_head", withParams(map[string]any{
		"robotDid": opts.RobotDID, "owner": opts.Owner,
		"headTransferId": optStr(opts.HeadTransferID), "challenge": optStr(opts.Challenge),
		"attestedAt": optTime(opts.AttestedAt),
	}), opts.PostQuantum)
}

// VerifyOwnershipChainOptions configures VerifyOwnershipChain. RobotDID and
// OriginOwner are required: a chain with no known starting owner proves
// nothing, since anyone can sign a first transfer of any robot from themselves
// to themselves. CustodyHead is the robot's own signed head; it must confirm the
// end of the chain. A zero MaxAgeSeconds uses the core's default of one day; an
// empty Challenge asks for none. HistoryOnly checks the links alone, for an
// audit of past sales. A zero Now uses the host clock.
type VerifyOwnershipChainOptions struct {
	RobotDID      string
	OriginOwner   string
	CustodyHead   map[string]any
	Challenge     string
	MaxAgeSeconds int
	HistoryOnly   bool
	Now           time.Time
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

// OwnershipChainResult is what VerifyOwnershipChain found. CurrentOwner is set only
// when the robot's custody head confirmed it (empty with HistoryOnly). LastOwner
// is the toOwner of the last link.
type OwnershipChainResult struct {
	CurrentOwner string
	LastOwner    string
}

// VerifyOwnershipChain verifies a chain of custody and who owns the robot now.
//
// The links: every transfer verifies under the owner who signed it (keys from
// publicKeys), names the previous link's id as its prevTransferId, is dated no
// earlier than the previous link, each toOwner is the next link's fromOwner,
// and the first fromOwner is OriginOwner. Each link's issuer is pinned
// (OriginOwner, then each toOwner), so a did:key owner verifies under its own
// key even when publicKeys has no entry for it.
//
// The end: a chain cut short still links, so the robot's own CustodyHead (see
// BuildOwnershipHead) must confirm it. The head must verify under the robot's key
// (in publicKeys under the robot DID; a did:key robot needs none), name the last
// transfer and its toOwner, be no older than MaxAgeSeconds and, when Challenge
// is given, carry it. Without a head the result is not ok unless HistoryOnly.
func VerifyOwnershipChain(transfers []map[string]any, publicKeys map[string]ed25519.PublicKey, opts VerifyOwnershipChainOptions) (bool, OwnershipChainResult) {
	if opts.RobotDID == "" || opts.OriginOwner == "" {
		return false, OwnershipChainResult{}
	}
	params := map[string]any{
		"transfers": anyMaps(transfers), "publicKeys": pubMap(publicKeys),
		"robotDid": opts.RobotDID, "originOwner": opts.OriginOwner,
		"challenge": optStr(opts.Challenge), "maxAgeSeconds": optPositiveInt(opts.MaxAgeSeconds),
		"historyOnly": opts.HistoryOnly,
	}
	if opts.CustodyHead != nil {
		params["custodyHead"] = opts.CustodyHead
	}
	res, err := rcallObject("verify_custody_chain", withRule(map[string]any{"now": nowArg(opts.Now), "params": params}, optRule(opts.MLDSAKeys, opts.RequirePostQuantum)))
	if err != nil || res["ok"] != true {
		return false, OwnershipChainResult{}
	}
	current, _ := res["currentOwner"].(string)
	last, _ := res["lastOwner"].(string)
	return true, OwnershipChainResult{CurrentOwner: current, LastOwner: last}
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
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildKeyRotation builds a key-rotation credential in which the robot's current
// (old) key authorizes a new key. Signed by the old key, so anyone trusting the
// old key can trust the new one. The issuer is the robot DID.
func BuildKeyRotation(oldKeySigner *signer.Signer, opts BuildKeyRotationOptions) (map[string]any, error) {
	issued := opts.RotatedAt
	if issued.IsZero() {
		issued = time.Now().UTC()
	}
	return build(oldKeySigner, "build_key_rotation", withParams(map[string]any{
		"robotDid": opts.RobotDID, "newKey": opts.NewKeyMultibase, "reason": optStr(opts.Reason),
		"validFrom": iso(issued),
	}), opts.PostQuantum)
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
	if cred == nil {
		return false, nil
	}
	issuer := IssuerID(cred["issuer"])
	if issuer == "" {
		return false, nil
	}
	trusted := trustedKeyFor(oldKeys, issuer)
	if trusted == nil {
		return false, nil
	}
	return verifiedSubject("verify_key_rotation", withRule(map[string]any{
		"credential": cred, "oldPublicKey": b64(trusted), "robotDid": optStr(robotDID), "now": nowArg(now),
	}, oldKeys), cred)
}

// VerifyKeyHistory verifies an ordered list of key rotations forms one linear
// key history from originKeyMultibase. Each rotation must be signed by the key
// it rotates from, decoded from the multibase itself; every rotation is for the
// same robot (robotDID when not "", else the first rotation's robot) and dated
// no earlier than the one before; a key that appears twice (a fork or a cycle)
// is refused. rule, when given, is the post-quantum rule of the rotations'
// proofs: by default each needs both proofs, with the robot's ML-DSA key in
// rule.MLDSAKeys. Returns (ok, currentKey).
func VerifyKeyHistory(rotations []map[string]any, originKeyMultibase string, robotDID string, now time.Time, rule ...CheckRule) (bool, string) {
	res, err := rcallObject("verify_key_history", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"rotations": anyMaps(rotations), "originKey": originKeyMultibase, "robotDid": optStr(robotDID),
	}}, ruleKeys(rule)...))
	if err != nil || res["ok"] != true {
		return false, ""
	}
	key, _ := res["currentKey"].(string)
	return true, key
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
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildDecommission builds a signed decommission credential retiring RobotDID.
// After decommissioning, a verifier should refuse to trust the robot. The signer
// is the owner or an authority; FinalDisposition records the outcome (for example
// recycled, destroyed, or transferred to parts).
func BuildDecommission(s *signer.Signer, opts BuildDecommissionOptions) (map[string]any, error) {
	p := map[string]any{
		"issuerDid": s.DID(), "robotDid": opts.RobotDID, "reason": opts.Reason,
		"finalDisposition": optStr(opts.FinalDisposition),
	}
	if _, err := windowArgs(p, opts.DecommissionedAt, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(s, "build_decommission", withParams(p), opts.PostQuantum)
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
	return paramsSubject("verify_decommission_params", cred, keys, opts.Now, map[string]any{
		"robotDid": optStr(opts.RobotDID), "trustedAuthorities": setList(opts.TrustedAuthorities),
	})
}
