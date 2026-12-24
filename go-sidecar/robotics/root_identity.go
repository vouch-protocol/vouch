// Root of Trust for robot identity (Vouch Protocol): bind a hardware-rooted
// robot to a recognized manufacturer, anchored to one pinned Vouch Protocol
// root. The rules run in the Rust core (vouch_root_of_trust_rules).
//
// The Root of Trust for Machine Identity lets a pinned Vouch root recognize
// issuers, and a recognized issuer bind a subject DID to attributes, verified
// offline against the one pinned root. This extends that to robots. A recognized
// manufacturer (an issuer the root granted the issueRobotIdentity action) issues
// an identity that binds a robot's DID and its hardware-rooted key to attributes
// such as make, model, serial, and owner. The robot separately holds a
// hardware-attested RobotIdentityCredential (see identity.go) proving its key is
// bound to a secure element.
//
// VerifyRobotIdentityChain closes the loop: from one pinned root, a verifier
// confirms both that the robot is a legitimate robot from a recognized
// manufacturer (the authority chain) and that the key the manufacturer vouched
// for is genuinely hardware-rooted (the secure-element attestation), and that
// the two name the same robot and the same key. It follows the anchor-once model
// and the reason-code style of the underlying root_of_trust layer.
//
// This is the open layer: a single recognized manufacturer issues the identity
// and a single pinned root anchors it. Quorum issuance across multiple
// recognized manufacturers and continuous behavioral binding of the robot to its
// identity are out of scope for the open layer.
package robotics

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// ActionIssueRobotIdentity is the recognized-issuer action a manufacturer must
// hold to bind a robot identity. Re-exported from the signer authority layer so
// callers can pin it without importing that package directly.
const ActionIssueRobotIdentity = signer.ActionIssueRobotIdentity

// RobotIdentityChainResult is the outcome of VerifyRobotIdentityChain.
//
// Ok is true only if the authority chain verified against the pinned root AND
// the vouched key is hardware-rooted for the same robot.
// Reason carries a structured failure reason when Ok is false, else "".
// RobotDID is the robot the identity describes.
// IssuerDID is the recognized manufacturer that issued the identity.
// RootDID is the pinned Vouch root the chain anchored to.
// Attributes are the identity attributes the manufacturer bound.
// HardwareRooted is true when the vouched key is secure-element-rooted.
type RobotIdentityChainResult struct {
	Ok             bool
	Reason         string
	RobotDID       string
	IssuerDID      string
	RootDID        string
	Attributes     map[string]any
	HardwareRooted bool
}

// BuildRobotIdentityOptions configures BuildRobotIdentity.
type BuildRobotIdentityOptions struct {
	// RobotDID is the robot's DID (the subject of this credential). Required.
	RobotDID string
	// HardwareKeyMultibase is the robot's hardware-rooted Ed25519 key as a
	// multikey, the key the manufacturer vouches for. Required.
	HardwareKeyMultibase string
	// Attributes are the identity attributes to bind (make, model, serial,
	// owner, and so on). Required and non-empty.
	Attributes map[string]any
	// ValidSeconds is the validity window. Defaults to one year.
	ValidSeconds int
	// ValidFrom overrides the issued-at moment (default: now).
	ValidFrom time.Time
	// Created overrides the proof timestamp (default: now).
	Created time.Time
	// CredentialStatus is an optional W3C credentialStatus entry for revocation.
	CredentialStatus map[string]any
	// CredentialID overrides the auto-generated UUID URN.
	CredentialID string
	// HardwareRootKeyMultibase is the public key of the robot's secure element
	// as the manufacturer recorded it. Bound as hardwareRootKey, it lets a
	// verifier tell the robot's hardware attestation comes from that exact
	// hardware; without it the chain verifies but is never hardware-rooted.
	HardwareRootKeyMultibase string
}

// BuildRobotIdentity issues an authority robot identity: a recognized
// manufacturer binds RobotDID, its hardware-rooted key (HardwareKeyMultibase,
// the robot's Ed25519 key as a multikey), and identity Attributes (make, model,
// serial, owner). The manufacturer must be a recognized issuer for the
// issueRobotIdentity action. The credential is an AgentIdentityCredential so the
// shared identity-chain verification applies, with the hardware key and a robot
// marker carried in the bound identity attributes.
func BuildRobotIdentity(issuerSigner *signer.Signer, opts BuildRobotIdentityOptions) (map[string]any, error) {
	if opts.RobotDID == "" {
		return nil, errors.New("robotics: robot DID is required")
	}
	if opts.HardwareKeyMultibase == "" {
		return nil, errors.New("robotics: hardware key multibase is required")
	}
	if len(opts.Attributes) == 0 {
		return nil, errors.New("robotics: attributes must be a non-empty map")
	}
	request := map[string]any{
		"kind":                 "robotIdentity",
		"robotDid":             opts.RobotDID,
		"hardwareKeyMultibase": opts.HardwareKeyMultibase,
		"attributes":           opts.Attributes,
	}
	if opts.HardwareRootKeyMultibase != "" {
		request["hardwareRootKeyMultibase"] = opts.HardwareRootKeyMultibase
	}
	if opts.CredentialStatus != nil {
		request["credentialStatus"] = opts.CredentialStatus
	}
	return signer.BuildTrustCredential(issuerSigner, request, opts.ValidSeconds,
		365*24*3600, opts.ValidFrom, opts.Created, opts.CredentialID)
}

// BuildRobotIdentityCredentialOptions configures BuildRobotIdentityCredential.
// It is BuildRobotIdentityOptions under its shared name: one type, two names.
type BuildRobotIdentityCredentialOptions = BuildRobotIdentityOptions

// BuildRobotIdentityCredential is BuildRobotIdentity by its shared name, like
// signer.BuildAgentIdentityCredential. A maker signs it about a robot. It is a
// different call from MintRobotIdentity, where the robot signs for itself. It
// calls BuildRobotIdentity, so both give the same credential.
func BuildRobotIdentityCredential(issuerSigner *signer.Signer, opts BuildRobotIdentityCredentialOptions) (map[string]any, error) {
	return BuildRobotIdentity(issuerSigner, opts)
}

// VerifyRobotIdentityChainOptions configures VerifyRobotIdentityChain.
type VerifyRobotIdentityChainOptions struct {
	// TrustedRoot is the Vouch Protocol root DID the verifier pins. Required.
	TrustedRoot string
	// RobotPublicKey is the robot's Ed25519 public key, used to verify the
	// hardware-attested RobotIdentityCredential. Required.
	RobotPublicKey ed25519.PublicKey
	// RootCredential is an optional Root of Trust credential to check for
	// self-consistency against TrustedRoot.
	RootCredential map[string]any
	// TrustedRoots is PinnedKeys (the last field) under its first name. It
	// does the same thing and keeps working: an optional map of DID ->
	// Ed25519 public key for offline pinning of non-did:key issuers. Set
	// TrustedRoots or PinnedKeys, never both.
	TrustedRoots map[string]ed25519.PublicKey
	// ClockSkewSeconds is the allowed clock drift for temporal checks, 0 to
	// 120. nil means the default of 30 seconds; signer.ClockSkew(0) means
	// exactly zero.
	ClockSkewSeconds *int64
	// Now is the instant the robot's own credential is checked at (zero =
	// host clock).
	Now time.Time
	// PinnedKeys gives keys you already hold: a map from a DID to its
	// Ed25519 public key, so nothing has to be fetched for that DID. It is
	// optional. Use it for an issuer whose DID is not a did:key. This is the
	// name every Vouch Protocol SDK uses (pinnedKeys, pinned_keys).
	//
	// TrustedRoots is the same field under its first name. Set one of the
	// two. When both are set (not nil), the check is refused before anything
	// is read: Ok is false and Reason says to give the keys once.
	// TrustedRoot (one DID) goes together with either.
	PinnedKeys map[string]ed25519.PublicKey
}

// ReasonPinnedKeysTwice refuses a robot identity chain check that gives the
// keys it holds under both spellings.
const ReasonPinnedKeysTwice = "give this once, as PinnedKeys or TrustedRoots, not both"

// VerifyRobotIdentityChain verifies a robot's identity against a single pinned
// Vouch root, confirming both provenance and hardware-rooting.
//
// From opts.TrustedRoot, the pinned root DID:
//
//  1. The authority chain: the recognized manufacturer must be recognized by the
//     pinned root for the issueRobotIdentity action, and the authority identity
//     must be signed by that manufacturer (via the shared identity-chain verify).
//  2. The vouched key: the authority identity must carry a hardware key.
//  3. The robot credential: the robot's own RobotIdentityCredential must
//     verify under RobotPublicKey and its secure-element attestation, name the
//     same robot, and its key must equal the key the manufacturer vouched for.
//  4. The hardware root: when the manufacturer bound a hardwareRootKey, the
//     attestation's hardware key must be exactly that key (else
//     hardware_root_mismatch), and only then is HardwareRooted true.
//
// Returns a RobotIdentityChainResult with a reason code on any failure, matching
// the anchor-once, reason-code style of the underlying root_of_trust layer.
func VerifyRobotIdentityChain(
	authorityIdentity map[string]any,
	recognizedIssuer map[string]any,
	robotHardwareCredential map[string]any,
	opts VerifyRobotIdentityChainOptions,
) RobotIdentityChainResult {
	fail := func(reason string) RobotIdentityChainResult {
		return RobotIdentityChainResult{Ok: false, Reason: reason, RootDID: opts.TrustedRoot}
	}
	// Checked first, before any credential is read.
	if opts.PinnedKeys != nil && opts.TrustedRoots != nil {
		return fail(ReasonPinnedKeysTwice)
	}
	pinnedKeys := opts.TrustedRoots
	if opts.PinnedKeys != nil {
		pinnedKeys = opts.PinnedKeys
	}
	if opts.TrustedRoot == "" {
		return RobotIdentityChainResult{Ok: false, Reason: "no_trusted_root"}
	}
	skew := int64(signer.DefaultIdentityChainClockSkew)
	if opts.ClockSkewSeconds != nil {
		skew = *opts.ClockSkewSeconds
	}
	if signer.CheckClockSkew(skew) != nil {
		return fail("invalid_clock_skew")
	}
	// The whole check runs in the core (vouch_root_of_trust_rules
	// "verifyRobotChain"): the authority chain for issueRobotIdentity, the
	// vouched hardware key, the robot's own credential under RobotPublicKey,
	// its subject and key, and the hardware root. Go answers the issuers' keys
	// (TrustedRoots, else did:key).
	request := map[string]any{
		"op":                 "verifyRobotChain",
		"authorityIdentity":  authorityIdentity,
		"recognized":         recognizedIssuer,
		"hardwareCredential": robotHardwareCredential,
		"robotPublicKey":     base64.StdEncoding.EncodeToString(opts.RobotPublicKey),
		"trustedRoot":        opts.TrustedRoot,
		"clockSkewSeconds":   skew,
	}
	if opts.RootCredential != nil {
		request["root"] = opts.RootCredential
	}
	if !opts.Now.IsZero() {
		request["now"] = opts.Now.UTC().Format("2006-01-02T15:04:05.999999999Z")
	}
	result, err := signer.WalkRootOfTrust(request, pinnedKeys, nil)
	if err != nil {
		return fail("malformed_request")
	}
	if ok, _ := result["ok"].(bool); !ok {
		reason, _ := result["reason"].(string)
		return fail(reason)
	}
	out := RobotIdentityChainResult{Ok: true, RootDID: opts.TrustedRoot}
	out.RobotDID, _ = result["robotDid"].(string)
	out.IssuerDID, _ = result["issuerDid"].(string)
	out.Attributes, _ = result["attributes"].(map[string]any)
	out.HardwareRooted, _ = result["hardwareRooted"].(bool)
	return out
}
