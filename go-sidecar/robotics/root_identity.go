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

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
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

// BuildRobotIdentityCredentialOptions configures BuildRobotIdentityCredential.
type BuildRobotIdentityCredentialOptions struct {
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
	// PostQuantum says whether the credential carries the manufacturer's
	// post-quantum proof too. nil, the default, means yes: the Ed25519 proof
	// plus the ML-DSA proof, so the issuer's signer needs its ML-DSA key.
	// signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildRobotIdentityCredential issues an authority robot identity: a recognized
// manufacturer binds RobotDID, its hardware-rooted key (HardwareKeyMultibase,
// the robot's Ed25519 key as a multikey), and identity Attributes (make, model,
// serial, owner). The manufacturer must be a recognized issuer for the
// issueRobotIdentity action. The credential is an AgentIdentityCredential so the
// shared identity-chain verification applies, with the hardware key and a robot
// marker carried in the bound identity attributes. It is a different call from
// MintRobotIdentity, where the robot signs for itself.
func BuildRobotIdentityCredential(issuerSigner *signer.Signer, opts BuildRobotIdentityCredentialOptions) (map[string]any, error) {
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
	if opts.PostQuantum != nil {
		request["postQuantum"] = *opts.PostQuantum
	}
	return signer.BuildTrustCredential(issuerSigner, request, opts.ValidSeconds,
		365*24*3600, opts.ValidFrom, opts.Created, opts.CredentialID)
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
	// ClockSkewSeconds is the allowed clock drift for temporal checks, 0 to
	// 120. nil means the default of 30 seconds; signer.ClockSkew(0) means
	// exactly zero.
	ClockSkewSeconds *int64
	// Now is the instant the robot's own credential is checked at (zero =
	// host clock).
	Now time.Time
	// PinnedKeys gives keys you already hold: a map from a DID to its
	// Ed25519 public key, so nothing has to be fetched for that DID. It is
	// optional. Use it for an issuer whose DID is not a did:key. Python
	// (pinned_keys), TypeScript (pinnedKeys) and Go use this name.
	PinnedKeys map[string]ed25519.PublicKey
	// MLDSAKeys pins the ML-DSA public keys (of any level) of the root and
	// the manufacturer, by DID. A did:key names only the Ed25519 key, so each
	// post-quantum proof is checked with the key pinned here. A pinned key
	// always requires its proof, even with RequirePostQuantum false.
	MLDSAKeys map[string]sign.PublicKey
	// RequirePostQuantum says whether the root's and the manufacturer's
	// credentials must carry a post-quantum proof too. nil, the default,
	// means true. Set it to signer.Bool(false) to accept Ed25519-only ones.
	// The robot's own hardware credential stays Ed25519: its key is the
	// hardware key.
	RequirePostQuantum *bool
}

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
	// (PinnedKeys, else did:key).
	request := map[string]any{
		"op":                 "verifyRobotChain",
		"authorityIdentity":  authorityIdentity,
		"recognized":         recognizedIssuer,
		"hardwareCredential": robotHardwareCredential,
		"robotPublicKey":     base64.StdEncoding.EncodeToString(opts.RobotPublicKey),
		"trustedRoot":        opts.TrustedRoot,
		"clockSkewSeconds":   skew,
		"requirePostQuantum": pqdefault.Resolve(opts.RequirePostQuantum),
		"mldsaKeys":          signer.MLDSAKeysText(opts.MLDSAKeys),
	}
	if opts.RootCredential != nil {
		request["root"] = opts.RootCredential
	}
	if !opts.Now.IsZero() {
		request["now"] = opts.Now.UTC().Format("2006-01-02T15:04:05.999999999Z")
	}
	result, err := signer.WalkRootOfTrust(request, opts.PinnedKeys, nil)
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
