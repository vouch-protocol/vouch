// Vouch Credential issuance using Verifiable Credentials with
// Data Integrity proofs (eddsa-jcs-2022).
//
// This file extends Signer with a credential-issuance path that coexists
// with the legacy composite-JWS path in signer.go. Both paths share the
// same Ed25519 signing key. Existing callers using Signer.Sign() continue
// to work unchanged. New callers should prefer Sign().

package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"

	"github.com/vouch-protocol/vouch/go-sidecar/attenuation"
)

// v1.7 removes the fixed delegation depth limit (was 5).

// SignOptions configures Signer.Sign.
type SignOptions struct {
	// Intent is the action being authorized. Must contain action, target,
	// resource (Specification §5.4.1). The intent can also be supplied via the
	// Action/Target/Resource fields below; when both are set, the named fields
	// override the matching keys in Intent.
	Intent map[string]any

	// Action, Target, Resource are a convenience alternative to building the
	// Intent map by hand. Any that are non-empty are folded into Intent.
	Action   string
	Target   string
	Resource string

	// ValidSeconds overrides the default validity window (Signer.defaultExpiry).
	ValidSeconds int

	// ReputationScore optionally records the agent's self-reported score
	// in [0, 100]. Use a pointer so the caller can omit it cleanly.
	ReputationScore *int

	// ValidFrom overrides the issued-at moment (default: now).
	ValidFrom time.Time

	// CredentialID overrides the auto-generated UUID URN.
	CredentialID string

	// DelegationChain is a pre-built chain to attach as-is (advanced).
	DelegationChain []map[string]any

	// ParentCredential, if non-nil, is the single grant this credential is
	// signed under, naming this signer as its delegatee: a root grant, or an
	// older grant that embeds the chain above it. A grant that names its own
	// parent grant (parentGrantDigest) is refused here: pass its whole grant
	// chain as ParentChain. Set ParentCredential or ParentChain, never both.
	ParentCredential map[string]any

	// ParentChain, if non-nil, is the grant chain this credential is signed
	// under: a list of grants, root first, whose last grant names this signer
	// as its delegatee (as GrantChain returns it). Each grant must be bound to
	// the grant before it, and the new intent must stay inside the effective
	// capability of the whole chain (§9.3-9.5).
	//
	// Under a parent (ParentCredential or ParentChain), a new grant (an intent
	// that names a delegatee) is a bare sub-grant: it carries no
	// delegationChain, only credentialSubject.parentGrantDigest, the digest of
	// the last grant; hand its delegatee GrantChain(parentChain, subGrant).
	// Anything else gets one delegation link per grant. Either way the window
	// is clamped to the last grant's.
	ParentChain []map[string]any

	// CredentialStatus is an optional W3C credentialStatus entry, typically
	// built via BuildStatusListEntry to reference a BitstringStatusListCredential
	// (Specification §11.2). When non-nil, it is attached to the credential
	// as the `credentialStatus` property.
	CredentialStatus map[string]any
}

// Sign issues a Verifiable Credential with a Data Integrity
// proof using the eddsa-jcs-2022 cryptosuite (Specification §5, §7.1).
// Returns the credential as a map suitable for JSON serialization.
// parentProofBindingValue returns the proof value a delegation link binds to
// its parent. When the parent carries a proof set (a proof array), it binds to
// the classical eddsa-jcs-2022 member, whose value is deterministic, falling
// back to the first proof. For a single proof object it uses that proof's value.
func parentProofBindingValue(parentCredential map[string]any) string {
	switch proof := parentCredential["proof"].(type) {
	case map[string]any:
		v, _ := proof["proofValue"].(string)
		return v
	case []any:
		var first string
		for _, entry := range proof {
			pm, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			pv, _ := pm["proofValue"].(string)
			if first == "" {
				first = pv
			}
			if cs, _ := pm["cryptosuite"].(string); cs == CryptosuiteEddsaJcs2022 {
				return pv
			}
		}
		return first
	default:
		return ""
	}
}

func (s *Signer) Sign(opts SignOptions) (map[string]any, error) {
	cred, err := s.unsignedCredential(opts)
	if err != nil {
		return nil, err
	}

	proofOpts := BuildProofOptions{VerificationMethod: s.VerificationMethodID()}
	if s.signFunc != nil {
		proofOpts.Sign = s.signFunc
	} else {
		proofOpts.PrivateKey = s.ed25519Private
	}
	proof, err := BuildDataIntegrityProof(cred, proofOpts)
	if err != nil {
		return nil, fmt.Errorf("build proof: %w", err)
	}

	cred["proof"] = proofToMap(proof)
	return cred, nil
}

// SignJSON returns the credential as a JSON-serialized byte slice
// suitable for transmission over HTTP.
func (s *Signer) SignJSON(opts SignOptions) ([]byte, error) {
	cred, err := s.Sign(opts)
	if err != nil {
		return nil, err
	}
	return json.Marshal(cred)
}

// VerificationMethodID returns the canonical verification method identifier
// for this signer (Specification §5.5).
func (s *Signer) VerificationMethodID() string {
	return s.did + "#key-1"
}

// PublicKeyMultikey returns the Ed25519 public key in Multikey format
// (z-prefixed base58btc with the Ed25519 multicodec prefix). Used in
// modern DID Documents per Specification §4.3.
func (s *Signer) PublicKeyMultikey() (string, error) {
	return EncodeEd25519Public(s.ed25519Public)
}

// PublicKeyMLDSA44Multikey returns the ML-DSA-44 public key in Multikey
// format. Used in DID Documents alongside the Ed25519 entry when the
// hybrid post-quantum profile is active (Specification §13.2).
func (s *Signer) PublicKeyMLDSA44Multikey() (string, error) {
	if s.mldsa44Public == nil {
		return "", errors.New("vouch: this signer has no ML-DSA-44 key")
	}
	pubBytes, err := s.mldsa44Public.MarshalBinary()
	if err != nil {
		return "", fmt.Errorf("marshal ML-DSA-44 public: %w", err)
	}
	return EncodeMLDSA44Public(pubBytes)
}

// HoldsPrivateKey reports whether the Ed25519 private key is in this process.
// It is false for a backend Signer (NewBackend), whose key lives elsewhere.
func (s *Signer) HoldsPrivateKey() bool {
	return s.signFunc == nil
}

// PublicKeyEd25519 returns the raw Ed25519 public key bytes (32 bytes).
func (s *Signer) PublicKeyEd25519() ed25519.PublicKey {
	return s.ed25519Public
}

// PublicKeyMLDSA44 returns the ML-DSA-44 public key for hybrid verification.
func (s *Signer) PublicKeyMLDSA44() *mldsa44.PublicKey {
	return s.mldsa44Public
}

// DID returns the DID of this signer.
func (s *Signer) DID() string {
	return s.did
}

// AttachProof attaches an eddsa-jcs-2022 Data Integrity proof to a pre-built
// credential map, for custom credential types (for example robotics
// credentials) the caller assembles directly rather than from an intent.
// Mirrors the signing step of Sign; returns the credential with its
// "proof" set.
func (s *Signer) AttachProof(credential map[string]any) (map[string]any, error) {
	proof, err := BuildDataIntegrityProof(credential, BuildProofOptions{
		PrivateKey:         s.ed25519Private,
		VerificationMethod: s.VerificationMethodID(),
	})
	if err != nil {
		return nil, fmt.Errorf("attach proof: %w", err)
	}
	credential["proof"] = proofToMap(proof)
	return credential, nil
}

// MLDSA44VerificationMethodID returns the verification method identifier for
// this signer's ML-DSA-44 key, the #key-2 slot parallel to the Ed25519 #key-1
// entry on the same DID.
func (s *Signer) MLDSA44VerificationMethodID() string {
	_, mldsaVM := HybridVerificationMethodPair(s.VerificationMethodID())
	return mldsaVM
}

// AttachHybridProof attaches a post-quantum proof set (an eddsa-jcs-2022 proof
// alongside an mldsa44-jcs-2024 proof) to a pre-built credential map, for
// custom credential types (for example robotics credentials) the caller
// assembles directly rather than from an intent. Mirrors AttachProof; both keys
// live in this process, so it is not available for a backend Signer. Returns
// the credential with its "proof" set to the two-proof array.
func (s *Signer) AttachHybridProof(credential map[string]any) (map[string]any, error) {
	if s.signFunc != nil {
		return nil, errors.New("vouch: AttachHybridProof needs the raw keys and is not available for a backend Signer")
	}
	proof, err := BuildDualProof(credential, BuildDualProofOptions{
		Ed25519PrivateKey:         s.ed25519Private,
		MLDSA44PrivateKey:         s.mldsa44Private,
		Ed25519VerificationMethod: s.VerificationMethodID(),
		MLDSA44VerificationMethod: s.MLDSA44VerificationMethodID(),
	})
	if err != nil {
		return nil, fmt.Errorf("attach hybrid proof: %w", err)
	}
	credential["proof"] = proof
	return credential, nil
}

// SignHybrid issues a Vouch Credential under the post-quantum profile. The
// credential carries a `proof` ARRAY of two independent Data Integrity proofs,
// an eddsa-jcs-2022 proof and an mldsa44-jcs-2024 proof, over the same
// unsecured document. Verification REQUIRES both signatures to validate.
//
// Note: this profile produces credentials roughly 2.5 KB larger than the
// eddsa-jcs-2022 default. Implementations using this profile SHOULD
// transmit credentials in the HTTP request body (§5.6).
func (s *Signer) SignHybrid(opts SignOptions) (map[string]any, error) {
	if s.signFunc != nil {
		// The hybrid profile needs both an Ed25519 and an ML-DSA-44 signature.
		// A backend Signer only exposes the Ed25519 callback, so this path is
		// not available there.
		return nil, errors.New("vouch: SignHybrid is not supported for a backend Signer")
	}
	cred, err := s.unsignedCredential(opts)
	if err != nil {
		return nil, err
	}

	proof, err := BuildDualProof(cred, BuildDualProofOptions{
		Ed25519PrivateKey:         s.ed25519Private,
		MLDSA44PrivateKey:         s.mldsa44Private,
		Ed25519VerificationMethod: s.VerificationMethodID(),
		MLDSA44VerificationMethod: s.MLDSA44VerificationMethodID(),
	})
	if err != nil {
		return nil, fmt.Errorf("build hybrid proof: %w", err)
	}

	cred["proof"] = proof
	return cred, nil
}

// unsignedCredential builds the credential Sign and SignHybrid sign: the
// merged intent, the validity window, and, under a parent, the delegation
// links or the parent grant digest (delegationFromParent).
func (s *Signer) unsignedCredential(opts SignOptions) (map[string]any, error) {
	opts.Intent = mergeIntent(opts.Intent, opts.Action, opts.Target, opts.Resource)
	if opts.ParentCredential != nil && opts.ParentChain != nil {
		return nil, errors.New("vouch: SignOptions sets both ParentCredential and ParentChain; set one of them")
	}

	chain := opts.DelegationChain
	parentDigest := ""
	validSeconds, err := lifetimeOrDefault(opts.ValidSeconds, s.defaultExpiry)
	if err != nil {
		return nil, err
	}
	validFrom := opts.ValidFrom
	if opts.ParentCredential != nil || opts.ParentChain != nil {
		var grants []map[string]any
		var err error
		if opts.ParentChain != nil {
			grants, err = parentGrantsOfChain(opts.ParentChain)
		} else {
			grants, err = parentGrantsOfGrant(opts.ParentCredential)
		}
		if err != nil {
			return nil, err
		}
		chain, parentDigest, validFrom, validSeconds, err = s.delegationFromParent(grants, opts.Intent, validFrom, validSeconds)
		if err != nil {
			return nil, err
		}
	}

	return BuildVouchCredential(BuildVouchCredentialOptions{
		IssuerDID:         s.did,
		Intent:            opts.Intent,
		ValidSeconds:      validSeconds,
		ReputationScore:   opts.ReputationScore,
		DelegationChain:   chain,
		CredentialID:      opts.CredentialID,
		ValidFrom:         validFrom,
		CredentialStatus:  opts.CredentialStatus,
		ParentGrantDigest: parentDigest,
	})
}

// delegationFromParent returns what signing under grants (root first) adds
// to a new credential: the delegation links, the parent grant digest, and the
// clamped validFrom and validSeconds.
//
// A new grant (its intent names a delegatee) is a bare sub-grant: no links,
// and the digest of its direct parent grant. Anything else gets one link per
// grant of the chain and no digest. Either way the window is clamped to the
// direct parent grant, which sits inside every grant above it (the chain
// check refuses a grant that outlives, or starts before, a grant above it).
//
// A parent grant with no JCS form (a NaN or infinite number, text that is not
// UTF-8, or a type JSON cannot carry) has no digest, so a sub-grant cannot
// name it: the error is parentNotPlainJSON, which does not wrap
// ErrGrantDigest.
func (s *Signer) delegationFromParent(
	grants []map[string]any,
	intent map[string]any,
	validFrom time.Time,
	validSeconds int,
) ([]map[string]any, string, time.Time, int, error) {
	links, digest, from, seconds, err := s.delegationFromGrants(grants, intent, validFrom, validSeconds)
	if errors.Is(err, ErrGrantDigest) {
		err = errors.New(parentNotPlainJSON)
	}
	return links, digest, from, seconds, err
}

// parentNotPlainJSON is the refusal when a signer is handed a parent grant
// that has no JCS form.
const parentNotPlainJSON = "Delegation refused: the parent grant is not plain JSON, so it has no digest"

// delegationFromGrants is delegationFromParent before a digest error is
// named for the signer.
func (s *Signer) delegationFromGrants(
	grants []map[string]any,
	intent map[string]any,
	validFrom time.Time,
	validSeconds int,
) ([]map[string]any, string, time.Time, int, error) {
	links, err := s.extendDelegationChain(grants, intent)
	if err != nil {
		return nil, "", validFrom, validSeconds, err
	}
	direct, _ := links[len(links)-1]["parentCredential"].(map[string]any)
	// A child never outlives, or starts before, the grant it acts under (the
	// time dimension of the non-expansion rule).
	validFrom, validSeconds, err = clampToParentWindow(direct, validFrom, validSeconds)
	if err != nil {
		return nil, "", validFrom, validSeconds, err
	}
	if isGrantIntent(intent) {
		digest, err := GrantDigest(direct)
		if err != nil {
			return nil, "", validFrom, validSeconds, err
		}
		return nil, digest, validFrom, validSeconds, nil
	}
	return links, "", validFrom, validSeconds, nil
}

// extendDelegationChain checks grants (root first, the last naming this
// signer as its delegatee) and builds the delegation links for currentIntent
// signed under them (Specification §9.2), enforcing the v1.7 non-expansion
// rule (§9.3-9.5): the new step must not broaden the chain on any dimension.
// There is no fixed depth limit; verifiers bound chain cost with their own
// budgets.
//
// It refuses a parent that is unsigned, names no delegatee or a different
// one (a delegatee that is not a string is a different one), a chain whose
// grants do not follow on from each other, are not bound to each other, are
// not issued by a DID string, or widen on any dimension (time included) from
// one grant to the next, a nested grant that embeds a link naming another
// issuer or subject than its grant, and a child that would broaden the chain
// on any dimension (checkGrantChain).
func (s *Signer) extendDelegationChain(
	grants []map[string]any,
	currentIntent map[string]any,
) ([]map[string]any, error) {
	parentCredential := grants[len(grants)-1]
	parentIntent, err := intentOf(parentCredential)
	if err != nil {
		return nil, err
	}

	// Resource first, so the long-standing error message is unchanged.
	parentResource, _ := parentIntent["resource"].(string)
	childResource, _ := currentIntent["resource"].(string)
	if parentResource != "" && childResource != "" {
		if !isSubResource(childResource, parentResource) {
			return nil, fmt.Errorf(
				"delegation violates resource-narrowing rule: child resource %q is not a sub-resource of parent %q",
				childResource, parentResource,
			)
		}
	}

	// Any issuer value at all counts here, as in the Python reference; the
	// chain check then refuses one that is not a DID string.
	if !pyTruthy(parentCredential["issuer"]) {
		return nil, fmt.Errorf("delegation refused: the parent grant is not a signed credential")
	}
	switch parentCredential["proof"].(type) {
	case map[string]any, []any, []map[string]any:
	default:
		return nil, fmt.Errorf("delegation refused: the parent grant is not a signed credential")
	}
	// A delegatee that is present but not a string (a number, a list) names
	// someone other than this signer, as in the Python reference.
	delegatee := parentIntent["delegatee"]
	if !pyTruthy(delegatee) {
		return nil, fmt.Errorf(
			"delegation refused: the parent grant names no delegatee; issue it with the delegatee's DID",
		)
	}
	if named, isString := delegatee.(string); !isString || named != s.did {
		return nil, fmt.Errorf(
			"Delegation refused: the parent grant names delegatee %s, not this signer %s",
			pyRepr(delegatee), pyRepr(s.did),
		)
	}
	// The chain from its link fields: every grant signed by a DID, each
	// delegatee the next grant's issuer, every grant bound to the one before
	// it and no broader than it. The links are deep copies.
	links, err := checkGrantChain(grants, currentIntent)
	if err != nil {
		return nil, err
	}

	childView := attenuation.CapabilityView(
		map[string]any{"credentialSubject": map[string]any{"intent": currentIntent}}, false,
	)
	effective, err := chainCapability(grants, false)
	if err != nil {
		return nil, err
	}
	if dim := attenuation.NonExpansion(effective, childView); dim != "" {
		return nil, fmt.Errorf(
			"delegation violates the non-expansion rule: the child is broader than the parent grant on %q", dim,
		)
	}
	return links, nil
}

// clampToParentWindow fits a child credential's window inside its parent
// grant's window: the child starts no earlier and ends no later than the grant.
func clampToParentWindow(parent map[string]any, validFrom time.Time, validSeconds int) (time.Time, int, error) {
	pf, fErr := parseISO8601(asString(parent["validFrom"]))
	pu, uErr := parseISO8601(asString(parent["validUntil"]))
	if fErr != nil || uErr != nil {
		return validFrom, validSeconds, fmt.Errorf("delegation refused: the parent grant has no validity window")
	}
	start := validFrom
	if start.IsZero() {
		start = time.Now().UTC()
	}
	if start.Before(pf) {
		start = pf
	}
	remaining := int(pu.Sub(start).Seconds())
	if remaining <= 0 {
		return validFrom, validSeconds, fmt.Errorf("delegation refused: the parent grant has expired")
	}
	if validSeconds > remaining {
		validSeconds = remaining
	}
	return start, validSeconds, nil
}

func isSubResource(child, parent string) bool {
	if child == parent {
		return true
	}
	trimmed := strings.TrimRight(parent, "/")
	return strings.HasPrefix(child, trimmed+"/")
}

// mergeIntent folds the named action/target/resource into a copy of the intent
// map. Named values override matching keys; the caller's map is not mutated.
// Required-field validation is left to BuildVouchCredential.
func mergeIntent(intent map[string]any, action, target, resource string) map[string]any {
	merged := make(map[string]any, len(intent)+3)
	for k, v := range intent {
		merged[k] = v
	}
	if action != "" {
		merged["action"] = action
	}
	if target != "" {
		merged["target"] = target
	}
	if resource != "" {
		merged["resource"] = resource
	}
	return merged
}
