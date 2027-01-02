// Vouch Credential issuance using Verifiable Credentials with
// Data Integrity proofs (eddsa-jcs-2022).
//
// Issuance runs in the Rust core (vouch_core::issuance, through
// internal/core): the intent checks, the lifetime, a parent grant or grant
// chain (the links, the sub-grant digest and the window clamp) and the proof
// are the same code every SDK calls. A Signer whose key lives elsewhere
// (NewBackend) asks the core for the signing input and signs it itself.

package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
)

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

	// GrantKeys checks the signatures of the parent grants whose issuer is
	// not a did:key (a did:key grant is always checked). A grant that does not
	// verify is refused. One whose key is not at hand is signed under, and
	// OnUncheckedGrant is told.
	GrantKeys GrantKeys

	// OnUncheckedGrant is told, once the credential is signed, what could not
	// be checked about a parent grant. nil writes one log line for each grant.
	OnUncheckedGrant func(UncheckedGrant)

	// CredentialStatus is an optional W3C credentialStatus entry, typically
	// built via BuildStatusListEntry to reference a BitstringStatusListCredential
	// (Specification §11.2). When non-nil, it is attached to the credential
	// as the `credentialStatus` property.
	CredentialStatus map[string]any

	// PostQuantum says whether the credential carries the post-quantum
	// proofs too. nil, the default, means yes: the Ed25519 proof plus one
	// proof for each post-quantum key the signer holds (its ML-DSA key, and
	// its SLH-DSA key when it has one). Bool(false) signs with the Ed25519
	// key alone (post_quantum=False in Python). A signer with no ML-DSA key
	// refuses by default and says how to add one.
	PostQuantum *bool

	// PostQuantumSuites names the post-quantum proofs of the proof set: the
	// signer's ML-DSA suite (mldsa44-jcs-2024 or mldsa65-jcs-2024),
	// slhdsa128-jcs-2024, or one of each. nil means the ML-DSA proof, plus
	// the SLH-DSA proof when the signer holds an SLH-DSA key. The Ed25519
	// proof is always there. It needs PostQuantum left on.
	PostQuantumSuites []string
}

// Bool returns a pointer to b, for the options where nil means the default
// (SignOptions.PostQuantum, GuardPolicy.RequirePostQuantum).
func Bool(b bool) *bool { return &b }

// Sign issues a Verifiable Credential with Data Integrity proofs
// (Specification §5, §7.1, §13.2): by default a proof set, the eddsa-jcs-2022
// proof plus one post-quantum proof for each post-quantum key the signer
// holds. With PostQuantum: Bool(false), one eddsa-jcs-2022 proof. Returns the
// credential as a map suitable for JSON serialization.
func (s *Signer) Sign(opts SignOptions) (cred map[string]any, err error) {
	end := s.startSignSpan(opts)
	defer func() { end(cred, err) }()
	return s.sign(opts)
}

func (s *Signer) sign(opts SignOptions) (map[string]any, error) {
	if pqdefault.Resolve(opts.PostQuantum) {
		return s.signPostQuantum(opts)
	}
	if opts.PostQuantumSuites != nil {
		return nil, errors.New("vouch: PostQuantumSuites chooses post-quantum proofs; leave PostQuantum on with it")
	}
	request, err := s.issueRequest(opts)
	if err != nil {
		return nil, err
	}
	var cred map[string]any
	if s.signFunc != nil {
		cred, err = s.signWithBackend(request)
	} else {
		seed := s.ed25519Private.Seed()
		defer clear(seed)
		cred, err = issue(request, map[string][]byte{"ed25519Seed": seed})
	}
	if err != nil {
		return nil, err
	}
	sayUnchecked(request, opts.OnUncheckedGrant)
	return cred, nil
}

// CheckSignOptions runs every check Sign runs on opts (the intent, the
// delegatee, the parent grant or chain and the lifetime) without signing,
// and returns the error Sign would give. A host that asks a person before
// signing calls it first, so nobody is asked about a request that cannot be
// signed. Sign can still refuse later, for example when a parent grant
// expires while the person decides.
func (s *Signer) CheckSignOptions(opts SignOptions) error {
	request, err := s.issueRequest(opts)
	if err != nil {
		return err
	}
	request["prepare"] = true
	if _, err := core.IssueCredential(request, nil); err != nil {
		return coreError(err)
	}
	return nil
}

// signWithBackend asks the core for the credential and the signing input,
// signs the input with the backend, and attaches the proof.
func (s *Signer) signWithBackend(request map[string]any) (map[string]any, error) {
	request["prepare"] = true
	answer, err := core.IssueCredential(request, nil)
	if err != nil {
		return nil, coreError(err)
	}
	var prepared struct {
		Credential   map[string]any `json:"credential"`
		Proof        map[string]any `json:"proof"`
		SigningInput []byte         `json:"signingInput"`
	}
	if err := json.Unmarshal(answer, &prepared); err != nil {
		return nil, err
	}
	signature := s.signFunc(prepared.SigningInput)
	// A backend that failed (a cloud key service that could not be reached,
	// say) hands back no signature. Never emit a proof without one.
	if len(signature) != ed25519.SignatureSize {
		return nil, errors.New("build proof: the signing backend returned no valid signature")
	}
	prepared.Proof["proofValue"] = "z" + b58Encode(signature)
	prepared.Credential["proof"] = prepared.Proof
	return prepared.Credential, nil
}

// SignJSON is Sign returning the JSON encoding.
func (s *Signer) SignJSON(opts SignOptions) ([]byte, error) {
	cred, err := s.Sign(opts)
	if err != nil {
		return nil, err
	}
	return json.Marshal(cred)
}

// VerificationMethodID returns the Ed25519 verification method this signer
// names in its proofs: did:key:<mb>#<mb> for a did:key, the DID's #key-1 for
// any other DID.
func (s *Signer) VerificationMethodID() string {
	return SignerVerificationMethod(s.did)
}

// PublicKeyMultikey returns the signer's Ed25519 public key as a Multikey.
func (s *Signer) PublicKeyMultikey() (string, error) {
	return EncodeEd25519Public(s.ed25519Public)
}

// PublicKeyMLDSAMultikey returns the signer's ML-DSA public key as a
// Multikey ("u", base64url, with its level's multicodec header).
func (s *Signer) PublicKeyMLDSAMultikey() (string, error) {
	raw := mldsaPublicBytes(s.mldsaPublic)
	if raw == nil {
		return "", errors.New("vouch: this signer has no ML-DSA key")
	}
	return EncodeMLDSAPublic(raw)
}

// HoldsPrivateKey reports whether the Ed25519 private key is in this process
// (false for a backend Signer).
func (s *Signer) HoldsPrivateKey() bool {
	return s.signFunc == nil
}

// PublicKeyEd25519 returns the signer's Ed25519 public key.
func (s *Signer) PublicKeyEd25519() ed25519.PublicKey {
	return s.ed25519Public
}

// PublicKeyMLDSA returns the signer's ML-DSA public key, of its level (nil
// when it holds none, as a backend Signer does).
func (s *Signer) PublicKeyMLDSA() sign.PublicKey {
	return s.mldsaPublic
}

// MLDSALevel is the level of the signer's ML-DSA key: "ML-DSA-44",
// "ML-DSA-65" or "ML-DSA-87", or "" when it holds none.
func (s *Signer) MLDSALevel() string { return mldsaLevel(s.mldsaPublic) }

// DID returns the signer's DID.
func (s *Signer) DID() string {
	return s.did
}

// noMLDSA is the refusal of a signer that holds no ML-DSA key: an identity
// saved or opened without one. The core's words, then this language's way
// out.
func (s *Signer) noMLDSA() error {
	return fmt.Errorf("%s holds no post-quantum key, so it cannot sign with one. Add one with "+
		"`vouch init --did %s --add-post-quantum-key`, which keeps your key, and load it again, "+
		"or sign with PostQuantum: signer.Bool(false)",
		shown.DID(s.did), shown.DID(s.did))
}

// AttachProof signs an already-built credential with an eddsa-jcs-2022 proof.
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

// MLDSAVerificationMethodID returns the ML-DSA verification method that
// pairs with VerificationMethodID (the DID's #key-2).
func (s *Signer) MLDSAVerificationMethodID() string {
	_, mldsaVM := HybridVerificationMethodPair(s.VerificationMethodID())
	return mldsaVM
}

// AttachHybridProof signs an already-built credential with two signatures,
// each a separate proof: Ed25519 (eddsa-jcs-2022) and ML-DSA (the suite of
// the key's level). It makes those two whatever keys the signer holds,
// never SLH-DSA; use AttachProofSet for a proof set that can carry the
// SLH-DSA signature too.
func (s *Signer) AttachHybridProof(credential map[string]any) (map[string]any, error) {
	if s.signFunc != nil {
		return nil, errors.New("vouch: AttachHybridProof needs the raw keys and is not available for a backend Signer")
	}
	if isNilValue(s.mldsaPrivate) {
		return nil, s.noMLDSA()
	}
	proof, err := BuildDualProof(credential, BuildProofSetOptions{
		Ed25519PrivateKey:         s.ed25519Private,
		MLDSAPrivateKey:           s.mldsaPrivate,
		Ed25519VerificationMethod: s.VerificationMethodID(),
		MLDSAVerificationMethod:   s.MLDSAVerificationMethodID(),
	})
	if err != nil {
		return nil, fmt.Errorf("attach hybrid proof: %w", err)
	}
	credential["proof"] = proof
	return credential, nil
}

// HasSLHDSA128Key reports whether this signer holds an SLH-DSA-SHA2-128s key.
func (s *Signer) HasSLHDSA128Key() bool { return s.slhdsa128Secret != nil }

// PublicKeySLHDSA128 returns the signer's SLH-DSA-SHA2-128s public key (32
// bytes), or nil when it holds none.
func (s *Signer) PublicKeySLHDSA128() []byte {
	if s.slhdsa128Public == nil {
		return nil
	}
	return append([]byte{}, s.slhdsa128Public...)
}

// PublicKeySLHDSA128Multikey returns the SLH-DSA-SHA2-128s public key as a
// Multikey string ("u", base64url).
func (s *Signer) PublicKeySLHDSA128Multikey() (string, error) {
	if s.slhdsa128Public == nil {
		return "", errors.New("vouch: this signer holds no SLH-DSA-SHA2-128s key")
	}
	return EncodeSLHDSA128Public(s.slhdsa128Public)
}

// SLHDSA128VerificationMethodID returns the verification method ID of this
// signer's SLH-DSA key, the #key-3 slot alongside the Ed25519 #key-1 entry.
func (s *Signer) SLHDSA128VerificationMethodID() string {
	return SLHDSA128VerificationMethodFor(s.VerificationMethodID())
}

// postQuantumSuites is the post-quantum proofs a proof set gets: the ones
// named, else the ML-DSA proof of the key held plus SLH-DSA when this signer
// holds that key. Every one needs its key: none is made up on the spot.
func (s *Signer) postQuantumSuites(named []string) (ml, slh bool, err error) {
	held := MLDSACryptosuite(s.MLDSALevel())
	if named == nil {
		if held == "" {
			return false, false, s.noMLDSA()
		}
		return true, s.HasSLHDSA128Key(), nil
	}
	bad := errors.New("vouch: PostQuantumSuites names the post-quantum proofs: one ML-DSA suite " +
		"(mldsa44-jcs-2024, mldsa65-jcs-2024), slhdsa128-jcs-2024, or one of each")
	if len(named) == 0 {
		return false, false, bad
	}
	mlNamed := ""
	for _, suite := range named {
		switch {
		case isMLDSASuite(suite) && mlNamed == "":
			mlNamed = suite
		case suite == CryptosuiteSLHDSA128Jcs2024 && !slh:
			slh = true
		default:
			return false, false, bad
		}
	}
	if mlNamed == CryptosuiteMLDSA87Jcs2024 {
		return false, false, errors.New(ReasonSuiteNotDefined)
	}
	if slh && !s.HasSLHDSA128Key() {
		return false, false, errors.New("vouch: this signer holds no SLH-DSA-SHA2-128s key")
	}
	if mlNamed != "" {
		if held == "" {
			return false, false, s.noMLDSA()
		}
		if mlNamed != held {
			return false, false, fmt.Errorf("%s holds an ML-DSA key for %s, so it cannot sign with %s",
				shown.DID(s.did), held, mlNamed)
		}
	}
	return mlNamed != "", slh, nil
}

// AttachProofSet signs an already-built credential with a proof set: the
// eddsa-jcs-2022 proof and the post-quantum proofs named in suites (the
// signer's ML-DSA suite, slhdsa128-jcs-2024 or both). With no suites it is
// the ML-DSA proof, plus the SLH-DSA proof when this signer holds that key.
func (s *Signer) AttachProofSet(credential map[string]any, suites ...string) (map[string]any, error) {
	if s.signFunc != nil {
		return nil, errors.New("vouch: AttachProofSet needs the raw keys and is not available for a backend Signer")
	}
	var named []string
	if len(suites) > 0 {
		named = suites
	}
	ml, slh, err := s.postQuantumSuites(named)
	if err != nil {
		return nil, err
	}
	opts := BuildProofSetOptions{
		Ed25519PrivateKey:           s.ed25519Private,
		Ed25519VerificationMethod:   s.VerificationMethodID(),
		MLDSAVerificationMethod:     s.MLDSAVerificationMethodID(),
		SLHDSA128VerificationMethod: s.SLHDSA128VerificationMethodID(),
	}
	if ml {
		opts.MLDSAPrivateKey = s.mldsaPrivate
	}
	if slh {
		opts.SLHDSA128SecretKey = s.slhdsa128Secret
	}
	proof, err := BuildProofSet(credential, opts)
	if err != nil {
		return nil, fmt.Errorf("attach proof set: %w", err)
	}
	credential["proof"] = proof
	return credential, nil
}

// SignPostQuantum signs an intent with post-quantum signatures too, as Sign
// does by default. Every Vouch Protocol SDK uses this name (signPostQuantum,
// sign_post_quantum). opts.PostQuantum is not read: this call always signs
// the proof set.
//
// The credential carries a proof set: separate proofs over the same document
// (Specification §13.2). Which signatures it makes:
//
//   - Ed25519 (eddsa-jcs-2022), always.
//   - With opts.PostQuantumSuites nil: the ML-DSA proof of the key's level
//     (mldsa44-jcs-2024 or mldsa65-jcs-2024), and SLH-DSA
//     (slhdsa128-jcs-2024) too when the signer holds an SLH-DSA key.
//   - With opts.PostQuantumSuites set: the ones it names, the ML-DSA suite,
//     SLH-DSA or both.
//
// So by default a signer with an SLH-DSA key makes three signatures, and one
// without it makes two (Ed25519 and ML-DSA). An empty list, a name given
// twice, an ML-DSA suite of another level than the key, mldsa87-jcs-2024
// (ReasonSuiteNotDefined), or SLH-DSA named without that key is refused.
func (s *Signer) SignPostQuantum(opts SignOptions) (cred map[string]any, err error) {
	end := s.startSignSpan(opts)
	defer func() { end(cred, err) }()
	return s.signPostQuantum(opts)
}

func (s *Signer) signPostQuantum(opts SignOptions) (map[string]any, error) {
	if s.signFunc != nil {
		return nil, fmt.Errorf("the key of %s is held elsewhere, so this signer signs with the Ed25519 key "+
			"alone: sign with PostQuantum: signer.Bool(false)", shown.DID(s.did))
	}
	ml, slh, err := s.postQuantumSuites(opts.PostQuantumSuites)
	if err != nil {
		return nil, err
	}
	request, err := s.issueRequest(opts)
	if err != nil {
		return nil, err
	}
	seed := s.ed25519Private.Seed()
	defer clear(seed)
	secrets := map[string][]byte{"ed25519Seed": seed}
	if ml {
		secret, err := s.mldsaPrivate.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("marshal ML-DSA private: %w", err)
		}
		defer clear(secret)
		public, err := s.mldsaPublic.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("marshal ML-DSA public: %w", err)
		}
		secrets["mldsaSecretKey"] = secret
		secrets["mldsaPublicKey"] = public
	}
	if slh {
		secrets["slhdsa128SecretKey"] = s.slhdsa128Secret
	}
	request["postQuantum"] = true
	cred, err := issue(request, secrets)
	if err != nil {
		return nil, err
	}
	sayUnchecked(request, opts.OnUncheckedGrant)
	return cred, nil
}

// issueRequest is the core's issuance request for opts (no keys).
func (s *Signer) issueRequest(opts SignOptions) (map[string]any, error) {
	if opts.ParentCredential != nil && opts.ParentChain != nil {
		return nil, errors.New("vouch: SignOptions sets both ParentCredential and ParentChain; set one of them")
	}
	validSeconds, err := lifetimeOrDefault(opts.ValidSeconds, s.defaultExpiry)
	if err != nil {
		return nil, err
	}
	now := timeNow().UTC()
	request := map[string]any{
		"issuer":       s.did,
		"intent":       mergeIntent(opts.Intent, opts.Action, opts.Target, opts.Resource),
		"now":          formatISO8601(now),
		"validSeconds": validSeconds,
	}
	if !opts.ValidFrom.IsZero() {
		request["validFrom"] = formatProtocolTime(opts.ValidFrom)
	}
	if opts.ReputationScore != nil {
		request["reputationScore"] = *opts.ReputationScore
	}
	if len(opts.DelegationChain) > 0 {
		request["delegationChain"] = opts.DelegationChain
	}
	switch {
	case opts.ParentChain != nil:
		request["parentCredential"] = opts.ParentChain
	case opts.ParentCredential != nil:
		request["parentCredential"] = opts.ParentCredential
	}
	if request["parentCredential"] != nil {
		opts.GrantKeys.addTo(request)
		if s.mldsaPublic != nil {
			// A grant that names another key for this signer is no use to it:
			// said here, before any server has to refuse the call.
			own, err := s.PublicKeyMLDSAMultikey()
			if err != nil {
				return nil, err
			}
			known, _ := request["mldsaKeys"].(map[string]any)
			if known == nil {
				known = map[string]any{}
				request["mldsaKeys"] = known
			}
			known[s.did] = own
		}
	}
	if opts.CredentialID != "" {
		request["credentialId"] = opts.CredentialID
	}
	if opts.CredentialStatus != nil {
		request["credentialStatus"] = opts.CredentialStatus
	}
	if err := requestPlainJSON(request); err != nil {
		return nil, err
	}
	return request, nil
}

// requestPlainJSON checks that a signing request has a JSON form, and
// blames the part that has none: the intent, the parent grant, or another
// field. A whole float outside the 64-bit range is refused with the core's
// message.
func requestPlainJSON(request map[string]any) error {
	if err := plainJSON(request["intent"]); err != nil {
		return notPlainJSONError("the intent", err)
	}
	if parent, has := request["parentCredential"]; has {
		if err := plainJSON(parent); err != nil {
			var wide *core.WholeNumberError
			if errors.As(err, &wide) {
				return err
			}
			return errors.New(parentNotPlainJSON)
		}
	}
	if err := plainJSON(request); err != nil {
		return notPlainJSONError("the request", err)
	}
	return nil
}

// notPlainJSONError names what has no JSON form and why.
func notPlainJSONError(what string, err error) error {
	// A whole number outside the 64-bit range: the core's own message, the
	// one signing gives for those digits.
	var wide *core.WholeNumberError
	if errors.As(err, &wide) {
		return err
	}
	var e *notPlainJSON
	if errors.As(err, &e) {
		switch e.kind {
		case "ValueError":
			return fmt.Errorf("vouch: %s is not plain JSON: NaN and Infinity are not permitted", what)
		case "UnicodeEncodeError":
			return fmt.Errorf("vouch: %s is not plain JSON: its text is not valid UTF-8", what)
		}
	}
	return fmt.Errorf("vouch: %s is not plain JSON: it holds a value with no JSON form", what)
}

// timeNow is the signer's clock (tests set it).
var timeNow = time.Now

const parentNotPlainJSON = "Delegation refused: the parent grant is not plain JSON, so it has no digest"

// issue runs the core's issuance with the signing keys.
func issue(request map[string]any, secrets map[string][]byte) (map[string]any, error) {
	answer, err := core.IssueCredential(request, secrets)
	if err != nil {
		return nil, coreError(err)
	}
	var cred map[string]any
	if err := json.Unmarshal(answer, &cred); err != nil {
		return nil, err
	}
	return cred, nil
}

// DelegationLinks builds the delegationChain links for a credential the
// delegatee agentDID signs with intent under parent (a grant, or a grant
// chain root first). It is the step Sign runs under a parent, for an agent
// that holds no key in this process (its key sits in a sidecar, a KMS or
// another program) and needs the links to hand to whatever signs for it.
//
// It applies the same checks as signing: the last grant must be signed and
// name agentDID as its delegatee, the grants must follow on from and be bound
// to each other, and intent must stay inside the chain on every dimension
// (resource, action, target and the rest of the non-expansion rule), and the
// signature of every grant must verify, for each issuer whose key is at hand
// (see DelegationLinksWith). A refusal carries the same reason Sign gives.
//
// For a sub-grant (an intent that names a delegatee) Sign attaches no links;
// it names the parent grant by digest instead (see GrantChain).
func DelegationLinks(parent any, intent map[string]any, agentDID string) ([]map[string]any, error) {
	return DelegationLinksWith(parent, intent, agentDID, GrantKeys{})
}

// DelegationLinksWith is DelegationLinks, with the keys or DID documents of
// grant issuers that are not a did:key.
func DelegationLinksWith(parent any, intent map[string]any, agentDID string, known GrantKeys) ([]map[string]any, error) {
	if m, isMap := parent.(map[string]any); isMap && m == nil {
		parent = nil
	}
	if _, err := ParentGrants(parent); err != nil {
		return nil, err
	}
	if intent == nil {
		return nil, errors.New("the intent must be an object")
	}
	request := map[string]any{
		"parentCredential": parent,
		"intent":           intent,
		"signerDid":        agentDID,
		"now":              formatISO8601(timeNow().UTC()),
	}
	known.addTo(request)
	if err := requestPlainJSON(request); err != nil {
		return nil, err
	}
	answer, err := core.DelegationLinks(request)
	if err != nil {
		return nil, coreError(err)
	}
	var links []map[string]any
	if err := json.Unmarshal(answer, &links); err != nil {
		return nil, err
	}
	return links, nil
}

// mergeIntent returns a copy of intent with the named fields set.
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
