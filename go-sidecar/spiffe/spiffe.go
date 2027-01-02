// Package spiffe ties SPIFFE workload identity to Vouch Protocol agent DIDs.
//
// A workload that SPIRE (or a service mesh) gives an X.509-SVID or JWT-SVID
// through the SPIFFE Workload API can bind that identity to its agent DID:
//
//  1. The agent signs a binding credential (VouchSpiffeBinding) with its own
//     keys, Ed25519 and ML-DSA (two proofs). It names the agent's DID and the
//     workload's SPIFFE ID. Anyone can verify it with the agent's public keys.
//  2. A guard given Bindings (signer.WithGuardPeerCheck) then accepts a
//     Vouch Protocol credential only when the caller's mTLS peer SPIFFE ID is
//     the one a valid binding names for the credential's verified issuer.
//
// The binding format and every reason code are word for word those of the
// Python reference (vouch/identity/spiffe.py), so a binding made in one
// language verifies in the other. SVIDs are read with go-spiffe; an X.509
// chain is checked by the Vouch Protocol core.
package spiffe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/sign"
	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/paths"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/proofrule"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/readfile"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// BindingType is the credential type of a binding.
const BindingType = "VouchSpiffeBinding"

const (
	vcContextV2    = "https://www.w3.org/ns/credentials/v2"
	vouchContextV1 = "https://vouch-protocol.com/contexts/v1"

	// DefaultBindingLifetime is a binding's lifetime when none is given.
	DefaultBindingLifetime = 24 * time.Hour
	// MaxBindingLifetime is the longest binding made or accepted by default.
	MaxBindingLifetime = 30 * 24 * time.Hour
)

// Reason codes, the same words as the Python reference.
const (
	ReasonSpiffeIDMalformed  = "spiffe_id_malformed"
	ReasonSVIDMalformed      = "svid_malformed"
	ReasonSVIDExpired        = "svid_expired"
	ReasonSVIDNotYetValid    = "svid_not_yet_valid"
	ReasonSVIDUntrusted      = "svid_untrusted"
	ReasonSVIDUnavailable    = "svid_unavailable"
	ReasonTrustDomain        = "trust_domain_not_accepted"
	ReasonBindingMalformed   = "binding_malformed"
	ReasonBindingKey         = "binding_key_unresolved"
	ReasonBindingSignature   = "binding_signature_invalid"
	ReasonBindingExpired     = "binding_expired"
	ReasonBindingNotYetValid = "binding_not_yet_valid"
	ReasonBindingTooLong     = "binding_lifetime_too_long"
	ReasonBindingWrongAgent  = "binding_names_another_agent"
)

// The guard's details (under "untrusted issuer"), word for word Python's.
const (
	DetailNoPeer         = "no SPIFFE ID from the mTLS peer"
	DetailPeerMalformed  = "the mTLS peer SPIFFE ID is malformed"
	DetailTrustDomain    = "the mTLS peer trust domain is not accepted"
	DetailNoBinding      = "no SPIFFE binding for this issuer"
	DetailBindingInvalid = "the SPIFFE binding did not verify"
	DetailMismatch       = "the mTLS peer SPIFFE ID does not match the binding"
)

// Error is a refusal with a fixed reason code. Detail names the algorithm or
// key of a certificate that is not accepted, and is empty otherwise.
type Error struct {
	Reason string
	Detail string
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return e.Reason + ": " + e.Detail
	}
	return e.Reason
}

func refuse(reason string) error { return &Error{Reason: reason} }

// ReasonOf returns the reason code of an error from this package, or "".
func ReasonOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

// ---------------------------------------------------------------------------
// SPIFFE IDs and SVIDs
// ---------------------------------------------------------------------------

// maxIDBytes is the longest SPIFFE ID the SPIFFE standard asks a reader to
// take.
const maxIDBytes = 2048

// ParseWorkloadID parses a SPIFFE ID that names a workload (it has a path).
func ParseWorkloadID(text string) (spiffeid.ID, error) {
	id, err := spiffeid.FromString(text)
	if err != nil || id.Path() == "" || len(text) > maxIDBytes {
		return spiffeid.ID{}, refuse(ReasonSpiffeIDMalformed)
	}
	return id, nil
}

// SVIDFacts is what a checked SVID says.
type SVIDFacts struct {
	ID        spiffeid.ID
	Kind      string // "x509" or "jwt"
	NotBefore time.Time
	NotAfter  time.Time
}

// X509SVIDFacts checks an X.509-SVID chain (leaf first) at now: the leaf
// names one SPIFFE ID with a path, is no CA and is inside its window, and,
// with a bundle source, the chain leads to that trust domain's authorities
// through the intermediates it carries (in any order, each inside its
// window; the others are ignored). trustDomain, when not zero, is the only trust domain
// accepted.
//
// Certificates may use ECDSA P-256 or P-384 with SHA-256 or SHA-384, RSA of
// 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, or ML-DSA-44, -65 or
// -87. Anything else is refused, with the reason in Error.Detail. The chain is
// checked by the Vouch Protocol core, as in the other SDKs.
func X509SVIDFacts(chain []*x509.Certificate, bundles x509bundle.Source, trustDomain spiffeid.TrustDomain, now time.Time) (SVIDFacts, error) {
	if len(chain) == 0 || chain[0] == nil {
		return SVIDFacts{}, refuse(ReasonSVIDMalformed)
	}
	leaf := chain[0]
	// An X.509-SVID leaf names one SPIFFE ID, is no CA, and its key signs
	// (digitalSignature), as the SPIFFE X.509-SVID specification requires.
	if len(leaf.URIs) != 1 || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return SVIDFacts{}, refuse(ReasonSVIDMalformed)
	}
	id, err := x509svid.IDFromCert(leaf)
	if err != nil || id.Path() == "" || len(id.String()) > maxIDBytes {
		return SVIDFacts{}, refuse(ReasonSVIDMalformed)
	}
	// The leaf's own window. A certificate above it counts only when it is
	// on the path to the bundle, and is checked there; one the peer sent that
	// is not on the path is ignored.
	if now.Before(leaf.NotBefore) {
		return SVIDFacts{}, refuse(ReasonSVIDNotYetValid)
	}
	if now.After(leaf.NotAfter) {
		return SVIDFacts{}, refuse(ReasonSVIDExpired)
	}
	if err := leafKeyRefusal(leaf); err != nil {
		return SVIDFacts{}, err
	}
	if !trustDomain.IsZero() && id.TrustDomain() != trustDomain {
		return SVIDFacts{}, refuse(ReasonTrustDomain)
	}
	if bundles != nil {
		bundle, err := bundles.GetX509BundleForTrustDomain(id.TrustDomain())
		if err != nil {
			return SVIDFacts{}, refuse(ReasonTrustDomain)
		}
		if err := checkPath(chain, id.TrustDomain().Name(), bundle.X509Authorities(), now); err != nil {
			return SVIDFacts{}, err
		}
	}
	return SVIDFacts{ID: id, Kind: "x509", NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}, nil
}

// leafKeyRefusal refuses a leaf whose own key is not accepted.
func leafKeyRefusal(leaf *x509.Certificate) error {
	var reply struct {
		Key    *string `json:"key"`
		Detail string  `json:"detail"`
	}
	raw, err := core.GuardRules(map[string]any{"fn": "certificateUse", "certificate": leaf.Raw})
	if err != nil || json.Unmarshal(raw, &reply) != nil {
		return refuse(ReasonSVIDUntrusted)
	}
	if reply.Key != nil {
		return &Error{Reason: ReasonSVIDUntrusted, Detail: reply.Detail}
	}
	return nil
}

// checkPath asks the core whether chain (leaf first) leads to one of the
// trust domain's authorities. The core checks every signature itself.
func checkPath(chain []*x509.Certificate, domain string, authorities []*x509.Certificate, now time.Time) error {
	der := func(certs []*x509.Certificate) [][]byte {
		out := make([][]byte, 0, len(certs))
		for _, cert := range certs {
			if cert != nil {
				out = append(out, cert.Raw)
			}
		}
		return out
	}
	sent, roots := der(chain), der(authorities)
	if len(roots) == 0 {
		return refuse(ReasonSVIDUntrusted)
	}
	var reply struct {
		SpiffeID *string `json:"spiffeId"`
		Reason   string  `json:"reason"`
		Detail   string  `json:"detail"`
	}
	raw, err := core.GuardRules(map[string]any{
		"fn":      "peerId",
		"chain":   sent,
		"bundles": map[string]any{domain: roots},
		"nowMs":   now.UnixMilli(),
		"builtIn": true,
	})
	if err != nil || json.Unmarshal(raw, &reply) != nil {
		return refuse(ReasonSVIDUntrusted)
	}
	if reply.SpiffeID == nil {
		return &Error{Reason: reply.Reason, Detail: reply.Detail}
	}
	return nil
}

// PeerID returns the SPIFFE ID of an mTLS peer, from a connection whose TLS
// configuration already verified the peer against the SPIFFE bundle (for
// example go-spiffe's tlsconfig.MTLSServerConfig). With bundles it checks
// the presented chain here as well.
func PeerID(state tls.ConnectionState, bundles x509bundle.Source, now time.Time) (string, error) {
	if len(state.PeerCertificates) == 0 {
		return "", refuse(ReasonSVIDUnavailable)
	}
	facts, err := X509SVIDFacts(state.PeerCertificates, bundles, spiffeid.TrustDomain{}, now)
	if err != nil {
		return "", err
	}
	return facts.ID.String(), nil
}

// JWTSVIDFacts checks a JWT-SVID with go-spiffe against its trust domain's
// JWT bundle and audience.
func JWTSVIDFacts(token string, bundles jwtbundle.Source, audience []string, now time.Time) (SVIDFacts, error) {
	svid, err := jwtsvid.ParseAndValidate(token, bundles, audience)
	if err != nil {
		text := strings.ToLower(err.Error())
		switch {
		case strings.Contains(text, "expired"):
			return SVIDFacts{}, refuse(ReasonSVIDExpired)
		case strings.Contains(text, "no jwt bundle"), strings.Contains(text, "trust domain"):
			return SVIDFacts{}, refuse(ReasonTrustDomain)
		}
		return SVIDFacts{}, refuse(ReasonSVIDMalformed)
	}
	if now.After(svid.Expiry) {
		return SVIDFacts{}, refuse(ReasonSVIDExpired)
	}
	if svid.ID.Path() == "" || len(svid.ID.String()) > maxIDBytes {
		return SVIDFacts{}, refuse(ReasonSVIDMalformed)
	}
	return SVIDFacts{ID: svid.ID, Kind: "jwt", NotAfter: svid.Expiry}, nil
}

// FetchX509 fetches this workload's X.509-SVID from the SPIFFE Workload API
// at addr ("unix:///path"; empty means SPIFFE_ENDPOINT_SOCKET) and checks it
// against the bundle the same API returns.
func FetchX509(ctx context.Context, addr string, now time.Time) (SVIDFacts, error) {
	var opts []workloadapi.ClientOption
	if addr != "" {
		opts = append(opts, workloadapi.WithAddr(addr))
	}
	x509Context, err := workloadapi.FetchX509Context(ctx, opts...)
	if err != nil || x509Context == nil || len(x509Context.SVIDs) == 0 {
		return SVIDFacts{}, refuse(ReasonSVIDUnavailable)
	}
	svid := x509Context.DefaultSVID()
	return X509SVIDFacts(svid.Certificates, x509Context.Bundles, spiffeid.TrustDomain{}, now)
}

// FetchJWT fetches a JWT-SVID for audience from the Workload API and checks
// it against the JWT bundles the same API returns.
func FetchJWT(ctx context.Context, addr, audience string, now time.Time) (SVIDFacts, error) {
	var opts []workloadapi.ClientOption
	if addr != "" {
		opts = append(opts, workloadapi.WithAddr(addr))
	}
	client, err := workloadapi.New(ctx, opts...)
	if err != nil {
		return SVIDFacts{}, refuse(ReasonSVIDUnavailable)
	}
	defer client.Close()
	svid, err := client.FetchJWTSVID(ctx, jwtsvid.Params{Audience: audience})
	if err != nil {
		return SVIDFacts{}, refuse(ReasonSVIDUnavailable)
	}
	bundles, err := client.FetchJWTBundles(ctx)
	if err != nil {
		return SVIDFacts{}, refuse(ReasonSVIDUnavailable)
	}
	return JWTSVIDFacts(svid.Marshal(), bundles, []string{audience}, now)
}

// ---------------------------------------------------------------------------
// The binding credential
// ---------------------------------------------------------------------------

// IssueOptions sets how a binding is made.
type IssueOptions struct {
	// Lifetime is the binding's lifetime (default one day, at most 30 days).
	Lifetime time.Duration
	// Now is the issue time (default now).
	Now time.Time
	// ID is the credential id (default a fresh urn:uuid).
	ID string
	// Sign signs the 64-byte signing input instead of PrivateKey (a key
	// held elsewhere). It signs the Ed25519 proof alone, so it needs
	// PostQuantum: signer.Bool(false).
	Sign func([]byte) []byte
	// PostQuantum says whether the binding carries an ML-DSA proof beside
	// the Ed25519 one. Unset means yes.
	PostQuantum *bool
	// MLDSAPrivateKey is the agent's ML-DSA key, for the second proof. Its
	// method is the #key-2 one of the DID.
	MLDSAPrivateKey sign.PrivateKey
}

func protocolTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// IssueBinding signs a binding between did and the SPIFFE ID of facts. An
// SVID outside its window is refused. verificationMethod is the agent's
// Ed25519 key (for example signer.SignerVerificationMethod(did)). The binding
// carries two proofs, Ed25519 and ML-DSA (opts.MLDSAPrivateKey), or with
// opts.PostQuantum false the Ed25519 proof alone.
func IssueBinding(did, verificationMethod string, key ed25519.PrivateKey, facts SVIDFacts, opts IssueOptions) (map[string]any, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC().Truncate(time.Second)
	if !facts.NotBefore.IsZero() && now.Before(facts.NotBefore) {
		return nil, refuse(ReasonSVIDNotYetValid)
	}
	if !facts.NotAfter.IsZero() && now.After(facts.NotAfter) {
		return nil, refuse(ReasonSVIDExpired)
	}
	return IssueBindingForID(did, verificationMethod, key, facts.ID.String(), opts)
}

// IssueBindingForID signs a binding for a SPIFFE ID the caller has checked
// some other way.
func IssueBindingForID(did, verificationMethod string, key ed25519.PrivateKey, spiffeID string, opts IssueOptions) (map[string]any, error) {
	id, err := ParseWorkloadID(spiffeID)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(did, "did:") || !signer.ProofNamesIssuer(map[string]any{
		"cryptosuite": signer.CryptosuiteEddsaJcs2022, "verificationMethod": verificationMethod,
	}, did) {
		return nil, fmt.Errorf("the verification method must be one of the DID's own")
	}
	lifetime := opts.Lifetime
	if lifetime == 0 {
		lifetime = DefaultBindingLifetime
	}
	if lifetime < time.Second || lifetime > MaxBindingLifetime || lifetime%time.Second != 0 {
		return nil, fmt.Errorf("the binding lifetime must be whole seconds, from 1 second to 30 days")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC().Truncate(time.Second)
	credentialID := opts.ID
	if credentialID == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		b[6] = (b[6] & 0x0f) | 0x40
		b[8] = (b[8] & 0x3f) | 0x80
		credentialID = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
	}
	credential := map[string]any{
		"@context":   []any{vcContextV2, vouchContextV1},
		"type":       []any{"VerifiableCredential", BindingType},
		"id":         credentialID,
		"issuer":     did,
		"validFrom":  protocolTime(now),
		"validUntil": protocolTime(now.Add(lifetime)),
		"credentialSubject": map[string]any{
			"id":          did,
			"spiffeId":    id.String(),
			"trustDomain": id.TrustDomain().Name(),
		},
	}
	if pqdefault.Resolve(opts.PostQuantum) {
		if opts.MLDSAPrivateKey == nil || opts.Sign != nil {
			return nil, errors.New("a binding carries an ML-DSA proof too: give IssueOptions " +
				"MLDSAPrivateKey and the Ed25519 private key, or sign with PostQuantum: signer.Bool(false)")
		}
		if len(key) != ed25519.PrivateKeySize {
			return nil, errors.New("the Ed25519 private key is not one")
		}
		proofs, err := signer.BuildDualProof(credential, signer.BuildProofSetOptions{
			Ed25519PrivateKey:         key,
			MLDSAPrivateKey:           opts.MLDSAPrivateKey,
			Ed25519VerificationMethod: verificationMethod,
			Created:                   now,
		})
		if err != nil {
			return nil, err
		}
		credential["proof"] = proofs
		return credential, nil
	}
	proof, err := signer.BuildDataIntegrityProof(credential, signer.BuildProofOptions{
		PrivateKey:         key,
		Sign:               opts.Sign,
		VerificationMethod: verificationMethod,
		Created:            now,
	})
	if err != nil {
		return nil, err
	}
	credential["proof"] = proofMap(proof)
	return credential, nil
}

func proofMap(p signer.DataIntegrityProof) map[string]any {
	m := map[string]any{
		"type":               p.Type,
		"cryptosuite":        p.Cryptosuite,
		"created":            p.Created,
		"verificationMethod": p.VerificationMethod,
		"proofPurpose":       p.ProofPurpose,
		"proofValue":         p.ProofValue,
	}
	if p.Context != nil {
		m["@context"] = p.Context
	}
	return m
}

// VerifyOptions sets how a binding is verified.
type VerifyOptions struct {
	// PublicKey is the agent's key; KeyResolver is asked when it is nil; a
	// did:key's own key is used last. A key for a did:key must be its own.
	PublicKey   ed25519.PublicKey
	KeyResolver signer.KeyResolver
	// TrustDomains, when not empty, are the only trust domains accepted.
	TrustDomains []string
	// Now is the time the window is checked at (default now).
	Now time.Time
	// ClockSkew is the allowed drift (default 30 seconds).
	ClockSkew time.Duration
	// MaxLifetime caps validUntil - validFrom (default 30 days).
	MaxLifetime time.Duration
	// SkipWindow checks everything but the window.
	SkipWindow bool
	// MLDSAPublicKey is the agent's ML-DSA key, as you pin it (a did:key
	// does not carry it). With it, the binding must carry both proofs.
	MLDSAPublicKey sign.PublicKey
	// RequirePostQuantum refuses the Ed25519 proof alone. Unset means yes.
	// With it false and no MLDSAPublicKey, a set counts on its Ed25519 proof.
	RequirePostQuantum *bool
}

// BindingCheck is the answer of VerifyBinding.
type BindingCheck struct {
	Valid      bool
	Reason     string
	DID        string
	SpiffeID   string
	ValidFrom  time.Time
	ValidUntil time.Time
}

// VerifyBinding verifies a VouchSpiffeBinding credential, in the Python
// reference's order: shape, key, signatures, lifetime cap, window, trust
// domain.
func VerifyBinding(binding any, opts VerifyOptions) BindingCheck {
	b, ok := binding.(map[string]any)
	if !ok {
		return BindingCheck{Reason: ReasonBindingMalformed}
	}
	did, spiffeID, from, until, reason := bindingFields(b)
	if reason != "" {
		return BindingCheck{Reason: reason}
	}
	out := BindingCheck{DID: did, SpiffeID: spiffeID, ValidFrom: from, ValidUntil: until}
	fail := func(r string) BindingCheck { out.Reason = r; return out }

	key, reason := bindingKey(did, opts)
	if reason != "" {
		return fail(reason)
	}
	if !proofsHold(b, key, opts) {
		return fail(ReasonBindingSignature)
	}
	if tooLong(from, until, opts.MaxLifetime) {
		return fail(ReasonBindingTooLong)
	}
	if !opts.SkipWindow {
		now := opts.Now
		if now.IsZero() {
			now = time.Now()
		}
		skew := opts.ClockSkew
		if skew == 0 {
			skew = 30 * time.Second
		}
		if now.Add(skew).Before(from) {
			return fail(ReasonBindingNotYetValid)
		}
		if now.Add(-skew).After(until) {
			return fail(ReasonBindingExpired)
		}
	}
	if !inDomains(spiffeID, opts.TrustDomains) {
		return fail(ReasonTrustDomain)
	}
	out.Valid = true
	return out
}

// proofsHold checks the proofs of a binding under the rule VerifyOptions
// states. bindingFields has checked their shape.
func proofsHold(b map[string]any, key ed25519.PublicKey, opts VerifyOptions) bool {
	set, isSet := b["proof"].([]any)
	var ok bool
	var err error
	switch {
	case opts.MLDSAPublicKey != nil:
		if !isSet {
			return false
		}
		ok, err = signer.VerifyDualProof(b, key, opts.MLDSAPublicKey)
	case pqdefault.Resolve(opts.RequirePostQuantum):
		return false
	case isSet:
		// Opted out, with no ML-DSA key to check: the set counts on its
		// Ed25519 proof, as a grant in a chain does.
		one := make(map[string]any, len(b))
		for name, value := range b {
			one[name] = value
		}
		for _, member := range set {
			if m, _ := member.(map[string]any); m["cryptosuite"] == signer.CryptosuiteEddsaJcs2022 {
				one["proof"] = m
			}
		}
		ok, err = signer.VerifyDataIntegrityProof(one, key)
	default:
		ok, err = signer.VerifyDataIntegrityProof(b, key)
	}
	return ok && err == nil
}

// tooLong reports whether a binding's lifetime is past longest (default 30
// days), or none at all.
func tooLong(from, until time.Time, longest time.Duration) bool {
	if longest == 0 {
		longest = MaxBindingLifetime
	}
	life := until.Sub(from)
	return life <= 0 || life > longest
}

// inDomains reports whether spiffeID is in one of domains; none is any.
func inDomains(spiffeID string, domains []string) bool {
	if len(domains) == 0 {
		return true
	}
	id, _ := spiffeid.FromString(spiffeID)
	return containsString(domains, id.TrustDomain().Name())
}

func bindingFields(b map[string]any) (did, spiffeID string, from, until time.Time, reason string) {
	types, _ := b["type"].([]any)
	if !containsAny(types, BindingType) || !containsAny(types, "VerifiableCredential") {
		return "", "", from, until, ReasonBindingMalformed
	}
	issuer, _ := b["issuer"].(string)
	if obj, ok := b["issuer"].(map[string]any); ok {
		issuer, _ = obj["id"].(string)
	}
	subject, _ := b["credentialSubject"].(map[string]any)
	if !strings.HasPrefix(issuer, "did:") || subject == nil {
		return "", "", from, until, ReasonBindingMalformed
	}
	if subjectID, _ := subject["id"].(string); subjectID != issuer {
		return "", "", from, until, ReasonBindingWrongAgent
	}
	text, _ := subject["spiffeId"].(string)
	id, err := ParseWorkloadID(text)
	if err != nil {
		return "", "", from, until, ReasonBindingMalformed
	}
	if td, _ := subject["trustDomain"].(string); td != id.TrustDomain().Name() {
		return "", "", from, until, ReasonBindingMalformed
	}
	fromText, _ := b["validFrom"].(string)
	untilText, _ := b["validUntil"].(string)
	from, errFrom := timefmt.Parse(fromText)
	until, errUntil := timefmt.Parse(untilText)
	if errFrom != nil || errUntil != nil {
		return "", "", from, until, ReasonBindingMalformed
	}
	// One Ed25519 proof, or a set of it and an ML-DSA proof, by the issuer.
	members, isSet := b["proof"].([]any)
	if !isSet {
		members = []any{b["proof"]}
	} else if len(signer.ProofSuites(b)) == 0 {
		// The core counts no suites in an array that is no proof set.
		return "", "", from, until, ReasonBindingMalformed
	}
	for _, member := range members {
		proof, _ := member.(map[string]any)
		if proof == nil || !proofrule.BoundToIssuer(proof, issuer) {
			return "", "", from, until, ReasonBindingMalformed
		}
	}
	return issuer, id.String(), from, until, ""
}

func bindingKey(did string, opts VerifyOptions) (ed25519.PublicKey, string) {
	key := opts.PublicKey
	if key == nil && opts.KeyResolver != nil {
		found, err := opts.KeyResolver(did)
		if err != nil {
			// A lookup that failed refuses: a did:key's own key is never
			// used in its place.
			return nil, ReasonBindingKey
		}
		key = found
	}
	if key != nil {
		if len(key) != ed25519.PublicKeySize {
			return nil, ReasonBindingKey
		}
		if signer.IsDIDKey(did) {
			own, err := signer.Ed25519FromDIDKey(did)
			if err != nil || !own.Equal(key) {
				return nil, ReasonBindingSignature
			}
		}
		return key, ""
	}
	if signer.IsDIDKey(did) {
		own, err := signer.Ed25519FromDIDKey(did)
		if err == nil && len(own) == ed25519.PublicKeySize {
			return own, ""
		}
	}
	return nil, ReasonBindingKey
}

func containsAny(list []any, want string) bool {
	for _, v := range list {
		if s, _ := v.(string); s == want {
			return true
		}
	}
	return false
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// The guard option
// ---------------------------------------------------------------------------

// kept is a binding a guard keeps. checked: the did:key it names signed it,
// which stays so. asked: when it was last checked with an answer of the
// KeyResolver (Unix nanoseconds, 0 for never). One with neither is checked at
// the agent's call. told: the reasons the log has given for it not counting.
type kept struct {
	binding     map[string]any
	spiffeID    string
	from, until time.Time
	checked     bool
	asked       atomic.Int64
	told        sync.Map
	// heldWith is the ML-DSA key (raw, as a string) both proofs last held
	// under, so a call checked with that key does not check them again.
	heldWith atomic.Value
}

// keyCountsFor is how long a key that a KeyResolver gave counts before it is
// asked again.
const keyCountsFor = 5 * time.Minute

// askedOnce is resolver for the length of one call: each key is looked up
// once, however many bindings the agent has. only, when not empty, is the one
// agent to look up.
func askedOnce(resolver signer.KeyResolver, only string) signer.KeyResolver {
	if resolver == nil {
		return nil
	}
	type answer struct {
		key ed25519.PublicKey
		err error
	}
	answers := map[string]answer{}
	return func(did string) (ed25519.PublicKey, error) {
		if only != "" && did != only {
			return nil, nil
		}
		known, asked := answers[did]
		if !asked {
			known.key, known.err = resolver(did)
			answers[did] = known
		}
		return known.key, known.err
	}
}

// Bindings are the bindings a guard accepts (signer.WithGuardPeerCheck).
// Each is verified when added; its window is checked at every call. For an
// agent that is not a did:key the signature is checked when it calls, with the
// key its call was checked with.
type Bindings struct {
	mu              sync.RWMutex
	byDID           map[string][]*kept
	opts            VerifyOptions
	acceptPresented bool

	// The file LoadBindings was given, the bytes it held when it was last
	// read, what they hold, and what the log last said about it.
	file string
	text []byte
	held map[string][]*kept
	told string
}

// BindingsOptions configures NewBindings.
type BindingsOptions struct {
	// TrustDomains, when not empty, are the only trust domains accepted, for
	// the peer and for the bindings.
	TrustDomains []string
	// KeyResolver is a look-up of your own, to check bindings with its keys
	// instead. A key it gives counts for five minutes, and then it is asked
	// again. While it gives no key, that agent's bindings do not count; it is
	// asked again at the agent's next call. (A did:key holds its own key. For
	// one, an answer may only agree with that key, and an error still
	// refuses.)
	KeyResolver signer.KeyResolver
	// AcceptPresented also accepts a binding that came with the call
	// (GuardCall.SpiffeBinding), verified then. Off by default.
	AcceptPresented bool
	// ClockSkew for the bindings' windows (default 30 seconds).
	ClockSkew time.Duration
	// MaxLifetime caps a binding's lifetime (default 30 days).
	MaxLifetime time.Duration
}

// NewBindings makes the guard option from verified bindings. A binding that
// does not verify is refused with its reason (see ReasonOf).
func NewBindings(bindings []map[string]any, o BindingsOptions) (*Bindings, error) {
	b := &Bindings{
		byDID: map[string][]*kept{},
		opts: VerifyOptions{
			KeyResolver:  o.KeyResolver,
			TrustDomains: o.TrustDomains,
			ClockSkew:    o.ClockSkew,
			MaxLifetime:  o.MaxLifetime,
		},
		acceptPresented: o.AcceptPresented,
	}
	for _, binding := range bindings {
		if err := b.Add(binding); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// maxBindingsBytes is the largest file of bindings that is read.
const maxBindingsBytes = 8 << 20

// LoadBindings is NewBindings with the bindings in a file, such as the
// bindings.json that `vouch bind` writes. The file is read again at every
// check, so a new binding counts at once and one that is taken out stops at
// once. A binding that does not verify is an error here. While the program
// runs it is left out, the others go on counting, and the log names it. While
// the file cannot be used, nothing in it counts, and the log says why once.
func LoadBindings(path string, o BindingsOptions) (*Bindings, error) {
	b, err := NewBindings(nil, o)
	if err != nil {
		return nil, err
	}
	if path, err = paths.ExpandHome(path); err != nil {
		return nil, err
	}
	b.file = paths.AsWritten(path)
	_, wrong, err := b.readFile(askedOnce(o.KeyResolver, ""))
	if err == nil && len(wrong) > 0 {
		err = wrong[0]
	}
	if err != nil {
		return nil, fmt.Errorf("the SPIFFE bindings in %s cannot be used: %w", paths.AsFound(b.file), err)
	}
	return b, nil
}

// readFile is what the file holds now, and why each other binding in it does
// not count, when it has not said so before. Without resolver, the key of an
// agent that is not a did:key is looked up when that agent calls.
func (b *Bindings) readFile(resolver signer.KeyResolver) (map[string][]*kept, []error, error) {
	text, err := readfile.Regular(b.file, maxBindingsBytes)
	if err != nil {
		return nil, nil, err
	}
	if len(text) > maxBindingsBytes {
		return nil, nil, errors.New("it is too large")
	}
	text = bytes.TrimPrefix(text, []byte("\ufeff"))
	b.mu.RLock()
	held, same := b.held, b.held != nil && bytes.Equal(text, b.text)
	b.mu.RUnlock()
	if same {
		return held, nil, nil
	}
	var list []any
	if json.Unmarshal(text, &list) != nil || list == nil {
		var one map[string]any
		if json.Unmarshal(text, &one) != nil || one == nil {
			return nil, nil, errors.New("it holds no list of bindings")
		}
		list = []any{one}
	}
	held = map[string][]*kept{}
	var wrong []error
	for i, entry := range list {
		binding, _ := entry.(map[string]any)
		did, one, err := b.verified(binding, resolver)
		if err != nil {
			by := ""
			if issuer, _ := binding["issuer"].(string); shown.Plain(issuer) {
				by = ", by " + issuer
			}
			wrong = append(wrong, fmt.Errorf("%w (number %d%s)", err, i+1, by))
			continue
		}
		held[did] = append(held[did], one)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held, b.text = held, text
	return held, wrong, nil
}

// Add verifies a binding (all but its window) and keeps it. For an agent that
// is not a did:key the signature is checked when it calls.
func (b *Bindings) Add(binding map[string]any) error {
	did, one, err := b.verified(binding, b.opts.KeyResolver)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.byDID[did] = append(b.byDID[did], one)
	return nil
}

// verified checks a binding (all but its window) and says whose it is.
func (b *Bindings) verified(binding map[string]any, resolver signer.KeyResolver) (string, *kept, error) {
	opts := b.opts
	// The Ed25519 proof now; the ML-DSA proof at each call, with the key that
	// call was checked with.
	opts.SkipWindow = true
	opts.KeyResolver = resolver
	opts.RequirePostQuantum = signer.Bool(false)
	check := VerifyBinding(binding, opts)
	reason := check.Reason
	// A did:key holds its key. Any other key may be found later: a lookup that
	// fails now is made again when the agent calls. What takes no key is
	// checked now.
	if reason == ReasonBindingKey && (b.opts.KeyResolver != nil || !signer.IsDIDKey(check.DID)) {
		reason = ""
		if tooLong(check.ValidFrom, check.ValidUntil, b.opts.MaxLifetime) {
			reason = ReasonBindingTooLong
		} else if !inDomains(check.SpiffeID, b.opts.TrustDomains) {
			reason = ReasonTrustDomain
		}
	}
	if reason != "" {
		return "", nil, refuse(reason)
	}
	one := &kept{binding: binding, spiffeID: check.SpiffeID, from: check.ValidFrom, until: check.ValidUntil}
	one.checked = check.Valid && b.opts.KeyResolver == nil
	if check.Valid && resolver != nil {
		one.asked.Store(time.Now().UnixNano())
	}
	return check.DID, one, nil
}

// signed reports whether k is signed by did, whose call was checked with
// keys. The log says why not, once for each reason.
func (b *Bindings) signed(k *kept, did string, keys signer.PeerKeys, resolver signer.KeyResolver, now time.Time) bool {
	ml := rawMLDSA(keys.MLDSA)
	if keys.MLDSA != nil || keys.PostQuantum {
		// Both proofs, the ML-DSA one under the key of this call.
		if held, _ := k.heldWith.Load().(string); ml == "" || held != ml {
			k.heldWith.Store("")
			return b.checkKept(k, did, keys, resolver, now)
		}
	}
	if k.checked {
		return true
	}
	if asked := k.asked.Load(); asked != 0 && now.Sub(time.Unix(0, asked)).Abs() <= keyCountsFor {
		return true
	}
	return b.checkKept(k, did, keys, resolver, now)
}

// rawMLDSA is the bytes of key, "" for none.
func rawMLDSA(key sign.PublicKey) string {
	if key == nil {
		return ""
	}
	raw, err := key.MarshalBinary()
	if err != nil {
		return ""
	}
	return string(raw)
}

func (b *Bindings) checkKept(k *kept, did string, keys signer.PeerKeys, resolver signer.KeyResolver, now time.Time) bool {
	opts := b.opts
	opts.SkipWindow = true
	opts.KeyResolver = resolver
	if resolver == nil {
		opts.PublicKey = keys.Ed25519
	}
	opts.MLDSAPublicKey = keys.MLDSA
	opts.RequirePostQuantum = signer.Bool(keys.PostQuantum)
	check := VerifyBinding(k.binding, opts)
	if check.Valid && keys.MLDSA != nil {
		k.heldWith.Store(rawMLDSA(keys.MLDSA))
	}
	// The agent's own key may change from call to call. The answer of the
	// KeyResolver is kept for a while.
	if check.Valid && resolver != nil {
		k.asked.Store(now.UnixNano())
	} else {
		k.asked.Store(0)
	}
	if check.Valid {
		k.told.Clear()
		return true
	}
	if _, told := k.told.LoadOrStore(check.Reason, true); !told {
		by, next := "", ""
		if shown.Plain(did) {
			by = ", by " + did
		}
		if check.Reason == ReasonBindingSignature {
			next = ". If the agent has a new key, run vouch bind again"
		}
		log.Printf("Vouch Protocol: a SPIFFE binding does not count: %s (%s%s)%s", check.Reason, k.spiffeID, by, next)
	}
	return false
}

// heldFor is what is kept for did now.
func (b *Bindings) heldFor(did string) []*kept {
	var inFile map[string][]*kept
	var why string
	if b.file != "" {
		held, wrong, err := b.readFile(nil)
		if err != nil {
			why = err.Error()
		}
		for _, one := range wrong {
			log.Printf("Vouch Protocol: a SPIFFE binding does not count: %s, in %s", one, paths.AsFound(b.file))
		}
		inFile = held
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if why != "" && why != b.told {
		log.Printf("Vouch Protocol: the file of SPIFFE bindings cannot be used, so none in it counts: %s (%s)", why, paths.AsFound(b.file))
	}
	b.told = why
	return append(append([]*kept(nil), b.byDID[did]...), inFile[did]...)
}

// SpiffeIDs is the SPIFFE IDs kept for did (valid now or not).
func (b *Bindings) SpiffeIDs(did string) []string {
	var ids []string
	for _, one := range b.heldFor(did) {
		ids = append(ids, one.spiffeID)
	}
	return ids
}

// Refusal implements signer.PeerCheck: "" when peerSpiffeID is bound to
// issuer at now, else a fixed detail. keys are what issuer's call was checked
// with: the binding of an agent that is not a did:key must be signed with
// keys.Ed25519. When keys.PostQuantum is set or keys.MLDSA is given, a binding
// counts only with both proofs, the ML-DSA one under keys.MLDSA.
func (b *Bindings) Refusal(issuer, peerSpiffeID string, presented any, keys signer.PeerKeys, now time.Time) string {
	detail, _ := b.RefusalUntil(issuer, peerSpiffeID, presented, keys, func() time.Time { return now })
	return detail
}

// RefusalUntil is for the signer guard only: it is not a supported API and
// may change in any release. Use Refusal.
//
// It is Refusal on a clock. A binding counts only while its window holds
// after its key was looked up: clock is read again then. With a yes it also
// gives the last moment the binding that counted still counts (its
// validUntil plus the clock skew), so the guard can judge it again before and
// after it marks the credential used.
func (b *Bindings) RefusalUntil(issuer, peerSpiffeID string, presented any, keys signer.PeerKeys, clock func() time.Time) (string, time.Time) {
	if peerSpiffeID == "" {
		return DetailNoPeer, time.Time{}
	}
	peer, err := ParseWorkloadID(peerSpiffeID)
	if err != nil {
		return DetailPeerMalformed, time.Time{}
	}
	if len(b.opts.TrustDomains) > 0 && !containsString(b.opts.TrustDomains, peer.TrustDomain().Name()) {
		return DetailTrustDomain, time.Time{}
	}
	skew := b.opts.ClockSkew
	if skew == 0 {
		skew = 30 * time.Second
	}
	now := clock()
	counts := func(until time.Time) bool { return !clock().Add(-skew).After(until) }
	resolver := askedOnce(b.opts.KeyResolver, issuer)
	held := b.heldFor(issuer)
	var bound []string
	// The bindings that name this workspace come first: one of them is enough.
	for _, naming := range []bool{true, false} {
		for _, k := range held {
			if (k.spiffeID == peer.String()) != naming || now.Add(skew).Before(k.from) || now.Add(-skew).After(k.until) {
				continue
			}
			if !b.signed(k, issuer, keys, resolver, now) || !counts(k.until) {
				continue
			}
			if naming {
				return "", k.until.Add(skew)
			}
			bound = append(bound, k.spiffeID)
		}
	}
	stale := len(held) > 0 && len(bound) == 0
	var matched time.Time
	if presented != nil && b.acceptPresented {
		opts := b.opts
		opts.Now = now
		opts.KeyResolver = resolver
		if resolver == nil {
			opts.PublicKey = keys.Ed25519
		}
		opts.MLDSAPublicKey = keys.MLDSA
		opts.RequirePostQuantum = signer.Bool(keys.PostQuantum)
		check := VerifyBinding(presented, opts)
		if check.Valid && check.DID == issuer && counts(check.ValidUntil) {
			bound = append(bound, check.SpiffeID)
			if check.SpiffeID == peer.String() {
				matched = check.ValidUntil.Add(skew)
			}
		} else {
			stale = true
		}
	}
	if containsString(bound, peer.String()) {
		return "", matched
	}
	if len(bound) > 0 {
		return DetailMismatch, time.Time{}
	}
	if stale {
		return DetailBindingInvalid, time.Time{}
	}
	return DetailNoBinding, time.Time{}
}

// Details lists every detail Refusal can give.
var Details = []string{DetailNoPeer, DetailPeerMalformed, DetailTrustDomain, DetailNoBinding, DetailBindingInvalid, DetailMismatch}

var _ signer.PeerCheck = (*Bindings)(nil)
