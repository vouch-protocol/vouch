// Verifiable Credential envelope for Vouch Protocol.
//
// Mirrors vouch/vc.py and typescript/src/vc.ts. Builds a VouchCredential
// per Specification §5: a VC Data Model 2.0 credential carrying an
// agent's intent, optional reputation, and optional delegation chain,
// secured by a Data Integrity proof (eddsa-jcs-2022).

package signer

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

const (
	VCContextV2         = "https://www.w3.org/ns/credentials/v2"
	VouchContextV1      = "https://vouch-protocol.com/contexts/v1"
	VCType              = "VerifiableCredential"
	VouchCredentialType = "VouchCredential"
	SessionVoucherType  = "SessionVoucher"
	ProtocolVersion     = "1.0"
)

// Intent describes the action being authorized. action, target, and resource
// are REQUIRED per Specification §5.4.1.
type Intent struct {
	Action   string         `json:"action"`
	Target   string         `json:"target"`
	Resource string         `json:"resource"`
	Extra    map[string]any `json:"-"`
}

// DelegationLink is one link in a delegation chain.
type DelegationLink struct {
	Issuer           string         `json:"issuer"`
	Subject          string         `json:"subject"`
	Intent           map[string]any `json:"intent"`
	ValidFrom        string         `json:"validFrom,omitempty"`
	ValidUntil       string         `json:"validUntil,omitempty"`
	ParentProofValue string         `json:"parentProofValue,omitempty"`
}

// BuildVouchCredentialOptions configures BuildVouchCredential.
type BuildVouchCredentialOptions struct {
	IssuerDID       string
	Intent          map[string]any
	ValidSeconds    int
	ReputationScore *int
	DelegationChain []map[string]any
	CredentialID    string
	ValidFrom       time.Time

	// CredentialStatus is an optional W3C credentialStatus entry, typically
	// built via BuildStatusListEntry to reference a BitstringStatusListCredential
	// (Specification §11.2). When non-nil, it is attached to the credential as
	// the `credentialStatus` property.
	CredentialStatus map[string]any

	// ParentGrantDigest is, for a sub-grant, the digest of the grant it is
	// made under (GrantDigest), written to credentialSubject.parentGrantDigest.
	// Empty means none. A credential carries it or a DelegationChain, never
	// both.
	ParentGrantDigest string
}

// BuildVouchCredential constructs an unsigned Vouch Credential (the core's
// issuance, without the proof). The caller attaches a Data Integrity proof
// via BuildDataIntegrityProof.
//
// Returns the credential as a map[string]any. It refuses an intent missing a
// required field, and both a ParentGrantDigest and a DelegationChain (a
// grant names its parent one way, never both).
func BuildVouchCredential(opts BuildVouchCredentialOptions) (map[string]any, error) {
	if opts.ParentGrantDigest != "" && len(opts.DelegationChain) > 0 {
		return nil, errors.New("a credential carries parentGrantDigest or a delegationChain, never both")
	}
	validSeconds, err := lifetimeOrDefault(opts.ValidSeconds, 300)
	if err != nil {
		return nil, err
	}
	issuedAt := opts.ValidFrom
	if issuedAt.IsZero() {
		issuedAt = time.Now()
	}
	var intent any = opts.Intent
	if opts.Intent == nil {
		intent = nil
	}
	request := map[string]any{
		"issuer":       opts.IssuerDID,
		"intent":       intent,
		"now":          formatProtocolTime(issuedAt),
		"validSeconds": validSeconds,
		"prepare":      true,
	}
	if opts.ReputationScore != nil {
		request["reputationScore"] = *opts.ReputationScore
	}
	if len(opts.DelegationChain) > 0 {
		request["delegationChain"] = opts.DelegationChain
	}
	if opts.CredentialID != "" {
		request["credentialId"] = opts.CredentialID
	}
	if opts.CredentialStatus != nil {
		request["credentialStatus"] = opts.CredentialStatus
	}
	if err := core.CheckExactJSON(request); err != nil {
		return nil, err
	}
	answer, err := core.IssueCredential(request, nil)
	if err != nil {
		return nil, coreError(err)
	}
	var prepared struct {
		Credential map[string]any `json:"credential"`
	}
	if err := json.Unmarshal(answer, &prepared); err != nil {
		return nil, err
	}
	if opts.ParentGrantDigest != "" {
		subjectOf(prepared.Credential)[ParentGrantDigestField] = opts.ParentGrantDigest
	}
	return prepared.Credential, nil
}

// newUUIDURN returns a "urn:uuid:" prefixed UUID v4 string.
func newUUIDURN() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("uuid generation: %w", err)
	}
	// Set version (4) and variant (10).
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf(
		"urn:uuid:%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16],
	), nil
}
