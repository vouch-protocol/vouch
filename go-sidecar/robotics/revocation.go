// Revocation for robot credentials (Phase 5.x), Go.
//
// Mirrors vouch/robotics/revocation.py and the TypeScript SDK. Robot identity,
// provenance, and capability credentials need the same two-level revocation the
// rest of Vouch provides, applied to physical machines:
//
//   - Whole-DID kill (key compromise): a robot DID is an ordinary DID, so the
//     existing DID-level revocation distribution path works unchanged.
//   - Surgical per-credential revocation: a single capability grant, a
//     superseded provenance attestation, or one identity credential is retired
//     without killing the robot's whole identity, by carrying a
//     BitstringStatusList entry.
//
// This file adds the ergonomics for putting a BitstringStatusList entry on any
// robot credential and checking it, over the existing signer status-list
// primitives. The formats and the verifier here are the open protocol surface;
// fleet-scale operation (SLA'd propagation, dashboards, aggregation) is a
// service concern layered on top.
package robotics

import (
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
	"time"
)

// StatusError is returned for malformed credentialStatus structures.
type StatusError struct{ Msg string }

func (e *StatusError) Error() string { return e.Msg }

// AttachStatusOptions configures AttachCredentialStatus.
type AttachStatusOptions struct {
	StatusListCredential string
	StatusListIndex      int
	StatusPurpose        string // "" defaults to revocation
	EntryID              string // "" derives "<statusListCredential>#<index>"
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// AttachCredentialStatus adds a BitstringStatusList credentialStatus entry to a
// robot credential and (re)signs it, so the credential can later be revoked or
// suspended surgically. The entry references a bit index in a published status
// list credential. The credential is signed after the entry is added, so the
// proof covers the status binding. Any pre-existing proof is replaced. If the
// credential already carries a credentialStatus, the new entry is appended (the
// field becomes a list), matching the Verifiable Credentials data model.
//
// Returns the signed credential.
func AttachCredentialStatus(cred map[string]any, s *signer.Signer, opts AttachStatusOptions) (map[string]any, error) {
	purpose := opts.StatusPurpose
	if purpose == "" {
		purpose = signer.StatusPurposeRevocation
	}
	signed, err := build(s, "attach_credential_status", map[string]any{"credential": jsonOrEmpty(cred), "params": map[string]any{
		"statusListCredential": opts.StatusListCredential, "statusListIndex": opts.StatusListIndex,
		"statusPurpose": purpose, "entryId": optStr(opts.EntryID), "created": iso(time.Now().UTC()),
	}}, opts.PostQuantum)
	if err != nil {
		return nil, err
	}
	// The caller's map becomes the signed credential, as before.
	for k := range cred {
		delete(cred, k)
	}
	for k, v := range signed {
		cred[k] = v
	}
	return cred, nil
}

// CheckCredentialStatus returns true if the robot credential's status bit for
// statusPurpose is set (for example, the credential has been revoked) in the
// supplied status list. An empty statusPurpose defaults to revocation.
//
// The caller MUST verify the Data Integrity proof on statusListCredential before
// calling this, or call CheckRobotCredentialStatus, which checks it. Returns
// false only when the credential carries no entry for the purpose. When it
// carries one but none references this list, or the list is not from the
// credential's issuer, it returns an error: the caller asked the wrong list,
// which is never the same as "not revoked". Every matching entry is checked;
// any set bit returns true.
func CheckCredentialStatus(cred, statusListCredential map[string]any, statusPurpose string) (bool, error) {
	if statusPurpose == "" {
		statusPurpose = signer.StatusPurposeRevocation
	}
	set, err := rcallBool("check_credential_status", map[string]any{
		"credential": jsonOrEmpty(cred), "statusListCredential": jsonOrEmpty(statusListCredential),
		"statusPurpose": statusPurpose,
	})
	if err != nil {
		return false, &StatusError{err.Error()}
	}
	return set, nil
}

// ReasonKeysNeeded is the refusal when CheckRobotCredentialStatus is given no key
// source.
const ReasonKeysNeeded = "CheckRobotCredentialStatus always checks the status list's signature: give keys, the keys of the list's issuer"

// CheckRobotCredentialStatus returns true if the robot credential's status
// bit for statusPurpose is set in the status list, after checking the list's
// own signature. An empty statusPurpose defaults to revocation.
//
// The list's signature is checked with keys (30 s skew). keys must name a key
// (a map, a resolver or a bare key), or it returns an error before reading
// anything. Use it when the list came from somewhere you do not control.
// CheckCredentialStatus reads the bit only.
//
// It returns false, nil when the credential has no entry for the purpose, or
// when every matching bit is clear. A list that no entry references, a list
// from another issuer, and a list whose signature does not verify are errors.
// now is the verifier's clock for the list's proof dates (zero = host clock).
func CheckRobotCredentialStatus(cred, statusList map[string]any, statusPurpose string, keys Keys, now time.Time) (bool, error) {
	if NoKeySource(keys) {
		return false, &StatusError{ReasonKeysNeeded}
	}
	if statusPurpose == "" {
		statusPurpose = signer.StatusPurposeRevocation
	}
	pk := keyMap(keys, statusList)
	if pk == nil {
		// Present but empty: the core still checks the list's signature.
		pk = map[string]any{}
	}
	res, err := rcallObject("check_credential_status_signed", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"credential": jsonOrEmpty(cred), "statusList": jsonOrEmpty(statusList),
		"statusPurpose": statusPurpose, "publicKeys": pk,
	}}, keys))
	if err != nil {
		return false, &StatusError{err.Error()}
	}
	return res["result"] == true, nil
}

// asAnyList coerces the list shapes credentialStatus may take: a []any (as a
// builder assembles it) or a []map[string]any (as some decoders produce).
func asAnyList(v any) ([]any, bool) {
	switch list := v.(type) {
	case []any:
		return list, true
	case []map[string]any:
		out := make([]any, len(list))
		for i, e := range list {
			out[i] = e
		}
		return out, true
	}
	return nil, false
}
