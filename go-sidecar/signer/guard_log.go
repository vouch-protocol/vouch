package signer

import (
	"regexp"
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
)

// guardNoGrant follows an untrusted issuer's DID when the policy trusts roots
// and the caller has no grant.
const guardNoGrant = ", with no grant from a trusted root"

// guardRulesFirst starts the note for a call the rules refused before the
// credential was verified.
const guardRulesFirst = "rules before verification: "

var (
	guardCode     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	guardTypeName = regexp.MustCompile(`^[A-Z][A-Za-z0-9]{0,47}(?:Error|Exception|Warning)$`)
	guardCount    = regexp.MustCompile(`^[a-z]{1,16}=[0-9?]{1,20}$`)
)

// GuardDetailStarFromFunction is the detail other SDKs give when a resource
// function returns "*". This SDK takes templates only.
const GuardDetailStarFromFunction = "the resource holds '*', which a rule reads as a pattern for many names: " +
	"a resource function gives one name"

// guardFixedDetails are the details a refused line shows as written. The
// SPIFFE ones are package spiffe's, word for word (it imports this package).
var guardFixedDetails = map[string]bool{
	GuardDetailNotJSON: true, GuardDetailTooDeep: true, GuardDetailNotObject: true,
	GuardDetailTooLarge: true, GuardDetailNoIssuer: true, GuardDetailNoTarget: true,
	GuardDetailFailed: true, GuardDetailChainRequired: true, GuardDetailChainUntrusted: true,
	GuardDetailScope: true, GuardDetailGrantExpired: true, GuardDetailGrantNotYetValid: true,
	GuardDetailGrantWindow: true, GuardDetailLifetime: true, GuardDetailStoreUnavailable: true,
	GuardDetailGrant: true, GuardDetailResource: true, GuardDetailAmount: true,
	GuardDetailCallAmount: true, GuardDetailGrantEpoch: true, GuardDetailNoWorkspaceCheck: true,
	GuardDetailRevokedAgent: true, GuardDetailRevokedGrant: true, GuardDetailRevokedList: true,
	GuardDetailGrantLifetime:                             true,
	"no SPIFFE ID from the mTLS peer":                    true,
	"the mTLS peer SPIFFE ID is malformed":               true,
	"the mTLS peer trust domain is not accepted":         true,
	"no SPIFFE binding for this issuer":                  true,
	"the SPIFFE binding did not verify":                  true,
	"the mTLS peer SPIFFE ID does not match the binding": true,
	GuardDetailCardChanged:                               true,
	GuardDetailCardAddress:                               true,
	GuardDetailCardForeign:                               true,
	GuardDetailCardPlace:                                 true,
	GuardDetailCardSignatures:                            true,
	GuardDetailNotCanonical:                              true,
	GuardDetailOwnCredential:                             true,
	GuardDetailStarFromFunction:                          true,
	GuardDetailReplica:                                   true,
	GuardDetailPassMissing:                               true,
	GuardDetailPassExpired:                               true,
	GuardDetailPassNotYet:                                true,
	GuardDetailPassOther:                                 true,
	GuardDetailPassFailed:                                true,
	GuardDetailSignedCall:                                true,
}

// guardFixedNotes are the notes a refused line shows as written.
var guardFixedNotes = map[string]bool{
	"host not in fetchHosts": true,
	"build the guard with signer.WithGuardPeerCheck(spiffe bindings)":                                             true,
	"the status list could not be fetched":                                                                        true,
	"the status list does not fit this credential: it has expired, its signature is wrong, or it is another list": true,
	"a status list URL is https with no user name or password":                                                    true,
	"the status list host is not in network.fetchHosts":                                                           true,
	"the status list has no validFrom, so its age is not known":                                                   true,
	"the status list is older than this tier accepts":                                                             true,
	"the authority source gave no answer":                                                                         true,
	"the last seen epoch is not a whole number":                                                                   true,
	// Which proof of a grant was refused (the core's causes).
	"a proof whose key is not known":  true,
	"a post-quantum proof is missing": true,
	"did_deactivated":                 true,
	"the signer's DID document could not be fetched, so its ML-DSA key is not known": true,
	// Whether the signature of a credential refused for its time window holds.
	"the signature holds":         true,
	"the signature does not hold": true,
	noteNoSpiffeIDs:               true,
	noteNoRuleDIDs:                true,
}

// guardLogReasons are the reasons the rules give, which a note may name.
// They are written out here because the policy package's own tests import
// this package, so it cannot import policy. test-vectors/guard-log checks
// that Python, TypeScript and Go agree on them.
var guardLogReasons = map[string]bool{
	"unknown did": true, "no matching rule": true, "resource outside scope": true,
	"invalid resource": true, "malformed rules": true,
}

// refusedDetail is a refused line's detail in fixed words, or "". The
// details built from the call or the credential (the claimed issuer, the
// claimed intent's action or target) are never shown as written.
func refusedDetail(reason, detail string) string {
	switch {
	case detail == "":
		return ""
	case strings.HasPrefix(detail, GuardDetailTemplate+": "):
		// It names only the owner's template and its fields.
		return loggable(detail)
	case guardFixedDetails[detail]:
		return detail
	case reason == GuardReasonMismatch && strings.HasPrefix(detail, "intent.action is "):
		return "intent.action differs"
	case reason == GuardReasonMismatch && strings.HasPrefix(detail, "intent.target is "):
		return "intent.target differs"
	case reason == GuardReasonUntrustedIssuer && strings.HasSuffix(detail, guardNoGrant):
		return strings.TrimPrefix(guardNoGrant, ", ")
	}
	return ""
}

// refusedNote is a refused line's note in fixed words. A note is a code, an
// error's type name ("...Error"), a count, or one of the fixed sentences; any
// other part of it (which could hold a URL, a DID or other text from the
// call) is a digest. The same rule as the Python and TypeScript guards.
func refusedNote(note string) string {
	if guardFixedNotes[note] || guardCode.MatchString(note) || guardTypeName.MatchString(note) {
		return note
	}
	if rest, found := strings.CutPrefix(note, guardRulesFirst); found && guardLogReasons[rest] {
		return note
	}
	if head, tail, found := strings.Cut(note, ":"); found && guardCode.MatchString(head) {
		parts := strings.Split(tail, ",")
		for _, part := range parts {
			if !guardTypeName.MatchString(part) && !guardCount.MatchString(part) {
				return head + ":" + shown.Digest(tail)
			}
		}
		if head == grantEpochAhead {
			// The grant's number is whatever its signer wrote: only the
			// guard's own number is shown.
			kept := make([]string, 0, len(parts))
			for _, part := range parts {
				if !strings.HasPrefix(part, "grant=") {
					kept = append(kept, part)
				}
			}
			if len(kept) == 0 {
				return head
			}
			return head + ":" + strings.Join(kept, ",")
		}
		return note
	}
	return shown.Digest(note)
}
