// Regulatory conformance profiles for robots (Phase 5.x), Go.
//
// Mirrors vouch/robotics/conformance.py and the TypeScript SDK with
// byte-identical output. A conformance profile is a machine-checkable mapping
// from Vouch robotics credentials to the clauses of a public safety or AI
// regulation. Given the credentials a robot presents, the checker reports which
// clauses are satisfied and cites each one, and an issuer can sign a
// point-in-time conformance attestation an auditor or notified body can consume.
//
// The built-in profiles cover ISO 10218-1/-2 (industrial robots), ISO/TS 15066
// (collaborative, power and force limiting), the EU Machinery Regulation
// 2023/1230, the EU AI Act high-risk requirements, and UL 3300 (service and
// mobile robots). They are a reference crosswalk to make conformance verifiable
// in the open, not legal advice; a deployment confirms the mapping against the
// current text of each regulation.
//
// This is the open layer: declarative profiles, a deterministic checker, and a
// signed point-in-time attestation over the full report. Hosted continuous
// monitoring, maintained and certified profiles, and auditor evidence portals
// are out of scope for the open layer.
package robotics

import (
	"errors"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// ConformanceAttestationType is the credential type for a signed point-in-time
// conformance attestation.
const ConformanceAttestationType = "RobotConformanceAttestation"

// ---------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------
//
// A requirement is satisfied when the presented credential set contains a
// credential whose `type` includes `Credential` and whose credentialSubject has
// a non-null, non-empty value at every path in `Fields` (dot-separated, rooted
// at the subject). Profiles are plain data so every language reproduces them
// identically.

// How well-sourced a requirement's clause citation is. A profile can be a
// useful crosswalk while its citations are only as good as the sources that
// were available, and a reader is entitled to know which. Every report and
// every signed attestation carries these, so a conformance result never implies
// more authority over the regulation than it has.
//
//	CitationVerifiedPrimary      the clause text was read from the official
//	                             published source.
//	CitationUnverifiedSecondary  the mapping is believed sound, but the clause
//	                             number comes from secondary sources rather than
//	                             the standard or official journal itself. The
//	                             default, because it is the honest default.
//	CitationDescriptive          not a clause reference at all, only a
//	                             description of the topic. An assessor cannot
//	                             look it up.
const (
	CitationVerifiedPrimary     = "verified-primary"
	CitationUnverifiedSecondary = "unverified-secondary"
	CitationDescriptive         = "descriptive"
)

// CitationStatuses is every citation provenance value, in report order.
var CitationStatuses = []string{
	CitationVerifiedPrimary,
	CitationUnverifiedSecondary,
	CitationDescriptive,
}

// conformanceRequirement is one clause of a regulation mapped to a credential
// type and the subject fields that satisfy it.
type conformanceRequirement struct {
	ID         string
	Clause     string
	Title      string
	Credential string
	Fields     []string
	// Expect maps a subject path to the exact value it must hold, for
	// requirements where mere presence is not evidence: a heartbeat reporting
	// an envelope breach is not evidence of staying inside the envelope.
	Expect map[string]any
	// Citation is the provenance of the Clause reference, and CitationNote
	// anything a reader should know about it, such as a conflict between
	// sources.
	Citation     string
	CitationNote string
}

// conformanceProfile is a named crosswalk from a regulation to the credentials
// that evidence it.
type conformanceProfile struct {
	Regime       string
	Version      string
	Requirements []conformanceRequirement
}

// Profile returns a built-in profile by id, or an error if it is unknown. The
// profiles live in the core; this reads one back from an empty report, so
// each requirement carries its id, clause, title and citation (the matching
// credential type and fields stay inside the core's checker).
func Profile(profileID string) (conformanceProfile, error) {
	v, err := rcallValue("conformance_profile", withParams(map[string]any{"profileId": profileID}))
	p, ok := v.(map[string]any)
	if err != nil || !ok {
		return conformanceProfile{}, errors.New("robotics: unknown conformance profile: " + profileID)
	}
	prof := conformanceProfile{}
	prof.Regime, _ = p["regime"].(string)
	prof.Version, _ = p["version"].(string)
	reqs, _ := p["requirements"].([]any)
	for _, raw := range reqs {
		r, _ := raw.(map[string]any)
		str := func(k string) string { v, _ := r[k].(string); return v }
		expect, _ := r["expect"].(map[string]any)
		if len(expect) == 0 {
			expect = nil
		}
		prof.Requirements = append(prof.Requirements, conformanceRequirement{
			ID: str("id"), Clause: str("clause"), Title: str("title"), Credential: str("credential"),
			Fields: toStrSlice(r["fields"]), Expect: expect, Citation: str("citation"), CitationNote: str("citationNote"),
		})
	}
	return prof, nil
}

// CheckConformance checks the presented credentials against the named profile and
// returns a deterministic report. Each requirement is satisfied when some
// presented credential matches its type and has every required field. The caller
// is expected to have verified the credentials' signatures first; this checks
// structure and coverage, not proofs.
//
// Every requirement carries the provenance of its clause citation, and the
// report totals them, so a result never reads as more authoritative about the
// regulation than its sources are.
//
// The report marshals to:
//
//	{
//	  "profileId", "regime", "version",
//	  "conforms": bool, "satisfiedCount", "totalCount",
//	  "citations": {"verified-primary", "unverified-secondary", "descriptive"},
//	  "requirements": [
//	    {"id", "clause", "title", "satisfied", "citation", "citationNote"?}
//	  ],
//	}
func CheckConformance(credentials []map[string]any, profileID string) (map[string]any, error) {
	return CheckConformanceFor(credentials, profileID, "")
}

// CheckConformanceFor is CheckConformance bound to one robot. When robotDID is
// not "", only credentials whose credentialSubject.id is that robot count, so
// another robot's credential mixed into the set cannot fill a gap, and the
// report carries "robotDid". Pass it whenever the set may hold more than one
// robot.
func CheckConformanceFor(credentials []map[string]any, profileID, robotDID string) (map[string]any, error) {
	report, err := rcallObject("check_conformance", map[string]any{
		"credentials": map[string]any{"credentials": anyMaps(credentials), "robotDid": optStr(robotDID)},
		"profileId":   profileID,
	})
	if err != nil {
		return nil, errors.New("robotics: " + err.Error())
	}
	return report, nil
}

// ReportDigest returns the multibase SHA-256 of the JCS-canonical report, for
// binding a report into an attestation. Every language canonicalizes
// identically, so the digest is the same byte string everywhere.
func ReportDigest(report map[string]any) (string, error) {
	return rcallString("report_digest", map[string]any{"report": jsonOrEmpty(report)})
}

// ---------------------------------------------------------------------------
// Signed conformance attestation
// ---------------------------------------------------------------------------

// BuildConformanceAttestationOptions configures BuildConformanceAttestation. A
// zero AttestedAt uses now; a zero ValidSeconds omits validUntil.
type BuildConformanceAttestationOptions struct {
	RobotDID     string
	Report       map[string]any
	ValidSeconds int
	AttestedAt   time.Time
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildConformanceAttestation builds a signed point-in-time conformance
// attestation for RobotDID over a report produced by CheckConformance. The signer
// is the robot, its owner, or an assessing authority. The report is embedded and
// bound by digest.
func BuildConformanceAttestation(s *signer.Signer, opts BuildConformanceAttestationOptions) (map[string]any, error) {
	p := map[string]any{"issuerDid": s.DID(), "robotDid": opts.RobotDID, "report": jsonOrEmpty(opts.Report)}
	if _, err := windowArgs(p, opts.AttestedAt, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(s, "build_conformance_attestation", withParams(p), opts.PostQuantum)
}

// VerifyConformanceAttestationOptions configures VerifyConformanceAttestation.
// RobotDID, when not "", pins the subject; a non-nil TrustedIssuers requires the
// issuer to be in it; a zero Now uses the host clock.
type VerifyConformanceAttestationOptions struct {
	RobotDID       string
	TrustedIssuers map[string]bool
	Now            time.Time
}

// VerifyConformanceAttestation verifies a conformance attestation: the proof
// bound to the issuer, validFrom present and the window current, the embedded
// report matches its bound digest, the summary fields (profileId, regime,
// conforms, satisfiedCount, totalCount) equal the embedded report's, and
// conforms is a boolean, and a report bound to a robot (robotDid) is about
// the attested subject. With no key source, a did:key issuer verifies only when
// it is in a non-empty TrustedIssuers set. Returns (ok, subject).
func VerifyConformanceAttestation(cred map[string]any, keys Keys, opts VerifyConformanceAttestationOptions) (bool, map[string]any) {
	return paramsSubject("verify_conformance_attestation_params", cred, keys, opts.Now, map[string]any{
		"robotDid": optStr(opts.RobotDID), "trustedIssuers": setList(opts.TrustedIssuers),
	})
}
