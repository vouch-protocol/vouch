// Robot accountable safety record (Phase 5.x), Go.
//
// Mirrors vouch/robotics/safety_record.py and the TypeScript SDK. Where the
// black box is an encrypted flight recorder for confidential telemetry, the
// safety ledger is its accountable, readable counterpart: an append-only,
// hash-linked, plaintext log of the safety-relevant events in a robot's life
// (incidents, near-misses, manual overrides, kill-switch triggers, envelope
// breaches, maintenance). The entries are plaintext on purpose, because their
// value is that an owner, an insurer, or a regulator can read and trust them.
// The chain is tamper-evident, so no entry can be altered or removed without
// detection.
//
// A RobotSafetyRecordCredential is an eddsa-jcs-2022 VC that summarizes a stretch
// of the ledger (counts by event type and by severity, the period covered, and
// the ledger head hash) into one portable, signed artifact that travels with the
// robot across owners and across organizations. The ledger reuses the black-box
// chain semantics (GenesisPrevHash, entryHash, VerifyBlackboxChain) so the two
// logs verify the same way.
package robotics

import (
	"strings"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Safety-record constants.
const (
	SafetyRecordType = "RobotSafetyRecordCredential"
	SafetyLogVersion = "1.0"
)

// SafetyEventTypes is the interoperable set of safety event types a verifier and
// an insurer can rely on. Implementers MAY use additional types.
var SafetyEventTypes = map[string]bool{
	"incident":        true,
	"near_miss":       true,
	"manual_override": true,
	"kill_switch":     true,
	"envelope_breach": true,
	"maintenance":     true,
}

// SafetySeverities are the severity bands, ordered from least to most serious.
var SafetySeverities = []string{"info", "low", "medium", "high", "critical"}

// SafetyError is returned for invalid safety events and summaries.
type SafetyError struct{ Msg string }

func (e *SafetyError) Error() string { return e.Msg }

// SafetyEventLog is an append-only, plaintext, hash-linked safety event ledger.
// Each appended entry carries a sequence number, a timestamp, the event type, a
// severity, optional details, and the hash of the previous entry, so the log is
// tamper-evident. Unlike the black box, entries are not encrypted: a safety
// record is meant to be read and trusted by third parties.
//
// The zero value is not usable; build one with NewSafetyEventLog.
type SafetyEventLog struct {
	GenesisPrevHash string
	entries         []map[string]any
	head            string
}

// NewSafetyEventLog builds a SafetyEventLog. An empty genesisPrevHash uses
// GenesisPrevHash (the black-box genesis: multibase of 32 zero bytes).
func NewSafetyEventLog(genesisPrevHash string) *SafetyEventLog {
	if genesisPrevHash == "" {
		genesisPrevHash = GenesisPrevHash
	}
	return &SafetyEventLog{GenesisPrevHash: genesisPrevHash, head: genesisPrevHash}
}

// AppendSafetyOptions configures SafetyEventLog.Append. Empty optional fields
// are omitted from the entry, matching the Python reference.
type AppendSafetyOptions struct {
	Severity  string         // "" defaults to "info"
	Details   map[string]any // nil omits the field
	Actor     string         // "" omits the field
	Timestamp string         // "" uses now
}

// Append appends one safety event and returns the new entry.
func (l *SafetyEventLog) Append(eventType string, opts AppendSafetyOptions) (map[string]any, error) {
	severity := opts.Severity
	if severity == "" {
		severity = "info"
	}
	ts := opts.Timestamp
	if ts == "" {
		ts = iso(time.Now().UTC())
	}
	res, err := rcallObject("safety_append_entry", withParams(map[string]any{
		"prevHash": l.head, "seq": len(l.entries), "eventType": eventType, "severity": severity,
		"details": jsonOrEmpty(opts.Details), "actor": optStr(opts.Actor), "timestamp": ts,
	}))
	if err != nil {
		return nil, &SafetyError{err.Error()}
	}
	entry, _ := res["entry"].(map[string]any)
	l.entries = append(l.entries, entry)
	l.head, _ = res["head"].(string)
	return entry, nil
}

// Head returns the current chain head hash.
func (l *SafetyEventLog) Head() string { return l.head }

// Entries returns a shallow copy of the entry list.
func (l *SafetyEventLog) Entries() []map[string]any {
	out := make([]map[string]any, len(l.entries))
	for i, e := range l.entries {
		c := make(map[string]any, len(e))
		for k, v := range e {
			c[k] = v
		}
		out[i] = c
	}
	return out
}

// Summarize produces a summary object for embedding in a safety-record
// credential, anchored to the current ledger head.
func (l *SafetyEventLog) Summarize() map[string]any {
	return SummarizeEntries(l.entries, l.head)
}

// VerifySafetyLog verifies the hash chain over the ledger entries. It is
// tamper-evident. An empty genesisPrevHash uses GenesisPrevHash.
func VerifySafetyLog(entries []map[string]any, genesisPrevHash string, limits ...Limits) ChainResult {
	return chainResultLimited("verify_safety_log", map[string]any{
		"entries": anyMaps(entries), "genesisPrevHash": optStr(genesisPrevHash),
	}, firstLimits(limits))
}

// SummarizeEntries summarizes ledger entries into counts by event type and by
// severity, the total event count, and (when head is non-empty) the ledger head
// hash that anchors the summary to a specific chain state.
func SummarizeEntries(entries []map[string]any, head string) map[string]any {
	out, err := rcallObject("summarize_entries", map[string]any{"entries": anyMaps(entries), "head": optStr(head)})
	if err != nil {
		return nil
	}
	return out
}

// ValidateSafetySummary checks the structure of a safety summary. It does not
// judge whether the values are acceptable.
func ValidateSafetySummary(summary map[string]any) error {
	if summary == nil {
		return &SafetyError{"summary must be an object"}
	}
	res, err := rcallObject("validate_safety_summary", map[string]any{"params": map[string]any{"summary": summary}})
	if err != nil {
		return &SafetyError{err.Error()}
	}
	if res["ok"] != true {
		reason, _ := res["reason"].(string)
		return &SafetyError{reason}
	}
	return nil
}

// BuildSafetyRecordOptions configures BuildSafetyRecord. A zero PeriodStart and
// PeriodEnd omit the period block; a zero ValidFrom uses now; a zero ValidSeconds
// omits validUntil.
type BuildSafetyRecordOptions struct {
	RobotDID     string
	Summary      map[string]any
	PeriodStart  time.Time
	PeriodEnd    time.Time
	ValidSeconds int
	ValidFrom    time.Time
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildSafetyRecord builds a signed RobotSafetyRecordCredential summarizing a
// robot's safety ledger. The issuer (an owner, an auditor, or the robot itself)
// attests the summary; Summary is produced by SafetyEventLog.Summarize or
// SummarizeEntries.
func BuildSafetyRecord(s *signer.Signer, opts BuildSafetyRecordOptions) (map[string]any, error) {
	p := map[string]any{
		"issuerDid": s.DID(), "robotDid": opts.RobotDID, "summary": jsonOrEmpty(opts.Summary),
		"periodStart": optTime(opts.PeriodStart), "periodEnd": optTime(opts.PeriodEnd),
	}
	if _, err := windowArgs(p, opts.ValidFrom, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	cred, err := build(s, "build_safety_record", withParams(p), opts.PostQuantum)
	if err != nil {
		return nil, &SafetyError{strings.TrimPrefix(err.Error(), "robotics: ")}
	}
	return cred, nil
}

// VerifySafetyRecordOptions configures VerifySafetyRecord. Entries, when
// non-nil, must link, end at the summary's logHead with exactly totalEvents
// entries, and reproduce the summary's counts. RobotDID, when not "", pins the
// subject. A non-nil TrustedIssuers requires the issuer to be in it. A summary
// is its issuer's own count, so without Entries to recount it the record is
// accepted only when TrustedIssuers names its issuer. A zero Now uses the host
// clock.
type VerifySafetyRecordOptions struct {
	Entries        []map[string]any
	RobotDID       string
	TrustedIssuers map[string]bool
	Now            time.Time
}

// VerifySafetyRecord verifies a RobotSafetyRecordCredential: the proof bound to
// the issuer, validFrom present and the window current, and the structural
// validity of the embedded summary, plus the checks in opts. Returns
// (ok, subject).
func VerifySafetyRecord(cred map[string]any, keys Keys, opts VerifySafetyRecordOptions) (bool, map[string]any) {
	extra := map[string]any{"robotDid": optStr(opts.RobotDID), "trustedIssuers": setList(opts.TrustedIssuers)}
	if opts.Entries != nil {
		extra["entries"] = anyMaps(opts.Entries)
	}
	return paramsSubject("verify_safety_record_params", cred, keys, opts.Now, extra)
}
