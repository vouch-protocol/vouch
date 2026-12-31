// Halos safety-evidence recorder (NVIDIA Halos integration), Go.
//
// Mirrors vouch/robotics/halos.py. NVIDIA Halos certifies that a robot's stack
// is functionally safe and secure by design. It does not, on its own, produce a
// verifiable record of what a specific robot did, or bind that record to the
// robot's identity. This file is the evidence layer that sits under a
// Halos-certified stack.
//
// A SafetyEventRecorder captures the safety-relevant event stream produced by
// the Halos Outside-In Safety Blueprint components (the Safety AI Monitor, the
// Safety Event Integrator, the Safety Decision Maker, and the sensor input
// pipeline), plus emergency stops and operator actions, into the tamper-evident,
// encrypted black-box. The robot then signs a HalosSafetyEvidenceCredential that
// seals the black-box chain head and entry count and binds them to the robot's
// identity and to the exact Halos stack elements it ran on.
//
// A verifier that holds the sealed credential and the entries confirms, without
// the black-box key, that the record is unaltered, has not been truncated or
// extended since it was sealed, is attributable to that specific robot, and
// names the certified Halos configuration it was produced on. This composes the
// existing black-box and robot-identity primitives and adds no new cryptography.
package robotics

import (
	"strings"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// HalosSafetyEvidenceType is the credential type for a sealed Halos record.
const HalosSafetyEvidenceType = "HalosSafetyEvidenceCredential"

// HalosEventSources is the set of safety-relevant event producers in a
// Halos-certified stack: the four Outside-In Safety Blueprint components, plus
// an emergency stop and an operator action. A recorder rejects any event from a
// source outside this set, so the record maps to a known part of the stack.
var HalosEventSources = map[string]bool{
	"SIPP":     true, // Sensor Input Processing Pipeline
	"SAIM":     true, // Safety AI Monitor
	"SEI":      true, // Safety Event Integrator
	"SDM":      true, // Safety Decision Maker (IGX Functional Safety Island)
	"estop":    true, // emergency stop
	"operator": true, // human operator action
}

// HalosError is returned for invalid Halos safety-evidence input.
type HalosError struct{ Msg string }

func (e *HalosError) Error() string { return e.Msg }

// SafetyEventRecorder records the Halos safety-event stream into the
// tamper-evident black-box. It wraps a BlackBoxLog: each recorded event is
// encrypted and hash-linked, so the stream is confidential yet tamper-evident.
// The key is 32 bytes (AES-256).
type SafetyEventRecorder struct {
	log *BlackBoxLog
}

// NewSafetyEventRecorder builds a recorder over a fresh black-box. The key is 32
// bytes (AES-256).
func NewSafetyEventRecorder(key []byte) (*SafetyEventRecorder, error) {
	log, err := NewBlackBoxLog(key, "")
	if err != nil {
		return nil, err
	}
	return &SafetyEventRecorder{log: log}, nil
}

// Record records one safety event from a named Halos stack source. An empty
// timestamp uses now. A nil detail records an empty object.
func (r *SafetyEventRecorder) Record(source, event string, detail map[string]any, timestamp string) (map[string]any, error) {
	if !HalosEventSources[source] {
		return nil, &HalosError{"unknown Halos event source: " + source}
	}
	if detail == nil {
		detail = map[string]any{}
	}
	payload := map[string]any{"source": source, "detail": detail}
	return r.log.Append(event, payload, timestamp)
}

// Head returns the current black-box chain head hash.
func (r *SafetyEventRecorder) Head() string { return r.log.Head() }

// Count returns the number of recorded entries.
func (r *SafetyEventRecorder) Count() int { return len(r.log.entries) }

// Entries returns a shallow copy of the recorded entries.
func (r *SafetyEventRecorder) Entries() []map[string]any { return r.log.Entries() }

// OpenEntry decrypts one entry with this recorder's black-box key.
func (r *SafetyEventRecorder) OpenEntry(entry map[string]any) (map[string]any, error) {
	return r.log.OpenEntry(entry)
}

// BuildSafetyEvidenceOptions configures BuildSafetyEvidence. Pass either
// Recorder, or both BlackboxHead and an EntryCount via HasEntryCount.
type BuildSafetyEvidenceOptions struct {
	HalosStack map[string]any    // required certified Halos configuration
	Window     map[string]string // required {"from": iso, "to": iso}

	Recorder      *SafetyEventRecorder // source of head and count
	BlackboxHead  string               // explicit head when Recorder is nil
	EntryCount    int                  // explicit count when Recorder is nil
	HasEntryCount bool                 // set when EntryCount is supplied explicitly

	RobotIdentity string    // optional reference to the robot's identity credential
	ValidSeconds  int       // 0 omits validUntil
	ValidFrom     time.Time // zero uses now
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildSafetyEvidence seals a robot's Halos safety-event record into a signed
// HalosSafetyEvidenceCredential. The robot signs a credential that binds the
// black-box chain head and entry count to its identity, to the Halos stack
// elements it ran on, and to the time window.
func BuildSafetyEvidence(robotSigner *signer.Signer, opts BuildSafetyEvidenceOptions) (map[string]any, error) {
	var head string
	var count int
	if opts.Recorder != nil {
		head = opts.Recorder.Head()
		count = opts.Recorder.Count()
	} else {
		if opts.BlackboxHead == "" || !opts.HasEntryCount {
			return nil, &HalosError{"pass a recorder, or both blackbox_head and entry_count"}
		}
		head = opts.BlackboxHead
		count = opts.EntryCount
	}
	if count < 0 {
		return nil, &HalosError{"entry_count cannot be negative"}
	}
	issued := opts.ValidFrom
	if issued.IsZero() {
		issued = time.Now().UTC()
	}
	window := map[string]any{}
	for k, v := range opts.Window {
		window[k] = v
	}
	p := map[string]any{
		"robotDid": robotSigner.DID(), "halosStack": jsonOrEmpty(opts.HalosStack), "window": window,
		"blackboxHead": head, "entryCount": count, "robotIdentity": optStr(opts.RobotIdentity),
		"validFrom": iso(issued), "created": iso(issued),
	}
	if opts.ValidSeconds != 0 {
		p["validSeconds"] = opts.ValidSeconds
	}
	cred, err := build(robotSigner, "build_safety_evidence", withParams(p), opts.PostQuantum)
	if err != nil {
		return nil, &HalosError{strings.TrimPrefix(err.Error(), "robotics: ")}
	}
	return cred, nil
}

// VerifySafetyEvidenceOptions configures VerifySafetyEvidence. When Entries is
// non-nil, the black-box chain is checked against the sealed head and count. A
// zero Now uses the host clock.
type VerifySafetyEvidenceOptions struct {
	Entries []map[string]any
	Now     time.Time
}

// VerifySafetyEvidence verifies a HalosSafetyEvidenceCredential: the proof
// bound to the robot as issuer (who must also be credentialSubject.id),
// validFrom present and the window current, and entryCount a non-negative
// integer. When Entries are supplied, it also checks that the black-box chain
// is intact, that its length matches the sealed entry count, and that its head
// matches the sealed head, so a truncated, extended, reordered, or tampered
// record is rejected. Returns (ok, subject).
func VerifySafetyEvidence(cred map[string]any, robotKeys Keys, opts VerifySafetyEvidenceOptions) (bool, map[string]any) {
	req, ok := singleKey(cred, robotKeys, "robotPub")
	if !ok || cred == nil {
		return false, nil
	}
	req["credential"] = cred
	req["now"] = nowArg(opts.Now)
	if opts.Entries != nil {
		req["entries"] = anyMaps(opts.Entries)
	}
	res, err := rcallObject("verify_safety_evidence", req)
	if err != nil || res["ok"] != true {
		return false, nil
	}
	if own, ok := cred["credentialSubject"].(map[string]any); ok {
		return true, own
	}
	sub, _ := res["subject"].(map[string]any)
	return true, sub
}
