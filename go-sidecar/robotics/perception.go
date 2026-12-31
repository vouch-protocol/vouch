// Robot perception provenance (Phase 5.x), Go.
//
// Mirrors vouch/robotics/perception.py and the TypeScript SDK. A robot's
// cameras, lidar, radar, and microphones produce the evidence it acts on. This
// module signs the provenance of each captured frame at capture time: a record
// binding the frame's hash, the sensor that produced it, the modality, the
// capture time, and the robot's DID. The records are hash-linked into an
// append-only chain, so the sequence of what the robot perceived is
// tamper-evident, and a signed attestation anchors a frame (or a segment of
// frames, via the chain head) to the robot's key.
//
// The frames themselves are not carried here, only their hashes, so the log
// stays small and the raw sensor data can live wherever the deployment keeps
// it. A verifier with the frame recomputes its hash and checks it against the
// record. This is the open layer: the robot signs frame hashes in software,
// reusing the black-box chain semantics (GenesisPrevHash, entryHash,
// VerifyBlackboxChain) so the logs verify the same way.
package robotics

import (
	"strings"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Perception constants.
const (
	PerceptionType       = "PerceptionProvenanceCredential"
	PerceptionLogVersion = "1.0"
)

// PerceptionModalities is the interoperable set of sensor modalities a verifier
// can rely on. Implementers MAY use additional values.
var PerceptionModalities = map[string]bool{
	"camera":  true,
	"lidar":   true,
	"radar":   true,
	"depth":   true,
	"audio":   true,
	"thermal": true,
}

// PerceptionError is returned for invalid perception records and attestations.
type PerceptionError struct{ Msg string }

func (e *PerceptionError) Error() string { return e.Msg }

// HashFrame returns the multibase (base64url) SHA-256 of a raw sensor frame.
func HashFrame(frame []byte) string {
	h, _ := rcallString("hash_frame", map[string]any{"frame": b64(frame)})
	return h
}

// PerceptionLog is an append-only, hash-linked log of sensor-frame provenance
// records. Each entry carries a sequence number, a timestamp, the sensor id,
// the modality, the frame hash, and the hash of the previous entry, so the
// sequence of perceived frames is tamper-evident. The frames are not stored;
// only their hashes are.
//
// The zero value is not usable; build one with NewPerceptionLog.
type PerceptionLog struct {
	GenesisPrevHash string
	entries         []map[string]any
	head            string
}

// NewPerceptionLog builds a PerceptionLog. An empty genesisPrevHash uses
// GenesisPrevHash (the black-box genesis: multibase of 32 zero bytes).
func NewPerceptionLog(genesisPrevHash string) *PerceptionLog {
	if genesisPrevHash == "" {
		genesisPrevHash = GenesisPrevHash
	}
	return &PerceptionLog{GenesisPrevHash: genesisPrevHash, head: genesisPrevHash}
}

// RecordOptions configures PerceptionLog.Record. Provide either Frame (it is
// hashed) or a precomputed FrameHash, not both. An empty Timestamp uses now.
type RecordOptions struct {
	SensorID  string
	Modality  string
	Frame     []byte // nil uses FrameHash
	FrameHash string // ignored when Frame is non-nil
	Timestamp string // "" uses now
}

// Record appends one frame-provenance record and returns it.
func (l *PerceptionLog) Record(opts RecordOptions) (map[string]any, error) {
	ts := opts.Timestamp
	if ts == "" {
		ts = iso(time.Now().UTC())
	}
	p := map[string]any{
		"prevHash": l.head, "seq": len(l.entries), "sensorId": opts.SensorID, "modality": opts.Modality,
		"frameHash": optStr(opts.FrameHash), "timestamp": ts,
	}
	if opts.Frame != nil {
		p["frameMb"] = mb64(opts.Frame)
	}
	res, err := rcallObject("perception_record_entry", withParams(p))
	if err != nil {
		return nil, &PerceptionError{err.Error()}
	}
	entry, _ := res["entry"].(map[string]any)
	l.entries = append(l.entries, entry)
	l.head, _ = res["head"].(string)
	return entry, nil
}

// Append appends one frame-provenance record and returns it. It is Record by
// the name the black-box and safety logs use. It calls Record, so both give
// the same entry.
func (l *PerceptionLog) Append(opts RecordOptions) (map[string]any, error) {
	return l.Record(opts)
}

// Count returns the number of recorded frames.
func (l *PerceptionLog) Count() int { return len(l.entries) }

// Head returns the current chain head hash.
func (l *PerceptionLog) Head() string { return l.head }

// Entries returns a shallow copy of the entry list.
func (l *PerceptionLog) Entries() []map[string]any {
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

// VerifyPerceptionLog verifies the hash chain over the perception log entries.
// It is tamper-evident. An empty genesisPrevHash uses GenesisPrevHash.
func VerifyPerceptionLog(entries []map[string]any, genesisPrevHash string, limits ...Limits) ChainResult {
	return chainResultLimited("verify_perception_log", map[string]any{
		"entries": anyMaps(entries), "genesisPrevHash": optStr(genesisPrevHash),
	}, firstLimits(limits))
}

// BuildPerceptionOptions configures BuildPerceptionAttestation. A zero CapturedAt
// uses the issue time; a zero ValidFrom uses now; a zero ValidSeconds omits
// validUntil; an empty LogHead omits the field.
type BuildPerceptionOptions struct {
	RobotDID     string
	SensorID     string
	Modality     string
	FrameHash    string
	CapturedAt   time.Time
	LogHead      string
	LogCount     *int // the number of log entries up to LogHead; nil omits it
	ValidSeconds int
	ValidFrom    time.Time
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildPerceptionAttestation builds a signed PerceptionProvenanceCredential
// attesting that a robot's sensor captured a specific frame. When LogHead is
// supplied, the attestation also anchors the segment of frames up to that chain
// head.
func BuildPerceptionAttestation(s *signer.Signer, opts BuildPerceptionOptions) (map[string]any, error) {
	p := map[string]any{
		"robotDid": opts.RobotDID, "sensorId": opts.SensorID, "modality": opts.Modality,
		"frameHash": opts.FrameHash, "capturedAt": optTime(opts.CapturedAt), "logHead": optStr(opts.LogHead),
	}
	if opts.LogCount != nil {
		p["logCount"] = *opts.LogCount
	}
	if _, err := windowArgs(p, opts.ValidFrom, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	cred, err := build(s, "build_perception_attestation", withParams(p), opts.PostQuantum)
	if err != nil {
		return nil, &PerceptionError{strings.TrimPrefix(err.Error(), "robotics: ")}
	}
	return cred, nil
}

// VerifyPerceptionAttestation verifies a PerceptionProvenanceCredential: the
// proof bound to the robot as issuer (who must also be credentialSubject.id),
// validFrom present and the window current at now (zero = host clock), a
// non-empty frameHash and a known modality, and, when the raw frame is
// supplied, that its hash reproduces frameHash. Returns (ok, credentialSubject).
func VerifyPerceptionAttestation(cred map[string]any, keys Keys, frame []byte, now time.Time) (bool, map[string]any) {
	req, ok := singleKey(cred, keys, "publicKey")
	if !ok {
		return false, nil
	}
	if frame != nil {
		req["frameMb"] = mb64(frame)
	}
	return verifiedSubject("verify_perception_attestation", with(req, "credential", jsonOrEmpty(cred), "now", nowArg(now)), cred)
}

// VerifyPerceptionSegment verifies a perception log segment against a signed
// attestation that anchors it: the attestation must verify and carry logHead
// and logCount, and the entries must link and end at that head with exactly
// that many entries.
func VerifyPerceptionSegment(entries []map[string]any, att map[string]any, keys Keys, genesisPrevHash string, now time.Time) ChainResult {
	req, ok := singleKey(att, keys, "publicKey")
	if !ok {
		return ChainResult{false, "attestation does not verify"}
	}
	return chainResult("verify_perception_segment", with(req, "now", nowArg(now), "params", map[string]any{
		"entries": anyMaps(entries), "attestation": jsonOrEmpty(att), "genesisPrevHash": optStr(genesisPrevHash),
	}))
}
