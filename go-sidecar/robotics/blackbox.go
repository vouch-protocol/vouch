// Robot black-box log and kill-switch credential (Phase 5.5), Go.
//
// Mirrors vouch/robotics/blackbox.py and the TypeScript SDK. The black box is an
// append-only, AES-256-GCM-encrypted, hash-linked event log: payloads are
// confidential, the chain is tamper-evident without the key, and only the key
// opens the payloads. The encrypted blob is nonce(12) || ciphertext || tag(16),
// the same layout Python's AESGCM and Go's cipher.AEAD.Seal produce, so a
// Python- or TypeScript-written entry decrypts here and the JCS hash chain
// verifies across languages.
//
// The kill-switch credential is a verifiable emergency stop proving who issued it
// and, with an authority allowlist, that only an attested authority can trigger it.
package robotics

import (
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Kill-switch and black-box constants.
const (
	KillSwitchType = "KillSwitchCredential"
	// BlackboxVersion entries bind their header (every field but the
	// ciphertext and the hash) into AES-GCM as associated data.
	BlackboxVersion = "1.1"
	// BlackboxLegacyVersion entries were written without associated data and
	// still open.
	BlackboxLegacyVersion = "1.0"
	// BlackboxHeadType is a signed black-box head: entry count plus last hash.
	BlackboxHeadType = "BlackBoxHeadCredential"
	// MaxLogBytes caps a log handed to a verifier (before canonicalization).
	MaxLogBytes   = 64 * 1024 * 1024
	EmergencyStop = "emergency_stop"
)

// GenesisPrevHash is the prevHash of the first entry: multibase of 32 zero bytes.
var GenesisPrevHash = mb64(make([]byte, 32))

// BlackBoxError is returned for black-box failures (bad key, short ciphertext,
// failed decryption).
type BlackBoxError struct{ Msg string }

func (e *BlackBoxError) Error() string { return e.Msg }

// BlackBoxLog is an append-only, encrypted, hash-linked event log. The key is 32
// bytes (AES-256).
type BlackBoxLog struct {
	GenesisPrevHash string
	key             []byte
	entries         []map[string]any
	head            string
}

// NewBlackBoxLog builds a BlackBoxLog. An empty genesisPrevHash uses GenesisPrevHash.
func NewBlackBoxLog(key []byte, genesisPrevHash string) (*BlackBoxLog, error) {
	if len(key) != 32 {
		return nil, &BlackBoxError{"key must be 32 bytes (AES-256)"}
	}
	if genesisPrevHash == "" {
		genesisPrevHash = GenesisPrevHash
	}
	k := make([]byte, len(key))
	copy(k, key)
	return &BlackBoxLog{GenesisPrevHash: genesisPrevHash, key: k, head: genesisPrevHash}, nil
}

// Append encrypts payload, links it to the chain head, and returns the new entry.
// An empty timestamp uses now.
func (b *BlackBoxLog) Append(event string, payload map[string]any, timestamp string) (map[string]any, error) {
	ts := timestamp
	if ts == "" {
		ts = iso(time.Now().UTC())
	}
	entry, err := rcallObject("blackbox_append_entry", map[string]any{
		"key": b64(b.key), "seq": len(b.entries), "event": event,
		"payload": jsonOrEmpty(payload), "timestamp": ts, "prevHash": b.head,
	})
	if err != nil {
		return nil, &BlackBoxError{err.Error()}
	}
	h, _ := entry["entryHash"].(string)
	b.entries = append(b.entries, entry)
	b.head = h
	return entry, nil
}

// Head returns the current chain head hash.
func (b *BlackBoxLog) Head() string { return b.head }

// Count returns the number of entries.
func (b *BlackBoxLog) Count() int { return len(b.entries) }

// Entries returns a shallow copy of the entry list.
func (b *BlackBoxLog) Entries() []map[string]any {
	out := make([]map[string]any, len(b.entries))
	for i, e := range b.entries {
		c := make(map[string]any, len(e))
		for k, v := range e {
			c[k] = v
		}
		out[i] = c
	}
	return out
}

// OpenEntry decrypts a black-box entry with this log's key.
func (b *BlackBoxLog) OpenEntry(entry map[string]any) (map[string]any, error) {
	return OpenEntry(entry, b.key)
}

// OpenEntry decrypts a black-box entry payload and returns the original object.
// A version 1.1 entry opens with its header as associated data, so a changed
// label, time, sequence number or link fails to decrypt; a 1.0 entry was
// written before the header was bound and opens without it.
func OpenEntry(entry map[string]any, key []byte) (map[string]any, error) {
	v, err := rcallPlain("blackbox_open_entry", map[string]any{"entry": jsonOrEmpty(entry), "key": b64(key)})
	if err != nil {
		return nil, &BlackBoxError{err.Error()}
	}
	payload, ok := v.(map[string]any)
	if !ok {
		return nil, &BlackBoxError{"payload decode failed: not an object"}
	}
	return payload, nil
}

// ChainResult is the outcome of VerifyBlackboxChain.
type ChainResult struct {
	OK     bool
	Reason string
}

// VerifyBlackboxChain verifies the hash chain over the (still-encrypted) entries.
// It is tamper-evident without the key. An empty genesisPrevHash uses
// GenesisPrevHash. Optional limits raise or lower the input limit.
func VerifyBlackboxChain(entries []map[string]any, genesisPrevHash string, limits ...Limits) ChainResult {
	return chainResultLimited("verify_blackbox_chain", map[string]any{
		"entries": anyMaps(entries), "genesisPrevHash": optStr(genesisPrevHash),
	}, firstLimits(limits))
}

// chainResult runs a facade that answers {ok, reason}.
func chainResult(name string, req map[string]any) ChainResult {
	return chainResultLimited(name, req, nil)
}

// chainResultLimited is chainResult under the caller's limits.
func chainResultLimited(name string, req map[string]any, limits *Limits) ChainResult {
	res, err := rcallObjectLimited(name, req, limits)
	if err != nil {
		return ChainResult{false, err.Error()}
	}
	reason, _ := res["reason"].(string)
	return ChainResult{OK: res["ok"] == true, Reason: reason}
}

// optStr is s, or nil (absent) when it is empty.
func optStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// jsonOrEmpty keeps a nil map as JSON null.
func jsonOrEmpty(m map[string]any) any {
	if m == nil {
		return nil
	}
	return m
}

// VerifyChainAgainstHead verifies the hash links AND that the log ends at a
// known head: head and count come from something signed (a head credential, a
// safety-record summary, a perception attestation). A log cut short, extended
// or rebuilt does not end at that head with that many entries.
func VerifyChainAgainstHead(entries []map[string]any, head, count any, genesisPrevHash string, limits ...Limits) ChainResult {
	return chainResultLimited("verify_chain_against_head", map[string]any{"params": map[string]any{
		"entries": anyMaps(entries), "head": head, "count": count, "genesisPrevHash": optStr(genesisPrevHash),
	}}, firstLimits(limits))
}

// BuildBlackboxHead signs the head of a black-box log (entry count plus last
// hash). The robot is the issuer and the subject. A zero validFrom uses now; a
// zero validSeconds omits validUntil.
func BuildBlackboxHead(robotSigner *signer.Signer, head string, entryCount int, validFrom time.Time, validSeconds int, how ...Signing) (map[string]any, error) {
	p := map[string]any{"robotDid": robotSigner.DID(), "logHead": head, "entryCount": entryCount}
	if validFrom.IsZero() {
		validFrom = time.Now().UTC()
	}
	p["validFrom"] = iso(validFrom)
	if validSeconds > 0 {
		p["validUntil"] = iso(validFrom.Add(time.Duration(validSeconds) * time.Second))
	}
	return build(robotSigner, "build_blackbox_head", withParams(p), signing(how))
}

// VerifyBlackboxHead verifies a log against the robot's signed head: the head
// credential must verify bound to the robot as issuer and subject, and the log
// must link and end at the signed head with exactly the signed number of
// entries. A zero now uses the host clock.
func VerifyBlackboxHead(cred map[string]any, robotKeys Keys, entries []map[string]any, genesisPrevHash string, now time.Time, limits ...Limits) ChainResult {
	req, ok := singleKey(cred, robotKeys, "robotPub")
	if !ok {
		return ChainResult{false, "no key for the robot"}
	}
	return chainResultLimited("verify_blackbox_head", with(req, "now", nowArg(now), "params", map[string]any{
		"head": jsonOrEmpty(cred), "entries": anyMaps(entries), "genesisPrevHash": optStr(genesisPrevHash),
	}), firstLimits(limits))
}

// ---------------------------------------------------------------------------
// Kill-switch credential
// ---------------------------------------------------------------------------

// BuildKillswitchOptions configures BuildKillswitchCredential.
type BuildKillswitchOptions struct {
	Target       string
	Reason       string
	Command      string   // "" defaults to EmergencyStop
	Scope        []string // nil omits the field
	ValidSeconds int      // 0 omits validUntil
	ValidFrom    time.Time
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildKillswitchCredential builds a signed KillSwitchCredential proving who
// issued an emergency stop.
func BuildKillswitchCredential(authority *signer.Signer, opts BuildKillswitchOptions) (map[string]any, error) {
	p := map[string]any{
		"issuerDid": authority.DID(), "target": opts.Target, "reason": opts.Reason, "command": optStr(opts.Command),
	}
	if opts.Scope != nil {
		p["scope"] = strsToAny(opts.Scope)
	}
	if _, err := windowArgs(p, opts.ValidFrom, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(authority, "build_killswitch_credential", withParams(p), opts.PostQuantum)
}

// VerifyKillswitchCredential verifies a KillSwitchCredential bound to its
// issuer, with validFrom present and the window current at now (zero = host
// clock). When trustedAuthorities is non-nil, the issuer DID MUST be in it, so
// only an attested authority can trigger the stop; issuedBy, when present,
// must be the issuer. Returns (ok, credentialSubject).
func VerifyKillswitchCredential(cred map[string]any, keys Keys, trustedAuthorities map[string]bool, now time.Time) (bool, map[string]any) {
	req, ok := singleKey(cred, keys, "publicKey")
	if !ok {
		return false, nil
	}
	if trustedAuthorities != nil {
		req["trustedAuthorities"] = setList(trustedAuthorities)
	}
	return verifiedSubject("verify_killswitch_credential", with(req, "credential", jsonOrEmpty(cred), "now", nowArg(now)), cred)
}
