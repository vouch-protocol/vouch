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
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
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

// entryAAD is the entry header bound into AES-GCM: JCS of every field but the
// ciphertext and the entry hash.
func entryAAD(entry map[string]any) ([]byte, error) {
	header := make(map[string]any, len(entry))
	for k, v := range entry {
		if k != "ciphertext" && k != "entryHash" {
			header[k] = v
		}
	}
	return signer.Canonicalize(header)
}

// GenesisPrevHash is the prevHash of the first entry: multibase of 32 zero bytes.
var GenesisPrevHash = mb64(make([]byte, 32))

// BlackBoxError is returned for black-box failures (bad key, short ciphertext,
// failed decryption).
type BlackBoxError struct{ Msg string }

func (e *BlackBoxError) Error() string { return e.Msg }

// entryHash is the multibase SHA-256 over the JCS-canonical entry body, excluding
// the entryHash field itself.
func entryHash(body map[string]any) (string, error) {
	clean := make(map[string]any, len(body))
	for k, v := range body {
		if k != "entryHash" {
			clean[k] = v
		}
	}
	canon, err := signer.Canonicalize(clean)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return mb64(sum[:]), nil
}

// BlackBoxLog is an append-only, encrypted, hash-linked event log. The key is 32
// bytes (AES-256).
type BlackBoxLog struct {
	GenesisPrevHash string
	key             []byte
	gcm             cipher.AEAD
	entries         []map[string]any
	head            string
}

// NewBlackBoxLog builds a BlackBoxLog. An empty genesisPrevHash uses GenesisPrevHash.
func NewBlackBoxLog(key []byte, genesisPrevHash string) (*BlackBoxLog, error) {
	if len(key) != 32 {
		return nil, &BlackBoxError{"key must be 32 bytes (AES-256)"}
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if genesisPrevHash == "" {
		genesisPrevHash = GenesisPrevHash
	}
	k := make([]byte, len(key))
	copy(k, key)
	return &BlackBoxLog{
		GenesisPrevHash: genesisPrevHash,
		key:             k,
		gcm:             gcm,
		head:            genesisPrevHash,
	}, nil
}

// Append encrypts payload, links it to the chain head, and returns the new entry.
// An empty timestamp uses now.
func (b *BlackBoxLog) Append(event string, payload map[string]any, timestamp string) (map[string]any, error) {
	nonce := make([]byte, b.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	plaintext, err := signer.Canonicalize(payload)
	if err != nil {
		return nil, err
	}
	ts := timestamp
	if ts == "" {
		ts = iso(time.Now().UTC())
	}
	body := map[string]any{
		"version":   BlackboxVersion,
		"seq":       len(b.entries),
		"timestamp": ts,
		"event":     event,
		"prevHash":  b.head,
	}
	aad, err := entryAAD(body)
	if err != nil {
		return nil, err
	}
	// Seal returns ciphertext || tag; prepend the nonce for the on-disk layout.
	sealed := b.gcm.Seal(nil, nonce, plaintext, aad)
	blob := make([]byte, 0, len(nonce)+len(sealed))
	blob = append(blob, nonce...)
	blob = append(blob, sealed...)
	body["ciphertext"] = mb64(blob)
	h, err := entryHash(body)
	if err != nil {
		return nil, err
	}
	body["entryHash"] = h
	b.entries = append(b.entries, body)
	b.head = h
	return body, nil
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
	ctField, ok := entry["ciphertext"].(string)
	if !ok {
		return nil, &BlackBoxError{"entry has no ciphertext"}
	}
	var aad []byte
	switch entry["version"] {
	case BlackboxVersion:
		a, err := entryAAD(entry)
		if err != nil {
			return nil, err
		}
		aad = a
	case BlackboxLegacyVersion:
	default:
		return nil, &BlackBoxError{fmt.Sprintf("unsupported black-box entry version %v", entry["version"])}
	}
	blob, err := unmb64(ctField)
	if err != nil {
		return nil, &BlackBoxError{"invalid ciphertext encoding: " + err.Error()}
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(blob) < ns+gcm.Overhead() {
		return nil, &BlackBoxError{"ciphertext too short"}
	}
	nonce := blob[:ns]
	pt, err := gcm.Open(nil, nonce, blob[ns:], aad)
	if err != nil {
		return nil, &BlackBoxError{"decryption failed: " + err.Error()}
	}
	var payload map[string]any
	if err := json.Unmarshal(pt, &payload); err != nil {
		return nil, &BlackBoxError{"payload decode failed: " + err.Error()}
	}
	return payload, nil
}

// ChainResult is the outcome of VerifyBlackboxChain.
type ChainResult struct {
	OK     bool
	Reason string
}

// VerifyBlackboxChain verifies the hash chain over the (still-encrypted) entries.
// It is tamper-evident without the key. An empty genesisPrevHash uses GenesisPrevHash.
func VerifyBlackboxChain(entries []map[string]any, genesisPrevHash string) ChainResult {
	if genesisPrevHash == "" {
		genesisPrevHash = GenesisPrevHash
	}
	prev := genesisPrevHash
	asList := make([]any, len(entries))
	for i, e := range entries {
		if e == nil {
			return ChainResult{false, fmt.Sprintf("entry %d is not an object", i)}
		}
		asList[i] = map[string]any(e)
	}
	if r := InputTooLarge(asList, MaxLogBytes); r != "" {
		return ChainResult{false, r}
	}
	for i, entry := range entries {
		if seq, ok := StrictInt(entry["seq"]); !ok || seq != int64(i) {
			return ChainResult{false, fmt.Sprintf("entry %d seq mismatch", i)}
		}
		if ph, _ := entry["prevHash"].(string); ph != prev {
			return ChainResult{false, fmt.Sprintf("entry %d prevHash does not link", i)}
		}
		want, err := entryHash(entry)
		if err != nil {
			return ChainResult{false, fmt.Sprintf("entry %d hash error", i)}
		}
		eh, _ := entry["entryHash"].(string)
		if eh != want {
			return ChainResult{false, fmt.Sprintf("entry %d entryHash mismatch (tampered)", i)}
		}
		prev = eh
	}
	return ChainResult{OK: true}
}

// VerifyChainAgainstHead verifies the hash links AND that the log ends at a
// known head: head and count come from something signed (a head credential, a
// safety-record summary, a perception attestation). A log cut short, extended
// or rebuilt does not end at that head with that many entries.
func VerifyChainAgainstHead(entries []map[string]any, head, count any, genesisPrevHash string) ChainResult {
	res := VerifyBlackboxChain(entries, genesisPrevHash)
	if !res.OK {
		return res
	}
	n, ok := StrictInt(count)
	if !ok || n < 0 {
		return ChainResult{false, "anchored count is not a non-negative integer"}
	}
	if int64(len(entries)) != n {
		return ChainResult{false, fmt.Sprintf("log has %d entries, the signed head says %d", len(entries), n)}
	}
	last := genesisPrevHash
	if last == "" {
		last = GenesisPrevHash
	}
	if len(entries) > 0 {
		last, _ = entries[len(entries)-1]["entryHash"].(string)
	}
	if h, ok := head.(string); !ok || h != last {
		return ChainResult{false, "log does not end at the signed head"}
	}
	return ChainResult{OK: true}
}

// BuildBlackboxHead signs the head of a black-box log (entry count plus last
// hash). The robot is the issuer and the subject. A zero validFrom uses now; a
// zero validSeconds omits validUntil.
func BuildBlackboxHead(robotSigner *signer.Signer, head string, entryCount int, validFrom time.Time, validSeconds int) (map[string]any, error) {
	if validFrom.IsZero() {
		validFrom = time.Now().UTC()
	}
	did := robotSigner.DID()
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", BlackboxHeadType},
		"issuer":            did,
		"validFrom":         iso(validFrom),
		"credentialSubject": map[string]any{"id": did, "logHead": head, "entryCount": entryCount},
	}
	if validSeconds > 0 {
		cred["validUntil"] = iso(validFrom.Add(time.Duration(validSeconds) * time.Second))
	}
	return robotSigner.AttachProof(cred)
}

// VerifyBlackboxHead verifies a log against the robot's signed head: the head
// credential must verify bound to the robot as issuer and subject, and the log
// must link and end at the signed head with exactly the signed number of
// entries. A zero now uses the host clock.
func VerifyBlackboxHead(cred map[string]any, robotKeys Keys, entries []map[string]any, genesisPrevHash string, now time.Time) ChainResult {
	r := verifyBound(cred, robotKeys, BlackboxHeadType, WindowFromRequired, now)
	if !r.OK {
		return ChainResult{false, r.Reason}
	}
	if !selfAttested(r) {
		return ChainResult{false, "head is not issued by the robot it describes"}
	}
	return VerifyChainAgainstHead(entries, r.Subject["logHead"], r.Subject["entryCount"], genesisPrevHash)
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
}

// BuildKillswitchCredential builds a signed KillSwitchCredential proving who
// issued an emergency stop.
func BuildKillswitchCredential(authority *signer.Signer, opts BuildKillswitchOptions) (map[string]any, error) {
	issued := opts.ValidFrom
	if issued.IsZero() {
		issued = time.Now().UTC()
	}
	command := opts.Command
	if command == "" {
		command = EmergencyStop
	}
	subject := map[string]any{
		"id":       opts.Target,
		"command":  command,
		"reason":   opts.Reason,
		"issuedBy": authority.DID(),
	}
	if opts.Scope != nil {
		subject["scope"] = strsToAny(opts.Scope)
	}
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", KillSwitchType},
		"issuer":            authority.DID(),
		"validFrom":         iso(issued),
		"credentialSubject": subject,
	}
	if err := signer.CheckLifetime(opts.ValidSeconds); err != nil {
		return nil, err
	}
	if opts.ValidSeconds > 0 {
		cred["validUntil"] = iso(issued.Add(time.Duration(opts.ValidSeconds) * time.Second))
	}
	return authority.AttachProof(cred)
}

// VerifyKillswitchCredential verifies a KillSwitchCredential bound to its
// issuer, with validFrom present and the window current at now (zero = host
// clock). When trustedAuthorities is non-nil, the issuer DID MUST be in it, so
// only an attested authority can trigger the stop; issuedBy, when present,
// must be the issuer. Returns (ok, credentialSubject).
func VerifyKillswitchCredential(cred map[string]any, keys Keys, trustedAuthorities map[string]bool, now time.Time) (bool, map[string]any) {
	r := VerifyRoboticsCredential(cred, keys, KillSwitchType, VerifyOptions{
		Window: WindowFromRequired, Now: now, TrustedIssuers: trustedAuthorities,
	})
	if !r.OK {
		return false, nil
	}
	if by, present := r.Subject["issuedBy"]; present && by != r.Issuer {
		return false, nil
	}
	return true, r.Subject
}
