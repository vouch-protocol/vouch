// Root-identity recovery by Shamir secret sharing (the OSS recovery path).
//
// Mirrors vouch/recovery.py and packages/sdk-ts/src/recovery.ts. Splits a root
// identity's Ed25519 seed into n shares so that any t of them reconstruct it,
// and none fewer reveal anything. Hand the shares to guardians, a
// safe-deposit box, or separate locations; gather t only during a deliberate
// recovery.
//
// This is the recovery / escrow primitive. It is distinct from threshold
// signing (FROST), where the key is never reassembled: here the seed IS
// reconstructed at recovery time, so do it on a trusted device and re-seal
// afterwards. Use it for cold recovery of a root, not for hot signing.
//
// The arithmetic is textbook Shamir over GF(2^8) (the AES field).
// SplitBackup and RecoverBackup carry the whole identity (its DID, its Ed25519
// seed and further keys such as the ML-DSA-44 key) with a check value that
// catches a wrong, damaged or missing share. SplitIdentity and RecoverIdentity
// handle the earlier seed-only shares, which carry no check value.
package signer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// ---------------------------------------------------------------------------
// GF(2^8) arithmetic (AES field, reducing polynomial 0x11b)
// ---------------------------------------------------------------------------

var gfExp [512]byte
var gfLog [256]byte

func init() {
	// 3 (not 2) is a primitive element of GF(2^8) under 0x11b, so powers of 3
	// cycle through all 255 non-zero elements. Multiply by 3 = (x*2) XOR x.
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x2 := x << 1
		if x2&0x100 != 0 {
			x2 ^= 0x11B
		}
		x = x2 ^ x
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func gfInv(a byte) (byte, error) {
	if a == 0 {
		return 0, fmt.Errorf("no inverse for 0 in GF(2^8)")
	}
	return gfExp[255-int(gfLog[a])], nil
}

// evalPoly evaluates a polynomial (coeffs low-order first) at x in GF(2^8).
func evalPoly(coeffs []byte, x byte) byte {
	var result byte
	for i := len(coeffs) - 1; i >= 0; i-- {
		result = gfMul(result, x) ^ coeffs[i]
	}
	return result
}

// interpolateAtZero Lagrange-interpolates the points and returns the value at
// x = 0.
func interpolateAtZero(xs []byte, ys []byte) (byte, error) {
	var result byte
	for i := range xs {
		num := byte(1)
		den := byte(1)
		for j := range xs {
			if i == j {
				continue
			}
			num = gfMul(num, xs[j])       // (0 - xj) == xj in GF(2^8)
			den = gfMul(den, xs[i]^xs[j]) // (xi - xj) == xi ^ xj
		}
		inv, err := gfInv(den)
		if err != nil {
			return 0, err
		}
		result ^= gfMul(ys[i], gfMul(num, inv))
	}
	return result, nil
}

// ---------------------------------------------------------------------------
// Byte-level split / combine
// ---------------------------------------------------------------------------

// SplitSecret splits secret into shares pieces; any threshold reconstruct it.
// Each returned share is []byte{index} followed by the share body, where
// index is in 1..shares.
func SplitSecret(secret []byte, threshold, shares int) ([][]byte, error) {
	if len(secret) == 0 {
		return nil, fmt.Errorf("secret must be non-empty bytes")
	}
	if threshold < 2 || threshold > shares || shares > 255 {
		return nil, fmt.Errorf("require 2 <= threshold <= shares <= 255")
	}

	out := make([][]byte, shares)
	for i := 0; i < shares; i++ {
		out[i] = make([]byte, 1, len(secret)+1)
		out[i][0] = byte(i + 1)
	}

	for _, b := range secret {
		coeffs := make([]byte, threshold)
		coeffs[0] = b
		randBytes := make([]byte, threshold-1)
		if _, err := rand.Read(randBytes); err != nil {
			return nil, fmt.Errorf("rng: %w", err)
		}
		copy(coeffs[1:], randBytes)
		for i := 0; i < shares; i++ {
			out[i] = append(out[i], evalPoly(coeffs, byte(i+1)))
		}
	}
	return out, nil
}

// CombineShares reconstructs a secret from threshold (or more) shares.
// Supplying fewer than the original threshold returns a wrong value, not an
// error.
func CombineShares(shares [][]byte) ([]byte, error) {
	if len(shares) < 2 {
		return nil, fmt.Errorf("need at least 2 shares")
	}
	xs := make([]byte, len(shares))
	bodies := make([][]byte, len(shares))
	seen := make(map[byte]bool, len(shares))
	for i, s := range shares {
		if len(s) < 2 {
			return nil, fmt.Errorf("malformed share")
		}
		if s[0] == 0 {
			// x = 0 is where the secret sits: a share there would be taken as
			// the secret itself, whatever the other shares say.
			return nil, fmt.Errorf("malformed share: index 0 is not a share")
		}
		xs[i] = s[0]
		if seen[s[0]] {
			return nil, fmt.Errorf("shares must have distinct indices")
		}
		seen[s[0]] = true
		bodies[i] = s[1:]
	}
	length := len(bodies[0])
	for _, b := range bodies {
		if len(b) != length {
			return nil, fmt.Errorf("shares have inconsistent length")
		}
	}

	secret := make([]byte, length)
	for j := 0; j < length; j++ {
		ys := make([]byte, len(bodies))
		for k, b := range bodies {
			ys[k] = b[j]
		}
		v, err := interpolateAtZero(xs, ys)
		if err != nil {
			return nil, err
		}
		secret[j] = v
	}
	return secret, nil
}

// ---------------------------------------------------------------------------
// Vouch identity recovery
// ---------------------------------------------------------------------------

// SplitIdentity splits a root identity's Ed25519 seed into shares in the
// earlier, seed-only format. Any threshold of them recover the identity via
// RecoverIdentity. Prefer SplitBackup, which also carries the DID and further
// keys and catches a damaged share.
func SplitIdentity(seed []byte, threshold, shares int) ([][]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("seed must be %d bytes", ed25519.SeedSize)
	}
	return SplitSecret(seed, threshold, shares)
}

// RecoveredIdentity is a root identity rebuilt from recovery shares.
type RecoveredIdentity struct {
	DID       string
	Seed      []byte
	PublicKey ed25519.PublicKey
}

// RecoverIdentity recovers a root identity from threshold recovery shares.
// The recovered seed is deterministic, so the rebuilt key is identical to the
// original. Pass did to set it on the result (for example the DID the shares
// were split under); leave it empty to derive a did:key from the recovered
// public key instead.
func RecoverIdentity(shares [][]byte, did string) (*RecoveredIdentity, error) {
	seed, err := CombineShares(shares)
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("recovered seed is not %d bytes; wrong or too few shares", ed25519.SeedSize)
	}

	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	if did == "" {
		did, err = DIDKeyFromEd25519(pub)
		if err != nil {
			return nil, err
		}
	}

	return &RecoveredIdentity{DID: did, Seed: seed, PublicKey: pub}, nil
}

// ---------------------------------------------------------------------------
// Identity backups (the "vouch-recovery-2:" share format)
// ---------------------------------------------------------------------------
//
// A recovery share is the text "vouch-recovery-2:" followed by the standard
// base64 of set_id (8 bytes) | threshold (1 byte) | index (1 byte) | body. All
// shares of one split carry the same random set_id. The bodies are the Shamir
// split of SHA-256(J) | J, where J is the UTF-8 JSON object
// {"v":2,"did"?:string,"seed":b64,"keys":[{"id","alg","public_key","private_key":b64}]}.
// The format is defined by the Python reference (vouch.recovery) and pinned by
// test-vectors/recovery/vector.json.

// SharePrefix is the text every share in the backup format starts with.
const SharePrefix = "vouch-recovery-2:"

const (
	backupSetIDLen  = 8
	backupVersion   = 2
	backupMLDSA44   = "ML-DSA-44"
	backupMLDSASlot = "#key-2"
)

// BackupKey is a further key of an identity carried in a backup, such as its
// ML-DSA-44 key in the "#key-2" slot.
type BackupKey struct {
	ID         string
	Alg        string
	PublicKey  string // Multikey
	PrivateKey []byte
}

// RecoveredBackup is an identity rebuilt from backup shares.
type RecoveredBackup struct {
	DID       string
	Seed      []byte
	PublicKey ed25519.PublicKey
	Keys      []BackupKey
}

// checkBackupKey checks one further key: slot and algorithm agree, and an
// ML-DSA-44 key's halves belong together.
func checkBackupKey(key BackupKey) error {
	if key.ID == "" || key.Alg == "" || key.PublicKey == "" || len(key.PrivateKey) == 0 {
		return errors.New("a key entry is malformed")
	}
	if (key.Alg == backupMLDSA44) != (key.ID == backupMLDSASlot) {
		return errors.New("a key entry is malformed")
	}
	if key.Alg != backupMLDSA44 {
		return nil
	}
	// The reference reader's checks and words (vouch.keys._check_stored_key).
	alg, public, err := MultikeyDecode(key.PublicKey)
	if err != nil {
		return errors.New("saved ML-DSA-44 public key is not a Multikey")
	}
	if alg != backupMLDSA44 || len(public) != mldsa44.PublicKeySize {
		return errors.New("saved ML-DSA-44 public key is not an ML-DSA-44 key")
	}
	if len(key.PrivateKey) != mldsa44.PrivateKeySize {
		return errors.New("saved ML-DSA-44 private key is the wrong size")
	}
	if !MLDSA44KeysMatch(public, key.PrivateKey) {
		return errors.New("saved ML-DSA-44 public key does not match its private key")
	}
	return nil
}

// checkBackupKeys applies the rules every set of further keys follows, on
// split and on recovery: each key is checked, then the set is checked for a
// repeated slot or algorithm, in the reference's order.
func checkBackupKeys(keys []BackupKey) error {
	for _, key := range keys {
		if err := checkBackupKey(key); err != nil {
			return err
		}
	}
	for i, key := range keys {
		for _, earlier := range keys[:i] {
			if earlier.ID == key.ID || earlier.Alg == key.Alg {
				return errors.New("it repeats a key: one key per slot and per algorithm")
			}
		}
	}
	return nil
}

// SplitBackup splits an identity into backup shares, any threshold of which
// bring it back with RecoverBackup: its Ed25519 seed, its DID when given, and
// its further keys, such as the ML-DSA-44 key in "#key-2". Keys are checked
// with the same rules recovery uses, so a backup that splits also recovers.
func SplitBackup(seed []byte, did string, keys []BackupKey, threshold, shares int) ([]string, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("seed must be %d bytes", ed25519.SeedSize)
	}
	if err := checkBackupKeys(keys); err != nil {
		return nil, err
	}
	rows := make([]any, 0, len(keys))
	for _, key := range keys {
		rows = append(rows, map[string]any{
			"id":          key.ID,
			"alg":         key.Alg,
			"public_key":  key.PublicKey,
			"private_key": base64.StdEncoding.EncodeToString(key.PrivateKey),
		})
	}
	backup := map[string]any{
		"v":    backupVersion,
		"seed": base64.StdEncoding.EncodeToString(seed),
		"keys": rows,
	}
	if did != "" {
		backup["did"] = did
	}
	body, err := Canonicalize(backup)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	data := append(sum[:], body...)
	defer clear(data)
	pieces, err := SplitSecret(data, threshold, shares)
	if err != nil {
		return nil, err
	}
	setID := make([]byte, backupSetIDLen)
	if _, err := rand.Read(setID); err != nil {
		return nil, fmt.Errorf("rng: %w", err)
	}
	out := make([]string, len(pieces))
	for i, piece := range pieces {
		raw := append(append(append([]byte{}, setID...), byte(threshold)), piece...)
		out[i] = SharePrefix + base64.StdEncoding.EncodeToString(raw)
	}
	return out, nil
}

var errDifferentBackups = errors.New("these shares come from different backups; use shares from one backup")

// trimShare drops the spaces, tabs and line breaks around a share.
func trimShare(share string) string {
	return strings.Trim(share, " \t\r\n")
}

// strictBase64 decodes standard, padded base64 written the one canonical way.
func strictBase64(text string) ([]byte, bool) {
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != text {
		return nil, false
	}
	return raw, true
}

// ErrOldSharesNeedDID is returned for shares from before the backup format
// when no DID is given: they hold the Ed25519 seed only, not the DID.
var ErrOldSharesNeedDID = errors.New(
	"these shares come from an older backup that does not hold the DID; pass the DID to recover them",
)

// RecoverBackup rebuilds an identity from recovery shares, in the backup
// format or the earlier seed-only format (plain base64). Pass did to name the
// identity when the shares do not; when they do, it must match. Backup-format
// shares made without a DID give the did:key of the Ed25519 key. Shares from
// before the backup format do not say which DID they belong to, so they need
// did (ErrOldSharesNeedDID without it).
//
// It errors on too few shares, shares from different backups, the same share
// twice, a share at index 0, or a damaged or altered share.
func RecoverBackup(shares []string, did string) (*RecoveredBackup, error) {
	if len(shares) == 0 {
		return nil, errors.New("no recovery shares were given")
	}
	backupFormat := 0
	for _, s := range shares {
		if strings.HasPrefix(trimShare(s), SharePrefix) {
			backupFormat++
		}
	}
	if backupFormat == 0 {
		if did == "" {
			return nil, ErrOldSharesNeedDID
		}
		raw := make([][]byte, len(shares))
		for i, s := range shares {
			b, ok := strictBase64(trimShare(s))
			if !ok {
				return nil, errors.New("a recovery share is damaged: it is not canonical base64")
			}
			raw[i] = b
		}
		old, err := RecoverIdentity(raw, did)
		if err != nil {
			return nil, err
		}
		return &RecoveredBackup{DID: old.DID, Seed: old.Seed, PublicKey: old.PublicKey}, nil
	}
	if backupFormat != len(shares) {
		return nil, errDifferentBackups
	}

	// The reference's order: read every share, then check that they come from
	// one backup, then that none is given twice.
	pieces := make([][]byte, len(shares))
	defer func() {
		for _, p := range pieces {
			clear(p)
		}
	}()
	headers := make([][]byte, len(shares))
	for i, s := range shares {
		raw, ok := strictBase64(trimShare(s)[len(SharePrefix):])
		if !ok {
			return nil, errors.New("a recovery share is damaged: it is not canonical base64")
		}
		if len(raw) < backupSetIDLen+3 {
			return nil, errors.New("a recovery share is damaged: it is too short")
		}
		if raw[backupSetIDLen] < 2 {
			return nil, errors.New("a recovery share is damaged: its threshold is below 2")
		}
		if raw[backupSetIDLen+1] == 0 {
			return nil, errors.New("a recovery share is damaged: index 0 is not a share")
		}
		headers[i] = raw[:backupSetIDLen+1]
		pieces[i] = raw[backupSetIDLen+1:]
	}
	for _, header := range headers[1:] {
		if !bytes.Equal(header, headers[0]) {
			return nil, errors.New("these shares come from different backups, or one of them is damaged; use shares from one backup")
		}
	}
	threshold := int(headers[0][backupSetIDLen])
	seen := map[byte]bool{}
	for _, piece := range pieces {
		if seen[piece[0]] {
			return nil, errors.New("the same share was given twice")
		}
		seen[piece[0]] = true
	}
	if len(pieces) < threshold {
		return nil, fmt.Errorf("this backup needs %d shares to recover, and %d were given", threshold, len(pieces))
	}
	data, err := CombineShares(pieces)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	if len(data) < 33 {
		return nil, errors.New("the shares do not recover a backup: one of them is damaged or altered")
	}
	sum := sha256.Sum256(data[32:])
	if subtle.ConstantTimeCompare(sum[:], data[:32]) != 1 {
		return nil, errors.New("the shares do not recover a backup: one of them is damaged or altered")
	}
	seed, savedDID, keys, err := parseBackup(data[32:])
	if err != nil {
		return nil, fmt.Errorf("the recovered backup cannot be read: %w", err)
	}

	public := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	chosen := did
	if savedDID != "" {
		if did != "" && did != savedDID {
			return nil, fmt.Errorf("these shares are for %s, not %s", savedDID, did)
		}
		chosen = savedDID
	}
	if chosen == "" {
		if chosen, err = DIDKeyFromEd25519(public); err != nil {
			return nil, err
		}
	}
	return &RecoveredBackup{DID: chosen, Seed: seed, PublicKey: public, Keys: keys}, nil
}

// parseBackup reads J, which must be valid UTF-8 and exactly its own
// canonical JSON, with the known members only.
func parseBackup(body []byte) (seed []byte, did string, keys []BackupKey, err error) {
	if !utf8.Valid(body) {
		return nil, "", nil, errors.New("it is not valid JSON text")
	}
	canonical, err := CanonicalizeJSON(body)
	if err != nil {
		return nil, "", nil, errors.New("it is not valid JSON text")
	}
	if !bytes.Equal(canonical, body) {
		return nil, "", nil, errors.New("it is not in canonical form")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil || top == nil {
		return nil, "", nil, errors.New("it has unexpected members")
	}
	for name := range top {
		if name != "v" && name != "seed" && name != "keys" && name != "did" {
			return nil, "", nil, errors.New("it has unexpected members")
		}
	}
	if _, ok := top["seed"]; !ok {
		return nil, "", nil, errors.New("it has unexpected members")
	}
	if _, ok := top["keys"]; !ok {
		return nil, "", nil, errors.New("it has unexpected members")
	}
	if string(top["v"]) != "2" {
		return nil, "", nil, errors.New("unknown backup version")
	}
	var seedText string
	if len(top["seed"]) == 0 || top["seed"][0] != '"' || json.Unmarshal(top["seed"], &seedText) != nil {
		return nil, "", nil, errors.New("the seed is not canonical base64")
	}
	seed, ok := strictBase64(seedText)
	if !ok {
		return nil, "", nil, errors.New("the seed is not canonical base64")
	}
	if len(seed) != ed25519.SeedSize {
		return nil, "", nil, errors.New("the seed is not 32 bytes")
	}
	if raw, present := top["did"]; present {
		if json.Unmarshal(raw, &did) != nil || did == "" || raw[0] != '"' {
			return nil, "", nil, errors.New("its DID is not a DID")
		}
	}
	var entries []json.RawMessage
	if len(top["keys"]) == 0 || top["keys"][0] != '[' || json.Unmarshal(top["keys"], &entries) != nil {
		return nil, "", nil, errors.New("its key list is not a list")
	}
	for _, entry := range entries {
		names := []string{"id", "alg", "public_key", "private_key"}
		var row map[string]json.RawMessage
		if json.Unmarshal(entry, &row) != nil || row == nil || len(row) != len(names) {
			return nil, "", nil, errors.New("a key entry is malformed")
		}
		values := map[string]string{}
		for _, name := range names {
			raw, present := row[name]
			var text string
			if !present || len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &text) != nil {
				return nil, "", nil, errors.New("a key entry is malformed")
			}
			values[name] = text
		}
		private, ok := strictBase64(values["private_key"])
		if !ok {
			return nil, "", nil, errors.New("a key entry is malformed")
		}
		keys = append(keys, BackupKey{ID: values["id"], Alg: values["alg"], PublicKey: values["public_key"], PrivateKey: private})
	}
	if err := checkBackupKeys(keys); err != nil {
		return nil, "", nil, err
	}
	return seed, did, keys, nil
}
