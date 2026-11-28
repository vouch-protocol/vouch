// Root-identity recovery by Shamir secret sharing (the OSS recovery path).
//
// Mirrors vouch/recovery.py and typescript/src/recovery.ts. Splits a root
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

// checkBackupKey checks that a further key is whole and that its halves
// belong together.
func checkBackupKey(key BackupKey) error {
	if (key.Alg == backupMLDSA44) != (key.ID == backupMLDSASlot) {
		return errors.New("a key entry is malformed")
	}
	if key.Alg != backupMLDSA44 {
		return nil
	}
	alg, public, err := MultikeyDecode(key.PublicKey)
	if err != nil || alg != backupMLDSA44 || len(public) != mldsa44.PublicKeySize {
		return errors.New("the ML-DSA-44 public key is not an ML-DSA-44 key")
	}
	if len(key.PrivateKey) != mldsa44.PrivateKeySize {
		return errors.New("the ML-DSA-44 private key is the wrong size")
	}
	var private mldsa44.PrivateKey
	if err := private.UnmarshalBinary(key.PrivateKey); err != nil {
		return errors.New("the ML-DSA-44 private key is damaged")
	}
	derived, err := private.Public().(*mldsa44.PublicKey).MarshalBinary()
	if err != nil || !bytes.Equal(derived, public) || !MLDSA44KeyPairMatches(&private, public) {
		return errors.New("the ML-DSA-44 public key does not match its private key")
	}
	return nil
}

// SplitBackup splits an identity into backup shares, any threshold of which
// bring it back with RecoverBackup: its Ed25519 seed, its DID when given, and
// its further keys, such as the ML-DSA-44 key in "#key-2".
func SplitBackup(seed []byte, did string, keys []BackupKey, threshold, shares int) ([]string, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("seed must be %d bytes", ed25519.SeedSize)
	}
	rows := make([]any, 0, len(keys))
	for _, key := range keys {
		if err := checkBackupKey(key); err != nil {
			return nil, err
		}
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
	pieces, err := SplitSecret(append(sum[:], body...), threshold, shares)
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

// RecoverBackup rebuilds an identity from recovery shares, in the backup
// format or the earlier seed-only format (plain base64). Pass did to name the
// identity when the shares do not; when they do, it must match. With no DID
// from either, a did:key is derived from the recovered public key.
//
// It errors on too few shares, shares from different backups, the same share
// twice, or a damaged or altered share.
func RecoverBackup(shares []string, did string) (*RecoveredBackup, error) {
	if len(shares) == 0 {
		return nil, errors.New("no recovery shares were given")
	}
	backupFormat := 0
	for _, s := range shares {
		if strings.HasPrefix(s, SharePrefix) {
			backupFormat++
		}
	}
	if backupFormat == 0 {
		raw := make([][]byte, len(shares))
		for i, s := range shares {
			b, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				return nil, errors.New("a recovery share is damaged: it is not base64")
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

	var setID []byte
	threshold := -1
	pieces := make([][]byte, len(shares))
	seen := map[byte]bool{}
	for i, s := range shares {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s[len(SharePrefix):]))
		if err != nil {
			return nil, errors.New("a recovery share is damaged: it is not base64")
		}
		if len(raw) < backupSetIDLen+3 {
			return nil, errors.New("a recovery share is damaged: it is too short")
		}
		if setID == nil {
			setID, threshold = raw[:backupSetIDLen], int(raw[backupSetIDLen])
		} else if !bytes.Equal(setID, raw[:backupSetIDLen]) || threshold != int(raw[backupSetIDLen]) {
			return nil, errDifferentBackups
		}
		piece := raw[backupSetIDLen+1:]
		if seen[piece[0]] {
			return nil, errors.New("the same share was given twice")
		}
		seen[piece[0]] = true
		pieces[i] = piece
	}
	if len(pieces) < threshold {
		return nil, fmt.Errorf("this backup needs %d shares to recover, and %d were given", threshold, len(pieces))
	}
	data, err := CombineShares(pieces)
	if err != nil {
		return nil, err
	}
	if len(data) < 33 {
		return nil, errors.New("the shares do not recover a backup: one of them is damaged or altered")
	}
	sum := sha256.Sum256(data[32:])
	if subtle.ConstantTimeCompare(sum[:], data[:32]) != 1 {
		return nil, errors.New("the shares do not recover a backup: one of them is damaged or altered")
	}

	unreadable := func(why string) error { return fmt.Errorf("the recovered backup cannot be read: %s", why) }
	var backup struct {
		V    json.Number `json:"v"`
		DID  *string     `json:"did"`
		Seed string      `json:"seed"`
		Keys *[]struct {
			ID         *string `json:"id"`
			Alg        *string `json:"alg"`
			PublicKey  *string `json:"public_key"`
			PrivateKey *string `json:"private_key"`
		} `json:"keys"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data[32:]))
	decoder.UseNumber()
	if err := decoder.Decode(&backup); err != nil {
		return nil, unreadable("it is not JSON")
	}
	if backup.V.String() != "2" {
		return nil, unreadable("unknown backup version")
	}
	seed, err := base64.StdEncoding.DecodeString(backup.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, unreadable("the seed is not 32 bytes")
	}
	if backup.Keys == nil {
		return nil, unreadable("it has no key list")
	}
	var keys []BackupKey
	for _, row := range *backup.Keys {
		if row.ID == nil || row.Alg == nil || row.PublicKey == nil || row.PrivateKey == nil {
			return nil, unreadable("a key entry is malformed")
		}
		private, err := base64.StdEncoding.DecodeString(*row.PrivateKey)
		if err != nil {
			return nil, unreadable("a key entry is malformed")
		}
		key := BackupKey{ID: *row.ID, Alg: *row.Alg, PublicKey: *row.PublicKey, PrivateKey: private}
		if err := checkBackupKey(key); err != nil {
			return nil, unreadable(err.Error())
		}
		for _, k := range keys {
			if k.ID == key.ID || k.Alg == key.Alg {
				return nil, unreadable("it repeats a key")
			}
		}
		keys = append(keys, key)
	}

	public := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	chosen := did
	if backup.DID != nil {
		if did != "" && did != *backup.DID {
			return nil, fmt.Errorf("these shares are for %s, not %s", *backup.DID, did)
		}
		chosen = *backup.DID
	}
	if chosen == "" {
		if chosen, err = DIDKeyFromEd25519(public); err != nil {
			return nil, err
		}
	}
	return &RecoveredBackup{DID: chosen, Seed: seed, PublicKey: public, Keys: keys}, nil
}
