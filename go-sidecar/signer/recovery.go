// Root-identity recovery by Shamir secret sharing (the OSS recovery path).
//
// Splits a root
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
// The arithmetic is textbook Shamir over GF(2^8) (the AES field), and it
// runs in the Rust core (vouch_recovery_rules) with the backup format and its
// checks, the code every Vouch Protocol SDK calls; secrets cross in requests
// that are wiped after each call.
// SplitBackup and RecoverBackup carry the whole identity (its DID, its Ed25519
// seed and further keys such as the ML-DSA key) with a check value that
// catches a wrong, damaged or missing share. SplitIdentity and RecoverIdentity
// handle the earlier seed-only shares, which carry no check value.
package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

func SplitSecret(secret []byte, threshold, shares int) ([][]byte, error) {
	if err := checkCounts(threshold, shares); err != nil {
		return nil, err
	}
	answer, err := recoveryRules(map[string]any{
		"op": "splitSecret", "threshold": threshold, "shares": shares,
	}, map[string][]byte{"secret": secret})
	if err != nil {
		return nil, err
	}
	return shareBytes(answer["shares"])
}

func CombineShares(shares [][]byte) ([]byte, error) {
	texts := make([]any, len(shares))
	for i, s := range shares {
		texts[i] = base64.StdEncoding.EncodeToString(s)
	}
	answer, err := recoveryRules(map[string]any{"op": "combineShares", "shares": texts}, nil)
	if err != nil {
		return nil, err
	}
	text, _ := answer["secret"].(string)
	return base64.StdEncoding.DecodeString(text)
}

func SplitIdentity(seed []byte, threshold, shares int) ([][]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("seed must be 32 bytes")
	}
	return SplitSecret(seed, threshold, shares)
}

// RecoveredIdentity is the identity RecoverIdentity puts back together: an
// Identity, printed and written as JSON without its seed.
type RecoveredIdentity = Identity

func RecoverIdentity(shares [][]byte, did string) (*RecoveredIdentity, error) {
	seed, err := CombineShares(shares)
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("recovered seed is not 32 bytes; wrong or too few shares")
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if did == "" {
		if did, err = DIDKeyFromEd25519(pub); err != nil {
			return nil, err
		}
	}
	return &RecoveredIdentity{DID: did, Seed: seed, PublicKey: pub}, nil
}

const SharePrefix = "vouch-recovery-2:"

type BackupKey struct {
	ID         string
	Alg        string
	PublicKey  string // Multikey
	PrivateKey []byte
}

type RecoveredBackup struct {
	DID       string
	Seed      []byte
	PublicKey ed25519.PublicKey
	Keys      []BackupKey
}

func SplitBackup(seed []byte, did string, keys []BackupKey, threshold, shares int) ([]string, error) {
	if err := checkCounts(threshold, shares); err != nil {
		return nil, err
	}
	// The identity travels as one JSON object with every secret in it; its
	// text is spliced into the request and wiped after the call.
	rows := make([]any, 0, len(keys))
	for _, key := range keys {
		rows = append(rows, map[string]any{
			"id": key.ID, "alg": key.Alg, "public_key": key.PublicKey,
			"private_key": base64.StdEncoding.EncodeToString(key.PrivateKey),
		})
	}
	identity := map[string]any{"seed": base64.StdEncoding.EncodeToString(seed), "keys": rows}
	if did != "" {
		identity["did"] = did
	}
	answer, err := recoveryRules(map[string]any{
		"op": "splitIdentity", "threshold": threshold, "shares": shares, "identity": identity,
	}, nil)
	for _, row := range rows {
		row.(map[string]any)["private_key"] = ""
	}
	identity["seed"] = ""
	if err != nil {
		return nil, err
	}
	list, _ := answer["shares"].([]any)
	out := make([]string, len(list))
	for i, item := range list {
		out[i], _ = item.(string)
	}
	return out, nil
}

var ErrOldSharesNeedDID = errors.New(
	"these shares come from an older backup that does not hold the DID; pass the DID to recover them",
)

func RecoverBackup(shares []string, did string) (*RecoveredBackup, error) {
	texts := make([]any, len(shares))
	for i, s := range shares {
		texts[i] = s
	}
	answer, err := recoveryRules(map[string]any{"op": "recoverIdentity", "shares": texts, "did": did}, nil)
	if err != nil {
		if err.Error() == ErrOldSharesNeedDID.Error() {
			return nil, ErrOldSharesNeedDID
		}
		return nil, err
	}
	field := func(name string) []byte {
		text, _ := answer[name].(string)
		raw, _ := base64.StdEncoding.DecodeString(text)
		return raw
	}
	out := &RecoveredBackup{
		DID:       asString(answer["did"]),
		Seed:      field("seed"),
		PublicKey: ed25519.PublicKey(field("public_key")),
	}
	rows, _ := answer["keys"].([]any)
	for _, item := range rows {
		row, _ := item.(map[string]any)
		private, _ := base64.StdEncoding.DecodeString(asString(row["private_key"]))
		out.Keys = append(out.Keys, BackupKey{
			ID: asString(row["id"]), Alg: asString(row["alg"]),
			PublicKey: asString(row["public_key"]), PrivateKey: private,
		})
	}
	return out, nil
}

// checkCounts refuses a threshold or share count no backup can have.
func checkCounts(threshold, shares int) error {
	if threshold < 2 || threshold > shares || shares > 255 {
		return errors.New("require 2 <= threshold <= shares <= 255")
	}
	return nil
}

// recoveryRules runs one recovery rule of the core with secrets spliced into
// the request (wiped after the call) and decodes its answer. A refusal comes
// back with the core's text.
func recoveryRules(request map[string]any, secrets map[string][]byte) (map[string]any, error) {
	if err := core.CheckExactJSON(request); err != nil {
		return nil, err
	}
	out, err := core.RecoveryRules(request, secrets)
	if err != nil {
		return nil, recoveryError(err)
	}
	defer clear(out)
	var answer map[string]any
	if err := core.Into(out, &answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// recoveryError gives the core's refusal without its "recovery: " lead.
func recoveryError(err error) error {
	var ce *core.Error
	if errors.As(err, &ce) {
		return errors.New(strings.TrimPrefix(ce.Msg, "recovery: "))
	}
	return err
}

// shareBytes reads a list of base64 shares.
func shareBytes(v any) ([][]byte, error) {
	list, _ := v.([]any)
	out := make([][]byte, len(list))
	for i, item := range list {
		text, _ := item.(string)
		raw, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return nil, err
		}
		out[i] = raw
	}
	return out, nil
}
