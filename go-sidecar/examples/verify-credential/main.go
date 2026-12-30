// Command verify-credential verifies a Vouch credential from a JSON file.
//
// Run it from go-sidecar with:
//
//	go run ./examples/verify-credential <credential.json> <trusted-issuer-did> [issuer-mldsa-multikey]
//
// A credential carries an Ed25519 proof and an ML-DSA proof by default, and
// the verifier requires the ML-DSA one. A did:key names only the Ed25519 key,
// so give the issuer's ML-DSA public key (its "u..." Multikey) as the third
// argument.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func loadCredential(path string) ([]byte, map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", path, err)
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var credential map[string]any
	if err := decoder.Decode(&credential); err != nil {
		return nil, nil, fmt.Errorf("parse %s as JSON: %w", path, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, nil, fmt.Errorf("parse %s as JSON: trailing data", path)
		}
		return nil, nil, fmt.Errorf("parse %s as JSON: %w", path, err)
	}
	return raw, credential, nil
}

func verifyCredential(raw []byte, credential map[string]any, trustedIssuer, mldsaMultikey string) (bool, string, error) {
	// VerifyWithReason is VerifyWith with the refusal text needed for a useful
	// command-line result. WithCredentialText makes the core verify the exact
	// bytes that were read, including duplicate-key and number handling.
	options := []signer.VerifyOption{
		signer.WithCredentialText(raw),
		signer.WithTrustedRoot(trustedIssuer),
	}
	if mldsaMultikey != "" {
		_, packed, err := signer.MultikeyDecode(mldsaMultikey)
		if err != nil {
			return false, "", fmt.Errorf("the ML-DSA key: %w", err)
		}
		key, err := signer.ParseMLDSAPublicKey(packed)
		if err != nil {
			return false, "", fmt.Errorf("the ML-DSA key: %w", err)
		}
		options = append(options, signer.WithMLDSAPublicKey(key))
	}
	valid, _, reason, err := signer.VerifyWithReason(credential, options...)
	return valid, reason, err
}

func main() {
	if len(os.Args) != 3 && len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: verify-credential <credential.json> <trusted-issuer-did> [issuer-mldsa-multikey]")
		os.Exit(2)
	}

	path, trustedIssuer := os.Args[1], os.Args[2]
	mldsaMultikey := ""
	if len(os.Args) == 4 {
		mldsaMultikey = os.Args[3]
	}
	raw, credential, err := loadCredential(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	valid, reason, err := verifyCredential(raw, credential, trustedIssuer, mldsaMultikey)
	fmt.Printf("issuer: %s\n", trustedIssuer)
	fmt.Printf("valid:  %t\n", valid && err == nil)
	if err != nil {
		fmt.Printf("reason: %s\n", err)
		os.Exit(2)
	}
	if reason != "" {
		fmt.Printf("reason: %s\n", reason)
	}
	if !valid {
		os.Exit(1)
	}
}
