package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// A key file is the one format a signing key travels in: a JSON object that
// names the identity ("id", a DID) and lists its keys as W3C Multikey
// verification methods, each with its secret half in "secretKeyMultibase":
//
//	{
//	  "id": "did:web:agent.example.com",
//	  "verificationMethod": [
//	    {"id": "did:web:agent.example.com#key-1", "type": "Multikey",
//	     "controller": "did:web:agent.example.com",
//	     "publicKeyMultibase": "z6Mk...", "secretKeyMultibase": "z3u2..."},
//	    {"id": "did:web:agent.example.com#key-2", "type": "Multikey", ...}
//	  ]
//	}
//
// The Ed25519 key (#key-1) is required. The ML-DSA key (#key-2, of any level) is
// optional and makes the post-quantum proof set possible. An
// SLH-DSA-SHA2-128s key (#key-3) is optional too and adds its proof to the
// set; its two Multikey values are base64url ("u"). The same text is
// what --key reads from a file and what a keyring entry holds. `vouch keys
// convert` writes it from an older key file (a JWK or an identity file).

// keyFileVersionHint tells the holder of an older key file how to convert it.
const keyFileVersionHint = "this is an older key file (a JWK or an identity file); convert it once with " +
	"`vouch keys convert <file> --out <new file>`, which writes the Multikey key file the sidecar reads"

var (
	keyFileMembers = map[string]bool{"@context": true, "id": true, "verificationMethod": true}
	methodMembers  = map[string]bool{
		"id": true, "type": true, "controller": true, "publicKeyMultibase": true, "secretKeyMultibase": true,
	}
)

// parseKeyFile reads a Multikey key file's JSON text.
func parseKeyFile(raw []byte) (identity, error) {
	top, err := parseIdentityJSON(raw)
	if err != nil {
		return identity{}, keyFileError(err)
	}
	return keyFileIdentity(top)
}

// keyFileIdentity checks a key file and returns the identity it holds.
func keyFileIdentity(top map[string]json.RawMessage) (identity, error) {
	if _, hasMethods := top["verificationMethod"]; !hasMethods {
		for _, older := range []string{"kty", "private_key", "public_key", "encrypted", "d"} {
			if _, ok := top[older]; ok {
				return identity{}, errors.New(keyFileVersionHint)
			}
		}
	}
	for name := range top {
		if !keyFileMembers[name] {
			return identity{}, fmt.Errorf("the key file has an unknown member %q", name)
		}
	}
	did, ok := stringField(top, "id")
	if !ok || !strings.HasPrefix(did, "did:") {
		return identity{}, errors.New(`the key file must name its identity: "id" is a DID`)
	}
	var methods []map[string]json.RawMessage
	if err := json.Unmarshal(top["verificationMethod"], &methods); err != nil || len(methods) == 0 {
		return identity{}, errors.New(`the key file's "verificationMethod" must be a list of Multikey objects`)
	}
	var id identity
	id.did = did
	id.source = keyFromFile
	id.fileNamesIdentity = true
	for i, method := range methods {
		if err := keyFileMethod(&id, method); err != nil {
			return identity{}, fmt.Errorf("key %d of the key file: %w", i+1, err)
		}
	}
	if id.seed == nil {
		return identity{}, errors.New("the key file holds no Ed25519 key (#key-1)")
	}
	return id, nil
}

// keyFileMethod reads one verification method into id.
func keyFileMethod(id *identity, method map[string]json.RawMessage) error {
	if method == nil {
		return errors.New("it is not an object")
	}
	for name := range method {
		if !methodMembers[name] {
			return fmt.Errorf("unknown member %q", name)
		}
	}
	kind, _ := stringField(method, "type")
	controller, _ := stringField(method, "controller")
	methodID, _ := stringField(method, "id")
	public, _ := stringField(method, "publicKeyMultibase")
	secret, _ := stringField(method, "secretKeyMultibase")
	if kind != "Multikey" {
		return errors.New(`its "type" must be "Multikey"`)
	}
	if controller != id.did {
		return fmt.Errorf("its controller is not %s", id.did)
	}
	algorithm, raw, err := signer.DecodeSecretMultikey(secret)
	if err != nil {
		return err
	}
	switch algorithm {
	case "Ed25519":
		if id.seed != nil {
			return errors.New("the key file holds two Ed25519 keys")
		}
		if methodID != id.did+"#key-1" {
			return fmt.Errorf("the Ed25519 key's id must be %s#key-1", id.did)
		}
		own, _ := signer.EncodeEd25519Public(ed25519.NewKeyFromSeed(raw).Public().(ed25519.PublicKey))
		if public != own {
			return errors.New("its publicKeyMultibase does not match its secret key")
		}
		id.seed = raw
	case signer.AlgorithmMLDSA44, signer.AlgorithmMLDSA65, signer.AlgorithmMLDSA87:
		if id.mldsa != nil {
			return errors.New("the key file holds two ML-DSA keys")
		}
		_, wantID := signer.HybridVerificationMethodPair(id.did + "#key-1")
		if methodID != wantID {
			return fmt.Errorf("the ML-DSA key's id must be %s", wantID)
		}
		// The public half is base64url ("u") and names the same level as the
		// secret half, and the two belong together.
		publicAlg, stated, err := signer.MultikeyDecode(public)
		if err != nil && err.Error() == signer.ReasonPQKeyNotBase64URL {
			return err
		}
		if err != nil || publicAlg != algorithm || !signer.MLDSAKeysMatch(stated, raw) {
			return errors.New("its publicKeyMultibase does not match its secret key")
		}
		key, err := signer.ParseMLDSAPrivateKey(raw)
		if err != nil {
			return errors.New("its publicKeyMultibase does not match its secret key")
		}
		id.mldsa = key
	case signer.AlgorithmSLHDSA128:
		if id.slhdsa128 != nil {
			return errors.New("the key file holds two SLH-DSA keys")
		}
		if methodID != id.did+"#key-3" {
			return fmt.Errorf("the SLH-DSA key's id must be %s#key-3", id.did)
		}
		made, err := signer.SLHDSA128PublicKey(raw)
		if err != nil {
			return errors.New("its secret key does not hold its own public key")
		}
		own, _ := signer.EncodeSLHDSA128Public(made)
		if public != own {
			return errors.New("its publicKeyMultibase does not match its secret key")
		}
		id.slhdsa128 = raw
	}
	return nil
}

// encodeKeyFile writes an identity as a Multikey key file (the form
// `vouch keys convert` writes, here for tests and the keyring).
func encodeKeyFile(did string, seed []byte, pq sign.PrivateKey, slh ...[]byte) ([]byte, error) {
	edPublic, err := signer.EncodeEd25519Public(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	edSecret, err := signer.EncodeSecretMultikey("Ed25519", seed)
	if err != nil {
		return nil, err
	}
	methods := []map[string]string{{
		"id": did + "#key-1", "type": "Multikey", "controller": did,
		"publicKeyMultibase": edPublic, "secretKeyMultibase": edSecret,
	}}
	if pq != nil {
		packedPublic, _ := pq.Public().(sign.PublicKey).MarshalBinary()
		packedSecret, _ := pq.MarshalBinary()
		pqPublic, err := signer.EncodeMLDSAPublic(packedPublic)
		if err != nil {
			return nil, err
		}
		pqSecret, err := signer.EncodeSecretMultikey(pq.Scheme().Name(), packedSecret)
		if err != nil {
			return nil, err
		}
		_, pqID := signer.HybridVerificationMethodPair(did + "#key-1")
		methods = append(methods, map[string]string{
			"id": pqID, "type": "Multikey", "controller": did,
			"publicKeyMultibase": pqPublic, "secretKeyMultibase": pqSecret,
		})
	}
	if len(slh) == 1 && slh[0] != nil {
		slhPublicRaw, err := signer.SLHDSA128PublicKey(slh[0])
		if err != nil {
			return nil, err
		}
		slhPublic, err := signer.EncodeSLHDSA128Public(slhPublicRaw)
		if err != nil {
			return nil, err
		}
		slhSecret, err := signer.EncodeSecretMultikey(signer.AlgorithmSLHDSA128, slh[0])
		if err != nil {
			return nil, err
		}
		methods = append(methods, map[string]string{
			"id": did + "#key-3", "type": "Multikey", "controller": did,
			"publicKeyMultibase": slhPublic, "secretKeyMultibase": slhSecret,
		})
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetIndent("", "  ")
	err = enc.Encode(map[string]any{"id": did, "verificationMethod": methods})
	return out.Bytes(), err
}
