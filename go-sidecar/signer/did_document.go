// The strict key lookup in a DID document, as every verifier applies it.
//
// Mirrors vouch/did_web.py (DIDDocument.assertion_key and
// publishes_mldsa44_assertion_key). The Go signer resolves DID documents only
// for did:webvh (through a caller's DIDLogFetcher); the lookup itself works on
// any DID document held as decoded JSON.

package signer

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// docList returns doc[key] when it is a list, else nothing.
func docList(doc map[string]any, key string) []any {
	items, _ := doc[key].([]any)
	return items
}

// absoluteMethodID returns a verification method id written relative to the
// document ("#key-1") as did plus it, an absolute one as it is, and "" for
// anything that is not a non-empty string.
func absoluteMethodID(ref any, did string) string {
	s, _ := ref.(string)
	if s == "" {
		return ""
	}
	if s[0] == '#' {
		return did + s
	}
	return s
}

// docMethods returns every method object: the verificationMethod list, then
// the methods embedded in assertionMethod.
func docMethods(doc map[string]any) []map[string]any {
	var found []map[string]any
	for _, key := range []string{"verificationMethod", "assertionMethod"} {
		for _, item := range docList(doc, key) {
			if vm, ok := item.(map[string]any); ok {
				found = append(found, vm)
			}
		}
	}
	return found
}

// docAssertionIDs returns the ids assertionMethod lists, by reference or
// embedded.
func docAssertionIDs(doc map[string]any, did string) []string {
	var ids []string
	for _, ref := range docList(doc, "assertionMethod") {
		if vm, ok := ref.(map[string]any); ok {
			ref = vm["id"]
		}
		if id := absoluteMethodID(ref, did); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// docID returns the document's id when it is a string, else "".
func docID(doc map[string]any) string {
	id, _ := doc["id"].(string)
	return id
}

// didDocumentAssertionKey returns the raw public key a proof names, when the
// document lets did use it for assertions. Every rule must hold:
//
//   - the document's id is exactly did;
//   - verificationMethod is did plus a fragment (or just the fragment), and
//     exactly one method in the document has that id (ids written relative to
//     the document count);
//   - the method's controller is did;
//   - the method is listed in assertionMethod, by reference (absolute or
//     relative) or embedded there;
//   - the method carries one kind of key material, of the right kind:
//     Multikey or Ed25519VerificationKey2020 with publicKeyMultibase, or
//     JsonWebKey2020 / JsonWebKey (or the earlier Ed25519VerificationKey2020)
//     with a public Ed25519 publicKeyJwk meant for signatures;
//   - the key is a well-formed algorithm key ("Ed25519" or "ML-DSA-44"),
//     decoded strictly.
func didDocumentAssertionKey(doc map[string]any, did, verificationMethod, algorithm string) ([]byte, error) {
	if docID(doc) != did {
		return nil, errors.New("the DID document's id is not the DID")
	}
	vmID := absoluteMethodID(verificationMethod, did)
	base, _, hasFragment := cutFragment(vmID)
	if vmID == "" || base != did || !hasFragment {
		return nil, errors.New("the verificationMethod is not a key of this DID")
	}
	var matches []map[string]any
	for _, vm := range docMethods(doc) {
		if absoluteMethodID(vm["id"], did) == vmID {
			matches = append(matches, vm)
		}
	}
	if len(matches) == 0 {
		return nil, errors.New("the verificationMethod is not in the DID document")
	}
	if len(matches) > 1 {
		return nil, errors.New("the DID document lists the verificationMethod more than once")
	}
	vm := matches[0]
	if controller, _ := vm["controller"].(string); controller != did {
		return nil, errors.New("the verificationMethod is not controlled by the DID")
	}
	if !contains(docAssertionIDs(doc, did), vmID) {
		return nil, errors.New("the verificationMethod is not listed in assertionMethod")
	}
	return methodKeyMaterial(vm, algorithm)
}

func cutFragment(id string) (base, fragment string, found bool) {
	for i := 0; i < len(id); i++ {
		if id[i] == '#' {
			return id[:i], id[i+1:], true
		}
	}
	return id, "", false
}

// multibaseMethodTypes are the verification method types that may carry
// publicKeyMultibase, with the algorithms each may hold.
var multibaseMethodTypes = map[string][]string{
	"Multikey":                   {"Ed25519", "ML-DSA-44"},
	"Ed25519VerificationKey2020": {"Ed25519"},
}

// jwkMethodTypes may carry an Ed25519 publicKeyJwk. Ed25519VerificationKey2020
// with a JWK is the form earlier Vouch Protocol DID documents published.
var jwkMethodTypes = []string{"JsonWebKey2020", "JsonWebKey", "Ed25519VerificationKey2020"}

// methodKeyMaterial returns the raw key of a verification method, checked
// strictly: one kind of key material, of a kind the method's type may carry,
// of the right algorithm, well formed.
func methodKeyMaterial(vm map[string]any, algorithm string) ([]byte, error) {
	multibase, hasMultibase := vm["publicKeyMultibase"]
	jwkValue, hasJWK := vm["publicKeyJwk"]
	if hasMultibase && hasJWK {
		return nil, errors.New("the verificationMethod carries more than one key")
	}
	vmType, _ := vm["type"].(string)
	_, typeIsString := vm["type"].(string)
	if hasMultibase {
		if !typeIsString || !contains(multibaseMethodTypes[vmType], algorithm) {
			return nil, fmt.Errorf("a %q verificationMethod cannot carry this key", vmType)
		}
		text, _ := multibase.(string)
		alg, raw, err := MultikeyDecode(text)
		if err != nil {
			return nil, err
		}
		if alg != algorithm {
			return nil, fmt.Errorf("the verificationMethod holds an %s key, not %s", alg, algorithm)
		}
		return raw, nil
	}
	if hasJWK {
		if !typeIsString || !contains(jwkMethodTypes, vmType) || algorithm != "Ed25519" {
			return nil, fmt.Errorf("a %q verificationMethod cannot carry this key", vmType)
		}
		jwk, ok := jwkValue.(map[string]any)
		if !ok || jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" {
			return nil, errors.New("the publicKeyJwk is not an Ed25519 key")
		}
		if _, private := jwk["d"]; private {
			return nil, errors.New("the publicKeyJwk carries a private key")
		}
		if use, present := jwk["use"]; present && use != "sig" {
			return nil, errors.New("the publicKeyJwk is not meant for signatures")
		}
		if ops, present := jwk["key_ops"]; present {
			list, isList := ops.([]any)
			verify := false
			for _, op := range list {
				if op == "verify" {
					verify = true
				}
			}
			if !isList || !verify {
				return nil, errors.New("the publicKeyJwk is not meant for verifying signatures")
			}
		}
		if alg, present := jwk["alg"]; present && alg != "EdDSA" && alg != "Ed25519" {
			return nil, errors.New("the publicKeyJwk names another algorithm")
		}
		x, _ := jwk["x"].(string)
		raw, err := base64.RawURLEncoding.DecodeString(x)
		if len(x) != 43 || !isBase64URLText(x) || err != nil || base64.RawURLEncoding.EncodeToString(raw) != x {
			return nil, errors.New("the publicKeyJwk x is not a 32-byte base64url value")
		}
		if err := CheckEd25519PublicKey(raw); err != nil {
			return nil, err
		}
		return raw, nil
	}
	return nil, errors.New("the verificationMethod carries no public key")
}

func isBase64URLText(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isASCIIAlnum(s[i]) && s[i] != '-' && s[i] != '_' {
			return false
		}
	}
	return true
}

// didDocumentPublishesMLDSA44 reports whether the document lists, for did's
// assertions, a method whose Multikey names the ML-DSA-44 codec. A verifier
// then requires the post-quantum proof, so it cannot be dropped from a
// credential.
func didDocumentPublishesMLDSA44(doc map[string]any, did string) bool {
	if docID(doc) != did {
		return false
	}
	assertion := docAssertionIDs(doc, did)
	for _, vm := range docMethods(doc) {
		id := absoluteMethodID(vm["id"], did)
		if id == "" || !contains(assertion, id) {
			continue
		}
		if controller, _ := vm["controller"].(string); controller != did {
			continue
		}
		value, _ := vm["publicKeyMultibase"].(string)
		if value == "" || value[0] != 'z' {
			continue
		}
		raw, err := b58Decode(value[1:])
		if err != nil {
			continue
		}
		if len(raw) >= 2 && bytes.Equal(raw[:2], MLDSA44PubPrefix) {
			return true
		}
	}
	return false
}

// =============================================================================
// Keys from resolved DID documents, for one verification
// =============================================================================

// documentKeys are the keys a signer's DID document gives for one proof.
type documentKeys struct {
	ed25519 ed25519.PublicKey
	mldsa44 *mldsa44.PublicKey
	// publishesMLDSA44: the document lists an ML-DSA-44 key for assertions, so
	// the post-quantum proof is required.
	publishesMLDSA44 bool
}

// didDocumentSource resolves did:webvh DIDs through the caller's fetcher,
// each DID at most once per verification, checked against record (nil: none)
// and reusing the states cache keeps (nil: none).
type didDocumentSource struct {
	fetch  DIDLogFetcher
	record DIDWebVHVersionRecord
	cache  *DIDWebVHStateCache
	docs   map[string]map[string]any // nil: the DID could not be resolved
}

func newDIDDocumentSource(fetch DIDLogFetcher, record DIDWebVHVersionRecord, cache *DIDWebVHStateCache) *didDocumentSource {
	if fetch == nil {
		return nil
	}
	return &didDocumentSource{fetch: fetch, record: record, cache: cache, docs: map[string]map[string]any{}}
}

// resolves reports whether the source resolves did (a did:webvh DID, with a
// fetcher).
func (s *didDocumentSource) resolves(did string) bool {
	return s != nil && IsDIDWebVH(did)
}

// document returns the latest state of did's verified log, or nil. The log is
// checked against the current time, and a deactivated DID has no document.
func (s *didDocumentSource) document(did string) map[string]any {
	if !s.resolves(did) {
		return nil
	}
	if doc, done := s.docs[did]; done {
		return doc
	}
	var doc map[string]any
	if result, err := resolveWebvhForVerifier(did, s.fetch, s.record, s.cache); err == nil {
		doc = result.Document
	}
	s.docs[did] = doc
	return doc
}

// keys returns the keys did's document gives: the Ed25519 key for edVM, the
// ML-DSA-44 key for mlVM (skipped when mlVM is "" or wantML is false), and
// whether the document publishes an ML-DSA-44 assertion key. A key the
// document does not let did use for assertions is nil.
func (s *didDocumentSource) keys(did, edVM, mlVM string, wantML bool) documentKeys {
	var found documentKeys
	doc := s.document(did)
	if doc == nil || docID(doc) != did {
		return found
	}
	found.publishesMLDSA44 = didDocumentPublishesMLDSA44(doc, did)
	if edVM != "" {
		if raw, err := didDocumentAssertionKey(doc, did, edVM, "Ed25519"); err == nil {
			found.ed25519 = ed25519.PublicKey(raw)
		}
	}
	if mlVM != "" && wantML {
		if raw, err := didDocumentAssertionKey(doc, did, mlVM, "ML-DSA-44"); err == nil {
			key := new(mldsa44.PublicKey)
			if key.UnmarshalBinary(raw) == nil {
				found.mldsa44 = key
			}
		}
	}
	return found
}

// proofMethods returns the verificationMethod of a credential's Ed25519 proof
// (or of its composite proof) and, for a proof set or a composite proof, of
// its ML-DSA-44 proof ("" when there is none). Run it on proofs that passed
// proofsWellFormed.
func proofMethods(credential map[string]any) (edVM, mlVM string) {
	switch raw := credential["proof"].(type) {
	case map[string]any:
		vm, _ := raw["verificationMethod"].(string)
		if cs, _ := raw["cryptosuite"].(string); cs == CryptosuiteHybridEddsaMldsa44 {
			_, ml := HybridVerificationMethodPair(vm)
			return vm, ml
		}
		return vm, ""
	case []any, []map[string]any:
		proofs, _ := proofSet(raw)
		for _, p := range proofs {
			cs, _ := p["cryptosuite"].(string)
			vm, _ := p["verificationMethod"].(string)
			switch {
			case cs == CryptosuiteEddsaJcs2022 && edVM == "":
				edVM = vm
			case isMLDSA44Suite(cs) && mlVM == "":
				mlVM = vm
			}
		}
	}
	return edVM, mlVM
}
