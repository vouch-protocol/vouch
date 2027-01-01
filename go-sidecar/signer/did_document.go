// DID documents for the verifier: did:web documents through a caller's
// DIDDocumentFetcher, and did:webvh ones through a caller's DIDLogFetcher
// (ResolveDIDWebVH, with the version record and the state cache).
//
// The verifier hands each document to the Rust core, which applies the strict
// key lookup every SDK applies: the key a proof names must be listed for
// assertions and controlled by the DID, and a document that lists a
// post-quantum assertion key (ML-DSA or SLH-DSA-SHA2-128s) requires that
// proof.

package signer

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// DIDDocumentFetcher returns the DID document of a did:web DID, the JSON
// object published at url (the URL DIDWebDocumentURL names). It decides how
// the document is fetched. These are the rules a network fetcher should keep:
// HTTPS only, no redirects, public addresses only, a deadline, a size cap, and
// a document that names a member twice is refused. encoding/json keeps the
// last copy of a repeated member without a word, so read the body, call
// CheckNoDuplicateKeys(body), and only then json.Unmarshal it. An error, or a nil
// document, means the document could not be fetched, and a DID whose keys are
// all pinned is then checked with them. The error of json.Unmarshal (a
// *json.SyntaxError or *json.UnmarshalTypeError) says that the answer was no
// JSON object: return it, or wrap it with %w, and the DID is refused. A function that reads a
// JSON object from a URL can serve as this and as a StatusListFetcher.
type DIDDocumentFetcher func(url string) (map[string]any, error)

const didWebPrefix = "did:web:"

// DIDWebDocumentURL returns the HTTPS URL of a did:web DID's document. A DID
// that breaks a did:web rule (an IP address for a host, a path segment such as
// "..") is an error, so the URL always names the host the DID names.
//
//	did:web:example.com -> https://example.com/.well-known/did.json
//	did:web:example.com:user:alice -> https://example.com/user/alice/did.json
//	did:web:example.com%3A8443 -> https://example.com:8443/.well-known/did.json
func DIDWebDocumentURL(did string) (string, error) {
	if !strings.HasPrefix(did, didWebPrefix) {
		return "", errors.New("not a did:web identifier")
	}
	// The core checks the DID, with the rules it has for a trusted root.
	if _, err := NormalizeTrustedRoot(did); err != nil {
		return "", errors.New("not a did:web identifier: " +
			strings.TrimPrefix(err.Error(), ErrTrustedRoot.Error()+": "))
	}
	host, path, hasPath := strings.Cut(did[len(didWebPrefix):], ":")
	// The one escape a host may hold is the colon before its port.
	if at := strings.IndexByte(host, '%'); at >= 0 {
		host = host[:at] + ":" + host[at+len("%3A"):]
	}
	if !hasPath {
		return "https://" + host + "/.well-known/did.json", nil
	}
	return "https://" + host + "/" + strings.ReplaceAll(path, ":", "/") + "/did.json", nil
}

// docID returns a DID document's id, or "".
func docID(doc map[string]any) string {
	id, _ := doc["id"].(string)
	return id
}

// didDocumentSource finds the DID documents of one verification through the
// caller's fetchers, each DID at most once. A did:webvh log is checked against
// record (nil: none), reusing the states cache keeps (nil: none).
type didDocumentSource struct {
	fetch    DIDDocumentFetcher // nil: no did:web documents
	fetchLog DIDLogFetcher      // nil: no did:webvh logs
	record   DIDWebVHVersionRecord
	cache    *DIDWebVHStateCache
	docs     map[string]map[string]any // nil: the DID could not be resolved
}

// documentSource is the source these options give, or nil when they give no
// fetcher.
func (c *verifyConfig) documentSource() *didDocumentSource {
	if c.didDocFetch == nil && c.didLogFetch == nil {
		return nil
	}
	source := &didDocumentSource{fetch: c.didDocFetch, fetchLog: c.didLogFetch, docs: map[string]map[string]any{}}
	if c.didLogFetch != nil {
		source.record, source.cache = c.webvhRecordInUse(), c.webvhCache
	}
	return source
}

// resolves reports whether the source has a fetcher for did's document.
func (s *didDocumentSource) resolves(did string) bool {
	return s != nil && fetcherFor(did, s.fetch, s.fetchLog)
}

// fetcherFor reports whether one of the two fetchers reads did's document: a
// did:webvh log through fetchLog, a did:web document through fetch. The guard
// and the verifier both ask this, so the key resolver is kept away from
// exactly the DIDs whose documents are read.
func fetcherFor(did string, fetch DIDDocumentFetcher, fetchLog DIDLogFetcher) bool {
	if IsDIDWebVH(did) {
		return fetchLog != nil
	}
	return fetch != nil && strings.HasPrefix(did, didWebPrefix)
}

// document returns did's document, or nil when it cannot be found: the
// did:web document as it was fetched (the core refuses one that names another
// DID), or the latest state of the did:webvh log, checked against the current
// time. A log that came and was refused gives what refusedLogDocument says.
func (s *didDocumentSource) document(did string) map[string]any {
	if !s.resolves(did) {
		return nil
	}
	if doc, done := s.docs[did]; done {
		return doc
	}
	var doc map[string]any
	if IsDIDWebVH(did) {
		result, err := resolveWebvhForVerifier(did, s.fetchLog, s.record, s.cache)
		if err == nil {
			doc = result.Document
		} else {
			doc = refusedLogDocument(err)
		}
	} else if url, err := DIDWebDocumentURL(did); err == nil {
		fetched, err := s.fetch(url)
		var broken *json.SyntaxError
		var other *json.UnmarshalTypeError
		switch {
		case err == nil:
			doc = fetched
		case errors.As(err, &broken), errors.As(err, &other), err == io.EOF, unusableAnswer(err):
			// An answer that is no JSON object, or an empty one (a JSON
			// decoder's own io.EOF): the core refuses an empty document,
			// whatever keys are pinned.
			doc = map[string]any{}
		}
	}
	s.docs[did] = doc
	return doc
}

// refusedLogDocument is what the core is handed for a did:webvh DID whose log
// could not be used: nil when the fetch failed, so the DID's pinned keys may
// still count. The core refuses the other two whatever keys are pinned: the
// one that says the DID is deactivated, and the empty one for a log that came
// and did not pass its own checks.
func refusedLogDocument(err error) map[string]any {
	var refused *DIDWebVHError
	if !errors.As(err, &refused) {
		return nil
	}
	switch refused.Code {
	case DIDWebVHDeactivated:
		return map[string]any{"deactivated": true}
	case DIDWebVHInvalidDID, DIDWebVHUnsupported, DIDWebVHTooLarge:
		return map[string]any{}
	}
	return nil
}
