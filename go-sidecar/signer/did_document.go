// did:webvh DID documents for the verifier.
//
// The Go signer resolves DID documents only for did:webvh, through a caller's
// DIDLogFetcher (ResolveDIDWebVH, with the version record and the state
// cache). The verifier hands each resolved document to the Rust core, which
// applies the strict key lookup every SDK applies (the key a proof names
// must be listed for assertions and controlled by the DID; a document that
// lists an ML-DSA-44 assertion key requires the post-quantum proof).

package signer

// docID returns a DID document's id, or "".
func docID(doc map[string]any) string {
	id, _ := doc["id"].(string)
	return id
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
