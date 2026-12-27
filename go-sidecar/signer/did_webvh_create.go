package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// CreateDIDWebVHLog makes a new did:webvh DID for an Ed25519 key, and the
// first entry of its log (did:webvh 1.0, "Create (Register)"). It is the Go
// form of Python's vouch.did.webvh.create_log.
//
// key is the 32-byte Ed25519 seed or the ed25519.PrivateKey. domain is
// "example.com", or "example.com:8443" with a port. path is the path
// segments, such as []string{"dids", "issuer"}; with none the log goes under
// /.well-known/. now is the entry's time, cut to whole seconds (the current
// time when zero).
//
// It gives back the DID and the did.jsonl bytes to host at
// DIDWebVHLogURL(did). The same key, domain, path and time always give the
// same DID and the same bytes. The log is checked before it is given back.
//
// A domain or path that breaks a did:webvh rule is a *DIDWebVHError. A key
// of the wrong size is a plain error.
func CreateDIDWebVHLog(key []byte, domain string, path []string, now time.Time) (string, []byte, error) {
	var seed []byte
	switch len(key) {
	case ed25519.SeedSize:
		seed = append([]byte(nil), key...)
	case ed25519.PrivateKeySize:
		seed = ed25519.PrivateKey(key).Seed()
	default:
		return "", nil, errors.New("the key must be a 32-byte Ed25519 seed or an ed25519.PrivateKey")
	}
	defer clear(seed)
	if now.IsZero() {
		now = time.Now()
	}
	segments := path
	if segments == nil {
		segments = []string{}
	}
	answer, err := core.CreateDidWebvhLog(map[string]any{
		"domain": domain,
		"path":   segments,
		"now":    formatProtocolTime(now),
	}, seed)
	if err != nil {
		return "", nil, coreError(err)
	}
	var out struct {
		DID   string `json:"did"`
		Log   string `json:"log"`
		Error *struct {
			Code string `json:"code"`
			Text string `json:"text"`
		} `json:"error"`
	}
	if err := json.Unmarshal(answer, &out); err != nil {
		return "", nil, err
	}
	if out.Error != nil {
		return "", nil, &DIDWebVHError{Code: out.Error.Code, Text: out.Error.Text}
	}
	if out.DID == "" || out.Log == "" {
		return "", nil, errors.New("the core gave no did:webvh log")
	}
	return out.DID, []byte(out.Log), nil
}
