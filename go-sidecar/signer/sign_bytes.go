package signer

import (
	"crypto/ed25519"
	"errors"
)

// SignBytes signs message with the Ed25519 key as it is, with no credential
// around it. The sidecar uses it for the browser extension's content
// signatures, whose message is the JCS form of an object naming the content,
// its hash, the origin and the time. It needs the private key in this
// process; a backend Signer (a cloud key) refuses.
func (s *Signer) SignBytes(message []byte) ([]byte, error) {
	if s.ed25519Private == nil {
		return nil, errors.New("this signer holds no private key")
	}
	return ed25519.Sign(s.ed25519Private, message), nil
}
