package signer

import (
	"fmt"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
)

// heldElsewhere is the refusal of a backend signer asked for an ML-DSA proof:
// its key lives in another place, which signs with Ed25519 only.
func (s *Signer) heldElsewhere() error {
	return fmt.Errorf("the key of %s is held elsewhere, so this signer signs with the Ed25519 key "+
		"alone: sign with PostQuantum: signer.Bool(false)", shown.DID(s.did))
}

// FinishRobotics runs the core's robotics "finish" for a credential the core
// prepared for this signer. request is the finish request: the prepared
// credential, this signer's Ed25519 signature over its signing input, and its
// Ed25519 public key. The answer is the signed credential as JSON text.
//
// With postQuantum the core adds the ML-DSA proof beside the Ed25519 one, so
// the credential carries both. The signer then needs its ML-DSA key in this
// process: a backend signer, or one with no ML-DSA key, is refused. The
// secret key goes to the core inside the request text, which is wiped after
// the call. Without postQuantum the credential keeps the Ed25519 proof alone.
func (s *Signer) FinishRobotics(request map[string]any, postQuantum bool) ([]byte, error) {
	if s == nil {
		return nil, fmt.Errorf("a signer is required")
	}
	asked := make(map[string]any, len(request)+2)
	for name, value := range request {
		asked[name] = value
	}
	secrets := map[string][]byte{}
	if postQuantum {
		if s.signFunc != nil {
			return nil, s.heldElsewhere()
		}
		if isNilValue(s.mldsaPrivate) {
			return nil, s.noMLDSA()
		}
		public := mldsaPublicBytes(s.mldsaPublic)
		if public == nil {
			return nil, s.noMLDSA()
		}
		secret, err := s.mldsaPrivate.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("marshal ML-DSA private: %w", err)
		}
		defer clear(secret)
		asked["mldsaPublicKey"] = b64std(public)
		secrets["mldsaSecretKey"] = secret
	} else {
		asked["postQuantum"] = false
	}
	out, err := core.RoboticsSecret("finish", asked, secrets)
	if err != nil {
		return nil, coreError(err)
	}
	return out, nil
}
