package signer

import "encoding/hex"

// What the tests of live messages with both signatures need from inside the
// package: the keys a heartbeat session holds in memory, and a card signed
// from a body (a card counted at a vitals service names it in its body).

// SessionJobKeysForTest is the current session's id, session seed and ML-DSA
// key pair (raw), as the session holds them.
func SessionJobKeysForTest(h *HeartbeatSession) (sessionID string, seed, mldsaSecret, mldsaPublic []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.job == nil {
		return "", nil, nil, nil
	}
	if h.job.mldsa != nil {
		mldsaSecret, _ = h.job.mldsa.MarshalBinary()
		mldsaPublic = mldsaPublicBytes(mldsaPublicOf(h.job.mldsa))
	}
	return h.job.sessionID, h.job.seed, mldsaSecret, mldsaPublic
}

// AgentKeysForTest is the identity's Ed25519 seed (hex) and its ML-DSA key
// pair (raw).
func AgentKeysForTest(a *AgentIdentity) (seedHex string, mldsaSecret, mldsaPublic []byte) {
	mldsaSecret, _ = a.signer.mldsaPrivate.MarshalBinary()
	return hex.EncodeToString(a.signer.ed25519Private.Seed()), mldsaSecret, mldsaPublicBytes(a.signer.mldsaPublic)
}

// IssueJobCardForTest signs the card of body for to (a DID or an agent line).
func IssueJobCardForTest(a *AgentIdentity, to string, body map[string]any, storeID, target string) (map[string]any, error) {
	whom := map[string]any{}
	if err := NameDelegatee(whom, to); err != nil {
		return nil, err
	}
	if storeID == "" {
		var err error
		if _, storeID, err = newJobIDs(); err != nil {
			return nil, err
		}
	}
	return a.issueJobCard(whom, body, storeID, target)
}
