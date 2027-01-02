// The line an agent hands to whoever gives it permission, and what a grant
// says of the agent it is for. The rules are the core's (grant_chain).

package signer

import (
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// DelegateeKeys are the post-quantum public keys of one agent, as Multikey
// text ("u..."). "" stands for a key it does not have.
type DelegateeKeys struct {
	MLDSA     string `json:"mldsa,omitempty"`
	SLHDSA128 string `json:"slhdsa128,omitempty"`
}

// WriteAgentLine is the line an agent hands to whoever gives it permission:
// its DID, "=" and its post-quantum public keys (a comma between two). A
// did:key names only its Ed25519 key, so the grant names the others for it.
// Any other DID publishes its keys, so its line is the DID alone.
func WriteAgentLine(did string, keys DelegateeKeys) (string, error) {
	request := map[string]any{"fn": "writeAgentLine", "did": did}
	if keys.MLDSA != "" {
		request["mldsa"] = keys.MLDSA
	}
	if keys.SLHDSA128 != "" {
		request["slhdsa128"] = keys.SLHDSA128
	}
	line, err := grantRule(request)
	if err != nil {
		return "", err
	}
	text, _ := line.(string)
	return text, nil
}

// ReadAgentLine reads an agent's line: its DID, and the keys in it (nil for
// a line that is a DID alone). Anything else is an error.
func ReadAgentLine(line string) (did string, keys *DelegateeKeys, err error) {
	read, err := grantRule(map[string]any{"fn": "readAgentLine", "text": line})
	if err != nil {
		return "", nil, err
	}
	raw, err := core.Marshal(read)
	if err != nil {
		return "", nil, err
	}
	var out struct {
		DID           string         `json:"did"`
		DelegateeKeys *DelegateeKeys `json:"delegateeKeys"`
	}
	if err := core.Into(raw, &out); err != nil {
		return "", nil, err
	}
	return out.DID, out.DelegateeKeys, nil
}

// NameDelegatee puts in a grant's intent whom it is for: to is the agent's
// line or its DID. Keys in the line go in as delegateeKeys.
func NameDelegatee(intent map[string]any, to string) error {
	intent["delegatee"] = to
	if !strings.Contains(to, "=") {
		// A DID, or something the core refuses in its own words.
		return nil
	}
	did, keys, err := ReadAgentLine(to)
	if err != nil {
		return err
	}
	intent["delegatee"] = did
	if keys != nil {
		named := map[string]any{}
		if keys.MLDSA != "" {
			named["mldsa"] = keys.MLDSA
		}
		if keys.SLHDSA128 != "" {
			named["slhdsa128"] = keys.SLHDSA128
		}
		intent["delegateeKeys"] = named
	}
	return nil
}

// AgentLine is what this agent hands to whoever gives it permission: its DID
// and, for a did:key, every post-quantum key it signs with, as public text
// ("did:key:z6Mk...=uZg..."). `vouch whoami --keys` prints the same line.
// Whoever gives a grant passes it on as it is (DelegateOptions.To). A server
// that trusts the owner then needs to be told nothing about this agent.
func (a *AgentIdentity) AgentLine() (string, error) {
	return a.signer.agentLine()
}

func (s *Signer) agentLine() (string, error) {
	var keys DelegateeKeys
	var err error
	if s.mldsaPublic != nil {
		if keys.MLDSA, err = s.PublicKeyMLDSAMultikey(); err != nil {
			return "", err
		}
	}
	if s.HasSLHDSA128Key() {
		if keys.SLHDSA128, err = s.PublicKeySLHDSA128Multikey(); err != nil {
			return "", err
		}
	}
	return WriteAgentLine(s.did, keys)
}
