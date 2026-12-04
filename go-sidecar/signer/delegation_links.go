package signer

import (
	"errors"
)

// ParentGrants reads a parent the way it arrives as JSON: a single grant (an
// object) or a grant chain (a list of grants, root first). It returns the
// grants root first, with the same checks and texts Sign applies to
// SignOptions.ParentCredential and SignOptions.ParentChain.
func ParentGrants(parent any) ([]map[string]any, error) {
	switch p := parent.(type) {
	case map[string]any:
		if p == nil {
			break
		}
		return parentGrantsOfGrant(p)
	case []map[string]any:
		return parentGrantsOfChain(p)
	case []any:
		chain := make([]map[string]any, len(p))
		for i, item := range p {
			chain[i], _ = item.(map[string]any)
		}
		return parentGrantsOfChain(chain)
	}
	return nil, errors.New(
		"parentCredential must be a grant (an object) or a grant chain (a list of grants, root first)",
	)
}

// DelegationLinks builds the delegationChain links for a credential the
// delegatee agentDID signs with intent under parent (a grant, or a grant
// chain root first). It is the step Sign runs under a parent, for an agent
// that holds no key in this process (its key sits in a sidecar, a KMS or
// another program) and needs the links to hand to whatever signs for it.
//
// It applies the same checks as signing: the last grant must be signed and
// name agentDID as its delegatee, the grants must follow on from and be bound
// to each other, and intent must stay inside the chain on every dimension
// (resource, action, target and the rest of the non-expansion rule). A
// refusal carries the same reason Sign gives.
//
// For a sub-grant (an intent that names a delegatee) Sign attaches no links;
// it names the parent grant by digest instead (see GrantChain).
func DelegationLinks(parent any, intent map[string]any, agentDID string) ([]map[string]any, error) {
	grants, err := ParentGrants(parent)
	if err != nil {
		return nil, err
	}
	if intent == nil {
		return nil, errors.New("the intent must be an object")
	}
	// The chain check reads only the delegatee's DID, so a Signer that holds
	// nothing else runs it exactly as signing does.
	return (&Signer{did: agentDID}).extendDelegationChain(grants, intent)
}
