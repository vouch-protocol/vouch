package signer

import (
	"errors"
)

// DefaultReplicaSeconds is how long a replica grant lasts when nothing else
// is said: one day.
const DefaultReplicaSeconds = 86400

// ReplicaOptions says more about a replica grant.
type ReplicaOptions struct {
	// Replica is the copy's identity. A fresh did:key identity when nil.
	Replica *AgentIdentity
	// ValidSeconds is how long the grant lasts (DefaultReplicaSeconds when
	// zero).
	ValidSeconds int
	// CredentialStatus is a status list entry, so this agent can revoke the
	// grant later.
	CredentialStatus map[string]any
	// PostQuantum is as in SignOptions: the grant carries both proofs unless
	// it is Bool(false).
	PostQuantum *bool
}

// IssueReplica makes a replica identity of this agent, and the grant it acts
// under. It is the Go form of Python's
// vouch.delegation.replica.issue_replica_identity.
//
// Two running copies of one agent cannot both hold a live session under one
// DID. So each copy gets a DID of its own, and this agent signs it a replica
// grant: a grant that names the copy as its delegatee and carries replicaOf,
// this agent's DID. The copy may do this action, at this service, on this
// resource and what is under it, and signs with the grant as its
// SignOptions.ParentCredential. Every verifier refuses a chain that goes on
// past a replica grant (replica_chain_too_long), so a copy cannot hand its
// grant on.
//
// The grant is signed by this identity alone, never under the grant
// VOUCH_GRANT names.
func (a *AgentIdentity) IssueReplica(action, target, resource string, opts ReplicaOptions) (*AgentIdentity, map[string]any, error) {
	replica := opts.Replica
	if replica == nil {
		made, err := NewAgentIdentity("")
		if err != nil {
			return nil, nil, err
		}
		replica = made
	}
	if replica.DID() == a.DID() {
		return nil, nil, errors.New("a replica needs a DID of its own")
	}
	valid := opts.ValidSeconds
	if valid == 0 {
		valid = DefaultReplicaSeconds
	}
	grant, err := a.signer.Sign(SignOptions{
		Intent: map[string]any{
			"action":    action,
			"target":    target,
			"resource":  resource,
			"delegatee": replica.DID(),
			ReplicaOf:   a.DID(),
		},
		ValidSeconds:     valid,
		CredentialStatus: opts.CredentialStatus,
		PostQuantum:      opts.PostQuantum,
	})
	if err != nil {
		return nil, nil, err
	}
	return replica, grant, nil
}
