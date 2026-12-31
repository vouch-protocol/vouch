package signer

import (
	"errors"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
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

// IssueReplica makes a replica identity of this agent, and the chain it acts
// under, root first: the replica grant alone when this identity holds no
// chain, or the held chain with the replica grant last. It is the Go form of
// Python's vouch.delegation.replica.issue_replica_identity, which gives the
// same chain.
//
// Two running copies of one agent cannot both hold a live session under one
// DID. So each copy gets a DID of its own, and this agent signs it a replica
// grant: a grant that names the copy as its delegatee and carries replicaOf,
// this agent's DID. The copy may do this action, at this service, on this
// resource and what is under it. Without a job card every verifier refuses
// a chain that goes on past a replica grant (replica_chain_too_long), so a
// copy cannot hand its grant on.
//
// The replica remembers its grant, so it signs with no ParentChain. When
// this identity holds a chain (it was made by Helper, or is a replica
// itself), the replica grant is signed under that chain and the replica
// holds the whole chain, root first: under a job card the replica's calls
// count against the card's limits, and it may make helpers, never another
// replica. Otherwise the grant is signed by this identity alone, never under
// the grant VOUCH_GRANT names.
func (a *AgentIdentity) IssueReplica(action, target, resource string, opts ReplicaOptions) (*AgentIdentity, []map[string]any, error) {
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
	held := a.heldOwn()
	// The grant names the replica's post-quantum keys, so no server has to be
	// told of a copy made a moment ago. With one signature it names none: a
	// named key would ask for its proof.
	to := replica.DID()
	if pqdefault.Resolve(opts.PostQuantum) {
		line, err := replica.AgentLine()
		if err != nil {
			return nil, nil, err
		}
		to = line
	}
	intent := map[string]any{"action": action, "target": target, "resource": resource, ReplicaOf: a.DID()}
	if err := NameDelegatee(intent, to); err != nil {
		return nil, nil, err
	}
	grant, err := a.signer.Sign(SignOptions{
		Intent:           intent,
		ValidSeconds:     valid,
		CredentialStatus: opts.CredentialStatus,
		PostQuantum:      opts.PostQuantum,
		ParentChain:      held,
	})
	if err != nil {
		return nil, nil, err
	}
	chain := []map[string]any{grant}
	if held != nil {
		if chain, err = GrantChain(held, grant); err != nil {
			return nil, nil, err
		}
	}
	replica.hold(chain)
	return replica, chain, nil
}
