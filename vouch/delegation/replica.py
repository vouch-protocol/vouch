"""
Replica identities: one DID per running copy of an agent.

Session lineage (`vouch.heartbeat.lineage`) keeps one live heartbeat session per agent
DID, so two running copies of one agent cannot both hold a session under one
DID. Each copy gets its own DID instead: the parent agent issues it a replica
grant, an ordinary delegation grant (`vouch.delegation.grants`) that names the
replica as its delegatee and is marked as not to be delegated further.

- `issue_replica_identity` makes a replica DID (or takes one) and signs the
  grant. The replica signs its credentials under it (`parent_credential=`),
  so every credential it signs carries the one link parent -> replica.
- Every verifier refuses a chain that goes on past a replica grant
  (`replica_chain_too_long`): the delegation-chain binding rule
  (`vouch.delegation.grants.chain_binding_problem`, the Rust core's in every
  SDK) checks it, and a signer refuses to sign a grant under a replica grant.
  Without a job card, a replica cannot hand its authority on. Under a job
  card, a replica may sign ordinary helper grants (no wider than itself,
  counted against the card's limits and stopped by its stop like any helper),
  but never another replica grant, and nor may any helper below it.
- Equivocation proofs apply along the chain: a proof against the replica or
  the parent refuses the call. On a proof against a replica, the parent
  revokes that replica's grant (give it a `credential_status` entry when
  issuing it, so it can be revoked).

This is software only: nothing stops one replica key from being copied. A
copy is caught the same way as any other key copy, by its sessions.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Sequence, Tuple, Union

from vouch.delegation.grants import (
    REASON_REPLICA_CHAIN_TOO_LONG,
    REPLICA_OF,
    delegatee_members,
)


def issue_replica_identity(
    parent: Any,
    *,
    action: Optional[Union[str, Sequence[str]]] = None,
    target: Optional[str] = None,
    resource: Optional[str] = None,
    replica: Optional[Any] = None,
    valid_seconds: int = 86400,
    credential_status: Optional[Dict[str, Any]] = None,
    post_quantum: bool = True,
    parent_credential: Optional[Any] = None,
) -> Tuple[Any, Any]:
    """Make a replica identity of `parent` and the grant it acts under.

    Under a grant the parent holds (``parent_credential=``, or the one
    ``VOUCH_GRANT`` names), the replica grant is signed under it, so a
    replica of an agent with a job card works under that card: its calls
    count against the same lines as the parent's.

    Args:
      parent: the parent agent: a Signer, or an Agent (it signs as its
        Signer does).
      action, target, resource: what the replica may do (no more than the
        parent may). Under a grant, each one left out is the grant's own.
      replica: the replica's AgentIdentity; a new did:key identity, kept in
        memory, when None.
      valid_seconds: how long the grant lasts.
      credential_status: a status list entry, so the parent can revoke the
        grant later.
      post_quantum: sign the grant with both proofs, Ed25519 and ML-DSA (the
        default). False signs it with the Ed25519 proof alone.
      parent_credential: the grant or grant chain the parent holds.

    Returns:
      (replica AgentIdentity, replica grant). The replica works under its
      grant from then on: ``replica.sign(...)``, ``replica.sign_call(...)``
      and, under a job card, ``replica.helper(...)`` need no
      ``parent_credential``. Under a grant, the grant is the whole chain,
      root first; else it is the one signed grant.

    Raises:
      TypeError: ``replica`` is not an AgentIdentity.
    """
    # An Agent signs the grant as its Signer does: the parent's own word.
    own = getattr(parent, "signer", None) or parent
    from vouch.agent import AgentIdentity, _inherited

    if replica is None:
        replica = AgentIdentity(persist=False)
    elif not isinstance(replica, AgentIdentity):
        raise TypeError("replica= takes an AgentIdentity (or leave it out for a new one)")
    if replica.did == own.did:
        raise ValueError("a replica needs a DID of its own")
    from vouch._operator_grant import signer_grant

    if parent_credential is None and isinstance(parent, AgentIdentity):
        parent_credential = parent._held
    under = signer_grant(own, parent_credential)
    if under.parent is None:
        for name, value in (("action", action), ("target", target), ("resource", resource)):
            if value is None:
                raise ValueError(f"give {name}=, or pass the grant the parent holds")
    # The grant names the replica's post-quantum keys, so no server has to be
    # told of a copy made a moment ago.
    intent: Dict[str, Any] = {
        "action": action if under.parent is None else _replica_action(action, under.parent),
        "target": _inherited(target, "target", under.parent),
        "resource": _inherited(resource, "resource", under.parent),
        **delegatee_members(replica if post_quantum else replica.did),
        REPLICA_OF: own.did,
    }
    if under.parent is None:
        grant: Any = own.sign(
            intent=intent,
            valid_seconds=valid_seconds,
            credential_status=credential_status,
            post_quantum=post_quantum,
        )
        replica._held = [grant]
        replica._made_with_grant = True
        return replica, grant
    options: Dict[str, Any] = {"valid_seconds": valid_seconds, "post_quantum": post_quantum}
    if credential_status is not None:
        options["credential_status"] = credential_status
    made = under.grant(own, intent, **options)
    if under.path is None:
        from vouch.delegation.grants import grant_chain

        made = grant_chain(under.parent, made)
    replica._held = made if isinstance(made, list) else [made]
    replica._made_with_grant = True
    return replica, made


def _replica_action(action: Optional[Union[str, Sequence[str]]], held: Any) -> Any:
    """The replica's action: the one given (a list is sorted and each name kept
    once), else the grant's own."""
    from vouch.agent import _action_value
    from vouch.autosign import _parent_intent

    if action is not None:
        return _action_value(action)
    own = _parent_intent(held).get("action")
    if isinstance(own, str) and own:
        return own
    if isinstance(own, list) and own and all(isinstance(a, str) for a in own):
        return list(own)
    raise ValueError("give action=: the grant the parent holds names none")


def replica_chain_problem(passport: Any, credential: Any = None) -> Optional[str]:
    """`replica_chain_too_long` when a credential's delegation chain breaks
    the replica rule, else None: without a job card, a replica grant
    anywhere but last; under a job card, a replica grant with another replica
    grant below it (a replica may hand on ordinary helper grants there, never
    the right to make copies). The rule is the core's (``replicaRuleBroken``).
    Reads a verified passport's chain, or, without one, the links
    `credential` carries (so a verifier that refused the credential can
    still name why)."""
    from vouch.delegation.grants import _rule

    chain = getattr(passport, "delegation_chain", None) or []
    intents = [getattr(link, "intent", None) for link in chain]
    if chain and all(isinstance(i, dict) for i in intents):
        if _rule("replicaRuleBroken", intents=intents) is not None:
            return REASON_REPLICA_CHAIN_TOO_LONG
    if passport is None and credential is not None:
        if isinstance(credential, str):
            import json

            try:
                credential = json.loads(credential)
            except (ValueError, RecursionError):
                return None
        subject = credential.get("credentialSubject") if isinstance(credential, dict) else None
        links = subject.get("delegationChain") if isinstance(subject, dict) else None
        if not isinstance(links, list):
            return None
        grants = [
            link.get("parentCredential") if isinstance(link, dict) else None for link in links
        ]
        found = []
        for grant in grants:
            inner = grant.get("credentialSubject") if isinstance(grant, dict) else None
            intent = inner.get("intent") if isinstance(inner, dict) else None
            if not isinstance(intent, dict):
                return None
            found.append(intent)
        if found and _rule("replicaRuleBroken", intents=found) is not None:
            return REASON_REPLICA_CHAIN_TOO_LONG
    return None


def _new_did_key_signer() -> Any:
    """A new did:key identity's Signer. It holds the identity's ML-DSA key
    too, as every new identity does, so it signs with both proofs."""
    from vouch.keys import generate_identity
    from vouch.signer import Signer

    return Signer.from_keypair(generate_identity())


__all__ = [
    "REPLICA_OF",
    "REASON_REPLICA_CHAIN_TOO_LONG",
    "issue_replica_identity",
    "replica_chain_problem",
]
