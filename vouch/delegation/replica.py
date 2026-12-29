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
  (`vouch.delegation.grants.chain_binding_problem`, the same in the Rust core, the
  TypeScript SDK and the Go sidecar) checks it, and a signer refuses to sign
  a grant under a replica grant. A replica cannot hand its authority on.
- Equivocation proofs apply along the chain: a proof against the replica or
  the parent refuses the call. On a proof against a replica, the parent
  revokes that replica's grant (give it a `credential_status` entry when
  issuing it, so it can be revoked).

This is software only: nothing stops one replica key from being copied. A
copy is caught the same way as any other key copy, by its sessions.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Sequence, Tuple, Union

from vouch.delegation.grants import REASON_REPLICA_CHAIN_TOO_LONG, REPLICA_OF


def issue_replica_identity(
    parent: Any,
    *,
    action: Optional[Union[str, Sequence[str]]] = None,
    target: Optional[str] = None,
    resource: Optional[str] = None,
    replica: Optional[Any] = None,
    valid_seconds: int = 86400,
    credential_status: Optional[Dict[str, Any]] = None,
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
      replica: the replica's Signer; a fresh did:key identity when None.
      valid_seconds: how long the grant lasts.
      credential_status: a status list entry, so the parent can revoke the
        grant later.
      parent_credential: the grant or grant chain the parent holds.

    Returns:
      (replica Signer, replica grant). Under a grant, the grant is the whole
      chain, root first, ready to pass as the replica's
      ``parent_credential=``; else it is the one signed grant.
    """
    # An Agent signs the grant as its Signer does: the parent's own word.
    own = getattr(parent, "signer", None) or parent
    if replica is None:
        replica = _new_did_key_signer()
    if replica.did == own.did:
        raise ValueError("a replica needs a DID of its own")
    from vouch._operator_grant import signer_grant
    from vouch.agent import _inherited

    under = signer_grant(own, parent_credential)
    if under.parent is None:
        for name, value in (("action", action), ("target", target), ("resource", resource)):
            if value is None:
                raise ValueError(f"give {name}=, or pass the grant the parent holds")
    intent: Dict[str, Any] = {
        "action": action if under.parent is None else _replica_action(action, under.parent),
        "target": _inherited(target, "target", under.parent),
        "resource": _inherited(resource, "resource", under.parent),
        "delegatee": replica.did,
        REPLICA_OF: own.did,
    }
    if under.parent is None:
        grant = own.sign(
            intent=intent, valid_seconds=valid_seconds, credential_status=credential_status
        )
        return replica, grant
    options: Dict[str, Any] = {"valid_seconds": valid_seconds}
    if credential_status is not None:
        options["credential_status"] = credential_status
    made = under.grant(own, intent, **options)
    if under.path is not None:
        return replica, made
    from vouch.delegation.grants import grant_chain

    return replica, grant_chain(under.parent, made)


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
    """`replica_chain_too_long` when a credential's delegation chain goes on
    past a replica grant, else None. Reads a verified passport's chain, or,
    without one, the links `credential` carries (so a verifier that refused
    the credential can still name why)."""
    chain = getattr(passport, "delegation_chain", None) or []
    for index, link in enumerate(chain):
        intent = getattr(link, "intent", None)
        if isinstance(intent, dict) and REPLICA_OF in intent and index != len(chain) - 1:
            return REASON_REPLICA_CHAIN_TOO_LONG
    if passport is None and credential is not None:
        from vouch.delegation.grants import is_replica_grant

        if isinstance(credential, str):
            import json

            try:
                credential = json.loads(credential)
            except (ValueError, RecursionError):
                return None
        subject = credential.get("credentialSubject") if isinstance(credential, dict) else None
        links = subject.get("delegationChain") if isinstance(subject, dict) else None
        if isinstance(links, list) and any(
            is_replica_grant(link.get("parentCredential") if isinstance(link, dict) else None)
            for link in links[:-1]
        ):
            return REASON_REPLICA_CHAIN_TOO_LONG
    return None


def _new_did_key_signer() -> Any:
    import base64
    import json

    from vouch.keys import generate_identity
    from vouch.crypto.multikey import encode_ed25519_public
    from vouch.signer import Signer

    identity = generate_identity()
    x = json.loads(identity.public_key_jwk)["x"]
    raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
    return Signer(private_key=identity.private_key_jwk, did="did:key:" + encode_ed25519_public(raw))


__all__ = [
    "REPLICA_OF",
    "REASON_REPLICA_CHAIN_TOO_LONG",
    "issue_replica_identity",
    "replica_chain_problem",
]
