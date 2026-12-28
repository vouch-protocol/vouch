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

from typing import Any, Dict, Optional, Tuple

from vouch.delegation.grants import REASON_REPLICA_CHAIN_TOO_LONG, REPLICA_OF


def issue_replica_identity(
    parent: Any,
    *,
    action: str,
    target: str,
    resource: str,
    replica: Optional[Any] = None,
    valid_seconds: int = 86400,
    credential_status: Optional[Dict[str, Any]] = None,
    post_quantum: bool = True,
) -> Tuple[Any, Dict[str, Any]]:
    """Make a replica identity of `parent` and the grant it acts under.

    Args:
      parent: the parent agent: a Signer, or an Agent (it signs as its
        Signer does).
      action, target, resource: what the replica may do (no more than the
        parent may).
      replica: the replica's Signer; a fresh did:key identity when None.
      valid_seconds: how long the grant lasts.
      credential_status: a status list entry, so the parent can revoke the
        grant later.
      post_quantum: sign the grant with both proofs, Ed25519 and ML-DSA (the
        default). False signs it with the Ed25519 proof alone.

    Returns:
      (replica Signer, signed replica grant).
    """
    # An Agent signs the grant as its Signer does: the parent's own word.
    own = getattr(parent, "signer", None) or parent
    if replica is None:
        replica = _new_did_key_signer()
    if replica.did == own.did:
        raise ValueError("a replica needs a DID of its own")
    grant = own.sign(
        intent={
            "action": action,
            "target": target,
            "resource": resource,
            "delegatee": replica.did,
            REPLICA_OF: own.did,
        },
        valid_seconds=valid_seconds,
        credential_status=credential_status,
        post_quantum=post_quantum,
    )
    return replica, grant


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
