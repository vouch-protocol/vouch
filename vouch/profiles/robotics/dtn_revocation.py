"""
DTN revocation primitives:

  - PAD-112: conditional dead-man revocation. An authority pre-signs, while in
    contact, a revocation that becomes active offline if a renewal is not observed
    by a named epoch. Peers and the node itself enforce it.
  - PAD-120: carried proof of validity. The authority commits its set of valid
    credential ids to a signed Merkle root at an epoch; a node carries a compact
    inclusion witness proving its own credential is in the valid set, which a
    verifier checks while holding no status list.

A dead-man revocation is cancelled only by a renewal the authority signed for
the same target credential. A witness or non-revocation proof is checked for
the credential actually presented, and the signed root's epoch must be within
the consequence-scaled gap of the verifier's epoch and never older than a root
already seen (no rollback). Both verifiers return (ok, root_epoch).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from vouch.crypto import merkle
from vouch.profiles.robotics import accumulator as _acc
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    VerifiedPair,
    is_strict_int,
    issuer_id,
    iter_pairs,
    verify_typed_credential,
)
from vouch.profiles.robotics.freshness import epoch_acceptable
from vouch.status.list import CONSEQUENCE_CRITICAL

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
CONDITIONAL_REVOCATION_TYPE = "ConditionalRevocationCredential"
REVOCATION_RENEWAL_TYPE = "ConditionalRevocationRenewal"
# Longest Merkle witness a verifier walks (2**64 leaves is far beyond any set).
MAX_WITNESS_STEPS = 64
VALIDITY_ROOT_TYPE = "ValiditySetRootCredential"
REVOCATION_ACCUMULATOR_TYPE = "RevocationAccumulatorRoot"


# --------------------------------------------------------------------------- #
# PAD-112: conditional dead-man revocation
# --------------------------------------------------------------------------- #


def build_conditional_revocation(
    authority_signer: Any,
    *,
    target_credential_id: str,
    subject_did: str,
    deadline_epoch: int,
) -> Dict[str, Any]:
    """
    Pre-sign a revocation of `target_credential_id` that becomes active if no
    renewal at or beyond `deadline_epoch` is observed. Distribute with the node
    and its peers.
    """
    if not target_credential_id:
        raise RoboticsError("target_credential_id is required")
    if not is_strict_int(deadline_epoch) or deadline_epoch < 0:
        raise RoboticsError("deadline_epoch must be a non-negative integer")
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", CONDITIONAL_REVOCATION_TYPE],
        "issuer": authority_signer.get_did(),
        "credentialSubject": {
            "id": subject_did,
            "targetCredentialId": target_credential_id,
            "deadlineEpoch": deadline_epoch,
            "renewalPredicate": "renewal_epoch_gte_deadline",
        },
    }
    return attach_proof(credential, authority_signer)


def verify_conditional_revocation(
    credential: Dict[str, Any],
    authority_public_key: Any,
    *,
    now: Optional[datetime] = None,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify the authority's bound proof on a conditional revocation. Returns (ok, subject).

    ``authority_public_key`` is a ``{did: key}`` map, a resolver, or the bare
    key of a did:key authority; None is refused. ``now`` is the verifier's
    clock for any validity window (default: the wall clock).
    """
    subject = verify_typed_credential(
        credential, authority_public_key, CONDITIONAL_REVOCATION_TYPE, now=now
    )
    if subject is None:
        return False, None
    if not isinstance(subject.get("targetCredentialId"), str) or not is_strict_int(
        subject.get("deadlineEpoch")
    ):
        return False, None
    return True, subject


def build_revocation_renewal(
    authority_signer: Any,
    *,
    target_credential_id: str,
    subject_did: str,
    renewal_epoch: int,
) -> Dict[str, Any]:
    """The authority signs a renewal of `target_credential_id` at `renewal_epoch`,
    cancelling a dead-man revocation whose deadline is at or before that epoch."""
    if not target_credential_id or not subject_did:
        raise RoboticsError("target_credential_id and subject_did are required")
    if not is_strict_int(renewal_epoch) or renewal_epoch < 0:
        raise RoboticsError("renewal_epoch must be a non-negative integer")
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", REVOCATION_RENEWAL_TYPE],
        "issuer": authority_signer.get_did(),
        "credentialSubject": {
            "id": subject_did,
            "targetCredentialId": target_credential_id,
            "renewalEpoch": renewal_epoch,
        },
    }
    return attach_proof(credential, authority_signer)


def conditional_revocation_active(
    subject: Dict[str, Any],
    *,
    current_epoch: int,
    authority_did: Optional[str] = None,
    verified_renewals: Optional[List[VerifiedPair]] = None,
) -> bool:
    """
    True if the dead-man revocation has fired: the deadline has passed and no
    renewal at or beyond the deadline was observed.

    Only signed renewals count. `verified_renewals` is the list
    :func:`vouch.profiles.robotics._verify.collect_verified` returns for
    ``ConditionalRevocationRenewal`` credentials (any other item is ignored).
    A renewal counts only when its issuer is `authority_did`, it names the
    same target credential and subject, and its renewalEpoch is at or past
    the deadline. A node self-revokes and peers refuse it once this is true.

    `authority_did` comes from the caller, not from the revocation: pass the
    issuer that :func:`verify_conditional_revocation` verified for this
    revocation. Passing any other DID lets that party's renewals cancel it.
    """
    deadline = subject.get("deadlineEpoch") if isinstance(subject, dict) else None
    if not is_strict_int(deadline):
        raise RoboticsError("subject missing integer deadlineEpoch")
    if not is_strict_int(current_epoch):
        raise RoboticsError("current_epoch must be an integer")
    if current_epoch <= deadline:
        return False  # deadline not yet reached
    if verified_renewals and not authority_did:
        raise RoboticsError("authority_did is required to weigh renewals")
    for issuer, renewal in iter_pairs(verified_renewals or []):
        if issuer != authority_did:
            continue
        if renewal.get("targetCredentialId") != subject.get("targetCredentialId"):
            continue
        if renewal.get("id") != subject.get("id"):
            continue
        epoch = renewal.get("renewalEpoch")
        if is_strict_int(epoch) and epoch >= deadline:
            return False
    return True


# --------------------------------------------------------------------------- #
# PAD-120: carried proof of validity (Merkle valid-set witness)
# --------------------------------------------------------------------------- #


def _sorted_leaves(valid_ids: List[str]) -> "Tuple[List[str], List[bytes]]":
    ordered = sorted(set(valid_ids))
    if not ordered:
        raise RoboticsError("valid_ids must be non-empty")
    return ordered, [cid.encode("utf-8") for cid in ordered]


def build_validity_root(
    authority_signer: Any,
    *,
    valid_ids: List[str],
    epoch: int,
) -> Dict[str, Any]:
    """
    Commit the authority's set of valid credential ids to a signed Merkle root at
    `epoch`. Published/distributed compactly (the root, not the whole set).
    """
    if not is_strict_int(epoch) or epoch < 0:
        raise RoboticsError("epoch must be a non-negative integer")
    ordered, leaves = _sorted_leaves(valid_ids)
    tree = merkle.MerkleTree(leaves=leaves)
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", VALIDITY_ROOT_TYPE],
        "issuer": authority_signer.get_did(),
        "credentialSubject": {
            "id": authority_signer.get_did(),
            "epoch": epoch,
            "validSetRoot": tree.root_multibase(),
            "validSetSize": len(ordered),
        },
    }
    return attach_proof(credential, authority_signer)


def build_validity_witness(*, valid_ids: List[str], credential_id: str) -> Dict[str, Any]:
    """
    Build a compact inclusion witness proving `credential_id` is in the valid set.
    The node carries this and presents it; size is O(log n).
    """
    ordered, leaves = _sorted_leaves(valid_ids)
    if credential_id not in ordered:
        raise RoboticsError("credential_id is not in the valid set")
    index = ordered.index(credential_id)
    tree = merkle.MerkleTree(leaves=leaves)
    proof = tree.proof(index)
    return {
        "credentialId": credential_id,
        "leafIndex": proof.leaf_index,
        "steps": [
            {"sibling": merkle._encode_multibase(s.sibling), "isRight": s.is_right}
            for s in proof.steps
        ],
    }


def _root_epoch(
    subject: Dict[str, Any],
    *,
    verifier_epoch: int,
    tier: str,
    max_epoch_gap: Any,
    seen_epoch: Optional[int],
) -> Optional[int]:
    epoch = subject.get("epoch")
    if not epoch_acceptable(
        epoch,
        verifier_epoch=verifier_epoch,
        tier=tier,
        max_epoch_gap=max_epoch_gap,
        seen_epoch=seen_epoch,
    ):
        return None
    return epoch


def verify_validity_witness(
    *,
    witness: Dict[str, Any],
    signed_root_credential: Dict[str, Any],
    authority_public_key: Any,
    credential_id: str,
    verifier_epoch: int,
    tier: str = CONSEQUENCE_CRITICAL,
    max_epoch_gap: Any = None,
    seen_epoch: Optional[int] = None,
    now: Optional[datetime] = None,
) -> "Tuple[bool, Optional[int]]":
    """
    Verify, offline and holding no status list, that `credential_id` (the
    credential actually presented) is in the authority's signed valid set.

    The root must be signed by the authority (bound issuer, subject id = the
    issuer), the witness must be for `credential_id` and have at most
    MAX_WITNESS_STEPS steps, and the root's epoch must be within the tier's gap
    of `verifier_epoch` and not older than `seen_epoch` (rollback).
    `authority_public_key` is a ``{did: key}`` map, a resolver, or the bare
    key of a did:key authority; None is refused, since a root signed by any
    freshly minted did:key would otherwise vouch for any credential. `now`
    is the verifier's clock for any validity window on the root.

    Returns:
        (ok, root_epoch). Record root_epoch as the new seen_epoch on success.
    """
    if not isinstance(credential_id, str) or not credential_id:
        raise RoboticsError("credential_id is required")
    subject = verify_typed_credential(
        signed_root_credential, authority_public_key, VALIDITY_ROOT_TYPE, now=now
    )
    if subject is None or subject.get("id") != issuer_id(signed_root_credential.get("issuer")):
        return False, None
    epoch = _root_epoch(
        subject,
        verifier_epoch=verifier_epoch,
        tier=tier,
        max_epoch_gap=max_epoch_gap,
        seen_epoch=seen_epoch,
    )
    if epoch is None:
        return False, None
    root_mb = subject.get("validSetRoot")
    if not isinstance(root_mb, str) or not isinstance(witness, dict):
        return False, None
    if witness.get("credentialId") != credential_id:
        return False, None
    raw_steps = witness.get("steps", [])
    if not isinstance(raw_steps, list) or len(raw_steps) > MAX_WITNESS_STEPS:
        return False, None
    try:
        root = merkle._decode_multibase(root_mb)
        steps = []
        for st in raw_steps:
            if not isinstance(st, dict) or type(st.get("isRight")) is not bool:
                return False, None
            steps.append(
                merkle.ProofStep(
                    sibling=merkle._decode_multibase(st["sibling"]), is_right=st["isRight"]
                )
            )
        index = witness.get("leafIndex")
        if not is_strict_int(index) or index < 0:
            return False, None
        proof = merkle.InclusionProof(leaf_index=index, steps=steps)
        ok = merkle.verify_inclusion(leaf=credential_id.encode("utf-8"), proof=proof, root=root)
    except (KeyError, ValueError, TypeError, merkle.MerkleError):
        return False, None
    return (True, epoch) if ok else (False, None)


# --------------------------------------------------------------------------- #
# PAD-120 (dynamic): revocation accumulator via a sparse Merkle tree.
# The authority revokes incrementally; a node carries a compact non-revocation
# proof a verifier checks against the signed root, holding no status list.
# --------------------------------------------------------------------------- #


def build_revocation_accumulator_root(
    authority_signer: Any,
    *,
    tree: "_acc.SparseMerkleTree",
    epoch: int,
) -> Dict[str, Any]:
    """Sign the current sparse-Merkle revocation root at `epoch` for distribution."""
    if not is_strict_int(epoch) or epoch < 0:
        raise RoboticsError("epoch must be a non-negative integer")
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", REVOCATION_ACCUMULATOR_TYPE],
        "issuer": authority_signer.get_did(),
        "credentialSubject": {
            "id": authority_signer.get_did(),
            "epoch": epoch,
            "revocationRoot": tree.root_multibase(),
        },
    }
    return attach_proof(credential, authority_signer)


def build_non_revocation_proof(
    *, tree: "_acc.SparseMerkleTree", credential_id: str
) -> Dict[str, Any]:
    """Build a compact non-membership proof that `credential_id` is not in the revoked set."""
    return tree.non_revocation_proof(credential_id)


def verify_non_revocation(
    *,
    credential_id: str,
    proof: Dict[str, Any],
    signed_root_credential: Dict[str, Any],
    authority_public_key: Any,
    verifier_epoch: int,
    tier: str = CONSEQUENCE_CRITICAL,
    max_epoch_gap: Any = None,
    seen_epoch: Optional[int] = None,
    now: Optional[datetime] = None,
) -> "Tuple[bool, Optional[int]]":
    """
    Verify, offline and holding no status list, that `credential_id` is not revoked
    as of the authority's signed accumulator root, with the same root binding and
    epoch rules as :func:`verify_validity_witness`.

    Returns:
        (ok, root_epoch).
    """
    if not isinstance(credential_id, str) or not credential_id:
        raise RoboticsError("credential_id is required")
    subject = verify_typed_credential(
        signed_root_credential, authority_public_key, REVOCATION_ACCUMULATOR_TYPE, now=now
    )
    if subject is None or subject.get("id") != issuer_id(signed_root_credential.get("issuer")):
        return False, None
    epoch = _root_epoch(
        subject,
        verifier_epoch=verifier_epoch,
        tier=tier,
        max_epoch_gap=max_epoch_gap,
        seen_epoch=seen_epoch,
    )
    if epoch is None:
        return False, None
    root_mb = subject.get("revocationRoot")
    if not isinstance(root_mb, str) or not isinstance(proof, dict):
        return False, None
    try:
        root = merkle._decode_multibase(root_mb)
        ok = _acc.verify_non_revocation_proof(credential_id=credential_id, proof=proof, root=root)
    except (ValueError, TypeError, KeyError):
        return False, None
    return (True, epoch) if ok else (False, None)


__all__ = [
    "CONDITIONAL_REVOCATION_TYPE",
    "REVOCATION_RENEWAL_TYPE",
    "MAX_WITNESS_STEPS",
    "build_revocation_renewal",
    "VALIDITY_ROOT_TYPE",
    "REVOCATION_ACCUMULATOR_TYPE",
    "build_conditional_revocation",
    "verify_conditional_revocation",
    "conditional_revocation_active",
    "build_validity_root",
    "build_validity_witness",
    "verify_validity_witness",
    "build_revocation_accumulator_root",
    "build_non_revocation_proof",
    "verify_non_revocation",
]
