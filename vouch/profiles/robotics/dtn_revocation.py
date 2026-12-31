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

from datetime import datetime, timezone
from typing import Any, Collection, Dict, List, Mapping, Optional, Tuple

from vouch.profiles.robotics import accumulator as _acc
from vouch.profiles.robotics.identity import RoboticsError
from vouch._corecall import message
from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import (
    is_strict_int,
)
from vouch.profiles.robotics.freshness import check_replay_args, replay_fields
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
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Pre-sign a revocation of `target_credential_id` that becomes active if no
    renewal at or beyond `deadline_epoch` is observed. Distribute with the node
    and its peers.

    ``post_quantum`` (True by default) signs the revocation with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone. Raises ValueError
    when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(authority_signer, post_quantum)
    if not target_credential_id:
        raise RoboticsError("target_credential_id is required")
    if not is_strict_int(deadline_epoch) or deadline_epoch < 0:
        raise RoboticsError("deadline_epoch must be a non-negative integer")
    return _core.call(
        "build_conditional_revocation",
        {
            "seed": _core.seed_of(authority_signer),
            "params": {
                "authorityDid": authority_signer.get_did(),
                "targetCredentialId": target_credential_id,
                "subjectDid": subject_did,
                "deadlineEpoch": deadline_epoch,
                **how,
            },
        },
    )


def verify_conditional_revocation(
    credential: Dict[str, Any],
    authority_public_key: Any,
    *,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify the authority's bound proof on a conditional revocation. Returns (ok, subject).

    ``authority_public_key`` is a ``{did: key}`` map, a resolver, or the bare
    key of a did:key authority; None is refused. ``now`` is the verifier's
    clock for any validity window (default: the wall clock).

    The revocation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the authority's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the authority's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    return _verified(
        "verify_conditional_revocation", {"credential": credential}, authority_public_key, now, rule
    )


def _verified(
    name: str,
    params: Dict[str, Any],
    keys: Any,
    now: Optional[datetime],
    rule: Dict[str, Any],
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """A single-credential check on the core with the host's keys."""
    request = {
        "params": {
            **params,
            "publicKeys": _core.key_map(keys, _core.issuers_of([params["credential"]])),
        },
        **rule,
    }
    subject = _core.check(name, request, now)
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def build_revocation_renewal(
    authority_signer: Any,
    *,
    target_credential_id: str,
    subject_did: str,
    renewal_epoch: int,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """The authority signs a renewal of `target_credential_id` at `renewal_epoch`,
    cancelling a dead-man revocation whose deadline is at or before that epoch.

    ``post_quantum`` (True by default) signs the renewal with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone. Raises ValueError
    when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(authority_signer, post_quantum)
    if not target_credential_id or not subject_did:
        raise RoboticsError("target_credential_id and subject_did are required")
    if not is_strict_int(renewal_epoch) or renewal_epoch < 0:
        raise RoboticsError("renewal_epoch must be a non-negative integer")
    return _core.call(
        "build_revocation_renewal",
        {
            "seed": _core.seed_of(authority_signer),
            "params": {
                "authorityDid": authority_signer.get_did(),
                "targetCredentialId": target_credential_id,
                "subjectDid": subject_did,
                "renewalEpoch": renewal_epoch,
                **how,
            },
        },
    )


def conditional_revocation_active(
    subject: Dict[str, Any],
    *,
    current_epoch: int,
    authority_did: Optional[str] = None,
    renewals: Optional[List[Dict[str, Any]]] = None,
    public_keys: Any = None,
    trusted_issuers: Optional[Collection[str]] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> bool:
    """
    True if the dead-man revocation has fired: the deadline has passed and no
    renewal at or beyond the deadline was observed.

    Only signed renewals count: `renewals` are ``ConditionalRevocationRenewal``
    credentials, verified here, and only one signed by `authority_did` for the
    same target and subject cancels the revocation.
    Each credential is verified here: `public_keys` is a ``{did: key}`` map
    or a resolver for the signers, `trusted_issuers` a set of member DIDs
    (with no keys, its did:key members verify under the keys inside their
    DIDs). With neither, nothing counts. `now` is the verifier's clock.

    Each renewal must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives its signer's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    its signer's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(subject, dict):
        raise RoboticsError("subject must be an object")
    creds = list(renewals or [])
    keys = _core.pair_params(creds, public_keys, trusted_issuers)
    if keys is None:
        keys = {"publicKeys": None, "trustedIssuers": None}
    try:
        return (
            _core.call(
                "conditional_revocation_active",
                {
                    "params": {
                        "subject": subject,
                        "currentEpoch": current_epoch,
                        "authorityDid": authority_did,
                        "renewals": creds,
                        **keys,
                        **_core.now_field(now),
                    },
                    **rule,
                },
            )
            is True
        )
    except (_core.CoreError, TypeError) as exc:
        raise RoboticsError(message(exc)) from None


# --------------------------------------------------------------------------- #
# PAD-120: carried proof of validity (Merkle valid-set witness)
# --------------------------------------------------------------------------- #


def build_validity_root(
    authority_signer: Any,
    *,
    valid_ids: List[str],
    epoch: int,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Commit the authority's set of valid credential ids to a signed Merkle root at
    `epoch`. Published/distributed compactly (the root, not the whole set).

    ``post_quantum`` (True by default) signs the root with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone. Raises ValueError
    when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(authority_signer, post_quantum)
    if not is_strict_int(epoch) or epoch < 0:
        raise RoboticsError("epoch must be a non-negative integer")
    if not valid_ids:
        raise RoboticsError("valid_ids must be non-empty")
    return _core.call(
        "build_validity_root",
        {
            "authoritySeed": _core.seed_of(authority_signer),
            "params": {
                "authorityDid": authority_signer.get_did(),
                "validIds": list(valid_ids),
                "epoch": epoch,
                "created": _core.time_text(datetime.now(timezone.utc).replace(microsecond=0)),
                **how,
            },
        },
    )


def build_validity_witness(*, valid_ids: List[str], credential_id: str) -> Dict[str, Any]:
    """
    Build a compact inclusion witness proving `credential_id` is in the valid set.
    The node carries this and presents it; size is O(log n).
    """
    if not valid_ids:
        raise RoboticsError("valid_ids must be non-empty")
    if credential_id not in valid_ids:
        raise RoboticsError("credential_id is not in the valid set")
    try:
        return _core.call(
            "build_validity_witness",
            {"params": {"validIds": list(valid_ids), "credentialId": credential_id}},
        )
    except _core.CoreError as exc:
        raise RoboticsError(message(exc)) from None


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
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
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

    The signed root must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the authority's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the authority's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, root_epoch). Record root_epoch as the new seen_epoch on success.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(credential_id, str) or not credential_id:
        raise RoboticsError("credential_id is required")
    return _root_check(
        "verify_validity_witness",
        {"witness": witness},
        signed_root_credential,
        authority_public_key,
        credential_id,
        verifier_epoch,
        tier,
        max_epoch_gap,
        seen_epoch,
        now,
        rule,
    )


def _root_check(
    name: str,
    extra: Dict[str, Any],
    signed_root: Any,
    keys: Any,
    credential_id: str,
    verifier_epoch: Any,
    tier: Any,
    max_epoch_gap: Any,
    seen_epoch: Any,
    now: Optional[datetime],
    rule: Dict[str, Any],
) -> "Tuple[bool, Optional[int]]":
    """Check a credential against an authority's signed root on the core."""
    check_replay_args(verifier_epoch, seen_epoch)
    replay = replay_fields(verifier_epoch, tier, max_epoch_gap, seen_epoch)
    res = _core.check(
        name,
        {
            "params": {
                **extra,
                "signedRoot": signed_root,
                "publicKeys": _core.key_map(keys, _core.issuers_of([signed_root])),
                "credentialId": credential_id,
                "verifierEpoch": verifier_epoch,
                "tier": replay["tier"],
                "maxEpochGap": replay["maxEpochGap"],
                "seenEpoch": seen_epoch,
            },
            **rule,
        },
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res.get("epoch")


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
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """Sign the current sparse-Merkle revocation root at `epoch` for distribution.

    ``post_quantum`` (True by default) signs the root with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone. Raises ValueError
    when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(authority_signer, post_quantum)
    if not is_strict_int(epoch) or epoch < 0:
        raise RoboticsError("epoch must be a non-negative integer")
    return _core.call(
        "build_revocation_accumulator_root",
        {
            "seed": _core.seed_of(authority_signer),
            "params": {
                "authorityDid": authority_signer.get_did(),
                "revokedIds": tree.revoked_ids(),
                "epoch": epoch,
                **how,
            },
        },
    )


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
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[int]]":
    """
    Verify, offline and holding no status list, that `credential_id` is not revoked
    as of the authority's signed accumulator root, with the same root binding and
    epoch rules as :func:`verify_validity_witness`.

    The signed root must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the authority's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the authority's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, root_epoch).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(credential_id, str) or not credential_id:
        raise RoboticsError("credential_id is required")
    return _root_check(
        "verify_non_revocation",
        {"proof": proof},
        signed_root_credential,
        authority_public_key,
        credential_id,
        verifier_epoch,
        tier,
        max_epoch_gap,
        seen_epoch,
        now,
        rule,
    )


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
