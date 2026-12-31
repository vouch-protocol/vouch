"""
Multi-node perception and trust-graph primitives:

  - PAD-122: Byzantine sensor agreement. Nodes cross-check each other's signed
    perception of an overlapping observation; a node inconsistent with a threshold
    of independent peers is flagged.
  - PAD-123: mutual-attestation mesh. Peers sign pairwise interaction attestations,
    forming a live trust graph; a node's standing is derived from recent
    corroboration by distinct neighbors and decays when attestation lapses.

Both predicates take ``(issuer, subject)`` pairs from
:func:`vouch.profiles.robotics._verify.collect_verified` and count verified signers. A
claim counts for the node that signed it, never for a name in its body, and a
node can never vouch for itself.
"""

from __future__ import annotations

import math
from datetime import datetime
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import (
    is_finite_number,
    is_strict_int,
    issuer_set,
)

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
PERCEPTION_CLAIM_TYPE = "SharedPerceptionClaim"
INTERACTION_ATTESTATION_TYPE = "InteractionAttestation"


# --------------------------------------------------------------------------- #
# PAD-122: Byzantine sensor agreement
# --------------------------------------------------------------------------- #


def build_perception_claim(
    signer: Any,
    *,
    scene_nonce: str,
    feature: str,
    value: Any,
    epoch: int,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """A node signs its perception of a shared feature (a scalar or numeric vector value).

    ``post_quantum`` (True by default) signs the claim with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    if not (scene_nonce and feature):
        raise RoboticsError("scene_nonce and feature are required")
    return _core.call(
        "build_perception_claim",
        {
            "seed": _core.seed_of(signer),
            "params": {
                "signerDid": signer.get_did(),
                "sceneNonce": scene_nonce,
                "feature": feature,
                "value": value,
                "epoch": int(epoch),
                **how,
            },
        },
    )


def verify_perception_claim(
    claim: Dict[str, Any],
    public_key: Any,
    *,
    claimant_did: Optional[str] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify one claim, bound to its issuer, whose subject ``id`` is that issuer.

    With ``public_key`` None, a did:key claimant verifies under its own key
    only when ``claimant_did`` names it. ``now`` is the verifier's clock for
    any validity window (default: the wall clock).

    The claim must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the claimant's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the claimant's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    return _verified(
        "verify_perception_claim", claim, public_key, pin=claimant_did, now=now, rule=rule
    )


def _verified(
    name: str,
    credential: Any,
    keys: Any,
    *,
    pin: Optional[str],
    now: Optional[datetime],
    rule: Dict[str, Any],
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Run a single-credential check on the core with the host's keys."""
    request = {
        "params": {
            "credential": credential,
            "publicKeys": _core.key_map(keys, _core.issuers_of([credential]), issuer_did=pin),
        },
        **rule,
    }
    subject = _core.check(name, request, now)
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def cross_check_perception(
    claims: List[Dict[str, Any]],
    *,
    tolerance: float,
    threshold: int,
    scene_nonce: Optional[str] = None,
    feature: Optional[str] = None,
    public_keys: Any = None,
    trusted_issuers: Optional[Collection[str]] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> Dict[str, List[str]]:
    """
    Cross-check signed perception claims of one shared feature.

    `claims` are signed ``SharedPerceptionClaim`` credentials. A claim counts
    for its verified issuer only, and only when its subject ``id`` is that
    issuer. All claims must be for the same scene and feature (`scene_nonce` /
    `feature` when given, else the first claim's); a claim whose sceneNonce
    or feature is missing or not a non-empty string never takes part. A node
    that signed two different values is flagged. A node is `corroborated` if
    at least `threshold` OTHER signers agree with it within `tolerance`;
    otherwise `flagged`.
    Each credential is verified here: `public_keys` is a ``{did: key}`` map
    or a resolver for the signers, `trusted_issuers` a set of member DIDs
    (with no keys, its did:key members verify under the keys inside their
    DIDs). With neither, nothing counts. `now` is the verifier's clock.

    Each claim must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives its signer's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    its signer's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not is_strict_int(threshold) or threshold <= 0:
        raise RoboticsError("threshold must be a positive integer")
    if not is_finite_number(tolerance) or tolerance < 0:
        raise RoboticsError("tolerance must be a finite non-negative number")
    for name, value in (("scene_nonce", scene_nonce), ("feature", feature)):
        if value is not None and (not isinstance(value, str) or not value):
            raise RoboticsError(f"{name} must be a non-empty string")
    keys = _core.pair_params(claims, public_keys, trusted_issuers)
    empty: Dict[str, List[str]] = {"corroborated": [], "flagged": []}
    if keys is None:
        return empty
    res = _core.check(
        "cross_check_perception",
        {
            "params": {
                "claims": list(claims),
                "tolerance": tolerance,
                "threshold": threshold,
                "sceneNonce": scene_nonce,
                "feature": feature,
                **keys,
            },
            **rule,
        },
        now,
    )
    if not isinstance(res, dict):
        return empty
    return {"corroborated": list(res["corroborated"]), "flagged": list(res["flagged"])}


# --------------------------------------------------------------------------- #
# PAD-123: mutual-attestation mesh
# --------------------------------------------------------------------------- #


def build_interaction_attestation(
    signer: Any,
    *,
    peer_did: str,
    outcome: str,
    epoch: int,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """A node signs that it successfully interacted with `peer_did` at `epoch`.

    ``post_quantum`` (True by default) signs the attestation with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    if not peer_did:
        raise RoboticsError("peer_did is required")
    return _core.call(
        "build_interaction_attestation",
        {
            "seed": _core.seed_of(signer),
            "params": {
                "signerDid": signer.get_did(),
                "peerDid": peer_did,
                "outcome": outcome,
                "epoch": int(epoch),
                **how,
            },
        },
    )


def verify_interaction_attestation(
    attestation: Dict[str, Any],
    attestor_public_key: Any,
    *,
    attestor_did: Optional[str] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify one attestation, bound to its issuer, whose ``attestor`` is that issuer.

    With ``attestor_public_key`` None, a did:key attestor verifies under its
    own key only when ``attestor_did`` names it. ``now`` is the verifier's
    clock for any validity window (default: the wall clock).

    The attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the attestor's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the attestor's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    return _verified(
        "verify_interaction_attestation",
        attestation,
        attestor_public_key,
        pin=attestor_did,
        now=now,
        rule=rule,
    )


def node_standing(
    attestations: List[Dict[str, Any]],
    *,
    node_did: str,
    current_epoch: int,
    half_life_epochs: float,
    member_dids: Set[str],
    positive_outcomes: Sequence[str] = ("ok", "success", "authenticated"),
    public_keys: Any = None,
    trusted_issuers: Optional[Collection[str]] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> float:
    """
    The decayed standing of `node_did` from signed interaction attestations.

    `attestations` are signed ``InteractionAttestation`` credentials. Each
    member of `member_dids` that attested a positive outcome with the node
    counts once, weighted by the age of its newest such attestation (a
    half-life of `half_life_epochs`). The verified signer must be the
    attestation's ``attestor``. With no `trusted_issuers`, `member_dids` is
    never trusts anyone by itself: with no keys, only did:key members of
    `trusted_issuers` verify under their own keys.
    Each credential is verified here: `public_keys` is a ``{did: key}`` map
    or a resolver for the signers, `trusted_issuers` a set of member DIDs
    (with no keys, its did:key members verify under the keys inside their
    DIDs). With neither, nothing counts. `now` is the verifier's clock.

    Each attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives its signer's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    its signer's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    members = issuer_set(member_dids)
    if members is None:
        raise RoboticsError("member_dids must be a set of DIDs")
    keys = _core.pair_params(attestations, public_keys, trusted_issuers)
    if keys is None or (keys["publicKeys"] is None and keys["trustedIssuers"] is None):
        # A member list alone trusts nobody (fail closed).
        return 0.0
    res = _core.check(
        "node_standing",
        {
            "params": {
                "attestations": list(attestations),
                "nodeDid": node_did,
                "currentEpoch": current_epoch,
                "halfLifeEpochs": half_life_epochs,
                "memberDids": sorted(members),
                "positiveOutcomes": list(positive_outcomes),
                **keys,
            },
            **rule,
        },
        now,
    )
    if res is None:
        raise RoboticsError("node_standing: inputs are malformed")
    return float(res)


__all__ = [
    "PERCEPTION_CLAIM_TYPE",
    "INTERACTION_ATTESTATION_TYPE",
    "build_perception_claim",
    "verify_perception_claim",
    "cross_check_perception",
    "build_interaction_attestation",
    "verify_interaction_attestation",
    "node_standing",
]
