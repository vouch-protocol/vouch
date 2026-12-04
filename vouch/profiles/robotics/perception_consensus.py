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
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from vouch.profiles.robotics.freshness import decay_weight
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    WINDOW_IF_PRESENT,
    VerifiedPair,
    is_finite_number,
    is_strict_int,
    issuer_set,
    iter_pairs,
    verify_robotics_credential,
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
) -> Dict[str, Any]:
    """A node signs its perception of a shared feature (a scalar or numeric vector value)."""
    if not (scene_nonce and feature):
        raise RoboticsError("scene_nonce and feature are required")
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", PERCEPTION_CLAIM_TYPE],
        "issuer": signer.get_did(),
        "credentialSubject": {
            "id": signer.get_did(),
            "sceneNonce": scene_nonce,
            "feature": feature,
            "value": value,
            "epoch": int(epoch),
        },
    }
    return attach_proof(credential, signer)


def verify_perception_claim(
    claim: Dict[str, Any],
    public_key: Any,
    *,
    claimant_did: Optional[str] = None,
    now: Optional[datetime] = None,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify one claim, bound to its issuer, whose subject ``id`` is that issuer.

    With ``public_key`` None, a did:key claimant verifies under its own key
    only when ``claimant_did`` names it. ``now`` is the verifier's clock for
    any validity window (default: the wall clock).
    """
    res = verify_robotics_credential(
        claim,
        public_key,
        PERCEPTION_CLAIM_TYPE,
        now=now,
        window=WINDOW_IF_PRESENT,
        issuer_did=claimant_did,
    )
    if not res.ok or res.subject.get("id") != res.issuer:
        return False, None
    return True, res.subject


def _value_distance(a: Any, b: Any) -> Optional[float]:
    if is_finite_number(a) and is_finite_number(b):
        return abs(float(a) - float(b))
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)) and len(a) == len(b):
        if not a or not all(is_finite_number(x) for x in list(a) + list(b)):
            return None
        d = math.sqrt(sum((float(a[i]) - float(b[i])) ** 2 for i in range(len(a))))
        return d if math.isfinite(d) else None
    return None


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def cross_check_perception(
    verified: List[VerifiedPair],
    *,
    tolerance: float,
    threshold: int,
    scene_nonce: Optional[str] = None,
    feature: Optional[str] = None,
) -> Dict[str, List[str]]:
    """
    Cross-check signed perception claims of one shared feature.

    `verified` is the list :func:`~vouch.profiles.robotics._verify.collect_verified`
    returns for ``SharedPerceptionClaim`` credentials (any other item is
    ignored). A claim counts for its verified issuer only, and only when its
    subject ``id`` is that issuer. All claims must be for the same scene and
    feature (`scene_nonce` / `feature` when given, else the first claim's);
    a claim whose sceneNonce or feature is missing or not a non-empty string
    never takes part. A node that signed two different values is flagged. A
    node is `corroborated` if at least `threshold` OTHER signers agree with it
    within `tolerance`; otherwise `flagged`.
    """
    if not is_strict_int(threshold) or threshold <= 0:
        raise RoboticsError("threshold must be a positive integer")
    if not is_finite_number(tolerance) or tolerance < 0:
        raise RoboticsError("tolerance must be a finite non-negative number")
    for name, value in (("scene_nonce", scene_nonce), ("feature", feature)):
        if value is not None and (not isinstance(value, str) or not value):
            raise RoboticsError(f"{name} must be a non-empty string")
    by_node: Dict[str, Dict[str, Any]] = {}
    equivocating: Set[str] = set()
    for issuer, s in iter_pairs(verified):
        if s.get("id") != issuer:
            continue
        if not _nonempty_str(s.get("sceneNonce")) or not _nonempty_str(s.get("feature")):
            continue
        if scene_nonce is None:
            scene_nonce = s.get("sceneNonce")
        if feature is None:
            feature = s.get("feature")
        if s.get("sceneNonce") != scene_nonce or s.get("feature") != feature:
            continue
        prior = by_node.get(issuer)
        if prior is not None and prior.get("value") != s.get("value"):
            equivocating.add(issuer)
        by_node.setdefault(issuer, s)
    corroborated: List[str] = []
    flagged: List[str] = []
    for did, s in by_node.items():
        if did in equivocating:
            flagged.append(did)
            continue
        agree = 0
        for other_did, o in by_node.items():
            if other_did == did or other_did in equivocating:
                continue
            d = _value_distance(s.get("value"), o.get("value"))
            if d is not None and d <= tolerance:
                agree += 1
        (corroborated if agree >= threshold else flagged).append(did)
    return {"corroborated": sorted(corroborated), "flagged": sorted(flagged)}


# --------------------------------------------------------------------------- #
# PAD-123: mutual-attestation mesh
# --------------------------------------------------------------------------- #


def build_interaction_attestation(
    signer: Any,
    *,
    peer_did: str,
    outcome: str,
    epoch: int,
) -> Dict[str, Any]:
    """A node signs that it successfully interacted with `peer_did` at `epoch`."""
    if not peer_did:
        raise RoboticsError("peer_did is required")
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", INTERACTION_ATTESTATION_TYPE],
        "issuer": signer.get_did(),
        "credentialSubject": {
            "id": peer_did,
            "attestor": signer.get_did(),
            "outcome": outcome,
            "epoch": int(epoch),
        },
    }
    return attach_proof(credential, signer)


def verify_interaction_attestation(
    attestation: Dict[str, Any],
    attestor_public_key: Any,
    *,
    attestor_did: Optional[str] = None,
    now: Optional[datetime] = None,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify one attestation, bound to its issuer, whose ``attestor`` is that issuer.

    With ``attestor_public_key`` None, a did:key attestor verifies under its
    own key only when ``attestor_did`` names it. ``now`` is the verifier's
    clock for any validity window (default: the wall clock).
    """
    res = verify_robotics_credential(
        attestation,
        attestor_public_key,
        INTERACTION_ATTESTATION_TYPE,
        now=now,
        window=WINDOW_IF_PRESENT,
        issuer_did=attestor_did,
    )
    if not res.ok or res.subject.get("attestor") != res.issuer:
        return False, None
    return True, res.subject


def node_standing(
    verified: List[VerifiedPair],
    *,
    node_did: str,
    current_epoch: int,
    half_life_epochs: float,
    member_dids: Set[str],
    positive_outcomes: Sequence[str] = ("ok", "success", "authenticated"),
) -> float:
    """
    Compute a node's cluster standing.

    The standing is the decay-weighted sum of the most recent positive
    interaction attestation from each DISTINCT neighbor (freshest per
    neighbor). `verified` is the list
    :func:`~vouch.profiles.robotics._verify.collect_verified` returns for
    ``InteractionAttestation`` credentials (any other item is ignored). An
    attestation counts only when its signer is in `member_dids` (a set of
    DIDs; a plain string is refused), names itself as ``attestor``, and is
    not the node itself (no self-attestation).
    """
    if not is_strict_int(current_epoch):
        raise RoboticsError("current_epoch must be an integer")
    members = issuer_set(member_dids)
    if members is None:
        raise RoboticsError("member_dids must be a set of DIDs")
    freshest: Dict[str, int] = {}
    for issuer, s in iter_pairs(verified):
        if s.get("id") != node_did or issuer == node_did:
            continue
        if s.get("attestor") != issuer or issuer not in members:
            continue
        if s.get("outcome") not in positive_outcomes:
            continue
        e = s.get("epoch")
        if not is_strict_int(e) or e > current_epoch:
            continue
        if issuer not in freshest or e > freshest[issuer]:
            freshest[issuer] = e
    total = 0.0
    for e in freshest.values():
        total += decay_weight(elapsed_epochs=current_epoch - e, half_life_epochs=half_life_epochs)
    return total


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
