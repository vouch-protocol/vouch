"""
Offline multi-node trust primitives:

  - PAD-110: swarm-consensus revocation. Attested peers sign evidence-bound
    distress against a misbehaving node; a threshold of distinct signers
    quarantines it locally, bounded and reversible.
  - PAD-111: quorum-of-orbits trust anchoring. A trust-state update is accepted
    only on corroboration by a threshold of anchors from distinct independent
    failure domains, with monotonic-epoch rollback resistance.
  - PAD-116: offline threshold key continuity. A pre-delegated threshold of
    attested members re-issues a mission credential offline, with a continuity link
    a verifier uses to confirm the same identity persisted.

This module verifies the signed artifacts and computes the threshold/diversity
predicates. Every threshold counts verified signers: a predicate takes
``(issuer, subject)`` pairs from :func:`vouch.profiles.robotics._verify.collect_verified`
(or verifies the credentials itself) and counts the verified issuer DID, never a
name written inside the credential body. Failure domains come from the caller's
provisioned anchor map, never from the update itself. Attestation of membership
and detection of misbehavior are the caller's concern.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple, Union

from vouch.profiles.robotics import _core
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics._verify import (
    WINDOW_IF_PRESENT,
    KeySource,
    is_strict_int,
    issuer_id,
    issuer_set,
    raw_key_bytes,
    time_ns,
    verify_robotics_credential,
)

Now = Optional[Union[datetime, str]]

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
DISTRESS_TYPE = "DistressAttestation"
TRUST_STATE_UPDATE_TYPE = "TrustStateUpdate"
KEY_CONTINUITY_PREDELEGATION_TYPE = "KeyContinuityPredelegation"
CONTINUITY_APPROVAL_TYPE = "ContinuityApproval"


# --------------------------------------------------------------------------- #
# PAD-110: swarm-consensus revocation (quarantine)
# --------------------------------------------------------------------------- #


def build_distress_attestation(
    observer_signer: Any,
    *,
    target_did: str,
    reason: str,
    evidence_ref: str,
    epoch: int,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """An attested observer signs evidence-bound distress against a misbehaving target.

    ``post_quantum`` (True by default) signs the attestation with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(observer_signer, post_quantum)
    if not (target_did and reason and evidence_ref):
        raise RoboticsError("target_did, reason, and evidence_ref are required")
    return _core.call(
        "build_distress_attestation",
        {
            "seed": _core.seed_of(observer_signer),
            "params": {
                "observerDid": observer_signer.get_did(),
                "targetDid": target_did,
                "reason": reason,
                "evidenceRef": evidence_ref,
                "epoch": int(epoch),
                **how,
            },
        },
    )


def verify_distress_attestation(
    attestation: Dict[str, Any],
    observer_public_key: Any,
    *,
    now: Now = None,
    observer_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify one distress attestation, bound to its issuer, whose ``observer`` is that issuer.

    The attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the observer's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the observer's ML-DSA key is in ``mldsa_keys``.
    """
    res = verify_robotics_credential(
        attestation,
        observer_public_key,
        DISTRESS_TYPE,
        now=now,
        window=WINDOW_IF_PRESENT,
        issuer_did=observer_did,
        mldsa_keys=mldsa_keys,
        require_post_quantum=require_post_quantum,
    )
    if not res.ok or res.subject.get("observer") != res.issuer:
        return False, None
    return True, res.subject


def _distinct_by_key(dids: Set[str], keys: Optional[KeySource]) -> int:
    """How many of ``dids`` have distinct keys (when ``keys`` maps DIDs to keys)."""
    if not isinstance(keys, dict):
        return len(dids)
    seen: Set[bytes] = set()
    count = 0
    for did in sorted(dids):
        raw = raw_key_bytes(keys.get(did))
        if raw is None:
            raw = did.encode("utf-8")  # no key on file: the DID stands for itself
        if raw in seen:
            continue
        seen.add(raw)
        count += 1
    return count


def is_quarantined(
    credentials: List[Dict[str, Any]],
    *,
    target_did: str,
    threshold: int,
    member_dids: Set[str],
    window: "Tuple[int, int]",
    public_keys: Optional[KeySource] = None,
    trusted_issuers: Optional[Set[str]] = None,
    dedupe_by_key: bool = False,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> bool:
    """
    True if at least `threshold` distinct attested members signed distress against
    `target_did` within the inclusive epoch `window` (required, so a quarantine
    lapses once its distress ages out of the window).

    `credentials` are signed ``DistressAttestation`` credentials, verified
    here. The count is over verified issuers in `member_dids` whose subject
    names them as ``observer``; a name in the body that is not the signer is
    ignored. `public_keys` (a ``{did: key}`` map or resolver) supplies the
    members' keys; with `dedupe_by_key`, members that share one key count
    once. With no keys, did:key members of `trusted_issuers` verify under
    the keys inside their DIDs; with neither keys nor a trusted set, nothing
    counts. Honest-majority
    assumption: sound while fewer than `threshold` present members are
    malicious.

    Each attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives its observer's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    its observer's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not is_strict_int(threshold) or threshold <= 0:
        raise RoboticsError("threshold must be a positive integer")
    if (
        not isinstance(window, (tuple, list))
        or len(window) != 2
        or not all(is_strict_int(e) for e in window)
        or window[0] > window[1]
    ):
        raise RoboticsError("window must be (first_epoch, last_epoch) integers")
    members = issuer_set(member_dids)
    if not members or not isinstance(credentials, (list, tuple)):
        return False
    keys = _core.pair_params(credentials, public_keys, trusted_issuers)
    if keys is None or (keys["publicKeys"] is None and keys["trustedIssuers"] is None):
        # With no keys and no trusted set nobody is known, so nothing counts.
        return False
    return (
        _core.check(
            "is_quarantined",
            {
                "params": {
                    "credentials": list(credentials),
                    "targetDid": target_did,
                    "threshold": threshold,
                    "members": sorted(members),
                    "window": list(window),
                    **keys,
                    "dedupeByKey": bool(dedupe_by_key),
                },
                **rule,
            },
            now,
        )
        is True
    )


# --------------------------------------------------------------------------- #
# PAD-111: quorum-of-orbits trust-state acceptance
# --------------------------------------------------------------------------- #


def build_trust_state_update(
    anchor_signer: Any,
    *,
    scope: str,
    change: Dict[str, Any],
    epoch: int,
    failure_domain: str,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    An anchor asserts a trust-state change (an anchor add/remove, a revocation
    delta, a freshness-epoch advance). The ``failureDomain`` it declares is
    informational: a verifier takes each anchor's failure domain from its own
    provisioned anchor map (see :func:`accept_trust_state_update`).

    ``post_quantum`` (True by default) signs the update with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(anchor_signer, post_quantum)
    if not (scope and failure_domain):
        raise RoboticsError("scope and failure_domain are required")
    return _core.call(
        "build_trust_state_update",
        {
            "seed": _core.seed_of(anchor_signer),
            "params": {
                "anchorDid": anchor_signer.get_did(),
                "scope": scope,
                "change": change,
                "epoch": int(epoch),
                "failureDomain": failure_domain,
                **how,
            },
        },
    )


def verify_trust_state_update(
    update: Dict[str, Any],
    anchor_public_key: Any,
    *,
    now: Now = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify one trust-state update, bound to its issuer, whose subject ``id`` is that issuer.

    The update must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the anchor's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the anchor's ML-DSA key is in ``mldsa_keys``.
    """
    res = verify_robotics_credential(
        update,
        anchor_public_key,
        TRUST_STATE_UPDATE_TYPE,
        now=now,
        window=WINDOW_IF_PRESENT,
        mldsa_keys=mldsa_keys,
        require_post_quantum=require_post_quantum,
    )
    if not res.ok or res.subject.get("id") != res.issuer:
        return False, None
    return True, res.subject


def accept_trust_state_update(
    updates: List[Dict[str, Any]],
    *,
    anchors: Dict[str, Tuple[Any, str]],
    current_epoch: int,
    threshold: int,
    accepted: Optional[Set[Tuple[str, int]]] = None,
    now: Now = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> bool:
    """
    Accept a trust-state change only on corroboration by independent anchors.

    Args:
        updates: Signed TrustStateUpdate credentials for one change.
        anchors: The provisioned anchors, ``{anchor_did: (public_key,
            failure_domain)}``. Only these anchors count, each update is
            verified with the anchor's own key, and its failure domain comes
            from this map (the domain written in the update is ignored).
        current_epoch: The verifier's current epoch for the scope. The update's
            epoch must be strictly greater (an equal epoch is a replay or a
            fork, a lower one a rollback).
        threshold: Distinct failure domains required.
        accepted: The verifier's record of accepted ``(scope, epoch)`` pairs.
            An update for a pair already in it is refused, and on acceptance
            the pair is added.
        now: Moment to check any validity window at.
        mldsa_keys: The anchors' ML-DSA public keys, ``{DID: key}``.
        require_post_quantum: True (the default) counts only updates with two
            proofs, Ed25519 and ML-DSA. False accepts the Ed25519 proof alone,
            unless the anchor's ML-DSA key is in ``mldsa_keys``.

    Every verified update must agree on the same (scope, change, epoch); two
    verified updates that disagree are a conflict and nothing is accepted.
    Each anchor DID counts once, and each failure domain once.

    This makes any one provisioned anchor able to block an update: signing a
    conflicting update for the same epoch stops it, however many other
    anchors agree. That is deliberate (a fork is never resolved by majority
    offline), but it means a single compromised anchor can freeze the trust
    state until the anchor map is re-provisioned.

    Returns:
        True when the change is accepted.
    """
    _core.post_quantum_rule(mldsa_keys, require_post_quantum)  # refuse bad input first
    if not is_strict_int(threshold) or threshold <= 0:
        raise RoboticsError("threshold must be a positive integer")
    if not is_strict_int(current_epoch):
        raise RoboticsError("current_epoch must be an integer")
    if not isinstance(updates, list) or not isinstance(anchors, dict):
        return False
    keys: Dict[str, Any] = {}
    domains_of: Dict[str, str] = {}
    for did, entry in anchors.items():
        if (
            isinstance(did, str)
            and isinstance(entry, (tuple, list))
            and len(entry) == 2
            and isinstance(entry[1], str)
            and entry[1]
        ):
            keys[did] = entry[0]
            domains_of[did] = entry[1]
    if not keys:
        return False

    agreed: Optional[Tuple[Any, Any, Any]] = None
    signers: Set[str] = set()
    for update in updates:
        ok, subject = verify_trust_state_update(
            update, keys, now=now, mldsa_keys=mldsa_keys, require_post_quantum=require_post_quantum
        )
        if not ok or subject is None:
            continue
        triple = (subject.get("scope"), subject.get("change"), subject.get("epoch"))
        if agreed is None:
            agreed = triple
        elif triple != agreed:
            return False  # conflicting signed changes: refuse both
        signers.add(subject["id"])
    if agreed is None:
        return False
    scope, _change, epoch = agreed
    if not isinstance(scope, str) or not is_strict_int(epoch) or epoch <= current_epoch:
        return False
    if accepted is not None and (scope, epoch) in accepted:
        return False
    domains = {domains_of[did] for did in signers}
    if len(domains) < threshold:
        return False
    if accepted is not None:
        accepted.add((scope, epoch))
    return True


# --------------------------------------------------------------------------- #
# PAD-116: offline threshold key continuity
# --------------------------------------------------------------------------- #


def build_key_continuity_predelegation(
    authority_signer: Any,
    *,
    mission_credential_id: str,
    member_dids: List[str],
    threshold: int,
    epoch_window: Tuple[int, int],
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    The authority pre-delegates, while in contact, a threshold of members to
    re-issue `mission_credential_id`. Approvals count only when their epoch is
    inside the inclusive `epoch_window` the authority signs here.

    ``post_quantum`` (True by default) signs the pre-delegation with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(authority_signer, post_quantum)
    if threshold <= 0 or threshold > len(set(member_dids)):
        raise RoboticsError("threshold must be in 1..len(member_dids)")
    if (
        not isinstance(epoch_window, (tuple, list))
        or len(epoch_window) != 2
        or not all(is_strict_int(e) for e in epoch_window)
        or epoch_window[0] > epoch_window[1]
    ):
        raise RoboticsError("epoch_window must be (first_epoch, last_epoch) integers")
    return _core.call(
        "build_key_continuity_predelegation",
        {
            "seed": _core.seed_of(authority_signer),
            "params": {
                "authorityDid": authority_signer.get_did(),
                "missionCredentialId": mission_credential_id,
                "memberDids": list(member_dids),
                "threshold": int(threshold),
                "epochWindow": [int(epoch_window[0]), int(epoch_window[1])],
                **how,
            },
        },
    )


def build_continuity_approval(
    member_signer: Any,
    *,
    reissuance_id: str,
    supersedes: str,
    epoch: int,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """A member signs approval of a re-issuance carrying a continuity link to the retired credential.

    ``post_quantum`` (True by default) signs the approval with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(member_signer, post_quantum)
    return _core.call(
        "build_continuity_approval",
        {
            "seed": _core.seed_of(member_signer),
            "params": {
                "memberDid": member_signer.get_did(),
                "reissuanceId": reissuance_id,
                "supersedes": supersedes,
                "epoch": int(epoch),
                **how,
            },
        },
    )


def verify_key_continuity(
    *,
    predelegation: Dict[str, Any],
    authority_public_key: Any,
    reissuance_id: str,
    supersedes: str,
    approvals: List[Dict[str, Any]],
    member_keys: KeySource,
    superseded_credential: Dict[str, Any],
    reissued_credential: Dict[str, Any],
    now: Now = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> bool:
    """
    Confirm an offline re-issuance.

    1. The pre-delegation verifies, bound to the authority as issuer
       (``authority_public_key`` is a ``{did: key}`` map, a resolver, or the
       bare key of a did:key authority), and it pre-delegated exactly the
       credential being superseded (its subject ``id`` equals `supersedes`).
       It must carry a member list, a threshold and an ``epochWindow``.
    2. Each approval verifies with the member's own key (``member_keys``, a
       ``{did: key}`` map or resolver), names its signer as ``member``, is for
       THIS re-issuance and THIS superseded credential, and has an epoch
       inside the pre-delegation's epoch window.
    3. At least ``threshold`` distinct authorized members approved (members
       that share one key count once when ``member_keys`` is a map).
    4. The pre-delegation's bound, ``preserve_or_narrow``, holds between
       `superseded_credential` (whose ``id`` is `supersedes`) and
       `reissued_credential` (whose ``id`` is `reissuance_id`): see
       :func:`preserves_or_narrows`. The caller verifies the two credentials'
       own signatures by their type.

    The pre-delegation and each approval must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives its signer's ML-DSA key.
    ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    its signer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        True when the re-issuance is confirmed.
    """
    _core.post_quantum_rule(mldsa_keys, require_post_quantum)  # refuse bad input first
    pre = verify_robotics_credential(
        predelegation,
        authority_public_key,
        KEY_CONTINUITY_PREDELEGATION_TYPE,
        now=now,
        window=WINDOW_IF_PRESENT,
        mldsa_keys=mldsa_keys,
        require_post_quantum=require_post_quantum,
    )
    if not pre.ok:
        return False
    ps = pre.subject
    if ps.get("id") != supersedes or not isinstance(supersedes, str) or not supersedes:
        return False
    members_raw = ps.get("members")
    if not isinstance(members_raw, list) or not all(isinstance(m, str) for m in members_raw):
        return False
    members = set(members_raw)
    threshold = ps.get("threshold")
    if not is_strict_int(threshold) or threshold <= 0:
        return False
    win = ps.get("epochWindow")
    if (
        not isinstance(win, list)
        or len(win) != 2
        or not all(is_strict_int(e) for e in win)
        or win[0] > win[1]
    ):
        return False
    if not isinstance(approvals, list):
        return False

    approvers: Set[str] = set()
    for approval in approvals:
        # The members come from the authority's verified pre-delegation, so
        # they are a named set: did:key members verify under their own keys.
        res = verify_robotics_credential(
            approval,
            member_keys,
            CONTINUITY_APPROVAL_TYPE,
            now=now,
            window=WINDOW_IF_PRESENT,
            trusted_issuers=members,
            mldsa_keys=mldsa_keys,
            require_post_quantum=require_post_quantum,
        )
        if not res.ok:
            continue
        s = res.subject
        if s.get("member") != res.issuer or res.issuer not in members:
            continue
        if s.get("id") != reissuance_id or s.get("supersedes") != supersedes:
            continue
        e = s.get("epoch")
        if not is_strict_int(e) or not (win[0] <= e <= win[1]):
            continue
        approvers.add(res.issuer)
    if _distinct_by_key(approvers, member_keys) < threshold:
        return False
    if ps.get("bound") != "preserve_or_narrow":
        return False
    if not isinstance(superseded_credential, dict) or not isinstance(reissued_credential, dict):
        return False
    if superseded_credential.get("id") != supersedes:
        return False
    if reissued_credential.get("id") != reissuance_id:
        return False
    return preserves_or_narrows(
        superseded_credential, reissued_credential, authority_did=pre.issuer
    )


def preserves_or_narrows(
    original: Dict[str, Any],
    reissued: Dict[str, Any],
    *,
    authority_did: Optional[str] = None,
) -> bool:
    """True when `reissued` grants nothing `original` did not.

    - The issuer is the same as the original's, or `authority_did` (the
      authority that pre-delegated the re-issuance).
    - The subject is the same party and the types match.
    - The reissued subject has exactly the original's fields (a dropped
      field could be a dropped limit), each no broader: a physicalScope must
      attenuate the original's, a list must be a subset, anything else must
      be the same JSON value. Two numbers are the same when their values
      are (``100`` and ``100.0`` are one value, as every language reads
      them); ``1`` and ``true`` differ.
    - ``credentialStatus`` is kept unchanged (present with the same value,
      or absent in both), so the re-issued credential stays revocable.
    - When the original has a validFrom, the reissued one has one too, no
      earlier (a backdated credential would cover a past it never covered).
    - When the original has a validUntil, the reissued one has one too, no
      later.
    - No other top-level field is added or changed.

    Decided by the core, the same rule every language uses. Input with no
    JSON form is never a narrowing.
    """
    if not isinstance(original, dict) or not isinstance(reissued, dict):
        return False
    params: Dict[str, Any] = {"original": original, "reissued": reissued}
    if authority_did is not None:
        params["authorityDid"] = authority_did
    return _core.check("preserves_or_narrows", {"params": params}) is True


__all__ = [
    "DISTRESS_TYPE",
    "TRUST_STATE_UPDATE_TYPE",
    "KEY_CONTINUITY_PREDELEGATION_TYPE",
    "CONTINUITY_APPROVAL_TYPE",
    "build_distress_attestation",
    "verify_distress_attestation",
    "is_quarantined",
    "build_trust_state_update",
    "verify_trust_state_update",
    "accept_trust_state_update",
    "build_key_continuity_predelegation",
    "build_continuity_approval",
    "verify_key_continuity",
    "preserves_or_narrows",
]
