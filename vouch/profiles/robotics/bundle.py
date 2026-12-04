"""
DTN Bundle Protocol trust binding (PAD-124).

Binds a Verifiable Credential (originator identity/authority) to a
delay-tolerant-networking bundle, with its freshness carried as a network epoch, a
one-time nonce and an optional validity window, and models the per-hop
custody-transfer chain as attributable provenance. A recipient verifies origin, authority, payload binding, and
custody offline after arbitrary delay. Transport (Bundle Protocol / RFC 9171) is out
of scope; this provides the credential/freshness binding and the custody records.

Custody links count only when the verified signer is the custodian it names, so a
relay cannot write another relay into the chain.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from vouch.status.list import CONSEQUENCE_ROUTINE
from vouch.timefmt import format_protocol_time

from vouch.profiles.robotics.freshness import epoch_acceptable, nonce_acceptable, require_nonce_rule
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    WINDOW_IF_PRESENT,
    VerifiedPair,
    is_strict_int,
    iter_pairs,
    verify_robotics_credential,
)
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
BUNDLE_CREDENTIAL_TYPE = "BundleTrustCredential"
CUSTODY_TRANSFER_TYPE = "BundleCustodyTransfer"


def bind_credential_to_bundle(
    originator_signer: Any,
    *,
    bundle_id: str,
    payload_hash: str,
    intent: Dict[str, Any],
    epoch: int,
    nonce: Optional[str] = None,
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Bind the originator's identity, intent/authority and the payload hash to a
    bundle, at network `epoch`, with a one-time `nonce` and (when `valid_seconds`
    is given) a validity window."""
    check_valid_seconds(valid_seconds)
    if not (bundle_id and payload_hash):
        raise RoboticsError("bundle_id and payload_hash are required")
    if not is_strict_int(epoch) or epoch < 0:
        raise RoboticsError("epoch must be a non-negative integer")
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", BUNDLE_CREDENTIAL_TYPE],
        "issuer": originator_signer.get_did(),
        "credentialSubject": {
            "id": bundle_id,
            "originator": originator_signer.get_did(),
            "payloadHash": payload_hash,
            "intent": intent,
            "epoch": epoch,
            "nonce": nonce or uuid.uuid4().hex,
        },
    }
    if valid_seconds is not None:
        issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
        credential["validFrom"] = format_protocol_time(issued)
        credential["validUntil"] = format_protocol_time(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, originator_signer)


def verify_bundle_trust(
    bundle_credential: Dict[str, Any],
    originator_public_key: Any,
    *,
    payload_hash: str,
    verifier_epoch: int,
    expected_nonce: Optional[str] = None,
    seen_nonces: Optional[Set[str]] = None,
    tier: str = CONSEQUENCE_ROUTINE,
    max_epoch_gap: Any = None,
    seen_epoch: Optional[int] = None,
    now: Optional[datetime] = None,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify a bundle's trust binding on arrival.

    Checks the originator's proof, bound to the issuer named as
    ``originator``; any validity window at `now`; that the bound payload hash
    matches; that the bundle's epoch is within the tier's gap of
    `verifier_epoch` (routine by default, since bundles travel slowly) and not
    older than `seen_epoch`; and that its nonce equals `expected_nonce` or is
    not in `seen_nonces` (one is required; it is added on success).

    ``originator_public_key`` is a ``{did: key}`` map, a resolver, or the
    bare key of a did:key originator. None is refused: a bundle claim from
    a freshly minted did:key proves nothing about who sent it.
    """
    require_nonce_rule(expected_nonce, seen_nonces)
    res = verify_robotics_credential(
        bundle_credential,
        originator_public_key,
        BUNDLE_CREDENTIAL_TYPE,
        now=now,
        window=WINDOW_IF_PRESENT,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    if subject.get("originator") != res.issuer:
        return False, None
    if subject.get("payloadHash") != payload_hash:
        return False, None
    if not nonce_acceptable(
        subject.get("nonce"), expected_nonce=expected_nonce, seen_nonces=seen_nonces
    ):
        return False, None
    if not epoch_acceptable(
        subject.get("epoch"),
        verifier_epoch=verifier_epoch,
        tier=tier,
        max_epoch_gap=max_epoch_gap,
        seen_epoch=seen_epoch,
    ):
        return False, None
    if seen_nonces is not None:
        seen_nonces.add(subject["nonce"])
    return True, subject


def build_custody_transfer(
    relay_signer: Any,
    *,
    bundle_id: str,
    previous_custodian: Optional[str],
    epoch: int,
) -> Dict[str, Any]:
    """A relay signs acceptance of custody, linking to the previous custodian, forming a chain."""
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", CUSTODY_TRANSFER_TYPE],
        "issuer": relay_signer.get_did(),
        "credentialSubject": {
            "id": bundle_id,
            "custodian": relay_signer.get_did(),
            "previousCustodian": previous_custodian,
            "epoch": int(epoch),
        },
    }
    return attach_proof(credential, relay_signer)


def verify_custody_transfer(
    transfer: Dict[str, Any],
    custodian_public_key: Any,
    *,
    custodian_did: Optional[str] = None,
    now: Optional[datetime] = None,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify one transfer, bound to its issuer, whose ``custodian`` is that issuer.

    With ``custodian_public_key`` None, a did:key custodian verifies under
    its own key only when ``custodian_did`` names it. ``now`` is the
    verifier's clock for any validity window (default: the wall clock).
    """
    res = verify_robotics_credential(
        transfer,
        custodian_public_key,
        CUSTODY_TRANSFER_TYPE,
        now=now,
        window=WINDOW_IF_PRESENT,
        issuer_did=custodian_did,
    )
    if not res.ok or res.subject.get("custodian") != res.issuer:
        return False, None
    return True, res.subject


def custody_chain_ok(
    verified: List[VerifiedPair],
    *,
    bundle_id: str,
    originator: str,
) -> bool:
    """
    Confirm verified custody transfers form an unbroken chain for `bundle_id`.

    `verified` is the list :func:`~vouch.profiles.robotics._verify.collect_verified`
    returns for ``BundleCustodyTransfer`` credentials, in chain order (any
    other item is ignored). Every link must be signed by
    the custodian it names; the first previousCustodian is the originator,
    each later previousCustodian is the prior custodian, and epochs strictly
    increase. A link whose body names a custodian other than its signer
    breaks the chain.
    """
    chain = [(i, s) for i, s in iter_pairs(verified) if s.get("id") == bundle_id]
    if not chain:
        return False
    expected_prev = originator
    last_epoch: Optional[int] = None
    for issuer, s in chain:
        if s.get("custodian") != issuer:
            return False
        if s.get("previousCustodian") != expected_prev:
            return False
        e = s.get("epoch")
        if not is_strict_int(e) or (last_epoch is not None and e <= last_epoch):
            return False
        last_epoch = e
        expected_prev = issuer
    return True


__all__ = [
    "BUNDLE_CREDENTIAL_TYPE",
    "CUSTODY_TRANSFER_TYPE",
    "bind_credential_to_bundle",
    "verify_bundle_trust",
    "build_custody_transfer",
    "verify_custody_transfer",
    "custody_chain_ok",
]
