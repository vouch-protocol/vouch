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
from typing import Any, Collection, Dict, List, Mapping, Optional, Set, Tuple

from vouch.status.list import CONSEQUENCE_ROUTINE
from vouch.timefmt import format_protocol_time

from vouch.profiles.robotics.freshness import (
    check_replay_args,
    replay_fields,
    require_nonce_rule,
)
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import (
    is_strict_int,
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
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """Bind the originator's identity, intent/authority and the payload hash to a
    bundle, at network `epoch`, with a one-time `nonce` and (when `valid_seconds`
    is given) a validity window.

    ``post_quantum`` (True by default) signs the binding with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone. Raises ValueError
    when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(originator_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not (bundle_id and payload_hash):
        raise RoboticsError("bundle_id and payload_hash are required")
    if not is_strict_int(epoch) or epoch < 0:
        raise RoboticsError("epoch must be a non-negative integer")
    window = None
    if valid_seconds is not None:
        issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
        window = [
            format_protocol_time(issued),
            format_protocol_time(issued + timedelta(seconds=valid_seconds)),
        ]
    return _core.call(
        "bind_credential_to_bundle",
        {
            "seed": _core.seed_of(originator_signer),
            "params": {
                "originatorDid": originator_signer.get_did(),
                "bundleId": bundle_id,
                "payloadHash": payload_hash,
                "intent": intent,
                "epoch": epoch,
                "nonce": nonce or uuid.uuid4().hex,
                "validWindow": window,
                **how,
            },
        },
    )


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
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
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

    The bundle credential must carry two proofs, Ed25519 and ML-DSA, by
    default: ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the
    originator's ML-DSA key. ``require_post_quantum=False`` accepts the Ed25519
    proof alone, unless the originator's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    require_nonce_rule(expected_nonce, seen_nonces)
    check_replay_args(verifier_epoch, seen_epoch)
    if not isinstance(payload_hash, str):
        return False, None
    subject = _core.check(
        "verify_bundle_trust",
        {
            "params": {
                "credential": bundle_credential,
                "publicKeys": _core.key_map(
                    originator_public_key, _core.issuers_of([bundle_credential])
                ),
                "payloadHash": payload_hash,
                **replay_fields(
                    verifier_epoch, tier, max_epoch_gap, seen_epoch, expected_nonce, seen_nonces
                ),
            },
            **rule,
        },
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    if seen_nonces is not None:
        seen_nonces.add(subject["nonce"])
    return True, subject


def build_bundle_custody_transfer(
    relay_signer: Any,
    *,
    bundle_id: str,
    previous_custodian: Optional[str],
    epoch: int,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """A relay signs acceptance of custody, linking to the previous custodian, forming a chain.

    ``post_quantum`` (True by default) signs the transfer with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone. Raises ValueError
    when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(relay_signer, post_quantum)
    return _core.call(
        "build_custody_transfer",
        {
            "seed": _core.seed_of(relay_signer),
            "params": {
                "relayDid": relay_signer.get_did(),
                "bundleId": bundle_id,
                "previousCustodian": previous_custodian,
                "epoch": int(epoch),
                **how,
            },
        },
    )


def verify_bundle_custody_transfer(
    transfer: Dict[str, Any],
    custodian_public_key: Any,
    *,
    custodian_did: Optional[str] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "Tuple[bool, Optional[Dict[str, Any]]]":
    """Verify one transfer, bound to its issuer, whose ``custodian`` is that issuer.

    With ``custodian_public_key`` None, a did:key custodian verifies under
    its own key only when ``custodian_did`` names it. ``now`` is the
    verifier's clock for any validity window (default: the wall clock).

    The transfer must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the custodian's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the custodian's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    subject = _core.check(
        "verify_custody_transfer",
        {
            "params": {
                "credential": transfer,
                "publicKeys": _core.key_map(
                    custodian_public_key, _core.issuers_of([transfer]), issuer_did=custodian_did
                ),
            },
            **rule,
        },
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def bundle_custody_chain_ok(
    transfers: List[Dict[str, Any]],
    *,
    bundle_id: str,
    originator: str,
    public_keys: Any = None,
    trusted_issuers: Optional[Collection[str]] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> bool:
    """
    True if the signed ``BundleCustodyTransfer`` credentials, in chain order,
    form an unbroken custody chain for `bundle_id` from `originator`.

    Every link must be signed by the custodian it names; the first
    previousCustodian is the originator, each later previousCustodian is the
    prior custodian, and epochs strictly increase. A link whose body names a
    custodian other than its signer breaks the chain.
    Each credential is verified here: `public_keys` is a ``{did: key}`` map
    or a resolver for the signers, `trusted_issuers` a set of member DIDs
    (with no keys, its did:key members verify under the keys inside their
    DIDs). With neither, nothing counts. `now` is the verifier's clock.

    Each transfer must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives its custodian's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    its custodian's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    keys = _core.pair_params(transfers, public_keys, trusted_issuers)
    if keys is None or not isinstance(bundle_id, str) or not isinstance(originator, str):
        return False
    return (
        _core.check(
            "custody_chain_ok",
            {
                "params": {
                    "transfers": list(transfers),
                    "bundleId": bundle_id,
                    "originator": originator,
                    **keys,
                },
                **rule,
            },
            now,
        )
        is True
    )


__all__ = [
    "BUNDLE_CREDENTIAL_TYPE",
    "CUSTODY_TRANSFER_TYPE",
    "bind_credential_to_bundle",
    "verify_bundle_trust",
    "build_bundle_custody_transfer",
    "verify_bundle_custody_transfer",
    "bundle_custody_chain_ok",
]
