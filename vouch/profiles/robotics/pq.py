"""
Post-quantum signing for robot credentials.

A robot fielded today lives for ten to twenty years, longer than classical
Ed25519 is expected to stay safe, so a robot identity signed now could be forged
once a quantum computer arrives. This module makes the post-quantum proof set
(an `eddsa-jcs-2022` proof alongside an `mldsa44-jcs-2024` proof, carried as a
`proof` array) the recommended default for robot credentials, so they stay
unforgeable across the robot's whole service life. The earlier composite
proof (`hybrid-eddsa-mldsa44-jcs-2026`) is refused by every verifier as of
4.0; issue such credentials again as a proof set (`migrate_to_pq`).

  - sign_pq: attach a post-quantum proof set to a robot credential.
  - verify_robot_credential: verify a robot credential whether it carries a
    classical or a post-quantum proof, auto-detected from the proof, so a fleet
    can move to PQ gradually without breaking the classical credentials already
    in the field.
  - migrate_to_pq: re-sign a fielded robot's classical credential under PQ.

This is the open layer: post-quantum signing, backward-compatible verification,
and a software re-signing migration path. Managed PQ key custody and fleet-wide
PQ migration orchestration are out of scope for the open layer.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Optional, Union

from vouch.crypto import data_integrity_hybrid, multikey
from vouch.verifier import _coerce_ed25519_public_key
from vouch.profiles.robotics._verify import (
    WINDOW_IF_PRESENT,
    check_window,
    input_too_large,
    issuer_id,
    proof_unbound_reason,
    resolve_issuer_key,
    verify_robotics_credential,
)
from vouch.profiles.robotics.identity import RoboticsError

# The Ed25519 proof, present on its own in a classical credential and as one
# half of a post-quantum proof set.
CLASSICAL_CRYPTOSUITE = "eddsa-jcs-2022"
# The ML-DSA-44 proof emitted as the post-quantum half of a proof set.
POST_QUANTUM_CRYPTOSUITE = data_integrity_hybrid.CRYPTOSUITE_MLDSA44


def _mldsa44_secret(signer: Any) -> bytes:
    # public_key_mldsa44() makes the ML-DSA-44 key ready. An Agent's signer
    # whose identity holds none says how to add one.
    try:
        signer.public_key_mldsa44()
    except ValueError as exc:
        raise RoboticsError(f"PQ signing requires a Signer with an ML-DSA-44 key: {exc}") from exc
    secret = getattr(signer, "_mldsa44_secret", None)
    if secret is None:
        raise RoboticsError("PQ signing requires a Signer with an ML-DSA-44 key")
    return secret


def _coerce_mldsa44_public(public_key: Any) -> bytes:
    if public_key is None:
        raise RoboticsError("ML-DSA-44 public key is required")
    if isinstance(public_key, (bytes, bytearray)):
        return bytes(public_key)
    if isinstance(public_key, str):
        try:
            alg, raw = multikey.decode(public_key)
        except (ValueError, TypeError) as exc:
            raise RoboticsError("ML-DSA-44 multikey does not decode") from exc
        if "mldsa" not in alg.lower() and "ml-dsa" not in alg.lower():
            raise RoboticsError(f"expected an ML-DSA-44 multikey, got {alg}")
        return raw
    raise RoboticsError("ML-DSA-44 public key must be raw bytes or a Multikey string")


def sign_pq(credential: Dict[str, Any], signer: Any) -> Dict[str, Any]:
    """
    Attach a post-quantum proof set (a classical Ed25519 proof plus an
    ML-DSA-44 proof) to a pre-built robot `credential`. Any existing proof is
    replaced.
    """
    raw_priv = getattr(signer, "_raw_priv", None)
    if raw_priv is None:
        raise RoboticsError("PQ signing requires a Signer with an Ed25519 key")
    body = {k: v for k, v in credential.items() if k != "proof"}
    return data_integrity_hybrid.sign_dual(
        body,
        ed25519_private_key=raw_priv,
        mldsa44_secret_key=_mldsa44_secret(signer),
        ed25519_verification_method=signer.verification_method_id(),
    )


def _is_mldsa44_proof(proof: Any) -> bool:
    return isinstance(proof, dict) and proof.get("cryptosuite") in (
        data_integrity_hybrid.CRYPTOSUITE_MLDSA44,
        data_integrity_hybrid.CRYPTOSUITE_MLDSA44_LEGACY,
    )


def is_pq(credential: Dict[str, Any]) -> bool:
    """Return True if `credential` carries a post-quantum proof: a proof set
    (an array) holding an ML-DSA-44 proof. One proof object is never
    post-quantum: the earlier composite proof is refused by every verifier."""
    proof = credential.get("proof")
    if isinstance(proof, list):
        return any(_is_mldsa44_proof(p) for p in proof)
    return False


def verify_pq(
    credential: Dict[str, Any],
    ed25519_public_key: Any,
    mldsa44_public_key: Any,
) -> bool:
    """
    Verify a post-quantum robot credential: a proof set whose Ed25519 and
    ML-DSA-44 signatures both validate. One proof object is refused, the
    earlier composite proof included. `mldsa44_public_key` is raw bytes or a
    Multikey string.
    """
    if not isinstance(credential, dict):
        return False
    try:
        resolved_ed = _coerce_ed25519_public_key(ed25519_public_key)
    except Exception:  # noqa: BLE001
        return False
    if resolved_ed is None:
        return False
    try:
        resolved_ml = _coerce_mldsa44_public(mldsa44_public_key)
    except RoboticsError:
        return False
    if not isinstance(credential.get("proof"), list):
        return False
    try:
        return data_integrity_hybrid.verify_dual(
            credential,
            ed25519_public_key=resolved_ed,
            mldsa44_public_key=resolved_ml,
        )
    except ValueError:
        return False


def _pick_for_issuer(keys: Any, issuer: str) -> Any:
    """A per-issuer entry from a ``{did: key}`` map or resolver, else ``keys`` itself."""
    if (
        isinstance(keys, dict)
        and keys
        and all(isinstance(k, str) and k.startswith("did:") for k in keys)
    ):
        return keys.get(issuer)
    if callable(keys):
        try:
            return keys(issuer)
        except Exception:  # noqa: BLE001
            return None
    return keys


def verify_robot_credential(
    credential: Dict[str, Any],
    ed25519_public_key: Any,
    *,
    mldsa44_public_key: Optional[Any] = None,
    expected_type: Optional[str] = None,
    now: Optional[Union[datetime, str]] = None,
    issuer_did: Optional[str] = None,
) -> bool:
    """
    Verify a robot credential whether it carries a classical or a post-quantum
    proof, auto-detected from the proof cryptosuite.

    Every proof must be bound to the issuer: ``proofPurpose`` assertionMethod
    and a verification method of the issuer DID. The Ed25519 key must belong
    to the issuer: for a did:key issuer it is the key inside the DID (a
    different ``ed25519_public_key`` is refused); for any other DID pass a
    ``{issuer_did: key}`` map or a resolver. ``mldsa44_public_key`` may also be
    such a map. ``validFrom`` / ``validUntil``, when present, must be strict
    protocol times with ``now`` inside them. When ``expected_type`` is given,
    the credential must carry it.

    A post-quantum credential requires `mldsa44_public_key`; a classical
    credential ignores it. This is the backward-compatible verify a fleet uses
    while migrating to PQ. Malformed input returns False.
    """
    if not isinstance(credential, dict):
        return False
    if is_pq(credential):
        if mldsa44_public_key is None:
            return False
        issuer = issuer_id(credential.get("issuer"))
        if issuer is None or input_too_large(credential):
            return False
        type_field = credential.get("type")
        types = [type_field] if isinstance(type_field, str) else type_field
        if not isinstance(types, list) or not all(isinstance(t, str) for t in types):
            return False
        if expected_type is not None and expected_type not in types:
            return False
        proof = credential.get("proof")
        members = proof if isinstance(proof, list) else [proof]
        if not members or any(proof_unbound_reason(m, issuer) for m in members):
            return False
        if check_window(credential, WINDOW_IF_PRESENT, now):
            return False
        if issuer_did is not None and issuer != issuer_did:
            return False
        ed_key, _ = resolve_issuer_key(issuer, ed25519_public_key, issuer_did=issuer_did)
        if ed_key is None:
            return False
        try:
            return verify_pq(credential, ed_key, _pick_for_issuer(mldsa44_public_key, issuer))
        except Exception:  # noqa: BLE001 - malformed input is a plain failure
            return False
    # Supplying an ML-DSA-44 key means the caller requires the post-quantum
    # proof. A credential that is not a post-quantum proof set is rejected here
    # rather than verified under Ed25519 alone, so a post-quantum credential
    # whose ML-DSA proof was stripped cannot be accepted as a classical one. A
    # caller that intends to accept classical credentials passes no ML-DSA key.
    if mldsa44_public_key is not None:
        return False
    res = verify_robotics_credential(
        credential,
        ed25519_public_key,
        expected_type,
        now=now,
        window=WINDOW_IF_PRESENT,
        issuer_did=issuer_did,
    )
    return res.ok


def migrate_to_pq(credential: Dict[str, Any], signer: Any) -> Dict[str, Any]:
    """
    Re-sign a fielded robot's classical `credential` under the post-quantum
    proof set, preserving its body. The signer holds the robot's current key.
    """
    return sign_pq(credential, signer)


# The names every Vouch Protocol SDK shares for a robot credential's
# post-quantum signatures. Each is the same function under a second name:
# both give the same answer. sign_robot_post_quantum always makes two
# signatures (Ed25519 and ML-DSA-44) on a credential you already built. It is
# a different call from Signer.sign_hybrid, which makes a new credential.

#: :func:`sign_pq` by its shared name (``signRobotPostQuantum``).
sign_robot_post_quantum = sign_pq

#: :func:`verify_pq` by its shared name (``verifyRobotPostQuantum``).
verify_robot_post_quantum = verify_pq

#: :func:`is_pq` by its shared name (``isPostQuantum``).
is_post_quantum = is_pq

#: :func:`migrate_to_pq` by its shared name (``migrateToPostQuantum``).
migrate_to_post_quantum = migrate_to_pq


__all__ = [
    "CLASSICAL_CRYPTOSUITE",
    "POST_QUANTUM_CRYPTOSUITE",
    "sign_pq",
    "is_pq",
    "verify_pq",
    "verify_robot_credential",
    "migrate_to_pq",
    "sign_robot_post_quantum",
    "verify_robot_post_quantum",
    "is_post_quantum",
    "migrate_to_post_quantum",
]
