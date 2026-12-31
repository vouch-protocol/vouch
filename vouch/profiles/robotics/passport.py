"""
Scannable robot passport (Phase 5.6).

A compact, signed passport that anyone can scan (QR or NFC) to check a robot's
owner, authorized actions, certification, and current standing, offline. The
passport is a small eddsa-jcs-2022 credential; the QR/NFC payload is a
`vouch-passport:` URI carrying the multibase JCS bytes of that credential, so an
offline reader can verify the signature without a network round-trip.

This ships the open verifier and the encoding. Rendering the URI to an actual QR
image or writing an NFC tag is the caller's concern (any QR/NFC library).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Set

from vouch._corecall import message
from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import issuer_set
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
ROBOT_PASSPORT_TYPE = "RobotPassport"
PASSPORT_URI_SCHEME = "vouch-passport:"

STATUS_ACTIVE = "active"
STATUS_SUSPENDED = "suspended"
STATUS_DECOMMISSIONED = "decommissioned"


class PassportError(Exception):
    """Raised on malformed passport input."""


def build_passport(
    signer: Any,
    *,
    robot_did: str,
    make: str,
    model: str,
    owner: str,
    authorized_actions: List[str],
    certification: Optional[str] = None,
    status: str = STATUS_ACTIVE,
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """Build a signed RobotPassport credential (issued by the robot or an authority).

    ``post_quantum`` (True by default) signs the passport with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA
    key. ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    check_valid_seconds(valid_seconds)
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "issuerDid": signer.get_did(),
        "robotDid": robot_did,
        "make": make,
        "model": model,
        "owner": owner,
        "authorizedActions": list(authorized_actions),
        "certification": certification,
        "status": status,
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_passport", {"signerSeed": _core.seed_of(signer), "params": {**params, **how}}
    )


def encode_passport(passport: Dict[str, Any]) -> str:
    """Encode a passport into a compact vouch-passport: URI for a QR or NFC tag."""
    return _core.call("encode_passport", {"passport": passport})


def decode_passport(uri: str) -> Dict[str, Any]:
    """Decode a vouch-passport: URI back into the passport credential."""
    if not isinstance(uri, str):
        raise PassportError(f"not a {PASSPORT_URI_SCHEME} URI")
    try:
        return _core.call("decode_passport", {"uri": uri})
    except _core.CoreError as exc:
        raise PassportError(message(exc)) from None


def verify_passport(
    passport: Any,
    public_key: Any,
    *,
    now: Optional[datetime] = None,
    trusted_issuers: Optional[Set[str]] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a passport (a credential dict or a vouch-passport: URI).

    The proof must be bound to the issuer (``public_key`` is a ``{did: key}``
    map, a resolver, or the bare key of a did:key issuer), and the passport
    must be inside its validity window at ``now`` (strict protocol times; an
    unparseable time fails). When given, the issuer must be in
    `trusted_issuers`. A suspended or decommissioned status still verifies
    but is surfaced in the summary so a scanner can refuse cooperation.

    The passport must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the issuer's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the issuer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, summary) where summary is the human-facing fields.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if isinstance(passport, str):
        try:
            passport = decode_passport(passport)
        except PassportError:
            return False, None
    trusted = None
    if trusted_issuers is not None:
        members = issuer_set(trusted_issuers)
        if members is None:
            return False, None
        trusted = sorted(members)
    keys = _core.key_map(public_key, _core.issuers_of([passport]))
    res = _core.check(
        "verify_passport_summary",
        {"params": {"passport": passport, "publicKeys": keys, "trustedIssuers": trusted}, **rule},
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res["summary"]


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "ROBOT_PASSPORT_TYPE",
    "PASSPORT_URI_SCHEME",
    "STATUS_ACTIVE",
    "STATUS_SUSPENDED",
    "STATUS_DECOMMISSIONED",
    "PassportError",
    "build_passport",
    "encode_passport",
    "decode_passport",
    "verify_passport",
]
