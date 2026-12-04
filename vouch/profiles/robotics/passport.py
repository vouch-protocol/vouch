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

import base64
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set

from vouch.crypto.jcs import canonicalize
from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    MAX_CREDENTIAL_BYTES,
    WINDOW_FROM_REQUIRED,
    verify_robotics_credential,
)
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
) -> Dict[str, Any]:
    """Build a signed RobotPassport credential (issued by the robot or an authority)."""
    check_valid_seconds(valid_seconds)
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": robot_did,
        "make": make,
        "model": model,
        "owner": owner,
        "authorizedActions": list(authorized_actions),
        "status": status,
    }
    if certification is not None:
        subject["certification"] = certification
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", ROBOT_PASSPORT_TYPE],
        "issuer": signer.get_did(),
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, signer)


def encode_passport(passport: Dict[str, Any]) -> str:
    """Encode a passport into a compact vouch-passport: URI for a QR or NFC tag."""
    blob = base64.urlsafe_b64encode(canonicalize(passport)).rstrip(b"=").decode("ascii")
    return PASSPORT_URI_SCHEME + "u" + blob


def decode_passport(uri: str) -> Dict[str, Any]:
    """Decode a vouch-passport: URI back into the passport credential."""
    import json

    if not uri.startswith(PASSPORT_URI_SCHEME):
        raise PassportError(f"not a {PASSPORT_URI_SCHEME} URI")
    body = uri[len(PASSPORT_URI_SCHEME) :]
    if not body.startswith("u"):
        raise PassportError("expected multibase 'u' payload")
    payload = body[1:]
    if len(payload) > 2 * MAX_CREDENTIAL_BYTES:
        raise PassportError("passport URI too large")
    try:
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        decoded = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise PassportError("passport payload does not decode") from exc
    if not isinstance(decoded, dict):
        raise PassportError("passport payload is not an object")
    return decoded


def verify_passport(
    passport: Any,
    public_key: Any,
    *,
    now: Optional[datetime] = None,
    trusted_issuers: Optional[Set[str]] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a passport (a credential dict or a vouch-passport: URI).

    The proof must be bound to the issuer (``public_key`` is a ``{did: key}``
    map, a resolver, or the bare key of a did:key issuer), and the passport
    must be inside its validity window at ``now`` (strict protocol times; an
    unparseable time fails). When given, the issuer must be in
    `trusted_issuers`. A suspended or decommissioned status still verifies
    but is surfaced in the summary so a scanner can refuse cooperation.

    Returns:
        (ok, summary) where summary is the human-facing fields.
    """
    if isinstance(passport, str):
        try:
            passport = decode_passport(passport)
        except PassportError:
            return False, None

    res = verify_robotics_credential(
        passport,
        public_key,
        ROBOT_PASSPORT_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        trusted_issuers=trusted_issuers,
    )
    if not res.ok:
        return False, None
    actions = res.subject.get("authorizedActions", [])
    if not isinstance(actions, list) or not all(isinstance(a, str) for a in actions):
        return False, None

    subject = res.subject
    summary = {
        "robot": subject.get("id"),
        "make": subject.get("make"),
        "model": subject.get("model"),
        "owner": subject.get("owner"),
        "authorizedActions": actions,
        "certification": subject.get("certification"),
        "status": subject.get("status"),
        "issuer": res.issuer,
    }
    return True, summary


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
