"""
Bystander-consent evidence for robot capture.

A robot working in a shared or public space captures people incidentally through
its cameras and microphones. This lets the robot record, at capture time, the
basis on which a capture was permitted, bound to the specific capture and to the
robot's identity, and lets a bystander (or their device) sign a consent token
bound to that one capture. Only hashes and a consent basis are stored, never an
image or a bystander's identifying data, so the evidence is verifiable without
retaining anyone's biometrics.

A bystander consent token is signed by the bystander over the hash of the capture
and the robot's DID, so it verifies only against the capture it was given for and
cannot be replayed to a different recording. A bystander-consent evidence
credential is signed by the robot, binding the capture hash to a consent basis
(an explicit token, posted notice, a legitimate interest, or a redaction that was
applied) and, when the basis is explicit consent, to the tokens that cover it.

This is the open layer: the cryptographic binding of a consent basis to a capture,
and its verification, holding only hashes. On-device biometric detection and
redaction, and managed consent-registry orchestration, are out of scope for the
open layer.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional

from vouch.profiles.robotics import _core
from vouch.profiles.robotics.blackbox import _mb64
from vouch.profiles.robotics.identity import RoboticsError
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
CONSENT_EVIDENCE_TYPE = "BystanderConsentEvidence"
CONSENT_TOKEN_TYPE = "BystanderConsentToken"

# Accepted consent bases. Implementers MAY use additional values, but these are
# the interoperable set a verifier can rely on.
CONSENT_BASES = frozenset(
    {
        "explicit-consent",
        "posted-notice",
        "legitimate-interest",
        "redacted",
    }
)


def hash_capture(capture: bytes) -> str:
    """Return the multibase (base64url) SHA-256 of a raw capture."""
    if not isinstance(capture, (bytes, bytearray)):
        raise RoboticsError("capture must be bytes")
    return _core.call("hash_capture", {"capture": _core.b64(bytes(capture))})


# ---------------------------------------------------------------------------
# Bystander consent token (signed by the bystander, bound to one capture)
# ---------------------------------------------------------------------------


def build_consent_token(
    bystander_signer: Any,
    *,
    bystander_did: str,
    capture_hash: str,
    robot_did: str,
    scope: Optional[str] = None,
    granted_at: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed BystanderConsentToken: a bystander grants consent for a specific
    capture (named by `capture_hash`) by a specific robot (`robot_did`), signed by
    the bystander. Binding the token to the capture hash means it cannot be replayed
    to a different recording. `scope` optionally records what the consent covers.

    ``post_quantum`` (True by default) signs the token with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone. Raises ValueError
    when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(bystander_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not bystander_did or not capture_hash or not robot_did:
        raise RoboticsError("bystander_did, capture_hash, and robot_did are required")
    issued = (granted_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "bystanderDid": bystander_did,
        "captureHash": capture_hash,
        "robotDid": robot_did,
        "scope": scope,
        "grantedAt": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_consent_token",
        {"bystanderSeed": _core.seed_of(bystander_signer), "params": {**params, **how}},
    )


def verify_consent_token(
    token: Dict[str, Any],
    bystander_public_key: Any,
    *,
    capture_hash: str,
    robot_did: str,
    now: Optional[datetime] = None,
    bystander_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a BystanderConsentToken.

    With ``bystander_public_key`` None, a did:key bystander verifies under
    its own key only when ``bystander_did`` names it.

    Checks the bystander's proof, bound to the issuer (``bystander_public_key``
    is a ``{did: key}`` map, a resolver, or the bare key of a did:key
    bystander), that the issuer is the bystander, that the token is bound to
    this capture and this robot, and that it is within its window at `now`
    (strict protocol times; an unparseable time fails).

    The token must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the bystander's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the bystander's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, subject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(capture_hash, str) or not isinstance(robot_did, str):
        return False, None
    key = _core.issuer_key(token, bystander_public_key, issuer_did=bystander_did)
    if key is None:
        return False, None
    subject = _core.check(
        "verify_consent_token",
        {
            "params": {
                "token": token,
                "bystanderDid": key[1],
                "captureHash": capture_hash,
                "robotDid": robot_did,
            },
            "bystanderPublicKey": key[0],
            **rule,
        },
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


# ---------------------------------------------------------------------------
# Bystander-consent evidence (signed by the robot)
# ---------------------------------------------------------------------------


def build_consent_evidence(
    robot_signer: Any,
    *,
    robot_did: str,
    capture_hash: str,
    basis: str,
    consent_tokens: Optional[List[Dict[str, Any]]] = None,
    redaction_hash: Optional[str] = None,
    attested_at: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed BystanderConsentEvidence credential: the robot records that a
    capture (named by `capture_hash`) was permitted on `basis`, one of
    CONSENT_BASES. When the basis is explicit consent, `consent_tokens` are the
    bystander tokens that cover it, and the evidence commits to them by their proof
    value (never embedding a bystander's identifying data). `redaction_hash`
    optionally records that a redacted output was produced. Signed by the robot.

    ``post_quantum`` (True by default) signs the evidence with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone. Raises ValueError
    when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(robot_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not robot_did or not capture_hash:
        raise RoboticsError("robot_did and capture_hash are required")
    if basis not in CONSENT_BASES:
        raise RoboticsError(f"basis must be one of {sorted(CONSENT_BASES)}, got {basis!r}")
    start = (valid_from or attested_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    tokens = list(consent_tokens or [])
    if basis == "explicit-consent" and not tokens:
        raise RoboticsError("explicit-consent basis requires at least one consent token")
    for t in tokens:
        _token_ref(t)
    params: Dict[str, Any] = {
        "robotDid": robot_did,
        "captureHash": capture_hash,
        "basis": basis,
        "consentTokens": tokens,
        "redactionHash": redaction_hash,
        "validFrom": _iso(start),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(start + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_consent_evidence",
        {"robotSeed": _core.seed_of(robot_signer), "params": {**params, **how}},
    )


def verify_consent_evidence(
    evidence: Dict[str, Any],
    robot_public_key: Any,
    *,
    capture: Optional[bytes] = None,
    consent_tokens: Optional[List[Dict[str, Any]]] = None,
    bystander_keys: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
    robot_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a BystanderConsentEvidence credential.

    With ``robot_public_key`` None, a did:key robot verifies under its own
    key only when ``robot_did`` names it.

    Checks the robot's proof, bound to the robot as issuer (it must also be
    ``credentialSubject.id``), the validity window at `now`, and that the
    basis is accepted. When `capture` is supplied, its hash must reproduce
    the attested capture hash.

    An explicit-consent evidence is only as good as its tokens, so for that
    basis `consent_tokens` and `bystander_keys` (a map of bystander DID to
    key) are required: every committed reference must be matched by a token
    that verifies, is bound to this capture and this robot, and is in its
    window. For other bases, tokens that are supplied are checked the same
    way.

    The evidence and each consent token must carry two proofs, Ed25519 and
    ML-DSA, by default: ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives
    each signer's ML-DSA key. ``require_post_quantum=False`` accepts the
    Ed25519 proof alone, unless each signer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, subject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if capture is not None and not isinstance(capture, (bytes, bytearray)):
        return False, None
    keys = None
    if bystander_keys is not None:
        if not isinstance(bystander_keys, dict):
            return False, None
        keys = {}
        for did, value in bystander_keys.items():
            raw = _core.raw_key(value)
            if not isinstance(did, str) or raw is None:
                continue
            keys[did] = "u" + _core.b64u(raw)
    if consent_tokens is not None and not isinstance(consent_tokens, list):
        return False, None
    key = _core.issuer_key(evidence, robot_public_key, issuer_did=robot_did)
    if key is None:
        return False, None
    subject = _core.check(
        "verify_consent_evidence",
        {
            "params": {
                "evidence": evidence,
                "captureMb": None if capture is None else _mb64(bytes(capture)),
                "consentTokens": consent_tokens,
                "bystanderKeys": keys,
                "robotDid": key[1],
            },
            "robotPublicKey": key[0],
            **rule,
        },
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _token_ref(token: Dict[str, Any]) -> str:
    """A privacy-preserving reference to a token: its proof value."""
    ref = _core.proof_reference(token)
    if not ref:
        raise RoboticsError("consent token is missing a proof value")
    return ref


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "CONSENT_EVIDENCE_TYPE",
    "CONSENT_TOKEN_TYPE",
    "CONSENT_BASES",
    "hash_capture",
    "build_consent_token",
    "verify_consent_token",
    "build_consent_evidence",
    "verify_consent_evidence",
]
