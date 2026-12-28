"""
Shared helpers for the Pacing Profile modules.

Every credential in this package is an ordinary Vouch Protocol Verifiable
Credential secured with an ``eddsa-jcs-2022`` Data Integrity proof, so a pacing
artifact verifies through the same path as any other credential and needs no new
proof type. This module holds the small pieces those modules share: canonical
digests, multibase encoding, proof attach and verify, and timestamp handling.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import re
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from vouch.crypto import data_integrity
from vouch import timefmt
from vouch._corecall import exact_canonical_text

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
PACING_CONTEXT_V1 = "https://vouch-protocol.com/pacing/v1"

DIGEST_ALGORITHM = "sha-256-jcs"


class PacingError(Exception):
    """Raised when a pacing artifact is malformed or a rule is violated."""


class LockedState:
    """
    Gives an object one lock of its own, for state that several threads share.

    The lock is made on first use, so a subclass does not have to set it up. It
    is left out of copies and pickles, which get a lock of their own.
    """

    @property
    def _lock(self) -> Any:
        return self.__dict__.setdefault("_state_lock", threading.RLock())

    def __getstate__(self) -> Dict[str, Any]:
        state = dict(self.__dict__)
        state.pop("_state_lock", None)
        return state


def now_utc() -> datetime:
    """Current time in UTC. Isolated so tests can reason about a single source."""
    return datetime.now(timezone.utc)


# The white space the core cuts from both ends of number text: Unicode's
# White_Space set, which is what Rust's char::is_whitespace reads.
_NUMBER_SPACE = (
    "\t\n\x0b\x0c\r \x85\xa0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000"
)
# ASCII digits, with single underscores only between two of them.
_DIGITS = r"[0-9](?:_?[0-9])*"
_INT_TEXT = re.compile(r"[+-]?" + _DIGITS, re.ASCII)
_FLOAT_TEXT = re.compile(
    r"[+-]?(?:(?:{d}(?:\.(?:{d})?)?|\.{d})(?:[eE][+-]?{d})?|inf|infinity|nan)".format(d=_DIGITS),
    re.ASCII | re.IGNORECASE,
)
# The longest digit text (after any sign, underscores counted) the core reads.
_MAX_INT_TEXT = 4300


def strict_int(value: Any) -> int:
    """
    ``int()`` of a figure from a record or its parameters, read the way the
    core reads it. Text must be ASCII digits, with an optional sign and single
    underscores between digits, padded only by white space. Python's ``int()``
    also takes other scripts' digits (``"١٠"``, ``"１０"``), which the core
    refuses, so two machines could decide differently on one record. Those
    raise ValueError here. Anything that is not text goes to ``int()`` as is.
    """
    if isinstance(value, str):
        text = value.strip(_NUMBER_SPACE)
        digits = text[1:] if text[:1] in ("+", "-") else text
        if len(digits) > _MAX_INT_TEXT or not _INT_TEXT.fullmatch(text):
            raise ValueError("not a whole number")
        return int(text)
    return int(value)


def strict_float(value: Any) -> float:
    """
    ``float()`` of a figure from a record or its parameters, read the way the
    core reads it. Text must be an ASCII decimal number (digits, an optional
    point and exponent, single underscores between digits) or ``inf``,
    ``infinity`` or ``nan`` with an optional sign, padded only by white space.
    Text in other scripts' digits raises ValueError. Anything that is not text
    goes to ``float()`` as is; a caller that needs a finite number checks.
    """
    if isinstance(value, str):
        text = value.strip(_NUMBER_SPACE)
        if not _FLOAT_TEXT.fullmatch(text):
            raise ValueError("not a number")
        return float(text)
    return float(value)


def finite_non_negative(value: Any) -> Optional[float]:
    """
    An int or float that is finite and zero or more, as a float. None for
    anything else: a bool, text, an infinity, NaN, a negative number, or an int
    too large for a float.
    """
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) and number >= 0 else None


def aware(value: Any, name: str) -> datetime:
    """A caller's moment in UTC. Raises PacingError for one with no timezone, or no datetime."""
    try:
        return timefmt.require_aware(value, name)
    except timefmt.ProtocolTimeError as exc:
        raise PacingError(str(exc)) from exc


def iso(dt: datetime) -> str:
    """Format an aware datetime in the second-resolution UTC form Vouch Protocol uses."""
    return timefmt.format_protocol_time(dt)


def parse_iso(value: str) -> datetime:
    """Parse a protocol time with the one strict grammar (vouch.timefmt).

    Raises PacingError on anything else."""
    try:
        return timefmt.parse_protocol_time(value)
    except timefmt.ProtocolTimeError as exc:
        raise PacingError(f"malformed timestamp: {str(value)[:64]!r}") from exc


def mb64(raw: bytes) -> str:
    """Multibase base64url-no-pad, the encoding used by the rest of the protocol."""
    return "u" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unmb64(value: str) -> bytes:
    """Inverse of :func:`mb64`. Raises PacingError on a non-multibase string."""
    if not isinstance(value, str) or not value.startswith("u"):
        raise PacingError(f"expected multibase base64url value, got {value!r}")
    body = value[1:]
    padding = "=" * (-len(body) % 4)
    try:
        return base64.urlsafe_b64decode(body + padding)
    except (ValueError, TypeError) as exc:
        raise PacingError("malformed multibase value") from exc


def _exact_bytes(value: Any, floats: bool = False) -> bytes:
    """The JCS-canonical bytes of a JSON value, with every number exact.

    ``floats`` is for a value about to be committed to: a float whose JSON
    text reads back as another whole number is refused too.

    Raises:
        TypeError: a value or object key has no JSON form.
        ValueError: a number is NaN or infinite, or a whole number is outside
            the 64-bit range (write such a number as text).
    """
    return exact_canonical_text(value, floats=floats).encode("utf-8")


def digest_of(value: Any) -> str:
    """Multibase SHA-256 over the JCS-canonical form of a JSON value."""
    return mb64(hashlib.sha256(_exact_bytes(value)).digest())


def digest_bytes(value: Any) -> bytes:
    """Raw SHA-256 over the JCS-canonical form of a JSON value."""
    return hashlib.sha256(_exact_bytes(value)).digest()


def content_digest_bytes(credential: Any) -> bytes:
    """
    Raw SHA-256 over the canonical unsecured document (the credential without its proof).

    Every identity, duplicate and single-use key in this package uses it rather
    than the digest of the whole credential, because a proof may carry the
    document's ``@context`` or not without changing what was signed. For a JSON
    object with no ``proof`` member it equals :func:`digest_bytes`. See
    ``vouch.crypto.data_integrity.content_digest``.

    Raises:
        PacingError: When ``credential`` is not a JSON object with a JCS form.
    """
    if not isinstance(credential, dict):
        raise PacingError("a content digest needs a JSON object")
    try:
        return data_integrity.content_digest(credential)
    except (ValueError, TypeError, RecursionError) as exc:
        raise PacingError("the record has no canonical form") from exc


def content_digest_of(credential: Any) -> str:
    """Multibase form of :func:`content_digest_bytes`."""
    return mb64(content_digest_bytes(credential))


def proof_carries_context(credential: Any) -> bool:
    """
    True when a credential's proof (or any proof in a proof set) carries an
    ``@context`` other than an exact copy of the credential's own.

    Vouch Protocol writes the credential's ``@context`` into the proof of its
    own record types (records signed before that carry none), so the
    verifiers for those types refuse any other proof ``@context``.
    """
    if not isinstance(credential, dict):
        return False
    proof = credential.get("proof")
    proofs = proof if isinstance(proof, list) else [proof]
    context = credential.get("@context")
    return any(
        isinstance(item, dict) and "@context" in item and item["@context"] != context
        for item in proofs
    )


def blinded_commitment(value: Any, blinding: bytes, *, new: bool = False) -> str:
    """
    Commit to a canonical JSON value under a blinding secret.

    The commitment is domain-separated so a commitment computed here can never
    collide with a plain content digest computed elsewhere in the protocol.
    Pass ``new`` when making a commitment, not checking one: a float whose
    JSON text reads back as another whole number is refused then, as a
    signed document refuses it.

    Raises:
        PacingError: the blinding is too short, or the value has no exact
            JSON form (a whole number outside the 64-bit range included).
    """
    if not isinstance(blinding, (bytes, bytearray)) or len(blinding) < 16:
        raise PacingError("blinding must be at least 16 bytes")
    try:
        canonical = _exact_bytes(value, floats=new)
    except (TypeError, ValueError, RecursionError):
        # Fixed text: the value may be secret until it is revealed.
        raise PacingError(
            "the value has no exact JSON form: write a whole number past 64 bits "
            "as text, and a large whole float as an int"
        ) from None
    payload = b"vouch-pacing-commitment\x00" + bytes(blinding) + b"\x00" + canonical
    return mb64(hashlib.sha256(payload).digest())


def constant_time_eq(a: str, b: str) -> bool:
    """Constant-time comparison of two ASCII strings."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def raw_priv(signer: Any) -> Any:
    """Extract the raw Ed25519 private key a Signer holds, or fail loudly."""
    raw = getattr(signer, "_raw_priv", None)
    if raw is None:
        raise PacingError("signing requires a Signer holding an Ed25519 key")
    return raw


def attach_proof(credential: Dict[str, Any], signer: Any) -> Dict[str, Any]:
    """Attach an ``eddsa-jcs-2022`` Data Integrity proof in place and return it."""
    credential["proof"] = data_integrity.build_proof(
        credential, raw_priv(signer), signer.verification_method_id()
    )
    return credential


def type_list(credential: Dict[str, Any]) -> List[str]:
    """Normalize a credential's ``type`` to a list."""
    declared = credential.get("type") or []
    return [declared] if isinstance(declared, str) else list(declared)


def verify_credential(credential: Any, public_key: Any, expected_type: str) -> bool:
    """
    Verify a pacing credential's proof and declared type.

    Default-deny: any malformed input, unresolvable key, or failed proof returns
    False rather than raising, because these functions gate authority and a false
    positive is an escalation. A credential nested deeper than
    ``vouch._limits.MAX_NESTING`` is refused before it is canonicalized.

    A proof ``@context`` must be an exact copy of the credential's own, the
    form Vouch Protocol writes; any other proof ``@context`` is refused. A
    record signed before proofs carried it has none and is checked as before.
    """
    from vouch._limits import too_deep
    from vouch.verifier import _coerce_ed25519_public_key

    if not isinstance(credential, dict) or too_deep(credential):
        return False
    if expected_type not in type_list(credential):
        return False
    if proof_carries_context(credential):
        return False
    if public_key is None:
        return False
    resolved = _coerce_ed25519_public_key(public_key)
    if resolved is None:
        return False
    try:
        return bool(data_integrity.verify_proof(credential, resolved))
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return False


def base_credential(
    signer: Any,
    credential_type: str,
    subject: Dict[str, Any],
    *,
    valid_from: Optional[datetime] = None,
    credential_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build and sign a pacing credential with the standard envelope."""
    issued = timefmt.resolve_now(valid_from, "valid_from")
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1, PACING_CONTEXT_V1],
        "type": ["VerifiableCredential", credential_type],
        "id": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "issuer": signer.get_did(),
        "validFrom": iso(issued),
        "credentialSubject": dict(subject),
    }
    return attach_proof(credential, signer)


def subject_of(credential: Dict[str, Any]) -> Dict[str, Any]:
    """Return a credential's subject, or raise if it has none."""
    subject = credential.get("credentialSubject")
    if not isinstance(subject, dict):
        raise PacingError("credential has no credentialSubject object")
    return subject


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """
    RFC 6962 tree hash over ordered leaf values, reusing the protocol's Merkle
    domain separation so roots match the transparency log and the heartbeat
    action root.
    """
    from vouch.accountability.transparency import merkle_tree_hash

    return merkle_tree_hash(list(leaves))
