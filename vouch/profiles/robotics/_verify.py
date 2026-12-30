"""
Shared verification helper for robotics credentials.

Every robotics verifier goes through :func:`verify_robotics_credential`. It
answers one question: did the party named as ``issuer`` really sign this
credential, and is the credential usable right now? It checks, in order:

1. The input is a JSON-like object of sane size and nesting (checked before
   any canonicalization, so a huge or deeply nested document is refused
   cleanly instead of exhausting memory or the recursion limit).
2. ``type`` lists the expected credential type.
3. ``issuer`` is a DID (a string, or an object with a string ``id``).
4. ``proof.proofPurpose`` is ``assertionMethod`` and the DID part of
   ``proof.verificationMethod`` is exactly the issuer.
5. The verifying key belongs to the issuer. For a ``did:key`` issuer the key
   is the one inside the DID, and any other key the caller passes is refused.
   For any other DID the key comes only from a map keyed by issuer DID, or
   from a resolver callable. A bare key is never trusted for a non-did:key
   issuer, because nothing ties it to that DID.

   With no key source at all (``keys`` None or empty), nothing says which
   party the caller trusts, so a credential signed by any freshly minted
   ``did:key`` would verify. The key inside a ``did:key`` issuer is therefore
   used only when the caller has named that issuer: either ``issuer_did``
   (a self-attestation whose subject the caller pins) equals the issuer, or
   the issuer is in a non-empty ``trusted_issuers`` set. Otherwise the
   credential is refused.
6. The eddsa-jcs-2022 proof verifies under that key.
7. ``validFrom`` / ``validUntil`` are strict protocol-time strings and ``now``
   falls inside the window.
8. When ``trusted_issuers`` is given, the bound issuer is in it.

Malformed input never raises. The result is a :class:`VerifyResult`
``(ok, issuer, subject, reason)``; on failure ``issuer`` and ``subject`` are
None and ``reason`` says why.
"""

from __future__ import annotations

import math
from datetime import datetime
from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Tuple,
    Union,
)

from vouch import timefmt
from vouch._limits import MAX_NESTING, too_deep
from vouch.crypto import data_integrity

__all__ = [
    "ASSERTION_METHOD",
    "MAX_CREDENTIAL_BYTES",
    "MAX_NESTING",
    "WINDOW_REQUIRED",
    "WINDOW_FROM_REQUIRED",
    "WINDOW_IF_PRESENT",
    "VerifyResult",
    "KeySource",
    "Resolver",
    "verify_robotics_credential",
    "verify_typed_credential",
    "VerifiedPair",
    "issuer_set",
    "no_key_source",
    "collect_verified",
    "iter_pairs",
    "resolve_issuer_key",
    "proof_unbound_reason",
    "check_window",
    "issuer_id",
    "is_strict_int",
    "MAX_SAFE_INT",
    "is_finite_number",
    "approx_size",
    "input_too_large",
    "time_ns",
    "now_ns",
    "raw_key_bytes",
]

ASSERTION_METHOD = "assertionMethod"

# A robotics credential is a few kilobytes. A megabyte leaves room for large
# conformance reports while refusing inputs built to exhaust memory.
MAX_CREDENTIAL_BYTES = 1024 * 1024

# Both validFrom and validUntil must be present.
WINDOW_REQUIRED = "required"
# validFrom must be present; validUntil is optional but enforced when present.
WINDOW_FROM_REQUIRED = "from_required"
# Each bound is optional but must be a strict string and is enforced when present.
WINDOW_IF_PRESENT = "if_present"
_WINDOW_MODES = (WINDOW_REQUIRED, WINDOW_FROM_REQUIRED, WINDOW_IF_PRESENT)

# Where an issuer key comes from: None or a bare key (did:key issuers only),
# a map keyed by issuer DID, or a resolver callable taking a DID.
KeySource = Any
Resolver = Callable[[str], Any]


class VerifyResult(NamedTuple):
    """Outcome of :func:`verify_robotics_credential`."""

    ok: bool
    issuer: Optional[str]
    subject: Optional[Dict[str, Any]]
    reason: Optional[str]


def _fail(reason: str) -> VerifyResult:
    return VerifyResult(False, None, None, reason)


# The largest integer every port reads exactly (JavaScript's
# Number.MAX_SAFE_INTEGER, 2^53 - 1). A larger integer would round in a port
# that reads JSON numbers as IEEE doubles, so every language refuses it and
# all of them agree.
MAX_SAFE_INT = 2**53 - 1


def is_strict_int(value: Any) -> bool:
    """True for a real ``int`` within +-(2^53 - 1).

    ``bool`` is refused (unlike ``isinstance(x, int)``), and so is a float
    with an integral value such as ``5.0``: every language agrees that only a
    JSON integer is an integer.
    """
    return type(value) is int and -MAX_SAFE_INT <= value <= MAX_SAFE_INT


def is_finite_number(value: Any) -> bool:
    """True for a finite ``int`` or ``float``. ``bool``, NaN and infinities are refused."""
    if type(value) is int:
        return True
    return type(value) is float and math.isfinite(value)


def issuer_id(value: Any) -> Optional[str]:
    """The issuer DID from an ``issuer`` field (a string or an object with ``id``)."""
    if isinstance(value, str) and value:
        return value
    if isinstance(value, dict):
        inner = value.get("id")
        if isinstance(inner, str) and inner:
            return inner
    return None


def approx_size(value: Any, limit: int = MAX_CREDENTIAL_BYTES) -> int:
    """A cheap estimate of the JSON size of ``value``, stopping once past ``limit``.

    The walk is iterative, so it is safe on deeply nested input. It returns a
    number greater than ``limit`` as soon as the running total passes it.
    """
    total = 0
    stack: List[Any] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            total += 2 + len(node)
            for k, v in node.items():
                total += (len(k) if isinstance(k, str) else 16) + 3
                stack.append(v)
        elif isinstance(node, (list, tuple)):
            total += 2 + len(node)
            stack.extend(node)
        elif isinstance(node, str):
            total += len(node) + 2
        elif isinstance(node, (bytes, bytearray)):
            total += len(node)
        else:
            total += 24
        if total > limit:
            return total
    return total


def input_too_large(value: Any, max_bytes: int = MAX_CREDENTIAL_BYTES) -> Optional[str]:
    """A reason string when ``value`` is too deeply nested or too large, else None."""
    if too_deep(value, MAX_NESTING):
        return f"input nests more than {MAX_NESTING} levels"
    if approx_size(value, max_bytes) > max_bytes:
        return f"input larger than {max_bytes} bytes"
    return None


def now_ns(now: Optional[Union[datetime, str]] = None) -> int:
    """``now`` (aware datetime, protocol-time string, or None for the wall clock) in ns.

    Raises:
        timefmt.ProtocolTimeError: ``now`` is naive or malformed.
    """
    if now is None:
        return timefmt.datetime_to_ns(timefmt.utc_now())
    if isinstance(now, datetime):
        return timefmt.datetime_to_ns(timefmt.require_aware(now))
    if isinstance(now, str):
        return timefmt.parse_protocol_time_ns(now)
    raise timefmt.ProtocolTimeError("now must be an aware datetime or a protocol time")


def time_ns(value: Any) -> Optional[int]:
    """A protocol-time string in ns, or None when it is not a strict protocol time."""
    if not isinstance(value, str):
        return None
    try:
        return timefmt.parse_protocol_time_ns(value)
    except timefmt.ProtocolTimeError:
        return None


def _coerce_key(key: Any) -> Any:
    from vouch.verifier import _coerce_ed25519_public_key

    try:
        return _coerce_ed25519_public_key(key)
    except Exception:  # noqa: BLE001 - any unusable key form is simply "no key"
        return None


def raw_key_bytes(key: Any) -> Optional[bytes]:
    """The 32 raw bytes of an Ed25519 key in any accepted form, or None."""
    from vouch.crypto.ed25519_check import raw_public_key

    resolved = _coerce_key(key)
    if resolved is None:
        return None
    try:
        return raw_public_key(resolved)
    except Exception:  # noqa: BLE001
        return None


def _is_jwk(value: Any) -> bool:
    return isinstance(value, Mapping) and "kty" in value


def _is_did_map(value: Any) -> bool:
    if not isinstance(value, Mapping) or _is_jwk(value) or not value:
        return False
    return all(isinstance(k, str) and k.startswith("did:") for k in value)


def no_key_source(keys: Any) -> bool:
    """True when ``keys`` names no key at all: None, or an empty map, string or bytes."""
    if keys is None:
        return True
    if isinstance(keys, (str, bytes, bytearray, Mapping, list, tuple)) and len(keys) == 0:
        return True
    return False


def issuer_set(value: Any) -> Optional[frozenset]:
    """``value`` as a frozenset of DID strings, or None when it is not one.

    A set, frozenset, list or tuple of strings is accepted. A plain string is
    refused: ``"did:a" in "did:a:b"`` is a substring test, not membership.
    """
    if isinstance(value, (str, bytes, bytearray, Mapping)):
        return None
    if not isinstance(value, (set, frozenset, list, tuple)):
        return None
    if not all(isinstance(d, str) for d in value):
        return None
    return frozenset(value)


def resolve_issuer_key(
    issuer: str,
    keys: KeySource,
    *,
    issuer_did: Optional[str] = None,
    trusted_issuers: Optional[Collection[str]] = None,
) -> "tuple[Any, Optional[str]]":
    """Find the Ed25519 key that belongs to ``issuer``.

    Args:
        issuer: The issuer DID.
        keys: None, a bare key (accepted only when it is the key inside a
            ``did:key`` issuer), a map ``{issuer_did: key}``, or a callable
            ``resolver(did) -> key or None``.
        issuer_did: The DID the caller expects to have signed (a pinned
            self-attestation). With no key source, a ``did:key`` issuer
            equal to it verifies under the key inside the DID.
        trusted_issuers: With no key source, a ``did:key`` issuer in this
            non-empty set verifies under the key inside the DID.

    Returns:
        ``(key, None)`` on success, ``(None, reason)`` otherwise.
    """
    from vouch.verifier import _resolve_did_key

    is_did_key = issuer.startswith("did:key:")
    embedded = _resolve_did_key(issuer) if is_did_key else None
    if is_did_key and embedded is None:
        return None, "did:key issuer does not carry a usable Ed25519 key"

    candidate: Any = None
    if no_key_source(keys):
        if embedded is None:
            return None, f"no key supplied for issuer {issuer[:80]}"
        trusted = issuer_set(trusted_issuers) if trusted_issuers is not None else None
        if issuer_did is not None and issuer_did == issuer:
            return embedded, None
        if trusted and issuer in trusted:
            return embedded, None
        return None, (
            "no key source: pass keys, a non-empty trusted_issuers set, or pin the "
            "expected issuer; any freshly minted did:key would verify otherwise"
        )
    if _is_did_map(keys):
        if issuer not in keys:
            return None, f"issuer {issuer[:80]} is not in the key map"
        candidate = keys[issuer]
    elif isinstance(keys, Mapping) and not _is_jwk(keys):
        return None, "key map must be keyed by DID"
    elif callable(keys) and not hasattr(keys, "public_bytes"):
        try:
            candidate = keys(issuer)
        except Exception:  # noqa: BLE001 - a failing resolver means "no key"
            return None, "key resolver failed"
        if candidate is None:
            return None, f"resolver has no key for issuer {issuer[:80]}"
    else:
        if embedded is None:
            return None, "a bare key is accepted only for a did:key issuer; pass {issuer_did: key}"
        candidate = keys

    resolved = _coerce_key(candidate)
    if resolved is None:
        return None, "unusable public key"
    if embedded is not None and raw_key_bytes(resolved) != raw_key_bytes(embedded):
        return None, "key does not match the key inside the did:key issuer"
    return resolved, None


def proof_unbound_reason(proof: Any, issuer: str) -> Optional[str]:
    """Why ``proof`` is not an assertion by ``issuer``, or None when it is.

    The proof must have ``proofPurpose`` assertionMethod and a
    ``verificationMethod`` that names a key of ``issuer``: for a did:key
    issuer's Ed25519 proof, ``<did>#<mb>`` or ``<did>#key-1``; otherwise one
    whose DID part is exactly ``issuer``.
    """
    if not isinstance(proof, dict):
        return "proof is not an object"
    if proof.get("proofPurpose") != ASSERTION_METHOD:
        return "proofPurpose is not assertionMethod"
    vm = proof.get("verificationMethod")
    if not isinstance(vm, str) or not data_integrity.proof_names_issuer(proof, issuer):
        return "proof verificationMethod is not a key of the issuer"
    return None


def check_window(
    credential: Mapping[str, Any],
    window: str,
    now: Optional[Union[datetime, str]] = None,
    clock_skew_seconds: int = 0,
) -> Optional[str]:
    """Why ``credential`` is outside its validity window at ``now``, or None.

    See :func:`verify_robotics_credential` for the ``window`` modes.
    """
    if window not in _WINDOW_MODES:
        return "unknown window mode"
    return _check_window(credential, window, now, clock_skew_seconds)


def _check_window(
    credential: Mapping[str, Any],
    window: str,
    now: Optional[Union[datetime, str]],
    clock_skew_seconds: int,
) -> Optional[str]:
    vf_present = "validFrom" in credential
    vu_present = "validUntil" in credential
    if window == WINDOW_REQUIRED and not (vf_present and vu_present):
        return "validFrom and validUntil are required"
    if window == WINDOW_FROM_REQUIRED and not vf_present:
        return "validFrom is required"
    vf = credential.get("validFrom") if vf_present else None
    vu = credential.get("validUntil") if vu_present else None
    if vf_present and time_ns(vf) is None:
        return "validFrom is not a strict protocol time"
    if vu_present and time_ns(vu) is None:
        return "validUntil is not a strict protocol time"
    try:
        current = now if now is not None else timefmt.utc_now()
        state = timefmt.window_state(current, vf, vu, clock_skew_seconds)
    except (timefmt.ProtocolTimeError, TypeError, ValueError, AttributeError):
        return "now or clock skew is not acceptable"
    if state != "ok":
        return f"credential window: {state}"
    return None


def verify_robotics_credential(
    credential: Any,
    keys: KeySource,
    expected_type: Optional[str],
    *,
    now: Optional[Union[datetime, str]] = None,
    window: str = WINDOW_REQUIRED,
    clock_skew_seconds: int = 0,
    trusted_issuers: Optional[Collection[str]] = None,
    max_bytes: int = MAX_CREDENTIAL_BYTES,
    issuer_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> VerifyResult:
    """Verify a robotics credential and bind its proof to its issuer.

    Args:
        credential: The signed credential (a dict).
        keys: Where the issuer's key comes from: None (did:key issuers only),
            a bare key (did:key issuers only, and it must equal the DID's
            key), a map ``{issuer_did: key}``, or a resolver
            ``callable(did) -> key or None``.
        expected_type: The credential type that must appear in ``type``
            (None accepts any well-formed type list; only generic verifiers
            such as :func:`vouch.profiles.robotics.pq.verify_robot_credential` pass None).
        now: The moment to check the window at (aware datetime or protocol
            time string). Defaults to the wall clock.
        window: ``"required"`` (validFrom and validUntil both present),
            ``"from_required"`` (validFrom present, validUntil optional) or
            ``"if_present"`` (both optional). A present bound must always be
            a strict protocol-time string and is always enforced.
        clock_skew_seconds: Allowed skew on the window, 0 to 120 seconds.
        trusted_issuers: When given, the bound issuer must be in it. It must
            be a set (or list/tuple) of DID strings; a plain string is refused.
            With no key source, a non-empty set lets its ``did:key`` members
            verify under their own embedded keys.
        max_bytes: Size cap applied before canonicalization.
        issuer_did: The issuer the caller expects (a pinned self-attestation).
            When given, the issuer must equal it. With no key source, a
            ``did:key`` issuer equal to it verifies under its embedded key.
        mldsa_keys: The ML-DSA public keys the caller knows, ``{DID: key}``
            (raw bytes or a "u" Multikey). The credential's two proofs both
            hold when its issuer's ML-DSA key is here.
        require_post_quantum: True (the default) refuses a credential with
            the Ed25519 proof alone, and one whose issuer has no ML-DSA key
            in ``mldsa_keys``. False lets the Ed25519 proof decide, unless
            the issuer's ML-DSA key is known: then its proof must hold.

    Returns:
        ``VerifyResult(ok, issuer, subject, reason)``. ``issuer`` is the
        verified issuer DID and ``subject`` the credentialSubject dict when
        ``ok``; both are None otherwise. Never raises on malformed input.

    Raises:
        ValueError: ``require_post_quantum`` is not True or False, or
            ``mldsa_keys`` is not a map of DIDs to ML-DSA public keys.
    """
    from vouch.profiles.robotics._core import post_quantum_rule

    rule = post_quantum_rule(mldsa_keys, require_post_quantum)
    if window not in _WINDOW_MODES:
        return _fail("unknown window mode")
    if trusted_issuers is not None and issuer_set(trusted_issuers) is None:
        return _fail("trusted_issuers must be a set of DIDs")
    if not isinstance(credential, dict):
        return _fail("credential is not an object")
    # Refused here, before the value is turned into JSON text for the core.
    big = input_too_large(credential, max_bytes)
    if big:
        return _fail(big)
    issuer = issuer_id(credential.get("issuer"))
    source = _key_fields(keys, [issuer] if issuer else [], issuer_did)
    if isinstance(source, str):
        return _fail(source)
    public_key, fields = source
    params: Dict[str, Any] = {
        "credential": credential,
        "expectedType": expected_type,
        "window": _CORE_WINDOW[window],
        "trustedIssuers": _sorted_set(trusted_issuers),
        "clockSkewSeconds": clock_skew_seconds,
        "maxBytes": max_bytes,
        **fields,
    }
    try:
        res = _core_call(public_key, params, now, rule=rule)
    except (ValueError, TypeError, RecursionError, timefmt.ProtocolTimeError) as exc:
        return _fail(_reason(exc))
    if not res["ok"]:
        return _fail(res["reason"] or "credential does not verify")
    return VerifyResult(True, res["issuer"], res["subject"], None)


# The core's names for the window modes.
_CORE_WINDOW = {
    WINDOW_REQUIRED: "required",
    WINDOW_FROM_REQUIRED: "fromRequired",
    WINDOW_IF_PRESENT: "ifPresent",
}


def _sorted_set(value: Any) -> Optional[List[str]]:
    members = issuer_set(value) if value is not None else None
    return None if members is None else sorted(members)


def _reason(exc: BaseException) -> str:
    from vouch._corecall import message

    return message(exc)


def _core_call(
    public_key: str,
    params: Dict[str, Any],
    now: Any,
    name: str = "verify_robotics_credential",
    *,
    rule: Dict[str, Any],
) -> Any:
    """Run the core's kernel; ``now`` (datetime or text) is the verifier's
    clock and ``rule`` the post-quantum request members."""
    from vouch.profiles.robotics import _core

    if now is not None:
        params = {**params, "now": _core.time_text(now)}
    return _core.call(name, {"publicKey": public_key, "params": params, **rule})


def _key_fields(
    keys: KeySource, issuers: List[str], issuer_did: Optional[str]
) -> "Union[str, Tuple[str, Dict[str, Any]]]":
    """The host's half of key resolution, as the core's request fields.

    Returns ``(publicKey, fields)`` or a reason string. A ``{did: key}`` map
    or a resolver is asked for each issuer and goes as ``publicKeys``; a bare
    key goes as the call's key (bound to ``issuer_did`` when given); with no
    key source, ``issuer_did`` goes as the pinned issuer.
    """
    from vouch.profiles.robotics import _core

    if no_key_source(keys):
        return "", ({"pinnedIssuer": issuer_did} if issuer_did is not None else {})
    wanted = [issuer_did] if issuer_did is not None else issuers
    if _is_did_map(keys):
        out: Dict[str, str] = {}
        for did, value in keys.items():
            raw = raw_key_bytes(value)
            if raw is not None and (issuer_did is None or did == issuer_did):
                out[did] = _core.b64u(raw)
        if not out:
            return "unusable public key"
        return "", {"publicKeys": out}
    if isinstance(keys, Mapping) and not _is_jwk(keys):
        return "key map must be keyed by DID"
    if callable(keys) and not hasattr(keys, "public_bytes"):
        out = {}
        for did in wanted:
            try:
                candidate = keys(did)
            except Exception:  # noqa: BLE001 - a failing resolver means "no key"
                return "key resolver failed"
            if candidate is None:
                return f"resolver has no key for issuer {did[:80]}"
            raw = raw_key_bytes(candidate)
            if raw is None:
                return "unusable public key"
            out[did] = _core.b64u(raw)
        if not out:
            return "no key for issuer"
        return "", {"publicKeys": out}
    raw = raw_key_bytes(keys)
    if raw is None:
        return "unusable public key"
    return _core.b64(raw), ({"issuerDid": issuer_did} if issuer_did is not None else {})


_PAIR_TOKEN = object()


class VerifiedPair(tuple):
    """A verified ``(issuer, subject)`` pair.

    Only :func:`collect_verified` makes these. The threshold predicates count
    nothing else, so a caller-built ``(did, subject)`` tuple, which proves
    nothing about who signed, is ignored. It unpacks like a plain tuple.
    """

    __slots__ = ()

    def __new__(cls, issuer: str, subject: Dict[str, Any], _token: Any = None) -> "VerifiedPair":
        if _token is not _PAIR_TOKEN:
            raise TypeError("VerifiedPair is made only by collect_verified")
        return super().__new__(cls, (issuer, subject))

    @property
    def issuer(self) -> str:
        return self[0]

    @property
    def subject(self) -> Dict[str, Any]:
        return self[1]


def collect_verified(
    credentials: Any,
    keys: KeySource,
    expected_type: str,
    *,
    now: Optional[Union[datetime, str]] = None,
    window: str = WINDOW_IF_PRESENT,
    role_field: Optional[str] = None,
    trusted_issuers: Optional[Collection[str]] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> List[VerifiedPair]:
    """Verify many credentials and keep the good ones as :class:`VerifiedPair`.

    This is the input the robotics threshold predicates take: they count the
    verified ``issuer``, never a name written inside the subject. A credential
    that fails any check of :func:`verify_robotics_credential` is dropped.
    When ``role_field`` is given (for example ``"observer"``), a credential
    whose subject names someone other than its issuer in that field is
    dropped too.

    A threshold counts distinct parties, so the caller must say which parties
    exist: pass a key map (or resolver) in ``keys``, or a non-empty member set
    in ``trusted_issuers``. With neither, nothing is collected, because any
    number of freshly minted ``did:key`` identities would otherwise count.

    Each credential must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the issuers' ML-DSA
    keys. ``require_post_quantum=False`` keeps a credential with the Ed25519
    proof alone, unless its issuer's ML-DSA key is in ``mldsa_keys``.
    """
    from vouch.profiles.robotics._core import post_quantum_rule

    rule = post_quantum_rule(mldsa_keys, require_post_quantum)
    out: List[VerifiedPair] = []
    if not isinstance(credentials, list):
        return out
    if trusted_issuers is not None and not issuer_set(trusted_issuers):
        return out
    if no_key_source(keys) and trusted_issuers is None:
        return out
    if window not in _WINDOW_MODES:
        return out
    issuers: List[str] = []
    for c in credentials:
        d = issuer_id(c.get("issuer")) if isinstance(c, dict) else None
        if d is not None and d not in issuers:
            issuers.append(d)
    if callable(keys) and not hasattr(keys, "public_bytes") and not _is_did_map(keys):
        # A resolver is asked for every issuer; one it cannot answer is dropped.
        resolved: Dict[str, Any] = {}
        for did in issuers:
            try:
                key = keys(did)
            except Exception:  # noqa: BLE001
                key = None
            if key is not None:
                resolved[did] = key
        keys = resolved
        if not keys:
            return out
    source = _key_fields(keys, issuers, None)
    if isinstance(source, str):
        return out
    public_key, fields = source
    params: Dict[str, Any] = {
        "credentials": [c if isinstance(c, dict) else None for c in credentials],
        "expectedType": expected_type,
        "window": _CORE_WINDOW[window],
        "roleField": role_field,
        "trustedIssuers": _sorted_set(trusted_issuers),
        **fields,
    }
    try:
        pairs = _core_call(public_key, params, now, "collect_verified", rule=rule)
    except (ValueError, TypeError, RecursionError, timefmt.ProtocolTimeError):
        return out
    for pair in pairs:
        out.append(VerifiedPair(pair["issuer"], pair["subject"], _PAIR_TOKEN))
    return out


def iter_pairs(pairs: Any) -> List[VerifiedPair]:
    """The :class:`VerifiedPair` items of ``pairs``; anything else is dropped."""
    out: List[VerifiedPair] = []
    if not isinstance(pairs, (list, tuple)):
        return out
    for item in pairs:
        if (
            type(item) is VerifiedPair
            and isinstance(item[0], str)
            and item[0].startswith("did:")
            and isinstance(item[1], dict)
        ):
            out.append(item)
    return out


def verify_typed_credential(
    credential: Any,
    public_key: KeySource,
    expected_type: str,
    *,
    now: Optional[Union[datetime, str]] = None,
    issuer_did: Optional[str] = None,
    trusted_issuers: Optional[Collection[str]] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> Optional[Dict[str, Any]]:
    """Compatibility wrapper: the credentialSubject on success, else None.

    Applies every check of :func:`verify_robotics_credential`, with the
    validity window enforced only where the credential carries one.
    ``mldsa_keys`` and ``require_post_quantum`` set the post-quantum rule
    as they do there.
    """
    res = verify_robotics_credential(
        credential,
        public_key,
        expected_type,
        now=now,
        window=WINDOW_IF_PRESENT,
        issuer_did=issuer_did,
        trusted_issuers=trusted_issuers,
        mldsa_keys=mldsa_keys,
        require_post_quantum=require_post_quantum,
    )
    return res.subject if res.ok else None
