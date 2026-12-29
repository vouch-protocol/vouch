"""
The robotics rules on the Rust core.

Every robotics rule (building and checking the credentials, the hash chains,
the threshold predicates) runs in the shared Rust core through
:func:`vouch._corecall.robotics`, the same code the TypeScript, Go and
native SDKs call. This module keeps the host's part: turning Python values
(keys, signers, datetimes, bytes) into the core's request fields, and the
core's refusals into the errors the Python API has always raised.
"""

from __future__ import annotations

import base64
from datetime import datetime
from collections.abc import Mapping
from typing import Any, Collection, Dict, Iterable, List, Optional, Tuple, Union

from vouch import _corecall, timefmt

CoreError = _corecall.CoreError


def b64(raw: bytes) -> str:
    """Standard base64, the core's form for bytes."""
    return base64.b64encode(bytes(raw)).decode("ascii")


def time_text(moment: Union[datetime, str]) -> str:
    """A protocol time for the core, to the microsecond a datetime holds.

    Raises:
        timefmt.ProtocolTimeError: a naive datetime or a value of another type.
    """
    if isinstance(moment, str):
        return moment
    if not isinstance(moment, datetime):
        raise timefmt.ProtocolTimeError("now must be an aware datetime or a protocol time")
    u = timefmt.require_aware(moment, "now")
    from datetime import timezone

    u = u.astimezone(timezone.utc)
    whole = timefmt.format_protocol_time(u)
    if u.microsecond:
        return f"{whole[:-1]}.{u.microsecond:06d}Z"
    return whole


def now_field(now: Optional[Union[datetime, str]]) -> Dict[str, str]:
    """``{"now": ...}`` for a caller's clock, or nothing (the host clock)."""
    return {} if now is None else {"now": time_text(now)}


def seed_of(signer: Any) -> str:
    """The base64 Ed25519 seed of a local Signer (its ``_raw_priv`` key)."""
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
    )

    raw = getattr(signer, "_raw_priv", None)
    if raw is None or not hasattr(raw, "private_bytes"):
        raise ValueError("signing requires a Signer with an Ed25519 key")
    return b64(raw.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))


def signing_params(signer: Any, post_quantum: Any) -> Dict[str, Any]:
    """The params members that say how a robot builder signs.

    With ``post_quantum=True`` (every builder's default) the credential gets
    two proofs: the Ed25519 one and an ML-DSA one beside it. These members
    then carry the signer's ML-DSA key pair (``mldsaSecretKey`` and
    ``mldsaPublicKey``, standard base64). With ``post_quantum=False`` they
    say ``postQuantum: false`` and the credential gets the Ed25519 proof
    alone.

    Raises:
        ValueError: ``post_quantum`` is not True or False; or it is True and
            the signer holds no ML-DSA key in this process. The message says
            to add one or to sign with ``post_quantum=False``.
    """
    if post_quantum is not True and post_quantum is not False:
        raise ValueError("post_quantum is True or False")
    if not post_quantum:
        return {"postQuantum": False}
    ensure = getattr(signer, "_ensure_mldsa_keypair", None)
    if callable(ensure):
        ensure()  # no key: says how to add one, or to sign with post_quantum=False
    secret = getattr(signer, "_mldsa_secret", None)
    public = getattr(signer, "_mldsa_public", None)
    if not isinstance(secret, (bytes, bytearray)) or not isinstance(public, (bytes, bytearray)):
        from vouch.signer import no_post_quantum_key

        did = getattr(signer, "did", None)
        raise ValueError(no_post_quantum_key(did if isinstance(did, str) else "this signer"))
    return {"mldsaSecretKey": b64(secret), "mldsaPublicKey": b64(public)}


def post_quantum_rule(mldsa_keys: Any, require_post_quantum: Any) -> Dict[str, Any]:
    """The request members that set a robot check's post-quantum rule.

    ``mldsa_keys`` is ``{DID: ML-DSA public key}`` (raw bytes or a "u"
    Multikey string): the ML-DSA keys the caller knows. A credential from one
    of those DIDs must carry a good ML-DSA proof under that key, even with
    ``require_post_quantum=False``. ``require_post_quantum`` (True by
    default) refuses a credential with the Ed25519 proof alone. With it
    False and no ML-DSA key known for the issuer, the Ed25519 proof decides.

    Returns ``{"mldsaKeys": {...}, "requirePostQuantum": bool}`` for the
    core, with each ML-DSA key as a "u" Multikey string.

    Raises:
        ValueError: ``require_post_quantum`` is not True or False, or
            ``mldsa_keys`` is not a map of DIDs to usable ML-DSA public keys.
    """
    if require_post_quantum is not True and require_post_quantum is not False:
        raise ValueError("require_post_quantum is True or False")
    out: Dict[str, Any] = {"requirePostQuantum": require_post_quantum}
    if mldsa_keys is None:
        return out
    if not isinstance(mldsa_keys, Mapping):
        raise ValueError("mldsa_keys is a map of DIDs to ML-DSA public keys")
    from vouch.crypto import multikey
    from vouch.verifier import _coerce_mldsa_public_key

    known: Dict[str, str] = {}
    for did, key in mldsa_keys.items():
        if not isinstance(did, str) or not did.startswith("did:"):
            raise ValueError("mldsa_keys is a map of DIDs to ML-DSA public keys")
        raw = _coerce_mldsa_public_key(key)
        if raw is None:
            raise ValueError(f"the ML-DSA key given for {did[:80]} is not a usable ML-DSA key")
        known[did] = multikey.encode_mldsa_public(raw)
    out["mldsaKeys"] = known
    return out


def proof_reference(record: Any) -> Optional[str]:
    """The reference a robot record carries to another signed record (a wear
    attestation's ``prevProof``, consent evidence's token references, a
    handover acknowledgement's handover).

    A record with one proof gives that proof's ``proofValue``. A record with
    the Ed25519 and ML-DSA proof set gives "u" plus base64url (no padding) of
    the SHA-256 of the JCS form of ``{cryptosuite: proofValue}`` for both
    proofs, so changing or removing either proof changes it. Anything else
    (no proof, an empty value, any other list) has no reference: None.

    The core computes it, so every Vouch Protocol SDK gives the same answer.
    """
    if not isinstance(record, Mapping):
        return None
    try:
        out = _corecall.robotics("proof_reference", {"params": {"record": record}})
    except (CoreError, TypeError, ValueError, RecursionError):
        return None
    return out if isinstance(out, str) and out else None


def call(name: str, request: Dict[str, Any], limits: Any = None) -> Any:
    """Run a robotics facade; the core's refusal raises CoreError (a ValueError).
    ``limits`` (a Policy or its ``robotics`` section) sets the input limit of
    the log and history facades.

    A facade that signs (its request holds a signer's seed) refuses a float
    that RFC 8785 writes as a whole number outside the 64-bit range, such as
    ``1e20``, as ``build_proof`` does and as TypeScript and Go do."""
    if any(key == "seed" or key.endswith("Seed") for key in request):
        _corecall.check_whole_numbers(request, floats=True)
    return _corecall.robotics(name, request, limits)


def check(name: str, request: Dict[str, Any], now: Any = None, limits: Any = None) -> Any:
    """Run a checking facade where malformed input is a plain "no": None on
    any refusal, on input that has no JSON form, or on an unusable ``now``."""
    try:
        return _corecall.robotics(name, {**request, **now_field(now)}, limits)
    except (CoreError, TypeError, ValueError, RecursionError, timefmt.ProtocolTimeError):
        return None


def raw_key(key: Any) -> Optional[bytes]:
    """The 32 raw bytes of an Ed25519 public key in any accepted form."""
    from vouch.profiles.robotics._verify import raw_key_bytes

    return raw_key_bytes(key)


def issuer_key(
    credential: Any,
    keys: Any,
    *,
    issuer_did: Optional[str] = None,
    trusted_issuers: Optional[Collection[str]] = None,
) -> Optional[Tuple[str, Optional[str]]]:
    """The ``(publicKey, issuerDid)`` request fields for one credential.

    This is the host's half of key resolution: a map ``{did: key}`` or a
    resolver is asked for the credential's issuer, and that key goes to the
    core bound to that DID. A bare key goes as a bare key (the core accepts it
    only for the did:key it equals). With no key source, the caller's pinned
    ``issuer_did`` goes alone. Returns None when the key source names no
    usable key for the issuer.
    """
    from vouch.profiles.robotics._verify import (
        _is_did_map,
        _is_jwk,
        issuer_id,
        no_key_source,
    )

    issuer = issuer_id(credential.get("issuer")) if isinstance(credential, dict) else None
    if no_key_source(keys):
        if trusted_issuers and issuer in trusted_issuers and issuer.startswith("did:key:"):
            from vouch.verifier import _resolve_did_key

            raw = raw_key(_resolve_did_key(issuer))
            if raw is not None:
                return b64(raw), issuer
        return "", issuer_did
    issuer = issuer_id(credential.get("issuer")) if isinstance(credential, dict) else None
    if _is_did_map(keys) or (callable(keys) and not hasattr(keys, "public_bytes")):
        if issuer is None:
            return None
        if issuer_did is not None and issuer != issuer_did:
            return None
        if _is_did_map(keys):
            candidate = keys.get(issuer)
        else:
            try:
                candidate = keys(issuer)
            except Exception:  # noqa: BLE001 - a failing resolver means "no key"
                return None
        raw = raw_key(candidate) if candidate is not None else None
        if raw is None:
            return None
        return b64(raw), issuer
    if isinstance(keys, Mapping) and not _is_jwk(keys):
        return None
    raw = raw_key(keys)
    if raw is None:
        return None
    return b64(raw), issuer_did


def b64u(raw: bytes) -> str:
    """Unpadded base64url, the form of a ``publicKeys`` map value."""
    return base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")


def issuers_of(credentials: Any) -> List[str]:
    """The issuer DIDs named by a list of credentials (the host reads them to
    know which keys to look up)."""
    from vouch.profiles.robotics._verify import issuer_id

    out: List[str] = []
    for c in credentials if isinstance(credentials, (list, tuple)) else ():
        d = issuer_id(c.get("issuer")) if isinstance(c, dict) else None
        if d is not None and d not in out:
            out.append(d)
    return out


def key_map(keys: Any, dids: Iterable[str], *, issuer_did: Optional[str] = None) -> Dict[str, str]:
    """A ``publicKeys`` request map ``{did: base64url key}`` for the DIDs a
    multi-credential check will meet.

    The host's half of key resolution: a ``{did: key}`` map or a resolver is
    asked for each DID; a bare key is kept only for the did:key it is inside.
    ``issuer_did`` pins the one party that may sign: only its key goes in, and
    with no key source a pinned did:key goes in under the key inside it.
    """
    from vouch.profiles.robotics._verify import _is_did_map, no_key_source
    from vouch.verifier import _resolve_did_key

    wanted = [issuer_did] if issuer_did is not None else list(dids)
    out: Dict[str, str] = {}
    if no_key_source(keys):
        if issuer_did is not None and issuer_did.startswith("did:key:"):
            raw = raw_key(_resolve_did_key(issuer_did))
            if raw is not None:
                out[issuer_did] = b64u(raw)
        return out
    for d in wanted:
        if not isinstance(d, str):
            continue
        if _is_did_map(keys):
            candidate = keys.get(d)
        elif callable(keys) and not hasattr(keys, "public_bytes"):
            try:
                candidate = keys(d)
            except Exception:  # noqa: BLE001 - a failing resolver means "no key"
                candidate = None
        elif isinstance(keys, Mapping) and "kty" not in keys:
            candidate = None
        elif d.startswith("did:key:"):
            candidate = keys
        else:
            candidate = None
        raw = raw_key(candidate) if candidate is not None else None
        if raw is not None:
            out[d] = b64u(raw)
    return out


def verify_params(
    name: str,
    credential: Any,
    keys: Any,
    params: Dict[str, Any],
    now: Any = None,
    *,
    issuer_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> Any:
    """Run a params-style verifier (``{publicKey, params: {credential, key
    fields, ...}}``) with the host's key resolution; None on any refusal.
    ``mldsa_keys`` and ``require_post_quantum`` set the post-quantum rule
    (see :func:`post_quantum_rule`)."""
    from vouch.profiles.robotics._verify import _key_fields, issuer_id

    rule = post_quantum_rule(mldsa_keys, require_post_quantum)
    issuer = issuer_id(credential.get("issuer")) if isinstance(credential, dict) else None
    source = _key_fields(keys, [issuer] if issuer else [], issuer_did)
    if isinstance(source, str):
        return None
    public_key, fields = source
    return check(
        name,
        {
            "publicKey": public_key,
            "params": {"credential": credential, **fields, **params},
            **rule,
        },
        now,
    )


def pair_params(
    credentials: Any, public_keys: Any, trusted_issuers: Any
) -> Optional[Dict[str, Any]]:
    """The key members of a threshold check: the parties' keys (a ``{did:
    key}`` map or resolver, asked for each credential's issuer) and the
    trusted member set. None when the inputs cannot name anyone."""
    from vouch.profiles.robotics._verify import no_key_source

    if not isinstance(credentials, (list, tuple)):
        return None
    trusted = trusted_list(trusted_issuers)
    if trusted is _NOT_A_SET:
        return None
    keys = None
    if not no_key_source(public_keys):
        keys = key_map(public_keys, issuers_of(list(credentials)))
    return {"publicKeys": keys, "trustedIssuers": trusted}


_NOT_A_SET = object()


def trusted_list(trusted: Any) -> Any:
    """A trusted-issuer argument as a sorted list for the core: None stays
    None, and a value that is not a set of DIDs (a plain string, a map) is
    returned as ``NOT_A_SET`` so the caller refuses it."""
    from vouch.profiles.robotics._verify import issuer_set

    if trusted is None:
        return None
    members = issuer_set(trusted)
    return _NOT_A_SET if members is None else sorted(members)


NOT_A_SET = _NOT_A_SET


def action_json(action: Any) -> Optional[Dict[str, Any]]:
    """A PhysicalAction as the core's action object, or None when one of its
    values has no JSON number, boolean or text form (that action is
    malformed)."""
    from vouch.profiles.robotics.capability import _action_problems

    if _action_problems(action):
        return None
    out = {
        "forceN": action.force_n,
        "speedMps": action.speed_mps,
        "nearHumans": action.near_humans,
        "zone": action.zone,
        "timeHm": action.time_hm,
    }
    for name in ("zone", "timeHm"):
        if out[name] is not None and not isinstance(out[name], str):
            return None
    return out


__all__ = [
    "CoreError",
    "NOT_A_SET",
    "action_json",
    "b64",
    "b64u",
    "issuers_of",
    "pair_params",
    "key_map",
    "call",
    "check",
    "issuer_key",
    "now_field",
    "post_quantum_rule",
    "proof_reference",
    "raw_key",
    "signing_params",
    "seed_of",
    "time_text",
    "trusted_list",
    "verify_params",
]
