"""
SessionVoucher verification (Specification section 11.5): one validator's
voucher, or a quorum of them, checked for a subject at a moment.

Trust decay (`evaluate_trust`, thresholds) is in :mod:`vouch.heartbeat.trust`.
Both checks run in the Rust core (``vouch._core``), the same code every Vouch
Protocol SDK uses.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Mapping, Optional, Tuple

from vouch import timefmt

# A voucher carries at most this many proofs, and a quorum check takes at most
# this many copies: enough for any real quorum, and a bound on the work.
MAX_VOUCHER_PROOFS = 64


def _validator_key(public_key: Any) -> Tuple[Any, Optional[str]]:
    """The Ed25519 key a caller passed for a validator, and the validator DID
    when the key was given as a did:key (None otherwise).

    Accepts an Ed25519PublicKey, a Multikey string, a JWK (dict, JSON text or
    jwcrypto object), or a did:key DID (with or without a fragment).
    """
    from vouch.verifier import _coerce_any_public_key, _resolve_did_key

    if isinstance(public_key, str) and public_key.startswith("did:key:"):
        did = public_key.split("#", 1)[0]
        return _resolve_did_key(did), did
    return _coerce_any_public_key(public_key), None


# The fields a voucher records from a verified AuthorityState: all four or
# none. A lone authorityEpoch (written by validators before authority state
# by reference) is an agent's own claim: it is ignored, never trusted.
VOUCHER_AUTHORITY_FIELDS = (
    "authorityStateDigest",
    "authorityEpoch",
    "authorityStatus",
    "authorityIssuer",
)


def _authority(voucher: Any) -> Dict[str, Any]:
    from vouch._corecall import call

    return call("voucher_authority", {"voucher": voucher})


def voucher_authority_problem(subject: Any) -> Optional[str]:
    """Why a voucher's authority fields are not well formed, or None: the
    four fields are all present or all absent (a lone authorityEpoch counts
    as absent), and the digest, status and issuer are non-empty strings."""
    if not isinstance(subject, dict):
        return None
    try:
        return _authority({"credentialSubject": subject})["problem"]
    except (TypeError, ValueError, RecursionError):
        return "the authority fields are not plain JSON"


def voucher_authority(voucher: Any) -> Optional[Dict[str, Any]]:
    """The authority record of a voucher ({"digest", "epoch", "status",
    "issuer"}), or None when it carries none (a lone authorityEpoch counts as
    none, and so does an epoch that is not a whole number from 0 to
    2^53 - 1). Read only after the voucher verified."""
    if not isinstance(voucher, dict):
        return None
    try:
        return _authority(voucher)["authority"]
    except (TypeError, ValueError, RecursionError):
        return None


def _key_text(key: Any) -> Optional[str]:
    """A key as the core reads it: a did:key DID (with or without a
    fragment) as it is, else Multikey text; None when it is not an Ed25519
    key (an Ed25519PublicKey, a Multikey string or a JWK)."""
    if isinstance(key, str) and key.startswith("did:key:"):
        return key
    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.crypto.multikey import encode_ed25519_public
    from vouch.verifier import _coerce_any_public_key

    coerced = _coerce_any_public_key(key)
    return None if coerced is None else encode_ed25519_public(raw_public_key(coerced))


def _ask(request: Dict[str, Any]) -> Tuple[bool, str]:
    """Run the core's voucher check.

    Raises:
      ValueError: the caller's arguments are wrong (the core's text).
    """
    from vouch._corecall import CoreError, call, message

    try:
        answer = call("verify_session_voucher", request)
    except CoreError as e:
        text = message(e)
        # The core's strict reader refuses the request text before any rule
        # runs (a whole number outside the 64-bit range, say). The caller's
        # own arguments are checked before this, so it is the voucher that
        # does not read: a refusal, never an exception.
        if text.startswith("json:"):
            return False, "voucher_malformed:not plain JSON"
        raise ValueError(text) from None
    except (TypeError, ValueError, RecursionError):
        return False, "voucher_malformed:not plain JSON"
    return bool(answer["ok"]), answer["reason"]


def _subject_key_text(subject_public_key: Any) -> Optional[str]:
    if subject_public_key is None:
        return None
    text = _key_text(subject_public_key)
    if text is None:
        raise ValueError("subject_public_key is not an Ed25519 key")
    return text


def verify_session_voucher(
    session_voucher: Any,
    public_key: Any,
    *,
    at_time: Optional[datetime] = None,
    clock_skew_seconds: int = 30,
    allow_self_issued: bool = False,
    subject_public_key: Any = None,
) -> Tuple[bool, str]:
    """
    Check that a SessionVoucher is authentic and inside its validity window.

    Decayed trust is meaningful only for a voucher a validator actually issued
    and that has not expired, so a verifier runs this before trusting
    `compute_trust_at`. Checks, in order (first failure wins):

      1. Shape: a SessionVoucher with numeric `initialTrust` / `decayLambda`
         and both `validFrom` and `validUntil` -> `voucher_malformed:<why>`.
      2. A validator key was supplied -> `voucher_unverified:<why>`. The key
         may be an Ed25519PublicKey, a Multikey string, a JWK, or the
         validator's did:key DID. Given as a did:key, the proof must also be
         made by that DID.
      3. An `eddsa-jcs-2022` proof with proofPurpose `assertionMethod`, made
         by one of the voucher's issuers, verifies under `public_key`
         -> `voucher_signature_invalid`.
      4. `at_time` (default now) is within [validFrom, validUntil], allowing
         `clock_skew_seconds` -> `voucher_not_yet_valid` / `voucher_expired`.
      5. It was not issued by its own subject (an agent cannot vouch for
         itself) -> `voucher_self_issued`: the subject is not one of its
         issuers, and the key its proof verifies under is not the agent's
         key. The agent's key is `subject_public_key` (the key the caller's
         own credential verifies under; the guard passes it) and,
         for a did:key subject, the key its DID carries. So an agent cannot
         get past this by naming another DID for the same key.
         `allow_self_issued=True` skips this, only for a verifier that
         issued the voucher to itself.

    `clock_skew_seconds` is a whole number from 0 to 120, as for every other
    verifier.

    This checks one proof. A voucher meant to carry the proofs of several
    validators (a quorum) is checked with `verify_session_voucher_quorum`.

    Returns `(True, "voucher_ok")` or `(False, reason)`.

    Raises:
      ProtocolTimeError: `clock_skew_seconds` is out of range.
      ValueError: `subject_public_key` is given but is not an Ed25519 key.

    Example:
      ```python
      from vouch import AgentIdentity, verify_session_voucher, HeartbeatSession, HeartbeatValidator
      from vouch.credential import sign_session_voucher

      agent = AgentIdentity(persist=False)
      validator_identity = AgentIdentity(persist=False)
      session = HeartbeatSession(subject_did=agent.did, signer=agent.signer)
      validator = HeartbeatValidator(validator_did=validator_identity.did, interval_seconds=60)
      result = validator.validate(session.build_request().to_dict())
      voucher = sign_session_voucher(result.session_voucher, validator_identity.signer)
      ok, reason = verify_session_voucher(voucher, validator_identity.did)
      print(ok, reason)  # True voucher_ok
      ```
    """
    from vouch import telemetry

    options = dict(
        at_time=at_time,
        clock_skew_seconds=clock_skew_seconds,
        allow_self_issued=allow_self_issued,
        subject_public_key=subject_public_key,
    )
    if not telemetry.enabled():
        return _verify_voucher(session_voucher, public_key, **options)
    with telemetry.operation("vouch.voucher.verify", "voucher.verify") as op:
        ok, reason = _verify_voucher(session_voucher, public_key, **options)
        op.decision(ok, reason)
        subject = (
            session_voucher.get("credentialSubject")
            if ok and isinstance(session_voucher, dict)
            else None
        )
        if isinstance(subject, dict):
            for attr, name, stand_in in (
                (telemetry.ATTR_DID, "id", "<did>"),
                (telemetry.ATTR_SESSION_ID, "sessionId", "<session>"),
            ):
                value = subject.get(name)
                if isinstance(value, str):
                    op.set(attr, telemetry.showable_text(value, stand_in))
        return ok, reason


def _verify_voucher(
    session_voucher: Any,
    public_key: Any,
    *,
    at_time: Optional[datetime],
    clock_skew_seconds: int,
    allow_self_issued: bool,
    subject_public_key: Any,
) -> Tuple[bool, str]:
    from vouch.verifier import _micro

    clock_skew_seconds = timefmt.check_clock_skew(clock_skew_seconds)
    subject_key = _subject_key_text(subject_public_key)
    key = "" if public_key is None else (_key_text(public_key) or "")
    ok, reason = _ask(
        {
            "voucher": session_voucher,
            # A text that is no key: the core reports the voucher's shape
            # first, then the missing or unusable key.
            "validators": key,
            "subjectKey": subject_key,
            "now": _micro(timefmt.resolve_now(at_time, "at_time")),
            "clockSkewSeconds": clock_skew_seconds,
            "allowSelfIssued": bool(allow_self_issued),
        }
    )
    if public_key is None and reason.startswith("voucher_unverified:"):
        return False, "voucher_unverified:no validator key supplied"
    return ok, reason


def validator_key_map(expected_validators: Any) -> Dict[str, Any]:
    """Turn the expected validators into {validator DID: Ed25519 key}.

    Accepts a mapping {validator DID: key} (a key may be a Multikey, JWK,
    Ed25519PublicKey or the DID itself; for a did:key DID it may be None,
    and the key is read from the DID), or a list of did:key DIDs.

    Raises:
      ValueError: an entry is not a DID, a key cannot be read, the key given
        for a did:key is not the key that DID carries, or two validators
        share one key (one key must never count as two validators).
    """
    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.verifier import _resolve_did_key

    if isinstance(expected_validators, Mapping):
        items = list(expected_validators.items())
    elif isinstance(expected_validators, (list, tuple, set, frozenset)):
        items = [(did, None) for did in expected_validators]
    else:
        raise ValueError("expected validators must be a {DID: key} mapping or a list of did:keys")
    if not items:
        raise ValueError("expected validators must name at least one validator")
    keys: Dict[str, Any] = {}
    seen_raw: Dict[bytes, str] = {}
    for did, given in items:
        if not isinstance(did, str) or not did.startswith("did:"):
            raise ValueError(f"expected validator {did!r} is not a DID")
        own = _resolve_did_key(did) if did.startswith("did:key:") else None
        if given is None:
            key = own
        else:
            key, _ = _validator_key(given)
        if key is None:
            raise ValueError(f"no usable Ed25519 key for expected validator {did}")
        raw = raw_public_key(key)
        if own is not None and raw != raw_public_key(own):
            raise ValueError(f"the key given for {did} is not the key that DID carries")
        if raw in seen_raw:
            raise ValueError(f"{did} and {seen_raw[raw]} share one key")
        seen_raw[raw] = did
        keys[did] = key
    return keys


def verify_session_voucher_quorum(
    session_voucher: Any,
    validator_keys: Any,
    threshold: int,
    *,
    at_time: Optional[datetime] = None,
    clock_skew_seconds: int = 30,
    subject_public_key: Any = None,
) -> Tuple[bool, str]:
    """
    Check that at least `threshold` of the expected validators signed a
    SessionVoucher (M-of-N).

    `session_voucher` is one voucher carrying a proof set (each approving
    validator added its proof with `sign_session_voucher(..., co_sign=True)`),
    or a list of copies of one voucher, each signed by one validator. Copies
    must be the same voucher apart from their proofs.

    `validator_keys` names the validators the verifier trusts:
    {validator DID: key} or a list of did:key DIDs (see `validator_key_map`).
    A validator counts once, only when a proof by that DID (its
    verificationMethod) verifies under that validator's key and the DID is
    one of the voucher's issuers. One key cannot count for two DIDs.

    Copies built apart by validators in quorum mode
    (`HeartbeatValidator(quorum_members=...)`) are the same voucher, so a
    list of them is checked like one voucher with every proof.

    Checks, in order: shape (`voucher_malformed:<why>`, `voucher_copies_differ`),
    `voucher_self_issued` (the subject is an issuer, or a counted proof
    verifies under the agent's own key: `subject_public_key`, or the key a
    did:key subject carries), the count
    (`voucher_quorum_not_met:<n><<threshold>`), then the validity window
    (`voucher_expired` / `voucher_not_yet_valid`).

    Returns `(True, "voucher_ok")` or `(False, reason)`.

    Raises:
      ValueError: the caller's arguments are wrong (no validators, a key
        that cannot be read, a threshold that is not 1..N, a
        `subject_public_key` that is not an Ed25519 key).
      ProtocolTimeError: `clock_skew_seconds` is not 0 to 120.
    """
    from vouch.verifier import _micro

    clock_skew_seconds = timefmt.check_clock_skew(clock_skew_seconds)
    subject_key = _subject_key_text(subject_public_key)
    keys = validator_key_map(validator_keys)
    if (
        not isinstance(threshold, int)
        or isinstance(threshold, bool)
        or not 1 <= threshold <= len(keys)
    ):
        raise ValueError(f"threshold must be a whole number from 1 to {len(keys)}")
    if isinstance(session_voucher, tuple):
        session_voucher = list(session_voucher)
    return _ask(
        {
            "voucher": session_voucher,
            "validators": {did: _key_text(key) for did, key in keys.items()},
            "threshold": threshold,
            "subjectKey": subject_key,
            "now": _micro(timefmt.resolve_now(at_time, "at_time")),
            "clockSkewSeconds": clock_skew_seconds,
        }
    )


__all__ = [
    "verify_session_voucher",
    "verify_session_voucher_quorum",
    "validator_key_map",
    "MAX_VOUCHER_PROOFS",
    "VOUCHER_AUTHORITY_FIELDS",
    "voucher_authority",
    "voucher_authority_problem",
]
