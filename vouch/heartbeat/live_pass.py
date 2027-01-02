"""
LivePass verification (Specification section 11.5): one vitals service's
live_pass, or a quorum of them, checked for a subject at a moment.

Trust decay (`evaluate_trust`, thresholds) is in :mod:`vouch.heartbeat.trust`.
Both checks run in the Rust core (``vouch._core``), the same code every Vouch
Protocol SDK uses.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Mapping, Optional, Tuple

from vouch import timefmt

# A live pass carries at most this many proofs, and a quorum check takes at most
# this many copies: enough for any real quorum, and a bound on the work.
MAX_LIVE_PASS_PROOFS = 64


def _vitals_key(public_key: Any) -> Tuple[Any, Optional[str]]:
    """The Ed25519 key a caller passed for a vitals service, and the vitals service DID
    when the key was given as a did:key (None otherwise).

    Accepts an Ed25519PublicKey, a Multikey string, a JWK (dict, JSON text or
    jwcrypto object), or a did:key DID (with or without a fragment).
    """
    from vouch.verifier import _coerce_any_public_key, _resolve_did_key

    if isinstance(public_key, str) and public_key.startswith("did:key:"):
        did = public_key.split("#", 1)[0]
        return _resolve_did_key(did), did
    return _coerce_any_public_key(public_key), None


# The fields a live pass records from a verified AuthorityState: all four or
# none. A lone authorityEpoch (written by vitals services before authority state
# by reference) is an agent's own claim: it is ignored, never trusted.
LIVE_PASS_AUTHORITY_FIELDS = (
    "authorityStateDigest",
    "authorityEpoch",
    "authorityStatus",
    "authorityIssuer",
)


def _authority(live_pass: Any) -> Dict[str, Any]:
    from vouch._corecall import call

    return call("live_pass_authority", {"livePass": live_pass})


def live_pass_authority_problem(subject: Any) -> Optional[str]:
    """Why a live pass's authority fields are not well formed, or None: the
    four fields are all present or all absent (a lone authorityEpoch counts
    as absent), and the digest, status and issuer are non-empty strings."""
    if not isinstance(subject, dict):
        return None
    try:
        return _authority({"credentialSubject": subject})["problem"]
    except (TypeError, ValueError, RecursionError):
        return "the authority fields are not plain JSON"


def live_pass_authority(live_pass: Any) -> Optional[Dict[str, Any]]:
    """The authority record of a live pass ({"digest", "epoch", "status",
    "issuer"}), or None when it carries none (a lone authorityEpoch counts as
    none, and so does an epoch that is not a whole number from 0 to
    2^53 - 1). Read only after the live pass verified."""
    if not isinstance(live_pass, dict):
        return None
    try:
        return _authority(live_pass)["authority"]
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
    """Run the core's live pass check.

    Raises:
      ValueError: the caller's arguments are wrong (the core's text).
    """
    from vouch._corecall import CoreError, call, message

    try:
        answer = call("verify_live_pass", request)
    except CoreError as e:
        text = message(e)
        # The core's strict reader refuses the request text before any rule
        # runs (a whole number outside the 64-bit range, say). The caller's
        # own arguments are checked before this, so it is the live pass that
        # does not read: a refusal, never an exception.
        if text.startswith("json:"):
            return False, "live_pass_malformed:not plain JSON"
        raise ValueError(text) from None
    except (TypeError, ValueError, RecursionError):
        return False, "live_pass_malformed:not plain JSON"
    return bool(answer["ok"]), answer["reason"]


def _vitals_pin(key: Any, mldsa: Any = None, did: Any = None) -> Any:
    """What the core reads as one vitals service's keys: its Ed25519 key as
    :func:`_key_text` gives it, with its ML-DSA key beside it when known."""
    from vouch.crypto.record_proofs import signer_keys

    ed25519, own = signer_keys(key, mldsa, did, name="vitals key")
    text = None if ed25519 is None else _key_text(ed25519)
    return text if own is None else {"ed25519": text, "mldsa": own}


def _reason(live_pass: Any, answer: Tuple[bool, str]) -> Tuple[bool, str]:
    """``answer``, with what to do in the log when a second signature or its
    key is missing."""
    from vouch.crypto.record_proofs import note

    if answer[1] in ("post_quantum_required", "mldsa_key_missing"):
        base = live_pass[0] if isinstance(live_pass, list) and live_pass else live_pass
        issuer = base.get("issuer") if isinstance(base, dict) else None
        note(answer[1], issuer[0] if isinstance(issuer, list) and issuer else issuer)
    return answer


def _subject_key_text(subject_public_key: Any) -> Optional[str]:
    if subject_public_key is None:
        return None
    text = _key_text(subject_public_key)
    if text is None:
        raise ValueError("subject_public_key is not an Ed25519 key")
    return text


def verify_live_pass(
    live_pass: Any,
    public_key: Any,
    *,
    at_time: Optional[datetime] = None,
    clock_skew_seconds: int = 30,
    allow_self_issued: bool = False,
    subject_public_key: Any = None,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Tuple[bool, str]:
    """
    Check that a LivePass is authentic and inside its validity window.

    Decayed trust is meaningful only for a live pass a vitals service actually issued
    and that has not expired, so a verifier runs this before trusting
    `compute_trust_at`. Checks, in order (first failure wins):

      1. Shape: a LivePass with numeric `initialTrust` / `decayLambda`
         and both `validFrom` and `validUntil` -> `live_pass_malformed:<why>`.
      2. A vitals service key was supplied -> `live_pass_unverified:<why>`. The key
         may be an Ed25519PublicKey, a Multikey string, a JWK, or the
         vitals service's did:key DID. Given as a did:key, the proof must also be
         made by that DID.
      3. An `eddsa-jcs-2022` proof with proofPurpose `assertionMethod`, made
         by one of the live pass's issuers, verifies under `public_key`, and
         an ML-DSA proof of the same issuer under its ML-DSA key
         -> `live_pass_signature_invalid`. With one signature the reason is
         `post_quantum_required`, and with no ML-DSA key to check the second
         it is `mldsa_key_missing`.
      4. `at_time` (default now) is within [validFrom, validUntil], allowing
         `clock_skew_seconds` -> `live_pass_not_yet_valid` / `live_pass_expired`.
      5. It was not issued by its own subject (an agent cannot vouch for
         itself) -> `live_pass_self_issued`: the subject is not one of its
         issuers, and the key its proof verifies under is not the agent's
         key. The agent's key is `subject_public_key` (the key the caller's
         own credential verifies under; the guard passes it) and,
         for a did:key subject, the key its DID carries. So an agent cannot
         get past this by naming another DID for the same key.
         `allow_self_issued=True` skips this, only for a verifier that
         issued the live pass to itself.

    `clock_skew_seconds` is a whole number from 0 to 120, as for every other
    verifier.

    The ML-DSA key is one you know from the vitals service, never one a live
    pass names: give `mldsa_public_key`, or give the service's key as
    `{"ed25519": key, "mldsa": "u..."}`, its DID document or its own identity.
    The service prints the key with `vouch whoami --mldsa-key`.
    `require_post_quantum=False` takes a pass with the Ed25519 proof alone, for
    a service on an older version. An ML-DSA proof that the pass does carry
    must still hold when you gave the service's ML-DSA key.

    This checks one vitals service. A live pass meant to carry the proofs of several
    vitals services (a quorum) is checked with `verify_live_pass_quorum`.

    Returns `(True, "live_pass_ok")` or `(False, reason)`.

    Raises:
      ProtocolTimeError: `clock_skew_seconds` is out of range.
      ValueError: `subject_public_key` is given but is not an Ed25519 key.

    Example:
      ```python
      from vouch import AgentIdentity, verify_live_pass, HeartbeatSession, HeartbeatVitals
      from vouch.credential import sign_live_pass

      agent = AgentIdentity(persist=False)
      vitals_identity = AgentIdentity(persist=False)
      session = HeartbeatSession(subject_did=agent.did, signer=agent.signer)
      vitals = HeartbeatVitals(
          vitals_did=vitals_identity.did, interval_seconds=60, agent_keys=[agent]
      )
      result = vitals.validate(session.build_request().to_dict())
      live_pass = sign_live_pass(result.live_pass, vitals_identity.signer)
      ok, reason = verify_live_pass(live_pass, vitals_identity)
      print(ok, reason)  # True live_pass_ok
      ```
    """
    from vouch import telemetry

    options = dict(
        at_time=at_time,
        clock_skew_seconds=clock_skew_seconds,
        allow_self_issued=allow_self_issued,
        subject_public_key=subject_public_key,
        mldsa_public_key=mldsa_public_key,
        require_post_quantum=require_post_quantum,
    )
    if not telemetry.enabled():
        return _verify_live_pass(live_pass, public_key, **options)
    with telemetry.operation("vouch.live_pass.verify", "live_pass.verify") as op:
        ok, reason = _verify_live_pass(live_pass, public_key, **options)
        op.decision(ok, reason)
        subject = live_pass.get("credentialSubject") if ok and isinstance(live_pass, dict) else None
        if isinstance(subject, dict):
            for attr, name, stand_in in (
                (telemetry.ATTR_DID, "id", "<did>"),
                (telemetry.ATTR_SESSION_ID, "sessionId", "<session>"),
            ):
                value = subject.get(name)
                if isinstance(value, str):
                    op.set(attr, telemetry.showable_text(value, stand_in))
        return ok, reason


def _verify_live_pass(
    live_pass: Any,
    public_key: Any,
    *,
    at_time: Optional[datetime],
    clock_skew_seconds: int,
    allow_self_issued: bool,
    subject_public_key: Any,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Tuple[bool, str]:
    from vouch.crypto.record_proofs import check_rule
    from vouch.verifier import _micro

    clock_skew_seconds = timefmt.check_clock_skew(clock_skew_seconds)
    subject_key = _subject_key_text(subject_public_key)
    key = _vitals_pin(public_key, mldsa_public_key) if public_key is not None else None
    if isinstance(key, dict) and key["ed25519"] is None:
        key = None
    ok, reason = _ask(
        {
            "livePass": live_pass,
            # A text that is no key: the core reports the live pass's shape
            # first, then the missing or unusable key.
            "vitals": key or "",
            "requirePostQuantum": check_rule(require_post_quantum),
            "subjectKey": subject_key,
            "now": _micro(timefmt.resolve_now(at_time, "at_time")),
            "clockSkewSeconds": clock_skew_seconds,
            "allowSelfIssued": bool(allow_self_issued),
        }
    )
    if public_key is None and reason.startswith("live_pass_unverified:"):
        return False, "live_pass_unverified:no vitals service key supplied"
    return _reason(live_pass, (ok, reason))


def vitals_key_map(expected_vitals: Any) -> Dict[str, Any]:
    """Turn the expected vitals services into {vitals DID: Ed25519 key}.

    Accepts a mapping {vitals DID: key} (a key may be a Multikey, JWK,
    Ed25519PublicKey or the DID itself; for a did:key DID it may be None,
    and the key is read from the DID), or a list of did:key DIDs.

    Each service's Ed25519 key only: a key may also be given with its ML-DSA
    key beside it, as `verify_live_pass_quorum` takes it.

    Raises:
      ValueError: an entry is not a DID, a key cannot be read, the key given
        for a did:key is not the key that DID carries, or two vitals services
        share one key (one key must never count as two vitals services).
    """
    return {did: key for did, (key, _) in _vitals_keys(expected_vitals).items()}


def _vitals_keys(expected_vitals: Any) -> Dict[str, Tuple[Any, Optional[str]]]:
    """:func:`vitals_key_map` with each service's ML-DSA key (a "u" Multikey),
    or None."""
    from vouch.crypto.record_proofs import signer_keys
    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.verifier import _resolve_did_key

    if isinstance(expected_vitals, Mapping):
        items = list(expected_vitals.items())
    elif isinstance(expected_vitals, (list, tuple, set, frozenset)):
        items = [(did, None) for did in expected_vitals]
    else:
        raise ValueError(
            "expected vitals services must be a {DID: key} mapping or a list of did:keys"
        )
    if not items:
        raise ValueError("expected vitals services must name at least one vitals service")
    keys: Dict[str, Tuple[Any, Optional[str]]] = {}
    seen_raw: Dict[bytes, str] = {}
    for did, given in items:
        if not isinstance(did, str) or not did.startswith("did:"):
            raise ValueError(f"expected vitals service {did!r} is not a DID")
        own = _resolve_did_key(did) if did.startswith("did:key:") else None
        given, mldsa = signer_keys(given, None, did, name=f"the key for {did}")
        if given is None:
            key = own
        else:
            key, _ = _vitals_key(given)
        if key is None:
            raise ValueError(f"no usable Ed25519 key for expected vitals service {did}")
        raw = raw_public_key(key)
        if own is not None and raw != raw_public_key(own):
            raise ValueError(f"the key given for {did} is not the key that DID carries")
        if raw in seen_raw:
            raise ValueError(f"{did} and {seen_raw[raw]} share one key")
        seen_raw[raw] = did
        if mldsa is not None and any(mldsa == held for _, held in keys.values()):
            raise ValueError(f"{did} and another vitals service share one ML-DSA key")
        keys[did] = (key, mldsa)
    return keys


def verify_live_pass_quorum(
    live_pass: Any,
    vitals_keys: Any,
    threshold: int,
    *,
    at_time: Optional[datetime] = None,
    clock_skew_seconds: int = 30,
    subject_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Tuple[bool, str]:
    """
    Check that at least `threshold` of the expected vitals services signed a
    LivePass (M-of-N).

    `live_pass` is one live pass carrying a proof set (each approving
    vitals service added its proof with `sign_live_pass(..., co_sign=True)`),
    or a list of copies of one live pass, each signed by one vitals service. Copies
    must be the same live pass apart from their proofs.

    `vitals_keys` names the vitals services the verifier trusts:
    {vitals DID: key} or a list of did:key DIDs (see `vitals_key_map`).
    A vitals service counts once, only when both its proofs (each names that
    DID in its verificationMethod) verify under that vitals service's keys and
    the DID is one of the live pass's issuers. One key cannot count for two DIDs.
    Give each service's keys as {"ed25519": key, "mldsa": "u..."} (for a did:key
    the "mldsa" part is enough), its DID document or its own identity. The ML-DSA
    key is one you know from the service, which prints it with
    `vouch whoami --mldsa-key`. `require_post_quantum=False` checks the Ed25519
    proofs alone, for services on an older version. A service with one
    signature gives `post_quantum_required` when it would have made the count,
    and one whose ML-DSA key is not given `mldsa_key_missing`.

    Copies built apart by vitals services in quorum mode
    (`HeartbeatVitals(quorum_members=...)`) are the same live pass, so a
    list of them is checked like one live pass with every proof.

    Checks, in order: shape (`live_pass_malformed:<why>`, `live_pass_copies_differ`),
    `live_pass_self_issued` (the subject is an issuer, or a counted proof
    verifies under the agent's own key: `subject_public_key`, or the key a
    did:key subject carries), the count
    (`live_pass_quorum_not_met:<n><<threshold>`), then the validity window
    (`live_pass_expired` / `live_pass_not_yet_valid`).

    Returns `(True, "live_pass_ok")` or `(False, reason)`.

    Raises:
      ValueError: the caller's arguments are wrong (no vitals services, a key
        that cannot be read, a threshold that is not 1..N, a
        `subject_public_key` that is not an Ed25519 key).
      ProtocolTimeError: `clock_skew_seconds` is not 0 to 120.
    """
    from vouch.crypto.record_proofs import check_rule
    from vouch.verifier import _micro

    clock_skew_seconds = timefmt.check_clock_skew(clock_skew_seconds)
    subject_key = _subject_key_text(subject_public_key)
    keys = _vitals_keys(vitals_keys)
    if (
        not isinstance(threshold, int)
        or isinstance(threshold, bool)
        or not 1 <= threshold <= len(keys)
    ):
        raise ValueError(f"threshold must be a whole number from 1 to {len(keys)}")
    if isinstance(live_pass, tuple):
        live_pass = list(live_pass)
    answer = _ask(
        {
            "livePass": live_pass,
            "vitals": {did: _vitals_pin(key, mldsa) for did, (key, mldsa) in keys.items()},
            "threshold": threshold,
            "requirePostQuantum": check_rule(require_post_quantum),
            "subjectKey": subject_key,
            "now": _micro(timefmt.resolve_now(at_time, "at_time")),
            "clockSkewSeconds": clock_skew_seconds,
        }
    )
    return _reason(live_pass, answer)


__all__ = [
    "verify_live_pass",
    "verify_live_pass_quorum",
    "vitals_key_map",
    "MAX_LIVE_PASS_PROOFS",
    "LIVE_PASS_AUTHORITY_FIELDS",
    "live_pass_authority",
    "live_pass_authority_problem",
]
