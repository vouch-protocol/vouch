"""
Liveness-conformance-decaying recognition trust (PAD-073).

A point-in-time recognition or reputation credential stays cryptographically
valid after the recognized deployment goes offline or stops conforming, so the
trust it displays becomes stale. This module binds the trust a verifier consumes
to a continuously updated liveness-conformance signal.

An automated prober periodically re-checks the holder's live surface against
published conformance criteria and emits a signed ``ConformanceReceipt`` per
observation. Because every observation is a signed receipt, the decay is
recomputable from evidence rather than asserted: any verifier can replay the
receipt history and reconstruct the same trust value.

Three properties make the recognition self-correcting:

  - Trust decays as a function of elapsed time since the last independently
    verified passing observation, reusing the trust-entropy half-life model
    (see :mod:`vouch.heartbeat.trust`). A credential no longer backed by a live
    conforming deployment loses trust on its own.
  - A fresh passing receipt raises the consumable trust back up, since the decay
    is measured from the most recent ``pass``.
  - When conformance fails, or no passing receipt arrives for longer than a
    configured threshold, the credential is revoked through the existing
    BitstringStatusList path (see :mod:`vouch.status.list`), so it reads as
    revoked and not merely low-trust.

Each receipt is an ordinary ``eddsa-jcs-2022`` Verifiable Credential, so it
composes with the rest of the protocol, verifies across the language SDKs, and
can be consumed by aggregated reputation.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple, Union

from vouch.crypto.record_proofs import (
    check_rule,
    issuer_problem,
    mldsa_multikey,
    need_keypair,
    sign_record,
)
from vouch.status import list as status_list
from vouch import _steady_math, timefmt
from vouch.signer import Signer

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"

CONFORMANCE_RECEIPT_TYPE = "ConformanceReceipt"

RESULT_PASS = "pass"
RESULT_FAIL = "fail"
_VALID_RESULTS = (RESULT_PASS, RESULT_FAIL)


_NS = 1_000_000_000


class LivenessError(Exception):
    """Raised on malformed conformance-receipt input."""


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------


def _iso(dt: datetime) -> str:
    return timefmt.format_protocol_time(dt)


def _parse_iso(value: str) -> datetime:
    """Parse a protocol time with the one strict grammar (vouch.timefmt)."""
    try:
        return timefmt.parse_protocol_time(value)
    except timefmt.ProtocolTimeError as exc:
        raise LivenessError(f"malformed timestamp: {str(value)[:64]!r}") from exc


def _type_list(credential: Dict[str, Any]) -> list:
    t = credential.get("type")
    if isinstance(t, str):
        return [t]
    return list(t) if isinstance(t, list) else []


def _at_utc(at_time: datetime) -> datetime:
    """``at_time`` in UTC. A naive datetime is refused (vouch.timefmt.ProtocolTimeError)."""
    if not isinstance(at_time, datetime):
        raise LivenessError("at_time must be a datetime")
    return timefmt.require_aware(at_time, "at_time")


# ---------------------------------------------------------------------------
# Receipt build + verify
# ---------------------------------------------------------------------------


def build_conformance_receipt(
    *,
    subject: str,
    surface: str,
    criteria: str,
    result: str,
    private_key: str,
    did: str,
    observed_at: Optional[datetime] = None,
    mldsa_keypair: Optional[Tuple[bytes, bytes]] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Issue a signed ``ConformanceReceipt`` for one liveness-conformance observation.

    A prober authority (identified by ``did``, signing with ``private_key``)
    re-checks the holder's live ``surface`` against published ``criteria`` and
    records the observed ``result``. The receipt binds the holder DID (``subject``),
    the surface, the criteria, the result, and the observation time, then carries
    an ``eddsa-jcs-2022`` Data Integrity proof so any verifier can confirm the
    prober signed it and replay the observation history.

    Args:
        subject: The holder DID whose deployment was observed.
        surface: The live surface (endpoint or locator) that was probed.
        criteria: Identifier or description of the conformance criteria applied.
        result: The observed result, ``"pass"`` or ``"fail"``.
        private_key: The prober's Ed25519 key as a JWK JSON string.
        did: The prober authority's DID (the receipt issuer).
        observed_at: Observation time (defaults to now, UTC).
        mldsa_keypair: The prober's ML-DSA key as raw (public, secret) bytes,
            as ``KeyPair.mldsa_keypair()`` gives it.
        post_quantum: False signs with the Ed25519 key alone.

    Returns:
        The signed ConformanceReceipt as a credential dict.

    Raises:
        LivenessError: if a required field is missing or ``result`` is not
            ``"pass"`` or ``"fail"``, or no ML-DSA key is given and
            ``post_quantum`` is True.
    """
    if not subject:
        raise LivenessError("subject (holder DID) is required")
    if not surface:
        raise LivenessError("surface is required")
    if not criteria:
        raise LivenessError("criteria is required")
    if result not in _VALID_RESULTS:
        raise LivenessError(f"result must be one of {_VALID_RESULTS}, got {result!r}")

    observed = _at_utc(observed_at) if observed_at is not None else timefmt.utc_now()
    need_keypair(did, post_quantum, mldsa_keypair, LivenessError)
    signer = Signer(private_key=private_key, did=did, mldsa_keypair=mldsa_keypair)

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", CONFORMANCE_RECEIPT_TYPE],
        "id": f"urn:uuid:{uuid.uuid4()}",
        "issuer": did,
        "validFrom": _iso(observed),
        "credentialSubject": {
            "id": subject,
            "surface": surface,
            "criteria": criteria,
            "result": result,
            "observedAt": _iso(observed),
        },
    }
    return sign_record(signer, credential, post_quantum=post_quantum, error=LivenessError)


def verify_conformance_receipt(
    receipt: Dict[str, Any],
    *,
    public_key: str,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Tuple[bool, Dict[str, Any]]:
    """
    Verify a ConformanceReceipt's Data Integrity proof and structure.

    Checks that ``receipt`` carries the ConformanceReceipt type, that its proof
    uses ``proofPurpose: assertionMethod`` with a key of the issuer's DID and
    validates against ``public_key`` (the prober's key), and that the subject
    names the holder (``id``), carries a valid ``result`` and an ``observedAt``
    in the strict protocol time grammar. Returns ``(ok, credentialSubject)``;
    the subject is an empty dict when verification fails.

    Args:
        receipt: A ConformanceReceipt credential dict.
        public_key: The prober's public key as a Multikey, JWK string, JWK dict,
            or ``Ed25519PublicKey``.
        mldsa_public_key: The prober's ML-DSA key (raw bytes or a "u" Multikey),
            pinned or from its DID document. The receipt must carry both
            proofs.
        require_post_quantum: Both proofs are needed. False checks the
            Ed25519 one alone, for a record made with an older version.

    Returns:
        ``(ok, credentialSubject)``.
    """
    mldsa = mldsa_multikey(mldsa_public_key)
    check_rule(require_post_quantum)
    if not isinstance(receipt, dict):
        return False, {}
    if CONFORMANCE_RECEIPT_TYPE not in _type_list(receipt):
        return False, {}

    from vouch._limits import too_deep

    if too_deep(receipt):
        return False, {}
    if not isinstance(receipt.get("issuer"), str):
        return False, {}
    problem = issuer_problem(
        receipt,
        public_key,
        mldsa_public_key=mldsa,
        require_post_quantum=require_post_quantum,
    )
    if problem is not None:
        return False, {}

    subject = receipt.get("credentialSubject")
    if not isinstance(subject, dict):
        return False, {}
    if subject.get("result") not in _VALID_RESULTS:
        return False, {}
    if not isinstance(subject.get("id"), str) or not subject["id"]:
        return False, {}
    if not timefmt.is_protocol_time(subject.get("observedAt")):
        return False, {}

    return True, subject


# ---------------------------------------------------------------------------
# Decay + revocation from the receipt history
# ---------------------------------------------------------------------------


def _observed_at(receipt: Dict[str, Any]) -> Optional[datetime]:
    """Read the observation time of a receipt (strict grammar); None when unusable."""
    subject = receipt.get("credentialSubject") if isinstance(receipt, dict) else None
    if not isinstance(subject, dict):
        return None
    try:
        return _parse_iso(subject.get("observedAt"))
    except LivenessError:
        return None


def _observed_ns(receipt: Dict[str, Any]) -> Optional[int]:
    """The observation time in exact nanoseconds; None when unusable."""
    subject = receipt.get("credentialSubject") if isinstance(receipt, dict) else None
    if not isinstance(subject, dict):
        return None
    try:
        return timefmt.parse_protocol_time_ns(subject.get("observedAt"))
    except timefmt.ProtocolTimeError:
        return None


def _accepted(
    receipts: List[Dict[str, Any]],
    prober_public_key: Any,
    holder: str,
    at_time: Optional[datetime],
    clock_skew_seconds: Union[int, float],
    prober_mldsa_public_key: Any,
    require_post_quantum: bool,
) -> List[Tuple[int, str]]:
    """The (observedAt in nanoseconds, result) pairs that count: receipts that
    verify with the prober's key, name ``holder``, and were observed no later
    than ``at_time`` plus the clock skew (compared at full precision).
    Everything else is ignored."""
    if not isinstance(holder, str) or not holder:
        raise LivenessError("holder (the DID whose receipts are counted) is required")
    if prober_public_key is None:
        raise LivenessError("prober_public_key is required to count receipts")
    moment = timefmt.resolve_now(at_time, "at_time")
    cutoff = timefmt.datetime_to_ns(moment) + timefmt.check_clock_skew(clock_skew_seconds) * _NS
    mldsa = mldsa_multikey(prober_mldsa_public_key, "prober_mldsa_public_key")
    check_rule(require_post_quantum)
    out: List[Tuple[int, str]] = []
    for receipt in receipts or []:
        ok, subject = verify_conformance_receipt(
            receipt,
            public_key=prober_public_key,
            mldsa_public_key=mldsa,
            require_post_quantum=require_post_quantum,
        )
        if not ok or subject.get("id") != holder:
            continue
        observed = _observed_ns(receipt)
        if observed is None or observed > cutoff:
            continue
        out.append((observed, subject["result"]))
    return out


def _last_pass_ns(
    receipts: List[Dict[str, Any]],
    prober_public_key: Any,
    holder: str,
    at_time: Optional[datetime],
    clock_skew_seconds: Union[int, float],
    prober_mldsa_public_key: Any,
    require_post_quantum: bool,
) -> Optional[int]:
    passes = [
        observed
        for observed, result in _accepted(
            receipts,
            prober_public_key,
            holder,
            at_time,
            clock_skew_seconds,
            prober_mldsa_public_key,
            require_post_quantum,
        )
        if result == RESULT_PASS
    ]
    return max(passes) if passes else None


def _ns_to_datetime(ns: int) -> datetime:
    seconds, nanos = divmod(ns, _NS)
    return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(
        seconds=seconds, microseconds=nanos // 1000
    )


def last_conformant(
    receipts: List[Dict[str, Any]],
    *,
    prober_public_key: Any,
    holder: str,
    at_time: Optional[datetime] = None,
    clock_skew_seconds: Union[int, float] = 30,
    prober_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Optional[datetime]:
    """
    Return the latest ``observedAt`` among the holder's passing receipts.

    Only receipts that verify with ``prober_public_key``, name ``holder`` as
    their subject, and were observed no later than ``at_time`` (default now)
    plus ``clock_skew_seconds`` count. ``prober_mldsa_public_key`` and
    ``require_post_quantum`` are those of :func:`verify_conformance_receipt`.
    Returns None when no such passing receipt is present. (A datetime holds
    microseconds; the comparisons behind it use the full fraction.)

    Raises:
        LivenessError: ``holder`` or ``prober_public_key`` is missing.
    """
    last = _last_pass_ns(
        receipts,
        prober_public_key,
        holder,
        at_time,
        clock_skew_seconds,
        prober_mldsa_public_key,
        require_post_quantum,
    )
    return None if last is None else _ns_to_datetime(last)


def consumable_trust(
    receipts: List[Dict[str, Any]],
    *,
    at_time: datetime,
    prober_public_key: Any,
    holder: str,
    half_life_days: float = 30.0,
    baseline: float = 100.0,
    clock_skew_seconds: Union[int, float] = 30,
    prober_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> float:
    """
    Compute the consumable trust of a recognition credential at ``at_time``.

    Trust decays from ``baseline`` by the trust-entropy half-life model over the
    time elapsed since the last passing conformance observation: it halves every
    ``half_life_days`` days. A credential last observed to conform ``half_life_days``
    ago reads at ``baseline / 2``; two half-lives ago, ``baseline / 4``; and so on.

    Only receipts that verify with ``prober_public_key``, name ``holder``, and
    were observed no later than ``at_time`` plus ``clock_skew_seconds`` count,
    so an unsigned receipt, another holder's receipt or a future-dated receipt
    cannot hold trust up.

    The value is recomputable: any verifier holding the same signed receipts and
    the same ``at_time`` derives the same number, so the trust is evidence rather
    than an asserted score.

    Args:
        receipts: The holder's ConformanceReceipt history.
        at_time: The moment to evaluate trust at (timezone-aware).
        prober_public_key: The prober's public key.
        holder: The holder DID whose receipts count.
        half_life_days: The decay half-life in days (default 30).
        baseline: The trust value at zero elapsed time (default 100).
        clock_skew_seconds: Tolerance for receipts dated just after ``at_time``.
        prober_mldsa_public_key: The prober's ML-DSA key. A receipt then
            counts only with both proofs.
        require_post_quantum: As in :func:`verify_conformance_receipt`.

    Returns:
        A float in ``[0.0, baseline]``. Returns ``0.0`` when no passing receipt
        counts. A pass observed within the skew after ``at_time`` reads as
        ``baseline``.

    Raises:
        LivenessError: if ``half_life_days`` is not positive, ``baseline`` is
            negative, or ``holder`` / ``prober_public_key`` is missing.
    """
    if half_life_days <= 0:
        raise LivenessError(f"half_life_days must be positive, got {half_life_days}")
    if baseline < 0:
        raise LivenessError(f"baseline must be non-negative, got {baseline}")

    now = _at_utc(at_time)
    last = _last_pass_ns(
        receipts,
        prober_public_key,
        holder,
        now,
        clock_skew_seconds,
        prober_mldsa_public_key,
        require_post_quantum,
    )
    if last is None:
        return 0.0

    elapsed_ns = timefmt.datetime_to_ns(now) - last
    if elapsed_ns <= 0:
        return baseline
    elapsed_seconds = elapsed_ns / _NS

    # Trust-entropy half-life decay (see vouch.heartbeat.trust.half_life_seconds):
    # trust(t) = baseline * 0.5 ** (elapsed / half_life). Reusing the same model
    # keeps this consistent with LivePass decay across the SDK.
    half_life_seconds = half_life_days * 86400.0
    return baseline * _steady_math.pow(0.5, elapsed_seconds / half_life_seconds)


def should_revoke(
    receipts: List[Dict[str, Any]],
    *,
    at_time: datetime,
    lapse_threshold_days: float,
    prober_public_key: Any,
    holder: str,
    clock_skew_seconds: Union[int, float] = 30,
    prober_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> bool:
    """
    Decide whether a lapsed recognition credential should be auto-revoked.

    Returns True when either the most recent counted observation is a ``fail``
    (a fail wins a tie), or no passing observation has arrived within
    ``lapse_threshold_days`` of ``at_time`` (including the case of no passing
    receipt at all). Only receipts that verify with ``prober_public_key``, name
    ``holder``, and were observed no later than ``at_time`` plus
    ``clock_skew_seconds`` count.

    Args:
        receipts: The holder's ConformanceReceipt history.
        at_time: The moment to evaluate at (timezone-aware).
        lapse_threshold_days: The maximum tolerated gap, in days, since the last
            passing observation before the credential is considered lapsed.
        prober_public_key: The prober's public key.
        holder: The holder DID whose receipts count.
        clock_skew_seconds: Tolerance for receipts dated just after ``at_time``.
        prober_mldsa_public_key: The prober's ML-DSA key. A receipt then
            counts only with both proofs.
        require_post_quantum: As in :func:`verify_conformance_receipt`.

    Returns:
        True if the credential should be revoked, else False.

    Raises:
        LivenessError: if ``lapse_threshold_days`` is negative, or ``holder`` /
            ``prober_public_key`` is missing.
    """
    if lapse_threshold_days < 0:
        raise LivenessError(
            f"lapse_threshold_days must be non-negative, got {lapse_threshold_days}"
        )

    now = _at_utc(at_time)
    counted = _accepted(
        receipts,
        prober_public_key,
        holder,
        now,
        clock_skew_seconds,
        prober_mldsa_public_key,
        require_post_quantum,
    )
    if not counted:
        return True
    newest = max(observed for observed, _ in counted)
    if any(result == RESULT_FAIL for observed, result in counted if observed == newest):
        return True

    last = max((observed for observed, result in counted if result == RESULT_PASS), default=None)
    if last is None:
        return True
    elapsed_ns = timefmt.datetime_to_ns(now) - last
    return elapsed_ns > lapse_threshold_days * 86400 * _NS


def revocation_entry(
    *,
    status_list_credential: str,
    status_list_index: int,
    entry_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Build the ``credentialStatus`` entry used to revoke a lapsed credential.

    A thin, purpose-named wrapper over
    :func:`vouch.status.list.build_status_list_entry` that fixes the status
    purpose to revocation, so a caller that detects a lapse (via
    :func:`should_revoke`) can flip the credential's bit in the existing
    BitstringStatusList without reaching for a second module.

    Args:
        status_list_credential: URL of the published status list credential.
        status_list_index: Bit index for this credential within the list.
        entry_id: Optional id for the entry.

    Returns:
        A ``credentialStatus`` dict suitable for inclusion on a Vouch Credential.
    """
    return status_list.build_status_list_entry(
        status_list_credential=status_list_credential,
        status_list_index=status_list_index,
        status_purpose=status_list.STATUS_PURPOSE_REVOCATION,
        entry_id=entry_id,
    )


__all__ = [
    "CONFORMANCE_RECEIPT_TYPE",
    "RESULT_PASS",
    "RESULT_FAIL",
    "LivenessError",
    "build_conformance_receipt",
    "verify_conformance_receipt",
    "last_conformant",
    "consumable_trust",
    "should_revoke",
    "revocation_entry",
]
