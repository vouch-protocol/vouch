"""Step 8 of the guard: how live the caller's trust is, per consequence tier.

Three checks, each switched on by the tier in ``policy.freshness``:

- a SessionVoucher must come with the call (``requireSession``), and one that
  comes counts only if enough of ``heartbeat.trustedValidators`` signed it,
  it is inside its window, and it names the verified issuer as its subject;
- its decayed trust must reach the tier's ``trustThreshold`` (when a voucher
  is required or present);
- the authority state check (``authority``), only where the guard was given
  an :class:`AuthoritySource`.

Each check returns None or ``(reason, operator note)``; the note goes to the
log line only.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, Optional, Tuple

__all__ = [
    "AuthorityFacts",
    "AuthoritySource",
    "REASON_NO_SESSION",
    "REASON_LOW_TRUST",
    "REASON_AUTHORITY",
    "freshness_refusal",
]

REASON_NO_SESSION = "no live session"
REASON_LOW_TRUST = "trust below threshold"
REASON_AUTHORITY = "authority not fresh"


@dataclass(frozen=True)
class AuthorityFacts:
    """What the host knows about the caller's authority right now.

    Attributes:
      last_seen_epoch: the highest authority epoch this verifier has learned.
      current_status: the authority's current status, when known.
      live_cosign_ok: whether a live co-sign came with the call and verified.
      state: the AuthorityState attached to the call (dict or JSON text).
      trusted_authorities: ``{authority DID: key}``; with it, ``state`` must
        verify under a trusted authority and match the voucher's
        ``authorityStateDigest``.
      voucher_epoch: the epoch the voucher was minted under, when the host
        knows it from elsewhere (otherwise it is read from a voucher that
        records a verified state; a lone ``authorityEpoch`` never counts).
      equivocations: equivocation proofs the host holds
        (``vouch.heartbeat.lineage``). A proof that holds for the caller, or for any DID
        in its delegation chain, refuses the call on every tier.
      equivocation_keys: ``{DID: key}`` for chain members whose key is not in
        their DID.
    """

    last_seen_epoch: Optional[int] = None
    current_status: Optional[str] = None
    live_cosign_ok: Optional[bool] = None
    state: Optional[Any] = None
    trusted_authorities: Optional[Any] = None
    voucher_epoch: Optional[Any] = None
    equivocations: Optional[Any] = None
    equivocation_keys: Optional[Dict[str, Any]] = None


#: ``(verified issuer, session voucher or None) -> AuthorityFacts``.
AuthoritySource = Callable[[str, Optional[Any]], AuthorityFacts]

Refusal = Optional[Tuple[str, Optional[str]]]


def freshness_refusal(
    *,
    tier_name: str,
    tier: Any,
    voucher: Any,
    issuer: str,
    issuer_key: Any,
    passport: Any = None,
    validator_keys: Dict[str, Any],
    quorum: int,
    authority_source: Optional[AuthoritySource],
    now: datetime,
    clock_skew: int,
) -> Refusal:
    """None when the tier's checks pass, else ``(reason, note)``."""
    refusal = _session_refusal(
        tier=tier,
        voucher=voucher,
        issuer=issuer,
        issuer_key=issuer_key,
        validator_keys=validator_keys,
        quorum=quorum,
        now=now,
        clock_skew=clock_skew,
    )
    if refusal is not None:
        return refusal
    if authority_source is None:
        return None
    return _authority_refusal(
        tier_name, tier, voucher, issuer, issuer_key, passport, authority_source, now, clock_skew
    )


def _session_refusal(
    *,
    tier: Any,
    voucher: Any,
    issuer: str,
    issuer_key: Any,
    validator_keys: Dict[str, Any],
    quorum: int,
    now: datetime,
    clock_skew: int,
) -> Refusal:
    from vouch.heartbeat.trust import TrustEntropyError, evaluate_trust
    from vouch.heartbeat.voucher import verify_session_voucher, verify_session_voucher_quorum

    if voucher is None:
        if tier.require_session:
            return REASON_NO_SESSION, "voucher_missing"
        return None
    if not validator_keys:
        return REASON_NO_SESSION, "voucher_unverified:no validator key supplied"
    one = voucher[0] if isinstance(voucher, (list, tuple)) and voucher else voucher
    try:
        if len(validator_keys) == 1 and quorum <= 1 and not isinstance(voucher, (list, tuple)):
            ((validator_did, key),) = validator_keys.items()
            ok, why = verify_session_voucher(
                voucher,
                key,
                at_time=now,
                clock_skew_seconds=clock_skew,
                subject_public_key=issuer_key,
            )
            if ok and validator_did not in _issuers_of(voucher):
                ok, why = False, "voucher_signature_invalid"
        else:
            ok, why = verify_session_voucher_quorum(
                voucher,
                validator_keys,
                min(quorum, len(validator_keys)),
                at_time=now,
                clock_skew_seconds=clock_skew,
                subject_public_key=issuer_key,
            )
    except Exception as exc:  # noqa: BLE001 - an unreadable voucher is no session
        return REASON_NO_SESSION, f"voucher_malformed:{type(exc).__name__}"
    if not ok:
        return REASON_NO_SESSION, _note(why)
    subject = one.get("credentialSubject") if isinstance(one, dict) else None
    subject_did = subject.get("id") if isinstance(subject, dict) else None
    if not isinstance(subject_did, str) or not subject_did:
        return REASON_NO_SESSION, "voucher_subject_missing"
    if subject_did != issuer:
        return REASON_NO_SESSION, "voucher_subject_mismatch"
    try:
        evaluation = evaluate_trust(one, tier.trust_threshold, now)
    except (TrustEntropyError, KeyError, TypeError, ValueError) as exc:
        return REASON_NO_SESSION, f"voucher_malformed:{type(exc).__name__}"
    if not evaluation.passed:
        return (
            REASON_LOW_TRUST,
            f"trust_below_threshold:{evaluation.trust:.4f}<{tier.trust_threshold}",
        )
    return None


def _issuers_of(voucher: Any) -> Tuple[str, ...]:
    issuer = voucher.get("issuer") if isinstance(voucher, dict) else None
    items = issuer if isinstance(issuer, list) else [issuer]
    out = []
    for item in items:
        if isinstance(item, dict):
            item = item.get("id")
        if isinstance(item, str):
            out.append(item)
    return tuple(out)


def _authority_refusal(
    tier_name: str,
    tier: Any,
    voucher: Any,
    issuer: str,
    issuer_key: Any,
    passport: Any,
    source: AuthoritySource,
    now: datetime,
    clock_skew: int,
) -> Refusal:
    from vouch.status.authority import FreshnessRule, _is_epoch, evaluate_authority_freshness
    from vouch.heartbeat.voucher import voucher_authority

    one = voucher[0] if isinstance(voucher, (list, tuple)) and voucher else voucher
    try:
        facts = source(issuer, one)
    except Exception as exc:  # noqa: BLE001 - an authority that cannot answer is not fresh
        return REASON_AUTHORITY, type(exc).__name__
    if not isinstance(facts, AuthorityFacts):
        return REASON_AUTHORITY, "the authority source gave no answer"
    if facts.equivocations:
        problem = _equivocated(
            facts.equivocations, issuer, issuer_key, passport, facts.equivocation_keys or {}
        )
        if problem is not None:
            return REASON_AUTHORITY, problem

    rule = tier.authority_rule()
    if not rule.enforce_epoch and not rule.require_live_cosign and facts.state is None:
        return None
    last_seen = facts.last_seen_epoch
    if last_seen is not None and not _is_epoch(last_seen):
        return REASON_AUTHORITY, "the last seen epoch is not a whole number"
    status = facts.current_status
    voucher_epoch: Optional[int] = None
    if facts.trusted_authorities is not None or facts.state is not None:
        problem, stated = _attached_authority(
            facts.state, facts.trusted_authorities, one, issuer, now, clock_skew
        )
        if problem is not None:
            if tier_name != "routine" or facts.state is not None:
                return REASON_AUTHORITY, problem
            return None
        voucher_epoch = stated.authority_epoch
        if last_seen is None or last_seen < voucher_epoch:
            last_seen = voucher_epoch if last_seen is None else last_seen
        status = status or stated.status
    else:
        voucher_epoch = facts.voucher_epoch
        if voucher_epoch is not None and not _is_epoch(voucher_epoch):
            return (
                REASON_AUTHORITY,
                f"authority_epoch_unknown:voucher=?,seen={_epoch_text(last_seen)}",
            )
        if voucher_epoch is None and isinstance(one, dict):
            recorded = voucher_authority(one)
            if recorded is not None:
                voucher_epoch = recorded["epoch"]
    if not rule.enforce_epoch and not rule.require_live_cosign:
        return None
    verdict = evaluate_authority_freshness(
        tier=tier_name,
        voucher_epoch=voucher_epoch,
        last_seen_epoch=last_seen,
        current_status=status,
        live_cosign_ok=facts.live_cosign_ok,
        policy={tier_name: FreshnessRule(rule.enforce_epoch, rule.require_live_cosign)},
    )
    if not verdict.allow:
        return REASON_AUTHORITY, _note(verdict.reason)
    return None


def _epoch_text(value: Any) -> str:
    return "?" if value is None else str(value)


def _equivocated(
    proofs: Any, caller: str, caller_key: Any, passport: Any, keys: Dict[str, Any]
) -> Optional[str]:
    """``agent_equivocated`` when a proof holds for the caller or a DID in its
    delegation chain (each checked under that DID's own key: the caller's is
    the key its credential verified under), ``equivocation_key_unknown`` when
    a proof names one of those DIDs and its key is not known (no did:key, no
    ``equivocation_keys`` entry), else None."""
    from vouch.heartbeat.lineage import proof_applies_to

    dids = [(caller, caller_key if caller_key is not None else keys.get(caller))]
    for link in getattr(passport, "delegation_chain", None) or []:
        for did in (getattr(link, "issuer", None), getattr(link, "subject", None)):
            if isinstance(did, str) and all(did != known for known, _ in dids):
                dids.append((did, keys.get(did)))
    items = proofs if isinstance(proofs, (list, tuple)) else [proofs]
    named = {proof.get("agent") for proof in items if isinstance(proof, dict)}
    unknown = False
    for did, key in dids:
        if key is None and did.startswith("did:key:"):
            key = did
        if key is None:
            unknown = unknown or did in named
            continue
        if proof_applies_to(proofs, did, key) is not None:
            return "agent_equivocated"
    return "equivocation_key_unknown" if unknown else None


def _attached_authority(
    state: Any,
    trusted: Any,
    voucher: Any,
    caller: Optional[str],
    at_time: Optional[datetime],
    clock_skew_seconds: int,
) -> Tuple[Optional[str], Optional[Any]]:
    """Check the AuthorityState attached to a call against the trusted
    authorities and the voucher: (reason, passport)."""
    from vouch.status.authority import (
        AUTHORITY_ISSUER_UNTRUSTED,
        AUTHORITY_STATE_DIGEST_MISMATCH,
        AUTHORITY_STATE_MISSING,
        AuthorityStateError,
        authority_state_digest,
        parse_authority_state_text,
        trusted_authority_keys,
        verify_authority_state,
    )
    from vouch.heartbeat.voucher import voucher_authority

    keys = trusted_authority_keys(trusted) if trusted is not None else {}
    if state is None:
        return AUTHORITY_STATE_MISSING, None
    if isinstance(state, (str, bytes)):
        try:
            state = parse_authority_state_text(state)
        except ValueError:
            return AUTHORITY_STATE_MISSING, None
    if not isinstance(state, dict):
        return AUTHORITY_STATE_MISSING, None
    issuer = state.get("issuer")
    issuer = issuer[0] if isinstance(issuer, list) and issuer else issuer
    if not isinstance(issuer, str) or issuer not in keys:
        return AUTHORITY_ISSUER_UNTRUSTED, None
    ok, passport = verify_authority_state(
        state, trusted_authorities=keys, at_time=at_time, clock_skew_seconds=clock_skew_seconds
    )
    if not ok or passport is None or caller is None or passport.subject_did != caller:
        return AUTHORITY_STATE_MISSING, None
    recorded = voucher_authority(voucher) if voucher is not None else None
    try:
        digest = authority_state_digest(state)
    except AuthorityStateError:
        return AUTHORITY_STATE_MISSING, None
    if recorded is None or recorded["digest"] != digest or recorded["issuer"] != issuer:
        return AUTHORITY_STATE_DIGEST_MISMATCH, None
    return None, passport


def _note(text: Any) -> str:
    value = str(text)
    return value if len(value) <= 120 else value[:117] + "..."
