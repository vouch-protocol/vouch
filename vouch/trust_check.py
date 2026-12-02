"""
One callable trust check for an incoming agent call.

MCP tool calls and Agent2Agent (A2A) calls both need to answer the same
question before acting on a request from another agent: is the caller who it
claims to be, was it allowed to do this, has it been revoked, and is its trust
still live right now. This module composes the existing primitives (credential
verification including the delegation chain, revocation, SessionVoucher
authenticity, and trust-entropy decay) into a single verdict so every transport
checks trust the same way.

The integration packages (MCP, A2A) call `verify_agent_call` rather than
re-implementing the composition. Keep the composition here, once.

Safe defaults:

- A supplied SessionVoucher counts only if its validator proof verifies under
  `voucher_public_key`, it is inside its validity window, and it was issued to
  the caller (its subject is the credential issuer). A voucher that fails any
  of these fails the call.
- When `trust_threshold` is not given, the threshold follows the consequence
  tier: routine 0.5, sensitive 0.75, critical 0.9 (`DEFAULT_TRUST_THRESHOLDS`,
  the reference bands of Specification §11.5). There is no zero default.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Union

from .verifier import MissingMLDSA44KeyError, Verifier
from .trust_entropy import (
    TRUST_THRESHOLD_HIGH_STAKES,
    TRUST_THRESHOLD_LOW_STAKES,
    TRUST_THRESHOLD_MEDIUM_STAKES,
    TrustEntropyError,
    evaluate_trust,
    verify_session_voucher,
)
from .authority_state import evaluate_authority_freshness
from .status_list import (
    CONSEQUENCE_CRITICAL,
    CONSEQUENCE_ROUTINE,
    CONSEQUENCE_SENSITIVE,
    VALID_CONSEQUENCE_TIERS,
)

# The trust threshold applied when the caller does not pass one, keyed by the
# consequence tier. An unknown tier falls back to the critical threshold.
DEFAULT_TRUST_THRESHOLDS: Dict[str, float] = {
    CONSEQUENCE_ROUTINE: TRUST_THRESHOLD_LOW_STAKES,
    CONSEQUENCE_SENSITIVE: TRUST_THRESHOLD_MEDIUM_STAKES,
    CONSEQUENCE_CRITICAL: TRUST_THRESHOLD_HIGH_STAKES,
}


def default_trust_threshold(consequence: str) -> float:
    """The default trust threshold for a consequence tier (fail-closed on unknown)."""
    if consequence not in VALID_CONSEQUENCE_TIERS:
        return DEFAULT_TRUST_THRESHOLDS[CONSEQUENCE_CRITICAL]
    return DEFAULT_TRUST_THRESHOLDS[consequence]


# The reason recorded when a revocation registry cannot answer.
REASON_REVOCATION_UNAVAILABLE = "revocation_unavailable"


@dataclass
class TrustVerdict:
    """
    The outcome of checking an incoming agent call.

    Attributes:
      ok: True only if identity verified, not revoked, the SessionVoucher (when
        supplied) is authentic, current, and issued to the caller, current trust
        meets the threshold, and the Authority Freshness gate passes.
      identity_ok: The credential's Data Integrity proof, timing, resource
        binding, and delegation chain all verified.
      revoked: The issuer DID was reported revoked by the caller.
      trust: Current decayed trust from the SessionVoucher, or None if no
        voucher was supplied (or it was too malformed to evaluate).
      trust_ok: Whether `trust` met the threshold, or None if no voucher.
      voucher_ok: Whether the voucher's proof, validity window, and subject
        binding all passed, or None if no voucher was supplied.
      threshold: The trust threshold applied, or None if no voucher.
      authority_ok: Whether the Authority Freshness gate passed, or None when the
        consequence is `routine` (time-decay only, no state gate).
      authority_reason: The Authority Freshness reason code, or None.
      reasons: Structured failure reasons; empty when ok=True.
      passport: The CredentialPassport from verification, or None.
    """

    ok: bool
    identity_ok: bool
    revoked: bool
    trust: Optional[float] = None
    trust_ok: Optional[bool] = None
    voucher_ok: Optional[bool] = None
    threshold: Optional[float] = None
    authority_ok: Optional[bool] = None
    authority_reason: Optional[str] = None
    reasons: List[str] = field(default_factory=list)
    passport: Optional[Any] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "identity_ok": self.identity_ok,
            "revoked": self.revoked,
            "trust": self.trust,
            "trust_ok": self.trust_ok,
            "voucher_ok": self.voucher_ok,
            "threshold": self.threshold,
            "authority_ok": self.authority_ok,
            "authority_reason": self.authority_reason,
            "reasons": list(self.reasons),
        }


def _credential_issuer(credential: Union[Dict[str, Any], str], passport: Any) -> Optional[str]:
    if passport is not None and getattr(passport, "iss", None):
        return passport.iss
    if isinstance(credential, dict):
        issuer = credential.get("issuer")
        if isinstance(issuer, list):
            return issuer[0] if issuer else None
        return issuer if isinstance(issuer, str) else None
    return None


def _check_agent_call(
    credential: Union[Dict[str, Any], str],
    *,
    public_key: Optional[Union[str, Any]] = None,
    revoked: bool = False,
    session_voucher: Optional[Dict[str, Any]] = None,
    voucher_public_key: Optional[Union[str, Any]] = None,
    trust_threshold: Optional[float] = None,
    at_time: Optional[datetime] = None,
    clock_skew_seconds: int = 30,
    consequence: str = CONSEQUENCE_ROUTINE,
    last_seen_authority_epoch: Optional[int] = None,
    voucher_authority_epoch: Optional[int] = None,
    current_authority_status: Optional[str] = None,
    live_cosign_ok: Optional[bool] = None,
    check_status: bool = True,
    trusted_roots: Optional[Any] = None,
    allow_did_resolution: bool = True,
) -> TrustVerdict:
    """
    Run every check of `verify_agent_call` without marking the credential used.

    Args:
      credential: the caller's Vouch credential (dict or JSON string). Its
        delegation chain, if present, is verified by `Verifier.verify`.
      public_key: the issuer's Ed25519 public key (Multikey string or key
        object). If None and the issuer is a did:key, the key the DID itself
        carries is used, offline, as `vouch.verify` does. Otherwise, with no
        key, only the shape and dates are checked
        (`Verifier.check_structure_only`), so identity_ok is False and the
        call fails.
      revoked: whether the issuer DID is revoked. Callers that have a
        revocation registry should pass the result of `is_revoked`, or use
        `verify_agent_call_async` which checks it for them.
      session_voucher: an optional current-trust SessionVoucher. When present,
        the call is only ok if the voucher verifies (see `voucher_public_key`),
        is inside its validity window, names the caller as its subject, and its
        decayed trust meets the threshold.
      voucher_public_key: the Ed25519 key of the validator that signed the
        voucher. Required whenever `session_voucher` is given; without it the
        voucher is unverified and the call fails.
      trust_threshold: minimum current trust required when a voucher is given.
        Defaults to the consequence tier's band (`DEFAULT_TRUST_THRESHOLDS`):
        routine 0.5, sensitive 0.75, critical 0.9.
      at_time: evaluation time for the credential and voucher windows and
        trust decay (defaults to now).
      clock_skew_seconds: allowed clock drift for credential and voucher timing.
      consequence: the action's consequence tier (`routine`, `sensitive`,
        `critical`) driving Authority Freshness (`vouch.authority_state`) and
        the default trust threshold.
      last_seen_authority_epoch: the highest authority epoch the verifier has
        learned (via a status-list refresh or the heartbeat channel). Compared
        against the voucher's epoch on a state-freshness tier.
      voucher_authority_epoch: the epoch the voucher was minted under. When
        None, it is read from `session_voucher.credentialSubject.authorityEpoch`.
      current_authority_status: the authority's current status if known from a
        verified AuthorityState. A non-active status fails a state-freshness tier.
      live_cosign_ok: for the `critical` tier, whether a live co-sign was
        supplied and verified fresh (see
        `authority_state.verify_live_authority_cosign`).
      check_status: check the credential's credentialStatus (default on).
        Offline (`allow_did_resolution=False`) a credential that carries one
        is refused unless this is False.
      trusted_roots: the trusted starting points of a delegation chain (else
        VOUCH_TRUSTED_ROOTS or the list saved with `vouch trust`).
      replay_store: the call's credential is remembered until it expires, so
        it can be used once (by default the process-wide in-memory store;
        pass a shared store for several servers, or False to turn it off).
      allow_did_resolution: fetch did:web documents and status lists for the
        delegation chain and status check (default True).
    """
    reasons: List[str] = []

    if public_key is None:
        # A did:key carries its own public key, so it needs nothing supplied
        # or fetched: the same rule as vouch.verify.
        issuer = _claimed_issuer(credential)
        if issuer is not None and issuer.startswith("did:key:"):
            from .verifier import _resolve_did_key

            public_key = _resolve_did_key(issuer)

    # Identity is only established when a key was found AND the proof
    # verified. With no key, only the shape and dates are checked (the
    # explicitly named structure-only check), which never says who signed the
    # credential, so the call fails.
    if public_key is None:
        structurally_valid, passport = Verifier.check_structure_only(
            credential,
            clock_skew_seconds=clock_skew_seconds,
            now=at_time,
        )
    else:
        try:
            structurally_valid, passport = Verifier.verify(
                credential,
                public_key=public_key,
                clock_skew_seconds=clock_skew_seconds,
                now=at_time,
                check_status=check_status,
                trusted_roots=trusted_roots,
                # Checked here without using the credential up: it is marked
                # used at the end, only when every check below has passed.
                replay_store=False,
                allow_did_resolution=allow_did_resolution,
            )
        except MissingMLDSA44KeyError:
            # A post-quantum credential without its ML-DSA-44 key cannot be
            # checked: a refusal, never an exception for the caller.
            structurally_valid, passport = False, None
    if public_key is None:
        identity_ok = False
        reasons.append("no_public_key")
    elif not structurally_valid:
        identity_ok = False
        reasons.append("credential_invalid")
    else:
        identity_ok = True

    if revoked:
        reasons.append("issuer_revoked")

    trust: Optional[float] = None
    trust_ok: Optional[bool] = None
    voucher_ok: Optional[bool] = None
    threshold: Optional[float] = None
    if session_voucher is not None:
        threshold = (
            trust_threshold if trust_threshold is not None else default_trust_threshold(consequence)
        )
        voucher_ok, voucher_reason = verify_session_voucher(
            session_voucher,
            voucher_public_key,
            at_time=at_time,
            clock_skew_seconds=clock_skew_seconds,
        )
        if not voucher_ok:
            reasons.append(voucher_reason)

        # A voucher vouches for one agent: the caller must be its subject.
        subject = (
            session_voucher.get("credentialSubject") if isinstance(session_voucher, dict) else None
        )
        subject_did = subject.get("id") if isinstance(subject, dict) else None
        caller = _credential_issuer(credential, passport)
        if subject_did is not None and caller is not None and subject_did != caller:
            voucher_ok = False
            reasons.append("voucher_subject_mismatch")

        try:
            evaluation = evaluate_trust(session_voucher, threshold, at_time)
        except (TrustEntropyError, KeyError, TypeError, ValueError):
            # Already reported as voucher_malformed by verify_session_voucher.
            trust_ok = False
        else:
            trust = evaluation.trust
            trust_ok = evaluation.passed
            if not evaluation.passed:
                reasons.append(f"trust_below_threshold:{trust:.4f}<{threshold}")

    # Authority Freshness: state change as a first-class input. For a
    # state-freshness consequence tier, a voucher minted under a stale authority
    # epoch is rejected even when its time-decay trust still passes. `routine`
    # (the default) is time-decay only, so this is a no-op unless the caller
    # opts a higher tier in.
    authority_ok: Optional[bool] = None
    authority_reason: Optional[str] = None
    if consequence != CONSEQUENCE_ROUTINE:
        v_epoch = voucher_authority_epoch
        if v_epoch is None and isinstance(session_voucher, dict):
            subject = session_voucher.get("credentialSubject")
            if isinstance(subject, dict):
                raw = subject.get("authorityEpoch")
                if isinstance(raw, int) and not isinstance(raw, bool):
                    v_epoch = raw
        verdict = evaluate_authority_freshness(
            tier=consequence,
            voucher_epoch=v_epoch,
            last_seen_epoch=last_seen_authority_epoch,
            current_status=current_authority_status,
            live_cosign_ok=live_cosign_ok,
        )
        authority_ok = verdict.allow
        authority_reason = verdict.reason
        if not verdict.allow:
            reasons.append(verdict.reason)

    ok = (
        identity_ok
        and (not revoked)
        and (voucher_ok is not False)
        and (trust_ok is not False)
        and (authority_ok is not False)
    )
    return TrustVerdict(
        ok=ok,
        identity_ok=identity_ok,
        revoked=revoked,
        trust=trust,
        trust_ok=trust_ok,
        voucher_ok=voucher_ok,
        threshold=threshold,
        authority_ok=authority_ok,
        authority_reason=authority_reason,
        reasons=reasons,
        passport=passport,
    )


REASON_CREDENTIAL_ALREADY_USED = "credential_already_used"
REASON_REPLAY_STORE_UNAVAILABLE = "replay_store_unavailable"


def _parsed(credential: Union[Dict[str, Any], str]) -> Optional[Dict[str, Any]]:
    if isinstance(credential, dict):
        return credential
    if isinstance(credential, str):
        import json

        from .keys import _json_too_deep
        from .nesting import MAX_NESTING

        if _json_too_deep(credential, MAX_NESTING):
            return None
        try:
            value = json.loads(credential)
        except (ValueError, RecursionError):
            return None
        return value if isinstance(value, dict) else None
    return None


def _finish(
    verdict: TrustVerdict,
    credential: Union[Dict[str, Any], str],
    replay_store: Optional[Any],
    clock_skew_seconds: Union[int, float],
    at_time: Optional[datetime],
) -> TrustVerdict:
    """Mark the credential used, only for a call every check accepted.

    A call refused for any reason (a revocation registry that was briefly
    down, a stale session voucher) leaves the credential unused, so the same
    call can be tried again once the cause is gone.
    """
    if not verdict.ok or replay_store is False:
        return verdict
    from .nonce import NonceStoreError
    from .verifier import default_replay_store, replay_identity, replay_window_too_long

    cred = _parsed(credential)
    if cred is None:
        verdict.ok = False
        verdict.reasons.append("credential_invalid")
        return verdict
    if replay_window_too_long(cred):
        return verdict  # long-lived: meant to be shown again, as the verifier treats it
    store = default_replay_store() if replay_store in (None, True) else replay_store
    mark = getattr(store, "check_and_mark_sync", None)
    try:
        if not callable(mark):
            raise NonceStoreError("the replay store has no synchronous check-and-mark")
        key, expires_at = replay_identity(cred, clock_skew_seconds, at_time)
        first_use = mark(key, expires_at)
    except (NonceStoreError, TypeError, ValueError):
        verdict.ok = False
        verdict.reasons.append(REASON_REPLAY_STORE_UNAVAILABLE)
        return verdict
    if first_use is not True:
        verdict.ok = False
        verdict.reasons.append(REASON_CREDENTIAL_ALREADY_USED)
    return verdict


def verify_agent_call(
    credential: Union[Dict[str, Any], str],
    *,
    public_key: Optional[Union[str, Any]] = None,
    revoked: bool = False,
    session_voucher: Optional[Dict[str, Any]] = None,
    voucher_public_key: Optional[Union[str, Any]] = None,
    trust_threshold: Optional[float] = None,
    at_time: Optional[datetime] = None,
    clock_skew_seconds: int = 30,
    consequence: str = CONSEQUENCE_ROUTINE,
    last_seen_authority_epoch: Optional[int] = None,
    voucher_authority_epoch: Optional[int] = None,
    current_authority_status: Optional[str] = None,
    live_cosign_ok: Optional[bool] = None,
    check_status: bool = True,
    trusted_roots: Optional[Any] = None,
    replay_store: Optional[Any] = None,
    allow_did_resolution: bool = True,
) -> TrustVerdict:
    """
    Check an incoming agent call end to end (synchronous).

    Every check runs first; the credential is marked used (in `replay_store`)
    only when they all pass, so a refused call can be retried with the same
    credential. A second accepted use is refused with
    "credential_already_used". See `_check_agent_call` for the checks and
    every argument.
    """
    verdict = _check_agent_call(
        credential,
        public_key=public_key,
        revoked=revoked,
        session_voucher=session_voucher,
        voucher_public_key=voucher_public_key,
        trust_threshold=trust_threshold,
        at_time=at_time,
        clock_skew_seconds=clock_skew_seconds,
        consequence=consequence,
        last_seen_authority_epoch=last_seen_authority_epoch,
        voucher_authority_epoch=voucher_authority_epoch,
        current_authority_status=current_authority_status,
        live_cosign_ok=live_cosign_ok,
        check_status=check_status,
        trusted_roots=trusted_roots,
        allow_did_resolution=allow_did_resolution,
    )
    return _finish(verdict, credential, replay_store, clock_skew_seconds, at_time)


async def verify_agent_call_async(
    credential: Union[Dict[str, Any], str],
    *,
    public_key: Optional[Union[str, Any]] = None,
    revocation: Optional[Any] = None,
    issuer_did: Optional[str] = None,
    session_voucher: Optional[Dict[str, Any]] = None,
    voucher_public_key: Optional[Union[str, Any]] = None,
    trust_threshold: Optional[float] = None,
    at_time: Optional[datetime] = None,
    clock_skew_seconds: int = 30,
    consequence: str = CONSEQUENCE_ROUTINE,
    last_seen_authority_epoch: Optional[int] = None,
    voucher_authority_epoch: Optional[int] = None,
    current_authority_status: Optional[str] = None,
    live_cosign_ok: Optional[bool] = None,
    check_status: bool = True,
    trusted_roots: Optional[Any] = None,
    replay_store: Optional[Any] = None,
    allow_did_resolution: bool = True,
) -> TrustVerdict:
    """
    Same as `verify_agent_call`, but checks revocation against a registry.

    When the registry cannot answer (it raises, for example
    `vouch.revocation.RevocationUnavailable` because its store is down or the
    published list is malformed), the call is refused: `ok` is False and
    `reasons` holds "revocation_unavailable". A credential whose issuer
    cannot be read is refused the same way, since there is nothing to check.

    Args:
      revocation: a RevocationRegistry (or anything with async is_revoked).
      issuer_did: DID to check for revocation. Defaults to the credential's
        `issuer` field.

    Every other argument is forwarded to `verify_agent_call`.
    """
    revoked = False
    unavailable = False
    if revocation is not None:
        did = issuer_did
        if did is None:
            did = _claimed_issuer(credential)
        if not did:
            unavailable = True
        else:
            try:
                revoked = bool(await revocation.is_revoked(did))
            except Exception:  # noqa: BLE001 - a registry that cannot answer refuses
                unavailable = True

    verdict = _check_agent_call(
        credential,
        public_key=public_key,
        revoked=revoked,
        session_voucher=session_voucher,
        voucher_public_key=voucher_public_key,
        trust_threshold=trust_threshold,
        at_time=at_time,
        clock_skew_seconds=clock_skew_seconds,
        consequence=consequence,
        last_seen_authority_epoch=last_seen_authority_epoch,
        voucher_authority_epoch=voucher_authority_epoch,
        current_authority_status=current_authority_status,
        live_cosign_ok=live_cosign_ok,
        check_status=check_status,
        trusted_roots=trusted_roots,
        allow_did_resolution=allow_did_resolution,
    )
    if unavailable:
        verdict.ok = False
        verdict.reasons.append(REASON_REVOCATION_UNAVAILABLE)
    return _finish(verdict, credential, replay_store, clock_skew_seconds, at_time)


def _claimed_issuer(credential: Union[Dict[str, Any], str]) -> Optional[str]:
    """The issuer DID a credential names (dict or JSON string), or None."""
    if isinstance(credential, str):
        import json

        try:
            credential = json.loads(credential)
        except (ValueError, RecursionError):
            return None
    if not isinstance(credential, dict):
        return None
    issuer = credential.get("issuer")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer if isinstance(issuer, str) and issuer else None


__all__ = [
    "DEFAULT_TRUST_THRESHOLDS",
    "REASON_REVOCATION_UNAVAILABLE",
    "REASON_CREDENTIAL_ALREADY_USED",
    "REASON_REPLAY_STORE_UNAVAILABLE",
    "TrustVerdict",
    "default_trust_threshold",
    "verify_agent_call",
    "verify_agent_call_async",
]
