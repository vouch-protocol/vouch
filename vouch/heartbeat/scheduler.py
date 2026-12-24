"""
HeartbeatScheduler: runs an agent's heartbeat session against one validator or a
quorum of validators, on a timer (Specification section 11).

The request format, the errors and HeartbeatSession are in
:mod:`vouch.heartbeat.session`; the validator side is in
:mod:`vouch.heartbeat.validator`.
"""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import itertools
import json
import re
import threading
import uuid
from abc import ABC, abstractmethod
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple, Union

from vouch.heartbeat.behavioral import (
    BehavioralAttestationError,
    BehavioralCollector,
    validate_behavioral_digest,
)
from vouch.crypto import data_integrity, jcs, multikey
from vouch import timefmt
from vouch.status.authority import MAX_AUTHORITY_STATE_BYTES
from vouch.heartbeat.canary import CanaryChain, CanaryChainError, CanaryVerifier, check_canary_value
from vouch.crypto.merkle import (
    MerkleError,
    _decode_multibase,
    _encode_multibase,
    compute_action_merkle_root,
    hash_leaf,
    root_from_leaf_hashes,
)
from vouch.heartbeat.lineage import (
    DEFAULT_LINEAGE_MODE,
    GENESIS,
    LINEAGE_ENFORCE,
    LINEAGE_MODES,
    LINEAGE_OFF,
    MAX_LINEAGE_LINKS,
    REASON_AGENT_FROZEN,
    REASON_SESSION_SUPERSEDED,
    LineageDecision,
    LineageRegistry,
    key_fingerprint,
    predecessor_problem,
    strip_sidecars,
)
from vouch.credential import build_session_voucher, quorum_voucher_id
from vouch.heartbeat.session import (
    CHAIN_BROKEN_REASON,
    HeartbeatAgentFrozen,
    HeartbeatChainBroken,
    HeartbeatError,
    HeartbeatKeyCopySuspected,
    HeartbeatQuorumNotMet,
    HeartbeatRequest,
    HeartbeatSession,
    HeartbeatSessionSuperseded,
    MAX_AUDIENCE,
    MAX_EVIDENCE_BYTES,
    MAX_EVIDENCE_ITEMS,
    STALE_REASON_PREFIX,
    _agree,
    _audience_list,
    _fits,
    _is_lapse_reason,
    _log,
    _members_text,
    _shown,
)


def _voucher_from(result: Any) -> Tuple[bool, Optional[Dict[str, Any]], List[str]]:
    """Read a submit callback's return value: (accepted, voucher, reasons).

    The callback may return the validator's answer body
    ({"ok": ..., "session_voucher": ..., "reasons": [...]}), the voucher
    itself, or None. A body with ok false is a refusal.
    """
    if not isinstance(result, dict):
        return True, None, []
    if "ok" in result or "session_voucher" in result:
        if result.get("ok") is False:
            return False, None, _refusal_reasons(result)
        voucher = result.get("session_voucher")
        return True, voucher if isinstance(voucher, dict) else None, []
    types = result.get("type")
    if isinstance(types, list) and "SessionVoucher" in types:
        return True, result, []
    return True, None, []


def _issuer_audience(voucher: Dict[str, Any]) -> Optional[str]:
    """The validator a voucher came from, when exactly one issued it."""
    issuer = voucher.get("issuer")
    if isinstance(issuer, list) and len(issuer) == 1:
        issuer = issuer[0]
    if isinstance(issuer, str) and _audience_list(issuer) is not None:
        return issuer
    return None


def _verified_issuer(
    voucher: Dict[str, Any],
    subject_did: str,
    key_resolver: Optional[Callable[[str], Any]],
    at_time: Optional[datetime],
) -> Optional[str]:
    """The one validator that issued `voucher`, only when the voucher names
    `subject_did` and its proof verifies under that validator's key (a
    did:key issuer's key is read from its DID; any other issuer's key comes
    from `key_resolver`). None otherwise."""
    from vouch.heartbeat.voucher import verify_session_voucher

    issuer = _issuer_audience(voucher)
    if issuer is None:
        return None
    subject = voucher.get("credentialSubject")
    if not isinstance(subject, dict) or subject.get("id") != subject_did:
        return None
    key: Any = None
    if key_resolver is not None:
        try:
            key = key_resolver(issuer)
        except Exception:  # noqa: BLE001 - an unknown validator is not learned
            key = None
    if key is None and issuer.startswith("did:key:"):
        key = issuer
    if key is None:
        return None
    try:
        ok, _ = verify_session_voucher(voucher, key, at_time=at_time)
    except (ValueError, TypeError):
        return None
    return issuer if ok else None


def _reason_text(reason: Any, limit: int = 200) -> str:
    """One refusal reason as it is read and shown: cut to `limit` characters,
    each character that does not print (a line break, say) written as its
    escape, so it can never look like a log line of its own."""
    text = str(reason)[:limit]
    if text.isprintable():
        return text
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def _refusal_reasons(body: Dict[str, Any]) -> List[str]:
    """The reasons of a refusal body ({"ok": false, ...}), cut short. For a
    quorum run in one process they include what each of its validators said
    (`rejections`)."""
    reasons = body.get("reasons")
    shown = [_reason_text(r) for r in reasons[:8]] if isinstance(reasons, list) else []
    if not shown and body.get("revoked") is True:
        shown = ["revoked"]
    rejections = body.get("rejections")
    if isinstance(rejections, dict):
        for said in itertools.islice(rejections.values(), MAX_AUDIENCE):
            for reason in said[:8] if isinstance(said, list) else []:
                text = _reason_text(reason)
                if text not in shown:
                    shown.append(text)
    return shown


# What to do about an audience_missing refusal.
_AUDIENCE_HELP = (
    "This validator takes only heartbeats that name it. Set audience on the HeartbeatSession "
    "to the validator's DID (GET /healthz on the validator shows it)"
)


def _advice(reasons: List[str]) -> str:
    """What to do about a refusal, as the end of a sentence, or ""."""
    return f". {_AUDIENCE_HELP}" if "audience_missing" in reasons else ""


def _evidence_of(body: Any) -> List[Any]:
    """The heartbeats a refusal shows as evidence of a broken chain (at most
    MAX_EVIDENCE_ITEMS of them are ever read)."""
    if not isinstance(body, dict):
        return []
    evidence = body.get("evidence")
    return list(evidence[:MAX_EVIDENCE_ITEMS]) if isinstance(evidence, list) else []


def _signer_public_key(signer: Any) -> Any:
    """The Ed25519 public key of a heartbeat signer, or None."""
    from vouch.crypto.ed25519_check import public_key_from_bytes

    raw_priv = getattr(signer, "_raw_priv", None)
    if raw_priv is not None:
        try:
            return raw_priv.public_key()
        except Exception:  # noqa: BLE001 - an odd key object is no key
            return None
    reader = getattr(signer, "get_public_key_multikey", None)
    if callable(reader):
        try:
            alg, raw = multikey.decode(reader())
            if alg == "Ed25519":
                return public_key_from_bytes(raw)
        except Exception:  # noqa: BLE001 - no usable public key
            return None
    return None


@dataclass
class _Answer:
    """One validator's answer to one heartbeat, as the scheduler reads it."""

    accepted: bool
    voucher: Optional[Dict[str, Any]]
    reasons: List[str]
    error: Optional[BaseException] = None
    # The validator answered with a refusal (as opposed to an error with no
    # answer, such as a validator that could not be reached).
    refused: bool = False
    # The heartbeats a broken-chain refusal showed.
    evidence: List[Any] = field(default_factory=list)
    # The equivocation proof an agent_frozen refusal showed.
    equivocation: Optional[Any] = None
    # The chain head a predecessor_mismatch or lineage_required refusal showed.
    lineage_head: Optional[Any] = None


def _error_body(exc: BaseException) -> Optional[Dict[str, Any]]:
    """The refusal a validator sent with an HTTP error, when the exception
    carries it.

    An HTTP client's error for a 4xx or 5xx answer (httpx.HTTPStatusError,
    requests.HTTPError) keeps the response, and `response.json()` reads its
    body. Only a refusal body ({"ok": false, ...}) is used: an error is never
    read as an acceptance.
    """
    response = getattr(exc, "response", None)
    reader = getattr(response, "json", None) if response is not None else None
    if not callable(reader):
        return None
    try:
        body = reader()
    except Exception:  # noqa: BLE001 - a body that is not JSON is no answer
        return None
    if isinstance(body, dict) and body.get("ok") is False:
        return body
    return None


def _is_session_voucher(value: Any) -> bool:
    """A SessionVoucher credential (a dict whose type names SessionVoucher)."""
    if not isinstance(value, dict):
        return False
    types = value.get("type")
    return isinstance(types, list) and "SessionVoucher" in types


def _answer_from(result: Any) -> _Answer:
    """Read one quorum member's answer. It counts as accepted only when it is
    a SessionVoucher, or a body with "ok": true and a voucher; it is a refusal
    only with "ok": false. Anything else (None, an error page's JSON, a body
    with no voucher) is no answer from that member."""
    if isinstance(result, BaseException):
        body = _error_body(result)
        if body is None:
            return _Answer(False, None, [], error=result)
        return _Answer(
            False,
            None,
            _refusal_reasons(body),
            error=result,
            refused=True,
            evidence=_evidence_of(body),
            equivocation=body.get("equivocation"),
            lineage_head=body.get("lineage_head"),
        )
    if isinstance(result, dict):
        if "ok" not in result and _is_session_voucher(result):
            return _Answer(True, result, [])
        voucher = result.get("session_voucher")
        if result.get("ok") is True and isinstance(voucher, dict):
            return _Answer(True, voucher, [])
        if result.get("ok") is False:
            return _Answer(
                False,
                None,
                _refusal_reasons(result),
                refused=True,
                evidence=_evidence_of(result),
                equivocation=result.get("equivocation"),
                lineage_head=result.get("lineage_head"),
            )
    return _Answer(
        False,
        None,
        [],
        error=HeartbeatError(f"not a validator's answer: {_shown(result, 80)}"),
    )


@dataclass
class HeartbeatScheduler:
    """
    Asyncio-based scheduler that fires `submit_callback` every
    `interval_seconds` with the next HeartbeatRequest.

    The scheduler does NOT itself transport the request; it invokes the
    callback so the caller can perform the HTTP submission. The callback
    returns the validator's answer: the response body
    ({"ok": true, "session_voucher": {...}, "reasons": []}) or the voucher.
    The scheduler keeps the latest voucher in `latest_voucher`.

    A send counts as failed when the callback raises (for example
    `raise_for_status()` on the validator's 4xx/5xx answer) or returns a
    body with "ok": false. After a failed send the scheduler resends the
    same heartbeat (`HeartbeatSession.retry_request`) at the next tick
    instead of building a new one, so one lost heartbeat never breaks the
    canary chain.

    Quorum (validators run apart): the callback sends the same heartbeat to
    every validator and returns a list with one answer per validator, in the
    same order every time, where an exception stands for a validator that
    could not be reached (`asyncio.gather(..., return_exceptions=True)` gives
    exactly that). An HTTP error that carries the validator's answer
    (httpx.HTTPStatusError and requests.HTTPError keep the response) is read
    as that validator's answer, so its refusal reasons count. In a list, an
    answer counts as accepted only when it is a SessionVoucher or a body with
    "ok": true and a "session_voucher"; a body with "ok": false is a refusal,
    and anything else (None, an error page's JSON) is no answer from that
    validator. The scheduler moves on to a new heartbeat when at least one
    validator accepted, and resends only when none did. When fewer than
    `quorum_threshold` accepted, `beat_once` raises HeartbeatQuorumNotMet. A
    validator that missed a heartbeat catches up at the next one: it checks
    the chain with the earlier reveals the heartbeat carries and counts what
    it missed.

    A new session (`HeartbeatSession.start_new_session`), opened at every
    validator by the next heartbeat, starts on its own only when a validator
    answers that the session lapsed there (`session_lapsed`,
    `missed_heartbeats:...` or `missed_heartbeats_unverifiable`), or when one
    member of a quorum has refused more than `max_missed_intervals`
    heartbeats in a row (`canary_chain_broken` and `stale_interval_index` are
    not counted). A lapse counts for one validator too, so an agent recovers
    by itself after its computer slept: the scheduler starts a new session
    that follows the lapsed one. Only a validator that keeps the session
    answers that it lapsed, so it took the session's first heartbeat, and
    the new session links to it.

    A validator that takes only heartbeats that name it (`audience_missing`)
    gets an error that says what to do: set `audience` on the session.

    A broken canary chain (`canary_chain_broken`) never starts one by
    default. It means a second copy of the agent's key is sending heartbeats
    in this session, which someone has to look at, so the scheduler reports
    it. A validator that holds the chain broken shows the heartbeats that
    broke it. When one of them verifies under the agent's own key and is not
    a heartbeat this session signed, `beat_once` raises HeartbeatChainBroken
    at once (and `on_failure` is called). An answer it cannot check that way
    raises a plain HeartbeatError naming the validator, when the same
    validator answers so on two heartbeats in a row, or at once when the
    validators still accepting are fewer than `quorum_threshold`. A
    validator that answers `stale_interval_index` on two heartbeats in a row
    holds a later heartbeat of this session than the one sent, so another
    copy of the key is ahead of this one (or this copy was restored from an
    older snapshot): that raises a plain HeartbeatError naming it too. A
    validator that gave no answer in between keeps what it said last.
    `restart_on_broken_chain=True` starts a new session in all these cases
    instead. `latest_vouchers` holds the copies from the latest accepted
    heartbeat.

    Example:

      async def submit(req):
        resp = await http.post(validator_url, json=req.to_dict())
        resp.raise_for_status()
        return resp.json()  # {"ok": true, "session_voucher": {...}, ...}

      scheduler = HeartbeatScheduler(
        session=session,
        interval_seconds=60,
        submit_callback=submit,
      )
      scheduler.start()
      # ...
      voucher = scheduler.latest_voucher
      await scheduler.stop()

    Attributes:
      session: The HeartbeatSession that produces requests.
      interval_seconds: Seconds between heartbeats. SHOULD be less than
        the SessionVoucher half-life so renewal stays ahead of decay.
      submit_callback: Async callable invoked with each HeartbeatRequest.
      on_failure: Optional async callable invoked on submission error;
        receives the exception. Defaults to logging via the standard
        library `logging` module.
      clock: The clock heartbeats are dated with (default: the system
        clock). Injectable for tests and simulations.
      learn_audience: When the session names no audience, name the validator
        that answered in every heartbeat built after that answer, so a copy
        of a later heartbeat cannot buy a voucher from another validator. It
        is learned only from a voucher that names this agent and whose proof
        verifies under its one issuer's key: a did:key validator is learned
        from its first answer, any other validator only with
        `voucher_key_resolver`. If that validator later refuses a heartbeat
        with `audience_mismatch`, the learned audience is dropped, and the
        same heartbeat (same interval, same canary values) is signed again
        without an audience and resent at the next tick. On by default. A
        quorum sets `HeartbeatSession.audience` itself.
      voucher_key_resolver: `validator DID -> key` for a validator that is
        not a did:key (a did:key validator's key is read from its DID), so
        `learn_audience` can check its voucher. Without it, only a did:key
        validator is learned.
      quorum_threshold: Quorum: how many validators must accept each
        heartbeat (set it to the threshold your verifiers ask for). Default:
        a majority of the answers (2 of 3).
      max_missed_intervals: Quorum: a validator that refuses more than this
        many heartbeats in a row starts a new session (the validators'
        `--max-missed`, default 2).
      restart_on_broken_chain: Quorum: start a new session when a validator
        answers `canary_chain_broken`, or answers `stale_interval_index` on
        two heartbeats in a row, instead of reporting it. Off by default.

    Example:
      ```python
      import asyncio
      from vouch import Agent, HeartbeatScheduler, HeartbeatSession

      agent = Agent(persist=False)
      session = HeartbeatSession(subject_did=agent.did, signer=agent.signer)
      sent = []

      async def submit(request):
          sent.append(request.to_dict())  # send it to your validator here

      async def main():
          scheduler = HeartbeatScheduler(session, interval_seconds=0.05, submit_callback=submit)
          scheduler.start()
          await asyncio.sleep(0.2)
          await scheduler.stop()

      asyncio.run(main())
      print(len(sent) >= 1)  # True
      ```
    """

    session: HeartbeatSession
    interval_seconds: float
    submit_callback: Callable[[HeartbeatRequest], Awaitable[Any]]
    on_failure: Optional[Callable[[Exception], Awaitable[None]]] = None
    clock: Optional[Callable[[], datetime]] = field(default=None, repr=False)
    learn_audience: bool = True
    voucher_key_resolver: Optional[Callable[[str], Any]] = field(default=None, repr=False)
    quorum_threshold: Optional[int] = None
    max_missed_intervals: int = 2
    restart_on_broken_chain: bool = False
    _task: Optional[asyncio.Task] = field(default=None, init=False, repr=False)
    _stop_event: Optional[asyncio.Event] = field(default=None, init=False, repr=False)
    _latest_vouchers: List[Dict[str, Any]] = field(default_factory=list, init=False, repr=False)
    _retry_next: bool = field(default=False, init=False, repr=False)
    _learned_audience: Optional[str] = field(default=None, init=False, repr=False)
    # Per quorum member (by its place in the answer list), for the session in
    # `_members_session`: refusals in a row, and whether the last answer it
    # gave was canary_chain_broken or stale_interval_index (a beat with no
    # answer from it keeps what it said before).
    _members_session: Optional[str] = field(default=None, init=False, repr=False)
    _refusals_in_row: List[int] = field(default_factory=list, init=False, repr=False)
    _flagged_last_beat: List[bool] = field(default_factory=list, init=False, repr=False)

    def __post_init__(self) -> None:
        threshold = self.quorum_threshold
        if threshold is not None and (
            not isinstance(threshold, int)
            or isinstance(threshold, bool)
            or not 1 <= threshold <= MAX_AUDIENCE
        ):
            raise HeartbeatError(
                f"quorum_threshold must be a whole number from 1 to {MAX_AUDIENCE}"
            )
        missed = self.max_missed_intervals
        if not isinstance(missed, int) or isinstance(missed, bool) or missed < 0:
            raise HeartbeatError("max_missed_intervals must be a whole number, 0 or more")

    @property
    def latest_voucher(self) -> Optional[Dict[str, Any]]:
        """The SessionVoucher from the latest accepted heartbeat, or None (for
        a quorum, the first copy)."""
        return self._latest_vouchers[0] if self._latest_vouchers else None

    @property
    def latest_vouchers(self) -> List[Dict[str, Any]]:
        """Every voucher copy from the latest accepted heartbeat (one per
        validator that answered with one)."""
        return list(self._latest_vouchers)

    def start(self) -> None:
        """Begin firing heartbeats on the current event loop."""
        if self._task is not None and not self._task.done():
            raise HeartbeatError("scheduler is already running")
        if self.interval_seconds <= 0:
            raise HeartbeatError(f"interval_seconds must be positive, got {self.interval_seconds}")
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        """Stop the scheduler. Awaits the in-flight callback to settle."""
        if self._stop_event is not None:
            self._stop_event.set()
        if self._task is not None:
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
            self._stop_event = None

    async def beat_once(self) -> Optional[Dict[str, Any]]:
        """Send one heartbeat now (or resend the last one after a failure).

        Returns the voucher it got, if any (for a quorum, the first copy;
        `latest_vouchers` has them all). Raises whatever the callback raised,
        or HeartbeatError when the validator refused it; either way the next
        call resends the same heartbeat. A broken canary chain raises
        HeartbeatChainBroken when the validator shows a heartbeat signed with
        this agent's key that this session never signed (also when the
        callback raised an HTTP error that carries that answer), and a plain
        HeartbeatError when it cannot be checked. `audience_mismatch` from a
        learned audience drops that audience, and the next call resends the
        same heartbeat without it. A lapse starts a new session: the next
        call opens it. For a quorum, see the class notes: too few
        acceptances raise HeartbeatQuorumNotMet.

        Raises HeartbeatError in a forked copy of the session's process,
        before anything is sent.
        """
        self.session._check_process()  # noqa: SLF001
        now = self.clock() if self.clock is not None else None
        await self._resend_unconfirmed_opening(now)
        if self._retry_next and self.session.pending_request is not None:
            req = self.session.retry_request(now=now)
        else:
            req = self.session.build_request(now=now)
        self._retry_next = True
        try:
            result = await self.submit_callback(req)
        except Exception as exc:
            body = _error_body(exc)
            if body is not None:
                # The validator's refusal, carried by an HTTP error.
                reasons = _refusal_reasons(body)
                self._after_refusal(reasons)
                lineage_error = self._lineage_error(
                    req, reasons, body.get("equivocation"), [], body.get("lineage_head")
                )
                if lineage_error is not None:
                    raise lineage_error from exc
                if CHAIN_BROKEN_REASON in reasons:
                    raise self._chain_broken_error(req, reasons, _evidence_of(body)) from exc
                # The callback's own error goes on unchanged, so what it
                # cannot say is logged.
                note = self._after_lapse(req, reasons)
                if note or _advice(reasons):
                    _log().warning(
                        "the validator refused the heartbeat: %s%s%s",
                        ", ".join(reasons),
                        note,
                        _advice(reasons),
                    )
            raise
        if isinstance(result, (list, tuple)):
            return self._read_quorum_answers(req, [_answer_from(r) for r in result])
        accepted, voucher, reasons = _voucher_from(result)
        if not accepted:
            self._after_refusal(reasons)
            equivocation = result.get("equivocation") if isinstance(result, dict) else None
            head = result.get("lineage_head") if isinstance(result, dict) else None
            lineage_error = self._lineage_error(req, reasons, equivocation, [], head)
            if lineage_error is not None:
                raise lineage_error
            if CHAIN_BROKEN_REASON in reasons:
                raise self._chain_broken_error(req, reasons, _evidence_of(result))
            note = self._after_lapse(req, reasons)
            raise HeartbeatError(
                "the validator refused the heartbeat: "
                + ", ".join(reasons)
                + note
                + _advice(reasons)
            )
        self._retry_next = False
        self._accepted(req)
        if voucher is not None:
            self._latest_vouchers = [voucher]
            if self.learn_audience and self.session.audience is None:
                learned = _verified_issuer(
                    voucher, self.session.subject_did, self.voucher_key_resolver, now
                )
                if learned is not None and self.session.adopt_audience(learned):
                    self._learned_audience = learned
        return voucher

    async def _resend_unconfirmed_opening(self, now: Optional[datetime]) -> None:
        """At start, send again the opening the lineage store holds
        unconfirmed (its session may never have reached a validator), before
        the session's own first heartbeat. Best effort: a failure is logged."""
        opening = self.session.take_opening_resend(now=now)
        if opening is None:
            return
        try:
            result = await self.submit_callback(opening)
        except Exception as exc:  # noqa: BLE001 - the next opening carries it as lineage
            _log().warning("resending the unconfirmed opening failed: %s", type(exc).__name__)
            return
        answers = result if isinstance(result, (list, tuple)) else [result]
        if any(_answer_from(a).accepted for a in answers):
            self.session.confirm_opening(opening.session_id)

    def _accepted(self, req: HeartbeatRequest) -> None:
        """A validator accepted `req`: its session's opening is confirmed,
        and no more lineage needs to ride along."""
        self.session.confirm_opening(req.session_id)
        self.session.attach_lineage = False

    def _lineage_error(
        self,
        req: HeartbeatRequest,
        reasons: List[str],
        equivocation: Any,
        members: List[int],
        head: Any = None,
    ) -> Optional[HeartbeatError]:
        """The error for a session-lineage answer, or None. A superseded
        session is reported and followed by a new session that names it.

        With a chain head shown (`lineage_head`, on predecessor_mismatch or
        lineage_required): a head opening signed with this agent's key that
        it never signed raises HeartbeatKeyCopySuspected; when this session
        named no predecessor (the agent does not know its history), the next
        session follows the head; otherwise the openings ride along."""
        from vouch.heartbeat.lineage import LINEAGE_REASONS, foreign_head_opening, freeze_verdict

        if REASON_AGENT_FROZEN in reasons:
            signer = self.session.signer
            key = _signer_public_key(signer) if signer is not None else None
            verdict = (
                freeze_verdict(
                    equivocation, self.session.subject_did, key, self.session.opening_digests
                )
                if key is not None
                else "unproven"
            )
            meaning = {
                "key_copy_proven": "a second holder of this agent's key opened a session "
                "(proven): rotate the key",
                "key_copy_or_lineage_lost": "a key copy, or this agent lost its lineage: "
                "the proof holds, and this agent keeps no record of the openings it signed",
                "lineage_bug": "both openings in the proof are this agent's own: it lost "
                "track of its own sessions",
                "unproven": "the answer shows no proof that holds under this agent's key",
            }[verdict]
            return HeartbeatAgentFrozen(
                f"a validator froze this agent (agent_frozen): {meaning}",
                verdict=verdict,
                proof=equivocation if isinstance(equivocation, dict) else None,
                members=members,
            )
        if REASON_SESSION_SUPERSEDED in reasons:
            superseded = req.session_id
            self._restart()
            return HeartbeatSessionSuperseded(
                "a newer session of this agent superseded this one (session_superseded): "
                "another holder of the key may be running; a new session that follows "
                "this one starts at the next heartbeat",
                session_id=superseded,
                members=members,
            )
        found = [r for r in reasons if r in LINEAGE_REASONS]
        if found and isinstance(head, dict):
            signer = self.session.signer
            key = _signer_public_key(signer) if signer is not None else None
            if key is not None and foreign_head_opening(
                head, self.session.subject_did, key, self.session.opening_digests
            ):
                return HeartbeatKeyCopySuspected(
                    "the validator's chain head for this agent is an opening signed with "
                    "this agent's key that this agent never signed: another holder of the "
                    "key reached that validator first (key_copy_suspected): rotate the key "
                    "and ask its operator for a reset that names the new key",
                    opening=head.get("opening") if isinstance(head.get("opening"), dict) else None,
                    members=members,
                )
            followed = head.get("session")
            if (
                req.predecessor is None
                and req.interval_index == 0
                and isinstance(followed, str)
                and followed != req.session_id
                and predecessor_problem({"session": followed}) is None
            ):
                # This agent does not know its own history (no lineage file):
                # its next session follows the validator's chain head.
                self.session.start_new_session(follow=followed)
                self._retry_next = False
                self._members_session = None
                return HeartbeatError(
                    "the validator keeps a chain head for this agent and this session named "
                    "no predecessor (" + ", ".join(found) + "): a new session that follows "
                    "the head starts at the next heartbeat"
                )
        if found:
            # The validator could not place this session in its chain: send
            # the openings along from now on, so it can catch up.
            self.session.attach_lineage = True
            return HeartbeatError(
                "the validator could not place this session in the agent's session chain: "
                + ", ".join(found)
            )
        return None

    def _after_refusal(self, reasons: List[str]) -> None:
        """A single validator refused the heartbeat just sent."""
        if "audience_mismatch" in reasons and self._learned_audience is not None:
            # The audience was learned from an earlier answer and this
            # validator is not it: forget it, and sign the same heartbeat
            # again without it (same interval, same canary values), so the
            # resend at the next tick keeps the chain whole.
            self.session.drop_audience(self._learned_audience, include_pending=True)
            self._learned_audience = None

    def _after_lapse(self, req: HeartbeatRequest, reasons: List[str]) -> str:
        """A single validator refused `req` and the answer is no lineage or
        broken-chain answer: when it says the session lapsed, start a new
        session that follows it, and say so as the end of a sentence (else
        ""). A lapse also counts for a resent first heartbeat: its first send
        was taken and the answer lost, and the session went quiet since."""
        if req.session_id != self.session.session_id:
            return ""
        if not any(_is_lapse_reason(r) for r in reasons):
            return ""
        return self._restart()

    def _proves_second_key(self, req: HeartbeatRequest, evidence: List[Any]) -> bool:
        """True when `evidence` holds a heartbeat of this session that
        verifies under the agent's own key and that this session never
        signed: only another holder of the key can have made it. Reads at
        most MAX_EVIDENCE_ITEMS small items."""
        signer = self.session.signer
        key = _signer_public_key(signer) if signer is not None else None
        if key is None:
            return False
        for item in evidence[:MAX_EVIDENCE_ITEMS]:
            # Rough size first, so a large answer is never parsed or hashed.
            if not isinstance(item, dict) or not _fits(item, 2 * MAX_EVIDENCE_BYTES):
                continue
            try:
                heartbeat = HeartbeatRequest.from_dict(item)
            except (HeartbeatError, ValueError, TypeError, RecursionError):
                continue
            if heartbeat.subject_did != req.subject_did or heartbeat.session_id != req.session_id:
                continue
            proof = item.get("proof")
            method = proof.get("verificationMethod") if isinstance(proof, dict) else None
            if (
                not isinstance(method, str)
                or method.split("#", 1)[0] != req.subject_did
                or proof.get("proofPurpose") != "assertionMethod"
            ):
                continue
            try:
                if not data_integrity.verify_proof(item, key):
                    continue
            except Exception:  # noqa: BLE001 - a malformed proof proves nothing
                continue
            if not self.session._may_have_signed(heartbeat):  # noqa: SLF001
                return True
        return False

    def _chain_broken_error(
        self, req: HeartbeatRequest, reasons: List[str], evidence: List[Any]
    ) -> HeartbeatError:
        """The error for a single validator's broken-chain answer."""
        listed = ", ".join(reasons)
        if self._proves_second_key(req, evidence):
            return HeartbeatChainBroken(
                "the validator holds this session's canary chain broken and shows a heartbeat "
                "signed with this agent's key that this agent never signed: a second copy of "
                "the key is sending heartbeats in this session: " + listed,
                session_id=req.session_id,
            )
        return HeartbeatError(
            "the validator answered that this session's canary chain is broken, but the claim "
            "could not be checked: it shows no heartbeat signed with this agent's key that "
            "this agent never signed: " + listed
        )

    def _track_members(self, session_id: str, count: int) -> None:
        """Start counting member answers afresh for a new session or a new
        number of members."""
        if self._members_session != session_id or len(self._refusals_in_row) != count:
            self._members_session = session_id
            self._refusals_in_row = [0] * count
            self._flagged_last_beat = [False] * count

    def _restart(self) -> str:
        self.session.start_new_session()
        self._retry_next = False
        self._members_session = None
        return "; a new session starts at the next heartbeat"

    def _read_quorum_answers(
        self, req: HeartbeatRequest, answers: List[_Answer]
    ) -> Optional[Dict[str, Any]]:
        """Read one answer per validator: move on when any accepted, report a
        broken chain, start a new session after a lapse, else resend next
        time. Raise when fewer than the threshold accepted."""
        count = len(answers)
        self._track_members(req.session_id, count)
        vouchers = [a.voucher for a in answers if a.accepted and a.voucher is not None]
        if vouchers:
            self._latest_vouchers = vouchers
        accepting = sum(1 for a in answers if a.accepted)
        if accepting:
            self._retry_next = False
            self.session.confirm_opening(req.session_id)
            if all(a.accepted for a in answers):
                self.session.attach_lineage = False
        threshold = self.quorum_threshold if self.quorum_threshold is not None else count // 2 + 1

        from vouch.heartbeat.lineage import LINEAGE_REASONS

        frozen = [i for i, a in enumerate(answers) if REASON_AGENT_FROZEN in a.reasons]
        if frozen:
            error = self._lineage_error(
                req, [REASON_AGENT_FROZEN], answers[frozen[0]].equivocation, frozen
            )
            assert error is not None
            raise error
        superseded = [i for i, a in enumerate(answers) if REASON_SESSION_SUPERSEDED in a.reasons]
        if superseded:
            error = self._lineage_error(req, [REASON_SESSION_SUPERSEDED], None, superseded)
            assert error is not None
            raise error
        unplaced = [
            i for i, a in enumerate(answers) if any(r in LINEAGE_REASONS for r in a.reasons)
        ]
        if unplaced:
            self.session.attach_lineage = True
            heads = [
                (i, answers[i].lineage_head)
                for i in unplaced
                if isinstance(answers[i].lineage_head, dict)
            ]
            sessions = {head.get("session") for _, head in heads}
            for i, head in heads:
                found = [r for r in answers[i].reasons if r in LINEAGE_REASONS]
                if len(sessions) != 1 or accepting:
                    # Members disagree on the head, or one accepted: never
                    # follow a head, only check it.
                    head = {"opening": head.get("opening")}
                error = self._lineage_error(req, found, None, [i], head)
                if isinstance(error, HeartbeatKeyCopySuspected) or (
                    error is not None and self.session.session_id != req.session_id
                ):
                    raise error

        broken = [i for i, a in enumerate(answers) if CHAIN_BROKEN_REASON in a.reasons]
        stale = [
            i
            for i, a in enumerate(answers)
            if i not in broken and any(r.startswith(STALE_REASON_PREFIX) for r in a.reasons)
        ]
        proven = [i for i in broken if self._proves_second_key(req, answers[i].evidence)]
        lapsed = [i for i, a in enumerate(answers) if any(_is_lapse_reason(r) for r in a.reasons)]
        flagged = set(broken) | set(stale)
        for i, answer in enumerate(answers):
            if answer.accepted:
                self._refusals_in_row[i] = 0
            elif answer.refused and i not in flagged and i not in unplaced:
                # A lineage answer is fixed by sending the openings along,
                # never by a new session.
                self._refusals_in_row[i] += 1
        repeated = [i for i in sorted(flagged) if self._flagged_last_beat[i]]
        for i, answer in enumerate(answers):
            # A member that gave no answer this time keeps what it said last.
            if answer.accepted or answer.refused:
                self._flagged_last_beat[i] = i in flagged
        repeated_broken = [i for i in repeated if i in broken]
        repeated_stale = [i for i in repeated if i in stale]
        stuck = [i for i in range(count) if self._refusals_in_row[i] > self.max_missed_intervals]

        note = ""
        if self.restart_on_broken_chain and (broken or repeated_stale):
            note = self._restart()
        elif proven:
            raise HeartbeatChainBroken(
                f"{_members_text(proven, count)} {_agree(proven, 'holds', 'hold')} this "
                "session's canary chain broken (canary_chain_broken) and showed a heartbeat "
                "signed with this agent's key that this agent never signed: a second copy of "
                "the key is sending heartbeats in it",
                session_id=req.session_id,
                members=proven,
            )
        elif broken and (repeated_broken or accepting < threshold):
            members = repeated_broken or broken
            raise HeartbeatError(
                f"{_members_text(members, count)} {_agree(members, 'answers', 'answer')} that "
                "this session's canary chain is broken (canary_chain_broken), but the claim "
                "could not be checked: no answer shows a heartbeat signed with this agent's key "
                "that this agent never signed"
            )
        elif repeated_stale:
            raise HeartbeatError(
                f"{_members_text(repeated_stale, count)} answered stale_interval_index on two "
                "heartbeats in a row, so "
                f"{_agree(repeated_stale, 'it holds', 'they hold')} a later heartbeat of this "
                "session than the one sent: another copy of the agent's key may be ahead of "
                "this one (or this copy was restored from an older snapshot); the claim could "
                "not be checked"
            )
        elif broken:
            # One canary_chain_broken answer that proves nothing waits a
            # heartbeat: a validator that holds the chain broken answers so
            # again. Nothing restarts meanwhile, so the answer cannot be
            # cleared by a new session.
            pass
        elif lapsed or stuck:
            # A member keeps this session refused. Every member starts the
            # new session together at the next heartbeat.
            note = self._restart()

        if accepting < threshold:
            reasons = [r for a in answers for r in a.reasons]
            errors = [
                f"{type(a.error).__name__}: {a.error}"[:200]
                for a in answers
                if a.error is not None and not a.refused
            ]
            details = ", ".join((reasons + errors)[:8])
            if accepting == 0:
                message = "no validator accepted the heartbeat: " + details
            else:
                message = (
                    f"only {accepting} of {count} validators accepted the heartbeat "
                    f"(quorum_threshold {threshold}): " + details
                )
            raise HeartbeatQuorumNotMet(message + note + _advice(reasons))
        return vouchers[0] if vouchers else None

    async def _run(self) -> None:
        assert self._stop_event is not None
        try:
            while not self._stop_event.is_set():
                try:
                    await self.beat_once()
                except Exception as exc:  # pylint: disable=broad-except
                    await self._handle_failure(exc)
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=self.interval_seconds)
                except asyncio.TimeoutError:
                    continue
        except asyncio.CancelledError:
            pass

    async def _handle_failure(self, exc: Exception) -> None:
        if self.on_failure is not None:
            await self.on_failure(exc)
        else:
            import logging

            logging.getLogger("vouch.heartbeat").warning(
                "heartbeat submission failed: %s: %s", type(exc).__name__, exc
            )


__all__ = [
    "HeartbeatScheduler",
]
