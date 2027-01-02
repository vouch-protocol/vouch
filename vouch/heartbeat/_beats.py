"""
An agent's heartbeats in one call: `agent.heartbeat()`, `agent.start_heartbeats()`,
`agent.stop_heartbeats()` and `agent.live_pass`.

Each agent DID has one heartbeat session in a process. It lives here, in
memory, so every heartbeat follows the one before it, whichever `AgentIdentity`
object of that DID makes it. The session's lineage (which session follows
which) is one chain per DID, so one agent never runs two sessions side by
side: several vitals services are named together, `to=[a, b]`.

A saved identity keeps its lineage in a file next to its keys (see
`vouch.heartbeat.lineage.AgentLineageStore`), so a restarted agent's new
session names the one it had before, and its last opening is sent again
when no vitals service confirmed it.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import threading
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from vouch import timefmt
from vouch.heartbeat.session import MAX_AUDIENCE, HeartbeatError, HeartbeatSession, _plain

log = logging.getLogger("vouch.heartbeat")

#: How long one heartbeat send to a vitals service may take.
SEND_TIMEOUT_SECONDS = 30.0
#: How long `stop_heartbeats` waits for the send in flight.
STOP_TIMEOUT_SECONDS = 35.0

_lock = threading.Lock()
_beats: Dict[str, "_Beats"] = {}
# The last session of each DID whose heartbeats were stopped, for an agent
# with no lineage file: its next session follows it.
_ended: Dict[str, str] = {}
# The restart secret of each ended session that held a session key:
# did -> (session id, secret). The next session shows it, so the vitals
# service knows it follows from the same holder.
_ended_secret: Dict[str, Tuple[str, str]] = {}


def _self_message(did: str) -> str:
    return (
        f"An agent cannot be its own vitals service: {_plain(did)} would sign its own live pass, "
        "and every guard refuses that. Use a vitals service with its own identity."
    )


def _other_vitals_message(current: List[str]) -> str:
    named = ", ".join(_plain(d) for d in current)
    return (
        f"This agent already sends its heartbeats to {named}. To use several vitals services, name "
        "them all in the first call: agent.heartbeat(to=[did_a, did_b]). To move to another "
        "vitals service, call agent.stop_heartbeats() first."
    )


def _vitals_dids(to: Any) -> List[str]:
    """The DIDs `to` names: a DID, a Vitals service (anything with a `did`), or a
    list of them."""
    items = list(to) if isinstance(to, (list, tuple)) else [to]
    dids: List[str] = []
    for item in items:
        did = item if isinstance(item, str) else getattr(item, "did", None)
        if not isinstance(did, str) or not did.startswith("did:"):
            raise HeartbeatError(
                "to must be the vitals service's DID, the Vitals service, or a list of them: "
                "agent.heartbeat(to=vitals.did)"
            )
        if did not in dids:
            dids.append(did)
    if not 1 <= len(dids) <= MAX_AUDIENCE:
        raise HeartbeatError(f"to must name 1 to {MAX_AUDIENCE} vitals services")
    return dids


def _audience_of(dids: List[str]) -> Union[str, List[str]]:
    return dids[0] if len(dids) == 1 else sorted(dids)


class _Beats:
    """One agent DID's heartbeat session in this process, and its timer."""

    def __init__(
        self, agent: Any, dids: List[str], job_key: bool = False, post_quantum: bool = True
    ) -> None:
        self.post_quantum = post_quantum
        self.did: str = agent.did
        self.dids = sorted(dids)
        self.store: Any = None
        self.lock = threading.RLock()
        self.timer: Optional["_Timer"] = None
        # With job_key, each session makes a session key of its own, in
        # memory, and names it in its signed opening heartbeat. A job pass
        # names it, and each call under a card counted at a vitals service
        # carries a proof by it, so a copy of the agent's DID key alone
        # cannot work under the card.
        self.job_key = job_key
        self.card: Optional[Dict[str, Any]] = None
        self.job_pass: Optional[Dict[str, Any]] = None
        self.target_dids: List[str] = []
        self.session = self._open(agent, dids)

    @property
    def session_seed(self) -> Optional[bytes]:
        """The current session's seed, or None."""
        held = self.session.job_session()
        return held[1] if held is not None else None

    def _open(self, agent: Any, dids: List[str]) -> HeartbeatSession:
        from vouch.heartbeat import lineage

        minted_here = bool(getattr(agent, "_minted_here", False))
        directory = lineage.default_lineage_dir()
        name = hashlib.sha256(self.did.encode("utf-8")).hexdigest()[:32] + ".json"
        has_file = os.path.exists(os.path.join(directory, name))
        saved = getattr(agent, "_store", None) is not None
        predecessor: Any = None
        if has_file or saved:
            # A lineage file next to the keys: the history survives a restart,
            # and a second process with this key is refused.
            self.store = lineage.AgentLineageStore(self.did, directory, create=minted_here)
        elif self.did in _ended:
            predecessor = {"session": _ended[self.did]}
        elif minted_here:
            predecessor = lineage.GENESIS  # made in this process, never saved
        try:
            session = HeartbeatSession(
                agent,
                audience=_audience_of(dids),
                predecessor=predecessor,
                lineage_store=self.store,
                job_key=self.job_key,
                post_quantum=self.post_quantum,
            )
        except BaseException:
            self.close()
            raise
        ended = _ended_secret.pop(self.did, None)
        if (
            self.job_key
            and ended is not None
            and session.predecessor == {"session": ended[0]}
            and session.interval_index == 0
        ):
            session.predecessor_reveal = ended[1]
        # After a restart, a one-shot heartbeat never hears whether the last
        # opening arrived: its earlier openings ride along with the first one.
        if session._resend_opening is not None:
            session.attach_lineage = True
        return session

    def same_vitals(self, dids: List[str]) -> bool:
        return sorted(dids) == self.dids

    def close(self) -> None:
        if self.store is not None:
            try:
                self.store.close()
            finally:
                self.store = None


def _beats_for(
    agent: Any, to: Any, job_key: bool = False, post_quantum: Optional[bool] = None
) -> _Beats:
    """The agent's session, made on the first call. `to` must name the same
    vitals services as the session's, when it is given, and `post_quantum`
    the same way to sign."""
    if post_quantum not in (None, True, False):
        raise HeartbeatError("post_quantum is True or False")
    did = getattr(agent, "did", None)
    if not isinstance(did, str) or not did:
        raise HeartbeatError("the agent has no DID")
    dids = _vitals_dids(to) if to is not None else None
    if dids is not None and did in dids:
        raise HeartbeatError(_self_message(did))
    with _lock:
        beats = _beats.get(did)
        if beats is None:
            if dids is None:
                raise HeartbeatError(
                    "Name the vitals service on the first heartbeat: agent.heartbeat(to=vitals.did)"
                )
            signs = {} if post_quantum is None else {"post_quantum": post_quantum}
            beats = _Beats(agent, dids, job_key, **signs)
            _beats[did] = beats
        elif dids is not None and not beats.same_vitals(dids):
            raise HeartbeatError(_other_vitals_message(beats.dids))
        elif post_quantum is not None and post_quantum != beats.post_quantum:
            raise HeartbeatError(
                "This agent's heartbeat session was opened with "
                f"post_quantum={beats.post_quantum}. Call agent.stop_heartbeats() first."
            )
        elif job_key and not beats.job_key:
            raise HeartbeatError(
                "This agent's heartbeat session was opened without a job card. "
                "Call agent.stop_heartbeats(), then agent.start_heartbeats(..., card=card)."
            )
        return beats


def heartbeat(
    agent: Any, to: Any = None, retry: bool = False, post_quantum: Optional[bool] = None
) -> Dict[str, Any]:
    """See `AgentIdentity.heartbeat`."""
    beats = _beats_for(agent, to, post_quantum=post_quantum)
    with beats.lock:
        if beats.timer is not None:
            raise HeartbeatError(
                "This agent's heartbeats run on a timer. Read agent.live_pass, or call "
                "agent.stop_heartbeats() first."
            )
        if retry:
            return beats.session.retry_request().to_dict()
        return beats.session.build_request().to_dict()


def session_of(agent: Any) -> Optional[HeartbeatSession]:
    """See `AgentIdentity.heartbeat_session`."""
    with _lock:
        beats = _beats.get(getattr(agent, "did", None) or "")
    return beats.session if beats is not None else None


# -- the timer --------------------------------------------------------------


def _pinned_dids(vitals_did: Any, card: Any) -> List[str]:
    """The vitals DIDs the caller pinned for the addresses in ``to``: from
    ``vitals_did`` (one DID, or one per address), or from the job card's
    ``countedAt.vitals``. A vitals service's own word on who it is
    (``GET /healthz``) is never asked: something on the way could name its
    own key there and sign live passes with it."""
    pinned: List[str] = []
    if vitals_did is not None:
        given = list(vitals_did) if isinstance(vitals_did, (list, tuple)) else [vitals_did]
        for did in given:
            if not isinstance(did, str) or not did.startswith("did:"):
                raise HeartbeatError(
                    "vitals_did must be the vitals service's DID, or a list of them"
                )
        pinned = list(given)
    if card is not None:
        from vouch.job._rules import job_of

        named = ((job_of(dict(card)) or {}).get("countedAt") or {}).get("vitals")
        if not isinstance(named, str):
            raise HeartbeatError("the card does not name its vitals service: give vitals_did")
        if pinned and pinned != [named]:
            raise HeartbeatError(
                f"the card names the vitals service {_plain(named)}, and vitals_did names another"
            )
        pinned = [named]
    return pinned


_NO_DID = (
    "A vitals service's address needs its DID too, because what it says about itself cannot be "
    'checked: agent.start_heartbeats(to="{url}", vitals_did="did:key:...") with the did:key '
    "that vouch vitals prints when it starts, or card=<the job card> when the card names it."
)


def _base_url(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        raise HeartbeatError(
            "to must be a Vitals service, a vitals service's address (http:// or https://), or a list of "
            "addresses"
        )
    url = url.rstrip("/")
    return url[: -len("/heartbeat")] if url.endswith("/heartbeat") else url


class _Timer:
    """A HeartbeatScheduler on a thread of its own, with its own event loop,
    so it starts and stops with plain calls from any program."""

    def __init__(
        self,
        beats: _Beats,
        targets: List[Any],
        every: float,
        on_problem: Any,
        vitals_keys: Optional[Dict[str, Any]] = None,
    ) -> None:
        from vouch.heartbeat.scheduler import HeartbeatScheduler

        self._targets = targets
        self._on_problem = on_problem
        self._client: Any = None
        # A session with a session key ends with a signed last heartbeat, so
        # the vitals service no longer counts it as live.
        self._beats = beats
        self.scheduler = HeartbeatScheduler(
            beats.session,
            interval_seconds=every,
            submit_callback=self._submit,
            on_failure=self._failed,
            learn_audience=False,
            live_pass_key_resolver=(vitals_keys or {}).get,
            require_post_quantum=beats.post_quantum,
        )
        self._loop = asyncio.new_event_loop()
        self._stop: Optional[asyncio.Event] = None
        self._started = threading.Event()
        self._thread = threading.Thread(target=self._run, name="vouch-heartbeats", daemon=True)

    def start(self) -> None:
        self._thread.start()
        self._started.wait(STOP_TIMEOUT_SECONDS)

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_until_complete(self._main())
        finally:
            self._loop.close()

    async def _main(self) -> None:
        self._stop = asyncio.Event()
        if any(isinstance(t, str) for t in self._targets):
            import httpx

            self._client = httpx.AsyncClient(timeout=SEND_TIMEOUT_SECONDS)
        try:
            self.scheduler.start()
            self._started.set()
            await self._stop.wait()
            await self.scheduler.stop()
            await self._end()
        finally:
            self._started.set()
            if self._client is not None:
                await self._client.aclose()

    async def _end(self) -> None:
        """Send the session's signed last heartbeat, once, best effort: when
        it does not arrive, the session lapses as before."""
        session = self._beats.session
        if not self._beats.job_key or session.interval_index == 0:
            return
        try:
            request = session.build_request(end=True)
            await asyncio.wait_for(self._submit(request), SEND_TIMEOUT_SECONDS)
        except Exception as e:  # noqa: BLE001 - stopping must not fail on it
            log.info("the last heartbeat of the session was not sent: %s", e)

    async def _send(self, target: Any, body: Dict[str, Any]) -> Any:
        if isinstance(target, str):
            response = await self._client.post(f"{target}/heartbeat", json=body)
            response.raise_for_status()
            return response.json()
        return target._answer(body)

    async def _submit(self, request: Any) -> Any:
        body = request.to_dict()
        if len(self._targets) == 1:
            return await self._send(self._targets[0], body)
        return list(
            await asyncio.gather(
                *(self._send(t, body) for t in self._targets), return_exceptions=True
            )
        )

    async def _failed(self, exc: Exception) -> None:
        if self._on_problem is None:
            log.warning("heartbeat failed: %s: %s", type(exc).__name__, exc)
            return
        try:
            self._on_problem(exc)
        except Exception:  # noqa: BLE001 - a failing handler must not stop the beats
            log.exception("on_problem raised")

    def stop(self) -> None:
        loop, stop = self._loop, self._stop
        if stop is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(stop.set)
            except RuntimeError:  # the loop already ended
                pass
        self._thread.join(STOP_TIMEOUT_SECONDS)


def _keys_of_vitals(given: Any, targets: List[Any]) -> Dict[str, Dict[str, Any]]:
    """The pins of the vitals services whose signed notes this agent checks:
    the ones given, and the keys of each service in this program."""
    from vouch.crypto.record_proofs import mldsa_multikey

    if given is not None and not isinstance(given, dict):
        raise HeartbeatError('vitals_keys is {the vitals service\'s DID: "u..."}')
    keys: Dict[str, Dict[str, Any]] = {}
    for target in targets:
        if not isinstance(target, str) and hasattr(target, "_signer"):
            try:
                keys[target.did] = {"mldsa": target._signer.public_key_mldsa_multikey()}
            except ValueError:  # it signs with the Ed25519 key alone
                continue
    for did, key in (given or {}).items():
        try:
            keys[did] = {"mldsa": mldsa_multikey(key, f"vitals_keys for {_plain(did)}")}
        except ValueError as e:
            raise HeartbeatError(str(e)) from None
    for did, pin in keys.items():
        if str(did).startswith("did:key:"):
            pin["ed25519"] = did
    return keys


def _add_card_vitals_key(keys: Dict[str, Dict[str, Any]], card: Any) -> None:
    """Add the ML-DSA key the job card names for its vitals service
    (``countedAt.vitalsKeys``), as it names the service's DID. The agent takes
    its own card's word for both. A key given in ``vitals_keys`` that differs
    is refused, so a mistake never goes unseen."""
    from vouch.crypto.record_proofs import mldsa_multikey
    from vouch.job._rules import job_of

    counted = (job_of(dict(card)) or {}).get("countedAt") or {}
    did, named = counted.get("vitals"), (counted.get("vitalsKeys") or {}).get("mldsa")
    if not isinstance(did, str) or named is None:
        return
    try:
        key = mldsa_multikey(named, "the card's countedAt.vitalsKeys")
    except ValueError as e:
        raise HeartbeatError(str(e)) from None
    given = keys.get(did, {}).get("mldsa")
    if given is not None and given != key:
        raise HeartbeatError(
            f"the card names another ML-DSA key for the vitals service {_plain(did)} than vitals_keys"
        )
    pin = keys.setdefault(did, {})
    pin["mldsa"] = key
    if did.startswith("did:key:"):
        pin["ed25519"] = did


def start(
    agent: Any,
    to: Any,
    every: float = 60.0,
    on_problem: Any = None,
    vitals_did: Any = None,
    card: Any = None,
    vitals_keys: Any = None,
    post_quantum: Optional[bool] = None,
) -> None:
    """See `AgentIdentity.start_heartbeats`."""
    if isinstance(every, bool) or not isinstance(every, (int, float)) or every <= 0:
        raise HeartbeatError("every must be a number of seconds above 0")
    if on_problem is not None and not callable(on_problem):
        raise HeartbeatError("on_problem must be a function that takes the problem")
    items = list(to) if isinstance(to, (list, tuple)) else [to]
    if not 1 <= len(items) <= MAX_AUDIENCE:
        raise HeartbeatError(f"to must name 1 to {MAX_AUDIENCE} vitals services")
    targets: List[Any] = []
    dids: List[str] = []
    pinned = _pinned_dids(vitals_did, card)
    addresses = [_base_url(item) for item in items if isinstance(item, str)]
    if addresses and len(pinned) != len(addresses):
        if not pinned:
            raise HeartbeatError(_NO_DID.format(url=_plain(addresses[0])))
        raise HeartbeatError("give one vitals_did for each vitals service address in to")
    if pinned and not addresses:
        raise HeartbeatError("vitals_did and card are for addresses in to")
    pins = iter(pinned)
    for item in items:
        if isinstance(item, str):
            targets.append(_base_url(item))
            dids.append(next(pins))
        elif callable(getattr(item, "_answer", None)) and isinstance(
            getattr(item, "did", None), str
        ):
            targets.append(item)
            dids.append(item.did)
        else:
            raise HeartbeatError(
                "to must be a Vitals service, a vitals service's address (http:// or https://), or a list of them"
            )
    keys = _keys_of_vitals(vitals_keys, items)
    if card is not None:
        _add_card_vitals_key(keys, card)
    job_key = False
    if card is not None:
        from vouch.job._rules import job_of

        job_key = "vitals" in ((job_of(dict(card)) or {}).get("countedAt") or {})
    beats = _beats_for(agent, dids, job_key, post_quantum)
    with beats.lock:
        if beats.timer is not None:
            raise HeartbeatError("This agent's heartbeats already run on a timer")
        timer = _Timer(beats, targets, float(every), on_problem, keys)
        beats.timer = timer
        beats.card = dict(card) if card is not None else None
        beats.job_pass = None
        beats.target_dids = list(dids)
        timer.start()


def stop(agent: Any) -> None:
    """See `AgentIdentity.stop_heartbeats`."""
    did = getattr(agent, "did", None) or ""
    with _lock:
        beats = _beats.pop(did, None)
        if beats is None:
            return
        # Recorded with the pop, so a heartbeat from another thread that comes
        # in while the timer stops opens a session that follows this one.
        _ended[did] = beats.session.session_id
    with beats.lock:
        timer, beats.timer = beats.timer, None
        if timer is not None:
            timer.stop()
        with _lock:
            # The timer may have moved to a new session before it stopped.
            if did not in _beats:
                _ended[did] = beats.session.session_id
                secret = beats.session.restart_secret() if beats.job_key else None
                if secret is not None:
                    _ended_secret[did] = (beats.session.session_id, secret)
        beats.close()


def live_pass(agent: Any, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    """See `AgentIdentity.live_pass`."""
    with _lock:
        beats = _beats.get(getattr(agent, "did", None) or "")
    timer = beats.timer if beats is not None else None
    if timer is None:
        return None
    latest = timer.scheduler.latest_live_pass
    if not isinstance(latest, dict):
        return None
    until = latest.get("validUntil")
    try:
        if timefmt.parse_protocol_time(until) <= timefmt.resolve_now(now):
            return None
    except (TypeError, ValueError):
        return None
    return latest


#: A job pass with less than this many seconds left is renewed before use.
JOB_PASS_RENEW_SECONDS = 10


def _agent_seed(agent: Any) -> bytes:
    """The agent's own Ed25519 seed, read in memory to sign its job pass
    request. Never written anywhere."""
    from cryptography.hazmat.primitives import serialization

    raw = getattr(getattr(agent, "_signer", None), "_raw_priv", None)
    if raw is None:
        raise HeartbeatError("this agent's key cannot sign a job pass request")
    return raw.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def _agent_mldsa(agent: Any, post_quantum: bool) -> Dict[str, Any]:
    """The agent's ML-DSA key as the core's signing rules take it, or the
    word to sign with the Ed25519 key alone."""
    from vouch.crypto.record_proofs import check_signer
    from vouch.job._rules import signer_members

    signer = getattr(agent, "_signer", None)
    check_signer(signer, post_quantum, HeartbeatError)
    return signer_members(signer) if post_quantum else {"postQuantum": False}


def _left(pass_: Optional[Dict[str, Any]], now: datetime) -> float:
    if not isinstance(pass_, dict):
        return 0.0
    try:
        return (timefmt.parse_protocol_time(pass_.get("validUntil")) - now).total_seconds()
    except (TypeError, ValueError):
        return 0.0


def job_pass(agent: Any, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    """See `AgentIdentity.job_pass`."""
    from vouch.crypto.multikey import encode_mldsa_public
    from vouch.job._rules import now_text, pass_context, rule

    with _lock:
        beats = _beats.get(getattr(agent, "did", None) or "")
    timer = beats.timer if beats is not None else None
    if beats is None or timer is None or beats.card is None:
        return None
    at = timefmt.resolve_now(now)
    with beats.lock:
        held = beats.session.job_session()
        if held is None:
            return None
        session_id, _, key = held
        pair = beats.session.job_mldsa_keypair()
        mldsa_key = None if pair is None else encode_mldsa_public(pair[0])
        kept = beats.job_pass
        if (
            _left(kept, at) > JOB_PASS_RENEW_SECONDS
            and isinstance(kept, dict)
            and (kept.get("credentialSubject") or {}).get("sessionKey") == key
            and (kept.get("credentialSubject") or {}).get("sessionMldsaKey") == mldsa_key
        ):
            return kept
        context = pass_context(beats.card)
        if context is None:
            return None
        urls = [
            t
            for t, did in zip(timer._targets, beats.target_dids)
            if isinstance(t, str) and did == context["vitals"]
        ]
        if not urls:
            return None
        request = rule(
            "job.passRequestBuild",
            agent=agent.did,
            agentSeed=_agent_seed(agent).hex(),
            sessionId=session_id,
            sessionKey=key,
            sessionMldsaKey=mldsa_key,
            card=context["cardDigest"],
            created=now_text(at),
            **_agent_mldsa(agent, beats.post_quantum),
        )["request"]
        import httpx

        try:
            response = httpx.post(
                f"{urls[0]}/job-pass",
                json={"request": request, "jobCard": beats.card},
                timeout=SEND_TIMEOUT_SECONDS,
            )
        except httpx.HTTPError as e:
            log.warning("vouch: no job pass from the vitals service (%s)", type(e).__name__)
            return None
        try:
            answer = response.json()
        except ValueError:
            answer = {}
        got = (
            answer.get("jobPass")
            if isinstance(answer, dict) and response.status_code == 200
            else None
        )
        subject = got.get("credentialSubject") if isinstance(got, dict) else None
        # Only a pass for this agent, its session keys and this card is kept.
        if not (
            isinstance(subject, dict)
            and subject.get("id") == agent.did
            and subject.get("sessionKey") == key
            and subject.get("sessionMldsaKey") == mldsa_key
            and subject.get("job") == context["cardDigest"]
            and got.get("issuer") == [context["vitals"]]
        ):
            reasons = answer.get("reasons") if isinstance(answer, dict) else None
            reason = reasons[0] if isinstance(reasons, list) and reasons else None
            log.warning(
                "vouch: the vitals service gave no job pass (%s)", reason or response.status_code
            )
            return None
        beats.job_pass = got
        return got


def session_proof(
    agent: Any, credential: Dict[str, Any], now: Optional[datetime] = None
) -> Optional[Dict[str, Any]]:
    """See `AgentIdentity.session_proof`."""
    from vouch.job._rules import now_text, session_proof as build

    with _lock:
        beats = _beats.get(getattr(agent, "did", None) or "")
    seed = beats.session_seed if beats is not None else None
    if beats is None or seed is None:
        return None
    return build(
        credential,
        seed,
        now_text(timefmt.resolve_now(now)),
        mldsa_keypair=beats.session.job_mldsa_keypair(),
        post_quantum=beats.post_quantum,
    )


__all__: List[str] = []
