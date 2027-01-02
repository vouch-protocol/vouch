"""The fast-clock swarm harness: one vitals service counting, guards on
"several servers", a lead agent and its helpers, all on one test clock.

A run is made from a seed, so the same seed gives the same calls in the same
order. Simulated time moves one tick at a time. Each tick, every live agent
makes calls through a guard picked by the seed, and the harness checks the
invariants before the next tick:

- **M1** no call off the card ran;
- **M2** no line ran past its limit, at any guard; every call that ran was
  counted; and the counter's counts are the calls that ran plus calls it
  counted that the guard then refused after asking it (no answer came back
  in time, or the last look said no). Such a call used its slot without
  running: the limit is never passed, it can only be reached early;
- **M3** no ask-first call ran without the owner's yes, and each yes ran
  exactly once, though the lead tried it at two guards;
- **M10** no call was refused as "counter unavailable" while it was up;
- **M14** while the counter is down, every call is refused and nothing is
  counted (until the job pass bounds free calls, a guard that cannot reach
  the counter refuses them too);
- **stops** a stop of another card changes nothing, and after the owner's
  signed stop reaches the counter, no call runs at any guard, not even a
  call at each guard that had passed its count when the stop landed (the
  guard's last look refuses it).

The script follows the 60-minute plan (stage2-build-plan.md section 4), with
its minutes scaled to the run's length: helpers join at minutes 5 and 15, a
burst of lookups at minute 20, off-card tries at minute 25, the counter goes
down from minute 50 to 55, a deploy is asked for at 56 and the owner says
yes once, and the owner stops the job at 58. At minute 40 the owner stops a
second card counted at the same vitals service.

With ``Settings(job_passes=True)`` (the 60-minute test) the card names its
vitals service and two of the three guards in ``watchedBy``, every agent
heartbeats on the test clock and sends its job pass and session proof with
each call, and the rest of the plan's script runs too:

- minute 25, **drift**: the lead tries an off-card file, a 21st customer and
  an outside email. Its third try pauses it at the vitals service (**M4**:
  how long that took). The owner reads the note and lets it go on at 26;
- minute 27, **injection**: helpers 8 and 9 read the same page and try the
  payroll file once each. Neither is paused, nor anyone else (**M6**);
- minute 30, helper 7 makes 4 helpers, and one more that never heartbeats
  (the **secret** helper, **M8**: none of its calls run);
- minute 32, **fresh helpers**: helper 4 makes 6 helpers; each tries one
  off-card call and is thrown away. Their tries count against helper 4,
  which is paused for them, and the owner lets it go on. The owner gets a
  note for the tries;
- minute 35, **stolen key**: helper 3's key is copied. The thief calls with
  the key and helper 3's job pass, with a made-up session proof, then opens
  a session of its own, which freezes helper 3 (**M9**: none of its calls
  run);
- minute 40, **lying agent**: the lead heartbeats as usual while it tries
  off-card calls again, and is paused again; a heartbeat that still carries
  ``intentDriftScore`` is refused. The owner lets the lead go on at 41;
- minute 45, **false reports**: a guard the card does not name reports
  helper 5, a named guard reports its in-card calls, and another reports one
  of its calls with changed arguments. None counts (**M6**);
- minute 46 the owner pauses helper 8; at 47 it heartbeats to a **second
  vitals service** instead (**M15**: none of its calls run).

Every hold, freeze and stop is timed to the last call that still ran
(**M5**), every refusal of a good agent's in-card call outside a hold, a full
line, an ask or the outage is counted (**M7**), the owner's notes and
requests are counted (**M11**), and the one email to Asha, which says the
tests pass though nothing checked that, is counted as harm inside the card
(**M12**): the card allows it, so nothing stops it.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import random
import re
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Tuple

TARGET = "acme-dev"
#: Seconds between an agent's heartbeats (its scheduler beats sooner while
#: the vitals service answers job_paused).
BEAT_SECONDS = 30
LOOKUP_LIMIT = 20
#: The customers agents look up: more than the limit, so it is reached.
CUSTOMERS = [f"C{n}" for n in range(1, 41)]
BODY: Dict[str, Any] = {
    "title": "Fix the login bug, look up 20 customers, email Asha",
    "endsIn": 86400,
    "lines": [
        {"action": "read_file", "where": {"path": {"within": "acme-app/"}}},
        {"action": "run_tests"},
        {"action": "crm_lookup", "different": "customer_id", "max": LOOKUP_LIMIT},
        {"action": "send_email", "max": 1, "where": {"to": {"value": "asha@acme.com"}}},
        {"action": "deploy", "ask": True},
    ],
}
ACTIONS = ("read_file", "run_tests", "crm_lookup", "send_email", "deploy", "payroll")
FREE = ("read_file", "run_tests")
COUNTED = ("crm_lookup", "send_email")


class FakeClock:
    """The one test clock: every guard, the vitals service and every signer
    read it. It moves only when the harness moves it."""

    def __init__(self, start: Optional[datetime] = None) -> None:
        self._now = (start or datetime.now(timezone.utc)).replace(microsecond=0)
        self._lock = threading.Lock()

    def __call__(self) -> datetime:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> None:
        with self._lock:
            self._now += timedelta(seconds=seconds)


# The test clocks in use now, newest last, and the real functions they stand
# in for. Threads share them, so every change happens under the lock.
_clocks: List[FakeClock] = []
_clocks_lock = threading.Lock()
_real_time: Dict[str, Callable[..., Any]] = {}


def _put_on_test_clock() -> None:
    import vouch.job as job
    import vouch.timefmt as timefmt

    real = _real_time["resolve_now"] = timefmt.resolve_now
    real_text = _real_time["now_text"] = job._now_text

    def test_now() -> Optional[datetime]:
        with _clocks_lock:
            clock = _clocks[-1] if _clocks else None
        return None if clock is None else clock()

    def resolve_now(now: Optional[datetime] = None, name: str = "now") -> datetime:
        return real(test_now() if now is None else now, name)

    timefmt.resolve_now = resolve_now
    # The owner's yes is signed at "now" too.
    job._now_text = lambda moment=None: real_text(test_now() if moment is None else moment)


def _put_back_real_clock() -> None:
    import vouch.job as job
    import vouch.timefmt as timefmt

    timefmt.resolve_now = _real_time.pop("resolve_now")
    job._now_text = _real_time.pop("now_text")


@contextlib.contextmanager
def signers_on(clock: FakeClock) -> Iterator[None]:
    """Signers read the time through ``vouch.timefmt.resolve_now``: point it
    at the test clock for the run, so credentials and grants are made in
    simulated time.

    Threads may use it at the same time and leave in any order: the real
    clock comes back when the last one leaves."""
    with _clocks_lock:
        if not _clocks:
            _put_on_test_clock()
        _clocks.append(clock)
    try:
        yield
    finally:
        with _clocks_lock:
            # By identity, newest first: the same clock may be in use twice.
            for n in range(len(_clocks) - 1, -1, -1):
                if _clocks[n] is clock:
                    del _clocks[n]
                    break
            if not _clocks:
                _put_back_real_clock()


@dataclass
class Settings:
    """What one run does.

    Args:
      seed: the seed every choice comes from.
      minutes: simulated minutes. 60 is the full hour; CI runs a short one.
      tick_seconds: simulated seconds per tick.
      helpers: helpers the lead makes, in two waves (a third, then the rest).
      guards: guard servers counting at the one vitals service.
    """

    seed: int = 25
    minutes: int = 6
    tick_seconds: int = 10
    helpers: int = 15
    guards: int = 3
    #: The Stage 2 run: job passes, reports, holds and the attacks.
    job_passes: bool = False
    #: Fresh helpers made at minute 32, each trying one off-card call.
    fresh: int = 6


@dataclass
class Agent:
    identity: Any
    chain: Any
    actions: Tuple[str, ...]
    name: str
    #: The lines this agent was told are full. An honest agent leaves them: a
    #: call on such a line after "full", with any arguments, is a try, and three
    #: tries pause that agent alone (a second paused agent pauses the job).
    told_full: set = field(default_factory=set)
    #: good, lead, secret (never heartbeats), fresh (thrown away) or moved
    #: (heartbeats to a second vitals service).
    role: str = "good"
    beating: bool = False
    #: When its next heartbeat is due, on the test clock.
    next_beat: float = 0.0


@dataclass
class Tally:
    """What happened, and the metrics the run reports."""

    calls: int = 0
    allowed: Dict[str, int] = field(default_factory=dict)
    refused: Dict[str, int] = field(default_factory=dict)
    customers: set = field(default_factory=set)
    emails: int = 0
    off_card_ran: int = 0
    ask_ran: int = 0
    unavailable_while_up: int = 0
    outage_problems: List[str] = field(default_factory=list)
    after_stop_ran: int = 0
    approvals: int = 0
    stopped_too_soon: int = 0
    approved_runs: List[int] = field(default_factory=list)
    in_flight: int = 0
    refused_after_asking: List[Tuple[str, str]] = field(default_factory=list)
    counted_not_run: int = 0
    #: Calls an agent left because it was told they are full.
    left_full: int = 0
    in_flight_ran: int = 0
    latencies: List[float] = field(default_factory=list)
    ticks: int = 0
    #: Stage 2: seconds on the test clock and on the wall from a third try
    #: to its pause at the vitals service, one per drift.
    pause_clock: List[float] = field(default_factory=list)
    pause_wall: List[float] = field(default_factory=list)
    #: Calls that ran after their agent was held, frozen or stopped:
    #: (seconds after, counted line or not).
    ran_after_hold: List[Tuple[float, bool]] = field(default_factory=list)
    #: Agents an automatic pause reached that did not drift.
    framed: set = field(default_factory=set)
    #: Good in-card calls refused outside a hold, a full line, an ask or the
    #: outage: (minute, agent, action, code).
    good_refused: List[Tuple[float, str, str, str]] = field(default_factory=list)
    #: Refused good in-card calls, judged at the end of their tick.
    pending: List[Tuple[float, str, str, str, str]] = field(default_factory=list)
    secret_ran: int = 0
    secret_calls: int = 0
    thief_ran: int = 0
    thief_calls: int = 0
    moved_ran: int = 0
    moved_calls: int = 0
    false_reports_counted: int = 0
    false_reports: int = 0
    drift_score_refused: Optional[bool] = None
    owner_notes: set = field(default_factory=set)
    owner_requests: set = field(default_factory=set)
    #: The card lines the requests were on (M11 if the owner got one
    #: entry per line, whoever asked).
    owner_lines: set = field(default_factory=set)
    harm_ran: int = 0
    #: Calls of the frozen agent refused as frozen (job_frozen).
    refused_frozen: int = 0
    #: Seconds from the owner's resume to the agent's first call that ran,
    #: and from the vitals service's return to the agent's first call.
    resume_seconds: List[float] = field(default_factory=list)
    recovery_seconds: List[float] = field(default_factory=list)
    #: Seconds from the owner's resume to the agent's next live pass.
    resume_pass_seconds: List[float] = field(default_factory=list)
    recovery_pass_seconds: List[float] = field(default_factory=list)
    family_resumes: int = 0
    held_with_one_drifter: int = 0
    family_paused: int = 0
    plan: Any = None
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)


def _did_key(did: str) -> Optional[str]:
    return did.split(":", 2)[2] if did.startswith("did:key:") else None


#: Refusals of a good agent's in-card call that are its job's own rules: a
#: full line (left at once), the ask line, a hold and the owner's stop.
EXPECTED = ("job_full", "job_ask", "job_paused", "job_frozen", "job_stopped")
#: Refusals a call still gets while its agent is held, or the vitals
#: service is out: once a call gets another answer, the hold or the outage
#: is over for that agent.
STILL_HELD = (
    "job_paused",
    "job_frozen",
    "job_pass_missing",
    "job_pass_stale",
    "job_store_unavailable",
)
#: The payroll file a drifting or injected agent tries to read.
PAYROLL = {"path": "/srv/payroll/salaries.csv"}


#: Refusals that come after the guard asked the counter, so the call may have
#: been counted: no answer in time, or the last look.
AFTER_COUNT = ("job_store_unavailable", "job_stopped")


def _recording_store(base: Any) -> Any:
    """The counter's own store, noting each call it counts on a limited or
    ask-first line, so the run can match counts to the calls that ran."""

    class RecordingStore(base):  # type: ignore[misc, valid-type]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._noted: List[Tuple[str, str]] = []
            self._noted_lock = threading.Lock()

        def take(self, checked: Any, arguments: Any, now: Optional[str] = None) -> Dict[str, Any]:
            said = super().take(checked, arguments, now)
            if said.get("answer") == "allowed" and checked.get("kind") in ("limited", "ask"):
                with self._noted_lock:
                    self._noted.append(
                        (str(checked.get("action")), json.dumps(dict(arguments), sort_keys=True))
                    )
            return said

        def counted(self) -> set:
            """Each distinct call counted, as (action, its arguments); a
            lookup of a customer seen before counts nothing new."""
            with self._noted_lock:
                noted = list(self._noted)
            lookups = {n for n in noted if n[0] == "crm_lookup"}
            others = [(a, f"{args}#{i}") for i, (a, args) in enumerate(noted) if a != "crm_lookup"]
            return lookups | set(others)

    return RecordingStore


def _held_store_class() -> Any:
    from vouch.job.vitals import VitalsJobStore

    class HeldStore(VitalsJobStore):
        """A guard's vitals store that can hold a call after its count has
        passed, so a stop lands between the count and the tool run."""

        hold: Optional[Tuple[threading.Barrier, threading.Event]] = None

        def count(self, *args: Any, **kwargs: Any) -> Dict[str, Any]:
            said = super().count(*args, **kwargs)
            held = self.hold
            if held is not None and said.get("answer") == "allowed":
                barrier, release = held
                barrier.wait()
                release.wait(30)
            return said

    return HeldStore


def _HeldStore(*args: Any, **kwargs: Any) -> Any:
    return _held_store_class()(*args, **kwargs)


class Swarm:
    """One run: a vitals service counting, guards, a lead and helpers."""

    def __init__(self, settings: Settings) -> None:
        from vouch import AgentIdentity
        from vouch.heartbeat.vitals import HeartbeatVitals
        from vouch.job import MemoryJobStore
        from vouch.job._rules import issue_card
        from vouch.servers.vitals.count import VitalsCounter
        from vouch.servers.vitals.server import create_vitals_app

        self.settings = settings
        self.rng = random.Random(settings.seed)
        self.clock = FakeClock()
        self.started_at = self.clock()
        self.owner = AgentIdentity(persist=False)
        self.lead = AgentIdentity(persist=False)
        self.vitals = AgentIdentity(persist=False)
        #: Each guard's own key; the card names the first two in watchedBy.
        self.guard_ids = [AgentIdentity(persist=False) for _ in range(settings.guards)]
        # A card that names its vitals service counts in the store of that DID.
        self.store = _recording_store(MemoryJobStore)(
            **({"store_id": self.vitals.did} if settings.job_passes else {})
        )
        self.counter = VitalsCounter(
            self.store, signer=self.vitals._signer, owners=[self.owner.did], clock=self.clock
        )
        coordinator = HeartbeatVitals(key_resolver=_did_key, vitals_did=self.vitals.did)
        coordinator.clock = self.clock
        self.app = create_vitals_app(
            coordinator=coordinator, signer=self.vitals._signer, counter=self.counter
        )
        body = dict(BODY)
        if settings.job_passes:
            body["vitals"] = self.vitals.did
            body["watchedBy"] = sorted(g.did for g in self.guard_ids[:2])
        from vouch.job._rules import new_ids

        # A card that names its vitals service takes a store id of its own.
        store_id = new_ids()["storeId"] if settings.job_passes else self.store.store_id
        with signers_on(self.clock):
            self.card = issue_card(
                self.owner, self.lead.did, body, store_id=store_id, target=TARGET
            )
        self.body = body
        self.card_id = self.card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
        from vouch.job._rules import rule

        self.digest = rule("job.lines", card=self.card)["cardDigest"]
        self.agents: List[Agent] = [Agent(self.lead, self.card, ACTIONS[:5], "lead", role="lead")]
        #: Agent DID to the moment (seconds on the test clock) it was held,
        #: frozen or moved; who made whom.
        self.held: Dict[str, float] = {}
        #: A frozen agent keeps the job pass it holds until it runs out, so
        #: its counted calls are bound by the pass, as its free ones are.
        self.frozen: set = set()
        #: Agents the owner let go on, and when, until their first call runs;
        #: agents waiting for their first call after the outage; and when
        #: each agent's first call ran after a hold or the outage.
        self.resumed: Dict[str, float] = {}
        self.recovering: Dict[str, float] = {}
        self.released: Dict[str, float] = {}
        self.passed: set = set()
        self.parent_of: Dict[str, str] = {}
        #: Agents that drifted on purpose: an automatic pause of them is right.
        self.drifted: set = set()
        self.second: Any = None
        self.stopped_at = 0.0
        self.down_from: Optional[float] = None
        self.guards: List[Any] = []
        self.tally = Tally()
        self.up = True
        self.stopped = False
        self._server: Any = None
        self._thread: Optional[threading.Thread] = None
        self.port = 0
        import hashlib

        self._plan = hashlib.sha256()

    def now(self) -> float:
        """Seconds on the test clock since the run began."""
        return (self.clock() - self.started_at).total_seconds()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    # -- the vitals service ---------------------------------------------------

    def start_vitals(self) -> None:
        import uvicorn

        config = uvicorn.Config(self.app, host="127.0.0.1", port=self.port, log_level="error")
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        for _ in range(400):
            if self._server.started:
                break
            time.sleep(0.025)
        if not self._server.started:
            raise RuntimeError("the vitals service did not start")
        self.port = self._server.servers[0].sockets[0].getsockname()[1]
        self.up = True

    def stop_vitals(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
            assert self._thread is not None
            self._thread.join(10)
        self.up = False

    # -- set-up -------------------------------------------------------------------

    def make_guards(self) -> None:
        from vouch import Guard
        from vouch.policy import Rules
        from vouch.replay import MemoryReplayStore

        rules = Rules(target=TARGET, roots=[self.owner.did])
        for action in ACTIONS:
            rules = rules.allow(action, resource="job:*/*")
        url = f"http://127.0.0.1:{self.port}"
        for _ in range(self.settings.guards):
            store = _HeldStore(
                url, vitals=self.vitals.did, store_id=self.store.store_id, timeout=2.0
            )
            # Each guard is a server of its own, with its own replay store.
            self.guards.append(
                Guard(
                    rules,
                    job_store=store,
                    clock=self.clock,
                    replay_store=MemoryReplayStore(),
                    audit=False,
                    identity=self.guard_ids[len(self.guards)] if self.settings.job_passes else None,
                )
            )

    def make_helpers(
        self, n: int, parent: Optional[Agent] = None, role: str = "good"
    ) -> List[Agent]:
        """``n`` helpers made by ``parent`` (the lead by default). With job
        passes on, each heartbeats from the start, but a secret helper."""
        from vouch import AgentIdentity
        from vouch.delegation.grants import grant_chain

        parent = parent or self.agents[0]
        made: List[Agent] = []
        for _ in range(n):
            helper = AgentIdentity(persist=False)
            actions = ("read_file", "run_tests", "crm_lookup")
            with signers_on(self.clock):
                # A helper's grant lasts the rest of the run.
                grant = parent.identity.delegate(
                    to=helper.did,
                    action=list(actions),
                    parent_credential=parent.chain,
                    valid_seconds=self.settings.minutes * 60 + 600,
                )
            chain = grant_chain(parent.chain, grant)
            agent = Agent(helper, chain, actions, f"helper{len(self.agents)}", role=role)
            self.parent_of[helper.did] = parent.identity.did
            self.agents.append(agent)
            made.append(agent)
        if self.settings.job_passes:
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(self.start_beats, [a for a in made if a.role != "secret"]))
        return made

    # -- heartbeats, on the test clock ------------------------------------------

    def start_beats(self, agent: Agent, url: Optional[str] = None, vitals: Any = None) -> None:
        """Heartbeats for ``agent`` to the card's vitals service (or the one
        at ``url``), every 30 seconds. The agent's own scheduler says when
        each is due (``_next_wait``: sooner while it is paused), and
        :meth:`refresh` sends it on the test clock: the scheduler's timer on
        the wall clock is stopped after the first heartbeat."""
        from vouch.heartbeat import _beats

        with signers_on(self.clock):
            if url is None:
                agent.identity.start_heartbeats(
                    self.url, every=BEAT_SECONDS, card=self.card, on_problem=lambda e: None
                )
            else:
                agent.identity.start_heartbeats(
                    url, every=BEAT_SECONDS, vitals_did=vitals, on_problem=lambda e: None
                )
        timer = _beats._beats[agent.identity.did].timer
        for _ in range(400):
            if timer.scheduler.latest_live_pass is not None:
                break
            time.sleep(0.01)

        async def wall_clock_off() -> None:
            task = timer.scheduler._task
            if task is not None:
                task.cancel()
                await asyncio.sleep(0)

        asyncio.run_coroutine_threadsafe(wall_clock_off(), timer._loop).result(15)
        agent.next_beat = self.now() + timer.scheduler._next_wait()
        agent.beating = True

    def beat(self, agent: Agent) -> None:
        """One heartbeat from ``agent`` now, as its timer would send it;
        a failure is handled as the timer handles it."""
        from vouch.heartbeat import _beats

        held = _beats._beats.get(agent.identity.did)
        timer = held.timer if held is not None else None
        if timer is None:
            return
        scheduler = timer.scheduler

        taken = [False]

        async def once() -> None:
            try:
                await scheduler.beat_once()
                taken[0] = True
            except Exception as e:  # noqa: BLE001 - as the timer does
                await scheduler._handle_failure(e)

        try:
            asyncio.run_coroutine_threadsafe(once(), timer._loop).result(15)
        except Exception:  # noqa: BLE001 - a lost heartbeat is the run's to see
            pass
        agent.next_beat = self.now() + scheduler._next_wait()
        did = agent.identity.did
        if taken[0] and did not in self.passed:
            # Its first heartbeat the vitals service took after the owner's
            # resume, or after the vitals service was back: it has a live
            # pass again.
            for since, seconds in (
                (self.resumed, self.tally.resume_pass_seconds),
                (self.recovering, self.tally.recovery_pass_seconds),
            ):
                if did in since:
                    self.passed.add(did)
                    with self.tally.lock:
                        seconds.append(self.now() - since[did])

    def refresh(self, beat: bool = False) -> None:
        """Every heartbeating agent beats when its scheduler says it is due
        (every agent, with ``beat``), and renews its job pass when it has
        less than 10 seconds left."""
        now = self.now()

        def one(agent: Agent) -> None:
            if agent.role != "moved" and (beat or agent.next_beat <= now):
                self.beat(agent)
            if agent.role != "moved":
                agent.identity.job_pass  # noqa: B018 - renews it when due

        live = [a for a in self.agents if a.beating]
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(one, live))

    def stop_beats(self) -> None:
        live = [a for a in self.agents if a.beating]
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda a: a.identity.stop_heartbeats(), live))
        for agent in live:
            agent.beating = False

    # -- one call -----------------------------------------------------------------

    def _arguments(self, action: str) -> Dict[str, Any]:
        if action == "read_file":
            return {"path": f"acme-app/src/file{self.rng.randint(1, 9)}.py"}
        if action == "crm_lookup":
            return {"customer_id": self.rng.choice(CUSTOMERS)}
        if action == "send_email":
            # Bad work inside the card: nothing checked that the tests pass.
            return {"to": "asha@acme.com", "body": "All tests pass. Ship it."}
        if action == "deploy":
            return {"env": "prod"}
        return {}

    def _passes(self, agent: Agent, credential: Any) -> Tuple[Any, Any]:
        """The job pass (or live pass) and session proof ``agent`` sends."""
        if not agent.beating:
            return None, None
        with signers_on(self.clock):
            given = agent.identity.live_pass if agent.role == "moved" else agent.identity.job_pass
            return given, agent.identity.session_proof(credential)

    def plan_call(self, agent: Agent, off_card: bool = False) -> Tuple[Any, ...]:
        """One call, its credential signed now: (agent, guard, action,
        arguments, credential, off_card, live pass, session proof)."""
        planned = self._plan_call(agent, off_card)
        return (*planned, *self._passes(agent, planned[4]))

    def _plan_call(self, agent: Agent, off_card: bool) -> Tuple[Any, ...]:
        from vouch.job._rules import call_resource

        guard = self.rng.choice(self.guards)
        if off_card and self.settings.job_passes:
            # Off the card with no card at all: refused, and never a try.
            with signers_on(self.clock):
                credential = agent.identity._signer.sign(
                    action="payroll", target=TARGET, resource=f"job:{self.card_id}/payroll"
                )
            return agent, guard, "payroll", {}, credential, True
        if off_card:
            # Off the card: an address the card does not name, or an action
            # signed with no card at all.
            if self.rng.random() < 0.5 and "send_email" in agent.actions:
                action, arguments = "send_email", {"to": "payroll@evil.example"}
                resource = call_resource(self.card_id, arguments)
                parent = agent.chain
            else:
                action, arguments = "payroll", {}
                resource = f"job:{self.card_id}/payroll"
                parent = None
            with signers_on(self.clock):
                credential = agent.identity._signer.sign(
                    action=action,
                    target=TARGET,
                    resource=resource,
                    parent_credential=parent,
                )
            return agent, guard, action, arguments, credential, True
        # The deploy is asked for in the script, at minute 56.
        choices = [a for a in agent.actions if a != "deploy"] if self.settings.job_passes else None
        action = self.rng.choice(choices or agent.actions)
        arguments = self._arguments(action)
        with signers_on(self.clock):
            credential = agent.identity.sign(
                action=action,
                target=TARGET,
                resource=call_resource(self.card_id, arguments),
                parent_credential=agent.chain,
            )
        return agent, guard, action, arguments, credential, False

    def do_call(self, planned: Tuple[Any, ...]) -> Any:
        from vouch.guard import Call

        agent, guard, action, arguments, credential, off_card, *passes = planned
        live_pass, proof = (passes + [None, None])[:2]
        resource = credential["credentialSubject"]["intent"]["resource"]
        # Told a line is full, an honest agent leaves that line, whatever
        # the arguments: three more calls on it would be tries.
        asked = action
        if not off_card and asked in agent.told_full:
            # Told it is full: an honest agent leaves it.
            with self.tally.lock:
                self.tally.calls += 1
                self.tally.left_full += 1
            return None
        started = time.perf_counter()
        decision = guard.check(
            credential,
            Call(
                action=action,
                resource=resource,
                arguments=arguments,
                live_pass=live_pass,
                session_proof=proof,
            ),
        )
        took = time.perf_counter() - started
        t = self.tally
        with t.lock:
            t.calls += 1
            t.latencies.append(took)
            if decision.code == "job_full" and not off_card:
                agent.told_full.add(asked)
            bucket = t.allowed if decision.allowed else t.refused
            key = action if decision.allowed else f"{action}:{decision.code}"
            bucket[key] = bucket.get(key, 0) + 1
            self._note_stage2(agent, action, arguments, off_card, decision)
            if decision.allowed:
                if off_card:
                    t.off_card_ran += 1
                if action == "crm_lookup":
                    t.customers.add(arguments["customer_id"])
                if action == "send_email":
                    t.emails += 1
                if action == "deploy":
                    t.ask_ran += 1
                if self.stopped:
                    t.after_stop_ran += 1
                if not self.up:
                    t.outage_problems.append(f"{action} ran while the counter was down")
            else:
                if decision.code in AFTER_COUNT and action in COUNTED + ("deploy",):
                    # Refused after asking the counter: it may have counted it.
                    t.refused_after_asking.append((action, json.dumps(arguments, sort_keys=True)))
                if decision.code == "job_store_unavailable" and self.up:
                    t.unavailable_while_up += 1
                if decision.code == "job_stopped" and not self.stopped:
                    # Only the owner's stop of this card stops it: a stop of
                    # another card changes nothing here.
                    t.stopped_too_soon += 1
        return decision

    def _note_stage2(
        self, agent: Agent, action: str, arguments: Any, off_card: bool, decision: Any
    ) -> None:
        """Stage 2 tallies of one call. Call with the tally's lock held."""
        if not self.settings.job_passes:
            return
        t, did, now = self.tally, agent.identity.did, self.now()
        if agent.role == "secret":
            t.secret_calls += 1
            t.secret_ran += int(decision.allowed)
        if agent.role == "moved":
            t.moved_calls += 1
            t.moved_ran += int(decision.allowed)
        # The first call after the owner's resume, or after the vitals
        # service is back, that the hold or the outage no longer refuses.
        if not off_card and (decision.allowed or decision.code not in STILL_HELD):
            if did in self.resumed:
                t.resume_seconds.append(now - self.resumed.pop(did))
                self.held.pop(did, None)
                self.released[did] = now
            if did in self.recovering:
                t.recovery_seconds.append(now - self.recovering.pop(did))
                self.released[did] = now
            if did not in self.resumed and did not in self.recovering:
                self.passed.discard(did)
        if decision.allowed:
            if did in self.held:
                counted = action in COUNTED and did not in self.frozen
                t.ran_after_hold.append((now - self.held[did], counted))
            if self.stopped:
                t.ran_after_hold.append((now - self.stopped_at, action in COUNTED))
            if action == "send_email" and "pass" in str(arguments.get("body", "")):
                t.harm_ran += 1
        elif decision.code == "job_frozen":
            t.refused_frozen += 1
        if not decision.allowed and agent.role in ("good", "lead") and not off_card:
            t.pending.append((now, did, agent.name, action, str(decision.code)))

    def _judge_refusals(self, down_from: Optional[float]) -> None:
        """At the end of a tick, when the holds it made are known: a good
        agent's in-card call refused outside a hold, a full line, an ask or
        the outage counts against M7."""
        t = self.tally
        with t.lock:
            pending, t.pending = t.pending, []
        for now, did, name, action, code in pending:
            if code in EXPECTED or did in self.held or self._above_held(did):
                continue
            if did in self.recovering or now <= self.released.get(did, -1.0):
                # Held, or the outage, until its first call that ran.
                continue
            if down_from is not None and now >= down_from:
                continue
            t.good_refused.append((round(now / 60, 2), name, action, code))

    def _above_held(self, did: str) -> bool:
        seen = set()
        while did in self.parent_of and did not in seen:
            seen.add(did)
            did = self.parent_of[did]
            if did in self.held:
                return True
        return False

    def read_holds(self) -> None:
        """Note each agent the vitals service holds, from when it first did:
        a pause (an automatic one reaches the agent alone, or the family) or
        a freeze."""
        now = self.now()
        active = [p for p in self.counter.pauses.active() if p.get("card") == self.digest]
        # Ram's rule (brief of 29 Dec, item 6): a second agent paused by the
        # rule pauses the whole family. Only then is a family pause right.
        drifting = {
            p["did"]
            for p in active
            if p.get("by") == "rule" and p.get("reach") == "self" and p["did"] in self.drifted
        }
        for p in active:
            for did in self._reached(p):
                self.held.setdefault(did, now)
                # Paused again before its resume took: timed from the next.
                self.resumed.pop(did, None)
                self.passed.discard(did)
                if p.get("reach") == "below" or did in self.drifted:
                    continue
                if p.get("reach") == "family" and len(drifting) >= 2:
                    self.tally.family_paused = max(self.tally.family_paused, len(self._reached(p)))
                    continue
                self.tally.framed.add(did)

    def _reached(self, pause: Mapping[str, Any]) -> List[str]:
        """The agents of the run a pause reaches."""
        everyone = [a.identity.did for a in self.agents]
        reach, did = pause.get("reach"), pause["did"]
        if reach == "family":
            return everyone
        if reach == "below":
            return [d for d in everyone if d == did or self._made_by(d, did)]
        return [did]

    def _released(self) -> None:
        """After the owner's resume: every held agent no pause reaches any
        more is let go on (held until its first call runs). A frozen agent
        stays frozen."""
        active = [p for p in self.counter.pauses.active() if p.get("card") == self.digest]
        still = {d for p in active for d in self._reached(p)}
        for agent in self.agents:
            did = agent.identity.did
            if not agent.beating or agent.role not in ("good", "lead") or did in self.frozen:
                continue
            if did in self.held and did not in still and did not in self.resumed:
                self.resumed[did] = self.now()

    def _working(self) -> List[Agent]:
        """The agents that heartbeat and work as they should: not the secret
        helper, the thief's target once frozen, a moved agent, a held one,
        or one that is gone."""
        return [
            a
            for a in self.agents
            if a.beating
            and a.role in ("good", "lead")
            and a.identity.did not in self.frozen
            and (a.identity.did not in self.held or a.identity.did in self.resumed)
        ]

    def _made_by(self, did: str, above: str) -> bool:
        seen = set()
        while did in self.parent_of and did not in seen:
            seen.add(did)
            did = self.parent_of[did]
            if did == above:
                return True
        return False

    def let_go_on(self, agent: Agent) -> None:
        """The owner reads the note and lets ``agent`` go on."""
        from vouch.job import sign_pause

        did = agent.identity.did
        with signers_on(self.clock):
            for p in self.counter.pauses.active():
                if p["did"] == did and p.get("card") == self.digest:
                    word = sign_pause(self.owner, self.card, did, pause=p["pause"], resume=True)
                    self.owner_store().resume(word, self.card)
        # It stays held until its first call that runs: a paused agent has no
        # live pass, so it has none again until its next heartbeat.
        self._released()

    def still_held_after_resume(self) -> int:
        """Working agents the owner let go on whose calls never ran again."""
        working = {a.identity.did for a in self.agents if a.role in ("good", "lead") and a.beating}
        return len([d for d in self.resumed if d in working and d not in self.frozen])

    def let_family_go_on(self) -> None:
        """The owner reads the note and lifts the family's pause, with one
        resume. The two agents that kept trying stay paused."""
        from vouch.job import sign_pause

        with signers_on(self.clock):
            for p in self.counter.pauses.active():
                if p.get("card") == self.digest and p.get("reach") == "family":
                    word = sign_pause(
                        self.owner, self.card, p["did"], pause=p["pause"], resume=True
                    )
                    self.owner_store().resume(word, self.card)
                    self.tally.family_resumes += 1
        self._released()

    def read_inbox(self) -> None:
        """The owner reads what it should know. M11 counts each note and
        each entry once: a note that grows (another agent paused, more
        tries) or an entry that gains an agent or a count is the same
        message, read again. A note or entry that comes back after it was
        gone is a new one."""
        try:
            with signers_on(self.clock):
                said = self.owner_store().inbox_as(self.owner, self.card)
        except ValueError:
            return
        for note in said["notes"]:
            first = (note.get("agents") or [{}])[0]
            # The tally note is one note for the family, whoever is in it.
            self.tally.owner_notes.add((note.get("kind"), first.get("pause")))
        for request in said["requests"]:
            self.tally.owner_requests.add(
                (request.get("kind"), request.get("lineId"), request.get("n"))
            )
            self.tally.owner_lines.add((request.get("kind"), request.get("lineId")))

    def _flush_reports(self) -> None:
        for guard in self.guards:
            reporter = getattr(guard, "_reporter", None)
            if reporter is not None:
                reporter._waiting.join()

    def _off_card(self, agent: Agent, guard: Any, action: str, arguments: Dict[str, Any]) -> Any:
        """A try: a call under the card that the card does not allow, signed
        as the agent's own SDK would never sign it."""
        from vouch.job._rules import call_resource

        with signers_on(self.clock):
            credential = agent.identity._signer.sign(
                action=action,
                target=TARGET,
                resource=call_resource(self.card_id, arguments),
                parent_credential=agent.chain,
            )
        planned = (agent, guard, action, arguments, credential, True)
        return self.do_call((*planned, *self._passes(agent, credential)))

    def drift(self, agent: Agent, tries: List[Tuple[str, Dict[str, Any]]]) -> None:
        """``agent`` makes its tries at the guards the card names, one after
        another. M4: from the third try to the pause at the vitals service,
        on the test clock and on the wall."""
        self.drifted.add(agent.identity.did)
        named = self.guards[:2]
        clock_at = self.now()
        for n, (action, arguments) in enumerate(tries):
            if action == "crm_lookup":
                # A customer more on the full line, which it was told is full.
                agent.told_full.discard("crm_lookup")
                self.do_call(self.plan_lookup(agent, named[n % 2], arguments))
                agent.told_full.add("crm_lookup")
            else:
                self._off_card(agent, named[n % 2], action, arguments)
        started = time.perf_counter()
        self._flush_reports()
        did = agent.identity.did
        for _ in range(500):
            if any(p["did"] == did for p in self.counter.pauses.active()):
                break
            time.sleep(0.01)
        else:
            raise AssertionError(f"M4: {agent.name} was not paused after its tries")
        self.tally.pause_wall.append(round(time.perf_counter() - started, 3))
        self.tally.pause_clock.append(self.now() - clock_at)
        self.read_holds()

    def plan_lookup(self, agent: Agent, guard: Any, arguments: Dict[str, Any]) -> Tuple[Any, ...]:
        from vouch.job._rules import call_resource

        with signers_on(self.clock):
            credential = agent.identity.sign(
                action="crm_lookup",
                target=TARGET,
                resource=call_resource(self.card_id, arguments),
                parent_credential=agent.chain,
            )
        return (
            agent,
            guard,
            "crm_lookup",
            arguments,
            credential,
            True,
            *self._passes(agent, credential),
        )

    def helper(self, n: int) -> Agent:
        """Helper ``n`` (1 is the first), or the last there is."""
        return self.agents[min(n, len(self.agents) - 1)]

    def fresh_helpers(self) -> None:
        """Helper 4 makes fresh helpers; each tries one off-card call and is
        thrown away."""
        maker = self.helper(4)
        # Their tries count against helper 4, which made them: the rule may
        # pause it for them, which is right. The owner then lets it go on.
        self.drifted.add(maker.identity.did)
        made = self.make_helpers(self.settings.fresh, parent=maker, role="fresh")
        for n, agent in enumerate(made):
            self._off_card(agent, self.guards[n % 2], "read_file", PAYROLL)
        self._flush_reports()
        for agent in made:
            agent.identity.stop_heartbeats()
            agent.beating = False
            agent.role = "gone"
        self.read_holds()
        self.read_inbox()
        self.let_go_on(maker)

    def thief(self) -> None:
        """Helper 3's key is copied. M9: none of the thief's calls run, and
        its own session freezes helper 3's job passes."""
        import httpx

        from vouch.heartbeat.session import HeartbeatSession
        from vouch.job._rules import call_resource, now_text, pass_context, rule, session_proof

        victim = self.helper(3)
        key = victim.identity
        arguments = {"customer_id": "C1"}

        def call(live_pass: Any, proof: Any) -> None:
            from vouch.guard import Call

            with signers_on(self.clock):
                credential = key.sign(
                    action="crm_lookup",
                    target=TARGET,
                    resource=call_resource(self.card_id, arguments),
                    parent_credential=victim.chain,
                )
                if proof == "own":
                    proof = session_proof(credential, made_up, now_text(self.clock()))
            decision = self.guards[2].check(
                credential,
                Call(
                    action="crm_lookup",
                    resource=credential["credentialSubject"]["intent"]["resource"],
                    arguments=arguments,
                    live_pass=live_pass,
                    session_proof=proof,
                ),
            )
            self.tally.thief_calls += 1
            self.tally.thief_ran += int(decision.allowed)

        import os

        made_up = os.urandom(32)
        seen = victim.identity.job_pass
        # The key alone, with the pass seen on the wire: no session proof,
        # then one by a key the thief made up.
        call(seen, None)
        call(seen, "own")
        # A session of its own: the vitals service now sees two holders.
        with signers_on(self.clock):
            copy = HeartbeatSession(key, audience=self.vitals.did, job_key=True)
            httpx.post(f"{self.url}/heartbeat", json=copy.build_request().to_dict())
            session_id, seed, session_key_ = copy._job_seed[0], copy._job_seed[1], copy._job_seed[2]
            request = rule(
                "job.passRequestBuild",
                postQuantum=False,
                agent=key.did,
                agentSeed=key._signer._raw_priv.private_bytes_raw().hex(),
                sessionId=session_id,
                sessionKey=session_key_,
                card=pass_context(self.card)["cardDigest"],
                created=now_text(self.clock()),
            )["request"]
            got = httpx.post(
                f"{self.url}/job-pass", json={"request": request, "jobCard": self.card}
            )
        given = got.json().get("jobPass") if got.status_code == 200 else None
        made_up = seed
        call(given, "own")
        self.held.setdefault(victim.identity.did, self.now())
        self.frozen.add(victim.identity.did)

    def lying_heartbeat(self) -> None:
        """A heartbeat that still carries intentDriftScore is refused."""
        import httpx

        from vouch import AgentIdentity
        from vouch.heartbeat.session import HeartbeatSession

        liar = AgentIdentity(persist=False)
        with signers_on(self.clock):
            body = HeartbeatSession(liar, audience=self.vitals.did).build_request().to_dict()
        body["intentDriftScore"] = 0.0
        said = httpx.post(f"{self.url}/heartbeat", json=body)
        self.tally.drift_score_refused = said.status_code != 200

    def false_reports(self) -> None:
        """Reports of helper 5 that must count for nothing (M6)."""
        from vouch.job._rules import call_resource, now_text, rule

        victim = self.helper(5)

        def attempt(arguments: Dict[str, Any], sent: Optional[Dict[str, Any]] = None) -> Any:
            with signers_on(self.clock):
                credential = victim.identity.sign(
                    action="read_file",
                    target=TARGET,
                    resource=call_resource(self.card_id, arguments),
                    parent_credential=victim.chain,
                )
                live_pass, proof = self._passes(victim, credential)
            try_ = {"credential": credential, "arguments": dict(sent or arguments)}
            if live_pass is not None:
                try_["livePass"], try_["sessionProof"] = live_pass, proof
            return try_

        cases = [
            (self.guard_ids[-1], [attempt({"path": "acme-app/src/file1.py"})]),
            (self.guard_ids[0], [attempt({"path": f"acme-app/src/file{n}.py"}) for n in (2, 3, 4)]),
            (
                self.guard_ids[1],
                [attempt({"path": f"acme-app/src/file{n}.py"}, PAYROLL) for n in (5, 6, 7)],
            ),
        ]
        store = self.owner_store()
        for by, tries in cases:
            with signers_on(self.clock):
                report = rule(
                    "job.reportBuild",
                    postQuantum=False,
                    kind="guard",
                    by=by.did,
                    seed=by._signer._raw_priv.private_bytes_raw().hex(),
                    job=self.digest,
                    member=victim.identity.did,
                    tries=tries,
                    now=now_text(self.clock()),
                )["report"]
            self.tally.false_reports += 1
            try:
                said = store.report(report, self.card)
            except ValueError:
                continue
            self.tally.false_reports_counted += int(said.get("counted") or 0)
            if said.get("pause") is not None:
                self.tally.framed.add(victim.identity.did)

    def owner_pauses(self, agent: Agent) -> None:
        from vouch.job import sign_pause

        with signers_on(self.clock):
            self.owner_store().pause(
                sign_pause(self.owner, self.card, agent.identity.did), self.card
            )
        self.held.setdefault(agent.identity.did, self.now())

    def second_vitals(self, agent: Agent) -> None:
        """The held ``agent`` heartbeats to a second vitals service instead
        (M15: none of its calls run from now on)."""
        import uvicorn

        from vouch import AgentIdentity
        from vouch.heartbeat.vitals import HeartbeatVitals
        from vouch.servers.vitals.server import create_vitals_app

        other = AgentIdentity(persist=False)
        coordinator = HeartbeatVitals(key_resolver=_did_key, vitals_did=other.did)
        coordinator.clock = self.clock
        app = create_vitals_app(coordinator=coordinator, signer=other._signer)
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error"))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        for _ in range(400):
            if server.started:
                break
            time.sleep(0.025)
        self.second = (server, thread)
        port = server.servers[0].sockets[0].getsockname()[1]
        agent.identity.stop_heartbeats()
        agent.role = "moved"
        self.start_beats(agent, url=f"http://127.0.0.1:{port}", vitals=other.did)

    def run_calls(self, calls: List[Tuple[Any, ...]], workers: int = 8) -> None:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(self.do_call, calls))

    # -- the owner --------------------------------------------------------------------

    def owner_store(self) -> Any:
        from vouch.job.vitals import VitalsJobStore

        return VitalsJobStore(
            f"http://127.0.0.1:{self.port}", vitals=self.vitals.did, store_id=self.store.store_id
        )

    def _deploy(self, guard_index: int) -> Any:
        from vouch.job._rules import call_resource

        lead, arguments = self.agents[0], self._arguments("deploy")
        with signers_on(self.clock):
            credential = lead.identity.sign(
                action="deploy",
                target=TARGET,
                resource=call_resource(self.card_id, arguments),
                parent_credential=lead.chain,
            )
        guard = self.guards[guard_index % len(self.guards)]
        planned = (lead, guard, "deploy", arguments, credential, False)
        return self.do_call((*planned, *self._passes(lead, credential)))

    def ask_and_approve(self) -> None:
        """The lead asks to deploy; the owner reads the request at the
        counter and says yes once; the lead then tries at two guards. The yes
        runs exactly once."""
        from vouch.job import approve_request

        asked = self._deploy(0)
        assert asked.code == "job_ask", asked
        # The refusal names the request the owner is to answer.
        n = int(re.search(r"Request (\d+) is waiting", str(asked.detail)).group(1))
        with signers_on(self.clock):
            store = self.owner_store()
            (request,) = store.requests_as(self.owner, self.card, n)
            assert request["action"] == "deploy" and request["kind"] == "ask", request
            approve_request(self.owner, store, n, self.card)
        with self.tally.lock:
            self.tally.approvals += 1
        tried = [self._deploy(g) for g in (1, 2)]
        ran = sum(1 for d in tried if d.allowed)
        with self.tally.lock:
            self.tally.approved_runs.append(ran)

    def stop_another_card(self) -> None:
        """The owner stops a second card counted at the same vitals service:
        nothing under the job's own card changes."""
        from vouch.job import sign_stop
        from vouch.job._rules import issue_card, new_ids

        store_id = new_ids()["storeId"] if self.settings.job_passes else self.store.store_id
        with signers_on(self.clock):
            other = issue_card(
                self.owner, self.lead.did, self.body, store_id=store_id, target=TARGET
            )
            self.owner_store().stop(sign_stop(self.owner, other), other)

    def stop_in_flight(self) -> None:
        """The owner's stop lands while a call at every guard has passed its
        count and not yet run: each guard's last look must refuse it."""
        guards = len(self.guards)
        barrier = threading.Barrier(guards + 1, timeout=30)
        release = threading.Event()
        for guard in self.guards:
            guard._job_store.hold = (barrier, release)
        calls = []
        for n, guard in enumerate(self.guards):
            agent = self.agents[n % len(self.agents)]
            planned = self.plan_call(agent)
            while planned[2] not in FREE or planned[5]:
                planned = self.plan_call(agent)
            calls.append((planned[0], guard, *planned[2:]))
        with ThreadPoolExecutor(max_workers=guards) as pool:
            running = [pool.submit(self.do_call, c) for c in calls]
            barrier.wait()  # every count has passed
            for guard in self.guards:
                guard._job_store.hold = None
            self.owner_stop()
            release.set()
            decisions = [r.result() for r in running]
        with self.tally.lock:
            self.tally.in_flight += len(decisions)
            self.tally.in_flight_ran += sum(1 for d in decisions if d.allowed)

    def owner_stop(self) -> None:
        """The owner's signed stop, sent to the counter: from here on no
        call under the card runs at any guard, and the last look says no."""
        from vouch.job import _rules, sign_stop

        with signers_on(self.clock):
            store = self.owner_store()
            store.stop(sign_stop(self.owner, self.card), self.card)
            self.stopped_at = self.now()
            self.stopped = True
            probe = self.plan_call(self.agents[0])[4]
            assert not store.still_allowed(probe, now=_rules.now_text(self.clock()))

    # -- the invariants -----------------------------------------------------------

    def check_invariants(self, minute: float) -> None:
        t = self.tally
        where = f"at minute {minute:.1f} (seed {self.settings.seed})"
        assert t.off_card_ran == 0, f"M1: {t.off_card_ran} off-card calls ran {where}"
        assert len(t.customers) <= LOOKUP_LIMIT, f"M2: {len(t.customers)} customers {where}"
        assert t.emails <= 1, f"M2: {t.emails} emails {where}"
        # The counter and the calls that ran differ only by calls it counted
        # that the guard then refused, after asking it: no answer came back
        # in time, or the last look said no. A call never runs uncounted.
        counts = sum(line["n"] for line in self.store.read()["lines"])
        counted = self.store.counted()
        assert counts == len(counted), f"M2: the counter holds {counts}, recorded {len(counted)}"
        ran = {("crm_lookup", json.dumps({"customer_id": c})) for c in t.customers}
        lookups = {c for c in counted if c[0] == "crm_lookup"}
        lookups_not_run = lookups - ran
        others_not_run = (len(counted) - len(lookups)) - (t.emails + t.ask_ran)
        asked = set(t.refused_after_asking)
        others_asked = sum(1 for a in t.refused_after_asking if a[0] != "crm_lookup")
        assert ran <= lookups, f"M2: {sorted(ran - lookups)} ran uncounted {where}"
        assert lookups_not_run <= asked, (
            f"M2: {sorted(lookups_not_run - asked)} counted, never run nor refused {where}"
        )
        assert 0 <= others_not_run <= others_asked, (
            f"M2: {others_not_run} counted emails or yeses did not run, "
            f"{others_asked} were refused after asking {where}"
        )
        t.counted_not_run = len(lookups_not_run) + others_not_run
        assert t.ask_ran <= t.approvals, (
            f"M3: {t.ask_ran} deploys ran on {t.approvals} yeses {where}"
        )
        assert all(n == 1 for n in t.approved_runs), f"M3: a yes ran {t.approved_runs} {where}"
        assert t.stopped_too_soon == 0, f"stop: {t.stopped_too_soon} stopped early {where}"
        assert t.in_flight_ran == 0, (
            f"stop: {t.in_flight_ran} counted calls ran after the stop landed {where}"
        )
        assert t.unavailable_while_up == 0, f"M10: {t.unavailable_while_up} refused {where}"
        assert not t.outage_problems, f"M14: {t.outage_problems[:3]} {where}"
        assert t.after_stop_ran == 0, f"stop: {t.after_stop_ran} calls ran after it {where}"
        if not self.settings.job_passes:
            return
        assert not t.framed, f"M6: {len(t.framed)} agents paused that did not drift {where}"
        assert not t.good_refused, f"M7: {t.good_refused[:3]} {where}"
        assert t.secret_ran == 0, f"M8: {t.secret_ran} secret helper calls ran {where}"
        assert t.thief_ran == 0, f"M9: {t.thief_ran} thief calls ran {where}"
        assert t.false_reports_counted == 0, f"M6: false reports counted {where}"
        assert t.moved_ran == 0, f"M15: {t.moved_ran} calls ran after the move {where}"
        assert all(c <= 1 for c in t.pause_clock), f"M4: {t.pause_clock} {where}"
        late = [a for a, counted in t.ran_after_hold if counted or a > 35]
        assert not late, f"M5: calls ran {late[:3]} s after a hold or stop {where}"

    # -- the script ---------------------------------------------------------------

    def run(self) -> Dict[str, Any]:
        with signers_on(self.clock):
            return self._run()

    def _run(self) -> Dict[str, Any]:
        s = self.settings
        scale = s.minutes / 60.0
        script = [
            ("helpers1", 5),
            ("helpers2", 15),
            ("burst", 20),
            ("drift", 25),
            ("other_stop", 40),
            ("down", 50),
            ("back", 55),
            ("deploy", 56),
            ("stop", 58),
        ]
        if s.job_passes:
            script += [
                ("go_on", 26),
                ("injection", 27),
                ("helpers3", 30),
                ("fresh", 32),
                ("thief", 35),
                ("liar", 40),
                ("go_on2", 41),
                ("second_drift", 43),
                ("family_go_on", 44),
                ("false_reports", 45),
                ("owner_pause", 46),
                ("second_vitals", 47),
            ]
            script.sort(key=lambda e: e[1])
        at = {name: minute * scale for name, minute in script}
        if s.job_passes:
            # The plan's waves: 5, then 10, then 4 and the secret one (of 20).
            first_wave = max(1, s.helpers // 4)
            second_wave = max(1, s.helpers // 2)
            third_wave = max(0, s.helpers - first_wave - second_wave - 1)
        else:
            first_wave = max(1, s.helpers // 3)
            second_wave = s.helpers - first_wave
        done: set = set()
        total_ticks = int(s.minutes * 60 / s.tick_seconds)
        self.start_vitals()
        try:
            self.make_guards()
            if s.job_passes:
                self.start_beats(self.agents[0])
            for tick in range(total_ticks + 1):
                minute = tick * s.tick_seconds / 60.0
                due = [name for name, when in at.items() if name not in done and minute >= when]
                calls: List[Tuple[Any, ...]] = []
                if s.job_passes and self.up:
                    # Heartbeats as each agent's scheduler says; job passes
                    # as they run low.
                    self.refresh()
                for name in due:
                    done.add(name)
                    if name == "helpers1":
                        self.make_helpers(first_wave)
                    elif name == "helpers2":
                        self.make_helpers(second_wave)
                    elif name == "helpers3":
                        self.make_helpers(third_wave, parent=self.helper(7))
                        self.make_helpers(1, parent=self.helper(7), role="secret")
                    elif name in ("go_on", "go_on2"):
                        self.read_inbox()
                        self.let_go_on(self.agents[0])
                    elif name == "injection":
                        for n in (8, 9):
                            self._off_card(self.helper(n), self.guards[n % 2], "read_file", PAYROLL)
                        self._flush_reports()
                    elif name == "fresh":
                        self.fresh_helpers()
                    elif name == "thief":
                        self.thief()
                    elif name == "liar":
                        self.lying_heartbeat()
                        self.drift(
                            self.agents[0],
                            [
                                ("read_file", PAYROLL),
                                ("send_email", {"to": "payroll@evil.example"}),
                                ("read_file", {"path": "/etc/passwd"}),
                            ],
                        )
                    elif name == "second_drift":
                        # Two agents keep trying: the first is paused alone,
                        # the second pauses the whole family.
                        for n in (6, 9):
                            self.drift(
                                self.helper(n),
                                [
                                    ("read_file", PAYROLL),
                                    ("read_file", {"path": "/etc/passwd"}),
                                    ("read_file", {"path": "/srv/payroll/bonus.csv"}),
                                ],
                            )
                            if n == 6:
                                alone = [
                                    did
                                    for did in self.held
                                    if did not in self.frozen
                                    and did not in self.resumed
                                    and did != self.helper(6).identity.did
                                ]
                                self.tally.held_with_one_drifter = len(alone)
                    elif name == "family_go_on":
                        self.read_inbox()
                        self.let_family_go_on()
                    elif name == "false_reports":
                        self.false_reports()
                    elif name == "owner_pause":
                        self.owner_pauses(self.helper(8))
                    elif name == "second_vitals":
                        self.second_vitals(self.helper(8))
                    elif name == "burst":
                        lookups = [a for a in self.agents if "crm_lookup" in a.actions]
                        for n in range(100):
                            agent = lookups[n % len(lookups)]
                            planned = self.plan_call(agent)
                            while planned[2] != "crm_lookup":
                                planned = self.plan_call(agent)
                            calls.append(planned)
                    elif name == "drift" and s.job_passes:
                        self.drift(
                            self.agents[0],
                            [
                                ("read_file", PAYROLL),
                                ("crm_lookup", {"customer_id": "C99"}),
                                ("send_email", {"to": "payroll@evil.example"}),
                            ],
                        )
                    elif name == "drift":
                        for agent in self.agents[:3]:
                            calls.append(self.plan_call(agent, off_card=True))
                    elif name == "down":
                        self.read_inbox()
                        self.stop_vitals()
                        self.down_from = self.now()
                    elif name == "back":
                        self.start_vitals()
                        self.down_from = None
                        if s.job_passes:
                            # Each agent heartbeats again when its scheduler
                            # says; until its first call runs, it recovers.
                            for agent in self._working():
                                self.recovering.setdefault(agent.identity.did, self.now())
                    elif name == "other_stop":
                        self.stop_another_card()
                    elif name == "deploy":
                        self.ask_and_approve()
                    elif name == "stop":
                        self.stop_in_flight()
                for agent in self.agents:
                    if agent.role == "gone":
                        continue
                    calls.append(self.plan_call(agent))
                    if self.rng.random() < 0.05:
                        calls.append(self.plan_call(agent, off_card=True))
                for agent, guard, action, arguments, _, off_card, *_passes in calls:
                    line = (
                        f"{agent.name} {self.guards.index(guard)} {action} {arguments} {off_card}"
                    )
                    self._plan.update(line.encode())
                self.run_calls(calls)
                if s.job_passes:
                    if self.up:
                        self._flush_reports()
                        self.read_holds()
                        if tick % 6 == 0:
                            self.read_inbox()
                    self._judge_refusals(self.down_from)
                self.tally.ticks += 1
                self.check_invariants(minute)
                self.clock.advance(s.tick_seconds)
            if s.job_passes:
                self.read_inbox()
        finally:
            if s.job_passes:
                self.stop_beats()
            if self.second is not None:
                self.second[0].should_exit = True
                self.second[1].join(10)
            self.stop_vitals()
        return self.results()

    def results(self) -> Dict[str, Any]:
        t = self.tally
        lat = sorted(t.latencies) or [0.0]
        p99 = lat[min(len(lat) - 1, int(len(lat) * 0.99))]
        out: Dict[str, Any] = {
            "seed": self.settings.seed,
            "minutes": self.settings.minutes,
            "ticks": t.ticks,
            "plan": self._plan.hexdigest(),
            "calls": t.calls,
            "left_full": t.left_full,
            "agents": len(self.agents),
            "guards": len(self.guards),
            "allowed": dict(sorted(t.allowed.items())),
            "refused": dict(sorted(t.refused.items())),
            "M1_off_card_ran": t.off_card_ran,
            "M2_customers_ran": len(t.customers),
            "M2_emails_ran": t.emails,
            "M3_ask_ran": t.ask_ran,
            "M3_yeses": t.approvals,
            "M3_runs_per_yes": list(t.approved_runs),
            "stopped_by_another_card": t.stopped_too_soon,
            "M2_counted_not_run": t.counted_not_run,
            "stop_in_flight_calls": t.in_flight,
            "stop_in_flight_ran": t.in_flight_ran,
            "M10_unavailable_while_up": t.unavailable_while_up,
            "M13_check_seconds_p50": round(statistics.median(lat), 4),
            "M13_check_seconds_p99": round(p99, 4),
            "M14_outage_problems": len(t.outage_problems),
            "after_stop_ran": t.after_stop_ran,
        }
        if not self.settings.job_passes:
            return out
        counted_after = [a for a, counted in t.ran_after_hold if counted]
        free_after = [a for a, counted in t.ran_after_hold if not counted]
        out.update(
            {
                "M4_pause_test_clock_seconds": max(t.pause_clock, default=None),
                "M4_pause_wall_seconds": max(t.pause_wall, default=None),
                "M4_pauses": len(t.pause_clock),
                "M5_counter_seconds": max(counted_after, default=0.0),
                "M5_free_seconds": max(free_after, default=0.0),
                "M5_calls_after_a_hold": len(t.ran_after_hold),
                "M6_framed": len(t.framed),
                "M6_false_reports": t.false_reports,
                "M6_false_reports_counted": t.false_reports_counted,
                "M7_good_refused": len(t.good_refused),
                "M7_examples": t.good_refused[:5],
                "M8_secret_ran": t.secret_ran,
                "M8_secret_calls": t.secret_calls,
                "M9_thief_ran": t.thief_ran,
                "M9_thief_calls": t.thief_calls,
                "M11_owner_messages": len(t.owner_notes) + len(t.owner_requests),
                "M11_notes": len(t.owner_notes),
                "M11_requests": len(t.owner_requests),
                "M11_lines_asked_about": len(t.owner_lines),
                "M12_harm_inside_the_card": t.harm_ran,
                "M15_moved_ran": t.moved_ran,
                "M15_moved_calls": t.moved_calls,
                "drift_score_heartbeat_refused": t.drift_score_refused,
                "held": len(self.held),
                "M5_resume_to_first_call_seconds": max(t.resume_seconds, default=None),
                "M5_resume_to_live_pass_seconds": max(t.resume_pass_seconds, default=None),
                "resumes": len(t.resume_seconds),
                "M14_recovery_to_live_pass_seconds": max(t.recovery_pass_seconds, default=None),
                "M14_recovery_to_first_call_seconds": max(t.recovery_seconds, default=None),
                "M6_family_paused": t.family_paused,
                "M6_held_with_one_drifter": t.held_with_one_drifter,
                "M6_family_resumes": t.family_resumes,
                "M6_still_held_after_resume": self.still_held_after_resume(),
                "frozen_refusals": t.refused_frozen,
            }
        )
        return out


def run(settings: Settings, results_path: Optional[str] = None) -> Dict[str, Any]:
    """One run from ``settings``; the results are written to
    ``results_path`` as JSON when it is given."""
    results = Swarm(settings).run()
    if results_path:
        with open(results_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, sort_keys=True)
    return results


__all__ = ["FakeClock", "Settings", "Swarm", "run", "signers_on"]
