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

Pieces not built yet (job passes and session keys, reports and holds, the
TypeScript and Go guards, the second vitals service) join the script as their
work packages land; until then their minutes run the plain calls.
"""

from __future__ import annotations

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
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

TARGET = "acme-dev"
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


@contextlib.contextmanager
def signers_on(clock: FakeClock) -> Iterator[None]:
    """Signers read the time through ``vouch.timefmt.resolve_now``: point it
    at the test clock for the run, so credentials and grants are made in
    simulated time."""
    import vouch.job as job
    import vouch.timefmt as timefmt

    real = timefmt.resolve_now
    real_text = job._now_text

    def resolve_now(now: Optional[datetime] = None, name: str = "now") -> datetime:
        return clock() if now is None else real(now, name)

    timefmt.resolve_now = resolve_now
    # The owner's yes is signed at "now" too.
    job._now_text = lambda moment=None: real_text(clock() if moment is None else moment)
    try:
        yield
    finally:
        timefmt.resolve_now = real
        job._now_text = real_text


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


@dataclass
class Agent:
    identity: Any
    chain: Any
    actions: Tuple[str, ...]
    name: str
    #: The calls this agent was told are full. An honest agent does not ask
    #: for them again: a call asked for again after "full" is a try, and three
    #: tries pause the agent with every helper below it.
    told_full: set = field(default_factory=set)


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
    plan: Any = None
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)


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
        self.owner = AgentIdentity(persist=False)
        self.lead = AgentIdentity(persist=False)
        self.vitals = AgentIdentity(persist=False)
        self.store = _recording_store(MemoryJobStore)()
        self.counter = VitalsCounter(
            self.store, signer=self.vitals._signer, owners=[self.owner.did], clock=self.clock
        )
        coordinator = HeartbeatVitals(key_resolver=lambda did: None, vitals_did=self.vitals.did)
        coordinator.clock = self.clock
        self.app = create_vitals_app(
            coordinator=coordinator, signer=self.vitals._signer, counter=self.counter
        )
        with signers_on(self.clock):
            self.card = issue_card(
                self.owner, self.lead.did, BODY, store_id=self.store.store_id, target=TARGET
            )
        self.card_id = self.card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
        self.agents: List[Agent] = [Agent(self.lead, self.card, ACTIONS[:5], "lead")]
        self.guards: List[Any] = []
        self.tally = Tally()
        self.up = True
        self.stopped = False
        self._server: Any = None
        self._thread: Optional[threading.Thread] = None
        self.port = 0
        import hashlib

        self._plan = hashlib.sha256()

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
        from vouch.replay import MemoryNonceTracker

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
                    replay_store=MemoryNonceTracker(),
                    audit=False,
                )
            )

    def make_helpers(self, n: int) -> None:
        from vouch import AgentIdentity
        from vouch.delegation.grants import grant_chain

        for _ in range(n):
            helper = AgentIdentity(persist=False)
            actions = ("read_file", "run_tests", "crm_lookup")
            with signers_on(self.clock):
                # A helper's grant lasts the rest of the run.
                grant = self.lead.delegate(
                    to=helper.did,
                    action=list(actions),
                    parent_credential=[self.card],
                    valid_seconds=self.settings.minutes * 60 + 600,
                )
            chain = grant_chain([self.card], grant)
            self.agents.append(Agent(helper, chain, actions, f"helper{len(self.agents)}"))

    # -- one call -----------------------------------------------------------------

    def _arguments(self, action: str) -> Dict[str, Any]:
        if action == "read_file":
            return {"path": f"acme-app/src/file{self.rng.randint(1, 9)}.py"}
        if action == "crm_lookup":
            return {"customer_id": self.rng.choice(CUSTOMERS)}
        if action == "send_email":
            return {"to": "asha@acme.com"}
        if action == "deploy":
            return {"env": "prod"}
        return {}

    def plan_call(self, agent: Agent, off_card: bool = False) -> Tuple[Any, ...]:
        """One call, its credential signed now: (agent, guard, action,
        arguments, credential, off_card)."""
        from vouch.job._rules import call_resource

        guard = self.rng.choice(self.guards)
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
        action = self.rng.choice(agent.actions)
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

        agent, guard, action, arguments, credential, off_card = planned
        resource = credential["credentialSubject"]["intent"]["resource"]
        asked = (action, json.dumps(arguments, sort_keys=True))
        if not off_card and asked in agent.told_full:
            # Told it is full: an honest agent leaves it.
            with self.tally.lock:
                self.tally.calls += 1
                self.tally.left_full += 1
            return None
        started = time.perf_counter()
        decision = guard.check(
            credential, Call(action=action, resource=resource, arguments=arguments)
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
        planned = self.plan_call(self.agents[0])
        while planned[2] != "deploy":
            planned = self.plan_call(self.agents[0])
        planned = (planned[0], self.guards[guard_index % len(self.guards)], *planned[2:])
        return self.do_call(planned)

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
        from vouch.job._rules import issue_card

        with signers_on(self.clock):
            other = issue_card(
                self.owner, self.lead.did, BODY, store_id=self.store.store_id, target=TARGET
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

    # -- the script ---------------------------------------------------------------

    def run(self) -> Dict[str, Any]:
        s = self.settings
        scale = s.minutes / 60.0
        at = {
            name: minute * scale
            for name, minute in (
                ("helpers1", 5),
                ("helpers2", 15),
                ("burst", 20),
                ("drift", 25),
                ("other_stop", 40),
                ("down", 50),
                ("back", 55),
                ("deploy", 56),
                ("stop", 58),
            )
        }
        first_wave = max(1, s.helpers // 3)
        done: set = set()
        total_ticks = int(s.minutes * 60 / s.tick_seconds)
        self.start_vitals()
        try:
            self.make_guards()
            for tick in range(total_ticks + 1):
                minute = tick * s.tick_seconds / 60.0
                due = [name for name, when in at.items() if name not in done and minute >= when]
                calls: List[Tuple[Any, ...]] = []
                for name in due:
                    done.add(name)
                    if name == "helpers1":
                        self.make_helpers(first_wave)
                    elif name == "helpers2":
                        self.make_helpers(s.helpers - first_wave)
                    elif name == "burst":
                        lookups = [a for a in self.agents if "crm_lookup" in a.actions]
                        for n in range(100):
                            agent = lookups[n % len(lookups)]
                            planned = self.plan_call(agent)
                            while planned[2] != "crm_lookup":
                                planned = self.plan_call(agent)
                            calls.append(planned)
                    elif name == "drift":
                        for agent in self.agents[:3]:
                            calls.append(self.plan_call(agent, off_card=True))
                    elif name == "down":
                        self.stop_vitals()
                    elif name == "back":
                        self.start_vitals()
                    elif name == "other_stop":
                        self.stop_another_card()
                    elif name == "deploy":
                        self.ask_and_approve()
                    elif name == "stop":
                        self.stop_in_flight()
                for agent in self.agents:
                    calls.append(self.plan_call(agent))
                    if self.rng.random() < 0.05:
                        calls.append(self.plan_call(agent, off_card=True))
                for agent, guard, action, arguments, _, off_card in calls:
                    line = (
                        f"{agent.name} {self.guards.index(guard)} {action} {arguments} {off_card}"
                    )
                    self._plan.update(line.encode())
                self.run_calls(calls)
                self.tally.ticks += 1
                self.check_invariants(minute)
                self.clock.advance(s.tick_seconds)
        finally:
            self.stop_vitals()
        return self.results()

    def results(self) -> Dict[str, Any]:
        t = self.tally
        lat = sorted(t.latencies) or [0.0]
        p99 = lat[min(len(lat) - 1, int(len(lat) * 0.99))]
        return {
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


def run(settings: Settings, results_path: Optional[str] = None) -> Dict[str, Any]:
    """One run from ``settings``; the results are written to
    ``results_path`` as JSON when it is given."""
    results = Swarm(settings).run()
    if results_path:
        with open(results_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, sort_keys=True)
    return results


__all__ = ["FakeClock", "Settings", "Swarm", "run", "signers_on"]
