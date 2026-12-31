"""Several servers and the outage drills for a job counted at one vitals service.

Three guards, each a server of its own with its own replay store, count one
job card at one vitals service. The drills:

1. one count across the three: a limit of 20 lets exactly 20 through, and a
   signed call shown at two of them counts once;
2. a guard that counts somewhere else refuses the card's calls;
3. the counter goes down and comes back: while down every call is refused,
   free ones too, and after it is back the limit still holds exactly;
4. vitals goes offline: job calls are refused at once, and a line that needs
   a live pass is refused 35 seconds after the last pass began;
5. the stop: how long until each of the three guards refuses, timed.

``VOUCH_DRILL_TIMES`` names a file the stop drill writes its times to.
"""

from __future__ import annotations

import contextlib
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from test_vitals_count import Job, check, counted, free_port  # noqa: E402
from test_vitals_stop_approve import owner_store  # noqa: E402
from vouch import AgentIdentity  # noqa: E402
from vouch.guard import Call, Guard  # noqa: E402
from vouch.heartbeat.session import HeartbeatSession  # noqa: E402
from vouch.heartbeat.vitals import HeartbeatVitals  # noqa: E402
from vouch.job import MemoryJobStore, sign_stop  # noqa: E402
from vouch.servers.vitals.count import VitalsCounter  # noqa: E402
from vouch.servers.vitals.server import create_vitals_app  # noqa: E402

LIMIT = 20
GUARDS = 3


@contextlib.contextmanager
def serving_on(app: Any, port: int) -> Iterator[str]:
    """Run the app on ``port``; stopping it is the outage."""
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.05)
        assert server.started, "the vitals service did not start"
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(10)


def _guards(job: Job, url: str) -> List[Guard]:
    return [job.guard(url) for _ in range(GUARDS)]


def _lookup(job: Job, guard: Guard, n: int) -> Any:
    customer = f"C{n}"
    return check(
        guard, job.sign("crm_lookup", customer_id=customer), "crm_lookup", customer_id=customer
    )


# ---------------------------------------------------------------------------
# 1. One count across three servers
# ---------------------------------------------------------------------------


def test_three_servers_share_one_limit_and_one_use_of_each_call():
    # The 100 lookups are one burst, all signed before the agent hears the
    # line is full. However long the burst takes to land, none of it is a try.
    job = Job()
    port = free_port()
    with serving_on(job.app, port) as url:
        guards = _guards(job, url)
        burst = [job.sign("crm_lookup", customer_id=f"C{n}") for n in range(100)]

        def land(n: int) -> Any:
            return check(guards[n % GUARDS], burst[n], "crm_lookup", customer_id=f"C{n}")

        with ThreadPoolExecutor(max_workers=12) as pool:
            decisions = list(pool.map(land, range(100)))
        assert not job.counter.pauses.active()
        allowed = [d for d in decisions if d.allowed]
        assert len(allowed) == LIMIT
        assert counted(job) == LIMIT
        # One signed call shown at two servers is one call.
        email = job.sign("send_email", to="asha@acme.com")
        first = check(guards[0], email, "send_email", to="asha@acme.com")
        again = check(guards[1], email, "send_email", to="asha@acme.com")
        assert first.allowed and not again.allowed
        assert counted(job) == LIMIT + 1


# ---------------------------------------------------------------------------
# 2. A guard that counts somewhere else
# ---------------------------------------------------------------------------


def test_a_guard_that_counts_somewhere_else_refuses_the_cards_calls():
    job = Job()
    other_vitals = AgentIdentity(persist=False)
    other = VitalsCounter(MemoryJobStore(), signer=other_vitals._signer, owners=[job.owner.did])
    other_app = create_vitals_app(
        coordinator=HeartbeatVitals(key_resolver=lambda did: None, vitals_did=other_vitals.did),
        signer=other_vitals._signer,
        counter=other,
    )
    with serving_on(job.app, free_port()) as url, serving_on(other_app, free_port()) as wrong:
        right = job.guard(url)
        # Pointed at another vitals service, trusting the right DID.
        at_wrong_address = job.guard(wrong)
        # Pointed at another vitals service, trusting it.
        wrong_counter = job.guard(wrong, vitals=other_vitals.did, store_id=other.store_id)
        for guard in (at_wrong_address, wrong_counter):
            for action, args in (("crm_lookup", {"customer_id": "C1"}), ("run_tests", {})):
                decided = check(guard, job.sign(action, **args), action, **args)
                assert not decided.allowed, (action, decided)
        assert _lookup(job, right, 1).allowed
    assert counted(job) == 1


# ---------------------------------------------------------------------------
# 3. The counter down and back
# ---------------------------------------------------------------------------


def test_the_counter_down_and_back_never_lets_the_limit_be_passed():
    job = Job()
    port = free_port()
    url = f"http://127.0.0.1:{port}"
    guards = _guards(job, url)
    n = 0
    with serving_on(job.app, port):
        for _ in range(12):
            assert _lookup(job, guards[n % GUARDS], n).allowed
            n += 1
    # Down: every call is refused at every guard, free ones too, and
    # nothing is counted.
    for guard in guards:
        assert _lookup(job, guard, n).code == "job_store_unavailable"
        assert check(guard, job.sign("run_tests"), "run_tests").code == "job_store_unavailable"
        n += 1
    assert counted(job) == 12
    # Back on the same address, with the same store: the limit holds.
    with serving_on(job.app, port):
        # One burst, all signed before any of it is answered.
        burst = {m: job.sign("crm_lookup", customer_id=f"C{m}") for m in range(n, n + 40)}

        def land(m: int) -> Any:
            return check(guards[m % GUARDS], burst[m], "crm_lookup", customer_id=f"C{m}")

        with ThreadPoolExecutor(max_workers=9) as pool:
            later = list(pool.map(land, range(n, n + 40)))
        assert sum(d.allowed for d in later) == LIMIT - 12
        assert {d.code for d in later if not d.allowed} == {"job_full"}
        assert check(guards[0], job.sign("run_tests"), "run_tests").allowed
    assert counted(job) == LIMIT


# ---------------------------------------------------------------------------
# 4. Vitals offline
# ---------------------------------------------------------------------------


class _Clock:
    def __init__(self) -> None:
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def __call__(self) -> datetime:
        return self.now


@pytest.mark.parametrize("skew", [None, 5, 30, 120])
def test_vitals_offline_refuses_job_calls_at_once_and_pass_lines_within_35_seconds(skew):
    """A pass line stops 35 seconds after its last 30-second live pass.

    A live pass is given at most 5 seconds of clock drift, whatever the
    guard's ``credential.clockSkew`` (default 30 seconds) says.
    """
    clock = _Clock()
    job = Job()
    agent = AgentIdentity(persist=False)
    # The vitals service gives 30-second live passes, the length of a job pass.
    job.app = create_vitals_app(
        coordinator=HeartbeatVitals(
            key_resolver=lambda did: did.split(":", 2)[2] if did.startswith("did:key:") else None,
            vitals_did=job.vitals.did,
            live_pass_valid_seconds=30,
            clock=clock,
        ),
        signer=job.vitals._signer,
        counter=job.counter,
    )
    pay_guard = Guard(
        {
            "version": 1,
            "target": "bank",
            "trust": {"issuers": [agent.did]},
            "rules": [{"did": agent.did, "allow": [{"action": "pay", "resource": "accounts/7"}]}],
            "heartbeat": {"vitals": [job.vitals.did]},
            "freshness": {"tiers": {"routine": {"requireSession": True}}},
            **({} if skew is None else {"credential": {"clockSkew": f"{skew}s"}}),
        },
        clock=clock,
    )

    def pay(live_pass: Dict[str, Any]) -> Any:
        credential = agent.sign(action="pay", target="bank", resource="accounts/7")
        return pay_guard.check(
            credential, Call(action="pay", resource="accounts/7", live_pass=live_pass)
        )

    session = HeartbeatSession(subject_did=agent.did, signer=agent._signer, audience=job.vitals.did)
    port = free_port()
    with serving_on(job.app, port) as url:
        import httpx

        reply = httpx.post(f"{url}/heartbeat", json=session.build_request(now=clock()).to_dict())
        assert reply.status_code == 200, reply.text
        live_pass = reply.json()["livePass"]
        guards = _guards(job, url)
        assert all(check(g, job.sign("run_tests"), "run_tests").allowed for g in guards)
        assert pay(live_pass).allowed
    # Offline. Job calls: refused at once, at every guard.
    for guard in guards:
        assert check(guard, job.sign("run_tests"), "run_tests").code == "job_store_unavailable"
    # A line that needs a live pass works on the last pass, then stops.
    start = clock.now
    last_allowed = 0
    for second in range(0, 91):
        clock.now = start + timedelta(seconds=second)
        if pay(live_pass).allowed:
            last_allowed = second
    assert last_allowed == 35, last_allowed


# ---------------------------------------------------------------------------
# 5. The stop, timed at each of three guards
# ---------------------------------------------------------------------------


def test_the_stop_reaches_each_of_three_guards_and_is_timed():
    job = Job()
    times: Dict[str, Any] = {}
    with serving_on(job.app, free_port()) as url:
        guards = _guards(job, url)
        assert all(_lookup(job, g, i).allowed for i, g in enumerate(guards))
        sent = time.monotonic()
        owner_store(job, url).stop(sign_stop(job.owner, job.card), job.card)
        confirmed = time.monotonic()
        times["stop_confirmed_s"] = round(confirmed - sent, 4)
        for i, guard in enumerate(guards):
            for kind, decide in (
                ("limited", lambda g=guard, i=i: _lookup(job, g, 100 + i)),
                ("free", lambda g=guard: check(g, job.sign("run_tests"), "run_tests")),
            ):
                decided = decide()
                assert decided.code == "job_stopped", decided
                times[f"guard{i + 1}_{kind}_refused_after_s"] = round(
                    time.monotonic() - confirmed, 4
                )
    # Immediate at the counter: each guard's very next call is refused, so
    # the time is that of one call, well under a second on any machine.
    for name, seconds in times.items():
        assert seconds < 5, (name, seconds)
    out = os.environ.get("VOUCH_DRILL_TIMES")
    if out:
        with open(out, "w", encoding="utf-8") as f:
            json.dump(times, f, indent=2)
