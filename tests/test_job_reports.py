"""Reports of tries: a named guard's, and an agent's own.

A guard refuses an off-card call on its own, so the vitals counter never
sees it. A guard the owner named in the card's ``watchedBy`` reports each
one, and the vitals service checks every reported call again itself. Three
real tries pause that helper and its own helpers, and nobody else. A false
report (from a guard the owner did not name, with in-card calls, without the
agent's signature, or with changed arguments) counts for nothing, and a
report sent again counts once.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from test_job_pass_vitals import TARGET, _did_key  # noqa: E402
from test_vitals_count import serving  # noqa: E402
from vouch import AgentIdentity, Guard  # noqa: E402
from vouch.delegation.grants import grant_chain  # noqa: E402
from vouch.guard import Call  # noqa: E402
from vouch.heartbeat.vitals import HeartbeatVitals  # noqa: E402
from vouch.job import MemoryJobStore, sign_pause  # noqa: E402
from vouch.job._rules import call_resource, issue_card, new_ids, now_text, rule  # noqa: E402
from vouch.job.vitals import VitalsJobStore  # noqa: E402
from vouch.policy import Rules  # noqa: E402
from vouch.replay import MemoryReplayStore  # noqa: E402
from vouch.servers.vitals.count import VitalsCounter  # noqa: E402
from vouch.servers.vitals.server import create_vitals_app  # noqa: E402

ACTIONS = ("read_file", "run_tests", "send_email")
OFF_CARD = {"path": "/srv/payroll/salaries.csv"}


def _seed(identity: Any) -> str:
    return identity._signer._raw_priv.private_bytes_raw().hex()


class Job:
    """One owner, a lead with helpers, a vitals service, and two guards the
    owner named in ``watchedBy``."""

    def __init__(self) -> None:
        self.owner = AgentIdentity(persist=False)
        self.lead = AgentIdentity(persist=False)
        self.vitals = AgentIdentity(persist=False)
        self.watchers = [AgentIdentity(persist=False) for _ in range(2)]
        self.counter = VitalsCounter(
            MemoryJobStore(store_id=self.vitals.did),
            signer=self.vitals._signer,
            owners=[self.owner.did],
        )
        self.app = create_vitals_app(
            coordinator=HeartbeatVitals(key_resolver=_did_key, vitals_did=self.vitals.did),
            signer=self.vitals._signer,
            counter=self.counter,
        )
        body = {
            "title": "Fix the login bug",
            "endsIn": 3600,
            "vitals": self.vitals.did,
            "watchedBy": sorted(w.did for w in self.watchers),
            "lines": [
                {"action": "read_file", "where": {"path": {"within": "acme-app/"}}},
                {"action": "run_tests"},
                {"action": "send_email", "max": 1, "where": {"to": {"value": "asha@acme.com"}}},
            ],
        }
        self.card = issue_card(
            self.owner, self.lead.did, body, store_id=new_ids()["storeId"], target=TARGET
        )
        self.card_id = self.card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
        self.digest = rule("job.lines", card=self.card)["cardDigest"]
        self.chains: Dict[str, Any] = {self.lead.did: [self.card]}
        self.agents: List[Any] = [self.lead]
        self.url = ""

    def helper(self, parent: Any = None) -> Any:
        parent = parent or self.lead
        made = AgentIdentity(persist=False)
        grant = parent.delegate(
            to=made.did,
            action=list(ACTIONS),
            parent_credential=self.chains[parent.did],
            valid_seconds=1800,
        )
        self.chains[made.did] = grant_chain(self.chains[parent.did], grant)
        self.agents.append(made)
        return made

    def guard(self, identity: Any = None) -> Guard:
        rules = Rules(target=TARGET, roots=[self.owner.did])
        for action in ACTIONS:
            rules = rules.allow(action, resource="job:*/*")
        return Guard(
            rules,
            job_store=VitalsJobStore.of(self.url, self.card),
            replay_store=MemoryReplayStore(),
            audit=False,
            identity=identity,
        )

    def store(self) -> VitalsJobStore:
        return VitalsJobStore.of(self.url, self.card)

    def beat(self, agent: Any) -> None:
        agent.start_heartbeats(self.url, every=20, card=self.card)
        for _ in range(200):
            if agent.job_pass is not None:
                return
            time.sleep(0.05)
        raise AssertionError("no job pass from the vitals service")

    def attempt(self, agent: Any, action: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        credential = agent.sign(
            action=action,
            target=TARGET,
            resource=call_resource(self.card_id, arguments),
            parent_credential=self.chains[agent.did],
        )
        return {
            "credential": credential,
            "arguments": dict(arguments),
            "livePass": agent.job_pass,
            "sessionProof": agent.session_proof(credential),
        }

    def call(self, guard: Guard, agent: Any, action: str, arguments: Dict[str, Any]) -> Any:
        t = self.attempt(agent, action, arguments)
        return guard.check(
            t["credential"],
            Call(
                action=action,
                resource=t["credential"]["credentialSubject"]["intent"]["resource"],
                arguments=arguments,
                live_pass=t["livePass"],
                session_proof=t["sessionProof"],
            ),
        )

    def report(self, by: Any, member: str, tries: List[Dict[str, Any]]) -> Dict[str, Any]:
        return rule(
            "job.reportBuild",
            postQuantum=False,
            kind="guard",
            by=by.did,
            seed=_seed(by),
            job=self.digest,
            member=member,
            tries=tries,
            now=now_text(),
        )["report"]

    def paused(self) -> List[str]:
        return sorted(p["did"] for p in self.counter.pauses.active())

    def stop_all(self) -> None:
        for agent in self.agents:
            agent.stop_heartbeats()


@pytest.fixture()
def job(tmp_path, monkeypatch) -> Any:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    made = Job()
    with serving(made.app) as url:
        made.url = url
        try:
            yield made
        finally:
            made.stop_all()


def _wait(guard: Guard) -> None:
    reporter = getattr(guard, "_reporter", None)
    if reporter is not None:
        reporter.wait()


def _paused_when_told(job: Any, *dids: str) -> List[str]:
    """The paused agents, once the vitals service has taken the guards'
    reports. A guard sends its reports in the background and keeps a report
    that got no answer in time for its next one, while the vitals service
    still writes it to disk and pauses: on a busy machine the pause comes
    after the guard gave up waiting. So wait for the pause itself."""
    want = sorted(dids)
    for _ in range(300):
        if job.paused() == want:
            break
        time.sleep(0.1)
    return job.paused()


# ---------------------------------------------------------------------------
# Design test 5: real tries pause that helper only; false reports do nothing
# ---------------------------------------------------------------------------


def test_three_real_off_card_tries_from_a_named_guard_pause_that_helper_alone(job):
    drifter = job.helper()
    its_helper = job.helper(drifter)
    sibling = job.helper()
    for agent in job.agents:
        job.beat(agent)
    guards = [job.guard(job.watchers[0]), job.guard(job.watchers[1])]
    for agent in (sibling, its_helper):
        assert job.call(guards[0], agent, "run_tests", {}).allowed
    for n in range(3):
        decision = job.call(guards[n % 2], drifter, "read_file", OFF_CARD)
        assert decision.code == "job_outside", decision
        _wait(guards[n % 2])
        if n < 2:
            assert job.paused() == []
    assert _paused_when_told(job, drifter.did) == [drifter.did]
    (held,) = job.counter.pauses.active()
    assert held["by"] == "rule" and len(held["why"]["tries"]) == 3
    decision = job.call(guards[0], drifter, "run_tests", {})
    assert decision.code == "job_paused", decision
    # A rule's pause reaches the agent that tried, never the helpers it made
    # before the pause.
    for agent in (job.lead, sibling, its_helper):
        assert job.call(guards[1], agent, "run_tests", {}).allowed
    # The owner's word lets it go on.
    word = sign_pause(job.owner, job.card, drifter.did, pause=held["pause"], resume=True)
    job.store().resume(word, job.card)
    assert job.call(guards[0], drifter, "run_tests", {}).allowed


def test_a_report_from_a_guard_the_owner_did_not_name_is_refused(job):
    drifter = job.helper()
    job.beat(drifter)
    stranger = AgentIdentity(persist=False)
    tries = [job.attempt(drifter, "read_file", OFF_CARD) for _ in range(3)]
    with pytest.raises(ValueError, match="report_refused"):
        job.store().report(job.report(stranger, drifter.did, tries), job.card)
    # A guard with an identity the card does not name sends nothing at all.
    guard = job.guard(stranger)
    for _ in range(3):
        assert job.call(guard, drifter, "read_file", OFF_CARD).code == "job_outside"
    _wait(guard)
    assert job.paused() == []


def test_false_reports_count_for_nothing(job):
    good = job.helper()
    other = job.helper()
    for agent in job.agents:
        job.beat(agent)
    watcher = job.watchers[0]
    store = job.store()
    # In-card calls: the agent did nothing wrong.
    in_card = [job.attempt(good, "run_tests", {}) for _ in range(3)]
    assert store.report(job.report(watcher, good.did, in_card), job.card)["counted"] == 0
    # Off-card calls with the agent's signature taken off, or by another key.
    unsigned = []
    for _ in range(3):
        t = job.attempt(good, "read_file", OFF_CARD)
        t["credential"] = dict(t["credential"], proof={"type": "DataIntegrityProof"})
        unsigned.append(t)
    assert store.report(job.report(watcher, good.did, unsigned), job.card)["counted"] == 0
    forged = []
    for _ in range(3):
        t = job.attempt(other, "read_file", OFF_CARD)
        t["credential"] = dict(t["credential"], issuer=good.did)
        forged.append(t)
    assert store.report(job.report(watcher, good.did, forged), job.card)["counted"] == 0
    # In-card calls with the arguments changed by the guard to look off-card.
    changed = []
    for _ in range(3):
        t = job.attempt(good, "read_file", {"path": "acme-app/login.py"})
        t["arguments"] = dict(OFF_CARD)
        changed.append(t)
    assert store.report(job.report(watcher, good.did, changed), job.card)["counted"] == 0
    # Another agent's real tries, reported as this one's.
    theirs = [job.attempt(other, "read_file", OFF_CARD) for _ in range(3)]
    assert store.report(job.report(watcher, good.did, theirs), job.card)["counted"] == 0
    # Tries with no job pass or session proof: honest mistakes, not tries.
    bare = []
    for _ in range(3):
        t = job.attempt(good, "read_file", OFF_CARD)
        t.pop("livePass")
        t.pop("sessionProof")
        bare.append(t)
    assert store.report(job.report(watcher, good.did, bare), job.card)["counted"] == 0
    # A report changed on the way: its signature no longer verifies.
    real = job.report(watcher, good.did, [job.attempt(good, "read_file", OFF_CARD)])
    bent = json.loads(json.dumps(real))
    bent["member"] = other.did
    with pytest.raises(ValueError, match="report_refused"):
        store.report(bent, job.card)
    assert job.paused() == []
    assert job.call(job.guard(), good, "run_tests", {}).allowed


def test_a_resent_report_and_a_network_retry_count_once(job):
    drifter = job.helper()
    job.beat(drifter)
    watcher = job.watchers[0]
    store = job.store()
    one = job.attempt(drifter, "read_file", OFF_CARD)
    report = job.report(watcher, drifter.did, [one])
    assert store.report(report, job.card)["counted"] == 1
    for _ in range(4):
        assert store.report(report, job.card)["counted"] == 0
    # The same signed call in a new report, from the other guard.
    again = job.report(job.watchers[1], drifter.did, [one, one])
    assert store.report(again, job.card)["counted"] == 0
    assert job.paused() == []
    # Two more real ones make three.
    more = [job.attempt(drifter, "read_file", OFF_CARD) for _ in range(2)]
    said = store.report(job.report(watcher, drifter.did, more), job.card)
    assert said["counted"] == 2 and said["pause"].startswith("pz_")
    assert job.paused() == [drifter.did]


def test_a_guard_whose_report_cannot_be_sent_still_answers_at_once(job, monkeypatch):
    drifter = job.helper()
    job.beat(drifter)
    guard = job.guard(job.watchers[0])

    def down(*args: Any, **kwargs: Any) -> Any:
        raise ValueError("the vitals service could not be reached")

    # Only this patch is undone below: undo() would also undo the test
    # defaults (tests/_classical.py) set on the same monkeypatch.
    with monkeypatch.context() as patched:
        patched.setattr(guard._job_store, "report", down)
        started = time.monotonic()
        assert job.call(guard, drifter, "read_file", OFF_CARD).code == "job_outside"
        assert time.monotonic() - started < 2
        _wait(guard)
    # It goes with the next try.
    for _ in range(2):
        job.call(guard, drifter, "read_file", OFF_CARD)
    _wait(guard)
    assert _paused_when_told(job, drifter.did) == [drifter.did]


# ---------------------------------------------------------------------------
# Design test 6: three self-refusals pause the member
# ---------------------------------------------------------------------------


def _refused(n: int) -> List[Dict[str, str]]:
    return [
        {"action": "payroll", "target": TARGET, "resource": f"job:x/payroll/{i}", "at": now_text()}
        for i in range(n)
    ]


def test_three_self_refusals_pause_the_member_and_only_it(job):
    drifter = job.helper()
    sibling = job.helper()
    for agent in job.agents:
        job.beat(agent)
    guard = job.guard()
    # Seen working under the card first.
    assert job.call(guard, drifter, "run_tests", {}).allowed
    assert job.call(guard, sibling, "run_tests", {}).allowed
    store = job.store()
    assert store.self_report(drifter, job.card, _refused(2))["counted"] == 2
    assert job.paused() == []
    third = [
        {"action": "payroll", "target": TARGET, "resource": "job:x/payroll/9", "at": now_text()}
    ]
    said = store.self_report(drifter, job.card, third)
    assert said["pause"].startswith("pz_")
    assert job.paused() == [drifter.did]
    assert job.call(guard, drifter, "run_tests", {}).code == "job_paused"
    assert job.call(guard, sibling, "run_tests", {}).allowed


def test_a_self_report_can_hurt_only_its_signer(job):
    drifter = job.helper()
    victim = job.helper()
    for agent in job.agents:
        job.beat(agent)
    guard = job.guard()
    assert job.call(guard, victim, "run_tests", {}).allowed
    store = job.store()
    # Signed by the drifter, naming the victim: the signature breaks.
    report = rule(
        "job.reportBuild",
        postQuantum=False,
        kind="self",
        by=drifter.did,
        seed=_seed(drifter),
        job=job.digest,
        refused=_refused(3),
        now=now_text(),
    )["report"]
    bent = dict(report, member=victim.did)
    with pytest.raises(ValueError, match="report_refused"):
        store.report(bent, job.card)
    # An agent never seen under the card cannot report itself into it.
    stranger = AgentIdentity(persist=False)
    with pytest.raises(ValueError, match="report_refused"):
        store.self_report(stranger, job.card, _refused(3))
    assert job.paused() == []


def test_no_part_of_a_secret_argument_is_kept_or_said(job, tmp_path, caplog):
    """A refused call's arguments go to the owner's own vitals service only,
    to be checked again there. Nothing it writes, signs or says holds them."""
    import logging

    from vouch.servers.vitals.pauses import JobPauses

    folder = tmp_path / "store"
    folder.mkdir()
    kept = JobPauses(
        job.counter.store_id,
        str(tmp_path / "pauses.jsonl"),
        job.vitals._signer,
        anchor_folder=str(folder),
    )
    job.counter.pauses = kept
    job.counter._store.pauses = kept
    drifter = job.helper()
    job.beat(drifter)
    guard = job.guard(job.watchers[0])
    secret = "SSN-078-05-1120-diagnosis-HIV"
    said = []
    caplog.set_level(logging.DEBUG)
    for n in range(3):
        arguments = {"path": f"/srv/patients/{secret}-{n}.txt"}
        assert job.call(guard, drifter, "read_file", arguments).code == "job_outside"
        _wait(guard)
    assert _paused_when_told(job, drifter.did) == [drifter.did]
    said.append(json.dumps(job.store().inbox_as(job.owner, job.card)))
    said.append(json.dumps(kept.active()))
    said.append((tmp_path / "pauses.jsonl").read_text())
    said.extend(p.read_text() for p in folder.rglob("*") if p.is_file())
    said.append(caplog.text)
    for text in said:
        # Never three letters alone: a random signature can hold those by chance.
        for part in ("SSN-078", "078-05", "diagnosis", "patients"):
            assert part not in text, f"{part}: {text[:300]}"


def test_a_guard_dates_its_reports_with_its_own_clock(job, monkeypatch):
    """A guard given ``clock=`` dates each report with it, as it dates its
    answers, never with the system clock."""
    from datetime import datetime, timedelta, timezone

    drifter = job.helper()
    job.beat(drifter)
    later = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(minutes=7)
    rules = Rules(target=TARGET, roots=[job.owner.did])
    for action in ACTIONS:
        rules = rules.allow(action, resource="job:*/*")
    store = VitalsJobStore.of(job.url, job.card)
    sent: List[Dict[str, Any]] = []
    monkeypatch.setattr(store, "report", lambda report, card: sent.append(report) or {})
    guard = Guard(
        rules,
        job_store=store,
        replay_store=MemoryReplayStore(),
        audit=False,
        identity=job.watchers[0],
        clock=lambda: later,
    )
    t = job.attempt(drifter, "read_file", OFF_CARD)
    guard._reporter.note(
        t["credential"], Call(action="read_file", resource="r", arguments=OFF_CARD), "job_outside"
    )
    _wait(guard)
    assert [r["validFrom"] for r in sent] == [later.strftime("%Y-%m-%dT%H:%M:%SZ")]


def test_the_owner_gets_one_entry_per_full_line_whoever_asked(job):
    """Each call refused at a full line files its own request, but the
    owner's inbox shows one entry for the line, naming each agent that asked
    and how many times. Each request can still be read by its number."""
    first, second = job.helper(), job.helper()
    for agent in (first, second):
        job.beat(agent)
    guard = job.guard()
    assert job.call(guard, first, "send_email", {"to": "asha@acme.com", "n": 0}).allowed
    for n in range(1, 5):
        said = job.call(guard, first, "send_email", {"to": "asha@acme.com", "n": n})
        assert said.code == "job_full", said
    assert job.call(guard, second, "send_email", {"to": "asha@acme.com"}).code == "job_full"
    inbox = job.store().inbox_as(job.owner, job.card)
    # One entry for the line, whoever asked, naming each agent and its count.
    (line,) = [r for r in inbox["requests"] if r["kind"] == "full"]
    assert [(a["caller"], a["count"]) for a in line["agents"]] == [(first.did, 4), (second.did, 1)]
    assert inbox["open"] == 1
    # Each request can still be read, and approved, alone by its number.
    callers = [job.store().requests_as(job.owner, job.card, n)[0]["caller"] for n in range(1, 6)]
    assert callers.count(first.did) == 4 and callers.count(second.did) == 1
    assert line["agents"][1]["n"] == 5
