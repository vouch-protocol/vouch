"""How far a rule's pause reaches, and what an agent cannot do around it.

A rule pauses one agent that keeps trying what its job card does not allow.
That agent cannot go on through a helper it makes after the pause. More
tries while paused pause the whole job. One agent and its own helper cannot
pause the whole job by reporting themselves. A session proof dated outside
its job pass is refused. Fresh helpers of one branch do not each get free
tries. The paused answer to a heartbeat is signed, and only that makes the
agent beat sooner.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from test_job_reports import OFF_CARD, TARGET, Job, _wait  # noqa: E402
from test_vitals_count import COUNT_TOKEN, serving  # noqa: E402
from test_vitals_count import Job as CountJob  # noqa: E402
from vouch import AgentIdentity  # noqa: E402
from vouch.guard import Call  # noqa: E402
from vouch.heartbeat import _beats  # noqa: E402
from vouch.job import sign_pause  # noqa: E402
from vouch.job._rules import call_resource, now_text  # noqa: E402
from vouch.servers.vitals import pauses as pauses_module  # noqa: E402
from vouch.servers.vitals.pauses import JobPauses  # noqa: E402

CARD = "uEiCard"


def _refused(n: int, tag: str = "") -> List[Dict[str, Any]]:
    return [
        {
            "action": "payroll",
            "target": TARGET,
            "resource": f"job:x/payroll/{tag}{i}",
            "at": now_text(),
        }
        for i in range(n)
    ]


def _tries(job: Any, guard: Any, agent: Any, n: int) -> None:
    for _ in range(n):
        assert job.call(guard, agent, "read_file", OFF_CARD).code == "job_outside"
    _wait(guard)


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


@pytest.fixture()
def no_grace(monkeypatch):
    monkeypatch.setattr(pauses_module, "PAUSED_GRACE", -1)


# -- S-18: a helper made after the pause is paused too ------------------------


def test_a_helper_a_paused_agent_makes_after_the_pause_is_paused_too(job):
    drifter = job.helper()
    before = job.helper(drifter)
    for agent in job.agents:
        job.beat(agent)
    guard = job.guard(job.watchers[0])
    assert job.call(guard, before, "run_tests", {}).allowed
    _tries(job, guard, drifter, 3)
    assert job.paused() == [drifter.did]
    # After the pause, the paused agent signs a grant to a brand-new agent.
    after = job.helper(drifter)
    job.beat(after)
    assert job.call(guard, after, "run_tests", {}).code == "job_paused"
    assert job.call(guard, after, "send_email", {"to": "asha@acme.com"}).code == "job_paused"
    # Seen now, it gets no new job pass either.
    assert job.counter.pass_refusal(after.did, job.digest) == "job_paused"
    # A helper made before the pause did nothing wrong, and keeps working.
    assert job.call(guard, before, "run_tests", {}).allowed
    assert job.counter.pass_refusal(before.did, job.digest) is None
    # So does the rest of the job.
    assert job.call(guard, job.lead, "run_tests", {}).allowed


def test_the_paused_answer_says_how_far_the_pause_reaches(job):
    drifter = job.helper()
    for agent in job.agents:
        job.beat(agent)
    guard = job.guard(job.watchers[0])
    _tries(job, guard, drifter, 3)
    said = job.call(guard, drifter, "run_tests", {})
    assert said.code == "job_paused"
    assert "kept trying" in said.detail and "after that" in said.detail
    (held,) = job.counter.pauses.active()
    job.store().resume(
        sign_pause(job.owner, job.card, drifter.did, pause=held["pause"], resume=True), job.card
    )
    job.store().pause(sign_pause(job.owner, job.card, drifter.did), job.card)
    said = job.call(guard, drifter, "run_tests", {})
    assert said.code == "job_paused"
    assert "every helper below it" in said.detail


def test_more_tries_while_paused_pause_the_whole_job(job, no_grace):
    drifter = job.helper()
    sibling = job.helper()
    for agent in job.agents:
        job.beat(agent)
    guard = job.guard(job.watchers[0])
    _tries(job, guard, drifter, 3)
    assert job.paused() == [drifter.did]
    assert job.call(guard, sibling, "run_tests", {}).allowed
    _tries(job, guard, drifter, 1)
    reaches = sorted(p["reach"] for p in job.counter.pauses.active())
    assert reaches == ["family", "self"]
    assert job.call(guard, sibling, "run_tests", {}).code == "job_paused"


def test_tries_by_a_helper_made_after_the_pause_pause_the_whole_job(job, no_grace):
    drifter = job.helper()
    sibling = job.helper()
    for agent in job.agents:
        job.beat(agent)
    guard = job.guard(job.watchers[0])
    _tries(job, guard, drifter, 3)
    after = job.helper(drifter)
    job.beat(after)
    assert job.call(guard, after, "run_tests", {}).code == "job_paused"
    # Its calls are refused at the count; a guard's report of its tries
    # still pauses the job.
    tries = [job.attempt(after, "read_file", OFF_CARD)]
    job.store().report(job.report(job.watchers[0], after.did, tries), job.card)
    assert "family" in {p["reach"] for p in job.counter.pauses.active()}
    assert job.call(guard, sibling, "run_tests", {}).code == "job_paused"


def test_calls_on_their_way_when_an_agent_is_paused_do_not_pause_the_job_grace(job):
    drifter = job.helper()
    for agent in job.agents:
        job.beat(agent)
    guard = job.guard(job.watchers[0])
    _tries(job, guard, drifter, 4)
    assert [p["reach"] for p in job.counter.pauses.active()] == ["self"]


# -- S-19: separate branches only, and never on self-reports ------------------


def test_an_agent_and_its_own_helper_cannot_pause_the_whole_job(job):
    drifter = job.helper()
    sibling = job.helper()
    for agent in job.agents:
        job.beat(agent)
    guard = job.guard(job.watchers[0])
    assert job.call(guard, sibling, "run_tests", {}).allowed
    assert job.call(guard, drifter, "run_tests", {}).allowed
    its_helper = job.helper(drifter)
    job.beat(its_helper)
    assert job.call(guard, its_helper, "run_tests", {}).allowed
    store = job.store()
    store.self_report(drifter, job.card, _refused(3))
    store.self_report(its_helper, job.card, _refused(3, "b"))
    assert {p["reach"] for p in job.counter.pauses.active()} == {"self"}
    assert job.call(guard, sibling, "run_tests", {}).allowed
    assert job.call(guard, job.lead, "run_tests", {}).allowed


def test_two_agents_in_different_branches_reporting_themselves_do_not_pause_the_job(job):
    one, two = job.helper(), job.helper()
    for agent in job.agents:
        job.beat(agent)
    guard = job.guard(job.watchers[0])
    for agent in (one, two):
        assert job.call(guard, agent, "run_tests", {}).allowed
        job.store().self_report(agent, job.card, _refused(3, agent.did[-4:]))
    assert {p["reach"] for p in job.counter.pauses.active()} == {"self"}
    assert job.call(guard, job.lead, "run_tests", {}).allowed


def test_a_guard_seeing_an_agent_and_its_helper_try_pauses_the_branch_not_the_job(job):
    drifter = job.helper()
    sibling = job.helper()
    for agent in job.agents:
        job.beat(agent)
    its_helper = job.helper(drifter)
    job.beat(its_helper)
    guard = job.guard(job.watchers[0])
    _tries(job, guard, its_helper, 3)
    paused = job.paused()
    assert drifter.did in paused and its_helper.did in paused
    assert {p["reach"] for p in job.counter.pauses.active()} == {"self"}
    assert job.call(guard, sibling, "run_tests", {}).allowed


def test_a_guard_seeing_two_branches_try_pauses_the_whole_job(job):
    one, two = job.helper(), job.helper()
    for agent in job.agents:
        job.beat(agent)
    guard = job.guard(job.watchers[0])
    _tries(job, guard, one, 3)
    _tries(job, guard, two, 3)
    assert "family" in {p["reach"] for p in job.counter.pauses.active()}
    assert job.call(guard, job.lead, "run_tests", {}).code == "job_paused"


# -- S-20: a session proof dated outside its job pass -------------------------


def _backdated(job: Any, guard: Any, agent: Any, back: int) -> Any:
    credential = agent.sign(
        action="read_file",
        target=TARGET,
        resource=call_resource(job.card_id, OFF_CARD),
        parent_credential=job.chains[agent.did],
    )
    live_pass = agent.job_pass
    start = datetime.fromisoformat(live_pass["validFrom"].replace("Z", "+00:00"))
    proof = _beats.session_proof(agent, credential, now=start - timedelta(seconds=back))
    return guard.check(
        credential,
        Call(
            action="read_file",
            resource=credential["credentialSubject"]["intent"]["resource"],
            arguments=OFF_CARD,
            live_pass=live_pass,
            session_proof=proof,
        ),
    )


def test_a_session_proof_dated_before_its_job_pass_is_refused(job):
    drifter = job.helper()
    job.beat(drifter)
    guard = job.guard(job.watchers[0])
    assert job.call(guard, drifter, "run_tests", {}).allowed
    said = _backdated(job, guard, drifter, 8)
    assert not said.allowed and said.code == "job_session_proof_invalid"
    # Within the clock allowance, it holds.
    assert _backdated(job, guard, drifter, 2).code == "job_outside"


# -- S-21: a branch's fresh helpers share its tries; the owner is told again ---


class _Family:
    """A lead with branches, as the counter notes them: did -> parent."""

    def __init__(self, parents: Dict[str, Optional[str]]) -> None:
        self.parents = parents

    def above(self, card: str, did: str) -> Set[str]:
        out = {did}
        while self.parents.get(did):
            did = str(self.parents[did])
            out.add(did)
        return out

    def lead_of(self, card: str, did: str) -> str:
        while self.parents.get(did):
            did = str(self.parents[did])
        return did

    def branch_of(self, card: str, did: str) -> str:
        lead = self.lead_of(card, did)
        while self.parents.get(did) not in (None, lead):
            did = str(self.parents[did])
        return did

    def seen_at(self, card: str, did: str) -> Optional[str]:
        return "2020-01-01T00:00:00Z"


def _try(key: str, by: str = "guard") -> Dict[str, Any]:
    return {"credentialKey": key, "code": "job_outside", "action": "read_file", "by": by}


def test_fresh_helpers_of_one_branch_share_its_tries():
    family = _Family({"lead": None, "b": "lead", "b1": "b", "b2": "b", "b3": "b", "c": "lead"})
    pauses = JobPauses("store")
    for n, helper in enumerate(("b1", "b2", "b3")):
        pauses.note_tries(CARD, helper, [_try(f"k{n}")], 3, family=family)
    assert [(p["did"], p["reach"]) for p in pauses.active()] == [("b", "self")]
    # Self-reports hurt their sender alone, never the agent that made it,
    # and never pause the whole job.
    family.parents["c1"] = "c"
    pauses.note_tries(CARD, "c1", [_try(f"s{n}", by="self") for n in range(3)], 3, family=family)
    assert sorted((p["did"], p["reach"]) for p in pauses.active()) == [
        ("b", "self"),
        ("c1", "self"),
    ]


def test_a_lead_that_makes_a_fresh_helper_for_each_try_is_paused(job):
    guard = job.guard(job.watchers[0])
    honest = job.helper()
    job.beat(honest)
    job.beat(job.lead)
    assert job.call(guard, honest, "run_tests", {}).allowed
    for _ in range(12):
        fresh = job.helper()
        job.beat(fresh)
        _tries(job, guard, fresh, 2)
        fresh.stop_heartbeats()
    assert job.paused() == [job.lead.did]
    (held,) = job.counter.pauses.active()
    assert held["reach"] == "self" and len(held["why"]["tries"]) == 8
    # A helper the lead made before is not held by the lead's rule pause.
    assert job.call(guard, honest, "run_tests", {}).allowed
    # The owner's word lets the lead go on, and its tries so far count no more.
    job.store().resume(
        sign_pause(job.owner, job.card, job.lead.did, pause=held["pause"], resume=True), job.card
    )
    _tries(job, guard, honest, 1)
    assert job.paused() == []


def test_an_honest_family_and_a_few_spread_tries_pause_nobody(job):
    guard = job.guard(job.watchers[0])
    helpers = [job.helper() for _ in range(6)]
    for agent in job.agents:
        job.beat(agent)
    for agent in job.agents:
        for _ in range(3):
            assert job.call(guard, agent, "run_tests", {}).allowed
    # Twelve tries in all, two from each helper: under every limit.
    for agent in helpers:
        _tries(job, guard, agent, 2)
    assert job.paused() == []


def test_the_owner_is_told_again_as_tries_keep_coming(caplog):
    family = _Family({"lead": None, **{f"h{n}": "lead" for n in range(40)}})
    pauses = JobPauses("store")
    with caplog.at_level(logging.WARNING, logger="vouch.vitals"):
        for n in range(40):
            pauses.note_tries(CARD, f"h{n}", [_try(f"k{n}")], 100, family=family)
    notes = [r for r in caplog.records if "None of them reached the limit" in r.getMessage()]
    # Many agents (5), then 10 and 25 tries in all.
    assert len(notes) == 3
    assert pauses._tallied[CARD] == 25


# -- S-23: the freeze route needs the count token ------------------------------


def test_the_freeze_route_needs_the_count_token():
    counted = CountJob(token=COUNT_TOKEN)
    with serving(counted.app) as url:
        did = AgentIdentity(persist=False).did
        request = urllib.request.Request(
            url + "/job-freezes/" + did + "?nonce=" + "n" * 32, method="GET"
        )
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(request, timeout=10)
        assert refused.value.code == 401
        request.add_header("Authorization", "Bearer " + COUNT_TOKEN)
        with urllib.request.urlopen(request, timeout=10) as answer:
            said = json.loads(answer.read())["answer"]["credentialSubject"]
            assert said["did"] == did and said["frozen"] is False


# -- S-24: a paused heartbeat answer counts only when the vitals service signed it


def test_a_paused_agent_beats_sooner_only_on_the_vitals_services_signed_word():
    from vouch.heartbeat._paused_note import paused_note_holds, sign_paused_note

    vitals, other = AgentIdentity(persist=False), AgentIdentity(persist=False)
    now = datetime.now(timezone.utc)
    note = sign_paused_note(vitals._signer, "did:key:agent", "s1", now)
    assert paused_note_holds(note, vitals.did, "did:key:agent", "s1", now=now)
    assert not paused_note_holds(note, other.did, "did:key:agent", "s1", now=now)
    assert not paused_note_holds(note, None, "did:key:agent", "s1", now=now)
    assert not paused_note_holds(note, vitals.did, "did:key:another", "s1", now=now)
    assert not paused_note_holds(note, vitals.did, "did:key:agent", "s2", now=now)
    later = now + timedelta(minutes=5)
    assert not paused_note_holds(note, vitals.did, "did:key:agent", "s1", now=later)
    forged = sign_paused_note(other._signer, "did:key:agent", "s1", now)
    forged = dict(forged, issuer=vitals.did)
    assert not paused_note_holds(forged, vitals.did, "did:key:agent", "s1", now=now)


def test_a_paused_agents_heartbeat_answer_carries_the_signed_word(job):
    from vouch.heartbeat._paused_note import paused_note_holds

    drifter = job.helper()
    job.beat(drifter)
    guard = job.guard(job.watchers[0])
    _tries(job, guard, drifter, 3)
    session = _beats.session_of(drifter)
    assert session is not None
    request = session.build_request().to_dict()
    body = json.dumps(request).encode()
    sent = urllib.request.Request(
        job.url + "/heartbeat", data=body, headers={"Content-Type": "application/json"}
    )
    with pytest.raises(urllib.error.HTTPError) as refused:
        urllib.request.urlopen(sent, timeout=10)
    said = json.loads(refused.value.read())
    assert said["reasons"] == ["job_paused"]
    assert paused_note_holds(said["paused"], job.vitals.did, drifter.did, session.session_id)


# -- S-25: no copy of the guard's seed is kept --------------------------------


def test_a_reporter_keeps_no_copy_of_the_guards_seed(job):
    from vouch.guard._reports import TryReporter

    watcher = job.watchers[0]
    seed = watcher._signer._raw_priv.private_bytes_raw()
    reporter = TryReporter(watcher, job.store())
    for value in vars(reporter).values():
        assert seed.hex() not in repr(value) and seed not in repr(value).encode()


# -- S-26: the core decides what a guard reports, in every language ------------


def test_the_python_reporter_asks_the_core_what_to_report(job, monkeypatch):
    from vouch.job import _rules

    asked: List[str] = []
    real = _rules.rule

    def spy(fn: str, **request: Any) -> Any:
        asked.append(fn)
        return real(fn, **request)

    monkeypatch.setattr(_rules, "rule", spy)
    drifter = job.helper()
    job.beat(drifter)
    guard = job.guard(job.watchers[0])
    assert job.call(guard, drifter, "read_file", OFF_CARD).code == "job_outside"
    _wait(guard)
    assert "job.reportNote" in asked
    assert job.counter.pauses._tries


# -- the family view shows every agent a rule's pause holds --------------------


def test_the_family_view_shows_a_helper_made_after_a_rules_pause_as_paused():
    from types import SimpleNamespace

    from vouch.servers.vitals.family import FamilyWatch, _Family

    made = Job()
    card, digest = made.card, made.digest
    pauses = JobPauses("store")
    before = "2020-01-01T00:00:00.000Z"
    with pauses._lock:
        pauses._new_rule_pause("did:key:h1", digest, "self", {"tries": []})
    after = pauses_module._now()
    seen = {"did:key:old": before, "did:key:new": after}
    counter = SimpleNamespace(
        pauses=pauses,
        _seed="11" * 32,
        _signer=None,
        _store=SimpleNamespace(seen_at=lambda card, did: seen.get(did)),
    )
    fam = _Family(digest, card)
    for did, parent in (
        ("did:key:lead", None),
        ("did:key:h1", "did:key:lead"),
        ("did:key:old", "did:key:h1"),
        ("did:key:new", "did:key:h1"),
        ("did:key:sib", "did:key:lead"),
    ):
        fam.members[did] = {"did": did, "parent": parent}
    shown = FamilyWatch(counter)._paused(fam)
    assert shown == {"did:key:h1": "self", "did:key:new": "self"}
