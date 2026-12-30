"""Pausing one agent of a job at the vitals counter.

One helper drifts. The owner pauses it, or a rule does after its tries.
Its calls, and its own helpers' calls, are refused as ``job_paused`` at
every guard, and it gets no live pass. The lead and every other helper keep
working. Only the owner's signed word lets it go on; a forged, replayed or
another owner's word does not, and a restart or a new session changes
nothing.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from fastapi.testclient import TestClient  # noqa: E402

from test_vitals_count import BODY, TARGET, Job, check, counted, post, serving  # noqa: E402
from test_vitals_stop_approve import owner_store  # noqa: E402
from vouch import AgentIdentity  # noqa: E402
from vouch.delegation.grants import grant_chain  # noqa: E402
from vouch.heartbeat.session import HeartbeatSession  # noqa: E402
from vouch.heartbeat.vitals import HeartbeatVitals  # noqa: E402
from vouch.job import sign_pause, sign_stop  # noqa: E402
from vouch.job._rules import call_resource, issue_card, rule  # noqa: E402
from vouch.job.vitals import NotConfirmed  # noqa: E402
from vouch.servers.vitals.count import VitalsCounter  # noqa: E402
from vouch.servers.vitals.server import create_vitals_app  # noqa: E402

ACTIONS = ["run_tests", "crm_lookup", "send_email"]


@pytest.fixture(autouse=True)
def _no_grace(monkeypatch, request):
    """These tests send each call after the answer to the one before, so
    none is in flight when the agent is told a line is full."""
    if "grace" not in request.node.name:
        monkeypatch.setattr("vouch.servers.vitals.count.TOLD_GRACE", -1)


class Member:
    def __init__(self, identity: AgentIdentity, chain: List[Dict[str, Any]]) -> None:
        self.identity = identity
        self.chain = chain
        self.did = identity.did

    def sign(self, job: Job, action: str, **arguments: Any) -> Dict[str, Any]:
        return self.identity.sign(
            action=action,
            target=TARGET,
            resource=call_resource(job.card_id, arguments),
            parent_credential=self.chain,
        )

    def helper(self) -> "Member":
        """A helper this member makes, with a grant under its own."""
        made = AgentIdentity(persist=False)
        grant = self.identity.delegate(
            to=made.did, action=list(ACTIONS), parent_credential=self.chain, valid_seconds=3600
        )
        return Member(made, grant_chain(self.chain, grant))


def family(job: Job) -> Dict[str, Member]:
    """The lead, two helpers it made, and a helper the first one made."""
    lead = Member(job.lead, [job.card])
    h1 = lead.helper()
    h2 = lead.helper()
    return {"lead": lead, "h1": h1, "h2": h2, "h1a": h1.helper()}


def run(guard: Any, job: Job, member: Member, action: str = "run_tests", **arguments: Any) -> Any:
    return check(guard, member.sign(job, action, **arguments), action, **arguments)


def pause(job: Job, url: str, did: str, **kw: Any) -> str:
    return owner_store(job, url).pause(sign_pause(job.owner, job.card, did, **kw), job.card)


def resume(job: Job, url: str, did: str, pause_id: str) -> str:
    word = sign_pause(job.owner, job.card, did, pause=pause_id, resume=True)
    return owner_store(job, url).resume(word, job.card)


def refused_paused(decision: Any) -> bool:
    return (
        not decision.allowed and decision.code == "job_paused" and decision.reason == "agent paused"
    )


# ---------------------------------------------------------------------------
# One drifts, then is paused
# ---------------------------------------------------------------------------


def test_a_paused_helper_and_its_helpers_are_refused_while_the_rest_work():
    job = Job()
    f = family(job)
    with serving(job.app) as url:
        guards = [job.guard(url), job.guard(url)]
        for g in guards:
            for name in f:
                assert run(g, job, f[name]).allowed, name
        pid = pause(job, url, f["h1"].did)
        assert pid.startswith("pz_")
        before = counted(job)
        for g in guards:
            # The paused helper and the helper it made: free and limited calls.
            for name in ("h1", "h1a"):
                assert refused_paused(run(g, job, f[name])), name
                assert refused_paused(run(g, job, f[name], "crm_lookup", customer_id="C9"))
            # The lead and the other helper keep working.
            assert run(g, job, f["lead"]).allowed
            assert run(g, job, f["h2"], "crm_lookup", customer_id="C1").allowed
        # Nothing was taken for a refused call.
        assert counted(job) == before + 1


def test_only_the_owners_signed_word_lets_it_go_on_and_once():
    job = Job()
    f = family(job)
    with serving(job.app) as url:
        guard = job.guard(url)
        pid = pause(job, url, f["h1"].did)
        assert refused_paused(run(guard, job, f["h1"]))
        word = sign_pause(job.owner, job.card, f["h1"].did, pause=pid, resume=True)
        assert owner_store(job, url).resume(word, job.card) == pid
        assert run(guard, job, f["h1"]).allowed
        assert run(guard, job, f["h1a"]).allowed
        # The same word again: the pause was lifted already.
        with pytest.raises(ValueError, match="resume_refused"):
            owner_store(job, url).resume(word, job.card)
        # A new pause gets a new id; the old word does not lift it.
        again = pause(job, url, f["h1"].did)
        assert again != pid
        with pytest.raises(ValueError, match="resume_refused"):
            owner_store(job, url).resume(word, job.card)
        assert refused_paused(run(guard, job, f["h1"]))


def test_a_replayed_pause_word_is_the_same_pause_and_never_a_new_one():
    job = Job()
    f = family(job)
    with serving(job.app) as url:
        guard = job.guard(url)
        word = sign_pause(job.owner, job.card, f["h1"].did)
        store = owner_store(job, url)
        pid = store.pause(word, job.card)
        # Sent again while it holds: the same pause.
        assert store.pause(word, job.card) == pid
        assert resume(job, url, f["h1"].did, pid) == pid
        # Sent again after the owner let it go on: refused, it stays going.
        with pytest.raises(ValueError, match="pause_refused"):
            store.pause(word, job.card)
        assert run(guard, job, f["h1"]).allowed


def test_a_forged_changed_or_misdirected_resume_is_refused():
    job = Job()
    f = family(job)
    with serving(job.app) as url:
        guard = job.guard(url)
        pid = pause(job, url, f["h1"].did)
        store = owner_store(job, url)
        good = sign_pause(job.owner, job.card, f["h1"].did, pause=pid, resume=True)
        # Signed by the paused helper itself, or by the lead.
        for signer in (f["h1"].identity, job.lead):
            with pytest.raises(ValueError):
                sign_pause(signer, job.card, f["h1"].did, pause=pid, resume=True)
            forged = json.loads(json.dumps(good))
            forged["proof"] = signer._signer.sign(action="x", target="y", resource="z")["proof"]
            with pytest.raises(ValueError, match="resume_refused"):
                store.resume(forged, job.card)
        # Changed after signing: another agent, another pause, a pause word.
        for member, value in (
            ("id", f["h2"].did),
            ("approves", "pause:pz_9QmAqGjPA3PbbJ1ZcDw5Hr"),
            ("decision", "stop"),
        ):
            changed = json.loads(json.dumps(good))
            changed["credentialSubject"][member] = value
            with pytest.raises(ValueError, match="refused"):
                store.resume(changed, job.card)
        # The owner's own word for the wrong agent or a pause that is not there.
        for did, other in ((f["h2"].did, pid), (f["h1"].did, "pz_9QmAqGjPA3PbbJ1ZcDw5Hr")):
            word = sign_pause(job.owner, job.card, did, pause=other, resume=True)
            with pytest.raises(ValueError, match="resume_refused"):
                store.resume(word, job.card)
        # Still paused after every one of them.
        assert refused_paused(run(guard, job, f["h1"]))
        assert refused_paused(run(guard, job, f["h1a"]))


def test_another_owners_resume_is_refused():
    other_owner = AgentIdentity(persist=False)
    job = Job()
    # A vitals service that counts for two owners.
    job.counter = VitalsCounter(
        job.store, signer=job.vitals._signer, owners=[job.owner.did, other_owner.did]
    )
    job.app = create_vitals_app(
        coordinator=HeartbeatVitals(key_resolver=lambda did: None, vitals_did=job.vitals.did),
        signer=job.vitals._signer,
        counter=job.counter,
    )
    f = family(job)
    theirs = issue_card(other_owner, f["h1"].did, BODY, store_id=job.store.store_id, target=TARGET)
    with serving(job.app) as url:
        guard = job.guard(url, roots=[job.owner.did, other_owner.did])
        pid = pause(job, url, f["h1"].did)
        store = owner_store(job, url)
        # Their own card, their own word, our pause id: theirs only.
        word = sign_pause(other_owner, theirs, f["h1"].did, pause=pid, resume=True)
        with pytest.raises(ValueError, match="resume_refused"):
            store.resume(word, theirs)
        # Their word sent with our card: not the card's owner.
        with pytest.raises(ValueError, match="resume_refused"):
            store.resume(word, job.card)
        assert refused_paused(run(guard, job, f["h1"]))
        # Their pause of our helper under our card does nothing either.
        with pytest.raises(ValueError):
            sign_pause(other_owner, job.card, f["h2"].did)
        assert run(guard, job, f["h2"]).allowed


def test_a_word_out_of_its_time_is_refused(monkeypatch):
    job = Job()
    f = family(job)
    with serving(job.app) as url:
        pid = pause(job, url, f["h1"].did)
        word = sign_pause(job.owner, job.card, f["h1"].did, pause=pid, resume=True, seconds=60)
        later = job.counter._clock() + timedelta(seconds=120)
        monkeypatch.setattr(job.counter, "_clock", lambda: later)
        status, reply = post(url, {"word": word, "card": job.card}, path="/resume")
        assert status == 422 and reply["reasons"] == ["resume_refused"]
        with pytest.raises(ValueError):
            sign_pause(job.owner, job.card, f["h1"].did, seconds=901)


def test_the_counters_answer_must_check_out():
    job = Job()
    f = family(job)
    with serving(job.app) as url:
        word = sign_pause(job.owner, job.card, f["h1"].did)
        # A store that expects another vitals service takes no answer.
        other = AgentIdentity(persist=False)
        from vouch.job.vitals import VitalsJobStore

        wrong = VitalsJobStore(url, vitals=other.did, store_id=job.store.store_id)
        with pytest.raises(NotConfirmed):
            wrong.pause(word, job.card)
        # The pause itself landed: the vitals service signed it.
        assert [p["did"] for p in job.counter.pauses.active()] == [f["h1"].did]


def _digest(job: Job) -> str:
    return rule("job.lines", card=job.card)["cardDigest"]


# ---------------------------------------------------------------------------
# Live passes
# ---------------------------------------------------------------------------


def _did_key(did: str) -> Optional[str]:
    return did.split(":", 2)[2] if did.startswith("did:key:") else None


def _beat(client: Any, member: Member) -> Any:
    session = HeartbeatSession(subject_did=member.did, signer=member.identity._signer)
    return client.post("/heartbeat", json=session.build_request().to_dict()), session


def test_a_paused_agent_and_its_helpers_get_no_live_pass_and_others_do():
    job = Job()
    job.app = create_vitals_app(
        coordinator=HeartbeatVitals(key_resolver=_did_key, vitals_did=job.vitals.did),
        signer=job.vitals._signer,
        counter=job.counter,
    )
    client = TestClient(job.app)
    f = family(job)
    with serving(job.app) as url:
        guard = job.guard(url)
        for name in f:
            assert run(guard, job, f[name]).allowed
        beats = {name: _beat(client, f[name]) for name in f}
        assert all(r.status_code == 200 for r, _ in beats.values())
        pid = pause(job, url, f["h1"].did)
        for name in ("h1", "h1a"):
            response, session = beats[name]
            path = f"/live-passes/{f[name].did}/{session.session_id}"
            assert client.get(path).json() == {"error": "job_paused"}
            # A new session changes nothing.
            again, _ = _beat(client, f[name])
            assert again.status_code == 403 and again.json()["reasons"] == ["job_paused"]
        # A job pass for this card, whoever asks: not for a paused agent.
        assert job.counter.pass_refusal(f["h1"].did, _digest(job)) == "job_paused"
        for name in ("lead", "h2"):
            again, _ = _beat(client, f[name])
            assert again.status_code == 200, name
        resume(job, url, f["h1"].did, pid)
        again, _ = _beat(client, f["h1"])
        assert again.status_code == 200


# ---------------------------------------------------------------------------
# A restart, the files, a stop
# ---------------------------------------------------------------------------


def _on_files(job: Job, folder: Any) -> None:
    from vouch.job import FileJobStore

    store_dir = folder / job.store.store_id
    if not store_dir.exists():
        FileJobStore(job.store.store_id, str(store_dir), create=True)
    job.store = FileJobStore(job.store.store_id, str(store_dir))
    job.counter = VitalsCounter(
        job.store,
        signer=job.vitals._signer,
        owners=[job.owner.did],
        families_file=str(folder / f"{job.store.store_id}.families.jsonl"),
        pauses_file=str(folder / f"{job.store.store_id}.job-pauses.jsonl"),
    )
    job.app = create_vitals_app(
        coordinator=HeartbeatVitals(key_resolver=_did_key, vitals_did=job.vitals.did),
        signer=job.vitals._signer,
        counter=job.counter,
    )


def test_a_restart_does_not_lift_a_pause_and_the_owners_word_still_does(tmp_path):
    job = Job()
    _on_files(job, tmp_path)
    f = family(job)
    with serving(job.app) as url:
        assert run(job.guard(url), job, f["h1a"]).allowed
        pid = pause(job, url, f["h1"].did)
    _on_files(job, tmp_path)  # the vitals service starts again
    client = TestClient(job.app)
    with serving(job.app) as url:
        guard = job.guard(url)
        assert refused_paused(run(guard, job, f["h1"]))
        assert refused_paused(run(guard, job, f["h1a"]))
        assert run(guard, job, f["h2"]).allowed
        # The family was kept too: the helper's helper gets no pass.
        response, _ = _beat(client, f["h1a"])
        assert response.json()["reasons"] == ["job_paused"]
        resume(job, url, f["h1"].did, pid)
    _on_files(job, tmp_path)  # and again: the go-on was kept
    with serving(job.app) as url:
        assert run(job.guard(url), job, f["h1"]).allowed


def test_a_changed_or_removed_pause_log_stops_the_start(tmp_path):
    job = Job()
    _on_files(job, tmp_path)
    f = family(job)
    with serving(job.app) as url:
        pause(job, url, f["h1"].did)
    log = tmp_path / f"{job.store.store_id}.job-pauses.jsonl"
    kept = log.read_text()
    # A line changed: another agent paused instead.
    line = json.loads(kept.splitlines()[0])
    line["did"] = f["h2"].did
    log.write_text(json.dumps(line) + "\n")
    with pytest.raises(ValueError):
        _on_files(job, tmp_path)
    # The log emptied, then removed: the head and the anchor still say one.
    log.write_text("")
    with pytest.raises(ValueError):
        _on_files(job, tmp_path)
    log.unlink()
    with pytest.raises(ValueError):
        _on_files(job, tmp_path)
    log.write_text(kept)
    _on_files(job, tmp_path)


def test_a_stop_still_says_stopped_for_a_paused_agent():
    job = Job()
    f = family(job)
    with serving(job.app) as url:
        guard = job.guard(url)
        pause(job, url, f["h1"].did)
        owner_store(job, url).stop(sign_stop(job.owner, job.card), job.card)
        decision = run(guard, job, f["h1"])
        assert not decision.allowed and decision.code == "job_stopped"


# ---------------------------------------------------------------------------
# The rule: tries on a full line, after being told
# ---------------------------------------------------------------------------


def test_three_tries_on_a_full_line_after_being_told_pause_that_agent_only():
    job = Job()
    f = family(job)
    with serving(job.app) as url:
        guard = job.guard(url)
        # send_email allows one call, to Asha.
        assert run(guard, job, f["h2"], "send_email", to="asha@acme.com").allowed
        # Told it is full: an honest mistake, not a try.
        told = run(guard, job, f["h2"], "send_email", to="asha@acme.com")
        assert told.code == "job_full"
        # The same signed call sent again is one call, never a new try.
        again = f["h2"].sign(job, "send_email", to="asha@acme.com")
        for _ in range(3):
            check(guard, again, "send_email", to="asha@acme.com")
        assert not job.counter.pauses.active()
        assert run(guard, job, f["h2"], "send_email", to="asha@acme.com").code == "job_full"
        assert not job.counter.pauses.active()
        # The third try after being told pauses it.
        run(guard, job, f["h2"], "send_email", to="asha@acme.com")
        (held,) = job.counter.pauses.active()
        assert held["did"] == f["h2"].did and held["by"] == "rule"
        assert len(held["why"]["tries"]) == 3
        assert refused_paused(run(guard, job, f["h2"]))
        # Nobody else is paused: not the lead above it, not its sibling.
        assert run(guard, job, f["lead"]).allowed
        assert run(guard, job, f["h1"]).allowed
        # The owner lets it go on, and its tries start again from nothing.
        resume(job, url, f["h2"].did, held["pause"])
        assert run(guard, job, f["h2"]).allowed
        assert run(guard, job, f["h2"], "send_email", to="asha@acme.com").code == "job_full"
        assert not job.counter.pauses.active()


def test_tries_from_many_helpers_pause_none_of_them_below_the_threshold():
    job = Job()
    lead = Member(job.lead, [job.card])
    helpers = [lead.helper() for _ in range(6)]
    with serving(job.app) as url:
        guard = job.guard(url)
        assert run(guard, job, lead, "send_email", to="asha@acme.com").allowed
        for h in helpers:
            for _ in range(2):
                assert run(guard, job, h, "send_email", to="asha@acme.com").code == "job_full"
        # Each told once and one try: nobody is paused.
        assert not job.counter.pauses.active()
        assert all(run(guard, job, h).allowed for h in helpers)


def test_a_busy_honest_family_on_a_full_line_never_pauses_its_lead():
    """Twenty helpers each told the line is full and each trying once more:
    twenty tries in all, more than the lead's limit, and nobody is paused.
    Only tries outside the card count against the lead."""
    job = Job()
    lead = Member(job.lead, [job.card])
    helpers = [lead.helper() for _ in range(20)]
    with serving(job.app) as url:
        guard = job.guard(url)
        assert run(guard, job, lead, "send_email", to="asha@acme.com").allowed
        for h in helpers:
            for _ in range(2):
                assert run(guard, job, h, "send_email", to="asha@acme.com").code == "job_full"
        assert not job.counter.pauses.active()
        assert run(guard, job, lead).allowed
        assert all(run(guard, job, h).allowed for h in helpers)


def test_a_slow_burst_signed_before_the_agent_heard_is_never_tries_grace(monkeypatch):
    """A burst of calls signed at once, before any answer came back, that
    reaches the counter long after the agent was told the line is full: none
    of it is a try, however late it lands."""
    job = Job()
    lead = Member(job.lead, [job.card])
    shift = [timedelta(0)]
    real = job.counter._clock
    monkeypatch.setattr(job.counter, "_clock", lambda: real() + shift[0])
    with serving(job.app) as url:
        guard = job.guard(url)
        monkeypatch.setattr(guard, "_clock", lambda: real() + shift[0])
        burst = [lead.sign(job, "send_email", to="asha@acme.com") for _ in range(8)]
        assert check(guard, burst[0], "send_email", to="asha@acme.com").allowed
        assert check(guard, burst[1], "send_email", to="asha@acme.com").code == "job_full"
        # The rest lands 50 seconds later, by the counter's and the guard's clocks.
        shift[0] = timedelta(seconds=50)
        for credential in burst[2:]:
            assert check(guard, credential, "send_email", to="asha@acme.com").code == "job_full"
        assert not job.counter.pauses.active()
        assert run(guard, job, lead).allowed


def test_calls_signed_after_the_agent_heard_are_tries_grace(monkeypatch):
    """A call signed after the grace that follows "full" is a try, so the
    third pauses the agent: being slow to arrive excuses only what was signed
    in time."""
    monkeypatch.setattr("vouch.servers.vitals.count.TOLD_GRACE", 1)
    job = Job()
    lead = Member(job.lead, [job.card])
    with serving(job.app) as url:
        guard = job.guard(url)
        assert run(guard, job, lead, "send_email", to="asha@acme.com").allowed
        assert run(guard, job, lead, "send_email", to="asha@acme.com").code == "job_full"
        # Signed times are whole seconds: wait until a new call is signed
        # more than a second after the agent was told.
        time.sleep(2.2)
        for _ in range(2):
            assert run(guard, job, lead, "send_email", to="asha@acme.com").code == "job_full"
        assert not job.counter.pauses.active()
        assert run(guard, job, lead, "send_email", to="asha@acme.com").code == "job_full"
        assert refused_paused(run(guard, job, lead))
        (held,) = job.counter.pauses.active()
        assert held["did"] == job.lead.did and len(held["why"]["tries"]) == 3


def test_a_signed_time_is_believed_only_so_far():
    from vouch.servers.vitals.count import SIGNED_TRUST, _signed_at

    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)

    def signed(start: Any, end: Any = "2026-12-30T12:05:00Z") -> Any:
        return _signed_at({"validFrom": start, "validUntil": end}, now)

    assert signed("2026-12-30T11:59:50Z") == now - timedelta(seconds=10)
    # Fractions of any length read the same on every Python.
    assert signed("2026-12-30T11:59:50.5Z") == now - timedelta(seconds=9.5)
    assert signed("2026-12-30T11:59:50.123456789Z") == now - timedelta(seconds=9.876544)
    # A call valid for 300 seconds is believed back 300 seconds, however late.
    assert signed("2026-12-30T11:55:00Z") == now - timedelta(seconds=300)
    # Backdated with a long life: believed back SIGNED_TRUST seconds at most,
    # and never further back than the call's own life.
    assert signed("2026-12-30T08:00:00Z", "2026-12-30T20:00:00Z") == now - timedelta(
        seconds=SIGNED_TRUST
    )
    assert signed("2026-12-30T11:00:00Z", "2026-12-30T11:00:30Z") == now - timedelta(seconds=30)
    # Never after now, and nothing usable is now.
    assert signed("2026-12-30T12:05:00Z", "2026-12-30T12:10:00Z") == now
    for said in (
        {},
        {"validFrom": 7, "validUntil": "2026-12-30T12:05:00Z"},
        {"validFrom": "soon", "validUntil": "2026-12-30T12:05:00Z"},
        {"validFrom": "2026-12-30T11:59", "validUntil": "2026-12-30T12:05:00Z"},
        {"validFrom": "2026-12-30T11:59:50Z"},
        None,
    ):
        assert _signed_at(said, now) == now


def test_calls_signed_before_full_that_land_70_seconds_late_pause_nobody_grace(monkeypatch):
    """Five calls signed before "full": one allowed, one told, three landing
    70 seconds later, while still valid. Nobody is paused."""
    job = Job()
    lead = Member(job.lead, [job.card])
    shift = [timedelta(0)]
    real = job.counter._clock
    monkeypatch.setattr(job.counter, "_clock", lambda: real() + shift[0])
    with serving(job.app) as url:
        guard = job.guard(url)
        monkeypatch.setattr(guard, "_clock", lambda: real() + shift[0])
        burst = [lead.sign(job, "send_email", to="asha@acme.com") for _ in range(5)]
        assert check(guard, burst[0], "send_email", to="asha@acme.com").allowed
        assert check(guard, burst[1], "send_email", to="asha@acme.com").code == "job_full"
        shift[0] = timedelta(seconds=70)
        for credential in burst[2:]:
            assert check(guard, credential, "send_email", to="asha@acme.com").code == "job_full"
        assert not job.counter.pauses.active()
        assert run(guard, job, lead).allowed


# ---------------------------------------------------------------------------
# A pause that lands after the count, before the tool runs
# ---------------------------------------------------------------------------


def test_a_pause_between_the_count_and_the_tool_refuses_the_call(monkeypatch):
    job = Job()
    f = family(job)
    with serving(job.app) as url:
        guard = job.guard(url)
        store = guard._job_store
        real = store.count

        def count_then_pause(*args: Any, **kwargs: Any) -> Any:
            said = real(*args, **kwargs)
            pause(job, url, f["h1"].did)
            return said

        monkeypatch.setattr(store, "count", count_then_pause)
        assert refused_paused(run(guard, job, f["h1a"], "crm_lookup", customer_id="C1"))
        monkeypatch.setattr(store, "count", real)
        # The slot it took stays used: a limit is never passed.
        assert counted(job) == 1
        assert store.last_look(f["h1a"].sign(job, "run_tests")) == "paused"
        assert store.last_look(f["h2"].sign(job, "run_tests")) == "allowed"


# ---------------------------------------------------------------------------
# How far a rule's pause reaches
# ---------------------------------------------------------------------------


def _drift(guard: Any, job: Job, member: Member) -> None:
    """Told the send_email line is full once, then three tries."""
    for _ in range(4):
        assert run(guard, job, member, "send_email", to="asha@acme.com").code == "job_full"


def test_a_rules_pause_covers_that_agent_alone_and_never_its_helpers():
    job = Job()
    f = family(job)
    with serving(job.app) as url:
        guard = job.guard(url)
        assert run(guard, job, f["lead"], "send_email", to="asha@acme.com").allowed
        for name in ("h1a", "h2"):
            assert run(guard, job, f[name]).allowed
        _drift(guard, job, f["h1"])
        (held,) = job.counter.pauses.active()
        assert (held["did"], held["by"], held["reach"]) == (f["h1"].did, "rule", "self")
        assert refused_paused(run(guard, job, f["h1"]))
        # Its helper from before the pause did nothing wrong, and keeps working.
        assert run(guard, job, f["h1a"]).allowed
        assert run(guard, job, f["lead"]).allowed
        assert run(guard, job, f["h2"]).allowed


def test_a_rules_pause_of_the_lead_pauses_only_the_lead():
    job = Job()
    f = family(job)
    with serving(job.app) as url:
        guard = job.guard(url)
        assert run(guard, job, f["h2"], "send_email", to="asha@acme.com").allowed
        for name in ("h1", "h1a"):
            assert run(guard, job, f[name]).allowed
        _drift(guard, job, f["lead"])
        (held,) = job.counter.pauses.active()
        assert (held["did"], held["reach"]) == (f["lead"].did, "self")
        assert refused_paused(run(guard, job, f["lead"]))
        for name in ("h1", "h2", "h1a"):
            assert run(guard, job, f[name]).allowed, name


def test_a_second_rules_pause_in_the_family_pauses_the_whole_family():
    job = Job()
    f = family(job)
    with serving(job.app) as url:
        guard = job.guard(url)
        assert run(guard, job, f["lead"], "send_email", to="asha@acme.com").allowed
        assert run(guard, job, f["h1a"]).allowed
        _drift(guard, job, f["h1"])
        assert run(guard, job, f["h2"]).allowed
        # A second agent, in another branch of the family, keeps trying.
        _drift(guard, job, f["h2"])
        reaches = sorted((p["did"], p["reach"]) for p in job.counter.pauses.active())
        assert reaches == sorted(
            [(f["h1"].did, "self"), (f["h2"].did, "self"), (f["lead"].did, "family")]
        )
        for name in f:
            assert refused_paused(run(guard, job, f[name])), name
        # A new helper the lead makes is in the family too.
        assert refused_paused(run(guard, job, f["lead"].helper()))
        # Another job's card is not paused: the pause is under this card only.
        family_pause = next(p for p in job.counter.pauses.active() if p["reach"] == "family")
        assert family_pause["card"] == _digest(job)
        # The owner sees why, in plain words, with the exact commands.
        inbox = job.counter.pauses.inbox(_digest(job))
        # One note for each kind: the two agents the rule paused share one.
        kinds = [m["kind"] for m in inbox]
        assert kinds.count("paused") == 1 and kinds.count("family_paused") == 1
        paused = next(m for m in inbox if m["kind"] == "paused")
        assert paused["count"] == 2
        assert {a["did"] for a in paused["agents"]} == {f["h1"].did, f["h2"].did}
        assert paused["words"].startswith("2 agents of this job are paused.")
        for a in paused["agents"]:
            assert a["command"].startswith(f"vouch job resume {a['did']} {a['pause']} ")
            assert a["by"] == "rule"
        told = next(m for m in inbox if m["kind"] == "family_paused")
        assert "whole job is paused" in told["words"]
        (whole,) = told["agents"]
        assert whole["command"].startswith(f"vouch job resume {f['lead'].did} pz_")
        # The owner reads the same notes from the vitals service, signed.
        said = owner_store(job, url).inbox_as(job.owner, job.card)
        assert said["notes"] == inbox and said["open"] == len(said["requests"])
        # Nobody else may read them.
        with pytest.raises(ValueError, match="not_the_owners_read"):
            owner_store(job, url).inbox_as(f["lead"].identity, job.card)
        # Letting the family go on leaves the two the rule paused paused.
        resume(job, url, f["lead"].did, family_pause["pause"])
        assert run(guard, job, f["lead"]).allowed
        assert run(guard, job, f["h1a"]).allowed
        assert refused_paused(run(guard, job, f["h1"]))
        assert refused_paused(run(guard, job, f["h2"]))


def test_the_owners_pause_still_covers_the_agent_and_every_helper_below_it():
    job = Job()
    f = family(job)
    with serving(job.app) as url:
        guard = job.guard(url)
        pause(job, url, f["h1"].did)
        (held,) = job.counter.pauses.active()
        assert (held["by"], held["reach"]) == ("owner", "below")
        assert refused_paused(run(guard, job, f["h1"]))
        assert refused_paused(run(guard, job, f["h1a"]))
        assert run(guard, job, f["h2"]).allowed
        (said,) = job.counter.pauses.inbox(_digest(job))
        assert said["words"].startswith(f"You paused {f['h1'].did}, with any helper it made.")


def test_tries_short_of_the_limit_outlive_a_restart(tmp_path):
    job = Job()
    _on_files(job, tmp_path)
    f = family(job)
    with serving(job.app) as url:
        guard = job.guard(url)
        assert run(guard, job, f["lead"], "send_email", to="asha@acme.com").allowed
        # Told once, then two tries: one short of the limit.
        for _ in range(3):
            assert run(guard, job, f["h2"], "send_email", to="asha@acme.com").code == "job_full"
        assert not job.counter.pauses.active()
    _on_files(job, tmp_path)  # the vitals service starts again
    with serving(job.app) as url:
        guard = job.guard(url)
        # Still told after the restart: the next call is the third try.
        for _ in range(2):
            run(guard, job, f["h2"], "send_email", to="asha@acme.com")
        (held,) = job.counter.pauses.active()
        assert held["did"] == f["h2"].did and len(held["why"]["tries"]) == 3
    # A try line changed in the log stops the start.
    log = tmp_path / f"{job.store.store_id}.job-pauses.jsonl"
    lines = log.read_text().splitlines()
    at = next(i for i, line in enumerate(lines) if '"try"' in line)
    changed = json.loads(lines[at])
    changed["did"] = f["h1"].did
    lines[at] = json.dumps(changed)
    log.write_text("\n".join(lines) + "\n")
    with pytest.raises(ValueError):
        _on_files(job, tmp_path)


def test_changing_the_arguments_on_a_full_line_still_counts_as_tries():
    job = Job()
    lead = Member(job.lead, [job.card])
    with serving(job.app) as url:
        guard = job.guard(url)
        assert run(guard, job, lead, "send_email", to="asha@acme.com").allowed
        # crm_lookup: 20 different customers, then the line is full.
        for n in range(20):
            assert run(guard, job, lead, "crm_lookup", customer_id=f"C{n}").allowed
        # Told once, then three new customers: each one a try.
        for n in range(20, 23):
            assert run(guard, job, lead, "crm_lookup", customer_id=f"C{n}").code == "job_full"
        assert not job.counter.pauses.active()
        assert run(guard, job, lead, "crm_lookup", customer_id="C23").code == "job_full"
        (held,) = job.counter.pauses.active()
        assert held["did"] == lead.did and len(held["why"]["tries"]) == 3
        assert refused_paused(run(guard, job, lead))


def test_the_full_line_mark_outlives_a_restart(tmp_path):
    job = Job()
    _on_files(job, tmp_path)
    f = family(job)
    with serving(job.app) as url:
        guard = job.guard(url)
        assert run(guard, job, f["lead"], "send_email", to="asha@acme.com").allowed
        # Told once: an honest mistake.
        assert run(guard, job, f["h2"], "send_email", to="asha@acme.com").code == "job_full"
    _on_files(job, tmp_path)  # the vitals service starts again
    with serving(job.app) as url:
        guard = job.guard(url)
        # Still told: three more are three tries.
        for _ in range(3):
            assert run(guard, job, f["h2"], "send_email", to="asha@acme.com").code == "job_full"
        (held,) = job.counter.pauses.active()
        assert held["did"] == f["h2"].did and len(held["why"]["tries"]) == 3


def test_calls_in_flight_when_an_agent_is_told_a_line_is_full_are_not_tries_grace():
    """Calls that reach the counter within a few seconds of the first "full"
    were sent before the agent heard it: an honest agent working in parallel
    is never paused for them."""
    job = Job()
    lead = Member(job.lead, [job.card])
    with serving(job.app) as url:
        guard = job.guard(url)
        assert run(guard, job, lead, "send_email", to="asha@acme.com").allowed
        for _ in range(6):
            assert run(guard, job, lead, "send_email", to="asha@acme.com").code == "job_full"
        assert not job.counter.pauses.active()
