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
from datetime import timedelta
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
        assert job.counter.pauses.paused_dids(_digest(job)) == {f["h1"].did}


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
