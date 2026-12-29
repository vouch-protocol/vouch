"""After the owner stops a job, its family gets no live pass from vitals.

A stop at the vitals counter refuses every call under the card. It also
ends the live passes of the agents seen calling under it: their next
heartbeat gets none, and the pass vitals holds for them is no longer served.
An agent of another card keeps its own passes.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from fastapi.testclient import TestClient  # noqa: E402

from test_vitals_count import BODY, TARGET, Job, check, serving  # noqa: E402
from test_vitals_stop_approve import owner_store  # noqa: E402
from vouch import AgentIdentity  # noqa: E402
from vouch.heartbeat.session import HeartbeatSession  # noqa: E402
from vouch.heartbeat.vitals import HeartbeatVitals  # noqa: E402
from vouch.job import sign_stop  # noqa: E402
from vouch.job._rules import call_resource, issue_card, rule  # noqa: E402
from vouch.servers.vitals.server import create_vitals_app  # noqa: E402


def _did_key(did: str) -> Optional[str]:
    return did.split(":", 2)[2] if did.startswith("did:key:") else None


def _with_heartbeats(job: Job) -> Any:
    """The job's vitals app, taking heartbeats from did:key agents."""
    job.app = create_vitals_app(
        coordinator=HeartbeatVitals(key_resolver=_did_key, vitals_did=job.vitals.did),
        signer=job.vitals._signer,
        counter=job.counter,
    )
    return TestClient(job.app)


def _sign_as(agent: AgentIdentity, card: Dict[str, Any], action: str) -> Dict[str, Any]:
    card_id = card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
    return agent.sign(
        action=action, target=TARGET, resource=call_resource(card_id, {}), parent_credential=card
    )


def _beat(client: Any, session: HeartbeatSession) -> Any:
    return client.post("/heartbeat", json=session.build_request().to_dict())


def test_a_stopped_cards_agents_get_no_live_pass_and_another_cards_still_do():
    job = Job()
    client = _with_heartbeats(job)
    other_agent = AgentIdentity(persist=False)
    other = issue_card(job.owner, other_agent.did, BODY, store_id=job.store.store_id, target=TARGET)
    lead = HeartbeatSession(subject_did=job.lead.did, signer=job.lead._signer)
    helper = HeartbeatSession(subject_did=other_agent.did, signer=other_agent._signer)
    with serving(job.app) as url:
        guard = job.guard(url)
        # Each agent calls under its own card, so vitals knows its family.
        assert check(guard, job.sign("run_tests"), "run_tests").allowed
        assert check(guard, _sign_as(other_agent, other, "run_tests"), "run_tests").allowed
        assert _beat(client, lead).status_code == 200
        assert _beat(client, helper).status_code == 200
        lead_path = f"/live-passes/{job.lead.did}/{lead.session_id}"
        helper_path = f"/live-passes/{other_agent.did}/{helper.session_id}"
        assert client.get(lead_path).status_code == 200

        owner_store(job, url).stop(sign_stop(job.owner, job.card), job.card)

        # The stopped card's agent: no new pass, and the old one is not served.
        gone = client.get(lead_path)
        assert gone.status_code == 404 and gone.json() == {"error": "job_stopped"}
        refused = _beat(client, lead)
        assert refused.status_code == 403
        assert refused.json()["reasons"] == ["job_stopped"]
        assert client.get(lead_path).status_code == 404
        status = client.get(f"/sessions/{job.lead.did}/{lead.session_id}").json()
        assert status["has_active_live_pass"] is False and status["job"] == "job_stopped"
        # Restarting the session changes nothing.
        fresh = HeartbeatSession(subject_did=job.lead.did, signer=job.lead._signer)
        assert _beat(client, fresh).json()["reasons"] == ["job_stopped"]
        # Another card's agent goes on.
        assert _beat(client, helper).status_code == 200
        assert client.get(helper_path).status_code == 200
        assert check(guard, _sign_as(other_agent, other, "run_tests"), "run_tests").allowed


def test_an_agent_vitals_never_saw_under_a_card_keeps_its_pass():
    job = Job()
    client = _with_heartbeats(job)
    stranger = AgentIdentity(persist=False)
    session = HeartbeatSession(subject_did=stranger.did, signer=stranger._signer)
    with serving(job.app) as url:
        owner_store(job, url).stop(sign_stop(job.owner, job.card), job.card)
    assert _beat(client, session).status_code == 200


def test_no_pass_when_the_counter_cannot_say(monkeypatch):
    job = Job()
    client = _with_heartbeats(job)
    lead = HeartbeatSession(subject_did=job.lead.did, signer=job.lead._signer)
    with serving(job.app) as url:
        assert check(job.guard(url), job.sign("run_tests"), "run_tests").allowed

    def broken(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        raise OSError("the store is gone")

    monkeypatch.setattr(job.store, "free", broken)
    refused = _beat(client, lead)
    assert refused.status_code == 503
    assert refused.json()["reasons"] == ["counter_unavailable"]


def _on_files(job: Job, folder: Any) -> None:
    """Count the job in a folder, the way `vouch vitals --counter` does, with
    its family kept in a file next to it."""
    from vouch.job import FileJobStore
    from vouch.servers.vitals.count import VitalsCounter

    store_dir = folder / job.store.store_id
    if not store_dir.exists():
        FileJobStore(job.store.store_id, str(store_dir), create=True)
    job.store = FileJobStore(job.store.store_id, str(store_dir))
    job.counter = VitalsCounter(
        job.store,
        signer=job.vitals._signer,
        owners=[job.owner.did],
        families_file=str(folder / f"{job.store.store_id}.families.jsonl"),
    )


def test_after_a_restart_a_stopped_jobs_agents_still_get_no_pass(tmp_path):
    job = Job()
    _on_files(job, tmp_path)
    client = _with_heartbeats(job)
    lead = HeartbeatSession(subject_did=job.lead.did, signer=job.lead._signer)
    with serving(job.app) as url:
        assert check(job.guard(url), job.sign("run_tests"), "run_tests").allowed
        owner_store(job, url).stop(sign_stop(job.owner, job.card), job.card)
    assert _beat(client, lead).status_code == 403
    # The vitals service restarts: a new counter over the same folder. The
    # stopped job's agent asks before making any call.
    _on_files(job, tmp_path)
    client = _with_heartbeats(job)
    fresh = HeartbeatSession(subject_did=job.lead.did, signer=job.lead._signer)
    refused = _beat(client, fresh)
    assert refused.status_code == 403 and refused.json()["reasons"] == ["job_stopped"]
    # Someone else's agent still gets one.
    stranger = AgentIdentity(persist=False)
    assert (
        _beat(
            client, HeartbeatSession(subject_did=stranger.did, signer=stranger._signer)
        ).status_code
        == 200
    )


def test_a_changed_family_file_stops_the_counter_from_starting(tmp_path):
    job = Job()
    _on_files(job, tmp_path)
    (tmp_path / f"{job.store.store_id}.families.jsonl").write_text('{"card": 1}\n')
    with pytest.raises(ValueError, match="not a family member"):
        _on_files(job, tmp_path)


def test_a_job_pass_for_a_stopped_card_is_refused_whoever_holds_it():
    job = Job()
    client = _with_heartbeats(job)
    stranger = AgentIdentity(persist=False)
    digest = rule("job.lines", card=dict(job.card))["cardDigest"]
    with serving(job.app) as url:
        owner_store(job, url).stop(sign_stop(job.owner, job.card), job.card)
    # vitals never saw this agent: the pass itself names the stopped card.
    assert job.counter.pass_refusal(stranger.did) is None
    assert job.counter.pass_refusal(stranger.did, digest) == "job_stopped"
    session = HeartbeatSession(subject_did=stranger.did, signer=stranger._signer)
    assert _beat(client, session).status_code == 200
    path = f"/live-passes/{stranger.did}/{session.session_id}"
    held = job.app.state.live_pass_store.get(stranger.did, session.session_id)
    job_pass = dict(held, credentialSubject=dict(held["credentialSubject"], job=digest))
    job.app.state.live_pass_store.put(stranger.did, session.session_id, job_pass)
    gone = client.get(path)
    assert gone.status_code == 404 and gone.json() == {"error": "job_stopped"}
