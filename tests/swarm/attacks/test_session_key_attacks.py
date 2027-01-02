"""Attack: the session key a session's signed opening names.

A job pass names only the session key the session's opening heartbeat named.
A session that follows one still live waits for it, unless it shows the
secret that session committed to last. Two holders of the key stop job
passes for the agent. A copy of the agent's DID key tries each way round
that here, against a real vitals service.
"""

from __future__ import annotations

import os
from typing import Any, Optional, Tuple

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")
pytest.importorskip("httpx", reason="httpx not installed")

from _attack_world import now_text  # noqa: E402
from test_job_pass_attacks import PassWorld  # noqa: E402


def _ask(w: PassWorld, session: Any) -> Tuple[int, Any, Optional[dict]]:
    """POST /job-pass for ``session``, signed by the lead's DID key."""
    import httpx

    from vouch.heartbeat import _beats
    from vouch.job._rules import pass_context, rule

    session_id, _, key = session.job_session()
    request = rule(
        "job.passRequestBuild",
        postQuantum=False,
        agent=w.lead.did,
        agentSeed=_beats._agent_seed(w.lead).hex(),
        sessionId=session_id,
        sessionKey=key,
        card=pass_context(w.card)["cardDigest"],
        created=now_text(),
    )["request"]
    answer = httpx.post(f"{w.url}/job-pass", json={"request": request, "jobCard": w.card})
    body = answer.json()
    return answer.status_code, body.get("reasons"), body.get("jobPass")


def _copy(w: PassWorld, follow: Optional[str] = None, reveal: Optional[str] = None) -> Any:
    """A copy of the lead's DID key opens a session with a session key of
    its own at the vitals service."""
    import httpx

    from vouch.heartbeat.session import HeartbeatSession

    copy = HeartbeatSession(w.lead, audience=w.vitals.did, job_key=True)
    if follow is not None:
        copy.follow(follow)
    if reveal is not None:
        copy.predecessor_reveal = reveal
    answer = httpx.post(f"{w.url}/heartbeat", json=copy.build_request().to_dict())
    assert answer.status_code == 200, answer.json()
    return copy


def _lead_session(w: PassWorld) -> Any:
    from vouch.heartbeat import _beats

    return _beats._beats[w.lead.did].session


def _lead_pass(w: PassWorld) -> Optional[dict]:
    """The lead's job pass, asked for afresh."""
    from vouch.heartbeat import _beats

    _beats._beats[w.lead.did].job_pass = None
    return w.lead.job_pass


def _allowed(w: PassWorld, job_pass: dict, seed: bytes, n: int = 5) -> int:
    """Lookups the counter allows under ``job_pass``, proved by ``seed``."""
    from vouch.job._rules import session_proof

    allowed = 0
    for i in range(n):
        arguments = {"customer_id": f"C{i}"}
        credential = w.signed(w.lead, arguments)
        _, reply = w.count(
            credential, arguments, job_pass, session_proof(credential, seed, now_text())
        )
        allowed += (reply.get("decision") or {}).get("allowed") is True
    return allowed


def test_a_copy_naming_the_live_session_before_it_beats_again_waits_and_is_never_trusted():
    import httpx

    with PassWorld() as w:
        w.beat(w.lead)
        lead = _lead_session(w)
        copy = _copy(w, follow=lead.session_id)
        status, reasons, got = _ask(w, copy)
        assert (status, reasons, got) == (409, ["job_session_waits_for_its_predecessor"], None)
        assert _lead_pass(w) is not None
        beat = lead.build_request()
        assert httpx.post(f"{w.url}/heartbeat", json=beat.to_dict()).status_code == 200
        status, reasons, got = _ask(w, copy)
        assert got is None and reasons == ["job_session_not_trusted"], (status, reasons)
        assert _lead_pass(w) is not None
        assert w.counts() == 0


@pytest.mark.parametrize("kind", ["random", "an earlier reveal of the lead"])
def test_a_forged_predecessor_reveal_proves_nothing(kind: str):
    import httpx

    from vouch.heartbeat.canary import _encode

    with PassWorld() as w:
        w.beat(w.lead)
        lead = _lead_session(w)
        if kind == "random":
            shown = _encode(os.urandom(32))
        else:
            # The lead's next heartbeat lands first: the secret it reveals is
            # no longer the one the session committed to last.
            beat = lead.build_request()
            assert httpx.post(f"{w.url}/heartbeat", json=beat.to_dict()).status_code == 200
            shown = beat.canary_reveal
            assert isinstance(shown, str)
        copy = _copy(w, follow=lead.session_id, reveal=shown)
        status, reasons, got = _ask(w, copy)
        assert got is None, (status, reasons)
        assert (status, reasons) in (
            (409, ["job_session_waits_for_its_predecessor"]),
            (403, ["job_session_not_trusted"]),
        )
        assert _lead_pass(w) is not None


def test_a_copy_and_then_an_honest_restart_stop_job_passes_for_both():
    with PassWorld() as w:
        w.beat(w.lead)
        copy = _copy(w, follow=_lead_session(w).session_id)
        w.lead.stop_heartbeats()
        w.started.remove(w.lead)
        w.beat(w.lead)
        assert _lead_pass(w) is None
        status, reasons, got = _ask(w, copy)
        assert got is None and reasons == ["job_session_key_conflict"], (status, reasons)


def test_a_thief_who_opens_first_stops_working_once_the_lead_opens():
    """A thief with the DID key alone opens a session before the lead ever
    starts. It can work under the card until the lead opens; from then on
    neither gets a job pass, and the pass it holds is no good."""
    with PassWorld() as w:
        thief = _copy(w)
        status, _, stolen = _ask(w, thief)
        assert status == 200 and stolen is not None
        w.beat(w.lead)
        status, reasons, again = _ask(w, thief)
        assert again is None, (status, reasons)
        assert _allowed(w, stolen, thief.job_session()[1]) == 0


def test_a_reveal_taken_from_the_leads_heartbeat_on_the_way_gets_no_working_pass():
    """The copy sees the lead's next heartbeat before it lands and shows its
    reveal as the predecessor's secret. Once the lead's heartbeat lands,
    no pass the copy holds may count."""
    import httpx

    with PassWorld() as w:
        w.beat(w.lead)
        lead = _lead_session(w)
        beat = lead.build_request()
        copy = _copy(w, follow=lead.session_id, reveal=beat.canary_reveal)
        _, _, got = _ask(w, copy)
        assert httpx.post(f"{w.url}/heartbeat", json=beat.to_dict()).status_code == 200
        assert got is None or _allowed(w, got, copy.job_session()[1]) == 0


def test_a_freeze_outlives_a_restart_of_the_vitals_service():
    from vouch.heartbeat.vitals import HeartbeatVitals

    with PassWorld() as w:
        w.beat(w.lead)
        lead = _lead_session(w)
        _copy(w, follow=lead.session_id)
        _copy(w, follow=lead.session_id)
        found, why = w.coordinator.job_session(w.lead.did, lead.session_id)
        assert found is None and why == "job_session_key_conflict"
        again = HeartbeatVitals(
            key_resolver=w.coordinator.key_resolver,
            vitals_did=w.vitals.did,
            store=w.coordinator.store,
            lineage=w.coordinator.lineage,
        )
        found, why = again.job_session(w.lead.did, lead.session_id)
        assert found is None and why == "job_session_key_conflict", found
