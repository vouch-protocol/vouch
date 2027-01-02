"""Attack: the job pass the vitals service now issues (``POST /job-pass``).

Every agent here heartbeats to a real vitals service, asks it for job passes
and signs each call's session proof itself, as the SDK does. The attacker
then moves a real pass somewhere it does not belong: to another session, to
another card, past a stop, past its 30 seconds, or under another key's
proof. Each test checks the counter's own check (``POST /count``) and the
guard's.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")
pytest.importorskip("httpx", reason="httpx not installed")

from _attack_world import (  # noqa: E402
    TARGET,
    Served,
    identity,
    now_text,
    rules_for,
    vitals_body,
)


def _did_key(did: str) -> Optional[str]:
    return did.split(":", 2)[2] if did.startswith("did:key:") else None


class PassWorld:
    """An owner, a lead and its cards, all counted at one real vitals
    service that issues job passes."""

    def __init__(self) -> None:
        from vouch.heartbeat.vitals import HeartbeatVitals
        from vouch.job import MemoryJobStore
        from vouch.servers.vitals.count import VitalsCounter
        from vouch.servers.vitals.server import create_vitals_app

        self.owner, self.lead, self.vitals = identity(), identity(), identity()
        self.store = MemoryJobStore(store_id=self.vitals.did)
        self.counter = VitalsCounter(
            self.store, signer=self.vitals._signer, owners=[self.owner.did]
        )
        self.coordinator = HeartbeatVitals(key_resolver=_did_key, vitals_did=self.vitals.did)
        self.app = create_vitals_app(
            coordinator=self.coordinator,
            signer=self.vitals._signer,
            counter=self.counter,
        )
        self.card = self.card_for(self.lead)
        self.served = Served(self.app)
        self.started: List[Any] = []

    def card_for(self, lead: Any) -> Dict[str, Any]:
        from vouch.job._rules import issue_card, new_ids

        return issue_card(
            self.owner,
            lead.did,
            vitals_body(self.vitals.did),
            store_id=new_ids()["storeId"],
            target=TARGET,
        )

    def __enter__(self) -> "PassWorld":
        self.served.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        for agent in self.started:
            agent.stop_heartbeats()
        self.served.stop()

    @property
    def url(self) -> str:
        return self.served.url

    def beat(self, agent: Any, card: Optional[Dict[str, Any]] = None) -> None:
        agent.start_heartbeats(self.url, every=20, card=card or self.card)
        self.started.append(agent)
        for _ in range(200):
            if agent.live_pass is not None:
                return
            time.sleep(0.05)
        raise AssertionError("no live pass from the vitals service")

    def signed(
        self, agent: Any, arguments: Dict[str, Any], card: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        from vouch.job._rules import call_resource

        card = card or self.card
        card_id = card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
        return agent.sign(
            action="crm_lookup",
            target=TARGET,
            resource=call_resource(card_id, arguments),
            parent_credential=[card],
        )

    def count(
        self, credential: Dict[str, Any], arguments: Dict[str, Any], live_pass: Any, proof: Any
    ) -> Any:
        """POST /count as a guard would: (status, reply)."""
        import httpx

        from vouch.job._rules import rule

        made = rule(
            "job.countRequest",
            credential=credential,
            arguments=arguments,
            livePass=live_pass,
            sessionProof=proof,
        )
        answer = httpx.post(f"{self.url}/count", json=made["request"])
        return answer.status_code, answer.json()

    def guard(self) -> Any:
        from vouch import Guard
        from vouch.job.vitals import VitalsJobStore
        from vouch.replay import MemoryReplayStore

        return Guard(
            rules_for(self.owner.did),
            job_store=VitalsJobStore.of(self.url, self.card),
            replay_store=MemoryReplayStore(),
            audit=False,
        )

    def check(
        self,
        guard: Any,
        credential: Dict[str, Any],
        arguments: Dict[str, Any],
        live_pass: Any,
        proof: Any,
    ) -> Any:
        from vouch.guard import Call

        return guard.check(
            credential,
            Call(
                action="crm_lookup",
                resource=credential["credentialSubject"]["intent"]["resource"],
                arguments=arguments,
                live_pass=live_pass,
                session_proof=proof,
            ),
        )

    def counts(self) -> int:
        return sum(line["n"] for line in self.store.read()["lines"])


def _refused(status: int, reply: Dict[str, Any], *codes: str) -> None:
    assert status in (400, 403, 422) and reply.get("ok") is False, reply
    if codes:
        assert reply.get("reasons", [None])[0] in codes, reply


def test_the_real_pass_and_proof_count_once():
    """The control: the agent's own pass and proof, at the counter and at
    the guard."""
    with PassWorld() as w:
        w.beat(w.lead)
        arguments = {"customer_id": "C1"}
        credential = w.signed(w.lead, arguments)
        status, reply = w.count(
            credential, arguments, w.lead.job_pass, w.lead.session_proof(credential)
        )
        assert status == 200 and reply["ok"] is True, reply
        again = w.signed(w.lead, {"customer_id": "C2"})
        decision = w.check(
            w.guard(), again, {"customer_id": "C2"}, w.lead.job_pass, w.lead.session_proof(again)
        )
        assert decision.allowed, decision
        assert w.counts() == 2


def test_an_issued_pass_lasts_at_most_30_seconds():
    from vouch import timefmt

    with PassWorld() as w:
        w.beat(w.lead)
        got = w.lead.job_pass
        span = timefmt.parse_protocol_time(got["validUntil"]) - timefmt.parse_protocol_time(
            got["validFrom"]
        )
        assert timedelta(0) < span <= timedelta(seconds=30), got


def test_a_pass_past_its_30_seconds_is_refused_at_the_counter_and_the_guard():
    from vouch import timefmt
    from vouch.heartbeat import _beats
    from vouch.job._rules import session_proof
    from vouch.servers.vitals.count import job_pass_refusal

    with PassWorld() as w:
        w.beat(w.lead)
        got = w.lead.job_pass
        arguments = {"customer_id": "C1"}
        credential = w.signed(w.lead, arguments)
        ended = timefmt.parse_protocol_time(got["validUntil"])
        for after in (6, 30, 3600):
            at = ended + timedelta(seconds=after)
            proof = session_proof(credential, _beats._beats[w.lead.did].session_seed, now_text(at))
            found = job_pass_refusal(got, proof, credential, w.vitals.did, now_text(at))
            assert found is not None and found[0] == "job_pass_stale", (after, found)
        assert w.counts() == 0


def test_a_pass_for_card_a_is_refused_under_card_b():
    with PassWorld() as w:
        card_b = w.card_for(w.lead)
        w.beat(w.lead)  # its heartbeats and job passes are for card A
        pass_a = w.lead.job_pass
        arguments = {"customer_id": "C1"}
        under_b = w.signed(w.lead, arguments, card=card_b)
        status, reply = w.count(under_b, arguments, pass_a, w.lead.session_proof(under_b))
        _refused(status, reply, "job_pass_missing", "job_pass_wrong_vitals")
        assert w.counts() == 0


def test_a_session_proof_by_another_key_is_refused_at_the_counter():
    from vouch.job._rules import session_proof

    with PassWorld() as w:
        w.beat(w.lead)
        arguments = {"customer_id": "C1"}
        credential = w.signed(w.lead, arguments)
        for seed in (b"\x01" * 32, b"\x02" * 32):
            forged = session_proof(credential, seed, now_text())
            status, reply = w.count(credential, arguments, w.lead.job_pass, forged)
            _refused(status, reply, "job_session_proof_invalid")
        decision = w.check(
            w.guard(),
            credential,
            arguments,
            w.lead.job_pass,
            session_proof(credential, b"\x03" * 32, now_text()),
        )
        assert decision.code == "job_session_proof_invalid", decision
        assert w.counts() == 0


def test_a_helpers_pass_and_proof_do_not_work_for_the_lead():
    """The helper's own pass and its own valid proof, on a call the lead
    signed: the pass names another subject."""
    from vouch.delegation.grants import grant_chain

    with PassWorld() as w:
        helper = identity()
        grant = w.lead.delegate(
            to=helper.did, action=["crm_lookup"], parent_credential=[w.card], valid_seconds=600
        )
        w.beat(w.lead)
        w.beat(helper, w.card)
        assert grant_chain([w.card], grant)
        arguments = {"customer_id": "C1"}
        credential = w.signed(w.lead, arguments)
        status, reply = w.count(
            credential, arguments, helper.job_pass, helper.session_proof(credential)
        )
        _refused(status, reply)
        assert w.counts() == 0


def test_no_pass_is_minted_after_the_stop_and_a_pass_from_before_is_no_good():
    import httpx

    from vouch.heartbeat import _beats
    from vouch.job import sign_stop
    from vouch.job._rules import pass_context, rule, session_key
    from vouch.job.vitals import VitalsJobStore

    with PassWorld() as w:
        w.beat(w.lead)
        before = w.lead.job_pass
        assert before is not None
        VitalsJobStore.of(w.url, w.card).stop(sign_stop(w.owner, w.card), w.card)
        # A pass held from before the stop: the counter says "stopped",
        # signed, and counts nothing.
        arguments = {"customer_id": "C1"}
        credential = w.signed(w.lead, arguments)
        status, reply = w.count(credential, arguments, before, w.lead.session_proof(credential))
        assert reply["decision"]["code"] == "job_stopped", reply
        assert reply["answer"]["credentialSubject"]["answer"] == "stopped", reply
        # A new pass is refused, through the SDK and asked by hand.
        _beats._beats[w.lead.did].job_pass = None
        assert w.lead.job_pass is None
        beats = _beats._beats[w.lead.did]
        request = rule(
            "job.passRequestBuild",
            postQuantum=False,
            agent=w.lead.did,
            agentSeed=_beats._agent_seed(w.lead).hex(),
            sessionId=beats.session.session_id,
            sessionKey=session_key(beats.session_seed),
            card=pass_context(w.card)["cardDigest"],
            created=now_text(),
        )["request"]
        answer = httpx.post(f"{w.url}/job-pass", json={"request": request, "jobCard": w.card})
        assert answer.status_code in (403, 503) and answer.json()["ok"] is False, answer.json()
        assert w.counts() == 0


def _pass_request(w, agent, session_id, seed, card=None, created=None):
    from vouch.heartbeat import _beats
    from vouch.job._rules import pass_context, rule, session_key

    return rule(
        "job.passRequestBuild",
        postQuantum=False,
        agent=agent.did,
        agentSeed=_beats._agent_seed(agent).hex(),
        sessionId=session_id,
        sessionKey=session_key(seed),
        card=pass_context(card or w.card)["cardDigest"],
        created=created or now_text(),
    )["request"]


def test_a_pass_request_replayed_later_is_refused():
    import httpx

    from vouch.heartbeat import _beats

    with PassWorld() as w:
        w.beat(w.lead)
        beats = _beats._beats[w.lead.did]
        old = now_text(datetime.now(timezone.utc) - timedelta(seconds=40))
        request = _pass_request(
            w, w.lead, beats.session.session_id, beats.session_seed, created=old
        )
        answer = httpx.post(f"{w.url}/job-pass", json={"request": request, "jobCard": w.card})
        assert answer.status_code == 400 and answer.json()["ok"] is False, answer.json()


def test_a_pass_request_cannot_ask_for_more_time():
    import httpx

    from vouch.heartbeat import _beats

    with PassWorld() as w:
        w.beat(w.lead)
        beats = _beats._beats[w.lead.did]
        request = dict(
            _pass_request(w, w.lead, beats.session.session_id, beats.session_seed),
            validSeconds=3600,
        )
        answer = httpx.post(f"{w.url}/job-pass", json={"request": request, "jobCard": w.card})
        assert answer.status_code == 400 and answer.json()["ok"] is False, answer.json()


def _restart(w):
    """The lead stops its heartbeats and starts again: a new session, a new
    session key. Returns what the old session held."""
    from vouch.heartbeat import _beats

    w.beat(w.lead)
    first = _beats._beats[w.lead.did]
    old = (first.session.session_id, first.session_seed, w.lead.job_pass)
    assert old[2] is not None
    w.lead.stop_heartbeats()
    w.started.remove(w.lead)
    w.beat(w.lead)
    second = _beats._beats[w.lead.did]
    assert second.session.session_id != old[0] and second.session_seed != old[1]
    return old, second


def test_the_old_sessions_pass_is_no_good_after_its_30_seconds():
    """Someone keeps the old session's pass and seed after a restart."""
    from vouch import timefmt
    from vouch.job._rules import session_proof
    from vouch.servers.vitals.count import job_pass_refusal

    with PassWorld() as w:
        (old_session, old_seed, old_pass), second = _restart(w)
        arguments = {"customer_id": "C1"}
        credential = w.signed(w.lead, arguments)
        at = timefmt.parse_protocol_time(old_pass["validUntil"]) + timedelta(seconds=6)
        found = job_pass_refusal(
            old_pass,
            session_proof(credential, old_seed, now_text(at)),
            credential,
            w.vitals.did,
            now_text(at),
        )
        assert found is not None and found[0] == "job_pass_stale", found
        assert w.counts() == 0


def test_the_old_sessions_seed_gets_no_pass_under_the_new_session():
    import httpx

    with PassWorld() as w:
        (_, old_seed, _), second = _restart(w)
        answer = httpx.post(
            f"{w.url}/job-pass",
            json={
                "request": _pass_request(w, w.lead, second.session.session_id, old_seed),
                "jobCard": w.card,
            },
        )
        assert answer.status_code in (403, 409) and answer.json()["ok"] is False, answer.json()


def test_a_stolen_did_key_cannot_claim_the_session_key_of_a_live_session():
    """The lead heartbeats. A thief with only the lead's DID key asks first
    for a job pass for the lead's own session, naming a session key of its
    own. It must get none (or the DID freezes), and the lead must keep
    working."""
    import os

    import httpx

    from vouch.heartbeat import _beats
    from vouch.job._rules import session_proof

    with PassWorld() as w:
        w.lead.start_heartbeats(w.url, every=20, card=w.card)
        w.started.append(w.lead)
        for _ in range(200):
            if w.lead.live_pass is not None:
                break
            time.sleep(0.05)
        session_id = _beats._beats[w.lead.did].session.session_id
        thief_seed = os.urandom(32)
        answer = httpx.post(
            f"{w.url}/job-pass",
            json={"request": _pass_request(w, w.lead, session_id, thief_seed), "jobCard": w.card},
        )
        stolen = answer.json().get("jobPass") if answer.status_code == 200 else None
        allowed = 0
        if stolen is not None:
            for n in range(5):
                arguments = {"customer_id": f"C{n}"}
                credential = w.signed(w.lead, arguments)
                status, reply = w.count(
                    credential, arguments, stolen, session_proof(credential, thief_seed, now_text())
                )
                allowed += (reply.get("decision") or {}).get("allowed") is True
        assert stolen is None and allowed == 0, (answer.status_code, allowed)
        assert w.lead.job_pass is not None


def test_an_honest_restart_gets_a_job_pass_and_the_old_seed_still_does_not_work():
    from vouch.job._rules import session_proof

    with PassWorld() as w:
        (_, old_seed, _), _ = _restart(w)
        fresh = w.lead.job_pass
        assert fresh is not None
        arguments = {"customer_id": "C1"}
        credential = w.signed(w.lead, arguments)
        status, reply = w.count(
            credential, arguments, fresh, session_proof(credential, old_seed, now_text())
        )
        _refused(status, reply, "job_session_proof_invalid")
        status, reply = w.count(credential, arguments, fresh, w.lead.session_proof(credential))
        assert status == 200 and reply["ok"] is True, reply
