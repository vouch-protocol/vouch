"""Job passes from the vitals service, end to end, with passes required.

A card counted at a vitals service (``countedAt.vitals``) needs, with each
call, a job pass from that service naming the agent's session key, and a
proof by that key over the call. Here every agent heartbeats to a real vitals
service, asks it for job passes and signs each call's session proof itself.
The story: one lead and 20 helpers, 100 lookups with a limit of 20 give 20,
20 emails with a limit of 1 give 1, a deploy waits for one yes, and one stop
reaches all 21. The counter checks the pass and the proof again itself.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")
pytest.importorskip("httpx", reason="httpx not installed")

from test_vitals_count import serving  # noqa: E402
from vouch import AgentIdentity, Guard  # noqa: E402
from vouch.delegation.grants import grant_chain  # noqa: E402
from vouch.guard import Call  # noqa: E402
from vouch.heartbeat.session import HeartbeatSession  # noqa: E402
from vouch.heartbeat.vitals import HeartbeatVitals  # noqa: E402
from vouch.job import MemoryJobStore, approve_request, sign_stop  # noqa: E402
from vouch.job._rules import (  # noqa: E402
    call_resource,
    issue_card,
    new_ids,
    now_text,
    pass_context,
    rule,
    session_proof,
)
from vouch.job.vitals import VitalsJobStore  # noqa: E402
from vouch.policy import Rules  # noqa: E402
from vouch.replay import MemoryReplayStore  # noqa: E402
from vouch.servers.vitals.count import VitalsCounter, job_pass_refusal  # noqa: E402
from vouch.servers.vitals.server import create_vitals_app  # noqa: E402

TARGET = "acme-dev"
#: How long a test waits for one request to the vitals service, the same
#: wait the crowd test gives its guards (tests/swarm/attacks/test_crowd.py).
#: A freeze or an unfreeze is written to disk before the answer, and a busy
#: machine's disk can take seconds for that.
WAIT = 20
ACTIONS = ("read_file", "run_tests", "crm_lookup", "send_email", "deploy")


def _body(vitals: str) -> Dict[str, Any]:
    return {
        "title": "Fix the login bug, look up 20 customers, email Asha",
        "endsIn": 3600,
        "vitals": vitals,
        "lines": [
            {"action": "read_file", "where": {"path": {"within": "acme-app/"}}},
            {"action": "run_tests"},
            {"action": "crm_lookup", "different": "customer_id", "max": 20},
            {"action": "send_email", "max": 1, "where": {"to": {"value": "asha@acme.com"}}},
            {"action": "deploy", "ask": True},
        ],
    }


def _did_key(did: str) -> Optional[str]:
    return did.split(":", 2)[2] if did.startswith("did:key:") else None


class Job:
    """One owner, one lead, a vitals service that counts the card, guards."""

    def __init__(self) -> None:
        self.owner = AgentIdentity(persist=False)
        self.lead = AgentIdentity(persist=False)
        self.vitals = AgentIdentity(persist=False)
        self.counter = VitalsCounter(
            MemoryJobStore(store_id=self.vitals.did),
            signer=self.vitals._signer,
            owners=[self.owner.did],
        )
        self.coordinator = HeartbeatVitals(key_resolver=_did_key, vitals_did=self.vitals.did)
        self.app = create_vitals_app(
            coordinator=self.coordinator,
            signer=self.vitals._signer,
            counter=self.counter,
        )
        self.card = self.card_for(self.lead)
        self.card_id = self.card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
        self.chains: Dict[str, Any] = {self.lead.did: [self.card]}
        self.agents: List[Any] = [self.lead]
        self.url = ""

    def card_for(self, lead: Any) -> Dict[str, Any]:
        return issue_card(
            self.owner,
            lead.did,
            _body(self.vitals.did),
            store_id=new_ids()["storeId"],
            target=TARGET,
        )

    def helper(self) -> Any:
        helper = AgentIdentity(persist=False)
        grant = self.lead.delegate(
            to=helper.did,
            action=["read_file", "run_tests", "crm_lookup", "send_email"],
            parent_credential=[self.card],
            valid_seconds=1800,
        )
        self.chains[helper.did] = grant_chain([self.card], grant)
        self.agents.append(helper)
        return helper

    def guard(self) -> Guard:
        rules = Rules(target=TARGET, roots=[self.owner.did])
        for action in ACTIONS:
            rules = rules.allow(action, resource="job:*/*")
        return Guard(
            rules,
            job_store=VitalsJobStore.of(self.url, self.card),
            replay_store=MemoryReplayStore(),
            audit=False,
        )

    def beat(self, agent: Any) -> None:
        agent.start_heartbeats(self.url, every=20, card=self.card)
        for _ in range(200):
            if agent.live_pass is not None:
                return
            time.sleep(0.05)
        raise AssertionError("no live pass from the vitals service")

    def signed(self, agent: Any, action: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        return agent.sign(
            action=action,
            target=TARGET,
            resource=call_resource(self.card_id, arguments),
            parent_credential=self.chains[agent.did],
        )

    def call(self, guard: Guard, agent: Any, action: str, arguments: Dict[str, Any]) -> Any:
        return self.check(guard, agent, action, arguments, self.signed(agent, action, arguments))

    def check(
        self,
        guard: Guard,
        agent: Any,
        action: str,
        arguments: Dict[str, Any],
        credential: Dict[str, Any],
    ) -> Any:
        return guard.check(
            credential,
            Call(
                action=action,
                resource=credential["credentialSubject"]["intent"]["resource"],
                arguments=arguments,
                live_pass=agent.job_pass,
                session_proof=agent.session_proof(credential),
            ),
        )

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


def test_the_agent_gets_a_job_pass_for_its_session_key(job: Any) -> None:
    job.beat(job.lead)
    got = job.lead.job_pass
    assert got is not None
    subject = got["credentialSubject"]
    assert subject["id"] == job.lead.did
    assert subject["job"] == pass_context(job.card)["cardDigest"]
    assert got["issuer"] == [job.vitals.did]
    # 30 seconds at most, and the same pass is reused while it lasts.
    assert job.lead.job_pass == got


def test_the_story_holds_with_job_passes_required(job: Any) -> None:
    helpers = [job.helper() for _ in range(20)]
    for agent in job.agents:
        job.beat(agent)
    guards = [job.guard() for _ in range(3)]

    # 100 lookups of 100 customers, limit 20 different: 20 allowed.
    # All are signed before the first answer, so none is a try after "full",
    # however slow this machine is.
    asks = [(job.agents[n % 21], "crm_lookup", {"customer_id": f"C{n}"}) for n in range(100)]
    signed = [job.signed(*ask) for ask in asks]
    lookups = [
        job.check(guards[n % 3], *ask, made) for n, (ask, made) in enumerate(zip(asks, signed))
    ]
    assert sum(d.allowed for d in lookups) == 20
    assert {d.code for d in lookups if not d.allowed} == {"job_full"}

    # 20 emails to Asha, limit 1: 1 allowed.
    emails = [
        job.call(guards[n % 3], helpers[n], "send_email", {"to": "asha@acme.com"})
        for n in range(20)
    ]
    assert sum(d.allowed for d in emails) == 1

    # The deploy waits for one yes, and runs once.
    asked = job.call(guards[0], job.lead, "deploy", {"env": "prod"})
    assert asked.code == "job_ask", asked
    store = VitalsJobStore.of(job.url, job.card)
    waiting = [r for r in store.requests_as(job.owner, job.card) if r["action"] == "deploy"]
    assert len(waiting) == 1
    approve_request(job.owner, store, waiting[0]["n"], job.card)
    ran = [job.call(g, job.lead, "deploy", {"env": "prod"}) for g in guards[1:]]
    assert sum(d.allowed for d in ran) == 1

    # Free lines go on before the stop.
    assert job.call(guards[0], helpers[0], "run_tests", {}).allowed

    # One stop reaches all 21: no job pass, and no call goes through.
    store.stop(sign_stop(job.owner, job.card), job.card)
    for agent in job.agents:
        assert job.call(guards[1], agent, "run_tests", {}).allowed is False
    from vouch.heartbeat import _beats

    for agent in job.agents:
        # A pass already held lasts its few seconds; a new one is refused.
        _beats._beats[agent.did].job_pass = None
        assert agent.job_pass is None


def _signed_request(job: Any, agent: Any) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    """A call by ``agent``, its job pass and its session proof."""
    credential = job.signed(agent, "crm_lookup", {"customer_id": "C1"})
    return credential, agent.job_pass, agent.session_proof(credential)


def test_the_counter_refuses_what_the_pass_and_proof_do_not_cover(job: Any) -> None:
    job.beat(job.lead)
    credential, got, proof = _signed_request(job, job.lead)
    now = now_text()

    def code(live_pass: Any, sproof: Any, cred: Any = credential, at: str = now) -> Any:
        found = job_pass_refusal(live_pass, sproof, cred, job.vitals.did, at)
        return None if found is None else found[0]

    assert code(got, proof) is None
    # A missing pass.
    assert code(None, proof) == "job_pass_missing"
    # An expired pass: the same pass 40 seconds on.
    later = now_text(datetime.now(timezone.utc) + timedelta(seconds=40))
    assert code(got, proof, at=later) == "job_pass_stale"
    # A pass for another card, from this vitals service.
    other_lead = AgentIdentity(persist=False)
    other = job.card_for(other_lead)
    other_lead.start_heartbeats(job.url, every=20, card=other)
    job.agents.append(other_lead)
    for _ in range(200):
        if other_lead.live_pass is not None:
            break
        time.sleep(0.05)
    assert code(other_lead.job_pass, proof) in ("job_pass_missing", "job_pass_wrong_vitals")
    # A copied key with no session key: the call alone, with no proof.
    assert code(got, None) == "job_session_proof_missing"
    # A forged session proof: by another key.
    forged = session_proof(credential, b"\x01" * 32, now)
    assert code(got, forged) == "job_session_proof_invalid"
    # A replayed proof: the proof of another call of the same agent.
    another = job.signed(job.lead, "crm_lookup", {"customer_id": "C2"})
    assert code(got, job.lead.session_proof(another)) == "job_session_proof_invalid"
    # A copied key opening its own session key gets nothing for the agent's
    # pass: the pass names the agent's session key.
    thief = session_proof(credential, b"\x02" * 32, now)
    assert code(got, thief) == "job_session_proof_invalid"


def test_a_job_pass_request_is_the_agents_own(job: Any) -> None:
    import httpx

    from vouch.job._rules import rule, session_key

    job.beat(job.lead)
    card = pass_context(job.card)["cardDigest"]
    stranger = AgentIdentity(persist=False)
    from vouch.heartbeat._beats import _agent_seed

    # Signed by another key for the lead's DID: refused.
    request = rule(
        "job.passRequestBuild",
        postQuantum=False,
        agent=stranger.did,
        agentSeed=_agent_seed(stranger).hex(),
        sessionId="urn:uuid:x",
        sessionKey=session_key(b"\x03" * 32),
        card=card,
        created=now_text(),
    )["request"]
    request["agent"] = job.lead.did
    answer = httpx.post(f"{job.url}/job-pass", json={"request": request, "jobCard": job.card})
    assert answer.status_code == 400
    # The stranger's own request, with no live session at this vitals: none.
    request["agent"] = stranger.did
    answer = httpx.post(f"{job.url}/job-pass", json={"request": request, "jobCard": job.card})
    assert answer.status_code == 403
    assert answer.json()["reasons"] == ["no_live_pass_for_session"]


def test_a_request_past_the_size_limit_is_refused_before_anything_reads_it(
    job: Any, monkeypatch: Any
) -> None:
    import httpx

    from vouch.job import _rules
    from vouch.servers.vitals import server

    asked = []
    real_rule, real_parse = _rules.rule, server._parse_json
    monkeypatch.setattr(_rules, "rule", lambda n, **k: asked.append(n) or real_rule(n, **k))
    monkeypatch.setattr(server, "_parse_json", lambda raw: asked.append("parse") or real_parse(raw))
    limit = server.MAX_JOB_PASS_REQUEST_BYTES
    headers = {"content-type": "application/json"}
    whole = json.dumps({"request": {"x": "y" * limit}, "jobCard": job.card}).encode()
    for body in (whole, (whole[i : i + 4096] for i in range(0, len(whole), 4096))):
        # Once with its length in a header, and once in pieces with none.
        answer = httpx.post(f"{job.url}/job-pass", content=body, headers=headers)
        assert answer.status_code == 413 and answer.json()["reasons"] == ["body_too_large"]
    assert asked == []
    # Under the limit, a request that is not signed is refused before the card is looked at.
    looked = []
    monkeypatch.setattr(
        "vouch.servers.vitals.count.VitalsCounter._card_here",
        lambda self, card: looked.append(card),
    )
    body = {"request": {"x": "y" * (limit // 2)}, "jobCard": job.card}
    answer = httpx.post(f"{job.url}/job-pass", json=body)
    assert answer.status_code == 400 and looked == []


def test_a_session_key_other_than_the_one_the_session_opened_with_gets_no_pass(job: Any) -> None:
    """A holder of the lead's DID key alone asks for a job pass for the
    lead's own live session, naming a session key of its own. The session
    key is the one the session's signed opening named, so it gets none, and
    the lead keeps working."""
    import httpx

    from vouch.job._rules import rule, session_key

    job.beat(job.lead)
    request = rule(
        "job.passRequestBuild",
        postQuantum=False,
        agent=job.lead.did,
        agentSeed=_agent_seed_hex(job.lead),
        sessionId=_session_of(job.lead).session_id,
        sessionKey=session_key(b"\x04" * 32),
        card=pass_context(job.card)["cardDigest"],
        created=now_text(),
    )["request"]
    answer = httpx.post(f"{job.url}/job-pass", json={"request": request, "jobCard": job.card})
    assert answer.status_code == 403
    assert answer.json()["reasons"] == ["job_session_key_not_opened"]
    assert job.lead.job_pass is not None


def test_a_count_without_the_job_pass_is_refused_at_the_counter(job: Any) -> None:
    import httpx

    from vouch.job._rules import rule

    job.beat(job.lead)
    credential = job.signed(job.lead, "crm_lookup", {"customer_id": "C1"})
    arguments = {"customer_id": "C1"}
    for code, extra in (
        ("job_pass_missing", {}),
        # The session's live pass in place of a job pass.
        (
            "job_pass_stale",
            {"livePass": job.lead.live_pass, "sessionProof": job.lead.session_proof(credential)},
        ),
        # The job pass with no session proof: a copied DID key has no other.
        ("job_session_proof_missing", {"livePass": job.lead.job_pass}),
    ):
        nonce = rule("job.countRequest", credential=credential, arguments=arguments)["nonce"]
        body = {"credential": credential, "arguments": arguments, "nonce": nonce, **extra}
        answer = httpx.post(f"{job.url}/count", json=body)
        said = answer.json()
        assert answer.status_code == 422 and said["reasons"] == [code], said
    # And the guard refuses the session's live pass for a call under the card.
    guard = job.guard()
    decision = guard.check(
        credential,
        Call(
            action="crm_lookup",
            resource=credential["credentialSubject"]["intent"]["resource"],
            arguments=arguments,
            live_pass=job.lead.live_pass,
            session_proof=job.lead.session_proof(credential),
        ),
    )
    assert decision.allowed is False
    assert decision.code.startswith("job_")


def _copy_session(job: Any, follow: Optional[str] = None) -> Any:
    """A copy of the lead's key opens a session of its own, with a session
    key of its own, at the vitals service: (session, its opening's answer)."""
    import httpx

    copy = HeartbeatSession(job.lead, audience=job.vitals.did, job_key=True)
    if follow is not None:
        copy.follow(follow)
    answer = httpx.post(f"{job.url}/heartbeat", json=copy.build_request().to_dict(), timeout=WAIT)
    assert answer.status_code == 200, answer.json()
    return copy


def _ask(job: Any, session: Any) -> Any:
    import httpx

    from vouch.job._rules import rule

    session_id, _, key = session.job_session()
    request = rule(
        "job.passRequestBuild",
        postQuantum=False,
        agent=job.lead.did,
        agentSeed=_agent_seed_hex(job.lead),
        sessionId=session_id,
        sessionKey=key,
        card=pass_context(job.card)["cardDigest"],
        created=now_text(),
    )["request"]
    return httpx.post(f"{job.url}/job-pass", json={"request": request, "jobCard": job.card})


def _session_of(agent: Any) -> Any:
    from vouch.heartbeat import _beats

    return _beats._beats[agent.did].session


def test_a_copy_that_opens_a_session_of_its_own_freezes_job_passes(job: Any) -> None:
    job.beat(job.lead)
    assert job.lead.job_pass is not None
    # A fresh session beside the lead's live one: two holders of the key, or
    # one cannot tell. Neither side gets a job pass any more.
    got = _ask(job, _copy_session(job))
    assert got.status_code == 409, got.json()
    assert got.json()["reasons"] == ["job_session_key_conflict"]
    _drop_kept_pass(job.lead)
    assert job.lead.job_pass is None


def test_a_copy_that_opens_before_the_agent_is_frozen_once_the_agent_opens(job: Any) -> None:
    thief = _copy_session(job)
    got = _ask(job, thief)
    # Before the agent's first session nothing tells a copy from the agent.
    assert got.status_code == 200, got.json()
    job_pass = got.json()["jobPass"]
    job.beat(job.lead)
    assert job.lead.job_pass is None
    again = _ask(job, thief)
    assert again.json()["reasons"] == ["job_session_key_conflict"]
    # The pass it was given before is refused at the counter as well, with
    # a signed answer, so a guard says the agent is frozen.
    said = _count_said(job, job_pass, thief)
    assert said["ok"] is True and said["decision"]["code"] == "job_frozen", said
    credential = job.signed(job.lead, "run_tests", {})
    decision = job.guard().check(
        credential,
        Call(
            action="run_tests",
            resource=credential["credentialSubject"]["intent"]["resource"],
            arguments={},
            live_pass=job_pass,
            session_proof=session_proof(credential, thief.job_session()[1], now_text()),
        ),
    )
    assert (decision.allowed, decision.code, decision.reason) == (
        False,
        "job_frozen",
        "agent frozen",
    )


def test_a_secret_seen_on_the_path_does_not_hand_a_session_over(job: Any) -> None:
    job.beat(job.lead)
    lead = _session_of(job.lead)
    # The lead's next heartbeat, read on its way: it reveals a canary secret.
    nxt = lead.build_request()
    copy = HeartbeatSession(job.lead, audience=job.vitals.did, job_key=True)
    copy.follow(lead.session_id)
    copy.predecessor_reveal = nxt.canary_reveal
    import httpx

    assert (
        httpx.post(f"{job.url}/heartbeat", json=copy.build_request().to_dict()).status_code == 200
    )
    # A secret that is not the session's restart secret: never trusted.
    got = _ask(job, copy)
    assert got.json()["reasons"] == ["job_session_not_trusted"]
    assert httpx.post(f"{job.url}/heartbeat", json=nxt.to_dict()).status_code == 200
    assert _ask(job, copy).json()["reasons"] == ["job_session_not_trusted"]
    _drop_kept_pass(job.lead)
    assert job.lead.job_pass is not None


def test_a_freeze_holds_on_the_same_store_without_its_file(job: Any) -> None:
    _freeze_the_lead(job)
    started_again = HeartbeatVitals(
        key_resolver=job.coordinator.key_resolver,
        vitals_did=job.vitals.did,
        store=job.coordinator.store,
    )
    session_id = _session_of(job.lead).session_id
    assert started_again.job_session(job.lead.did, session_id)[1] == "job_session_key_conflict"
    assert started_again.unfreeze_job_passes(job.lead.did, {"id": "urn:uuid:test"}, "", "") is True
    assert started_again.job_session(job.lead.did, session_id)[1] != "job_session_key_conflict"


def _count_said(job: Any, job_pass: Any, session: Any) -> Dict[str, Any]:
    import httpx

    from vouch.job._rules import rule

    arguments = {"customer_id": "C9"}
    credential = job.signed(job.lead, "crm_lookup", arguments)
    proof = session_proof(credential, session.job_session()[1], now_text())
    nonce = rule("job.countRequest", credential=credential, arguments=arguments)["nonce"]
    body = {
        "credential": credential,
        "arguments": arguments,
        "nonce": nonce,
        "livePass": job_pass,
        "sessionProof": proof,
    }
    return dict(httpx.post(f"{job.url}/count", json=body).json())


def test_a_copy_that_follows_the_live_session_gets_no_job_pass(job: Any) -> None:
    job.beat(job.lead)
    lead_session = _session_of(job.lead)
    copy = _copy_session(job, follow=lead_session.session_id)
    # It shows no secret of the lead's session, which is still live.
    got = _ask(job, copy)
    assert got.status_code == 409, got.json()
    assert got.json()["reasons"] == ["job_session_waits_for_its_predecessor"]
    _drop_kept_pass(job.lead)
    assert job.lead.job_pass is not None
    # The lead beats on: the copy never gets one, even after the lead stops.
    import httpx

    beat = lead_session.build_request()
    assert httpx.post(f"{job.url}/heartbeat", json=beat.to_dict()).status_code == 200
    found, why = job.coordinator.job_session(job.lead.did, copy.session_id)
    assert found is None and why == "job_session_not_trusted"


def test_two_sessions_that_follow_one_session_freeze_job_passes(job: Any) -> None:
    job.beat(job.lead)
    lead_session = _session_of(job.lead)
    first = _copy_session(job, follow=lead_session.session_id)
    second = _copy_session(job, follow=lead_session.session_id)
    for session in (first, second):
        assert _ask(job, session).status_code in (403, 409)
    _drop_kept_pass(job.lead)
    assert job.lead.job_pass is None
    got = _ask(job, lead_session)
    assert got.json()["reasons"] == ["job_session_key_conflict"]


def test_an_honest_restart_gets_a_job_pass_at_once(job: Any) -> None:
    """The lead stops its heartbeats and starts again: its new session
    follows the old one and shows the old one's last secret, so it gets a
    job pass at once. The old seed works for neither session."""
    import httpx

    from vouch.job._rules import rule, session_key

    job.beat(job.lead)
    first = job.lead.job_pass
    old_id, old_seed, _ = _session_of(job.lead).job_session()
    job.lead.stop_heartbeats()
    job.beat(job.lead)
    again = job.lead.job_pass
    assert again is not None
    assert again["credentialSubject"]["sessionKey"] != first["credentialSubject"]["sessionKey"]
    new_id = _session_of(job.lead).session_id
    for session_id in (old_id, new_id):
        request = rule(
            "job.passRequestBuild",
            postQuantum=False,
            agent=job.lead.did,
            agentSeed=_agent_seed_hex(job.lead),
            sessionId=session_id,
            sessionKey=session_key(old_seed),
            card=pass_context(job.card)["cardDigest"],
            created=now_text(),
        )["request"]
        answer = httpx.post(f"{job.url}/job-pass", json={"request": request, "jobCard": job.card})
        assert answer.status_code == 403, answer.json()


def _drop_kept_pass(agent: Any) -> None:
    from vouch.heartbeat import _beats

    _beats._beats[agent.did].job_pass = None


def _agent_seed_hex(agent: Any) -> str:
    from vouch.heartbeat import _beats

    return _beats._agent_seed(agent).hex()


def _freeze_the_lead(job: Any) -> None:
    job.beat(job.lead)
    # A counted call: the lead is in the card's family at the counter.
    assert job.call(job.guard(), job.lead, "crm_lookup", {"customer_id": "C1"}).allowed
    lead_session = _session_of(job.lead)
    for _ in range(2):
        _copy_session(job, follow=lead_session.session_id)


def _word(job: Any, by: Any, did: Optional[str] = None) -> Dict[str, Any]:
    from vouch.heartbeat.job_freezes import UNFREEZE_ACTION, proof_digest

    did = did or job.lead.did
    proof = job.coordinator.job_freezes.proof(did)
    return by.sign(
        action=UNFREEZE_ACTION,
        target=job.vitals.did,
        resource=f"agents/{did}/{proof_digest(proof)}",
    )


def _unfreeze(job: Any, word: Any, card: Any = None) -> Any:
    import httpx

    body = {"did": job.lead.did, "card": card or job.card, "word": word}
    return httpx.post(f"{job.url}/job-unfreeze", json=body, timeout=WAIT)


def _lifted_said(reply: Dict[str, Any]) -> bool:
    """Whether a reply is the vitals service's signed word that it lifted the
    freeze (it is checked by the owner's store; here only what it says)."""
    said = (reply.get("answer") or {}).get("credentialSubject") or {}
    return (
        reply.get("ok") is True and said.get("answer") == "unfrozen" and said.get("lifted") is True
    )


def _freezes_file(job: Any, tmp_path: Any) -> str:
    from vouch.heartbeat.job_freezes import JobFreezes

    path = str(tmp_path / "freezes.jsonl")
    job.coordinator.job_freezes = JobFreezes(
        path, signer=job.vitals._signer, anchor_folder=path + ".store"
    )
    return path


def test_a_freeze_outlives_a_restart_and_only_the_owners_word_lifts_it(
    job: Any, tmp_path: Any
) -> None:
    from vouch.heartbeat.job_freezes import JobFreezes

    path = _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    assert job.coordinator.job_session(job.lead.did, "x")[1] == "job_session_key_conflict"
    # What froze it is kept with it: the signed openings.
    assert job.coordinator.job_freezes.proof(job.lead.did)["kind"] == "two_sessions_follow_one"
    # A restart reads the file: the agent stays frozen.
    assert job.lead.did in JobFreezes(
        path, signer=job.vitals._signer, anchor_folder=path + ".store"
    )
    # Anyone's word but the card owner's does nothing; the owner's lifts it, once.
    for signer, code in ((AgentIdentity(persist=False), 403), (job.lead, 403), (job.owner, 200)):
        answer = _unfreeze(job, _word(job, signer))
        assert answer.status_code == code, answer.json()
    assert _lifted_said(answer.json())
    word = _word(job, job.owner) if job.coordinator.job_freezes.proof(job.lead.did) else None
    assert word is None
    restarted = JobFreezes(path, signer=job.vitals._signer, anchor_folder=path + ".store")
    assert job.lead.did not in restarted


def test_an_unfreeze_word_lifts_one_freeze_once_even_across_a_restart(
    job: Any, tmp_path: Any
) -> None:
    from vouch.heartbeat.job_freezes import JobFreezes

    path = _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    word = _word(job, job.owner)
    assert _unfreeze(job, word).status_code == 200
    # Frozen again: the old word names the old freeze.
    lead_session = _session_of(job.lead)
    for _ in range(2):
        _copy_session(job, follow=lead_session.session_id)
    assert job.coordinator.job_frozen(job.lead.did)
    assert _unfreeze(job, word).status_code == 403
    # A vitals service started again on the same file knows the word was used.
    again = JobFreezes(path, signer=job.vitals._signer, anchor_folder=path + ".store")
    assert again.word_used(word["id"])


def test_only_the_owner_of_the_agents_card_lifts_its_freeze(job: Any, tmp_path: Any) -> None:
    _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    other = AgentIdentity(persist=False)
    job.counter._owners = sorted(set(job.counter._owners) | {other.did})
    other_card = issue_card(
        other, job.lead.did, _body(job.vitals.did), store_id=new_ids()["storeId"], target=TARGET
    )
    # Another owner the counter trusts, with a card of their own for the agent.
    answer = _unfreeze(job, _word(job, other), card=other_card)
    assert answer.status_code == 403 and answer.json()["reasons"] == ["agent_not_in_this_job"]
    # Their word with this job's card.
    answer = _unfreeze(job, _word(job, other))
    assert answer.status_code == 403 and answer.json()["reasons"] == ["not_the_owners_word"]
    assert job.coordinator.job_frozen(job.lead.did)


def test_a_word_for_one_freeze_never_lifts_a_freeze_that_came_after_its_check(
    job: Any, tmp_path: Any
) -> None:
    from vouch.heartbeat.job_freezes import proof_digest

    _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    did = job.lead.did
    first, second = _word(job, job.owner), _word(job, job.owner)
    assert first["id"] != second["id"]
    later = {"kind": "two_sessions_live", "seen": "a freeze that came after the check"}
    lift = job.coordinator.unfreeze_job_passes
    calls: List[str] = []

    def in_the_gap(*args: Any) -> bool:
        # Between the server's check of the first word and its unfreeze: the
        # second word lifts the first freeze, and a new freeze comes in.
        if not calls:
            calls.append("gap")
            freezes = job.coordinator.job_freezes
            assert lift(did, second, "", proof_digest(freezes.proof(did))) is True
            with job.coordinator._lock:
                job.coordinator._freeze_job_passes(did, later)
        return lift(*args)

    job.coordinator.unfreeze_job_passes = in_the_gap
    try:
        answer = _unfreeze(job, first)
    finally:
        del job.coordinator.unfreeze_job_passes
    assert calls == ["gap"]
    assert answer.status_code == 409 and answer.json()["reasons"] == ["freeze_changed"]
    # The new freeze stays: only a word that names it lifts it.
    assert job.coordinator.job_frozen(did)
    assert job.coordinator.job_freezes.proof(did) == later
    assert _unfreeze(job, first).status_code == 403
    assert _lifted_said(_unfreeze(job, _word(job, job.owner)).json())


def test_the_owner_lifts_a_freeze_with_one_call(job: Any, tmp_path: Any) -> None:
    _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    store = VitalsJobStore.of(job.url, job.card)
    assert store.frozen(job.lead.did)["frozen"] is True
    assert store.unfreeze(job.owner, job.card, job.lead.did) is True
    assert store.frozen(job.lead.did)["frozen"] is False
    assert store.unfreeze(job.owner, job.card, job.lead.did) is False


def test_a_freeze_being_written_holds_up_no_other_request(job: Any, tmp_path: Any) -> None:
    import threading

    import httpx

    _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    word = _word(job, job.owner)
    answers: Dict[str, Any] = {}

    def ask(name: str, send: Any) -> None:
        answers[name] = send()

    # A slow disk: the freeze list is held, as while a freeze is written.
    with job.coordinator.job_freezes._lock:
        asks = [
            threading.Thread(target=ask, args=("unfreeze", lambda: _unfreeze(job, word))),
            threading.Thread(
                target=ask,
                args=(
                    "freezes",
                    lambda: httpx.get(
                        f"{job.url}/job-freezes/{job.lead.did}?nonce={'n' * 32}", timeout=WAIT
                    ),
                ),
            ),
        ]
        for one in asks:
            one.start()
        time.sleep(0.3)
        # Both wait for the list in a worker thread; everything else is
        # answered meanwhile.
        started = time.monotonic()
        assert httpx.get(f"{job.url}/healthz", timeout=WAIT).status_code == 200
        assert time.monotonic() - started < 2
        assert not answers
    for one in asks:
        one.join(WAIT)
    assert answers["unfreeze"].status_code == 200
    assert answers["freezes"].status_code == 200


def test_a_slow_disk_under_an_unfreeze_holds_up_no_heartbeat(job: Any, tmp_path: Any) -> None:
    """The line that lifts a freeze is signed and written with no lock of the
    vitals service held: other agents' heartbeats are answered meanwhile."""
    import threading

    _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    word = _word(job, job.owner)
    log = job.coordinator.job_freezes._log  # noqa: SLF001
    writing, go_on = threading.Event(), threading.Event()
    append = log.append

    def slow(body: Any) -> None:
        writing.set()
        go_on.wait(WAIT)
        append(body)

    log.append = slow
    answers: Dict[str, Any] = {}
    lifting = threading.Thread(target=lambda: answers.update(unfreeze=_unfreeze(job, word)))
    lifting.start()
    try:
        assert writing.wait(WAIT)
        started = time.monotonic()
        job.beat(job.helper())
        assert time.monotonic() - started < 5
        assert not answers
    finally:
        go_on.set()
        lifting.join(WAIT)
    assert answers["unfreeze"].status_code == 200
    assert job.lead.did not in job.coordinator.job_freezes


def test_a_freeze_that_comes_while_a_lift_is_written_holds(job: Any, tmp_path: Any) -> None:
    """New evidence of two holders that comes while the owner's word is being
    written is not lost to the lift: the agent stays frozen by it, its
    sessions keep their mark, and a restart reads the same."""
    import threading

    from vouch.heartbeat.job_freezes import JobFreezes, proof_digest

    path = _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    did = job.lead.did
    word = _word(job, job.owner)
    freezes = job.coordinator.job_freezes
    log = freezes._log  # noqa: SLF001
    writing, go_on = threading.Event(), threading.Event()
    append = log.append

    def slow(body: Any) -> None:
        if "word" in body:
            writing.set()
            go_on.wait(WAIT)
        append(body)

    log.append = slow
    answers: Dict[str, Any] = {}
    lifting = threading.Thread(target=lambda: answers.update(unfreeze=_unfreeze(job, word)))
    lifting.start()
    second = {"kind": "two_sessions_follow_one", "second": True}
    try:
        assert writing.wait(WAIT)
        # What a heartbeat does when it sees two holders again.
        with job.coordinator._lock:  # noqa: SLF001
            job.coordinator._freeze_job_passes(did, second)  # noqa: SLF001
        assert did in freezes
    finally:
        go_on.set()
        lifting.join(WAIT)
    # What the heartbeat does next: its answer waits for the line.
    freezes.flush()
    assert answers["unfreeze"].status_code == 200
    assert did in freezes and freezes.proof(did) == second
    assert job.coordinator.job_frozen(did)
    marks = {
        job.coordinator._load_state(did, sid).get("job_frozen")  # noqa: SLF001
        for sid in job.coordinator._job_sessions_of(did)  # noqa: SLF001
    }
    assert marks == {proof_digest(second)}
    # On disk in the same order: the lift, then the new freeze.
    again = JobFreezes(path, signer=job.vitals._signer, anchor_folder=path + ".store")
    assert again.proof(did) == second


def _blocked_lift(job: Any, fail: bool) -> Any:
    """Start lifting the lead's freeze with its unfreeze line held back, and
    give (the thread, let it go on, its result)."""
    import threading

    freezes = job.coordinator.job_freezes
    log = freezes._log  # noqa: SLF001
    writing, go_on = threading.Event(), threading.Event()
    append = log.append

    def slow(body: Any) -> None:
        if "word" in body:
            writing.set()
            go_on.wait(WAIT)
            if fail:
                raise OSError("disk full")
        append(body)

    log.append = slow
    proof = freezes.proof(job.lead.did)
    word = _word(job, job.owner)
    got: Dict[str, Any] = {}

    def lift() -> None:
        from vouch.heartbeat.job_freezes import proof_digest

        try:
            got["lifted"] = freezes.unfreeze(job.lead.did, word, "0" * 64, proof_digest(proof))
        except OSError as e:
            got["error"] = e

    thread = threading.Thread(target=lift)
    thread.start()
    assert writing.wait(WAIT)
    return thread, go_on, got


def test_a_freeze_that_came_during_a_lift_that_failed_holds(job: Any, tmp_path: Any) -> None:
    """The lift is not made, and the freeze that came meanwhile, the newer
    evidence, is the one that holds: a word for the old freeze lifts nothing."""
    from vouch.heartbeat.job_freezes import FreezeChanged, JobFreezes, proof_digest

    path = _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    did = job.lead.did
    freezes = job.coordinator.job_freezes
    first = freezes.proof(did)
    second = {"kind": "two_sessions_follow_one", "second": True}
    thread, go_on, got = _blocked_lift(job, fail=True)
    try:
        assert freezes.add(did, second, write=False) == proof_digest(second)
    finally:
        go_on.set()
        thread.join(WAIT)
    assert isinstance(got.get("error"), OSError)
    assert freezes.proof(did) == second
    with pytest.raises(FreezeChanged):
        freezes.unfreeze(did, _word(job, job.owner), "0" * 64, proof_digest(first))
    again = JobFreezes(path, signer=job.vitals._signer, anchor_folder=path + ".store")
    assert again.proof(did) == second


def test_a_flush_waits_for_a_freeze_that_came_during_a_lift(job: Any, tmp_path: Any) -> None:
    """The answer to the heartbeat that froze the agent again goes out only
    once that freeze is on disk, after the unfreeze line."""
    import threading

    from vouch.heartbeat.job_freezes import JobFreezes

    path = _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    did = job.lead.did
    freezes = job.coordinator.job_freezes
    second = {"kind": "two_sessions_follow_one", "second": True}
    thread, go_on, got = _blocked_lift(job, fail=False)
    flushed = threading.Event()
    try:
        freezes.add(did, second, write=False)
        flushing = threading.Thread(target=lambda: (freezes.flush(), flushed.set()))
        flushing.start()
        assert not flushed.wait(1)
    finally:
        go_on.set()
        thread.join(WAIT)
    assert flushed.wait(WAIT) and got.get("lifted") is True
    again = JobFreezes(path, signer=job.vitals._signer, anchor_folder=path + ".store")
    assert again.proof(did) == second


def test_a_lift_of_a_freeze_whose_line_failed_writes_the_freeze_first(
    job: Any, tmp_path: Any
) -> None:
    """A freeze line that could not be written goes on disk ahead of the line
    that lifts it, so the log never lifts a freeze it does not hold."""
    from vouch.heartbeat.job_freezes import JobFreezes

    path = _freezes_file(job, tmp_path)
    freezes = job.coordinator.job_freezes
    log = freezes._log  # noqa: SLF001
    append = log.append

    def full(body: Any) -> None:
        raise OSError("disk full")

    log.append = full
    _freeze_the_lead(job)
    assert job.lead.did in freezes
    log.append = append
    assert _unfreeze(job, _word(job, job.owner)).status_code == 200
    again = JobFreezes(path, signer=job.vitals._signer, anchor_folder=path + ".store")
    assert job.lead.did not in again


def test_a_lift_the_log_does_not_hold_keeps_the_service_up_and_the_freeze(
    job: Any, tmp_path: Any, caplog: Any
) -> None:
    """A log from an older version can lift a freeze whose own line failed.
    Such a line lifts nothing: the service starts, what is frozen stays, and
    the owner is told how to lift it."""
    from vouch.heartbeat.job_freezes import JobFreezes

    path = _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    freezes = job.coordinator.job_freezes
    did = job.lead.did
    stray = job.owner.sign(
        action="unfreeze_job_passes", target=job.vitals.did, resource=f"agents/{did}/" + "0" * 64
    )
    freezes._log.append({"did": did, "at": "2027-01-02T00:00:00Z", "word": stray, "card": "c"})  # noqa: SLF001
    freezes._log.append(  # noqa: SLF001
        {"did": "did:key:z6MkNeverFrozen", "at": "2027-01-02T00:00:00Z", "word": stray, "card": "c"}
    )
    with caplog.at_level("WARNING", logger="vouch.vitals"):
        again = JobFreezes(path, signer=job.vitals._signer, anchor_folder=path + ".store")
    assert did in again and "did:key:z6MkNeverFrozen" not in again
    assert again.word_used(stray.get("id"))
    said = caplog.text
    assert "lifts nothing" in said and f"vouch job unfreeze {did}" in said


def test_a_count_answer_that_came_slowly_within_the_wait_is_used(
    job: Any, monkeypatch: Any
) -> None:
    job.beat(job.lead)
    counted = job.counter.count

    def slow(body: Any) -> Any:
        time.sleep(7)
        return counted(body)

    # Seven seconds: more than the five a guard's clock may be off from the
    # counter's, and well within the guard's wait.
    monkeypatch.setattr(job.counter, "count", slow)
    guard = job.guard()
    guard._job_store = VitalsJobStore.of(job.url, job.card, timeout=15)
    started = time.monotonic()
    decision = job.call(guard, job.lead, "crm_lookup", {"customer_id": "C1"})
    assert time.monotonic() - started >= 7
    assert decision.allowed, decision


@pytest.mark.parametrize("damage", ["delete", "empty", "edit", "append", "drop_last", "head"])
def test_a_freeze_file_that_was_changed_stops_the_start(
    job: Any, tmp_path: Any, damage: str
) -> None:
    import json
    import os

    from vouch.heartbeat.job_freezes import JobFreezes

    path = _freezes_file(job, tmp_path)
    _freeze_the_lead(job)
    assert _unfreeze(job, _word(job, job.owner)).status_code == 200
    lead_session = _session_of(job.lead)
    for _ in range(2):
        _copy_session(job, follow=lead_session.session_id)
    lines = open(path).read().splitlines()
    assert len(lines) == 3
    if damage == "delete":
        os.remove(path)
    elif damage == "empty":
        open(path, "w").close()
    elif damage == "edit":
        first = json.loads(lines[0])
        first["did"] = "did:key:z6MkOther"
        open(path, "w").write("\n".join([json.dumps(first)] + lines[1:]) + "\n")
    elif damage == "append":
        extra = {"did": job.lead.did, "at": "2026-12-29T00:00:00Z", "unfrozenBy": "nobody"}
        open(path, "a").write(json.dumps(extra) + "\n")
    elif damage == "drop_last":
        open(path, "w").write("\n".join(lines[:-1]) + "\n")
    else:
        os.remove(path + ".head")
    with pytest.raises(ValueError):
        JobFreezes(path, signer=job.vitals._signer, anchor_folder=path + ".store")


def test_four_honest_restarts_in_a_row_keep_job_passes(job: Any) -> None:
    job.beat(job.lead)
    for _ in range(4):
        job.lead.stop_heartbeats()
        job.beat(job.lead)
        _drop_kept_pass(job.lead)
        assert job.lead.job_pass is not None
        assert not job.coordinator.job_frozen(job.lead.did)


def test_a_stopped_session_ends_with_a_signed_last_heartbeat(job: Any) -> None:
    job.beat(job.lead)
    session = _session_of(job.lead)
    job.lead.stop_heartbeats()
    state = job.coordinator._load_state(job.lead.did, session.session_id)
    assert state.get("job_ended") is True
    # A copy of the key cannot end a live session: it has no canary secret.
    # And a beat after the end, by anyone, freezes job passes.
    import httpx

    after = session.build_request()
    httpx.post(f"{job.url}/heartbeat", json=after.to_dict())
    assert job.coordinator.job_frozen(job.lead.did)


def test_a_freeze_file_with_a_line_vitals_did_not_write_stops_the_start(tmp_path: Any) -> None:
    from vouch.heartbeat.job_freezes import JobFreezes

    signer = AgentIdentity(persist=False)._signer
    path = tmp_path / "freezes.jsonl"
    path.write_text('{"did": "did:key:z6Mk", "frozen": false}\n')
    with pytest.raises(ValueError):
        JobFreezes(str(path), signer=signer, anchor_folder=str(path) + ".store")


def _forget_in_process(agent: Any, send_last: bool) -> None:
    """The agent's process goes away: with its signed last heartbeat (a
    clean stop) or without (a crash). A new process knows nothing of it."""
    from vouch.heartbeat import _beats

    beats = _beats._beats.pop(agent.did)
    beats.job_key = beats.job_key and send_last
    beats.timer.stop()
    beats.timer = None
    _beats._ended.pop(agent.did, None)
    _beats._ended_secret.pop(agent.did, None)


def test_a_new_process_after_a_clean_stop_gets_job_passes(job: Any) -> None:
    job.beat(job.lead)
    old = _session_of(job.lead).session_id
    _forget_in_process(job.lead, send_last=True)
    job.beat(job.lead)
    # It waits while the ended session's live pass may still be good: a copy
    # that relayed the agent's secret into a last heartbeat shows up then.
    assert job.lead.job_pass is None
    assert _ask(job, _session_of(job.lead)).json()["reasons"] == [
        "job_session_waits_for_its_predecessor"
    ]
    assert not job.coordinator.job_frozen(job.lead.did)
    job.app.state.live_pass_store.delete(job.lead.did, old)
    _drop_kept_pass(job.lead)
    assert job.lead.job_pass is not None


def test_a_crashed_agent_back_while_its_old_session_looks_live_is_frozen(job: Any) -> None:
    job.beat(job.lead)
    _forget_in_process(job.lead, send_last=False)
    job.beat(job.lead)
    assert job.lead.job_pass is None
    assert job.coordinator.job_frozen(job.lead.did)


def test_a_last_heartbeat_after_the_handover_freezes_nothing(job: Any) -> None:
    import httpx

    job.beat(job.lead)
    old = _session_of(job.lead)
    # The next session opens first, with the old one's restart secret, as a
    # program whose last heartbeat is still on its way does.
    new = HeartbeatSession(job.lead, audience=job.vitals.did, job_key=True)
    new.follow(old.session_id)
    new.predecessor_reveal = old.restart_secret()
    assert httpx.post(f"{job.url}/heartbeat", json=new.build_request().to_dict()).status_code == 200
    last = old.build_request(end=True)
    assert httpx.post(f"{job.url}/heartbeat", json=last.to_dict()).status_code == 200
    assert not job.coordinator.job_frozen(job.lead.did)
    assert _ask(job, new).status_code == 200


def _forged_beat(job: Any, base: Any, reveal: Optional[str], end: bool = False) -> Any:
    """A heartbeat a copy of the lead's DID key signs for the lead's session."""
    import os

    from vouch.heartbeat.canary import _encode
    from vouch.heartbeat.session import HeartbeatRequest

    body = base.to_dict()
    body.pop("proof", None)
    forged = HeartbeatRequest.from_dict(body)
    forged.interval_index = base.interval_index + (0 if reveal == base.canary_reveal else 1)
    forged.canary_reveal = reveal if reveal is not None else _encode(os.urandom(32))
    forged.canary_commitment = _encode(os.urandom(32))
    forged.session_end = end
    forged.sign(job.lead._signer)
    return forged


@pytest.mark.parametrize("end", [False, True])
def test_a_copy_that_breaks_the_chain_freezes_job_passes(job: Any, end: bool) -> None:
    import httpx

    job.beat(job.lead)
    lead = _session_of(job.lead)
    sent = lead.build_request()
    assert httpx.post(f"{job.url}/heartbeat", json=sent.to_dict()).status_code == 200
    forged = _forged_beat(job, sent, None, end=end)
    answer = httpx.post(f"{job.url}/heartbeat", json=forged.to_dict())
    assert answer.json()["reasons"] == ["canary_chain_broken"]
    assert job.coordinator.job_frozen(job.lead.did)
    # And a fresh session of the copy afterwards gets nothing.
    assert _ask(job, _copy_session(job)).json()["reasons"] == ["job_session_key_conflict"]


def test_a_last_heartbeat_relayed_with_the_agents_secret_is_shown_up(job: Any) -> None:
    import httpx

    job.beat(job.lead)
    lead = _session_of(job.lead)
    in_flight = lead.build_request()
    # The copy reads the lead's heartbeat on its way and sends a last
    # heartbeat of its own with that very secret, first.
    relayed = _forged_beat(job, in_flight, in_flight.canary_reveal, end=True)
    assert httpx.post(f"{job.url}/heartbeat", json=relayed.to_dict()).status_code == 200
    copy = _copy_session(job)
    # Its fresh session waits while the ended one's live pass may be good.
    assert _ask(job, copy).json()["reasons"] == ["job_session_waits_for_its_predecessor"]
    # The lead's own heartbeat for that interval lands: two chains.
    httpx.post(f"{job.url}/heartbeat", json=in_flight.to_dict())
    assert job.coordinator.job_frozen(job.lead.did)
    assert _ask(job, copy).json()["reasons"] == ["job_session_key_conflict"]


def test_after_a_stop_every_refusal_says_the_job_was_stopped(job: Any) -> None:
    """Whether a helper still holds a job pass, holds one that ran out, or
    got none after the stop, the guard gives the same code and reason."""
    from vouch.heartbeat import _beats

    helpers = [job.helper() for _ in range(3)]
    for agent in job.agents:
        job.beat(agent)
    guard = job.guard()
    assert job.call(guard, helpers[0], "run_tests", {}).allowed
    old = dict(helpers[2].job_pass)
    store = VitalsJobStore.of(job.url, job.card)
    store.stop(sign_stop(job.owner, job.card), job.card)
    held = job.call(guard, helpers[0], "run_tests", {})
    _beats._beats[helpers[1].did].job_pass = None
    none = job.call(guard, helpers[1], "crm_lookup", {"customer_id": "C1"})
    credential = job.signed(helpers[2], "run_tests", {})
    # A guard 40 seconds on: the pass from before the stop has run out.
    later = job.guard()
    later._clock = lambda: datetime.now(timezone.utc) + timedelta(seconds=40)
    job.counter._clock = later._clock
    stale = later.check(
        credential,
        Call(
            action="run_tests",
            resource=credential["credentialSubject"]["intent"]["resource"],
            arguments={},
            live_pass=old,
            session_proof=helpers[2].session_proof(credential),
        ),
    )
    for decision in (held, none, stale):
        assert not decision.allowed
        assert (decision.code, decision.reason, decision.detail) == (
            "job_stopped",
            held.reason,
            held.detail,
        ), decision


def test_a_job_pass_is_only_for_a_card_this_vitals_counts_from_a_trusted_owner(job: Any) -> None:
    """The agent sends the card with its request: a card from an owner this
    vitals service does not trust, a card counted at another vitals service,
    a card other than the one the request names, or no card, gets no pass."""
    import httpx

    from vouch.heartbeat._beats import _agent_seed
    from vouch.job._rules import pass_context

    job.beat(job.lead)
    session = _session_of(job.lead)
    sid, _, key = session.job_session()

    def ask(card: Any, named: Any = None) -> Any:
        digest = named or pass_context(job.card)["cardDigest"]
        request = rule(
            "job.passRequestBuild",
            postQuantum=False,
            agent=job.lead.did,
            agentSeed=_agent_seed(job.lead).hex(),
            sessionId=sid,
            sessionKey=key,
            card=digest,
            created=now_text(),
        )["request"]
        body: Dict[str, Any] = {"request": request}
        if card is not None:
            body["jobCard"] = card
        return httpx.post(f"{job.url}/job-pass", json=body)

    assert ask(job.card).status_code == 200
    stranger = AgentIdentity(persist=False)
    theirs = issue_card(
        stranger, job.lead.did, _body(job.vitals.did), store_id=new_ids()["storeId"], target=TARGET
    )
    other_vitals = AgentIdentity(persist=False)
    elsewhere = issue_card(
        job.owner,
        job.lead.did,
        _body(other_vitals.did),
        store_id=new_ids()["storeId"],
        target=TARGET,
    )
    answers = {
        "untrusted owner": ask(theirs, pass_context(theirs)["cardDigest"]),
        "another vitals": ask(elsewhere, pass_context(elsewhere)["cardDigest"]),
        "another card named": ask(job.card, pass_context(elsewhere)["cardDigest"]),
        "no card": ask(None),
    }
    assert {k: (a.status_code, a.json()["reasons"][0]) for k, a in answers.items()} == {
        "untrusted owner": (403, "owner_not_trusted"),
        "another vitals": (422, "job_counted_elsewhere"),
        "another card named": (400, "job_pass_request_invalid"),
        "no card": (400, "job_pass_request_invalid"),
    }
