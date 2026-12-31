"""The short calls with a card counted at a vitals service: the owner names
the service in ``job_card``, the lead makes helpers in one line, each helper
signs a call in one line, and a guard checks it with the helper's job pass
and session proof. Ram's story holds, and a call with no pass is refused."""

from __future__ import annotations

import time
from typing import Any, List

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")
pytest.importorskip("httpx", reason="httpx not installed")

from test_vitals_count import serving  # noqa: E402
from vouch import AgentIdentity, Guard  # noqa: E402
from vouch.heartbeat.vitals import HeartbeatVitals  # noqa: E402
from vouch.job import MemoryJobStore  # noqa: E402
from vouch.job.vitals import VitalsJobStore  # noqa: E402
from vouch.policy import Rules  # noqa: E402
from vouch.replay import MemoryReplayStore  # noqa: E402
from vouch.servers.vitals.count import VitalsCounter  # noqa: E402
from vouch.servers.vitals.server import create_vitals_app  # noqa: E402

TARGET = "shop"
TOOLS = [
    {"name": "look_up_customer", "arguments": ["customer_id"]},
    {"name": "send_email", "arguments": ["to", "body"]},
    {"name": "deploy", "arguments": ["env"]},
]
PROMPT = "Look up 20 customers and send 1 email to asha@acme.com. Deploy when done"


def _did_key(did: str) -> Any:
    return did.split(":", 2)[2] if did.startswith("did:key:") else None


@pytest.fixture()
def world(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    owner, lead, vitals = (AgentIdentity(persist=False) for _ in range(3))
    counter = VitalsCounter(
        MemoryJobStore(store_id=vitals.did), signer=vitals._signer, owners=[owner.did]
    )
    app = create_vitals_app(
        coordinator=HeartbeatVitals(key_resolver=_did_key, vitals_did=vitals.did),
        signer=vitals._signer,
        counter=counter,
    )
    agents: List[Any] = []
    with serving(app) as url:
        card = owner.job_card(
            PROMPT,
            to=lead.did,
            tools=TOOLS,
            target=TARGET,
            approve=lambda screen, body: True,
            vitals=url,
            vitals_did=vitals.did,
        )
        rules = Rules(target=TARGET, roots=[owner.did])
        for name in ("look_up_customer", "send_email", "deploy"):
            rules = rules.allow(name, resource="job:*/*")
        guard = Guard(
            rules,
            job_store=VitalsJobStore.of(url, card),
            replay_store=MemoryReplayStore(),
            audit=False,
        )
        try:
            yield owner, lead, card, guard, url, agents
        finally:
            for agent in agents:
                agent.stop_heartbeats()


def _beat(agent: Any, url: str, agents: List[Any], card: Any = None) -> None:
    agent.start_heartbeats(url, every=20, card=card)
    agents.append(agent)
    for _ in range(200):
        if agent.live_pass is not None:
            return
        time.sleep(0.05)
    raise AssertionError("no live pass from the vitals service")


def _check(guard: Guard, agent: Any, request: Any) -> Any:
    return guard.check_call(
        request, live_pass=agent.job_pass, session_proof=agent.session_proof(request)
    )


def test_the_card_names_its_vitals_service(world):
    _owner, _lead, card, _guard, _url, _agents = world
    counted = card["credentialSubject"]["intent"]["policy"]["job"]["countedAt"]
    assert set(counted) == {"vitals"} and counted["vitals"].startswith("did:key:")


def test_rams_story_in_short_calls_with_job_passes(world):
    _owner, lead, card, guard, url, agents = world
    _beat(lead, url, agents, card)
    helpers = [
        lead.helper(actions=["look_up_customer", "send_email"], parent_credential=card)
        if i == 0
        else lead.helper(actions=["look_up_customer", "send_email"])
        for i in range(20)
    ]
    for helper in helpers:
        _beat(helper, url, agents)
    # One burst, all signed before a helper hears that the line is full: a call
    # signed seconds after that is a try, and three tries pause the helper.
    burst = [helpers[n % 20].sign_call("look_up_customer", customer_id=f"C{n}") for n in range(100)]
    looked = [_check(guard, helpers[n % 20], request) for n, request in enumerate(burst)]
    assert sum(d.allowed for d in looked) == 20
    assert {d.code for d in looked if not d.allowed} == {"job_full"}
    emails = [
        _check(guard, h, h.sign_call("send_email", to="asha@acme.com", body="Done."))
        for h in helpers
    ]
    assert sum(d.allowed for d in emails) == 1
    assert _check(guard, lead, lead.sign_call("deploy", env="prod")).code == "job_ask"


def test_a_call_with_no_job_pass_is_refused(world):
    _owner, lead, card, guard, url, agents = world
    _beat(lead, url, agents, card)
    request = lead.sign_call("look_up_customer", parent_credential=card, customer_id="C1")
    assert guard.check_call(request).code == "job_pass_missing"
    other = lead.sign_call("look_up_customer", customer_id="C2")
    assert guard.check_call(other, live_pass=lead.job_pass).code == "job_session_proof_missing"


def test_the_vitals_options_go_together(world):
    owner, lead, _card, _guard, url, _agents = world
    vitals = AgentIdentity(persist=False)
    ask = dict(to=lead.did, tools=TOOLS, target=TARGET, approve=lambda s, b: True)
    with pytest.raises(ValueError, match="give both"):
        owner.job_card(PROMPT, vitals=url, **ask)
    with pytest.raises(ValueError, match="give both"):
        owner.job_card(PROMPT, vitals_did=vitals.did, **ask)
    with pytest.raises(ValueError, match="counted there"):
        owner.job_card(PROMPT, vitals=url, vitals_did=vitals.did, store=MemoryJobStore(), **ask)
    with pytest.raises(ValueError, match="plain http to another machine"):
        owner.job_card(PROMPT, vitals="http://example.com:8088", vitals_did=vitals.did, **ask)
    with pytest.raises(ValueError, match="did:key"):
        owner.job_card(PROMPT, vitals=url, vitals_did="did:web:example.com", **ask)
