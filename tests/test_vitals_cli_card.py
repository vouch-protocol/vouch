"""The real `vouch vitals --counter`, started as its own program, counts a job
card that names it (countedAt.vitals) from start to stop.

The command-line service counts under its own DID, the one the card names,
so a guard on another server counts there; it refuses every card counted
somewhere else, and it keeps the counts, and the stop, across a restart.

Every identity holds an ML-DSA key, as by default. The owner signs the card,
its yes, its stop and its reads with both proofs; the counter checks them
under the owner's pin (``--mldsa-key``). The agent signs its own calls with
Ed25519 alone. The guards and the counter keep the post-quantum default and
take those calls because the card's owner is pinned with both keys. With no
pin, the counter says at start how to pin the owner, and counts nothing.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from typing import Any, Dict, Iterator, List, Optional

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from vouch import AgentIdentity  # noqa: E402
from vouch.guard import Call, Guard  # noqa: E402
from vouch.job import approve_request, sign_stop  # noqa: E402
from vouch.job._rules import call_resource, issue_card, new_ids  # noqa: E402
from vouch.job.vitals import VitalsJobStore  # noqa: E402
from vouch.policy import Rules  # noqa: E402
from vouch.replay import MemoryReplayStore  # noqa: E402

pytestmark = pytest.mark.post_quantum_default

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = "acme-dev"
ACTIONS = ("run_tests", "crm_lookup", "send_email", "deploy")


def _body(vitals: str) -> Dict[str, Any]:
    return {
        "title": "Look up 2 customers and email Asha",
        "endsIn": 3600,
        "vitals": vitals,
        "lines": [
            {"action": "run_tests"},
            {"action": "crm_lookup", "different": "customer_id", "max": 2},
            {"action": "send_email", "max": 1, "where": {"to": {"value": "asha@acme.com"}}},
            {"action": "deploy", "ask": True},
        ],
    }


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Service:
    """`vouch vitals --counter` as a program of its own, on this machine only."""

    def __init__(self, home: str, owner: str, mldsa: Optional[str] = None, *agents: Any) -> None:
        self.home = home
        self.owner = owner
        self.mldsa = mldsa
        self.agents = agents
        self.data = os.path.join(home, "vitals-data")
        self.port = _free_port()
        self.proc: Optional[subprocess.Popen] = None
        self.said: Dict[str, Any] = {}
        #: What the last run wrote to stderr, once it stopped.
        self.err = ""

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> Dict[str, Any]:
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("VOUCH_") and k not in ("HOME", "PYTHONPATH")
        }
        env.update(
            HOME=self.home,
            VOUCH_DIR=os.path.join(self.home, ".vouch"),
            PYTHONPATH=REPO,
            PYTHONUNBUFFERED="1",
        )
        policy = os.path.join(self.home, "vitals-policy.json")
        with open(policy, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "heartbeat": {"vitalsService": {"acceptAnyDidKey": True}}}, f)
        argv = [
            sys.executable,
            "-m",
            "vouch.cli",
            "vitals",
            "--policy",
            policy,
            "--create-identity",
        ]
        argv += ["--no-passphrase", "--counter", "--trusted-authority", self.owner]
        if self.mldsa is not None:
            argv += ["--mldsa-key", f"{self.owner}={self.mldsa}"]
        for agent in self.agents:
            argv += ["--mldsa-key", f"{agent.did}={agent.signer.public_key_mldsa_multikey()}"]
        argv += ["--host", "127.0.0.1", "--port", str(self.port), "--data-dir", self.data]
        self.proc = subprocess.Popen(
            argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        assert self.proc.stdout is not None
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                break
            try:
                said = json.loads(line)
            except ValueError:
                continue
            if said.get("msg") == "vitals service listening":
                self.said = said
                break
        if not self.said:
            proc, self.proc = self.proc, None
            proc.kill()
            _, err = proc.communicate(timeout=15)
            raise AssertionError(f"vouch vitals did not start: {err}")
        import httpx

        for _ in range(200):
            try:
                httpx.get(f"{self.url}/healthz", timeout=1)
                return self.said
            except httpx.HTTPError:
                time.sleep(0.05)
        raise AssertionError("vouch vitals does not answer")

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)
        if self.proc is not None and self.proc.stderr is not None:
            self.err = self.proc.stderr.read()
        self.proc = None


@pytest.fixture()
def home(tmp_path, monkeypatch) -> Iterator[str]:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    for name in ("VOUCH_GRANT", "VOUCH_KEY", "VOUCH_DID", "VOUCH_VITALS_COUNT_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    yield str(tmp_path)


def _guard(owner: Any, service: Service, card: Dict[str, Any]) -> Guard:
    # The default policy, with the owner pinned with both keys: its card names
    # the ML-DSA key of the agent.
    rules = Rules(target=TARGET, roots=[owner.did]).trust_key(owner)
    vitals_key = service.said["mldsaKey"]
    for action in ACTIONS:
        rules = rules.allow(action, resource="job:*/*")
    return Guard(
        rules,
        # A program just started answers its first calls slowly on a busy
        # machine; a call whose answer comes too late is refused, with its
        # slot used. Wait long enough that each call gets its answer.
        job_store=VitalsJobStore.of(service.url, card, timeout=15, mldsa_key=vitals_key),
        replay_store=MemoryReplayStore(),
        audit=False,
    )


def _call(guard: Guard, agent: Any, card: Dict[str, Any], action: str, **arguments: Any) -> Any:
    card_id = card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
    credential = agent.sign(
        action=action,
        target=TARGET,
        resource=call_resource(card_id, arguments),
        parent_credential=card,
    )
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


def _beat(agent: Any, service: Service, card: Dict[str, Any]) -> None:
    keys = {service.said["vitals"]: service.said["mldsaKey"]}
    agent.start_heartbeats(service.url, every=20, card=card, vitals_keys=keys)
    for _ in range(400):
        if agent.job_pass is not None:
            return
        time.sleep(0.05)
    raise AssertionError("no job pass from the vitals service")


def test_the_command_line_counter_counts_a_card_that_names_it_from_start_to_stop(home):
    owner = AgentIdentity(persist=False)
    lead = AgentIdentity(persist=False)
    mldsa = owner.signer.public_key_mldsa_multikey()
    service = Service(home, owner.did, mldsa, lead)
    agents: List[Any] = [lead]
    try:
        said = service.start()
        vitals = said["vitals"]
        assert vitals.startswith("did:key:")
        # It counts under its own DID: the id a card names in countedAt.vitals.
        assert said["counter"] == vitals
        card = issue_card(owner, lead, _body(vitals), store_id=new_ids()["storeId"], target=TARGET)
        _beat(lead, service, card)
        guards = [_guard(owner, service, card) for _ in range(2)]
        lookups = [
            _call(guards[n % 2], lead, card, "crm_lookup", customer_id=f"C{n}") for n in range(5)
        ]
        assert [d.allowed for d in lookups] == [True, True, False, False, False]
        assert {d.code for d in lookups if not d.allowed} == {"job_full"}
        assert _call(guards[0], lead, card, "send_email", to="asha@acme.com").allowed
        assert _call(guards[1], lead, card, "send_email", to="asha@acme.com").code == "job_full"
        asked = _call(guards[0], lead, card, "deploy", env="prod")
        assert asked.code == "job_ask", asked
        key = said["mldsaKey"]
        store = VitalsJobStore.of(service.url, card, mldsa_key=key)
        waiting = [r for r in store.requests_as(owner, card) if r["action"] == "deploy"]
        approve_request(owner, store, waiting[0]["n"], card)
        assert _call(guards[1], lead, card, "deploy", env="prod").allowed

        # A restart: the same identity, the same counts.
        lead.stop_heartbeats()
        service.stop()
        again = service.start()
        assert again["vitals"] == vitals and again["counter"] == vitals
        _beat(lead, service, card)
        assert _call(guards[0], lead, card, "send_email", to="asha@acme.com").code == "job_full"
        assert _call(guards[1], lead, card, "crm_lookup", customer_id="C9").code == "job_full"
        assert _call(guards[0], lead, card, "run_tests").allowed

        # Cards counted somewhere else are refused here: at a store of their
        # own, or at another vitals service.
        other_vitals = AgentIdentity(persist=False).did
        elsewhere = [
            issue_card(
                owner,
                lead,
                {k: v for k, v in _body(vitals).items() if k != "vitals"},
                store_id=new_ids()["storeId"],
                target=TARGET,
            ),
            issue_card(
                owner, lead, _body(other_vitals), store_id=new_ids()["storeId"], target=TARGET
            ),
        ]
        for other in elsewhere:
            at_other = VitalsJobStore(service.url, vitals=vitals, store_id=vitals, mldsa_key=key)
            with pytest.raises(ValueError, match="job_counted_elsewhere"):
                at_other.stop(sign_stop(owner, other), other)

        # The owner's stop: no job pass, and no call goes through.
        store.stop(sign_stop(owner, card), card)
        assert _call(guards[0], lead, card, "run_tests").allowed is False
        assert _call(guards[1], lead, card, "crm_lookup", customer_id="C0").allowed is False
    finally:
        for agent in agents:
            agent.stop_heartbeats()
        service.stop()


def test_a_counter_with_an_unpinned_owner_says_how_to_pin_it_and_counts_nothing(home):
    import httpx

    from vouch.job._rules import rule

    owner = AgentIdentity(persist=False)
    lead = AgentIdentity(persist=False)
    service = Service(home, owner.did)
    try:
        vitals = service.start()["vitals"]
        card = issue_card(owner, lead, _body(vitals), store_id=new_ids()["storeId"], target=TARGET)
        card_id = card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
        arguments = {"customer_id": "C1"}
        credential = lead.sign(
            action="crm_lookup",
            target=TARGET,
            resource=call_resource(card_id, arguments),
            parent_credential=card,
            post_quantum=False,
        )
        body = rule("job.countRequest", credential=credential, arguments=arguments)["request"]
        with httpx.Client(trust_env=False, timeout=15) as client:
            answer = client.post(service.url + "/count", json=body)
        assert answer.status_code == 422, answer.text
    finally:
        service.stop()
    assert f"add --mldsa-key {owner.did}=KEY" in service.err, service.err
