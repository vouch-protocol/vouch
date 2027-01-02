"""Live messages carry two signatures by default: heartbeats, live passes,
session proofs, count answers and reports of refused tries.

Everything here runs with the real defaults. One signature is made and taken
only when the caller asks for it, and the key for the second signature comes
from what the checker already holds, never from the message.
"""

from __future__ import annotations

import copy
import time
from typing import Any, Dict, List

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from test_vitals_count import serving  # noqa: E402

from vouch import AgentIdentity, Guard, HeartbeatRefused, Vitals  # noqa: E402
from vouch.guard import Call  # noqa: E402
from vouch.replay import MemoryReplayStore  # noqa: E402
from vouch.heartbeat.session import HeartbeatError  # noqa: E402
from vouch.heartbeat.vitals import HeartbeatVitals  # noqa: E402
from vouch.job import MemoryJobStore  # noqa: E402
from vouch.job._rules import call_resource, issue_card, new_ids, rule  # noqa: E402
from vouch.job.vitals import VitalsJobStore  # noqa: E402
from vouch.keys import generate_identity  # noqa: E402
from vouch.policy import Rules  # noqa: E402
from vouch.servers.vitals.count import VitalsCounter  # noqa: E402
from vouch.servers.vitals.server import create_vitals_app  # noqa: E402

pytestmark = pytest.mark.post_quantum_default

TARGET = "acme-dev"


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))


def _made() -> AgentIdentity:
    return AgentIdentity(persist=False)


def _one_key() -> AgentIdentity:
    return AgentIdentity.from_keypair(generate_identity(post_quantum=False))


def _mldsa(who: AgentIdentity) -> str:
    return who.signer.public_key_mldsa_multikey()


# --- heartbeats and live passes ----------------------------------------------


def test_a_heartbeat_and_its_live_pass_carry_two_signatures():
    agent, service = _made(), _made()
    vitals = Vitals(service, agent_keys=[agent])
    heartbeat = agent.heartbeat(to=vitals.did)
    assert [p["cryptosuite"] for p in heartbeat["proof"]] == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    live_pass = vitals.check(heartbeat)
    assert [p["cryptosuite"] for p in live_pass["proof"]] == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]


def _cut(heartbeat: Dict[str, Any]) -> None:
    heartbeat["proof"] = heartbeat["proof"][0]


def _spoil(heartbeat: Dict[str, Any]) -> None:
    value = heartbeat["proof"][1]["proofValue"]
    heartbeat["proof"][1]["proofValue"] = (
        value[:40] + ("A" if value[40] != "A" else "B") + value[41:]
    )


def _swap(heartbeat: Dict[str, Any]) -> None:
    heartbeat["proof"][1] = _made().heartbeat(to="did:web:v.example")["proof"][1]


@pytest.mark.parametrize("change", [_cut, _spoil, _swap])
def test_a_heartbeat_with_one_good_signature_is_refused(change):
    agent = _made()
    vitals = Vitals(_made(), agent_keys=[agent])
    heartbeat = copy.deepcopy(agent.heartbeat(to=vitals.did))
    change(heartbeat)
    with pytest.raises(HeartbeatRefused) as refused:
        vitals.check(heartbeat)
    if change is _cut:
        assert refused.value.reasons == ["post_quantum_required"]
        assert "require_post_quantum=False" in str(refused.value)


def test_an_agent_whose_ml_dsa_key_nobody_gave_is_refused_with_the_line_to_use():
    agent = _made()
    vitals = Vitals(_made())
    with pytest.raises(HeartbeatRefused) as refused:
        vitals.check(agent.heartbeat(to=vitals.did))
    assert refused.value.reasons == ["mldsa_key_missing"]
    assert "--mldsa-key" in str(refused.value)
    agent.stop_heartbeats()
    # The key of another agent does not check it either.
    agent, stranger = _made(), _made()
    vitals.trust_agent(agent.did, {"mldsa": _mldsa(stranger)})
    with pytest.raises(HeartbeatRefused):
        vitals.check(agent.heartbeat(to=vitals.did))


def test_an_agent_with_one_key_is_told_how_to_add_the_other():
    agent = _one_key()
    with pytest.raises(HeartbeatError, match="add_post_quantum_key"):
        agent.heartbeat(to="did:web:v.example")
    one = agent.heartbeat(to="did:web:v.example", post_quantum=False)
    assert isinstance(one["proof"], dict)


def test_a_vitals_service_with_one_key_does_not_start():
    with pytest.raises(HeartbeatError, match="post_quantum=False"):
        Vitals(_one_key())


def test_a_heartbeat_with_one_signature_is_taken_only_when_asked_for():
    agent = _one_key()
    vitals = Vitals(_made(), require_post_quantum=False)
    assert vitals.check(agent.heartbeat(to=vitals.did, post_quantum=False))


# --- a job counted at a vitals service ----------------------------------------


class Job:
    """An owner, a lead, a vitals service that counts, and one named guard."""

    def __init__(self, vitals_line: Any = None) -> None:
        self.owner, self.lead = _made(), _made()
        self.vitals, self.watcher = _made(), _made()
        pins = {self.lead.did: {"mldsa": _mldsa(self.lead)}}
        pins[self.watcher.did] = {"mldsa": _mldsa(self.watcher)}
        owner = {"ed25519": self.owner.signer.get_public_key_multikey()}
        owner["mldsa"] = _mldsa(self.owner)
        self.counter = VitalsCounter(
            MemoryJobStore(store_id=self.vitals.did),
            signer=self.vitals._signer,
            owners=[self.owner.did],
            owner_keys={self.owner.did: owner},
            agent_keys=pins,
        )
        self.app = create_vitals_app(
            coordinator=HeartbeatVitals(vitals_did=self.vitals.did, agent_keys=[self.lead]),
            signer=self.vitals._signer,
            counter=self.counter,
        )
        body = {
            "title": "Look up customers",
            "endsIn": 3600,
            "vitals": self.vitals.did if vitals_line is None else vitals_line(self.vitals),
            "watchedBy": [self.watcher.did],
            "lines": [
                {"action": "crm_lookup", "max": 5},
                {"action": "read_file", "where": {"path": {"within": "acme-app/"}}},
            ],
        }
        self.card = issue_card(
            self.owner, self.lead, body, store_id=new_ids()["storeId"], target=TARGET
        )
        self.card_id = self.card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
        self.url = ""

    def store(self, **settings: Any) -> VitalsJobStore:
        settings = settings or {"mldsa_key": _mldsa(self.vitals)}
        return VitalsJobStore.of(self.url, self.card, **settings)

    def guard(self, store: Any = None) -> Guard:
        rules = Rules(target=TARGET, roots=[self.owner.did]).trust_key(self.owner)
        for action in ("crm_lookup", "read_file"):
            rules = rules.allow(action, resource="job:*/*")
        return Guard(
            rules,
            job_store=store if store is not None else self.store(),
            replay_store=MemoryReplayStore(),
            audit=False,
            identity=self.watcher,
        )

    def beat(self) -> None:
        self.lead.start_heartbeats(
            self.url, every=20, card=self.card, vitals_keys={self.vitals.did: _mldsa(self.vitals)}
        )
        for _ in range(200):
            if self.lead.job_pass is not None:
                return
            time.sleep(0.05)
        raise AssertionError("no job pass from the vitals service")

    def call(self, guard: Guard, action: str, change: Any = None, **arguments: Any) -> Any:
        resource = call_resource(self.card_id, arguments)
        credential = self.lead.sign(
            action=action,
            target=TARGET,
            resource=resource,
            parent_credential=self.card,
        )
        values = {
            "live_pass": self.lead.job_pass,
            "session_proof": self.lead.session_proof(credential),
        }
        if change is not None:
            change(values)
        return guard.check(
            credential, Call(action=action, resource=resource, arguments=arguments, **values)
        )


@pytest.fixture()
def job():
    made = Job()
    with serving(made.app) as url:
        made.url = url
        made.beat()
        yield made
        made.lead.stop_heartbeats()


def test_a_job_pass_and_its_session_proof_carry_two_signatures(job):
    assert len(job.lead.job_pass["proof"]) == 2
    assert job.lead.job_pass["credentialSubject"]["sessionMldsaKey"].startswith("u")
    decision = job.call(job.guard(), "crm_lookup", customer_id="C1")
    assert decision.allowed, decision


def test_a_session_proof_cut_to_one_signature_is_refused(job):
    def cut(values: Dict[str, Any]) -> None:
        values["session_proof"] = values["session_proof"][0]

    decision = job.call(job.guard(), "crm_lookup", cut, customer_id="C1")
    assert decision.code == "job_session_proof_invalid", decision


def test_a_job_pass_cut_to_one_signature_is_refused(job):
    def cut(values: Dict[str, Any]) -> None:
        values["live_pass"] = dict(values["live_pass"], proof=values["live_pass"]["proof"][0])

    assert not job.call(job.guard(), "crm_lookup", cut, customer_id="C1").allowed


def test_a_count_answer_is_checked_with_the_key_the_guard_was_given(job):
    """No key, or another service's key: the call is refused, whatever the
    answer says about itself."""
    other = _mldsa(_made())
    for store in (job.store(mldsa_key=other), job.store(require_post_quantum=True)):
        decision = job.call(job.guard(store), "crm_lookup", customer_id="C1")
        assert not decision.allowed, decision
    one = job.store(require_post_quantum=False)
    assert not one.require_post_quantum


def _no_key(job: Job) -> VitalsJobStore:
    return VitalsJobStore.of(job.url, job.card)


def test_the_card_names_the_key_so_the_guard_needs_none():
    """A guard that pins the owner alone checks the job pass, the counts and
    the answers to its reports with the key the owner's card names."""
    job = Job(lambda service: f"{service.did}={_mldsa(service)}")
    with serving(job.app) as url:
        job.url = url
        job.beat()
        try:
            store = _no_key(job)
            guard = job.guard(store)
            decision = job.call(guard, "crm_lookup", customer_id="C1")
            assert decision.allowed, decision
            for n in range(3):
                assert not job.call(guard, "read_file", path=f"/etc/{n}").allowed
                guard._reporter.wait()
            assert not guard._reporter._unsent
            assert [p["did"] for p in job.counter.pauses.active()] == [job.lead.did]
            # The key is for this card: the store itself still has none.
            assert store.mldsa_key is None
        finally:
            job.lead.stop_heartbeats()


def test_a_card_that_names_another_key_than_the_guard_has_is_refused(caplog, monkeypatch):
    job = Job(lambda service: f"{service.did}={_mldsa(_made())}")
    # An agent of ours refuses to beat when the card names another key than the
    # one it is given. This one ignores the card's key, as an older or a
    # careless agent might, so the guard is the one to notice.
    monkeypatch.setattr("vouch.heartbeat._beats._add_card_vitals_key", lambda keys, card: None)
    with serving(job.app) as url:
        job.url = url
        job.beat()
        try:
            decision = job.call(job.guard(), "crm_lookup", customer_id="C1")
            assert decision.code == "job_pass_wrong_vitals", decision
            assert "job_vitals_key_mismatch" in caplog.text
        finally:
            job.lead.stop_heartbeats()


def test_a_card_that_names_no_key_leaves_the_guard_without_one(job):
    assert not job.call(job.guard(_no_key(job)), "crm_lookup", customer_id="C1").allowed


def test_a_key_on_a_card_nobody_checked_is_not_used(job):
    """The answers to a report are never checked with a key from a card whose
    signatures do not hold."""
    named = Job(lambda service: f"{service.did}={_mldsa(service)}")
    named.url = job.url
    guard = named.guard(_no_key(named))
    assert guard._store_for(named.card, checked=False).mldsa_key == _mldsa(named.vitals)
    forged = copy.deepcopy(named.card)
    intent = forged["credentialSubject"]["intent"]
    intent["policy"]["job"]["countedAt"]["vitalsKeys"]["mldsa"] = _mldsa(_made())
    assert guard._store_for(forged, checked=False).mldsa_key is None


def test_refused_tries_are_reported_with_both_session_signatures(job):
    guard = job.guard()
    for n in range(3):
        decision = job.call(guard, "read_file", path=f"/etc/{n}")
        assert decision.code == "job_outside", decision
        guard._reporter.wait()
    paused = [p["did"] for p in job.counter.pauses.active()]
    assert paused == [job.lead.did]


def test_a_report_with_one_signature_counts_for_nothing(job):
    resource = call_resource(job.card_id, {"path": "/etc"})
    tries: List[Dict[str, Any]] = []
    for _ in range(3):
        credential = job.lead.sign(
            action="read_file",
            target=TARGET,
            resource=resource,
            parent_credential=job.card,
        )
        tries.append(
            {
                "credential": credential,
                "arguments": {"path": "/etc"},
                "livePass": job.lead.job_pass,
                "sessionProof": job.lead.session_proof(credential),
            }
        )
    from vouch.job._rules import now_text

    report = rule(
        "job.reportBuild",
        kind="guard",
        by=job.watcher.did,
        seed=job.watcher._signer._raw_priv.private_bytes_raw().hex(),
        postQuantum=False,
        job=rule("job.lines", card=job.card)["cardDigest"],
        member=job.lead.did,
        tries=tries,
        now=now_text(),
    )["report"]
    with pytest.raises(ValueError):
        job.store().report(report, job.card)
    assert job.counter.pauses.active() == []
