"""The simple heartbeat calls: agent.heartbeat(), Vitals service, the timer, the live
pass and HeartbeatSession(agent). The old names are gone."""

import json
import threading
import time

import httpx
import pytest

from vouch import (
    AgentIdentity,
    Call,
    Guard,
    HeartbeatRefused,
    HeartbeatScheduler,
    HeartbeatSession,
    HeartbeatVitals,
    Vitals,
    verify_live_pass,
)
from vouch.credential import sign_live_pass
from vouch.heartbeat import _beats as beats
from vouch.heartbeat import lineage
from vouch.heartbeat.session import HeartbeatError
from vouch.heartbeat.vitals import refusal_words
from vouch.policy import Policy, PolicyError


@pytest.fixture(autouse=True)
def _own_lineage_dir(tmp_path, monkeypatch):
    """Every test keeps lineage files in its own folder, and ends with no
    heartbeat session left in the process."""
    folder = tmp_path / "lineage"
    monkeypatch.setattr(lineage, "default_lineage_dir", lambda: str(folder))
    yield str(folder)
    for did in list(beats._beats):
        beats._beats[did].timer and beats._beats[did].timer.stop()
        beats._beats.pop(did).close()
    beats._ended.clear()


def _agent(**kw):
    return AgentIdentity(persist=False, **kw)


def _restart():
    """What a new process sees: no session in memory, lineage files kept."""
    for did in list(beats._beats):
        beats._beats.pop(did).close()
    beats._ended.clear()


def _guard(agent, vitals_did):
    return Guard(
        {
            "version": 1,
            "target": "bank",
            "trust": {"issuers": [agent.did]},
            "rules": [{"did": agent.did, "allow": [{"action": "pay", "resource": "accounts/7"}]}],
            "heartbeat": {"vitals": [vitals_did]},
            "freshness": {"tiers": {"routine": {"requireSession": True}}},
        }
    )


def _pay(guard, agent, **call):
    credential = agent.sign(action="pay", target="bank", resource="accounts/7")
    return guard.check(credential, Call(action="pay", resource="accounts/7", **call))


# -- the one-liner ------------------------------------------------------------


def test_one_line_gives_a_signed_live_pass_the_guard_takes():
    agent = _agent()
    vitals = Vitals(_agent())
    live_pass = vitals.check(agent.heartbeat(to=vitals.did))
    assert live_pass["type"][-1] == "LivePass"
    assert live_pass["credentialSubject"]["id"] == agent.did
    assert verify_live_pass(live_pass, vitals.did) == (True, "live_pass_ok")
    guard = _guard(agent, vitals.did)
    assert _pay(guard, agent, live_pass=live_pass).allowed
    refused = _pay(guard, agent)
    assert not refused.allowed and refused.reason == "no live session"


def test_check_takes_json_text_and_a_request():
    agent = _agent()
    vitals = Vitals(_agent())
    assert vitals.check(json.dumps(agent.heartbeat(to=vitals))) is not None
    request = agent.heartbeat_session.build_request()
    assert vitals.check(request)["credentialSubject"]["id"] == agent.did


def test_order_is_kept_across_calls():
    agent = _agent()
    vitals = Vitals(_agent())
    indexes = []
    for _ in range(4):
        heartbeat = agent.heartbeat(to=vitals.did)
        indexes.append(heartbeat["interval_index"])
        vitals.check(heartbeat)
    assert indexes == [0, 1, 2, 3]


def test_a_second_agent_object_of_one_key_shares_the_session():
    agent = _agent(allow_key_export=True)
    vitals = Vitals(_agent())
    vitals.check(agent.heartbeat(to=vitals.did))
    twin = AgentIdentity.load(agent.private_key_jwk, did=agent.did)
    heartbeat = twin.heartbeat()
    assert heartbeat["interval_index"] == 1
    assert vitals.check(heartbeat)


def test_an_old_heartbeat_sent_again_is_refused_in_plain_words():
    agent = _agent()
    vitals = Vitals(_agent())
    first = agent.heartbeat(to=vitals.did)
    vitals.check(first)
    vitals.check(agent.heartbeat())
    with pytest.raises(HeartbeatRefused) as caught:
        vitals.check(first)
    assert caught.value.reasons
    assert "(" in str(caught.value) and caught.value.answer["ok"] is False


def test_retry_resends_the_same_heartbeat():
    agent = _agent()
    vitals = Vitals(_agent())
    first = agent.heartbeat(to=vitals.did)
    again = agent.heartbeat(retry=True)
    assert again["interval_index"] == first["interval_index"]
    assert vitals.check(again)


def test_first_heartbeat_needs_a_vitals():
    with pytest.raises(HeartbeatError, match="Name the vitals service"):
        _agent().heartbeat()


def test_one_session_per_agent():
    agent = _agent()
    a, b = Vitals(_agent()), Vitals(_agent())
    agent.heartbeat(to=a.did)
    with pytest.raises(HeartbeatError) as caught:
        agent.heartbeat(to=b.did)
    assert str(caught.value) == (
        f"This agent already sends its heartbeats to {a.did}. To use several vitals services, name "
        "them all in the first call: agent.heartbeat(to=[did_a, did_b]). To move to another "
        "vitals service, call agent.stop_heartbeats() first."
    )
    agent.stop_heartbeats()
    moved = agent.heartbeat(to=b.did)
    assert moved["interval_index"] == 0
    assert b.check(moved)


def test_several_vitals_named_at_once():
    agent = _agent()
    a, b = Vitals(_agent()), Vitals(_agent())
    heartbeat = agent.heartbeat(to=[a, b.did])
    assert a.check(heartbeat) and b.check(heartbeat)
    assert agent.heartbeat(to=[b.did, a.did])["interval_index"] == 1


def test_bad_to_is_refused():
    with pytest.raises(HeartbeatError, match="to must be"):
        _agent().heartbeat(to="https://vitals.example")


# -- an agent cannot issue its own pass ---------------------------------------


def test_agent_side_refuses_itself_as_vitals():
    agent = _agent()
    with pytest.raises(HeartbeatError) as caught:
        agent.heartbeat(to=agent.did)
    assert str(caught.value) == (
        f"An agent cannot be its own vitals service: {agent.did} would sign its own live pass, and "
        "every guard refuses that. Use a vitals service with its own identity."
    )
    with pytest.raises(HeartbeatError, match="cannot be its own vitals service"):
        agent.heartbeat(to=[Vitals(_agent()).did, agent.did])


def test_vitals_refuses_a_heartbeat_from_its_own_did():
    agent = _agent()
    vitals = Vitals(agent)
    session = HeartbeatSession(agent, audience=vitals.did)
    with pytest.raises(HeartbeatRefused) as caught:
        vitals.check(session.build_request())
    assert caught.value.reasons == ["subject_is_vitals"]
    assert str(caught.value).startswith(
        "This heartbeat comes from the vitals service's own key. A vitals service never gives a live pass "
        "to itself."
    )


def test_vitals_refuses_its_own_key_under_another_did():
    agent = _agent(allow_key_export=True)
    alias = AgentIdentity.load(agent.private_key_jwk, did="did:web:vitals.example")
    vitals = Vitals(alias)
    assert vitals.did != agent.did
    with pytest.raises(HeartbeatRefused) as caught:
        vitals.check(agent.heartbeat(to=vitals.did))
    assert caught.value.reasons == ["subject_is_vitals"]


def test_the_guard_still_refuses_a_self_signed_pass():
    agent = _agent()
    vitals = HeartbeatVitals(vitals_did=agent.did)
    session = HeartbeatSession(agent, audience=agent.did)
    result = vitals.validate(session.build_request().to_dict())
    assert result.ok  # the lower-level class does not refuse its own DID
    own = sign_live_pass(result.live_pass, agent.signer)
    ok, reason = verify_live_pass(own, agent.did)
    assert not ok and reason == "live_pass_self_issued"


def test_vitals_needs_an_identity_that_signs():
    with pytest.raises(HeartbeatError, match="identity of its own"):
        Vitals("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
    with pytest.raises(HeartbeatError, match="signature"):
        Vitals(_agent(), require_signature=False)
    with pytest.raises(HeartbeatError, match="vitals_did"):
        Vitals(_agent(), vitals_did="did:web:x.example")
    with pytest.raises(HeartbeatError, match="once"):
        Vitals(_agent(), every=30, interval_seconds=60)


def test_vitals_requires_its_name_by_default():
    agent = _agent()
    vitals = Vitals(_agent())
    session = HeartbeatSession(agent)  # names no vitals service
    with pytest.raises(HeartbeatRefused) as caught:
        vitals.check(session.build_request())
    assert caught.value.reasons == ["audience_missing"]


def test_refusal_words_are_plain():
    assert refusal_words(["schema_invalid:x"]).startswith("The heartbeat is not in the right")
    assert refusal_words(["missed_heartbeats:5"]).startswith("Too many heartbeats were missed")
    assert refusal_words(["authority_state_stale"]).startswith("The agent's authority")
    assert refusal_words(["something_new"]) == (
        "The vitals service refused this heartbeat. (something_new)"
    )
    assert refusal_words([]) == "The vitals service refused this heartbeat."


# -- HeartbeatSession(agent) --------------------------------------------------


def test_session_takes_the_agent_alone():
    agent = _agent()
    session = HeartbeatSession(agent)
    assert session.subject_did == agent.did
    assert session.signer.did == agent.did
    assert session.build_request().to_dict()["proof"]


def test_session_refuses_a_signer_of_another_agent():
    agent, other = _agent(), _agent()
    expected = (
        f"This heartbeat session is for {agent.did}, but the signer given is {other.did}. "
        "A heartbeat must be signed by the agent it reports on. Pass the agent alone: "
        "HeartbeatSession(agent)."
    )
    for make in (
        lambda: HeartbeatSession(agent, signer=other.signer),
        lambda: HeartbeatSession(agent, signer=other),
        lambda: HeartbeatSession(subject_did=agent.did, signer=other.signer),
    ):
        with pytest.raises(HeartbeatError) as caught:
            make()
        assert str(caught.value) == expected


def test_session_takes_both_when_they_match():
    agent = _agent()
    assert HeartbeatSession(subject_did=agent.did, signer=agent.signer).signer is agent.signer
    assert HeartbeatSession(subject_did=agent.did, signer=agent).signer is agent.signer


def test_session_refuses_something_that_is_no_agent():
    with pytest.raises(HeartbeatError, match="HeartbeatSession\\(agent\\)"):
        HeartbeatSession(42)


# -- a restart ----------------------------------------------------------------


@pytest.mark.parametrize("mode", ["report", "enforce"])
@pytest.mark.parametrize("delivered", [True, False])
def test_a_restart_follows_the_last_session(_own_lineage_dir, mode, delivered):
    agent = _agent(allow_key_export=True)
    lineage.AgentLineageStore(agent.did, _own_lineage_dir, create=True).close()
    vitals = Vitals(_agent(), session_lineage=mode)
    first = AgentIdentity.load(agent.private_key_jwk, did=agent.did)
    opening = first.heartbeat(to=vitals.did)
    assert opening["predecessor"] == "genesis"
    if delivered:
        vitals.check(opening)
    _restart()
    later = AgentIdentity.load(agent.private_key_jwk, did=agent.did)
    heartbeat = later.heartbeat(to=vitals.did)
    assert heartbeat["predecessor"] == {"session": opening["session_id"]}
    assert heartbeat["lineage"]  # the earlier openings ride along
    assert vitals.check(heartbeat)
    assert vitals.check(later.heartbeat())


def test_a_second_process_with_the_key_is_refused(_own_lineage_dir):
    agent = _agent(allow_key_export=True)
    lineage.AgentLineageStore(agent.did, _own_lineage_dir, create=True).close()
    agent.heartbeat(to=Vitals(_agent()).did)
    # Another process would open the same lineage file.
    with pytest.raises(lineage.LineageError):
        lineage.AgentLineageStore(agent.did, _own_lineage_dir)


@pytest.mark.parametrize("mode", ["report", "enforce"])
def test_the_timer_resends_an_unconfirmed_opening_after_a_restart(_own_lineage_dir, mode):
    agent = _agent(allow_key_export=True)
    lineage.AgentLineageStore(agent.did, _own_lineage_dir, create=True).close()
    vitals = Vitals(_agent(), every=1, session_lineage=mode)
    seen = []
    answer = vitals._answer

    def spy(body):
        reply = answer(body)
        seen.append((body["session_id"], body["interval_index"], reply["ok"]))
        return reply

    vitals._answer = spy
    lost = AgentIdentity.load(agent.private_key_jwk, did=agent.did).heartbeat(to=vitals.did)
    _restart()
    later = AgentIdentity.load(agent.private_key_jwk, did=agent.did)
    problems = []
    later.start_heartbeats(vitals, every=1, on_problem=problems.append)
    _wait(lambda: len(seen) >= 2)
    later.stop_heartbeats()
    assert seen[0] == (lost["session_id"], 0, True)  # the lost opening, sent again
    assert seen[1][0] != lost["session_id"] and seen[1][1:] == (0, True)
    assert problems == []


# -- the timer ----------------------------------------------------------------


def _wait(done, seconds=10.0):
    end = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.05)


def test_timer_starts_and_stops():
    agent = _agent()
    vitals = Vitals(_agent(), every=1)
    assert agent.live_pass is None
    agent.start_heartbeats(vitals, every=1)
    with pytest.raises(HeartbeatError, match="already run on a timer"):
        agent.start_heartbeats(vitals, every=1)
    with pytest.raises(HeartbeatError, match="run on a timer"):
        agent.heartbeat()
    _wait(lambda: agent.live_pass is not None)
    live_pass = agent.live_pass
    assert live_pass["credentialSubject"]["id"] == agent.did
    assert _pay(_guard(agent, vitals.did), agent, live_pass=live_pass).allowed
    agent.stop_heartbeats()
    assert agent.live_pass is None
    assert agent.heartbeat_session is None
    agent.stop_heartbeats()  # nothing runs: nothing happens


def test_a_heartbeat_while_stopping_follows_the_old_session():
    # A heartbeat from another thread while stop_heartbeats waits for the timer
    # opens a session that follows the stopped one, not a new first session
    # that the vitals service would refuse for good.
    vitals = Vitals(_agent(), session_lineage="enforce")
    agent = _agent()
    vitals.check(agent.heartbeat(to=vitals.did))
    old = beats._beats[agent.did]
    old.lock.acquire()
    stopper = threading.Thread(target=agent.stop_heartbeats)
    try:
        stopper.start()
        _wait(lambda: agent.did not in beats._beats)
        opening = agent.heartbeat(to=vitals.did)
    finally:
        old.lock.release()
        stopper.join()
    assert opening["predecessor"] == {"session": old.session.session_id}
    for heartbeat in (opening, agent.heartbeat(), agent.heartbeat()):
        assert vitals.check(heartbeat)["type"]


def test_timer_reports_problems():
    agent = _agent()
    vitals = Vitals(_agent(), every=1)
    problems = []
    agent.heartbeat(to=vitals.did)  # this one never reaches the vitals service
    agent.heartbeat()
    agent.start_heartbeats(vitals, every=1, on_problem=problems.append)
    _wait(lambda: agent.live_pass is not None)
    agent.stop_heartbeats()
    assert all(isinstance(p, Exception) for p in problems)


def test_timer_refuses_bad_settings():
    agent = _agent()
    vitals = Vitals(_agent())
    with pytest.raises(HeartbeatError, match="every"):
        agent.start_heartbeats(vitals, every=0)
    with pytest.raises(HeartbeatError, match="to must be"):
        agent.start_heartbeats("ftp://vitals.example")
    with pytest.raises(HeartbeatError, match="cannot be its own vitals service"):
        agent.start_heartbeats(Vitals(agent))


def _address(monkeypatch, answer, asked):
    """Serve a vitals service at https://vitals.example/ through ``answer``
    (a heartbeat body to a reply), noting every path asked."""

    def route(request):
        asked.append(request.url.path)
        if request.url.path == "/heartbeat":
            reply = answer(json.loads(request.content))
            return httpx.Response(200 if reply["ok"] else 422, json=reply)
        return httpx.Response(404)

    transport = httpx.MockTransport(route)
    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx, "get", lambda url, **kw: httpx.Client(transport=transport).get(url, **kw)
    )
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real_client(transport=transport, **kw))


def test_timer_talks_to_a_vitals_at_an_address(monkeypatch):
    agent = _agent()
    vitals = Vitals(_agent(), every=1)
    asked = []
    _address(monkeypatch, vitals._answer, asked)
    agent.start_heartbeats("https://vitals.example/", every=1, vitals_did=vitals.did)
    _wait(lambda: agent.live_pass is not None)
    agent.stop_heartbeats()
    # The service was never asked who it is.
    assert "/healthz" not in asked


def test_an_address_needs_its_pinned_did():
    agent = _agent()
    with pytest.raises(HeartbeatError, match='vitals_did="did:key:..."'):
        agent.start_heartbeats("https://vitals.example")
    with pytest.raises(HeartbeatError, match="one vitals_did for each"):
        agent.start_heartbeats(
            ["https://a.example", "https://b.example"], vitals_did="did:key:z6Mkexample"
        )
    with pytest.raises(HeartbeatError, match="does not name its vitals"):
        agent.start_heartbeats("https://vitals.example", card={"credentialSubject": {}})


def test_a_service_that_signs_with_a_key_of_its_own_gives_no_live_pass(monkeypatch):
    """Something at the address answers with live passes signed by its own
    key. Pinned to the real vitals service, the agent believes none."""
    agent = _agent()
    real = Vitals(_agent(), every=1)
    impostor = Vitals(_agent(), every=1)
    asked, problems = [], []
    _address(monkeypatch, impostor._answer, asked)
    agent.start_heartbeats(
        "https://vitals.example/", every=1, vitals_did=real.did, on_problem=problems.append
    )
    _wait(lambda: problems)
    assert agent.live_pass is None
    agent.stop_heartbeats()
    assert "/healthz" not in asked


# -- Call, policy, the CLI and the lower-level classes ----------------------


def test_call_takes_a_live_pass_and_no_old_name():
    assert Call(action="a", resource="r", live_pass={"x": 1}).live_pass == {"x": 1}
    with pytest.raises(TypeError):
        Call(action="a", resource="r", session_voucher={"x": 1})


def test_policy_takes_trusted_vitals_and_no_old_name():
    did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
    base = {"version": 1, "trust": {"issuers": [did]}, "rules": []}
    policy = Policy.from_dict({**base, "heartbeat": {"vitals": [did]}})
    assert policy.heartbeat.trusted_vitals == (did,)
    with pytest.raises(PolicyError, match="trustedValidators"):
        Policy.from_dict({**base, "heartbeat": {"trustedValidators": [did]}})


def test_the_lower_level_classes_work():
    agent = _agent()
    identity = _agent()
    session = HeartbeatSession(subject_did=agent.did, signer=agent.signer, audience=identity.did)
    vitals = HeartbeatVitals(vitals_did=identity.did, interval_seconds=60)
    result = vitals.validate(session.build_request().to_dict())
    live_pass = sign_live_pass(result.live_pass, identity.signer)
    assert result.ok and verify_live_pass(live_pass, identity.did)[0]
    assert _pay(_guard(agent, identity.did), agent, live_pass=live_pass).allowed
    assert HeartbeatScheduler is not None


def test_cli_has_vitals_and_no_old_name(capsys):
    from vouch.cli import main

    with pytest.raises(SystemExit) as caught:
        main(["vitals", "--help"])
    assert caught.value.code == 0
    assert "live passes" in capsys.readouterr().out
    with pytest.raises(SystemExit) as caught:
        main(["validator", "--help"])
    assert caught.value.code != 0
