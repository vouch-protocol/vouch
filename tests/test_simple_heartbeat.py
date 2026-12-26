"""The simple heartbeat calls: agent.heartbeat(), Watcher, the timer, the live
pass, HeartbeatSession(agent), and the new names beside the old ones."""

import json
import time

import httpx
import pytest

from vouch import (
    Agent,
    Call,
    Guard,
    HeartbeatRefused,
    HeartbeatScheduler,
    HeartbeatSession,
    HeartbeatValidator,
    Watcher,
    verify_session_voucher,
)
from vouch.credential import sign_session_voucher
from vouch.heartbeat import _beats as beats
from vouch.heartbeat import lineage
from vouch.heartbeat.session import HeartbeatError
from vouch.heartbeat.watcher import refusal_words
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
    return Agent(persist=False, **kw)


def _restart():
    """What a new process sees: no session in memory, lineage files kept."""
    for did in list(beats._beats):
        beats._beats.pop(did).close()
    beats._ended.clear()


def _guard(agent, watcher_did, key="trustedWatchers"):
    return Guard(
        {
            "version": 1,
            "target": "bank",
            "trust": {"issuers": [agent.did]},
            "rules": [{"did": agent.did, "allow": [{"action": "pay", "resource": "accounts/7"}]}],
            "heartbeat": {key: [watcher_did]},
            "freshness": {"tiers": {"routine": {"requireSession": True}}},
        }
    )


def _pay(guard, agent, **call):
    credential = agent.sign(action="pay", target="bank", resource="accounts/7")
    return guard.check(credential, Call(action="pay", resource="accounts/7", **call))


# -- the one-liner ------------------------------------------------------------


def test_one_line_gives_a_signed_live_pass_the_guard_takes():
    agent = _agent()
    watcher = Watcher(_agent())
    live_pass = watcher.check(agent.heartbeat(to=watcher.did))
    assert live_pass["type"][-1] == "SessionVoucher"
    assert live_pass["credentialSubject"]["id"] == agent.did
    assert verify_session_voucher(live_pass, watcher.did) == (True, "voucher_ok")
    guard = _guard(agent, watcher.did)
    assert _pay(guard, agent, live_pass=live_pass).allowed
    refused = _pay(guard, agent)
    assert not refused.allowed and refused.reason == "no live session"


def test_check_takes_json_text_and_a_request():
    agent = _agent()
    watcher = Watcher(_agent())
    assert watcher.check(json.dumps(agent.heartbeat(to=watcher))) is not None
    request = agent.heartbeat_session.build_request()
    assert watcher.check(request)["credentialSubject"]["id"] == agent.did


def test_order_is_kept_across_calls():
    agent = _agent()
    watcher = Watcher(_agent())
    indexes = []
    for _ in range(4):
        heartbeat = agent.heartbeat(to=watcher.did)
        indexes.append(heartbeat["interval_index"])
        watcher.check(heartbeat)
    assert indexes == [0, 1, 2, 3]


def test_a_second_agent_object_of_one_key_shares_the_session():
    agent = _agent(allow_key_export=True)
    watcher = Watcher(_agent())
    watcher.check(agent.heartbeat(to=watcher.did))
    twin = Agent.load(agent.private_key_jwk, did=agent.did)
    heartbeat = twin.heartbeat()
    assert heartbeat["interval_index"] == 1
    assert watcher.check(heartbeat)


def test_an_old_heartbeat_sent_again_is_refused_in_plain_words():
    agent = _agent()
    watcher = Watcher(_agent())
    first = agent.heartbeat(to=watcher.did)
    watcher.check(first)
    watcher.check(agent.heartbeat())
    with pytest.raises(HeartbeatRefused) as caught:
        watcher.check(first)
    assert caught.value.reasons
    assert "(" in str(caught.value) and caught.value.answer["ok"] is False


def test_retry_resends_the_same_heartbeat():
    agent = _agent()
    watcher = Watcher(_agent())
    first = agent.heartbeat(to=watcher.did)
    again = agent.heartbeat(retry=True)
    assert again["interval_index"] == first["interval_index"]
    assert watcher.check(again)


def test_first_heartbeat_needs_a_watcher():
    with pytest.raises(HeartbeatError, match="Name the watcher"):
        _agent().heartbeat()


def test_one_session_per_agent():
    agent = _agent()
    a, b = Watcher(_agent()), Watcher(_agent())
    agent.heartbeat(to=a.did)
    with pytest.raises(HeartbeatError) as caught:
        agent.heartbeat(to=b.did)
    assert str(caught.value) == (
        f"This agent already sends its heartbeats to {a.did}. To use several watchers, name "
        "them all in the first call: agent.heartbeat(to=[did_a, did_b]). To move to another "
        "watcher, call agent.stop_heartbeats() first."
    )
    agent.stop_heartbeats()
    moved = agent.heartbeat(to=b.did)
    assert moved["interval_index"] == 0
    assert b.check(moved)


def test_several_watchers_named_at_once():
    agent = _agent()
    a, b = Watcher(_agent()), Watcher(_agent())
    heartbeat = agent.heartbeat(to=[a, b.did])
    assert a.check(heartbeat) and b.check(heartbeat)
    assert agent.heartbeat(to=[b.did, a.did])["interval_index"] == 1


def test_bad_to_is_refused():
    with pytest.raises(HeartbeatError, match="to must be"):
        _agent().heartbeat(to="https://watcher.example")


# -- an agent cannot issue its own pass ---------------------------------------


def test_agent_side_refuses_itself_as_watcher():
    agent = _agent()
    with pytest.raises(HeartbeatError) as caught:
        agent.heartbeat(to=agent.did)
    assert str(caught.value) == (
        f"An agent cannot be its own watcher: {agent.did} would sign its own live pass, and "
        "every guard refuses that. Use a watcher with its own identity."
    )
    with pytest.raises(HeartbeatError, match="cannot be its own watcher"):
        agent.heartbeat(to=[Watcher(_agent()).did, agent.did])


def test_watcher_refuses_a_heartbeat_from_its_own_did():
    agent = _agent()
    watcher = Watcher(agent)
    session = HeartbeatSession(agent, audience=watcher.did)
    with pytest.raises(HeartbeatRefused) as caught:
        watcher.check(session.build_request())
    assert caught.value.reasons == ["subject_is_validator"]
    assert str(caught.value).startswith(
        "This heartbeat comes from the watcher's own key. A watcher never gives a live pass "
        "to itself."
    )


def test_watcher_refuses_its_own_key_under_another_did():
    agent = _agent(allow_key_export=True)
    alias = Agent.load(agent.private_key_jwk, did="did:web:watcher.example")
    watcher = Watcher(alias)
    assert watcher.did != agent.did
    with pytest.raises(HeartbeatRefused) as caught:
        watcher.check(agent.heartbeat(to=watcher.did))
    assert caught.value.reasons == ["subject_is_validator"]


def test_the_guard_still_refuses_a_self_signed_pass():
    agent = _agent()
    validator = HeartbeatValidator(validator_did=agent.did)
    session = HeartbeatSession(agent, audience=agent.did)
    result = validator.validate(session.build_request().to_dict())
    assert result.ok  # the old class keeps working as it did
    own = sign_session_voucher(result.session_voucher, agent.signer)
    ok, reason = verify_session_voucher(own, agent.did)
    assert not ok and reason == "voucher_self_issued"


def test_watcher_needs_an_identity_that_signs():
    with pytest.raises(HeartbeatError, match="identity of its own"):
        Watcher("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
    with pytest.raises(HeartbeatError, match="signature"):
        Watcher(_agent(), require_signature=False)
    with pytest.raises(HeartbeatError, match="validator_did"):
        Watcher(_agent(), validator_did="did:web:x.example")
    with pytest.raises(HeartbeatError, match="once"):
        Watcher(_agent(), every=30, interval_seconds=60)


def test_watcher_requires_its_name_by_default():
    agent = _agent()
    watcher = Watcher(_agent())
    session = HeartbeatSession(agent)  # names no watcher
    with pytest.raises(HeartbeatRefused) as caught:
        watcher.check(session.build_request())
    assert caught.value.reasons == ["audience_missing"]


def test_refusal_words_are_plain():
    assert refusal_words(["schema_invalid:x"]).startswith("The heartbeat is not in the right")
    assert refusal_words(["missed_heartbeats:5"]).startswith("Too many heartbeats were missed")
    assert refusal_words(["authority_state_stale"]).startswith("The agent's authority")
    assert refusal_words(["something_new"]) == (
        "The watcher refused this heartbeat. (something_new)"
    )
    assert refusal_words([]) == "The watcher refused this heartbeat."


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
    watcher = Watcher(_agent(), session_lineage=mode)
    first = Agent.load(agent.private_key_jwk, did=agent.did)
    opening = first.heartbeat(to=watcher.did)
    assert opening["predecessor"] == "genesis"
    if delivered:
        watcher.check(opening)
    _restart()
    later = Agent.load(agent.private_key_jwk, did=agent.did)
    heartbeat = later.heartbeat(to=watcher.did)
    assert heartbeat["predecessor"] == {"session": opening["session_id"]}
    assert heartbeat["lineage"]  # the earlier openings ride along
    assert watcher.check(heartbeat)
    assert watcher.check(later.heartbeat())


def test_a_second_process_with_the_key_is_refused(_own_lineage_dir):
    agent = _agent(allow_key_export=True)
    lineage.AgentLineageStore(agent.did, _own_lineage_dir, create=True).close()
    agent.heartbeat(to=Watcher(_agent()).did)
    # Another process would open the same lineage file.
    with pytest.raises(lineage.LineageError):
        lineage.AgentLineageStore(agent.did, _own_lineage_dir)


@pytest.mark.parametrize("mode", ["report", "enforce"])
def test_the_timer_resends_an_unconfirmed_opening_after_a_restart(_own_lineage_dir, mode):
    agent = _agent(allow_key_export=True)
    lineage.AgentLineageStore(agent.did, _own_lineage_dir, create=True).close()
    watcher = Watcher(_agent(), every=1, session_lineage=mode)
    seen = []
    answer = watcher._answer

    def spy(body):
        reply = answer(body)
        seen.append((body["session_id"], body["interval_index"], reply["ok"]))
        return reply

    watcher._answer = spy
    lost = Agent.load(agent.private_key_jwk, did=agent.did).heartbeat(to=watcher.did)
    _restart()
    later = Agent.load(agent.private_key_jwk, did=agent.did)
    problems = []
    later.start_heartbeats(watcher, every=1, on_problem=problems.append)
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
    watcher = Watcher(_agent(), every=1)
    assert agent.live_pass is None
    agent.start_heartbeats(watcher, every=1)
    with pytest.raises(HeartbeatError, match="already run on a timer"):
        agent.start_heartbeats(watcher, every=1)
    with pytest.raises(HeartbeatError, match="run on a timer"):
        agent.heartbeat()
    _wait(lambda: agent.live_pass is not None)
    live_pass = agent.live_pass
    assert live_pass["credentialSubject"]["id"] == agent.did
    assert _pay(_guard(agent, watcher.did), agent, live_pass=live_pass).allowed
    agent.stop_heartbeats()
    assert agent.live_pass is None
    assert agent.heartbeat_session is None
    agent.stop_heartbeats()  # nothing runs: nothing happens


def test_timer_reports_problems():
    agent = _agent()
    watcher = Watcher(_agent(), every=1)
    problems = []
    agent.heartbeat(to=watcher.did)  # this one never reaches the watcher
    agent.heartbeat()
    agent.start_heartbeats(watcher, every=1, on_problem=problems.append)
    _wait(lambda: agent.live_pass is not None)
    agent.stop_heartbeats()
    assert all(isinstance(p, Exception) for p in problems)


def test_timer_refuses_bad_settings():
    agent = _agent()
    watcher = Watcher(_agent())
    with pytest.raises(HeartbeatError, match="every"):
        agent.start_heartbeats(watcher, every=0)
    with pytest.raises(HeartbeatError, match="to must be"):
        agent.start_heartbeats("ftp://watcher.example")
    with pytest.raises(HeartbeatError, match="cannot be its own watcher"):
        agent.start_heartbeats(Watcher(agent))


def test_timer_talks_to_a_watcher_at_an_address(monkeypatch):
    agent = _agent()
    watcher = Watcher(_agent(), every=1)

    def route(request):
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"ok": True, "validator": watcher.did})
        if request.url.path == "/heartbeat":
            reply = watcher._answer(json.loads(request.content))
            return httpx.Response(200 if reply["ok"] else 422, json=reply)
        return httpx.Response(404)

    transport = httpx.MockTransport(route)
    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx, "get", lambda url, **kw: httpx.Client(transport=transport).get(url, **kw)
    )
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real_client(transport=transport, **kw))
    agent.start_heartbeats("https://watcher.example/", every=1)
    _wait(lambda: agent.live_pass is not None)
    agent.stop_heartbeats()


def test_timer_says_when_the_address_does_not_answer(monkeypatch):
    def fail(url, **kw):
        raise httpx.ConnectError("no route")

    monkeypatch.setattr(httpx, "get", fail)
    with pytest.raises(HeartbeatError, match="Could not read the watcher's DID"):
        _agent().start_heartbeats("https://watcher.example")


# -- Call, policy and the old names ------------------------------------------


def test_call_live_pass_is_another_name_for_session_voucher():
    assert Call(action="a", resource="r", live_pass={"x": 1}).session_voucher == {"x": 1}
    same = Call(action="a", resource="r", live_pass={"x": 1}, session_voucher={"x": 1})
    assert same.session_voucher == {"x": 1}
    with pytest.raises(ValueError, match="Give one of them"):
        Call(action="a", resource="r", live_pass={"x": 1}, session_voucher={"x": 2})


def test_policy_takes_trusted_watchers():
    did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
    base = {"version": 1, "trust": {"issuers": [did]}, "rules": []}
    for heartbeat in (
        {"trustedWatchers": [did]},
        {"trustedValidators": [did]},
        {"trustedWatchers": [did], "trustedValidators": [did]},
    ):
        policy = Policy.from_dict({**base, "heartbeat": heartbeat})
        assert policy.heartbeat.trusted_validators == (did,)
    other = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
    with pytest.raises(PolicyError, match="names other watchers than trustedValidators"):
        Policy.from_dict(
            {**base, "heartbeat": {"trustedWatchers": [did], "trustedValidators": [other]}}
        )


def test_old_names_keep_working():
    agent = _agent()
    identity = _agent()
    session = HeartbeatSession(subject_did=agent.did, signer=agent.signer, audience=identity.did)
    validator = HeartbeatValidator(validator_did=identity.did, interval_seconds=60)
    result = validator.validate(session.build_request().to_dict())
    voucher = sign_session_voucher(result.session_voucher, identity.signer)
    assert result.ok and verify_session_voucher(voucher, identity.did)[0]
    guard = _guard(agent, identity.did, key="trustedValidators")
    assert _pay(guard, agent, session_voucher=voucher).allowed
    assert HeartbeatScheduler is not None


def test_cli_watcher_is_another_name_for_validator(capsys):
    from vouch.cli import main

    for name in ("watcher", "validator"):
        with pytest.raises(SystemExit) as caught:
            main([name, "--help"])
        assert caught.value.code == 0
        assert "live passes" in capsys.readouterr().out
