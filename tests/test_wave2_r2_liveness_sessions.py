"""Session state that must hold: a listed agent's lapse or broken canary
chain is never forgotten by time and is cleared only by an operator's reset;
a resend is answered once; an open validator shares its room fairly without
ever letting go of a listed agent's latch; GET /sessions and GET /vouchers
treat a broken chain like a lapse; and the agent names its validator once it
knows it."""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
from fastapi.testclient import TestClient as _TestClient  # noqa: E402

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.servers.validator import server as validator_server
from vouch.heartbeat.scheduler import HeartbeatScheduler
from vouch.heartbeat.session import HeartbeatSession, SessionLimitError
from vouch.heartbeat.validator import HeartbeatValidator, MemoryHeartbeatStore
from vouch.keys import KeyManager  # noqa: E402

VALIDATOR_DID = "did:web:validator.example.com"
TOKEN = "test-only-operator-token"  # test value, not a secret
T0 = datetime(2026, 12, 2, 6, 0, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self, t: datetime = T0) -> None:
        self.t = t

    def __call__(self) -> datetime:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t = self.t + timedelta(seconds=seconds)


def did_key_signer() -> Signer:
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


@pytest.fixture
def keystore(tmp_path, monkeypatch):
    keys = tmp_path / "keys"
    keys.mkdir()
    orig = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(keys): orig(self, str(keys))
    )
    for name in (
        "VOUCH_ED25519_SEED",
        "VOUCH_PRIVATE_KEY",
        "VOUCH_KEY_PASSPHRASE",
        "VOUCH_DID",
        validator_server.VALIDATOR_REVOKE_TOKEN_ENV,
        validator_server.VALIDATOR_HOST_ENV,
        validator_server.VALIDATOR_DATA_DIR_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    return keys


def parse(*argv):
    from _validator_args import parse_validator_args

    return parse_validator_args(validator_server.add_arguments, list(argv))


def server(*flags, token=None, monkeypatch=None):
    if token is not None:
        monkeypatch.setenv(validator_server.VALIDATOR_REVOKE_TOKEN_ENV, token)
    app, did = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID, *flags))
    clock = Clock()
    app.state.coordinator.clock = clock
    return _TestClient(app, base_url="http://127.0.0.1:8088"), app, clock


# A validator whose DID is the did:key of a known seed (test value only).
KEYED_VALIDATOR_SEED = "5a" * 32


def _did_key_of_seed(seed_hex: str) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    raw = (
        Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    return "did:key:" + multikey.encode_ed25519_public(raw)


KEYED_VALIDATOR_DID = _did_key_of_seed(KEYED_VALIDATOR_SEED)


def _seed_key(seed_hex):
    """VOUCH_KEY for a hex Ed25519 seed: its private Multikey."""
    from vouch.crypto.multikey import ED25519_PRIV_PREFIX, _b58encode

    return "z" + _b58encode(ED25519_PRIV_PREFIX + bytes.fromhex(seed_hex))


def keyed_server(monkeypatch, *flags):
    """A validator service signing with a did:key identity, so an agent can
    check its vouchers from its DID alone."""
    monkeypatch.setenv("VOUCH_KEY", _seed_key(KEYED_VALIDATOR_SEED))
    app, did = validator_server.build_validator(parse("--did", KEYED_VALIDATOR_DID, *flags))
    assert did == KEYED_VALIDATOR_DID
    clock = Clock()
    app.state.coordinator.clock = clock
    return _TestClient(app, base_url="http://127.0.0.1:8088"), app, clock


def submit_with(client):
    async def submit(request):
        r = client.post("/heartbeat", json=request.to_dict())
        if r.status_code != 200:
            raise RuntimeError(f"{r.status_code} {r.json().get('reasons')}")
        return r.json()

    return submit


def other_chain(session: HeartbeatSession, agent: Signer) -> HeartbeatSession:
    """A session with the same id and its own canary secrets, at the same
    interval as `session`: its next heartbeat does not open the commitment
    `session` sent last, so it breaks the chain at the validator."""
    other = HeartbeatSession(
        subject_did=agent.did,
        signer=agent,
        audience=session.audience,
        session_id=session.session_id,
    )
    # Dated like `session`'s heartbeats: a session never dates a heartbeat
    # before the one it built last.
    pending = session.pending_request
    for _ in range(session.interval_index):
        other.build_request(now=pending.issued_at if pending is not None else None)
    return other


def beat(scheduler):
    """One scheduler tick: the voucher, or the refusal text."""
    try:
        return asyncio.run(scheduler.beat_once())
    except Exception as e:  # noqa: BLE001 - the test reads the refusal
        return str(e)


# ---------------------------------------------------------------------------
# N1: a lapse or a broken chain is never forgotten by time
# ---------------------------------------------------------------------------


def test_broken_chain_is_never_forgotten_by_the_validator_service(keystore):
    agent = did_key_signer()
    client, app, clock = server("--agent", agent.did)
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=VALIDATOR_DID)
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=submit_with(client), clock=clock
    )
    assert isinstance(beat(sched), dict)
    clock.advance(60)
    assert isinstance(beat(sched), dict)
    clock.advance(60)
    # Another chain in the same session sends the next heartbeat first.
    twin = other_chain(session, agent)
    assert (
        client.post("/heartbeat", json=twin.build_request(now=clock()).to_dict()).status_code == 422
    )
    assert "canary_chain_broken" in beat(sched)
    # The scheduler keeps resending for far longer than the idle time.
    for _ in range(30):
        clock.advance(60)
        assert "canary_chain_broken" in beat(sched)
    clock.advance(7 * 24 * 3600)
    assert "canary_chain_broken" in beat(sched)
    assert sched.latest_voucher is not None  # only the vouchers from before the break


def test_lapse_is_never_forgotten_by_the_validator_service(keystore):
    agent = did_key_signer()
    client, app, clock = server("--agent", agent.did)
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=VALIDATOR_DID)
    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=submit_with(client), clock=clock
    )
    assert isinstance(beat(sched), dict)
    clock.advance(300)
    assert "missed_heartbeats" in beat(sched)
    for _ in range(30):
        clock.advance(60)
        assert "session_lapsed" in beat(sched)


def test_library_validator_keeps_the_latch_past_its_idle_time():
    agent = did_key_signer()
    clock = Clock()
    # A listed agent's latch is never let go by time.
    store = MemoryHeartbeatStore(exempt=[agent.did])
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock, store=store)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    twin = other_chain(session, agent)
    clock.advance(60)
    broken = validator.validate(twin.build_request(now=clock()).to_dict())
    assert broken.reasons == ["canary_chain_broken"]
    session.build_request(now=clock())
    for step in (300, 300, 3600, 86400):
        clock.advance(step)
        result = validator.validate(session.retry_request(now=clock()).to_dict())
        assert not result.ok and result.reasons == ["canary_chain_broken"]


def test_only_an_operator_reset_clears_a_latch_over_http(keystore, monkeypatch):
    agent = did_key_signer()
    client, app, clock = server("--agent", agent.did, token=TOKEN, monkeypatch=monkeypatch)
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=VALIDATOR_DID)
    assert client.post("/heartbeat", json=session.build_request(now=clock()).to_dict()).json()["ok"]
    clock.advance(300)
    late = client.post("/heartbeat", json=session.build_request(now=clock()).to_dict())
    assert late.status_code == 422
    target = {"did": agent.did, "session_id": session.session_id}
    # Without the operator credential nothing is cleared.
    assert client.post("/reset", json=target).status_code == 401
    wrong = {"Authorization": "Bearer not-the-token"}
    assert client.post("/reset", json=target, headers=wrong).status_code == 401
    clock.advance(60)
    again = client.post("/heartbeat", json=session.retry_request(now=clock()).to_dict())
    assert again.json()["reasons"] == ["session_lapsed"]
    ok = client.post("/reset", json=target, headers={"Authorization": f"Bearer {TOKEN}"})
    assert ok.status_code == 200 and ok.json()["was_latched"] is True
    # The next heartbeat starts a fresh chain.
    clock.advance(1)
    fresh = client.post("/heartbeat", json=session.build_request(now=clock()).to_dict())
    assert fresh.status_code == 200 and fresh.json()["ok"]


def test_reset_is_disabled_without_an_operator_credential(keystore):
    client, app, clock = server()
    body = {"did": "did:key:z6Mkx", "session_id": "s"}
    assert client.post("/reset", json=body).status_code == 403


def test_reset_refuses_bad_bodies(keystore, monkeypatch):
    client, app, clock = server(token=TOKEN, monkeypatch=monkeypatch)
    auth = {"Authorization": f"Bearer {TOKEN}"}
    assert client.post("/reset", json={"did": "did:key:z"}, headers=auth).status_code == 400
    assert client.post("/reset", json={"session_id": "s"}, headers=auth).status_code == 400
    assert (
        client.post("/reset", content=b"x", headers={**auth, "content-type": "text/plain"})
    ).status_code == 415
    long_id = {"did": "did:key:z", "session_id": "s" * 300}
    assert client.post("/reset", json=long_id, headers=auth).status_code == 400


def test_other_agents_traffic_never_clears_a_latch():
    clock = Clock()
    store = MemoryHeartbeatStore(max_sessions=5, evict_idle_seconds=60, clock=clock)
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock, store=store)
    victim = did_key_signer()
    session = HeartbeatSession(subject_did=victim.did, signer=victim)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    clock.advance(300)
    assert not validator.validate(session.build_request(now=clock()).to_dict()).ok
    # Four other agents fill the store, go quiet, and are pushed out by more.
    for _ in range(12):
        other = did_key_signer()
        HeartbeatSession(subject_did=other.did, signer=other)
        validator.validate(
            HeartbeatSession(subject_did=other.did, signer=other)
            .build_request(now=clock())
            .to_dict()
        )
        clock.advance(120)
    result = validator.validate(session.retry_request(now=clock()).to_dict())
    assert result.reasons == ["session_lapsed"]


def test_an_agents_own_latches_are_capped_per_agent():
    clock = Clock()
    store = MemoryHeartbeatStore(max_sessions_per_agent=3, clock=clock)
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock, store=store)
    agent = did_key_signer()
    sessions = []
    for _ in range(5):
        s = HeartbeatSession(subject_did=agent.did, signer=agent)
        assert validator.validate(s.build_request(now=clock()).to_dict()).ok
        clock.advance(300)
        assert not validator.validate(s.build_request(now=clock()).to_dict()).ok
        sessions.append(s)
    # The agent itself pushed out its own oldest latches; it is never locked out.
    assert len(store.latched_sessions()) == 3
    fresh = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert validator.validate(fresh.build_request(now=clock()).to_dict()).ok


# ---------------------------------------------------------------------------
# N5: a resend is answered once
# ---------------------------------------------------------------------------


def test_exact_copies_of_a_resend_mint_no_more_vouchers(keystore):
    agent = did_key_signer()
    client, app, clock = server("--agent", agent.did)
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=VALIDATOR_DID)
    first = session.build_request(now=clock()).to_dict()
    assert client.post("/heartbeat", json=first).status_code == 200
    clock.advance(5)
    resend = session.retry_request(now=clock()).to_dict()
    answered = client.post("/heartbeat", json=resend)
    assert answered.status_code == 200
    for _ in range(4):
        clock.advance(10)
        replay = client.post("/heartbeat", json=resend)
        assert replay.status_code == 422
        assert replay.json()["reasons"][0].startswith("stale_interval_index")
    # A genuinely later resend by the agent is still answered.
    clock.advance(1)
    later = client.post("/heartbeat", json=session.retry_request(now=clock()).to_dict())
    assert later.status_code == 200
    assert (
        later.json()["session_voucher"]["validFrom"]
        == answered.json()["session_voucher"]["validFrom"]
    )


def test_library_answers_each_resend_once():
    agent = did_key_signer()
    clock = Clock()
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok
    clock.advance(3)
    resend = session.retry_request(now=clock()).to_dict()
    assert validator.validate(resend).ok
    assert not validator.validate(resend).ok
    # The chain is intact: the next heartbeat goes through.
    clock.advance(60)
    assert validator.validate(session.build_request(now=clock()).to_dict()).ok


# ---------------------------------------------------------------------------
# N10: fair share on an open validator
# ---------------------------------------------------------------------------


def test_open_validator_gives_unlisted_agents_a_smaller_cap(keystore):
    listed = did_key_signer()
    client, app, clock = server("--agent", listed.did, "--accept-any-did-key")
    stranger = did_key_signer()
    reasons = []
    for _ in range(11):
        s = HeartbeatSession(subject_did=stranger.did, signer=stranger)
        reasons.append(
            client.post("/heartbeat", json=s.build_request(now=clock()).to_dict()).json()["reasons"]
        )
    assert reasons[:10] == [[]] * 10
    assert reasons[10] == ["too_many_sessions_for_agent"]
    # Once its oldest session is quiet past a lapse, a restart takes its place:
    # an agent that restarts often never locks itself out.
    clock.advance(240)
    s = HeartbeatSession(subject_did=stranger.did, signer=stranger)
    assert client.post("/heartbeat", json=s.build_request(now=clock()).to_dict()).json()["ok"]
    # A listed agent keeps the full cap.
    for _ in range(11):
        s = HeartbeatSession(subject_did=listed.did, signer=listed)
        assert client.post("/heartbeat", json=s.build_request(now=clock()).to_dict()).json()["ok"]


def test_open_validator_flood_ends_once_the_flood_goes_quiet(keystore, monkeypatch):
    monkeypatch.setattr(validator_server, "_MAX_SESSIONS", 30)
    listed = did_key_signer()
    client, app, clock = server("--agent", listed.did, "--accept-any-did-key")
    validator = app.state.coordinator
    for _ in range(3):
        flooder = did_key_signer()
        for _ in range(10):
            s = HeartbeatSession(subject_did=flooder.did, signer=flooder)
            assert validator.validate(s.build_request(now=clock()).to_dict()).ok
    honest = did_key_signer()
    s = HeartbeatSession(subject_did=honest.did, signer=honest)
    assert validator.validate(s.build_request(now=clock()).to_dict()).reasons == [
        "too_many_sessions"
    ]
    assert validator.validate(
        HeartbeatSession(subject_did=listed.did, signer=listed).build_request(now=clock()).to_dict()
    ).ok
    # Once the flood's sessions are quiet past a lapse (4 intervals with the
    # defaults), a new one takes a place, long before the 10-minute idle time.
    clock.advance(240)
    s2 = HeartbeatSession(subject_did=honest.did, signer=honest)
    assert validator.validate(s2.build_request(now=clock()).to_dict()).ok


def test_full_store_of_latched_sessions_refuses_rather_than_forgets():
    clock = Clock()
    listed = [did_key_signer() for _ in range(3)]
    store = MemoryHeartbeatStore(
        max_sessions=3, evict_idle_seconds=60, clock=clock, exempt=[a.did for a in listed]
    )
    validator = HeartbeatValidator(validator_did="did:web:v.example", clock=clock, store=store)
    latched = []
    for a in listed:
        s = HeartbeatSession(subject_did=a.did, signer=a)
        assert validator.validate(s.build_request(now=clock()).to_dict()).ok
        latched.append(s)
    clock.advance(300)
    for s in latched:
        assert not validator.validate(s.build_request(now=clock()).to_dict()).ok
    clock.advance(3600)
    newcomer = did_key_signer()
    result = validator.validate(
        HeartbeatSession(subject_did=newcomer.did, signer=newcomer)
        .build_request(now=clock())
        .to_dict()
    )
    assert result.reasons == ["too_many_sessions"]
    assert len(store.latched_sessions()) == 3
    with pytest.raises(SessionLimitError):
        store.put("did:key:zNew::s", {"lapsed": False})


# ---------------------------------------------------------------------------
# N11: a broken chain reads like a lapse over HTTP, and its voucher goes
# ---------------------------------------------------------------------------


def test_broken_chain_has_no_active_voucher_and_no_served_voucher(keystore):
    agent = did_key_signer()
    client, app, clock = server("--agent", agent.did)
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=VALIDATOR_DID)
    assert client.post("/heartbeat", json=session.build_request(now=clock()).to_dict()).json()["ok"]
    path = f"{agent.did}/{session.session_id}"
    assert client.get(f"/vouchers/{path}").status_code == 200
    twin = other_chain(session, agent)
    clock.advance(60)
    refused = client.post("/heartbeat", json=twin.build_request(now=clock()).to_dict())
    assert refused.json()["reasons"] == ["canary_chain_broken"]
    status = client.get(f"/sessions/{path}").json()
    assert status["has_active_voucher"] is False
    assert status["canary_broken"] is True
    gone = client.get(f"/vouchers/{path}")
    assert gone.status_code == 404 and gone.json()["error"] == "canary_chain_broken"
    assert app.state.voucher_store.get(agent.did, session.session_id, now=clock()) is None


def test_lapsed_session_drops_its_cached_voucher(keystore):
    agent = did_key_signer()
    client, app, clock = server("--agent", agent.did, "--voucher-validity", "10m")
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=VALIDATOR_DID)
    assert client.post("/heartbeat", json=session.build_request(now=clock()).to_dict()).json()["ok"]
    clock.advance(300)
    client.post("/heartbeat", json=session.build_request(now=clock()).to_dict())
    assert app.state.voucher_store.get(agent.did, session.session_id, now=clock()) is None
    status = client.get(f"/sessions/{agent.did}/{session.session_id}").json()
    assert status["lapsed"] is True and status["has_active_voucher"] is False


# ---------------------------------------------------------------------------
# L2: the agent names its validator once it knows it
# ---------------------------------------------------------------------------


def test_scheduler_names_the_validator_after_its_first_answer(keystore, monkeypatch):
    agent = did_key_signer()
    # A did:key validator: the scheduler checks its voucher under the DID's key.
    client, app, clock = keyed_server(monkeypatch, "--agent", agent.did)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    sent = []

    async def submit(request):
        sent.append(request.to_dict())
        r = client.post("/heartbeat", json=request.to_dict())
        r.raise_for_status()
        return r.json()

    sched = HeartbeatScheduler(
        session=session, interval_seconds=60, submit_callback=submit, clock=clock
    )
    assert isinstance(beat(sched), dict)
    assert "audience" not in sent[0]
    clock.advance(60)
    assert isinstance(beat(sched), dict)
    assert sent[1]["audience"] == KEYED_VALIDATOR_DID
    # A copy of that heartbeat buys nothing from another validator.
    other = HeartbeatValidator(validator_did="did:web:other.example", clock=clock)
    assert other.validate(sent[1]).reasons == ["audience_mismatch"]
    # And a validator that requires an audience accepts this agent from now on.
    strict = HeartbeatValidator(
        validator_did=KEYED_VALIDATOR_DID, clock=clock, require_audience=True
    )
    clock.advance(60)
    fresh = HeartbeatSession(subject_did=agent.did, signer=agent)
    fresh.adopt_audience(KEYED_VALIDATOR_DID)
    assert strict.validate(fresh.build_request(now=clock()).to_dict()).ok


def test_scheduler_keeps_an_audience_it_was_given_and_can_be_told_not_to_learn(keystore):
    agent = did_key_signer()
    client, app, clock = server("--agent", agent.did)
    quiet = HeartbeatSession(subject_did=agent.did, signer=agent)
    sched = HeartbeatScheduler(
        session=quiet,
        interval_seconds=60,
        submit_callback=submit_with(client),
        clock=clock,
        learn_audience=False,
    )
    assert isinstance(beat(sched), dict)
    assert quiet.audience is None
    named = HeartbeatSession(
        subject_did=agent.did, signer=agent, audience=[VALIDATOR_DID, "did:web:b.example"]
    )
    sched2 = HeartbeatScheduler(
        session=named, interval_seconds=60, submit_callback=submit_with(client), clock=clock
    )
    assert isinstance(beat(sched2), dict)
    assert named.audience == [VALIDATOR_DID, "did:web:b.example"]
