"""`vouch validator`: one heartbeat validator run as a service."""

import argparse
import contextlib
import http.client
import os
import socket
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
from fastapi.testclient import TestClient  # noqa: E402

from vouch import Signer, generate_identity  # noqa: E402
from vouch.heartbeat import HeartbeatSession  # noqa: E402
from vouch.keys import KeyManager  # noqa: E402
from vouch.trust_entropy import verify_session_voucher  # noqa: E402
from vouch import validator_server  # noqa: E402
from vouch.did_web import DIDDocument  # noqa: E402

VALIDATOR_DID = "did:web:validator.example.com"
REVOKE_TOKEN = "test-only-revoke-token"  # test value, not a secret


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
        validator_server.VALIDATOR_AGENTS_ENV,
        validator_server.VALIDATOR_REVOKE_TOKEN_ENV,
        validator_server.VALIDATOR_ACCEPT_ANY_ENV,
        validator_server.VALIDATOR_HOST_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    return keys


def parse(*argv):
    parser = argparse.ArgumentParser()
    validator_server.add_arguments(parser)
    return parser.parse_args(list(argv))


def did_key_agent():
    """An agent whose DID is a did:key of its own key."""
    identity = generate_identity()
    multikey = Signer(
        private_key=identity.private_key_jwk, did="did:key:x"
    ).get_public_key_multikey()
    return Signer(private_key=identity.private_key_jwk, did="did:key:" + multikey)


def did_web_agent():
    """A did:web agent and the DID document that publishes its key."""
    identity = generate_identity("agent.example.com")
    agent = Signer(private_key=identity.private_key_jwk, did=identity.did)
    return agent, document_for(agent.did, agent.get_public_key_multikey())


def document_for(did, multikey=None):
    methods = []
    if multikey:
        methods.append(
            {
                "id": did + "#key-1",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey,
            }
        )
    return DIDDocument.from_json({"id": did, "verificationMethod": methods})


def beat(signer):
    return HeartbeatSession(subject_did=signer.did, signer=signer).build_request().to_dict()


class Clock:
    """A clock the test moves by hand."""

    def __init__(self):
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)


def with_clock(app):
    clock = Clock()
    app.state.coordinator.clock = clock
    return clock


def send(client, session, clock):
    return client.post("/heartbeat", json=session.build_request(now=clock.now).to_dict()).json()


# ---------------------------------------------------------------------------
# Accepting agents
# ---------------------------------------------------------------------------


def test_did_key_agent_gets_a_voucher_signed_by_the_validator(keystore):
    app, did = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    client = TestClient(app)
    assert client.get("/healthz").json()["validator"] == VALIDATOR_DID == did
    agent = did_key_agent()
    body = client.post("/heartbeat", json=beat(agent)).json()
    assert body["ok"] is True, body
    assert body["session_voucher"]["credentialSubject"]["id"] == agent.did
    assert app.state.coordinator.validator_did == VALIDATOR_DID
    assert app.state.accepts == "any did:key agent"


def test_unlisted_agent_is_refused_and_never_looked_up(keystore, monkeypatch):
    looked_up = []
    monkeypatch.setattr(validator_server, "_fetch_did_document", looked_up.append)
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", "did:web:agent.example.com")
    )
    client = TestClient(app)
    stranger = Signer(private_key=generate_identity().private_key_jwk, did="did:web:evil.example")
    body = client.post("/heartbeat", json=beat(stranger)).json()
    assert body["ok"] is False and "agent_not_accepted" in body["reasons"]
    # With a list, even did:key agents outside it are refused.
    body = client.post("/heartbeat", json=beat(did_key_agent())).json()
    assert body["ok"] is False and "agent_not_accepted" in body["reasons"]
    assert looked_up == []


def test_without_a_list_did_web_agents_are_refused(keystore):
    app, _ = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    agent = Signer(private_key=generate_identity().private_key_jwk, did="did:web:agent.example.com")
    body = TestClient(app).post("/heartbeat", json=beat(agent)).json()
    assert body["ok"] is False and "agent_not_accepted" in body["reasons"]


def test_listed_did_web_agent_is_checked_against_its_did_document(keystore, monkeypatch):
    agent, document = did_web_agent()
    calls = []

    def fetch(did):
        calls.append(did)
        return document

    monkeypatch.setattr(validator_server, "_fetch_did_document", fetch)
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", agent.did)
    )
    client = TestClient(app)
    body = client.post("/heartbeat", json=beat(agent)).json()
    assert body["ok"] is True, body
    # A forged heartbeat (signed by another key) for the same agent is refused.
    forger = Signer(private_key=generate_identity().private_key_jwk, did=agent.did)
    body = client.post("/heartbeat", json=beat(forger)).json()
    assert body["ok"] is False and "signature_invalid" in body["reasons"]
    assert calls == [agent.did]  # resolved once, then cached


def test_voucher_verifies_with_the_validator_key(keystore):
    validator = generate_identity("validator.example.com")
    KeyManager().create_identity(validator)
    app, did = validator_server.build_validator(parse())
    assert did == validator.did
    body = TestClient(app).post("/heartbeat", json=beat(did_key_agent())).json()
    ok, reason = verify_session_voucher(body["session_voucher"], validator.public_key_jwk)
    assert ok, reason


# ---------------------------------------------------------------------------
# An open validator only on purpose
# ---------------------------------------------------------------------------


def test_an_open_validator_on_a_reachable_address_is_refused(keystore):
    with pytest.raises(validator_server.ValidatorSetupError, match="--accept-any-did-key"):
        validator_server.build_validator(parse("--host", "0.0.0.0", "--create-identity"))
    # Refused before any key is made.
    assert list(keystore.iterdir()) == []


def test_accept_any_did_key_opens_it_on_purpose(keystore):
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--host", "0.0.0.0", "--accept-any-did-key")
    )
    body = TestClient(app).post("/heartbeat", json=beat(did_key_agent())).json()
    assert body["ok"] is True, body


def test_accept_any_did_key_from_the_environment(keystore, monkeypatch):
    monkeypatch.setenv(validator_server.VALIDATOR_ACCEPT_ANY_ENV, "1")
    args = parse("--dev", "--did", VALIDATOR_DID, "--host", "0.0.0.0")
    assert args.accept_any_did_key is True
    validator_server.build_validator(args)


def test_listed_agents_need_no_opt_in_on_a_reachable_address(keystore):
    agent = did_key_agent()
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--host", "0.0.0.0", "--agent", agent.did)
    )
    client = TestClient(app)
    assert client.post("/heartbeat", json=beat(agent)).json()["ok"] is True
    body = client.post("/heartbeat", json=beat(did_key_agent())).json()
    assert body["ok"] is False and "agent_not_accepted" in body["reasons"]
    assert app.state.accepts == agent.did


def test_listed_agents_and_any_did_key_together(keystore):
    agent = did_key_agent()
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", agent.did, "--accept-any-did-key")
    )
    client = TestClient(app)
    assert client.post("/heartbeat", json=beat(agent)).json()["ok"] is True
    assert client.post("/heartbeat", json=beat(did_key_agent())).json()["ok"] is True
    assert app.state.accepts == f"{agent.did}, any did:key agent"


# ---------------------------------------------------------------------------
# Session state is forgotten and capped
# ---------------------------------------------------------------------------


def test_quiet_sessions_are_forgotten_after_ten_intervals(keystore):
    app, _ = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    clock = with_clock(app)
    client = TestClient(app)
    agent = did_key_agent()
    assert send(client, HeartbeatSession(subject_did=agent.did, signer=agent), clock)["ok"]
    validator = app.state.coordinator
    clock.advance(9 * 60)
    assert len(validator.known_sessions()) == 1
    clock.advance(60)
    assert validator.known_sessions() == []


def test_a_lapsed_session_is_forgotten_after_ten_intervals(keystore):
    app, _ = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    clock = with_clock(app)
    client = TestClient(app)
    agent = did_key_agent()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert send(client, session, clock)["ok"]
    clock.advance(4 * 60)
    body = send(client, session, clock)
    assert body["ok"] is False and body["reasons"][0].startswith("missed_heartbeats")
    # Still refused while the lapse is remembered.
    clock.advance(60)
    assert send(client, session, clock)["reasons"] == ["session_lapsed"]
    clock.advance(9 * 60)
    assert app.state.coordinator.known_sessions() == []


def test_sessions_per_agent_are_capped(keystore, monkeypatch):
    monkeypatch.setattr(validator_server, "_MAX_SESSIONS_PER_AGENT", 3)
    app, _ = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    client = TestClient(app)
    agent = did_key_agent()
    sessions = [HeartbeatSession(subject_did=agent.did, signer=agent) for _ in range(4)]
    for session in sessions[:3]:
        assert client.post("/heartbeat", json=session.build_request().to_dict()).json()["ok"]
    body = client.post("/heartbeat", json=sessions[3].build_request().to_dict()).json()
    assert body["ok"] is False and body["reasons"] == ["too_many_sessions_for_agent"]
    # The sessions already open keep going.
    assert client.post("/heartbeat", json=sessions[0].build_request().to_dict()).json()["ok"]
    # Another agent is not affected.
    assert client.post("/heartbeat", json=beat(did_key_agent())).json()["ok"]


def test_total_sessions_are_capped_but_listed_agents_still_get_in(keystore, monkeypatch):
    monkeypatch.setattr(validator_server, "_MAX_SESSIONS", 2)
    listed = did_key_agent()
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", listed.did, "--accept-any-did-key")
    )
    client = TestClient(app)
    assert client.post("/heartbeat", json=beat(did_key_agent())).json()["ok"]
    assert client.post("/heartbeat", json=beat(did_key_agent())).json()["ok"]
    body = client.post("/heartbeat", json=beat(did_key_agent())).json()
    assert body["ok"] is False and body["reasons"] == ["too_many_sessions"]
    assert client.post("/heartbeat", json=beat(listed)).json()["ok"] is True


def test_authority_epochs_of_forgotten_agents_are_dropped(keystore):
    app, _ = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    clock = with_clock(app)
    client = TestClient(app)
    agent = did_key_agent()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    request = session.build_request(now=clock.now)
    request.authority_epoch = 4
    assert client.post("/heartbeat", json=request.to_dict(resign=agent)).json()["ok"]
    validator = app.state.coordinator
    assert validator.highest_authority_epoch(agent.did) == 4
    clock.advance(10 * 60)
    # The next heartbeat from anyone sweeps the forgotten agent out.
    other = did_key_agent()
    assert send(client, HeartbeatSession(subject_did=other.did, signer=other), clock)["ok"]
    assert validator.highest_authority_epoch(agent.did) is None


# ---------------------------------------------------------------------------
# Voucher lifetime
# ---------------------------------------------------------------------------


def test_voucher_validity_shorter_than_the_interval_is_refused(keystore):
    with pytest.raises(validator_server.ValidatorSetupError, match="shorter than --interval"):
        validator_server.build_validator(
            parse("--dev", "--did", VALIDATOR_DID, "--interval", "60s", "--voucher-validity", "30s")
        )


def test_an_expired_voucher_is_not_active_and_not_served(keystore):
    app, _ = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    clock = with_clock(app)
    client = TestClient(app)
    agent = did_key_agent()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert send(client, session, clock)["ok"]
    path = f"{agent.did}/{session.session_id}"
    assert client.get(f"/sessions/{path}").json()["has_active_voucher"] is True
    assert client.get(f"/vouchers/{path}").status_code == 200
    clock.advance(121)  # the default voucher lasts 2 minutes
    assert client.get(f"/sessions/{path}").json()["has_active_voucher"] is False
    assert client.get(f"/vouchers/{path}").status_code == 404


def test_a_lapsed_session_has_no_active_voucher(keystore):
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--voucher-validity", "10m")
    )
    clock = with_clock(app)
    client = TestClient(app)
    agent = did_key_agent()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert send(client, session, clock)["ok"]
    clock.advance(4 * 60)  # the voucher is still inside its 10 minutes
    assert send(client, session, clock)["ok"] is False
    status = client.get(f"/sessions/{agent.did}/{session.session_id}").json()
    assert status["lapsed"] is True and status["has_active_voucher"] is False
    assert client.get(f"/vouchers/{agent.did}/{session.session_id}").status_code == 404


def test_a_revoked_agent_has_no_active_voucher(keystore, monkeypatch):
    monkeypatch.setenv(validator_server.VALIDATOR_REVOKE_TOKEN_ENV, REVOKE_TOKEN)
    app, _ = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    client = TestClient(app)
    agent = did_key_agent()
    request = beat(agent)
    assert client.post("/heartbeat", json=request).json()["ok"]
    revoked = client.post(
        "/revoke", json={"did": agent.did}, headers={"Authorization": f"Bearer {REVOKE_TOKEN}"}
    )
    assert revoked.status_code == 200
    status = client.get(f"/sessions/{agent.did}/{request['session_id']}").json()
    assert status["revoked"] is True and status["has_active_voucher"] is False
    assert client.get(f"/vouchers/{agent.did}/{request['session_id']}").status_code == 404


# ---------------------------------------------------------------------------
# The validator's own identity
# ---------------------------------------------------------------------------


def test_create_identity_makes_one_lasting_key(keystore):
    _, first = validator_server.build_validator(parse("--create-identity"))
    _, second = validator_server.build_validator(parse("--create-identity"))
    assert first == second and first.startswith("did:key:")
    assert len(KeyManager().list_identities()) == 1


def test_create_identity_reports_the_new_did(keystore):
    app, did = validator_server.build_validator(parse("--create-identity"))
    assert app.state.created_identity == did
    app, _ = validator_server.build_validator(parse("--create-identity"))
    assert app.state.created_identity is None


def test_create_identity_locks_the_new_key_with_the_passphrase(keystore, monkeypatch):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "correct horse battery staple")
    _, did = validator_server.build_validator(parse("--create-identity"))
    assert KeyManager().is_locked(did)
    assert "VOUCH_KEY_PASSPHRASE" not in os.environ
    # A restart with the passphrase uses the same identity.
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "correct horse battery staple")
    assert validator_server.build_validator(parse("--create-identity"))[1] == did
    # Without it, the validator says what to set.
    with pytest.raises(validator_server.ValidatorSetupError) as refused:
        validator_server.build_validator(parse("--create-identity"))
    assert "VOUCH_KEY_PASSPHRASE" in str(refused.value)
    assert "never asks" in str(refused.value) and "sidecar" not in str(refused.value)


def test_a_damaged_identity_file_is_refused_not_replaced(keystore):
    (keystore / "did-key-z6MkDamaged.json").write_text("{not json")
    with pytest.raises(validator_server.ValidatorSetupError, match="damaged") as refused:
        validator_server.build_validator(parse("--create-identity"))
    assert "did-key-z6MkDamaged.json" in str(refused.value)
    assert [p.name for p in keystore.glob("*.json")] == ["did-key-z6MkDamaged.json"]


def test_a_damaged_file_next_to_a_good_identity_is_refused(keystore):
    KeyManager().create_identity(generate_identity("validator.example.com"))
    (keystore / "stray.json").write_text("[]")
    with pytest.raises(validator_server.ValidatorSetupError, match="stray.json"):
        validator_server.build_validator(parse())


def test_two_starts_on_one_empty_keystore_make_one_identity(keystore, monkeypatch):
    make = validator_server._new_did_key_identity

    def slow_make():
        time.sleep(0.3)  # long enough for the other start to look at the keystore
        return make()

    monkeypatch.setattr(validator_server, "_new_did_key_identity", slow_make)
    barrier = threading.Barrier(2)
    started, failed = [], []

    def start():
        barrier.wait()
        try:
            started.append(validator_server.build_validator(parse("--create-identity"))[1])
        except Exception as e:  # noqa: BLE001 - reported below
            failed.append(e)

    threads = [threading.Thread(target=start) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert failed == []
    assert len(started) == 2 and started[0] == started[1]
    assert len(list(keystore.glob("*.json"))) == 1


def test_create_identity_writes_nothing_when_the_key_comes_from_the_environment(
    keystore, monkeypatch
):
    monkeypatch.setenv("VOUCH_ED25519_SEED", "11" * 32)
    monkeypatch.setenv("VOUCH_DID", VALIDATOR_DID)
    _, did = validator_server.build_validator(parse("--create-identity"))
    assert did == VALIDATOR_DID
    assert list(keystore.glob("*.json")) == []


def test_no_key_is_never_invented_without_being_asked(keystore):
    with pytest.raises(validator_server.ValidatorSetupError, match="no signing key") as refused:
        validator_server.build_validator(parse())
    assert "--create-identity" in str(refused.value)
    assert list(keystore.glob("*.json")) == []


def test_a_locked_identity_message_is_about_the_validator(keystore):
    KeyManager().create_identity(generate_identity("validator.example.com"), "a passphrase")
    with pytest.raises(validator_server.ValidatorSetupError) as refused:
        validator_server.build_validator(parse())
    message = str(refused.value)
    assert "VOUCH_KEY_PASSPHRASE" in message and "vouch validator" in message
    assert "sidecar" not in message and "terminal" not in message


@pytest.mark.parametrize(
    "argv, message",
    [
        (["--dev", "--did", VALIDATOR_DID, "--agent", "did:ion:x"], "only did:key and did:web"),
        (["--dev", "--did", VALIDATOR_DID, "--interval", "soon"], "not a duration"),
        (["--dev", "--did", VALIDATOR_DID, "--voucher-validity", "0"], "at least 1 second"),
        (["--dev", "--did", VALIDATOR_DID, "--max-missed", "-1"], "negative"),
    ],
)
def test_settings_that_cannot_work_are_refused(keystore, argv, message):
    with pytest.raises(validator_server.ValidatorSetupError, match=message):
        validator_server.build_validator(parse(*argv))


def test_revocation_token_comes_from_the_environment(keystore, monkeypatch):
    monkeypatch.setenv(validator_server.VALIDATOR_REVOKE_TOKEN_ENV, "s3cret")
    app, _ = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    client = TestClient(app)
    assert client.post("/revoke", json={"did": "did:key:z"}).status_code == 401
    ok = client.post(
        "/revoke", json={"did": "did:key:z"}, headers={"Authorization": "Bearer s3cret"}
    )
    assert ok.status_code == 200
    assert validator_server.VALIDATOR_REVOKE_TOKEN_ENV not in os.environ


def test_agents_from_the_environment(keystore, monkeypatch):
    monkeypatch.setenv(
        validator_server.VALIDATOR_AGENTS_ENV, "did:web:a.example, did:web:b.example"
    )
    assert parse().agents == ["did:web:a.example", "did:web:b.example"]


# ---------------------------------------------------------------------------
# Request bodies
# ---------------------------------------------------------------------------


def test_a_body_over_the_limit_gets_413(keystore):
    app, _ = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    client = TestClient(app)
    too_big = b"x" * (validator_server.MAX_HEARTBEAT_BYTES + 1)
    r = client.post("/heartbeat", content=too_big, headers={"content-type": "application/json"})
    assert r.status_code == 413
    # Sent in chunks, with no Content-Length, it is cut off the same way.
    half = validator_server.MAX_HEARTBEAT_BYTES // 2 + 1
    r = client.post(
        "/heartbeat",
        content=iter([b"x" * half, b"x" * half]),
        headers={"content-type": "application/json"},
    )
    assert r.status_code == 413


def test_the_largest_accepted_heartbeat_fits_the_body_limit(keystore):
    app, _ = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    client = TestClient(app)
    agent = did_key_agent()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    for i in range(validator_server.MAX_ACTION_LEAF_HASHES):
        session.record_action(b"action %d" % i)
    request = session.build_request().to_dict()
    body = client.post("/heartbeat", json=request).json()
    assert body["ok"] is True, body
    # One leaf hash more is refused with 400, not 413.
    request["actionLeafHashes"].append(request["actionLeafHashes"][0])
    r = client.post("/heartbeat", json=request)
    assert r.status_code == 400 and r.json()["reasons"] == ["too_many_action_leaf_hashes"]


@pytest.mark.parametrize(
    "body",
    [
        {"subject_did": ["did:key:z"], "session_id": "s"},
        {"subject_did": {"a": 1}, "session_id": "s"},
        {"subject_did": "did:key:z", "session_id": 7},
        {"subject_did": "did:key:z", "session_id": ["s"]},
        {"subject_did": "", "session_id": "s"},
    ],
)
def test_subject_and_session_must_be_strings(keystore, body):
    app, _ = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    assert TestClient(app).post("/heartbeat", json=body).status_code == 400


def test_nan_in_a_heartbeat_is_not_json(keystore):
    app, _ = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    r = TestClient(app).post(
        "/heartbeat",
        content=b'{"subject_did":"did:key:z","session_id":NaN}',
        headers={"content-type": "application/json"},
    )
    assert r.status_code == 400 and r.json()["reasons"] == ["body_not_json"]


# ---------------------------------------------------------------------------
# did:web agent keys
# ---------------------------------------------------------------------------


def test_a_failed_key_refresh_keeps_the_last_good_key(keystore, monkeypatch, caplog):
    agent, document = did_web_agent()
    calls = []

    def fetch(did):
        calls.append(did)
        if len(calls) == 2:
            raise OSError("temporary DNS failure")
        return document

    monkeypatch.setattr(validator_server, "_fetch_did_document", fetch)
    # Refresh on every heartbeat, so the failed fetch comes between two of them.
    monkeypatch.setattr(validator_server, "_KEY_REFRESH_SECONDS", 0.0)
    monkeypatch.setattr(validator_server, "_KEY_RETRY_SECONDS", 0.0)
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", agent.did)
    )
    client = TestClient(app)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    for _ in range(4):
        body = client.post("/heartbeat", json=session.build_request().to_dict()).json()
        assert body["ok"] is True, body
        assert app.state.agent_keys.wait_idle(5)
    assert len(calls) >= 3
    assert "keeping its last good key" in caplog.text


def test_without_a_good_key_a_failed_fetch_is_retried_after_a_short_wait(keystore, monkeypatch):
    agent, document = did_web_agent()
    calls = []

    def fetch(did):
        calls.append(did)
        if len(calls) == 1:
            raise OSError("no route to host")
        return document

    monkeypatch.setattr(validator_server, "_fetch_did_document", fetch)
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", agent.did)
    )
    now = [1000.0]
    app.state.agent_keys._clock = lambda: now[0]
    client = TestClient(app)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    body = client.post("/heartbeat", json=session.build_request().to_dict()).json()
    assert body["reasons"] == ["signature_key_unresolved"]
    body = client.post("/heartbeat", json=session.build_request().to_dict()).json()
    assert body["reasons"] == ["signature_key_unresolved"]
    assert len(calls) == 1  # not fetched again straight away
    now[0] += validator_server._KEY_RETRY_SECONDS
    body = client.post("/heartbeat", json=session.build_request().to_dict()).json()
    assert body["ok"] is True, body
    assert len(calls) == 2


def test_a_key_taken_out_of_the_did_document_stops_working(keystore, monkeypatch):
    agent, document = did_web_agent()
    calls = []

    def fetch(did):
        calls.append(did)
        return document if len(calls) == 1 else document_for(did)

    monkeypatch.setattr(validator_server, "_fetch_did_document", fetch)
    monkeypatch.setattr(validator_server, "_KEY_REFRESH_SECONDS", 0.0)
    monkeypatch.setattr(validator_server, "_KEY_RETRY_SECONDS", 0.0)
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", agent.did)
    )
    client = TestClient(app)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert client.post("/heartbeat", json=session.build_request().to_dict()).json()["ok"]
    assert client.post("/heartbeat", json=session.build_request().to_dict()).json()["ok"]
    assert app.state.agent_keys.wait_idle(5)
    body = client.post("/heartbeat", json=session.build_request().to_dict()).json()
    assert body["reasons"] == ["signature_key_unresolved"]


def test_warm_fetches_the_listed_agents_at_startup(keystore, monkeypatch):
    agent, document = did_web_agent()
    calls = []

    def fetch(did):
        calls.append(did)
        return document

    monkeypatch.setattr(validator_server, "_fetch_did_document", fetch)
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", agent.did, "--agent", did_key_agent().did)
    )
    app.state.agent_keys.warm()
    assert app.state.agent_keys.wait_idle(5)
    assert calls == [agent.did]  # did:key agents need no fetch
    body = TestClient(app).post("/heartbeat", json=beat(agent)).json()
    assert body["ok"] is True and calls == [agent.did]


@contextlib.contextmanager
def serving(app):
    """Run the app on a real local port; yields its base URL."""
    uvicorn = pytest.importorskip("uvicorn")
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.05)
        yield f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    finally:
        server.should_exit = True
        thread.join(10)


def forged_for(did, signer):
    """A heartbeat naming `did`, signed by some other key."""
    request = HeartbeatSession(subject_did=signer.did, signer=signer).build_request().to_dict()
    request["subject_did"] = did
    request["proof"]["verificationMethod"] = did + "#key-1"
    return request


def test_a_slow_key_fetch_holds_up_neither_healthz_nor_other_agents(keystore, monkeypatch):
    import httpx

    agent, document = did_web_agent()
    listed = did_key_agent()
    release = threading.Event()

    def slow_fetch(did):
        release.wait(20)
        return document

    monkeypatch.setattr(validator_server, "_fetch_did_document", slow_fetch)
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", agent.did, "--agent", listed.did)
    )
    try:
        with serving(app) as url:
            # Heartbeats naming the slow agent, signed by anyone, all at once.
            forged = forged_for(agent.did, did_key_agent())
            answers = []

            def send_forged():
                started = time.monotonic()
                httpx.post(url + "/heartbeat", json=forged, timeout=30)
                answers.append(time.monotonic() - started)

            senders = [threading.Thread(target=send_forged) for _ in range(60)]
            for sender in senders:
                sender.start()
            time.sleep(0.2)
            started = time.monotonic()
            assert httpx.get(url + "/healthz", timeout=5).status_code == 200
            assert time.monotonic() - started < 1.0
            started = time.monotonic()
            body = httpx.post(url + "/heartbeat", json=beat(listed), timeout=30).json()
            assert body["ok"] is True and time.monotonic() - started < 2.0
            for sender in senders:
                sender.join(30)
            # None of them waited much longer than the short key wait.
            assert len(answers) == 60 and max(answers) < 5.0
            # The agent itself is accepted once its key arrives.
            release.set()
            assert app.state.agent_keys.wait_idle(5)
            assert httpx.post(url + "/heartbeat", json=beat(agent), timeout=30).json()["ok"]
    finally:
        release.set()


def test_only_one_heartbeat_per_agent_waits_for_its_key(keystore):
    agent, document = did_web_agent()
    release = threading.Event()
    fetches = []

    def slow_fetch(did):
        fetches.append(did)
        release.wait(20)
        return document

    keys = validator_server._AgentKeys([agent.did], fetch=slow_fetch)
    waited = []

    def look_up():
        started = time.monotonic()
        assert keys(agent.did) is None
        waited.append(time.monotonic() - started)

    threads = [threading.Thread(target=look_up) for _ in range(10)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    try:
        assert len(fetches) == 1  # one fetch, started in the background
        assert max(waited) < validator_server._KEY_WAIT_SECONDS + 0.4
        assert sum(1 for w in waited if w >= validator_server._KEY_WAIT_SECONDS * 0.8) == 1
    finally:
        release.set()
    assert keys.wait_idle(5)
    assert keys(agent.did) == agent.get_public_key_multikey()


# ---------------------------------------------------------------------------
# The bounded DID document fetch
# ---------------------------------------------------------------------------


def _drip_server(head, body, delay, drip_head=True):
    """A local HTTP server that sends its answer one byte at a time."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def serve():
        conn, _ = listener.accept()
        try:
            conn.recv(4096)
            if not drip_head:
                conn.sendall(head)
            rest = (head if drip_head else b"") + body
            if not delay:
                conn.sendall(rest)
            for byte in rest if delay else b"":
                conn.sendall(bytes([byte]))
                time.sleep(delay)
        except OSError:
            pass
        finally:
            conn.close()
            listener.close()

    threading.Thread(target=serve, daemon=True).start()
    port = listener.getsockname()[1]
    return lambda url, timeout: (
        http.client.HTTPConnection("127.0.0.1", port, timeout=timeout),
        "/",
    )


def _head(length=None):
    head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
    if length is not None:
        head += b"Content-Length: %d\r\n" % length
    return head + b"Connection: close\r\n\r\n"


@pytest.mark.parametrize("drip_head", [True, False])
def test_a_dripping_server_cannot_hold_a_key_fetch(drip_head):
    body = b'{"id":"did:web:x"}' + b" " * 400
    connect = _drip_server(_head(len(body)), body, 0.02, drip_head=drip_head)
    started = time.monotonic()
    with pytest.raises(validator_server._KeyFetchError, match="longer than"):
        validator_server._bounded_get(
            "http://x.example/", deadline=1.0, max_bytes=4096, connect=connect
        )
    assert time.monotonic() - started < 2.0


@pytest.mark.parametrize("declare_length", [True, False])
def test_a_key_fetch_refuses_a_large_document(declare_length):
    body = b" " * 100_000
    connect = _drip_server(_head(len(body) if declare_length else None), body, 0, drip_head=False)
    with pytest.raises(validator_server._KeyFetchError, match="larger than"):
        validator_server._bounded_get(
            "http://x.example/", deadline=5.0, max_bytes=64 * 1024, connect=connect
        )


def test_a_key_fetch_returns_a_small_document():
    body = b'{"id":"did:web:x"}'
    connect = _drip_server(_head(len(body)), body, 0, drip_head=False)
    raw = validator_server._bounded_get(
        "http://x.example/", deadline=5.0, max_bytes=4096, connect=connect
    )
    assert raw == body


@pytest.mark.parametrize("did", ["did:web:localhost", "did:web:127.0.0.1%3A8443"])
def test_a_did_document_on_a_private_address_is_never_fetched(did):
    with pytest.raises(validator_server._KeyFetchError):
        validator_server._fetch_did_document(did)


def test_a_tls_handshake_that_never_finishes_cannot_hold_a_key_fetch():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    held = []
    threading.Thread(target=lambda: held.append(listener.accept()), daemon=True).start()
    port = listener.getsockname()[1]

    def connect(url, timeout):
        conn = validator_server._WatchedHTTPSConnection("localhost", port, "127.0.0.1", timeout)
        return conn, "/"

    started = time.monotonic()
    try:
        with pytest.raises(validator_server._KeyFetchError, match="longer than"):
            validator_server._bounded_get(
                "https://localhost/", deadline=1.0, max_bytes=4096, connect=connect
            )
        assert time.monotonic() - started < 2.0
    finally:
        for conn, _ in held:
            conn.close()
        listener.close()


def _scripted_server(answer, then=b"", delay=0.0, repeat_then=1):
    """A local server that sends `answer` at once, then `then` (one byte at a
    time every `delay` seconds when a delay is given, else `repeat_then` times
    as fast as it can)."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    sent = [0]

    def serve():
        conn, _ = listener.accept()
        try:
            conn.recv(4096)
            conn.sendall(answer)
            if delay:
                for byte in then:
                    conn.sendall(bytes([byte]))
                    time.sleep(delay)
            else:
                for _ in range(repeat_then):
                    conn.sendall(then)
                    sent[0] += len(then)
        except OSError:
            pass
        finally:
            conn.close()
            listener.close()

    threading.Thread(target=serve, daemon=True).start()
    port = listener.getsockname()[1]
    connect = lambda url, timeout: (  # noqa: E731
        http.client.HTTPConnection("127.0.0.1", port, timeout=timeout),
        "/",
    )
    return connect, sent


def _get(connect, deadline=1.0, max_bytes=4096):
    return validator_server._bounded_get(
        "http://x.example/", deadline=deadline, max_bytes=max_bytes, connect=connect
    )


@pytest.mark.parametrize("close", [True, False])
def test_a_dripped_chunk_size_cannot_hold_a_key_fetch(close):
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
    head += b"Connection: close\r\n\r\n" if close else b"\r\n"
    connect, _ = _scripted_server(head, b"0" * 40, delay=0.2)
    started = time.monotonic()
    with pytest.raises(validator_server._KeyFetchError, match="longer than"):
        _get(connect)
    assert time.monotonic() - started < 2.0


def test_a_dripped_answer_without_a_length_cannot_hold_a_key_fetch():
    connect, _ = _scripted_server(b"HTTP/1.0 200 OK\r\n\r\n", b'{"id":"x"}' + b" " * 40, 0.2)
    started = time.monotonic()
    with pytest.raises(validator_server._KeyFetchError, match="longer than"):
        _get(connect)
    assert time.monotonic() - started < 2.0


def test_endless_trailers_count_toward_the_byte_cap():
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n"
    line = b"x-pad: " + b"a" * 1000 + b"\r\n"
    connect, sent = _scripted_server(head, line * 64, repeat_then=200)
    started = time.monotonic()
    with pytest.raises(validator_server._KeyFetchError, match="too long|larger than"):
        _get(connect, deadline=5.0)
    assert time.monotonic() - started < 2.0


def test_many_tiny_chunks_count_toward_the_byte_cap():
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    connect, _ = _scripted_server(head, b"1\r\n \r\n" * 20000 + b"0\r\n\r\n")
    with pytest.raises(validator_server._KeyFetchError, match="larger than"):
        _get(connect, deadline=5.0, max_bytes=8192)


def test_a_chunked_answer_with_trailers_is_read():
    answer = (
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        b'4;ext=1\r\n{"id\r\n6\r\n":"x"}\r\n0\r\nx-trailer: yes\r\n\r\n'
    )
    connect, _ = _scripted_server(answer)
    assert _get(connect) == b'{"id":"x"}'


@pytest.mark.parametrize(
    "answer, message",
    [
        (b"HTTP/1.1 302 Found\r\nLocation: https://x/\r\nContent-Length: 0\r\n\r\n", "HTTP 302"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}", "repeats"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", "not supported"),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n",
            "not supported",
        ),
        (b"HTTP/1.1 200 OK\r\nContent-Length: \xb2\r\n\r\n{}", "Content-Length"),
        (b"HTTP/1.1 200 OK\r\n folded: x\r\n\r\n", "malformed header"),
        (b"SSH-2.0-OpenSSH\r\n\r\n", "not HTTP"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{}", "ended early"),
    ],
)
def test_answers_that_are_not_plain_documents_are_refused(answer, message):
    connect, _ = _scripted_server(answer)
    with pytest.raises(validator_server._KeyFetchError, match=message):
        _get(connect)


def test_a_slow_dns_lookup_counts_toward_the_deadline(monkeypatch):
    from vouch import ssrf

    def slow_lookup(host, port):
        time.sleep(3)
        return ["93.184.215.14"]

    monkeypatch.setattr(ssrf, "_resolved_ips", slow_lookup)
    monkeypatch.setattr(validator_server, "_KEY_FETCH_DEADLINE", 0.5)
    started = time.monotonic()
    with pytest.raises(validator_server._KeyFetchError, match="longer than"):
        validator_server._fetch_did_document("did:web:slow.example")
    assert time.monotonic() - started < 1.5


def test_the_checked_address_is_the_one_connected_to(monkeypatch):
    """DNS rebinding: one lookup, every address checked, and that one pinned."""
    from vouch import ssrf

    answers = iter([["93.184.215.14"], ["127.0.0.1"]])
    lookups = []

    def lookup(host, port):
        lookups.append(host)
        return next(answers)

    monkeypatch.setattr(ssrf, "_resolved_ips", lookup)
    conn, path = validator_server._open_did_web("https://agent.example/.well-known/did.json", 5)
    assert lookups == ["agent.example"]
    assert conn._pinned_ip == "93.184.215.14" and conn.host == "agent.example"
    assert path == "/.well-known/did.json"
    # The grader's fetch shares the same single lookup.
    lookups.clear()
    answers = iter([["93.184.215.14"], ["127.0.0.1"]])
    assert ssrf._public_ips("https://agent.example/x") == ["93.184.215.14"]
    assert lookups == ["agent.example"]


@pytest.fixture
def local_tls(tmp_path, monkeypatch):
    """A local CA, trusted in place of the system store, and a server
    certificate for agent.test. Returns a function that starts a server."""
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca = (
        x509.CertificateBuilder()
        .subject_name(name("test ca"))
        .issuer_name(name("test ca"))
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
        .sign(ca_key, hashes.SHA256())
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name("agent.test"))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(2)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("agent.test")]), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False
        )
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .sign(ca_key, hashes.SHA256())
    )
    (tmp_path / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    original = ssl.create_default_context

    def trusting(*args, **kwargs):
        context = original(*args, **kwargs)
        context.load_verify_locations(str(tmp_path / "ca.pem"))
        return context

    monkeypatch.setattr(ssl, "create_default_context", trusting)

    def start(mode, host="agent.test"):
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(str(tmp_path / "cert.pem"), str(tmp_path / "key.pem"))
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)

        def serve():
            raw, _ = listener.accept()
            try:
                if mode == "handshake-drip":
                    # A well-formed record header, then its 16 KiB body a byte at a time.
                    raw.recv(4096)
                    raw.sendall(b"\x16\x03\x03\x40\x00")
                    for _ in range(20):
                        raw.sendall(b"\x02")
                        time.sleep(0.2)
                    return
                conn = server_context.wrap_socket(raw, server_side=True)
                conn.recv(4096)
                if mode == "ok":
                    body = b'{"id":"did:web:agent.test"}'
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
                    )
                elif mode == "chunked-close-drip":
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    )
                    for _ in range(20):
                        conn.sendall(b"0")
                        time.sleep(0.2)
                conn.close()
            except OSError:
                pass
            finally:
                raw.close()
                listener.close()

        threading.Thread(target=serve, daemon=True).start()
        port = listener.getsockname()[1]
        return lambda url, timeout: (
            validator_server._WatchedHTTPSConnection(host, port, "127.0.0.1", timeout),
            "/.well-known/did.json",
        )

    return start


def test_tls_fetch_checks_the_host_name(local_tls):
    assert _get(local_tls("ok")) == b'{"id":"did:web:agent.test"}'
    with pytest.raises(validator_server._KeyFetchError, match="CERTIFICATE_VERIFY_FAILED"):
        _get(local_tls("ok", host="other.test"))


@pytest.mark.parametrize("mode", ["handshake-drip", "chunked-close-drip"])
def test_a_slow_tls_server_cannot_hold_a_key_fetch(local_tls, mode):
    connect = local_tls(mode)
    started = time.monotonic()
    with pytest.raises(validator_server._KeyFetchError, match="longer than"):
        _get(connect)
    assert time.monotonic() - started < 2.0


# ---------------------------------------------------------------------------
# Round 2: replay, rotation, vouchers, host names
# ---------------------------------------------------------------------------


def test_a_captured_heartbeat_cannot_be_replayed_after_the_agent_stops(keystore):
    agent = did_key_agent()
    app, _ = validator_server.build_validator(
        parse(
            "--dev",
            "--did",
            VALIDATOR_DID,
            "--agent",
            agent.did,
            "--interval",
            "10s",
            "--voucher-validity",
            "20s",
        )
    )
    validator = app.state.coordinator
    clock = with_clock(app)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    captured = None
    for _ in range(3):
        captured = session.build_request(now=clock.now).to_dict()
        assert validator.validate(captured).ok
        clock.advance(10)
    # Still inside the 120 s issued_at window, long after 10 quiet intervals.
    clock.advance(91)
    result = validator.validate(captured)
    assert result.ok is False and result.reasons[0].startswith("stale_interval_index")


def test_sessions_are_kept_at_least_as_long_as_their_voucher(keystore):
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--voucher-validity", "1h")
    )
    clock = with_clock(app)
    client = TestClient(app)
    agent = did_key_agent()
    assert send(client, HeartbeatSession(subject_did=agent.did, signer=agent), clock)["ok"]
    clock.advance(59 * 60)
    assert len(app.state.coordinator.known_sessions()) == 1
    clock.advance(60)
    assert app.state.coordinator.known_sessions() == []


def test_a_forgotten_session_takes_its_voucher_with_it(keystore):
    app, _ = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    clock = with_clock(app)
    client = TestClient(app)
    for _ in range(3):
        agent = did_key_agent()
        assert send(client, HeartbeatSession(subject_did=agent.did, signer=agent), clock)["ok"]
    assert len(app.state.voucher_store) == 3
    clock.advance(10 * 60)
    assert app.state.coordinator.known_sessions() == []
    assert len(app.state.voucher_store) == 0


def test_an_open_validator_holds_at_most_twenty_thousand_sessions(keystore):
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--accept-any-did-key")
    )
    assert app.state.coordinator.store._max_total == 20_000


def _rotating_agent():
    did = "did:web:agent.example.com"
    old, new = (Signer(private_key=generate_identity().private_key_jwk, did=did) for _ in "ab")
    current = [old]
    fetches = []

    def fetch(_did):
        fetches.append(_did)
        return document_for(did, current[0].get_public_key_multikey())

    return did, old, new, current, fetches, fetch


def test_a_rotated_did_web_key_is_picked_up_at_once(keystore, monkeypatch):
    did, old, new, current, fetches, fetch = _rotating_agent()
    monkeypatch.setattr(validator_server, "_fetch_did_document", fetch)
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", did)
    )
    validator = app.state.coordinator
    clock = with_clock(app)
    keys = app.state.agent_keys
    mono = [1000.0]
    keys._clock = lambda: mono[0]
    keys.warm()
    assert keys.wait_idle(5)
    session = HeartbeatSession(subject_did=did, signer=old)
    for minute in range(5):
        if minute == 2:
            current[0] = new  # the new key is published, and used from now on
            session.signer = new
        result = validator.validate(session.build_request(now=clock.now).to_dict())
        assert result.ok, (minute, result.reasons)
        assert keys.wait_idle(5)
        clock.advance(60)
        mono[0] += 60
    assert len(fetches) == 2  # at startup, and once for the rotation


def test_forged_heartbeats_refetch_a_key_at_most_once_per_retry_window(keystore, monkeypatch):
    did, old, new, current, fetches, fetch = _rotating_agent()
    monkeypatch.setattr(validator_server, "_fetch_did_document", fetch)
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", did)
    )
    keys = app.state.agent_keys
    mono = [1000.0]
    keys._clock = lambda: mono[0]
    keys.warm()
    assert keys.wait_idle(5)
    client = TestClient(app)
    mono[0] += validator_server._KEY_RETRY_SECONDS
    for _ in range(5):
        body = client.post("/heartbeat", json=forged_for(did, did_key_agent())).json()
        assert body["reasons"] == ["signature_invalid"]
        assert keys.wait_idle(5)
    assert len(fetches) == 2  # at startup, and one renewal for all five


@pytest.mark.parametrize(
    "agent, message",
    [
        ("did:web:fa%C3%9F.de", "punycode"),
        ("did:web:faß.de", "punycode"),
        ("did:web:аpple.com", "punycode"),
        ("did:web:", "not a host name"),
        ("did:web:-bad.example", "not a host name"),
        ("did:web:bad_host.example", "not a host name"),
        ("did:web:a.example:path with space", "printable ASCII"),
        ("did:key:z6Mké", "printable ASCII"),
    ],
)
def test_agents_that_cannot_be_looked_up_safely_are_refused(keystore, agent, message):
    with pytest.raises(validator_server.ValidatorSetupError, match=message):
        validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID, "--agent", agent))


@pytest.mark.parametrize(
    "agent",
    ["did:web:xn--fa-hia.de", "did:web:example.com%3A8443", "did:web:example.com:user:alice"],
)
def test_plain_ascii_did_web_agents_are_accepted(keystore, agent):
    validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID, "--agent", agent))
