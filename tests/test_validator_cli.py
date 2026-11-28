"""`vouch validator`: one heartbeat validator run as a service."""

import argparse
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


def test_a_slow_key_fetch_does_not_hold_up_healthz(keystore, monkeypatch):
    uvicorn = pytest.importorskip("uvicorn")
    import httpx

    agent, document = did_web_agent()
    release = threading.Event()

    def slow_fetch(did):
        release.wait(10)
        return document

    monkeypatch.setattr(validator_server, "_fetch_did_document", slow_fetch)
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", agent.did)
    )
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        port = server.servers[0].sockets[0].getsockname()[1]
        url = f"http://127.0.0.1:{port}"
        answer = {}

        def heartbeat():
            answer["body"] = httpx.post(url + "/heartbeat", json=beat(agent), timeout=30).json()

        sender = threading.Thread(target=heartbeat)
        sender.start()
        time.sleep(0.3)  # the heartbeat is now waiting for the key
        started = time.monotonic()
        assert httpx.get(url + "/healthz", timeout=5).status_code == 200
        assert time.monotonic() - started < 1.0
        assert "body" not in answer
        release.set()
        sender.join(10)
        assert answer["body"]["ok"] is True, answer
    finally:
        release.set()
        server.should_exit = True
        thread.join(10)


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
