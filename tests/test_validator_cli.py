"""`vouch validator`: one heartbeat validator run as a service."""

import argparse
import contextlib
import http.client
import json
import os
import socket
import threading
import time
import types
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
from fastapi.testclient import TestClient as _TestClient  # noqa: E402


def TestClient(app, **kwargs):  # noqa: N802 - stands in for the class
    """A test client that sends a Host header of this machine: a validator
    listening on a loopback address answers only those."""
    kwargs.setdefault("base_url", "http://127.0.0.1:8088")
    return _TestClient(app, **kwargs)


from vouch import Signer, generate_identity  # noqa: E402
from vouch.heartbeat.session import HeartbeatSession
from vouch.keys import KeyManager  # noqa: E402
from vouch.heartbeat.voucher import verify_session_voucher
from vouch.servers.validator import server as validator_server
from vouch.did.web import DIDDocument  # noqa: E402
from vouch.net import ssrf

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
        validator_server.VALIDATOR_REVOKE_TOKEN_ENV,
        validator_server.VALIDATOR_HOST_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    return keys


def parse(*argv):
    from _validator_args import parse_validator_args

    return parse_validator_args(validator_server.add_arguments, list(argv))


def did_key_agent():
    """An agent whose DID is a did:key of its own key."""
    identity = generate_identity()
    multikey = Signer(
        private_key=identity.private_key_jwk, did=identity.did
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
    with pytest.raises(validator_server.ValidatorSetupError, match="acceptAnyDidKey"):
        validator_server.build_validator(parse("--host", "0.0.0.0", "--create-identity"))
    # Refused before any key is made.
    assert list(keystore.iterdir()) == []


def test_accept_any_did_key_opens_it_on_purpose(keystore):
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--host", "0.0.0.0", "--accept-any-did-key")
    )
    body = TestClient(app).post("/heartbeat", json=beat(did_key_agent())).json()
    assert body["ok"] is True, body


def test_the_environment_never_opens_the_validator(keystore, monkeypatch):
    # Release 4.0: what the validator accepts lives only in the policy.
    monkeypatch.setenv("VOUCH_VALIDATOR_ACCEPT_ANY_DID_KEY", "1")
    monkeypatch.setenv("VOUCH_VALIDATOR_AGENTS", "did:web:a.example")
    with pytest.raises(validator_server.ValidatorSetupError, match="acceptAnyDidKey"):
        validator_server.build_validator(
            parse("--dev", "--did", VALIDATOR_DID, "--host", "0.0.0.0")
        )


def test_the_validator_needs_its_policy_section(keystore, tmp_path):
    path = tmp_path / "vouch-policy.json"
    path.write_text('{"version": 1}')
    path.chmod(0o600)
    with pytest.raises(
        validator_server.ValidatorSetupError, match="the validator needs heartbeat.validator"
    ):
        validator_server.build_validator(
            parse("--dev", "--did", VALIDATOR_DID, "--policy", str(path))
        )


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


def test_a_lapsed_session_is_kept_past_ten_intervals_until_a_reset(keystore):
    agent = did_key_agent()
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", agent.did)
    )
    clock = with_clock(app)
    client = TestClient(app)
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    assert send(client, session, clock)["ok"]
    clock.advance(4 * 60)
    body = send(client, session, clock)
    assert body["ok"] is False and body["reasons"][0].startswith("missed_heartbeats")
    clock.advance(60)
    assert send(client, session, clock)["reasons"] == ["session_lapsed"]
    # Time never clears a listed agent's lapse: only the operator's reset does.
    clock.advance(9 * 60)
    assert len(app.state.coordinator.known_sessions()) == 1
    clock.advance(24 * 3600)
    assert send(client, session, clock)["reasons"] == ["session_lapsed"]
    assert app.state.coordinator.reset_session(agent.did, session.session_id) is True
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


def test_an_epoch_the_agent_reports_is_never_recorded(keystore):
    app, _ = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    clock = with_clock(app)
    client = TestClient(app)
    agent = did_key_agent()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    request = session.build_request(now=clock.now)
    request.authority_epoch = 4
    answer = client.post("/heartbeat", json=request.to_dict(resign=agent)).json()
    assert answer["ok"]
    assert "authorityEpoch" not in answer["session_voucher"]["credentialSubject"]
    assert app.state.coordinator.highest_authority_epoch(agent.did) is None


# ---------------------------------------------------------------------------
# Voucher lifetime
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("validity", ["721h", "999999999s", "31d"])
def test_a_voucher_validity_over_thirty_days_is_refused(keystore, validity):
    with pytest.raises(validator_server.ValidatorSetupError, match="must be between 1s and 30d"):
        validator_server.build_validator(
            parse("--dev", "--did", VALIDATOR_DID, "--voucher-validity", validity)
        )


def test_a_thirty_day_voucher_is_issued(keystore):
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--voucher-validity", "720h")
    )
    assert TestClient(app).post("/heartbeat", json=beat(did_key_agent())).json()["ok"] is True


@pytest.mark.parametrize("token", ["t\u00f6ken-\u00e9", " padded "])
def test_a_revoke_token_that_could_never_match_stops_the_start(keystore, monkeypatch, token):
    monkeypatch.setenv(validator_server.VALIDATOR_REVOKE_TOKEN_ENV, token)
    with pytest.raises(validator_server.ValidatorSetupError, match="printable ASCII"):
        validator_server.build_validator(parse("--create-identity"))
    assert list(keystore.glob("*.json")) == []  # refused before any key is made


def test_a_did_web_key_that_is_json_text_is_no_key(keystore, monkeypatch):
    agent, _ = did_web_agent()
    for text in ("[1]", "5", "null", '"z6Mk"'):
        document = DIDDocument.from_json(
            {
                "id": agent.did,
                "verificationMethod": [
                    {
                        "id": agent.did + "#key-1",
                        "type": "Multikey",
                        "controller": agent.did,
                        "publicKeyMultibase": text,
                    }
                ],
            }
        )
        monkeypatch.setattr(validator_server, "_fetch_did_document", lambda did, doc=document: doc)
        app, _ = validator_server.build_validator(
            parse("--dev", "--did", VALIDATOR_DID, "--agent", agent.did)
        )
        r = TestClient(app, raise_server_exceptions=False).post("/heartbeat", json=beat(agent))
        assert r.status_code == 422, (text, r.text)
        assert r.json()["reasons"] == ["signature_key_unresolved"], text


def test_voucher_validity_shorter_than_the_interval_is_refused(keystore):
    with pytest.raises(
        validator_server.ValidatorSetupError, match="a voucher must last at least one interval"
    ):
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


def _not_regular_files(keystore, tmp_path, link=True):
    """A directory, a FIFO and a symlink, each named *.json, in the keystore.
    The symlink points at a real identity file outside the keystore."""
    (keystore / "x.json").mkdir()
    made = ["x.json"]
    if hasattr(os, "mkfifo"):
        os.mkfifo(str(keystore / "y.json"))
        made.append("y.json")
    if not link:
        return made
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    # The fixture keeps every KeyManager in the keystore: save there, then move out.
    KeyManager().create_identity(generate_identity("linked.example.com"))
    saved = next(p for p in keystore.glob("*.json") if p.is_file() and not p.is_symlink())
    target = elsewhere / saved.name
    os.replace(str(saved), str(target))
    try:
        os.symlink(str(target), str(keystore / "z.json"))
        made.append("z.json")
    except (OSError, NotImplementedError):  # no symlinks for this user (Windows)
        pass
    return sorted(made)


def test_entries_that_are_not_regular_files_are_passed_over(keystore, tmp_path):
    made = _not_regular_files(keystore, tmp_path, link=False)
    # They neither make the keystore count as not empty, nor count as damage.
    app, did = validator_server.build_validator(parse("--create-identity"))
    assert did.startswith("did:key:") and app.state.created_identity == did
    assert sorted(p.name for p in keystore.glob("*.json") if not p.is_file() or p.is_symlink()) == (
        made
    )
    # A restart picks the one real identity and still passes them over.
    assert validator_server.build_validator(parse("--create-identity"))[1] == did


def test_entries_that_are_not_regular_files_sit_beside_a_good_identity(keystore, tmp_path):
    _not_regular_files(keystore, tmp_path)
    validator = generate_identity("validator.example.com")
    KeyManager().create_identity(validator)
    assert validator_server.build_validator(parse())[1] == validator.did


def test_entries_that_are_not_regular_files_are_not_a_key(keystore, tmp_path):
    _not_regular_files(keystore, tmp_path, link=False)
    with pytest.raises(validator_server.ValidatorSetupError, match="no signing key"):
        validator_server.build_validator(parse())


def test_a_link_to_an_identity_is_named_and_no_second_identity_is_made(keystore, tmp_path):
    made = _not_regular_files(keystore, tmp_path)
    if "z.json" not in made:
        pytest.skip("this user cannot make links")
    for flags in ((), ("--create-identity",)):
        with pytest.raises(validator_server.ValidatorSetupError, match="z.json is a link"):
            validator_server.build_validator(parse(*flags))
    assert sorted(p.name for p in keystore.glob("*.json")) == made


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


def _seed_key(seed_hex):
    """VOUCH_KEY for a hex Ed25519 seed: its private Multikey."""
    from vouch.crypto.multikey import ED25519_PRIV_PREFIX, _b58encode

    return "z" + _b58encode(ED25519_PRIV_PREFIX + bytes.fromhex(seed_hex))


def test_create_identity_writes_nothing_when_the_key_comes_from_the_environment(
    keystore, monkeypatch
):
    monkeypatch.setenv("VOUCH_KEY", _seed_key("11" * 32))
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
        (["--dev", "--did", VALIDATOR_DID, "--interval", "soon"], "must be a duration"),
        (
            ["--dev", "--did", VALIDATOR_DID, "--voucher-validity", "0"],
            "must be between 1s and 30d",
        ),
        (["--dev", "--did", VALIDATOR_DID, "--max-missed", "-1"], "must be between 0 and 1000"),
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


def test_agents_come_from_the_policy(keystore):
    app, _ = validator_server.build_validator(
        parse(
            "--dev",
            "--did",
            VALIDATOR_DID,
            "--agent",
            "did:web:a.example",
            "--agent",
            "did:web:b.example",
        )
    )
    assert app.state.coordinator.accepted == ("did:web:a.example", "did:web:b.example")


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
    # A session's first heartbeat is a small one. The largest comes after it.
    first = client.post("/heartbeat", json=session.build_request().to_dict()).json()
    assert first["ok"] is True, first
    for i in range(validator_server.MAX_ACTION_LEAF_HASHES):
        session.record_action(b"action %d" % i)
    request = session.build_request().to_dict()
    assert len(request["actionLeafHashes"]) == validator_server.MAX_ACTION_LEAF_HASHES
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
            assert time.monotonic() - started < 5.0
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
# The bounded fetch (vouch.net.ssrf), shared by the validator, the grader and did:web
# ---------------------------------------------------------------------------


class _PlainPinned(ssrf._StrictAnswers, http.client.HTTPConnection):
    """Plain HTTP to the pinned address, read the same strict way. Only for
    tests against local servers: the real fetch is https."""

    def __init__(self, host, port, ip, timeout):
        super().__init__(ip, port, timeout=timeout)

    def connect(self):
        super().connect()
        self._watch(self.sock)


def _local_server(answer, then=b"", delay=0.0, repeat_then=1):
    """A local server that sends `answer` at once, then `then`: one byte every
    `delay` seconds when a delay is given, else `repeat_then` times as fast as
    it can. Returns its port and a counter of the bytes sent after `answer`."""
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
    return listener.getsockname()[1], sent


def _local(port):
    return lambda url, timeout: ["127.0.0.1"]


def _get(port, deadline=1.0, max_bytes=4096, redirects=0):
    return ssrf._fetch(
        f"http://local.test:{port}/",
        deadline=deadline,
        max_bytes=max_bytes,
        max_redirects=redirects,
        accept="application/json",
        lookup=_local(port),
        connection=_PlainPinned,
    )


def _head(length=None):
    head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
    if length is not None:
        head += b"Content-Length: %d\r\n" % length
    return head + b"Connection: close\r\n\r\n"


def test_a_dripping_server_cannot_hold_a_fetch():
    body = b'{"id":"did:web:x"}' + b" " * 400
    for answer, then in ((b"", _head(len(body)) + body), (_head(len(body)), body)):
        port, _ = _local_server(answer, then, delay=0.02)
        started = time.monotonic()
        with pytest.raises(ssrf.FetchError, match="longer than"):
            _get(port)
        assert time.monotonic() - started < 2.0


@pytest.mark.parametrize("declare_length", [True, False])
def test_a_fetch_refuses_a_large_document(declare_length):
    body = b" " * 100_000
    port, _ = _local_server(_head(len(body) if declare_length else None), body)
    with pytest.raises(ssrf.FetchError, match="larger than"):
        _get(port, deadline=5.0, max_bytes=64 * 1024)


def test_a_fetch_returns_a_small_document():
    body = b'{"id":"did:web:x"}'
    port, _ = _local_server(_head(len(body)) + body)
    assert _get(port) == body


@pytest.mark.parametrize("close", [True, False])
def test_a_dripped_chunk_size_cannot_hold_a_fetch(close):
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
    head += b"Connection: close\r\n\r\n" if close else b"\r\n"
    port, _ = _local_server(head, b"0" * 40, delay=0.2)
    started = time.monotonic()
    with pytest.raises(ssrf.FetchError, match="longer than"):
        _get(port)
    assert time.monotonic() - started < 2.0


def test_a_dripped_answer_without_a_length_cannot_hold_a_fetch():
    port, _ = _local_server(b"HTTP/1.0 200 OK\r\n\r\n", b'{"id":"x"}' + b" " * 40, delay=0.2)
    started = time.monotonic()
    with pytest.raises(ssrf.FetchError, match="longer than"):
        _get(port)
    assert time.monotonic() - started < 2.0


def test_endless_trailers_count_toward_the_byte_cap():
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n"
    line = b"x-pad: " + b"a" * 1000 + b"\r\n"
    port, _ = _local_server(head, line * 64, repeat_then=200)
    started = time.monotonic()
    with pytest.raises(ssrf.FetchError, match="too long|larger than"):
        _get(port, deadline=5.0)
    assert time.monotonic() - started < 2.0


def test_many_tiny_chunks_count_toward_the_byte_cap():
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    port, _ = _local_server(head, b"1\r\n \r\n" * 20000 + b"0\r\n\r\n")
    with pytest.raises(ssrf.FetchError, match="larger than"):
        _get(port, deadline=5.0, max_bytes=8192)


def test_a_chunked_answer_with_trailers_is_read():
    answer = (
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        b'4;ext=1\r\n{"id\r\n6\r\n":"x"}\r\n0\r\nx-trailer: yes\r\n\r\n'
    )
    port, _ = _local_server(answer)
    assert _get(port) == b'{"id":"x"}'


@pytest.mark.parametrize(
    "answer, message",
    [
        (b"HTTP/1.1 302 Found\r\nLocation: https://x/\r\nContent-Length: 0\r\n\r\n", "HTTP 302"),
        (b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", "HTTP 404"),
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
    port, _ = _local_server(answer)
    with pytest.raises(ssrf.FetchError, match=message):
        _get(port)


def test_redirects_are_checked_again_and_share_one_deadline():
    final_port, _ = _local_server(_head(2) + b"{}")
    redirect = b"HTTP/1.1 302 Found\r\nLocation: http://next.test:%d/doc\r\n\r\n" % final_port
    first_port, _ = _local_server(redirect)
    looked_up = []

    def lookup(url, timeout):
        looked_up.append(url)
        return ["127.0.0.1"]

    body = ssrf._fetch(
        f"http://first.test:{first_port}/",
        deadline=2.0,
        max_bytes=4096,
        max_redirects=1,
        accept="application/json",
        lookup=lookup,
        connection=_PlainPinned,
    )
    assert body == b"{}"
    assert looked_up == [f"http://first.test:{first_port}/", f"http://next.test:{final_port}/doc"]
    # A slow first hop leaves the second only what is left of the one deadline.
    slow_port, _ = _local_server(b"", b"HTTP/1.1 200 OK\r\n" + b"X: " * 40, delay=0.1)
    redirect = b"HTTP/1.1 302 Found\r\nLocation: http://slow.test:%d/\r\n\r\n" % slow_port
    first_port, _ = _local_server(b"", redirect, delay=0.01)
    started = time.monotonic()
    with pytest.raises(ssrf.FetchError, match="longer than"):
        ssrf._fetch(
            f"http://first.test:{first_port}/",
            deadline=1.0,
            max_bytes=4096,
            max_redirects=1,
            accept="application/json",
            lookup=lambda url, timeout: ["127.0.0.1"],
            connection=_PlainPinned,
        )
    assert time.monotonic() - started < 1.8


def test_each_checked_address_is_tried_in_turn():
    port, _ = _local_server(_head(2) + b"{}")
    # 127.0.0.2 is not listening: the connection is refused, and the next
    # checked address is tried.
    body = ssrf._fetch(
        f"http://two.test:{port}/",
        deadline=2.0,
        max_bytes=4096,
        max_redirects=0,
        accept="application/json",
        lookup=lambda url, timeout: ["127.0.0.2", "127.0.0.1"],
        connection=_PlainPinned,
    )
    assert body == b"{}"


def test_a_silent_first_address_leaves_time_for_the_next():
    port, _ = _local_server(_head(2) + b"{}")
    attempts = []

    class SilentFirst(_PlainPinned):
        def __init__(self, host, port, ip, timeout):
            super().__init__(host, port, "127.0.0.1", timeout)
            self.target, self.share = ip, timeout
            attempts.append((ip, round(timeout, 1)))

        def connect(self):
            if self.target == "192.0.2.1":  # stands in for an address that never answers
                time.sleep(self.share)
                raise socket.timeout("timed out")
            super().connect()

    started = time.monotonic()
    body = ssrf._fetch(
        f"http://two.test:{port}/",
        deadline=2.0,
        max_bytes=4096,
        max_redirects=0,
        accept="application/json",
        lookup=lambda url, timeout: ["192.0.2.1", "127.0.0.1"],
        connection=SilentFirst,
    )
    assert body == b"{}" and time.monotonic() - started < 1.5
    assert [ip for ip, _ in attempts] == ["192.0.2.1", "127.0.0.1"]
    assert attempts[0][1] == 1.0  # half the time, with two addresses to try


def test_the_validator_tries_the_next_address_too(monkeypatch):
    port, _ = _local_server(_head(2) + b"{}")
    monkeypatch.setattr(
        validator_server, "_lookup_within", lambda url, timeout: ["127.0.0.2", "127.0.0.1"]
    )
    body = validator_server._bounded_get(
        f"http://two.test:{port}/", deadline=2.0, max_bytes=4096, connection=_PlainPinned
    )
    assert body == b"{}"


def test_validator_fetch_errors_are_key_fetch_errors(monkeypatch):
    port, _ = _local_server(b"HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n")
    monkeypatch.setattr(validator_server, "_lookup_within", _local(port))
    with pytest.raises(validator_server._KeyFetchError, match="HTTP 500"):
        validator_server._bounded_get(
            f"http://x.test:{port}/", deadline=2.0, max_bytes=4096, connection=_PlainPinned
        )


@pytest.mark.parametrize("did", ["did:web:localhost", "did:web:127.0.0.1%3A8443"])
def test_a_did_document_on_a_private_address_is_never_fetched(did):
    with pytest.raises(validator_server._KeyFetchError):
        validator_server._fetch_did_document(did)


def test_a_slow_dns_lookup_counts_toward_the_deadline(monkeypatch):
    def slow_lookup(host, port):
        time.sleep(3)
        return ["93.184.215.14"]

    monkeypatch.setattr(ssrf, "_resolved_ips", slow_lookup)
    monkeypatch.setattr(validator_server, "_KEY_FETCH_DEADLINE", 0.5)
    started = time.monotonic()
    with pytest.raises(validator_server._KeyFetchError, match="longer than"):
        validator_server._fetch_did_document("did:web:slow.example")
    assert time.monotonic() - started < 1.5
    # The grader's fetch_json keeps its promise of three times the timeout.
    started = time.monotonic()
    with pytest.raises(ssrf.FetchError, match="longer than"):
        ssrf.fetch_json("https://slow.example/x.json", timeout=0.2)
    assert time.monotonic() - started < 1.2


@pytest.fixture
def rebinding_dns(monkeypatch):
    """The first DNS answer is public, any later one is 127.0.0.1. Connections
    record the address they were pinned to, then fail."""
    answers = iter([["93.184.215.14"]] + [["127.0.0.1"]] * 5)
    seen = types.SimpleNamespace(lookups=[], pinned=[])

    def lookup(host, port):
        seen.lookups.append(host)
        return next(answers)

    def connect(self):
        seen.pinned.append(self._pinned_ip)
        raise OSError("stop here")

    monkeypatch.setattr(ssrf, "_resolved_ips", lookup)
    monkeypatch.setattr(ssrf._PinnedHTTPSConnection, "connect", connect)
    return seen


def test_the_grader_connects_to_the_checked_address(rebinding_dns):
    with pytest.raises(ssrf.FetchError):
        ssrf.fetch_json("https://agent.attacker.example/x.json", max_redirects=0)
    assert rebinding_dns.lookups == ["agent.attacker.example"]
    assert rebinding_dns.pinned == ["93.184.215.14"]


def test_the_validator_connects_to_the_checked_address(rebinding_dns):
    with pytest.raises(validator_server._KeyFetchError):
        validator_server._fetch_did_document("did:web:agent.attacker.example")
    assert rebinding_dns.lookups == ["agent.attacker.example"]
    assert rebinding_dns.pinned == ["93.184.215.14"]


@pytest.mark.parametrize("asynchronous", [False, True])
def test_did_web_resolution_connects_to_the_checked_address(rebinding_dns, asynchronous):
    import asyncio

    import httpx

    from vouch.did import web as did_web

    did = "did:web:agent.attacker.example%3A8443"
    with pytest.raises(httpx.HTTPError):
        if asynchronous:
            asyncio.run(did_web.resolve_did_web(did, timeout=3))
        else:
            did_web.resolve_did_web_sync(did, timeout=3)
    assert rebinding_dns.lookups == ["agent.attacker.example"]
    assert rebinding_dns.pinned == ["93.184.215.14"]


@pytest.mark.parametrize("asynchronous", [False, True])
def test_did_web_resolution_returns_a_did_document(monkeypatch, asynchronous):
    import asyncio

    from vouch.did import web as did_web

    agent, _ = did_web_agent()
    document = {
        "id": agent.did,
        "verificationMethod": [
            {
                "id": agent.did + "#key-1",
                "type": "Multikey",
                "controller": agent.did,
                "publicKeyMultibase": agent.get_public_key_multikey(),
            }
        ],
    }
    asked = []

    def fetch(url, **kwargs):
        asked.append((url, kwargs["deadline"], kwargs["max_redirects"]))
        return json.dumps(document).encode()

    monkeypatch.setattr(ssrf, "_fetch", fetch)
    if asynchronous:
        doc = asyncio.run(did_web.resolve_did_web(agent.did, timeout=4))
    else:
        doc = did_web.resolve_did_web_sync(agent.did, timeout=4)
    assert isinstance(doc, did_web.DIDDocument) and doc.id == agent.did
    assert doc.get_public_key_multibase() == agent.get_public_key_multikey()
    assert asked == [("https://agent.example.com/.well-known/did.json", 4, 0)]


def test_did_web_resolution_keeps_its_errors():
    from vouch.did import web as did_web

    with pytest.raises(ValueError):
        did_web.resolve_did_web_sync("did:key:z6Mk")
    with pytest.raises(ssrf.SSRFError):
        did_web.resolve_did_web_sync("did:web:localhost")


@pytest.fixture
def local_tls(tmp_path, monkeypatch):
    """A local CA, trusted in place of the system store, and a server
    certificate for agent.test. Returns a function that starts a server and
    gives its port."""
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
    body = b'{"id":"did:web:agent.test"}' + b" " * 13

    def start(mode):
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(str(tmp_path / "cert.pem"), str(tmp_path / "key.pem"))
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)

        def drip(conn, data):
            for byte in data:
                conn.sendall(bytes([byte]))
                time.sleep(0.2)

        def serve():
            raw, _ = listener.accept()
            try:
                if mode == "handshake-drip":
                    # A well-formed record header, then its 16 KiB body a byte at a time.
                    raw.recv(4096)
                    raw.sendall(b"\x16\x03\x03\x40\x00")
                    drip(raw, b"\x02" * 20)
                    return
                if mode == "silent":
                    time.sleep(5)
                    return
                conn = server_context.wrap_socket(raw, server_side=True)
                conn.recv(4096)
                if mode == "ok":
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
                    )
                elif mode == "body-drip":
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body))
                    drip(conn, body)
                elif mode == "header-drip":
                    conn.sendall(b"HTTP/1.1 200 OK\r\n")
                    drip(conn, b"X-Pad: " + b"a" * 30 + b"\r\n")
                elif mode == "chunked-close-drip":
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    )
                    drip(conn, b"0" * 20)
                conn.close()
            except OSError:
                pass
            finally:
                raw.close()
                listener.close()

        threading.Thread(target=serve, daemon=True).start()
        return listener.getsockname()[1]

    start.body = body
    return start


def _tls_get(port, host="agent.test", deadline=1.0):
    return ssrf._fetch(
        f"https://{host}:{port}/.well-known/did.json",
        deadline=deadline,
        max_bytes=4096,
        max_redirects=0,
        accept="application/json",
        lookup=lambda url, timeout: ["127.0.0.1"],
    )


def test_tls_fetch_checks_the_host_name(local_tls):
    assert _tls_get(local_tls("ok")) == local_tls.body
    with pytest.raises(ssrf.FetchError, match="CERTIFICATE_VERIFY_FAILED"):
        _tls_get(local_tls("ok"), host="other.test")


@pytest.mark.parametrize(
    "mode", ["handshake-drip", "silent", "body-drip", "header-drip", "chunked-close-drip"]
)
def test_a_slow_tls_server_cannot_hold_a_fetch(local_tls, mode):
    port = local_tls(mode)
    started = time.monotonic()
    with pytest.raises(ssrf.FetchError, match="longer than"):
        _tls_get(port)
    assert time.monotonic() - started < 2.0


@pytest.mark.parametrize("mode", ["body-drip", "header-drip"])
def test_the_grader_fetch_keeps_its_time_promise(local_tls, monkeypatch, mode):
    port = local_tls(mode)
    monkeypatch.setattr(ssrf, "_public_ips", lambda url: ["127.0.0.1"])
    started = time.monotonic()
    with pytest.raises(ssrf.FetchError, match="longer than"):
        ssrf.fetch_json(f"https://agent.test:{port}/.well-known/did.json", timeout=0.4)
    assert time.monotonic() - started < 3 * 0.4 + 0.6


# ---------------------------------------------------------------------------
# Starting a key fetch can fail
# ---------------------------------------------------------------------------


@pytest.fixture
def no_thread_once(monkeypatch):
    """The next key-fetch thread cannot be started, as at a thread limit."""
    real_start = threading.Thread.start
    failed = []

    def start(self):
        if not failed and self.name == "vouch-key-fetch":
            failed.append(self.name)
            raise RuntimeError("can't start new thread")
        return real_start(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    return failed


def test_a_key_fetch_that_cannot_start_is_retried_later(keystore, no_thread_once, caplog):
    agent, document = did_web_agent()
    calls = []

    def fetch(did):
        calls.append(did)
        return document

    now = [1000.0]
    keys = validator_server._AgentKeys([agent.did], fetch=fetch, clock=lambda: now[0])
    assert keys(agent.did) is None  # no exception, and no wait
    assert no_thread_once and keys._inflight == {} and calls == []
    assert "cannot start fetching" in caplog.text
    assert keys(agent.did) is None  # inside the retry wait
    now[0] += validator_server._KEY_RETRY_SECONDS
    assert keys(agent.did) == agent.get_public_key_multikey()
    assert calls == [agent.did]


def test_a_heartbeat_gets_an_answer_when_a_key_fetch_cannot_start(keystore, no_thread_once):
    agent, document = did_web_agent()
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", agent.did)
    )
    app.state.agent_keys._fetch = lambda did: document
    r = TestClient(app).post("/heartbeat", json=beat(agent))
    assert r.status_code == 422 and r.json()["reasons"] == ["signature_key_unresolved"]


def test_warm_up_that_cannot_start_a_fetch_is_not_fatal(keystore, no_thread_once):
    agent, document = did_web_agent()
    keys = validator_server._AgentKeys([agent.did], fetch=lambda did: document)
    keys.warm()  # logged, not raised
    assert keys._inflight == {}


def test_a_refresh_that_cannot_start_does_not_keep_an_old_key_forever(keystore, monkeypatch):
    agent, document = did_web_agent()
    published = [document]
    calls = []

    def fetch(did):
        calls.append(did)
        return published[0]

    now = [1000.0]
    keys = validator_server._AgentKeys([agent.did], fetch=fetch, clock=lambda: now[0])
    keys.warm()
    assert keys.wait_idle(5)
    key = agent.get_public_key_multikey()
    real_start = threading.Thread.start
    failed = []

    def start(self):
        if not failed and self.name == "vouch-key-fetch":
            failed.append(1)
            raise RuntimeError("can't start new thread")
        return real_start(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    now[0] += validator_server._KEY_REFRESH_SECONDS
    assert keys(agent.did) == key  # the refresh could not start: the good key stays
    published[0] = document_for(agent.did)  # the controller takes the key out
    now[0] += validator_server._KEY_RETRY_SECONDS
    assert keys(agent.did) == key  # this lookup starts the refresh again
    assert keys.wait_idle(5)
    assert keys(agent.did) is None
    assert len(calls) == 2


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
    # The policy loader refuses most of these as "is not a DID"; the rest are
    # refused by the validator's own checks.
    with pytest.raises(validator_server.ValidatorSetupError, match=f"{message}|is not a DID"):
        validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID, "--agent", agent))


@pytest.mark.parametrize(
    "agent",
    ["did:web:xn--fa-hia.de", "did:web:example.com%3A8443", "did:web:example.com:user:alice"],
)
def test_plain_ascii_did_web_agents_are_accepted(keystore, agent):
    validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID, "--agent", agent))
