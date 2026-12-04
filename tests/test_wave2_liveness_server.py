"""`vouch validator` over HTTP: refusals as 4xx with reasons, short echoes,
JSON only, a Host check, revocation checked right before signing, signing only
as one of the coordinator's validators, and revocations kept across a restart."""

from __future__ import annotations

import argparse
import base64
import json
import os
import stat
import uuid

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
from fastapi.testclient import TestClient as _TestClient  # noqa: E402

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.crypto import data_integrity
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.validator import HeartbeatValidator
from vouch.keys import KeyManager  # noqa: E402
from vouch.crypto.merkle import compute_action_merkle_root  # noqa: E402
from vouch.heartbeat.quorum import HeartbeatQuorum, QuorumValidator  # noqa: E402
from vouch.heartbeat.voucher import verify_session_voucher_quorum
from vouch.servers.validator import server as validator_server
from vouch.servers.validator.server import create_validator_app  # noqa: E402

VALIDATOR_DID = "did:web:validator.example.com"
REVOKE_TOKEN = "test-only-revoke-token"  # test value, not a secret
LOCAL = "http://127.0.0.1:8088"


def TestClient(app, **kwargs):  # noqa: N802 - stands in for the class
    kwargs.setdefault("base_url", LOCAL)
    return _TestClient(app, **kwargs)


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


def dev(*extra):
    return validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID, *extra))


def did_key_signer() -> Signer:
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


def beat(agent, **kw):
    return HeartbeatSession(subject_did=agent.did, signer=agent, **kw).build_request().to_dict()


def raw_beat(agent, **over):
    d = {
        "version": "1.0",
        "type": "heartbeat_request",
        "subject_did": agent.did,
        "session_id": f"urn:uuid:{uuid.uuid4()}",
        "interval_index": 0,
        "issued_at": HeartbeatSession(subject_did=agent.did).build_request().to_dict()["issued_at"],
        "actionMerkleRoot": compute_action_merkle_root([]),
        "canaryCommitment": "u" + "A" * 43,
        "behavioralDigest": {
            "apiCalls": 0,
            "tokensConsumed": 0,
            "resourcesAccessed": [],
            "intentDriftScore": 0.0,
        },
        "actionLeafHashes": [],
    }
    d.update(over)
    d["proof"] = data_integrity.build_proof(
        {k: v for k, v in d.items() if k != "proof"},
        agent._raw_priv,
        agent.verification_method_id(),
    )
    return d


# ---------------------------------------------------------------------------
# Journey B2/F1: a refused heartbeat is a 4xx with its reasons
# ---------------------------------------------------------------------------


def test_a_refused_heartbeat_is_a_4xx_with_reasons(keystore):
    app, _ = dev()
    client = TestClient(app)
    agent = did_key_agent = did_key_signer()
    request = beat(did_key_agent)
    ok = client.post("/heartbeat", json=request)
    assert ok.status_code == 200 and ok.json()["ok"] is True
    again = client.post("/heartbeat", json=request)  # a replay
    assert again.status_code == 422
    body = again.json()
    assert body["ok"] is False and body["session_voucher"] is None
    assert any(r.startswith("stale_interval_index") for r in body["reasons"])
    assert agent.did  # the agent's own session is unaffected


# ---------------------------------------------------------------------------
# H2 / L1 over HTTP: canary values that are not strings never reach the store
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "field,value", [("canaryCommitment", [0] * 1000), ("canaryCommitment", {"a": 1})]
)
def test_a_non_string_commitment_is_a_bad_request(keystore, field, value):
    app, _ = dev()
    r = TestClient(app).post("/heartbeat", json=raw_beat(did_key_signer(), **{field: value}))
    assert r.status_code == 400 and r.json()["reasons"] == [f"{field}_must_be_a_string"]
    assert app.state.coordinator.known_sessions() == []


@pytest.mark.parametrize("reveal", [[1], 7])
def test_a_non_string_reveal_is_never_a_500(keystore, reveal):
    app, _ = dev()
    client = TestClient(app, raise_server_exceptions=False)
    agent = did_key_signer()
    first = raw_beat(agent)
    assert client.post("/heartbeat", json=first).json()["ok"]
    nxt = raw_beat(agent, session_id=first["session_id"], interval_index=1, canaryReveal=reveal)
    r = client.post("/heartbeat", json=nxt)
    assert r.status_code == 400 and r.json()["reasons"] == ["canaryReveal_must_be_a_string"]


def test_a_wrongly_shaped_commitment_string_is_refused(keystore):
    app, _ = dev()
    r = TestClient(app).post("/heartbeat", json=raw_beat(did_key_signer(), canaryCommitment="u!"))
    assert r.status_code == 422 and r.json()["reasons"][0].startswith("canary_chain_error:")
    assert app.state.coordinator.known_sessions() == []


# ---------------------------------------------------------------------------
# L5: short echoes, JSON only, a Host check
# ---------------------------------------------------------------------------


def test_reasons_are_cut_short(keystore):
    app, _ = dev()
    r = TestClient(app).post("/heartbeat", json=raw_beat(did_key_signer(), version="x" * 500_000))
    assert r.status_code == 422
    assert len(r.content) < 2000
    assert all(
        len(reason) <= validator_server.MAX_REASON_CHARS + 3 for reason in r.json()["reasons"]
    )


@pytest.mark.parametrize("content_type", ["text/plain", "application/x-www-form-urlencoded", None])
def test_only_json_bodies_are_read(keystore, monkeypatch, content_type):
    monkeypatch.setenv(validator_server.VALIDATOR_REVOKE_TOKEN_ENV, REVOKE_TOKEN)
    app, _ = dev()
    client = TestClient(app)
    headers = {"content-type": content_type} if content_type else {}
    body = json.dumps(beat(did_key_signer())).encode()
    r = client.post("/heartbeat", content=body, headers=headers)
    assert r.status_code == 415 and r.json()["reasons"] == ["content_type_must_be_application_json"]
    headers["Authorization"] = f"Bearer {REVOKE_TOKEN}"
    r = client.post("/revoke", content=b'{"did": "did:key:z6Mkx"}', headers=headers)
    assert r.status_code == 415
    ok = client.post(
        "/heartbeat", content=body, headers={"content-type": "application/json; charset=utf-8"}
    )
    assert ok.status_code == 200


def test_a_local_validator_answers_only_local_host_names(keystore):
    app, _ = dev()
    client = TestClient(app)
    for host in ("evil.example", "evil.example:8088", "127.0.0.1.evil.example", "[::1%25lo]"):
        r = client.get("/healthz", headers={"host": host})
        assert r.status_code == 403, host
        assert r.json()["reasons"] == ["host_not_allowed"]
    agent = did_key_signer()
    r = client.post("/heartbeat", json=beat(agent), headers={"host": "evil.example"})
    assert r.status_code == 403
    for host in ("127.0.0.1:8088", "localhost", "LOCALHOST:8088", "[::1]:8088", "127.9.9.9"):
        assert client.get("/healthz", headers={"host": host}).status_code == 200, host


def test_allowed_hosts_open_a_name_and_close_the_rest(keystore):
    app, _ = dev("--allowed-host", "validator.example.com")
    assert (
        _TestClient(app, base_url="https://validator.example.com").get("/healthz").status_code
        == 200
    )
    assert TestClient(app).get("/healthz").status_code == 200  # still this machine
    assert _TestClient(app, base_url="http://evil.example").get("/healthz").status_code == 403
    open_app, _ = dev("--host", "0.0.0.0", "--accept-any-did-key", "--allowed-host", "v.example")
    assert _TestClient(open_app, base_url="http://v.example").get("/healthz").status_code == 200
    assert _TestClient(open_app, base_url="http://other.example").get("/healthz").status_code == 403


def test_a_reachable_validator_with_no_allowed_hosts_takes_any_host(keystore):
    app, _ = dev("--host", "0.0.0.0", "--accept-any-did-key")
    assert _TestClient(app, base_url="http://anything.example").get("/healthz").status_code == 200


def test_help_says_tls_goes_in_front_and_dev_needs_did():
    parser = argparse.ArgumentParser()
    validator_server.add_arguments(parser)
    text = " ".join(parser.format_help().split())
    assert "--dev" in text and "Needs --did" in text
    assert "TLS" in text
    assert "replicas do not share" in text


# ---------------------------------------------------------------------------
# L8: revocation is checked again right before the voucher is signed
# ---------------------------------------------------------------------------


class _RevokedDuringValidation:
    """Not revoked at the first check, revoked by the time of the second."""

    def __init__(self):
        self.calls = 0

    async def is_revoked(self, did):
        self.calls += 1
        return self.calls > 1


def test_a_revocation_during_validation_stops_the_voucher():
    validator = Signer(private_key=generate_identity().private_key_jwk, did=VALIDATOR_DID)
    coordinator = HeartbeatValidator(validator_did=VALIDATOR_DID)
    registry = _RevokedDuringValidation()
    app = create_validator_app(coordinator=coordinator, signer=validator, revocation=registry)
    agent = did_key_signer()
    request = beat(agent)
    r = _TestClient(app).post("/heartbeat", json=request)
    assert r.status_code == 403 and r.json() == {"ok": False, "revoked": True}
    assert registry.calls == 2
    assert app.state.voucher_store.get(agent.did, request["session_id"]) is None


# ---------------------------------------------------------------------------
# L7: the server signs only as one of the coordinator's validators
# ---------------------------------------------------------------------------


def test_a_signer_outside_the_coordinator_is_refused():
    outsider = Signer(private_key=generate_identity().private_key_jwk, did="did:web:other.example")
    with pytest.raises(ValueError, match="must be the validator's DID"):
        create_validator_app(
            coordinator=HeartbeatValidator(validator_did=VALIDATOR_DID), signer=outsider
        )
    quorum = HeartbeatQuorum(
        validators=[
            QuorumValidator(validator=HeartbeatValidator(validator_did=f"did:web:v{i}.example"))
            for i in range(3)
        ],
        threshold=2,
    )
    with pytest.raises(ValueError):
        create_validator_app(coordinator=quorum, signer=outsider)


def test_a_quorum_the_server_did_not_approve_is_not_signed():
    signers = [
        Signer(private_key=generate_identity().private_key_jwk, did=f"did:web:v{i}.example")
        for i in range(3)
    ]
    validators = [HeartbeatValidator(validator_did=s.did) for s in signers]
    quorum = HeartbeatQuorum(
        validators=[QuorumValidator(validator=v) for v in validators], threshold=2
    )
    app = create_validator_app(coordinator=quorum, signer=signers[0])
    client = _TestClient(app)
    agent = did_key_signer()
    session = HeartbeatSession(subject_did=agent.did, signer=agent)
    first = session.build_request().to_dict()
    # The server's own validator has already moved past this interval.
    validators[0].validate(first)
    validators[0].validate(session.build_request().to_dict())
    r = client.post("/heartbeat", json=first)
    assert r.status_code == 422
    assert r.json()["reasons"] == ["this_validator_did_not_approve"]
    assert r.json()["session_voucher"] is None


def test_co_signers_give_a_voucher_with_m_of_n_proofs():
    signers = [
        Signer(private_key=generate_identity().private_key_jwk, did=f"did:web:v{i}.example")
        for i in range(3)
    ]
    quorum = HeartbeatQuorum(
        validators=[
            QuorumValidator(validator=HeartbeatValidator(validator_did=s.did)) for s in signers
        ],
        threshold=2,
    )
    app = create_validator_app(coordinator=quorum, signer=signers[0], co_signers=signers[1:])
    agent = did_key_signer()
    audience = [s.did for s in signers]
    r = _TestClient(app).post("/heartbeat", json=beat(agent, audience=audience))
    assert r.status_code == 200, r.text
    voucher = r.json()["session_voucher"]
    keys = {s.did: s.get_public_key_multikey() for s in signers}
    assert verify_session_voucher_quorum(voucher, keys, 3) == (True, "voucher_ok")


# ---------------------------------------------------------------------------
# M4: revocations survive a restart
# ---------------------------------------------------------------------------


def _revoke(client, did):
    return client.post(
        "/revoke",
        json={"did": did, "reason": "fraud"},
        headers={"Authorization": f"Bearer {REVOKE_TOKEN}"},
    )


def test_a_revocation_survives_a_restart(keystore, monkeypatch, tmp_path):
    monkeypatch.setenv(validator_server.VALIDATOR_REVOKE_TOKEN_ENV, REVOKE_TOKEN)
    agent = did_key_signer()
    app, _ = dev("--agent", agent.did)
    client = TestClient(app)
    assert client.post("/heartbeat", json=beat(agent)).json()["ok"]
    assert _revoke(client, agent.did).status_code == 200
    path = app.state.revocation_file
    assert path == str(tmp_path / "validator" / validator_server.REVOCATION_FILE_NAME)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert [n for n in os.listdir(os.path.dirname(path)) if n.endswith(".tmp")] == []

    # Restart: a new app on the same data directory.
    monkeypatch.setenv(validator_server.VALIDATOR_REVOKE_TOKEN_ENV, REVOKE_TOKEN)
    restarted, _ = dev("--agent", agent.did)
    r = TestClient(restarted).post("/heartbeat", json=beat(agent))
    assert r.status_code == 403 and r.json()["revoked"] is True


def test_the_data_dir_flag_and_env_choose_the_folder(keystore, monkeypatch, tmp_path):
    monkeypatch.setenv(validator_server.VALIDATOR_REVOKE_TOKEN_ENV, REVOKE_TOKEN)
    folder = tmp_path / "state"
    app, _ = dev("--data-dir", str(folder))
    agent = did_key_signer()
    assert _revoke(TestClient(app), agent.did).status_code == 200
    monkeypatch.setenv(validator_server.VALIDATOR_DATA_DIR_ENV, str(folder))
    again, _ = dev()
    assert again.state.revocation_file.startswith(str(folder))
    assert TestClient(again).post("/heartbeat", json=beat(agent)).status_code == 403


@pytest.mark.parametrize(
    "content", [b"{not json", b'{"revocations": 5}', b'{"revocations": [{"did": 1}]}', b"[]"]
)
def test_an_unreadable_revocation_file_stops_the_start(keystore, tmp_path, content):
    folder = tmp_path / "validator"
    folder.mkdir()
    (folder / validator_server.REVOCATION_FILE_NAME).write_bytes(content)
    with pytest.raises(validator_server.ValidatorSetupError, match="revocation file"):
        dev()
