"""`vouch validator`: one heartbeat validator run as a service."""

import argparse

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


def beat(signer):
    return HeartbeatSession(subject_did=signer.did, signer=signer).build_request().to_dict()


def test_did_key_agent_gets_a_voucher_signed_by_the_validator(keystore):
    app, did = validator_server.build_validator(parse("--dev", "--did", VALIDATOR_DID))
    client = TestClient(app)
    assert client.get("/healthz").json()["validator"] == VALIDATOR_DID == did
    agent = did_key_agent()
    body = client.post("/heartbeat", json=beat(agent)).json()
    assert body["ok"] is True, body
    assert body["session_voucher"]["credentialSubject"]["id"] == agent.did
    assert app.state.coordinator.validator_did == VALIDATOR_DID


def test_unlisted_agent_is_refused_and_never_looked_up(keystore, monkeypatch):
    looked_up = []
    monkeypatch.setattr(
        "vouch.did_web.resolve_did_web_sync", lambda did, **kw: looked_up.append(did)
    )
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
    identity = generate_identity("agent.example.com")
    agent = Signer(private_key=identity.private_key_jwk, did=identity.did)
    document = DIDDocument.from_json(
        {
            "id": identity.did,
            "verificationMethod": [
                {
                    "id": identity.did + "#key-1",
                    "type": "Multikey",
                    "controller": identity.did,
                    "publicKeyMultibase": agent.get_public_key_multikey(),
                }
            ],
        }
    )
    calls = []

    def resolve(did, **kw):
        calls.append(did)
        return document

    monkeypatch.setattr("vouch.did_web.resolve_did_web_sync", resolve)
    app, _ = validator_server.build_validator(
        parse("--dev", "--did", VALIDATOR_DID, "--agent", identity.did)
    )
    client = TestClient(app)
    first = beat(agent)
    body = client.post("/heartbeat", json=first).json()
    assert body["ok"] is True, body
    # A forged heartbeat (signed by another key) for the same agent is refused.
    forger = Signer(private_key=generate_identity().private_key_jwk, did=identity.did)
    body = client.post("/heartbeat", json=beat(forger)).json()
    assert body["ok"] is False and "signature_invalid" in body["reasons"]
    assert calls == [identity.did]  # resolved once, then cached


def test_voucher_verifies_with_the_validator_key(keystore):
    validator = generate_identity("validator.example.com")
    KeyManager().create_identity(validator)
    app, did = validator_server.build_validator(parse())
    assert did == validator.did
    body = TestClient(app).post("/heartbeat", json=beat(did_key_agent())).json()
    ok, reason = verify_session_voucher(body["session_voucher"], validator.public_key_jwk)
    assert ok, reason


def test_create_identity_makes_one_lasting_key(keystore):
    _, first = validator_server.build_validator(parse("--create-identity"))
    _, second = validator_server.build_validator(parse("--create-identity"))
    assert first == second and first.startswith("did:key:")
    assert len(KeyManager().list_identities()) == 1


def test_no_key_is_never_invented_without_being_asked(keystore):
    with pytest.raises(validator_server.ValidatorSetupError, match="no signing key"):
        validator_server.build_validator(parse())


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
    import os

    assert validator_server.VALIDATOR_REVOKE_TOKEN_ENV not in os.environ


def test_agents_from_the_environment(keystore, monkeypatch):
    monkeypatch.setenv(
        validator_server.VALIDATOR_AGENTS_ENV, "did:web:a.example, did:web:b.example"
    )
    assert parse().agents == ["did:web:a.example", "did:web:b.example"]


def test_cli_works_without_the_server_extra():
    """Every command but `vouch validator` must run without FastAPI installed."""
    import os
    import subprocess
    import sys

    code = (
        "import sys; sys.modules['fastapi'] = None; sys.modules['uvicorn'] = None; "
        "sys.argv = ['vouch', '--help']; from vouch.cli import main; main()"
    )
    env = {**os.environ, "PYTHONPATH": os.path.dirname(os.path.dirname(__file__))}
    result = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "validator" in result.stdout
