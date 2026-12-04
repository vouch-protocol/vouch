"""The validator's data directory: one validator per folder (a second one is
refused at start), revocations never lost to a second writer, an unsafe or
unwritable folder refused at start, and a revocation that could not be saved
reported as such."""

from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
from fastapi.testclient import TestClient as _TestClient  # noqa: E402

import vouch  # noqa: E402
from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.servers.validator import server as validator_server
from vouch.heartbeat.session import HeartbeatSession
from vouch.keys import KeyManager  # noqa: E402
from vouch.servers.validator.server import ValidatorSetupError  # noqa: E402

TOKEN = "test-only-operator-token"  # test value, not a secret
POSIX_ONLY = pytest.mark.skipif(
    os.name == "nt" or getattr(os, "geteuid", lambda: 0)() == 0,
    reason="POSIX owner and mode bits, as a non-root user",
)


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
        validator_server.VALIDATOR_HOST_ENV,
        validator_server.VALIDATOR_DATA_DIR_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(validator_server.VALIDATOR_REVOKE_TOKEN_ENV, TOKEN)
    return keys


def start(data_dir, did, *agents, monkeypatch=None):
    if monkeypatch is not None:
        monkeypatch.setenv(validator_server.VALIDATOR_REVOKE_TOKEN_ENV, TOKEN)
    flags = ["--dev", "--did", did, "--data-dir", str(data_dir)]
    for agent in agents:
        flags += ["--agent", agent]
    from _validator_args import parse_validator_args

    app, vdid = validator_server.build_validator(
        parse_validator_args(validator_server.add_arguments, flags)
    )
    return _TestClient(app, base_url="http://127.0.0.1:8088"), vdid


def revoke(client, did):
    return client.post(
        "/revoke", json={"did": did, "reason": "x"}, headers={"Authorization": f"Bearer {TOKEN}"}
    )


def heartbeat(client, vdid, agent):
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=vdid)
    return client.post("/heartbeat", json=session.build_request().to_dict())


def listed(data_dir):
    with open(os.path.join(str(data_dir), "revocations.json")) as f:
        return sorted(r["did"] for r in json.load(f)["revocations"])


# ---------------------------------------------------------------------------
# N4: one validator per data directory, and no revocation is ever lost
# ---------------------------------------------------------------------------


def test_two_writers_of_one_revocation_file_lose_nothing(keystore, tmp_path, monkeypatch):
    shared = tmp_path / "validator"
    x, y = did_key_signer(), did_key_signer()
    ca, da = start(shared, "did:web:a.localhost", x.did, y.did, monkeypatch=monkeypatch)
    cb, db = start(shared, "did:web:b.localhost", x.did, y.did, monkeypatch=monkeypatch)
    assert revoke(ca, x.did).status_code == 200
    assert revoke(cb, y.did).status_code == 200
    assert listed(shared) == sorted([x.did, y.did])
    # B kept A's revocation when it wrote, and enforces it from then on.
    assert heartbeat(cb, db, x).status_code == 403
    ca2, da2 = start(shared, "did:web:a.localhost", x.did, y.did, monkeypatch=monkeypatch)
    assert heartbeat(ca2, da2, x).status_code == 403
    assert heartbeat(ca2, da2, y).status_code == 403


def test_a_revocation_another_writer_added_is_kept_on_the_next_write(
    keystore, tmp_path, monkeypatch
):
    folder = tmp_path / "validator"
    x, y = did_key_signer(), did_key_signer()
    client, vdid = start(folder, "did:web:a.localhost", x.did, y.did, monkeypatch=monkeypatch)
    assert revoke(client, y.did).status_code == 200
    # Something else (an older validator, an operator's script) adds one.
    path = os.path.join(str(folder), "revocations.json")
    with open(path) as f:
        data = json.load(f)
    data["revocations"].append({"did": x.did, "revoked_at": 1, "reason": "elsewhere"})
    with open(path, "w") as f:
        json.dump(data, f)
    os.chmod(path, 0o600)
    z = did_key_signer()
    assert revoke(client, z.did).status_code == 200
    assert listed(folder) == sorted([x.did, y.did, z.did])
    assert heartbeat(client, vdid, x).status_code == 403


def _holder_policy():
    from _validator_args import write_policy

    return write_policy({"version": 1, "heartbeat": {"validator": {}}})


_HOLDER = r"""
import argparse, sys
from vouch.servers.validator import server as validator_server
parser = argparse.ArgumentParser()
validator_server.add_arguments(parser)
args = parser.parse_args(["--dev", "--did", "did:web:holder.localhost", "--data-dir", sys.argv[1], "--policy", sys.argv[2]])
validator_server.build_validator(args)
print("started", flush=True)
sys.stdin.read()
"""


@pytest.mark.skipif(os.name == "nt", reason="POSIX process locks")
def test_a_second_validator_process_on_one_data_dir_is_refused(keystore, tmp_path, monkeypatch):
    folder = tmp_path / "validator"
    package_root = os.path.dirname(os.path.dirname(os.path.abspath(vouch.__file__)))
    env = dict(os.environ)
    env["PYTHONPATH"] = package_root + os.pathsep + env.get("PYTHONPATH", "")
    env["HOME"] = str(tmp_path / "holder-home")
    env.pop(validator_server.VALIDATOR_REVOKE_TOKEN_ENV, None)
    holder = subprocess.Popen(
        [sys.executable, "-c", _HOLDER, str(folder), _holder_policy()],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=package_root,
    )
    try:
        line = holder.stdout.readline()
        assert line.strip() == "started", holder.stderr.read()
        with pytest.raises(ValidatorSetupError, match="in use by another vouch validator"):
            start(folder, "did:web:b.localhost", monkeypatch=monkeypatch)
    finally:
        holder.stdin.close()
        holder.wait(timeout=60)
        holder.stdout.close()
        holder.stderr.close()
    # Once the other validator has stopped, the folder is free.
    client, _ = start(folder, "did:web:b.localhost", monkeypatch=monkeypatch)
    assert client.get("/healthz").status_code == 200


# ---------------------------------------------------------------------------
# N7: an unsafe or unusable data directory is refused at start
# ---------------------------------------------------------------------------


@POSIX_ONLY
@pytest.mark.parametrize("mode", [0o777, 0o770, 0o702])
def test_a_data_dir_other_users_can_change_is_refused(keystore, tmp_path, monkeypatch, mode):
    folder = tmp_path / "shared"
    folder.mkdir()
    os.chmod(folder, mode)
    with pytest.raises(ValidatorSetupError, match="other users can change it"):
        start(folder, "did:web:w.localhost", monkeypatch=monkeypatch)


@POSIX_ONLY
def test_an_unwritable_data_dir_is_refused(keystore, tmp_path, monkeypatch):
    folder = tmp_path / "ro"
    folder.mkdir()
    os.chmod(folder, 0o500)
    try:
        with pytest.raises(ValidatorSetupError, match="cannot write to the data directory"):
            start(folder, "did:web:r.localhost", monkeypatch=monkeypatch)
    finally:
        os.chmod(folder, 0o700)


@POSIX_ONLY
def test_a_revocation_file_other_users_can_change_is_refused(keystore, tmp_path, monkeypatch):
    folder = tmp_path / "validator"
    folder.mkdir(mode=0o700)
    path = folder / "revocations.json"
    path.write_text('{"revocations": []}')
    os.chmod(path, 0o666)
    with pytest.raises(ValidatorSetupError, match="other users can change it"):
        start(folder, "did:web:f.localhost", monkeypatch=monkeypatch)


@POSIX_ONLY
def test_a_revocation_that_cannot_be_saved_says_so_and_still_holds(keystore, tmp_path, monkeypatch):
    folder = tmp_path / "validator"
    x = did_key_signer()
    client, vdid = start(folder, "did:web:s.localhost", x.did, monkeypatch=monkeypatch)
    os.chmod(folder, 0o500)
    try:
        answer = revoke(client, x.did)
    finally:
        os.chmod(folder, 0o700)
    assert answer.status_code == 503
    body = answer.json()
    assert body["error"] == "revoked_not_saved"
    assert body["revoked"] is True and body["saved"] is False
    assert heartbeat(client, vdid, x).status_code == 403
