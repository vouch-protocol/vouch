"""The signing commands' --key option, `vouch --version`, the init help for a
second identity, the one plain-text warning at init, and what `vouch sign`
signs for a plain message.

--key takes the VOUCH_KEY forms that say where the key is (a key file path,
keyring:<did>, ephemeral). A key typed on the command line is refused, and the
refusal never repeats it. Each case runs `python -m vouch.cli` in a fresh home.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict, Optional

import pytest

from vouch.keys import generate_identity
from vouch.keys.source import private_jwk_to_multikey
from vouch.verifier import Verifier

REPO = Path(__file__).resolve().parent.parent


def _env(home: Path, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = {
        k: v for k, v in os.environ.items() if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
    }
    env.update(HOME=str(home), USERPROFILE=str(home))
    env["PYTHONPATH"] = os.pathsep.join(
        [str(REPO)] + ([os.environ["PYTHONPATH"]] if os.environ.get("PYTHONPATH") else [])
    )
    env.update(extra or {})
    return env


def _vouch(home: Path, *args: str, env: Optional[Dict[str, str]] = None):
    return subprocess.run(
        [sys.executable, "-m", "vouch.cli", *args],
        capture_output=True,
        text=True,
        env=_env(home, env),
        timeout=120,
    )


@pytest.fixture
def home(tmp_path: Path) -> Path:
    path = tmp_path / "home"
    path.mkdir()
    return path


@pytest.fixture
def keys():
    # The key file carries the ML-DSA key too; a bare JWK carries Ed25519 alone.
    return generate_identity(post_quantum=True)


# --key: where the key is, never the key itself


@pytest.mark.parametrize("command", [["sign", "read"], ["delegate", "--to", "did:key:z6Mkx"]])
def test_inline_jwk_in_key_is_refused_without_echo(home, keys, command):
    args = list(command)
    if command[0] == "delegate":
        args += ["--action", "read", "--resource", "calendar"]
    done = _vouch(home, *args, "--key", keys.private_key_jwk)
    assert done.returncode == 1 and done.stdout == ""
    assert "--key takes where the key is, never the key itself" in done.stderr
    secret = json.loads(keys.private_key_jwk)["d"]
    assert secret not in done.stderr


def test_inline_private_multikey_in_key_is_refused_without_echo(home, keys):
    multikey = private_jwk_to_multikey(keys.private_key_jwk)
    done = _vouch(home, "sign", "read", "--key", multikey)
    assert done.returncode == 1 and done.stdout == ""
    assert "never the key itself" in done.stderr and multikey not in done.stderr


@pytest.mark.parametrize(
    "raw",
    [
        "a" * 64,  # a hex seed
        "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlq",  # base64 run
        "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEI\n-----END PRIVATE KEY-----",
        '["not", "a", "key"]',
        '"quoted"',
    ],
)
def test_raw_key_material_in_key_is_refused_without_echo(home, raw):
    done = _vouch(home, "sign", "read", "--key", raw)
    assert done.returncode == 1 and done.stdout == ""
    assert "never the key itself" in done.stderr
    assert raw.strip() not in done.stderr


def test_kms_in_key_is_refused_for_the_cli(home):
    done = _vouch(home, "sign", "read", "--key", "kms:aws:alias/agent")
    assert done.returncode == 1
    assert "only `vouch sidecar` signs with" in done.stderr


def test_key_file_path_signs_as_the_did_it_names(home, keys):
    from vouch.keys import keyfile

    path = home / "agent.key.json"
    keyfile.save(str(path), keyfile.from_key_pair(keys))
    done = _vouch(home, "sign", "read", "--key", str(path))
    assert done.returncode == 0, done.stderr
    credential = json.loads(done.stdout)
    assert credential["issuer"] == keys.did
    assert isinstance(credential["proof"], list)  # both proofs, by default
    mldsa = keys.mldsa_keypair()[0]
    ok, _ = Verifier.verify(credential, public_key=keys.public_key_jwk, mldsa_public_key=mldsa)
    assert ok


def test_bare_jwk_file_in_key_signs_with_did(home, keys):
    path = home / "agent.jwk"
    path.write_text(keys.private_key_jwk)
    os.chmod(path, 0o600)
    # A bare JWK holds no ML-DSA key, and none is made up on the spot.
    refused = _vouch(home, "sign", "read", "--key", str(path), "--did", keys.did)
    assert refused.returncode == 1 and refused.stdout == ""
    assert "holds no post-quantum key" in refused.stderr
    done = _vouch(home, "sign", "read", "--key", str(path), "--did", keys.did, "--no-post-quantum")
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["issuer"] == keys.did


def test_missing_key_file_is_reported_without_the_path_as_key(home):
    done = _vouch(home, "sign", "read", "--key", str(home / "nope.json"))
    assert done.returncode == 1
    assert done.stderr.startswith("Error: --key: cannot read the key file")


def test_ephemeral_key_signs_with_a_throwaway_identity(home):
    done = _vouch(home, "sign", "read", "--key", "ephemeral")
    assert done.returncode == 0, done.stderr
    assert "Note: --key ephemeral" in done.stderr
    assert json.loads(done.stdout)["issuer"].startswith("did:key:")


def test_vouch_key_env_still_takes_an_inline_key(home, keys):
    refused = _vouch(home, "sign", "read", env={"VOUCH_KEY": keys.private_key_jwk})
    assert refused.returncode == 1 and "holds no post-quantum key" in refused.stderr
    env = {"VOUCH_KEY": keys.private_key_jwk}
    done = _vouch(home, "sign", "read", "--no-post-quantum", env=env)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["issuer"] == keys.did


# vouch --version


def test_version_flag_prints_the_package_version(home):
    import vouch

    done = _vouch(home, "--version")
    assert done.returncode == 0
    assert done.stdout.strip() == f"vouch-protocol {vouch.__version__}"


# init: one plain-text warning, and how to make a second identity


def test_init_warns_once_about_a_plain_text_key(home):
    done = _vouch(home, "init", "--yes", "--no-passphrase")
    assert done.returncode == 0, done.stderr
    both = (done.stdout + done.stderr).lower()
    assert both.count("plain text") + both.count("plaintext") == 1


def test_init_help_names_vouch_dir_for_a_second_identity(home):
    done = _vouch(home, "init", "--help")
    assert done.returncode == 0
    assert "VOUCH_DIR=~/.vouch-second vouch init" in done.stdout
    assert "--domain" in done.stdout


def test_second_identity_in_its_own_vouch_dir(home):
    first = _vouch(home, "init", "--yes")
    again = _vouch(home, "init", "--yes")
    assert "VOUCH_DIR=~/.vouch-second vouch init" in again.stdout
    other = str(home / "second")
    second = _vouch(home, "init", "--yes", env={"VOUCH_DIR": other})
    assert first.returncode == again.returncode == second.returncode == 0

    def did_of(text: str) -> str:
        return next(line.split()[1] for line in text.splitlines() if line.startswith("DID: "))

    assert did_of(first.stdout) != did_of(second.stdout)
    signed = _vouch(home, "sign", "read", env={"VOUCH_DIR": other})
    assert json.loads(signed.stdout)["issuer"] == did_of(second.stdout)


# vouch sign: a plain message


def test_one_word_message_is_the_action(home):
    _vouch(home, "init", "--yes")
    done = _vouch(home, "sign", "read")
    intent = json.loads(done.stdout)["credentialSubject"]["intent"]
    assert intent["action"] == "read" and intent["resource"] == "read"
    assert done.stderr == ""


def test_free_text_is_signed_as_a_message(home):
    _vouch(home, "init", "--yes")
    text = "Send the Q3 report to bob@example.com"
    done = _vouch(home, "sign", text)
    assert done.returncode == 0, done.stderr
    intent = json.loads(done.stdout)["credentialSubject"]["intent"]
    assert intent["action"] == "sign_message" and intent["resource"] == text
    assert "signed as the action sign_message" in done.stderr


@pytest.mark.parametrize("message", ["", "   ", "\n"])
def test_empty_message_is_refused(home, message):
    _vouch(home, "init", "--yes")
    done = _vouch(home, "sign", message)
    assert done.returncode == 1 and done.stdout == ""
    assert "the message is empty" in done.stderr


@pytest.mark.parametrize("payload", ["[1, 2]", '"read"', "42", "null"])
def test_json_message_must_be_an_object(home, payload):
    _vouch(home, "init", "--yes")
    done = _vouch(home, "sign", payload, "--json")
    assert done.returncode == 1 and done.stdout == ""
    assert "must be an intent, a JSON object" in done.stderr
