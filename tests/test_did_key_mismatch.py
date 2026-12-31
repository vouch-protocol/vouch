"""
A did:key names its own key, so signing as one with another key is refused.

Everything such a credential carries would fail to verify everywhere, so the
mismatch is refused up front, with the DID and the key's own did:key named:

- ``Signer(...)`` and ``Signer.from_backend(...)``;
- ``vouch.autosign.resolve_signer()`` with VOUCH_DID and VOUCH_PRIVATE_KEY (it
  signs nothing, says why in ``identity_problem()``, and never falls back to a
  saved identity);
- ``vouch sign`` and ``vouch delegate``, with VOUCH_DID / VOUCH_PRIVATE_KEY or
  --did / --key, through the installed ``vouch`` command in a fresh home.

A did:web DID names no key, so any key may sign for it here.
"""

from __future__ import annotations

import json
import os
import shutil
import site
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional

import pytest

import vouch.autosign as autosign
from vouch.keys import KeyManager, generate_identity
from vouch.signer import Signer, did_key_mismatch

REPO = Path(__file__).resolve().parent.parent
INTENT = {"action": "read", "target": "calendar", "resource": "calendar/alice"}


def _mismatch_message(did: str, other_did: str) -> str:
    return f"{did} is the did:key of a different key; this key's did:key is {other_did}"


# ---------------------------------------------------------------------------
# The library
# ---------------------------------------------------------------------------


def test_signer_refuses_a_did_key_of_another_key():
    mine, other = generate_identity(), generate_identity()
    with pytest.raises(ValueError) as refused:
        Signer(private_key=other.private_key_jwk, did=mine.did)
    assert str(refused.value) == _mismatch_message(mine.did, other.did)
    # A did:key that names no key at all is refused the same way.
    with pytest.raises(ValueError, match="is the did:key of a different key"):
        Signer(private_key=mine.private_key_jwk, did="did:key:x")


def test_signer_accepts_its_own_did_key_and_any_did_web():
    keys = generate_identity()
    assert Signer(private_key=keys.private_key_jwk, did=keys.did).did == keys.did
    assert Signer(private_key=keys.private_key_jwk, did="did:web:agent.example.org").did
    assert did_key_mismatch("did:web:agent.example.org", b"\x00" * 32) is None


def test_backend_signer_refuses_a_did_key_of_another_key():
    mine, other = generate_identity(), generate_identity()
    with pytest.raises(ValueError, match="is the did:key of a different key"):
        Signer.from_backend(did=mine.did, public_key=other.public_key_jwk, sign=lambda m: m)
    signer = Signer.from_backend(did=mine.did, public_key=mine.public_key_jwk, sign=lambda m: m)
    assert signer.did == mine.did


@pytest.fixture
def keystore(tmp_path, monkeypatch):
    folder = tmp_path / "keys"
    folder.mkdir()
    orig_init = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(folder): orig_init(self, str(folder))
    )
    for name in ("VOUCH_KEY", "VOUCH_DID"):
        monkeypatch.delenv(name, raising=False)
    autosign.reset_default_signer()
    yield folder
    autosign.reset_default_signer()


def test_resolve_signer_refuses_and_never_falls_back(keystore, monkeypatch, caplog):
    saved = generate_identity()
    KeyManager().save_identity(saved)  # a usable identity it must not fall back to
    other = generate_identity()
    monkeypatch.setenv("VOUCH_DID", saved.did)
    monkeypatch.setenv("VOUCH_KEY", other.private_key_jwk)

    assert autosign.resolve_signer() is None
    assert autosign.identity_problem() == (
        "VOUCH_KEY and VOUCH_DID cannot sign: " + _mismatch_message(saved.did, other.did)
    )


def test_identity_problem_says_when_nothing_is_saved(keystore):
    assert autosign.resolve_signer() is None
    assert autosign.identity_problem() == "no identity is saved: run `vouch init`"


# ---------------------------------------------------------------------------
# The vouch command, in a fresh home folder
# ---------------------------------------------------------------------------


def _console_entry() -> List[str]:
    """The ``vouch`` command of this Python: the script installed beside it,
    else ``python -m vouch.cli``. Never another ``vouch`` that happens to be
    first on PATH, which may run another Python."""
    here = Path(sys.executable).parent
    for name in ("vouch", "vouch.exe"):
        candidate = here / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return [str(candidate)]
    return [sys.executable, "-m", "vouch.cli"]


@pytest.fixture(scope="module")
def vouch_command() -> List[str]:
    return _console_entry()


def _run(command: List[str], home: Path, *args: str, env: Optional[Dict[str, str]] = None):
    full = {
        k: v for k, v in os.environ.items() if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
    }
    full.update(HOME=str(home), USERPROFILE=str(home))
    full["PYTHONPATH"] = os.pathsep.join(
        [str(REPO)] + ([os.environ["PYTHONPATH"]] if os.environ.get("PYTHONPATH") else [])
    )
    full.setdefault("PYTHONUSERBASE", site.getuserbase())
    full.update(env or {})
    return subprocess.run(
        [*command, *args],
        env=full,
        capture_output=True,
        text=True,
        timeout=120,
        stdin=subprocess.DEVNULL,
    )


def test_cli_sign_and_delegate_refuse_a_did_key_of_another_key(tmp_path, vouch_command):
    home = tmp_path / "home"
    home.mkdir()
    mine, other = generate_identity(), generate_identity()
    delegate = ["--to", generate_identity().did, "--action", "read", "--resource", "calendar"]

    from_env = {"VOUCH_DID": mine.did, "VOUCH_KEY": other.private_key_jwk}
    signed = _run(vouch_command, home, "sign", "--json", json.dumps(INTENT), env=from_env)
    assert signed.returncode == 1 and signed.stdout == ""
    # The refusal is unchanged; a fixed "What to do:" line follows it.
    refusal, _, advice = signed.stderr.strip().partition("\nWhat to do: ")
    assert refusal == (
        f"Error: VOUCH_DID {mine.did} is the did:key of a different key; the key in "
        f"VOUCH_KEY has the did:key {other.did}. A did:key names its own key, so "
        "everything signed with another key fails to verify."
    )
    assert advice and "\n" not in advice
    granted = _run(vouch_command, home, "delegate", *delegate, env=from_env)
    assert granted.returncode == 1 and granted.stdout == ""
    assert f"VOUCH_DID {mine.did} is the did:key of a different key" in granted.stderr

    other_key = home / "other.jwk"
    other_key.write_text(other.private_key_jwk)
    os.chmod(other_key, 0o600)
    flags = ["--did", mine.did, "--key", str(other_key)]
    signed = _run(vouch_command, home, "sign", *flags, "--json", json.dumps(INTENT))
    assert signed.returncode == 1
    assert f"Error: --did {mine.did} is the did:key of a different key; the key in --key" in (
        signed.stderr
    )
    granted = _run(vouch_command, home, "delegate", *flags, *delegate)
    assert granted.returncode == 1 and "--did" in granted.stderr

    # The matching key signs. It is an Ed25519 key alone, so it signs with
    # --no-post-quantum.
    ok = _run(
        vouch_command,
        home,
        "sign",
        "--no-post-quantum",
        "--json",
        json.dumps(INTENT),
        env={"VOUCH_DID": mine.did, "VOUCH_KEY": mine.private_key_jwk},
    )
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["issuer"] == mine.did
