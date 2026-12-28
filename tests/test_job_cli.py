"""``vouch job`` end to end: a prompt becomes a card, the owner's key signs it,
the agent runs under it with its own fresh identity, limits stop at their
number, a call off the card is refused before it is signed, an ask-first call
files a request, and ``vouch job approve`` lets that one call go once."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from vouch import cli
from vouch.keys import KeyManager

DATA = Path(__file__).resolve().parent / "data" / "job"
REPO = Path(__file__).resolve().parent.parent
PASS = "pass phrase one"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    keys = str(tmp_path / ".vouch" / "keys")
    orig_init = KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=keys: orig_init(self, keys))
    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_KEY_PASSPHRASE"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def _vouch(home: Path, *argv: str, stdin: str = "") -> subprocess.CompletedProcess:
    env = {
        **os.environ,
        "HOME": str(home),
        "VOUCH_DIR": str(home / ".vouch"),
        "VOUCH_KEY_PASSPHRASE": PASS,
        "PYTHONPATH": str(REPO),
    }
    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT"):
        env.pop(name, None)
    return subprocess.run(
        [sys.executable, "-m", "vouch.cli", *argv],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
        cwd=str(DATA),
        timeout=120,
    )


def _start(home: Path, *extra: str) -> subprocess.CompletedProcess:
    return _vouch(
        home,
        "job",
        "Look up 2 customers and email Asha",
        "--tools",
        "tools.json",
        "--contacts",
        "contacts.json",
        "--target",
        "acme-dev",
        *extra,
        "--",
        sys.executable,
        "agent.py",
    )


def test_a_job_runs_under_its_card_and_an_approval_lets_one_call_go(home, monkeypatch):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    assert cli.main(["init", "--yes"]) == 0
    run = _start(home, "--yes")
    assert run.returncode == 0, run.stderr
    out = run.stdout
    assert "2 different customers" in out and "1, only to asha@acme.com" in out
    assert "found C1" in out and "found C2" in out
    assert "Stopped: 2 of 2 customers used. Ask the owner for more." in out
    assert "sent to asha@acme.com" in out
    assert out.count("sent to") == 1
    assert "outside the job card: 'to' is not the value on the job card" in out
    assert "Waiting: 'deploy' needs the owner's yes first" in out
    shown = _vouch(home, "job")
    assert "request 3 (waiting): deploy" in shown.stdout, shown.stdout
    assert "crm_lookup: 2 of 2 customers used" in shown.stdout, shown.stdout
    approved = _vouch(home, "job", "approve", "3", stdin="y\n")
    assert approved.returncode == 0, approved.stderr
    assert '"env": "prod"' in approved.stdout and "Approved request 3, once." in approved.stdout
    assert "request 3 (approved): deploy" in _vouch(home, "job").stdout


def test_a_plain_owner_key_needs_the_flag_and_no_says_nothing_is_signed(home):
    assert cli.main(["init", "--yes", "--no-passphrase"]) == 0
    refused = _start(home, "--yes")
    assert refused.returncode != 0
    assert "is not locked with a passphrase" in refused.stderr
    said_no = _vouch(
        home,
        "job",
        "Look up 2 customers",
        "--tools",
        "tools.json",
        "--unlocked-owner-key",
        "--",
        sys.executable,
        "agent.py",
        stdin="n\n",
    )
    assert said_no.returncode == 1
    assert "Your key is not locked" in said_no.stdout
    assert "nothing was signed" in said_no.stderr
    assert not (home / ".vouch" / "jobs").exists() or not list((home / ".vouch" / "jobs").iterdir())


def test_stop_refuses_every_call_under_the_card(home, monkeypatch):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASS)
    assert cli.main(["init", "--yes"]) == 0
    assert _start(home, "--yes").returncode == 0
    store = next((home / ".vouch" / "jobs").iterdir()).name
    stopped = _vouch(home, "job", "stop", store)
    assert stopped.returncode == 0 and "Stopped" in stopped.stdout
    assert "(stopped)" in _vouch(home, "job").stdout
