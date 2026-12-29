"""`vouch agent enroll` picks its issuer before it makes a new agent key.

With several saved identities and no --issuer-did, enrollment stops with an
error that names --issuer-did, and no new agent key is left behind.
"""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _run(home: Path, *args: str) -> subprocess.CompletedProcess:
    env = {
        k: v for k, v in os.environ.items() if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
    }
    env.update(HOME=str(home), PYTHONPATH=str(ROOT))
    return subprocess.run(
        [sys.executable, "-m", "vouch.cli", *args],
        cwd=str(home),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _saved(home: Path) -> int:
    keys = home / ".vouch" / "keys"
    return len(list(keys.iterdir())) if keys.exists() else 0


def test_enroll_needs_issuer_did_and_leaves_no_key(tmp_path: Path) -> None:
    assert _run(tmp_path, "init", "--yes").returncode == 0
    assert (
        _run(tmp_path, "root", "init", "--name", "Acme", "--yes", "--out", "root.json").returncode
        == 0
    )
    rec = _run(tmp_path, "root", "recognize", "--issuer", "did:web:x.example", "--out", "rec.json")
    assert rec.returncode != 0
    assert "--root-did" in rec.stderr
    (tmp_path / "rec.json").write_text("{}")
    before = _saved(tmp_path)
    res = _run(
        tmp_path, "agent", "enroll", "--yes", "--attr", "owner=Acme", "--recognition", "rec.json"
    )
    assert res.returncode != 0
    assert "--issuer-did" in res.stderr
    assert _saved(tmp_path) == before, "a failed enrollment must not save a new agent key"


def test_enroll_has_no_passphrase_flag(tmp_path: Path) -> None:
    res = _run(tmp_path, "agent", "enroll", "--help")
    assert "--no-passphrase" in res.stdout
