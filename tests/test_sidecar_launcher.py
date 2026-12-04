"""`vouch sidecar` finds the Go sidecar binary and runs it with the flags it
was given; with no binary it says how to get one and exits 127."""

import os
import stat
import subprocess
import sys

import pytest

from vouch.servers.sidecar import launcher
from vouch.servers.sidecar.launcher import BINARY_ENV, BinaryNotFound, find_binary

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell scripts")


def _fake(folder, body="exit 0"):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "vouch-sidecar"
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


def test_lookup_order(tmp_path):
    named = _fake(tmp_path / "named")
    on_path = _fake(tmp_path / "path")
    gobin = _fake(tmp_path / "gobin")
    home = _fake(tmp_path / "home" / "go" / "bin")
    assert find_binary({BINARY_ENV: named, "PATH": str(tmp_path / "path")}) == named
    assert (
        find_binary({"PATH": str(tmp_path / "path"), "GOBIN": str(tmp_path / "gobin")}) == on_path
    )
    assert find_binary({"PATH": "", "GOBIN": str(tmp_path / "gobin")}) == gobin
    assert find_binary({"PATH": "", "HOME": str(tmp_path / "home")}) == home


def test_no_binary_says_how_to_get_one(tmp_path):
    with pytest.raises(
        BinaryNotFound, match="go install github.com/vouch-protocol/vouch/go-sidecar"
    ):
        find_binary({"PATH": str(tmp_path), "HOME": str(tmp_path)})
    # A named file that is not a program is refused, never skipped over.
    notes = tmp_path / "notes.txt"
    notes.write_text("x")
    with pytest.raises(BinaryNotFound, match="not an executable file"):
        find_binary({BINARY_ENV: str(notes), "PATH": ""})


def _run_vouch(args, env):
    return subprocess.run(
        [sys.executable, "-m", "vouch.cli", *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _env(tmp_path, **extra):
    env = {
        "PATH": str(tmp_path / "empty"),
        "HOME": str(tmp_path / "home"),
        "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
    }
    env.update(extra)
    return env


def test_vouch_sidecar_exits_127_without_a_binary(tmp_path):
    (tmp_path / "empty").mkdir()
    result = _run_vouch(["sidecar", "--did", "did:web:a.example"], _env(tmp_path))
    assert result.returncode == launcher.NOT_FOUND_STATUS == 127
    assert "none was found" in result.stderr
    assert (
        "go install github.com/vouch-protocol/vouch/go-sidecar/cmd/vouch-sidecar@latest"
        in result.stderr
    )


def test_vouch_sidecar_hands_every_flag_to_the_binary(tmp_path):
    (tmp_path / "empty").mkdir()
    out = tmp_path / "args"
    fake = _fake(tmp_path / "bin", f"printf '%s\\n' \"$@\" > {out}; exit 7")
    args = ["--did", "did:web:a.example", "--key", "keyring:did:web:a.example", "--help"]
    result = _run_vouch(["sidecar", *args], _env(tmp_path, **{BINARY_ENV: fake}))
    assert result.returncode == 7
    assert out.read_text().splitlines() == args
