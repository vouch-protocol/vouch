"""One vitals service per data directory, checked across real processes.

A second vitals service on the same folder refuses to start, names the first
one's pid, exits non-zero and writes nothing. The lock goes with the process,
so a service killed with SIGKILL never blocks the next start, and two
different folders always start side by side.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from typing import Dict, List, Tuple

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

import vouch  # noqa: E402
from vouch.servers.vitals import server as vitals_server  # noqa: E402

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX processes and SIGKILL")

PACKAGE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(vouch.__file__)))

# Starts a vitals service on argv[1] and keeps it (and its lock) until stdin closes.
_HOLDER = r"""
import argparse, sys
from vouch.servers.vitals import server as vitals_server
parser = argparse.ArgumentParser()
vitals_server.add_arguments(parser)
args = parser.parse_args(["--dev", "--did", sys.argv[3], "--data-dir", sys.argv[1], "--policy", sys.argv[2]])
vitals_server.build_vitals(args)
print("started", flush=True)
sys.stdin.read()
"""

# Runs `vouch vitals` itself on argv[1]; its exit code is the program's.
_RUN = r"""
import argparse, sys
from vouch.servers.vitals import server as vitals_server
parser = argparse.ArgumentParser()
vitals_server.add_arguments(parser)
args = parser.parse_args(["--dev", "--did", sys.argv[3], "--data-dir", sys.argv[1], "--policy", sys.argv[2]])
sys.exit(vitals_server.run(args))
"""


def _policy() -> str:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from _vitals_args import write_policy

    return write_policy({"version": 1, "heartbeat": {"vitalsService": {}}})


def _env(home: str) -> Dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = PACKAGE_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    env["HOME"] = home
    for name in (
        vitals_server.VITALS_REVOKE_TOKEN_ENV,
        vitals_server.VITALS_DATA_DIR_ENV,
        vitals_server.VITALS_HOST_ENV,
        "VOUCH_ED25519_SEED",
        "VOUCH_PRIVATE_KEY",
        "VOUCH_KEY_PASSPHRASE",
        "VOUCH_DID",
    ):
        env.pop(name, None)
    return env


def _hold(folder, home, did="did:web:holder.localhost") -> subprocess.Popen:
    holder = subprocess.Popen(
        [sys.executable, "-B", "-c", _HOLDER, str(folder), _policy(), did],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=_env(str(home)),
        cwd=PACKAGE_ROOT,
    )
    line = holder.stdout.readline()
    if line.strip() != "started":
        holder.kill()
        raise AssertionError(holder.stderr.read())
    return holder


def _stop(holder: subprocess.Popen) -> None:
    if holder.poll() is None:
        holder.stdin.close()
        holder.wait(timeout=60)
    holder.stdout.close()
    holder.stderr.close()


def _run(folder, home, did="did:web:second.localhost") -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", "-c", _RUN, str(folder), _policy(), did],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=_env(str(home)),
        cwd=PACKAGE_ROOT,
        timeout=60,
    )


def _snapshot(folder) -> List[Tuple[str, bytes, int]]:
    out = []
    for root, _dirs, files in os.walk(str(folder)):
        for name in files:
            path = os.path.join(root, name)
            with open(path, "rb") as f:
                out.append(
                    (os.path.relpath(path, str(folder)), f.read(), os.stat(path).st_mtime_ns)
                )
    return sorted(out)


def test_a_second_start_on_one_folder_is_refused_and_names_the_first(tmp_path):
    folder = tmp_path / "vitals"
    holder = _hold(folder, tmp_path / "home-a")
    try:
        result = _run(folder, tmp_path / "home-b")
        assert result.returncode != 0
        assert f"another vitals service (pid {holder.pid}) already uses {folder}" in result.stderr
        assert "Stop it, or choose another --data-dir" in result.stderr
        assert holder.poll() is None  # the first one keeps running
    finally:
        _stop(holder)


def test_the_refusal_writes_nothing_and_leaves_the_first_services_files(tmp_path):
    folder = tmp_path / "vitals"
    holder = _hold(folder, tmp_path / "home-a")
    try:
        before = _snapshot(folder)
        assert before, "the first service keeps its lock file in the folder"
        second_home = tmp_path / "home-b"
        second_home.mkdir()
        result = _run(folder, second_home)
        assert result.returncode != 0
        assert "already uses" in result.stderr
        # Not one file in the folder was added, changed or touched.
        assert _snapshot(folder) == before
        # The check ran before anything else: the refused service never made
        # its own identity either.
        assert list(second_home.iterdir()) == []
        with open(folder / vitals_server.DATA_DIR_LOCK_NAME) as f:
            assert f.read().strip() == str(holder.pid)
    finally:
        _stop(holder)


def test_after_the_first_is_killed_a_new_start_works(tmp_path):
    folder = tmp_path / "vitals"
    holder = _hold(folder, tmp_path / "home-a")
    os.kill(holder.pid, signal.SIGKILL)
    holder.wait(timeout=60)
    _stop(holder)
    # The killed service's lock file is still on disk, naming a dead pid.
    lock_file = folder / vitals_server.DATA_DIR_LOCK_NAME
    assert lock_file.read_text().strip() == str(holder.pid)
    fresh = _hold(folder, tmp_path / "home-b", did="did:web:fresh.localhost")
    try:
        assert lock_file.read_text().strip() == str(fresh.pid)
    finally:
        _stop(fresh)


def test_two_different_folders_both_start(tmp_path):
    first = _hold(tmp_path / "one", tmp_path / "home-a")
    try:
        second = _hold(tmp_path / "two", tmp_path / "home-b", did="did:web:two.localhost")
        try:
            assert first.poll() is None and second.poll() is None
        finally:
            _stop(second)
    finally:
        _stop(first)


def test_a_lock_file_with_no_pid_still_gives_a_plain_refusal(tmp_path):
    folder = tmp_path / "vitals"
    holder = _hold(folder, tmp_path / "home-a")
    try:
        # Someone emptied the lock file: the lock itself still holds.
        with open(folder / vitals_server.DATA_DIR_LOCK_NAME, "w"):
            pass
        result = _run(folder, tmp_path / "home-b")
        assert result.returncode != 0
        assert f"another vitals service already uses {folder}" in result.stderr
    finally:
        _stop(holder)
