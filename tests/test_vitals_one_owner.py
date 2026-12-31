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

POSIX = pytest.mark.skipif(os.name == "nt", reason="POSIX processes, SIGKILL and folder locks")

PACKAGE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(vouch.__file__)))

# Starts a vitals service on argv[1] and keeps it (and its lock) until stdin closes.
_HOLDER = r"""
import argparse, sys
from vouch.servers.vitals import server as vitals_server
parser = argparse.ArgumentParser()
vitals_server.add_arguments(parser)
args = parser.parse_args(["--data-dir", sys.argv[1], "--policy", sys.argv[2]] + sys.argv[3:])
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
args = parser.parse_args(["--data-dir", sys.argv[1], "--policy", sys.argv[2]] + sys.argv[3:])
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
    env["VOUCH_DIR"] = os.path.join(home, ".vouch")
    for name in (
        vitals_server.VITALS_REVOKE_TOKEN_ENV,
        vitals_server.VITALS_DATA_DIR_ENV,
        vitals_server.VITALS_HOST_ENV,
        "VOUCH_ED25519_SEED",
        "VOUCH_PRIVATE_KEY",
        "VOUCH_KEY_PASSPHRASE",
        "VOUCH_DID",
        "VOUCH_KEY",
    ):
        env.pop(name, None)
    return env


def _dev(did: str) -> List[str]:
    return ["--dev", "--did", did]


def _hold(folder, home, did="did:web:holder.localhost", flags=None) -> subprocess.Popen:
    holder = subprocess.Popen(
        [sys.executable, "-B", "-c", _HOLDER, str(folder), _policy()] + (flags or _dev(did)),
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


def _run(
    folder, home, did="did:web:second.localhost", flags=None, policy=None
) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", "-c", _RUN, str(folder), policy or _policy()] + (flags or _dev(did)),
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


@POSIX
def test_a_second_start_on_one_folder_is_refused_and_names_the_first(tmp_path):
    folder = tmp_path / "vitals"
    holder = _hold(folder, tmp_path / "home-a")
    try:
        result = _run(folder, tmp_path / "home-b")
        assert result.returncode != 0
        assert (
            f"another vitals service (pid {holder.pid} on its computer or in its container) "
            f"already uses {folder}"
        ) in result.stderr
        assert "Stop it, or choose another --data-dir" in result.stderr
        assert holder.poll() is None  # the first one keeps running
    finally:
        _stop(holder)


@POSIX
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
        assert list(second_home.iterdir()) == []
        with open(folder / vitals_server.DATA_DIR_LOCK_NAME) as f:
            assert f.read().strip() == f"pid:{holder.pid}"
    finally:
        _stop(holder)


@POSIX
def test_after_the_first_is_killed_a_new_start_works(tmp_path):
    folder = tmp_path / "vitals"
    holder = _hold(folder, tmp_path / "home-a")
    os.kill(holder.pid, signal.SIGKILL)
    holder.wait(timeout=60)
    _stop(holder)
    # The killed service's lock file is still on disk, naming a dead pid.
    lock_file = folder / vitals_server.DATA_DIR_LOCK_NAME
    assert lock_file.read_text().strip() == f"pid:{holder.pid}"
    fresh = _hold(folder, tmp_path / "home-b", did="did:web:fresh.localhost")
    try:
        assert lock_file.read_text().strip() == f"pid:{fresh.pid}"
    finally:
        _stop(fresh)


@POSIX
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


@POSIX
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


_CREATE = ["--create-identity", "--no-passphrase"]


@POSIX
def test_a_refused_start_makes_no_identity(tmp_path):
    folder = tmp_path / "vitals"
    holder = _hold(folder, tmp_path / "home-a")
    try:
        home = tmp_path / "home-b"
        home.mkdir()
        result = _run(folder, home, flags=_CREATE)
        assert result.returncode != 0
        assert "already uses" in result.stderr
        # --create-identity runs only after the folder is held: no keystore.
        assert not (home / ".vouch").exists()
    finally:
        _stop(holder)
    # The same start on a free folder does make one, so the check above means
    # something.
    home = tmp_path / "home-c"
    home.mkdir()
    fresh = _hold(tmp_path / "free", home, flags=_CREATE)
    try:
        assert os.listdir(str(home / ".vouch" / "keys"))
    finally:
        _stop(fresh)


@POSIX
def test_deleting_the_lock_file_does_not_let_a_second_service_in(tmp_path):
    folder = tmp_path / "vitals"
    holder = _hold(folder, tmp_path / "home-a")
    try:
        os.unlink(str(folder / vitals_server.DATA_DIR_LOCK_NAME))
        result = _run(folder, tmp_path / "home-b")
        assert result.returncode != 0
        assert f"another program keeps the data directory {folder} locked" in result.stderr
        assert holder.poll() is None
    finally:
        _stop(holder)


# The pid is read the same way on every system, so these run on Linux too.


def _pid_in(tmp_path, data: bytes):
    path = tmp_path / "lock"
    path.write_bytes(data)
    return vitals_server._lock_holder_pid(str(path))


def test_the_pid_is_read_from_the_current_layout(tmp_path):
    assert _pid_in(tmp_path, b"\npid:4182\n") == 4182


def test_the_pid_never_needs_byte_0(tmp_path):
    # On Windows byte 0 is the locked byte, which another process cannot read.
    assert _pid_in(tmp_path, b"Zpid:4182\n") == 4182


@pytest.mark.parametrize("data", [b"4182\n", b"182\n", b"", b"\n", b"\npid:\n", b"\npid:41x\n"])
def test_an_old_or_unclear_lock_file_gives_no_pid(tmp_path, data):
    # A 5.0.0 service wrote "4182" from byte 0; read from byte 1 that would
    # look like 182, so it is left out rather than guessed.
    assert _pid_in(tmp_path, data) is None


def test_a_missing_lock_file_gives_no_pid(tmp_path):
    assert vitals_server._lock_holder_pid(str(tmp_path / "none")) is None


def test_pid_1_is_left_out_of_the_message():
    assert "pid" not in vitals_server._in_use_message("/srv/vitals", 1)
    assert "pid" not in vitals_server._in_use_message("/srv/vitals", None)
    assert "(pid 4182 on its computer or in its container)" in vitals_server._in_use_message(
        "/srv/vitals", 4182
    )


# The policy editor (`vouch policy`, `vouch revoke`) locks the folder of the
# file it changes, the same way the vitals service holds its data directory.


def _policy_in(folder) -> str:
    folder.mkdir(mode=0o700, exist_ok=True)
    path = folder / "vouch-policy.json"
    path.write_text('{"version": 1, "heartbeat": {"vitalsService": {}}}')
    os.chmod(str(path), 0o600)
    return str(path)


@POSIX
def test_a_policy_kept_in_the_data_dir_is_refused_before_anything_is_written(tmp_path):
    folder = tmp_path / "vitals"
    policy = _policy_in(folder)
    home = tmp_path / "home"
    home.mkdir()
    result = _run(folder, home, policy=policy)
    assert result.returncode != 0
    assert f"{policy} is in the data directory {folder}" in result.stderr
    assert "`vouch policy` and `vouch revoke` could not change them" in result.stderr
    assert sorted(os.listdir(str(folder))) == ["vouch-policy.json"]
    assert list(home.iterdir()) == []


@POSIX
def test_a_policy_edit_in_the_folder_is_not_reported_as_a_vitals_service(tmp_path):
    from vouch.policy._edit import one_at_a_time

    folder = tmp_path / "vitals"
    edited = _policy_in(folder)
    with one_at_a_time(edited):  # a policy command is changing a file there
        result = _run(folder, tmp_path / "home")
    assert result.returncode != 0
    assert f"another program keeps the data directory {folder} locked" in result.stderr
    assert "another vitals service" not in result.stderr


@POSIX
def test_a_policy_edit_next_to_a_running_vitals_service_does_not_wait(tmp_path):
    import time

    from vouch.policy._edit import one_at_a_time

    policy = _policy_in(tmp_path / "policy")
    holder = subprocess.Popen(
        [sys.executable, "-B", "-c", _HOLDER, str(tmp_path / "vitals"), policy]
        + _dev("did:web:holder.localhost"),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=_env(str(tmp_path / "home")),
        cwd=PACKAGE_ROOT,
    )
    try:
        assert holder.stdout.readline().strip() == "started", holder.stderr.read()
        began = time.monotonic()
        with one_at_a_time(policy):
            pass
        assert time.monotonic() - began < 2
    finally:
        _stop(holder)
