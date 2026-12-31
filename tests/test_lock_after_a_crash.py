"""The lock file that keeps changes to one folder apart, when a program that
held it ends without letting go or forks while it holds it: the limit file and
the revoked list, in Python, in the Rust core and in TypeScript.

A container is a program in its own namespaces for process numbers, mounts and
the host name, on the same kernel. Every folder and HOME here is temporary.
"""

import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from vouch.limit_store import FileLimitStore, LimitStoreError

from test_limit_file_shared import SDK_TS, _ts, _ts_command

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "tests" / "xlang" / "limit_file_runner.ts"
LOCK = ".vouch-revoked.lock"
AGENT = "did:web:agent.example"
_UNSHARE = ["unshare", "-Urpf", "--mount-proc", "--uts", "--kill-child"]
#: A root folder of its own, with everything here in it and the folder that is
#: shared at /shared. A shell waits for the program: unshare ends with the
#: first program it starts, also when that one is only stopped.
_ROOT_FOLDER = """
set -e
shared=$1 here=$PWD
shift
mount -t tmpfs none /mnt
for each in /*; do
  if [ -L "$each" ]; then cp -P "$each" /mnt/; continue; fi
  if [ ! -d "$each" ] || [ "$each" = /mnt ]; then continue; fi
  mkdir "/mnt$each"
  mount --rbind "$each" "/mnt$each"
done
mkdir /mnt/shared
mount --bind "$shared" /mnt/shared
exec chroot /mnt sh -c 'cd "$0"; "$@"; exit $?' "$here" "$@"
"""

pytestmark = pytest.mark.skipif(not hasattr(os, "fork"), reason="there is no fork")


def _container(folder, *command):
    """``command`` in a container of its own, with ``folder`` at /shared."""
    return [*_UNSHARE, "sh", "-c", _ROOT_FOLDER, "sh", str(folder), *map(str, command)]


def _containers() -> bool:
    if not sys.platform.startswith("linux") or shutil.which("unshare") is None:
        return False
    return subprocess.run(_container("/tmp", "true"), capture_output=True).returncode == 0


container = pytest.mark.skipif(not _containers(), reason="cannot make a namespace here")


@pytest.fixture
def folder(tmp_path):
    mine = tmp_path / "limits"
    mine.mkdir(mode=0o700)
    return mine


@pytest.fixture
def env(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    kept = {k: v for k, v in os.environ.items() if not k.startswith("VOUCH_")}
    return {**kept, "HOME": str(home), "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}


def _python(folder, name, code, *args):
    """Python ``code`` in a container with the host name ``name``."""
    named = "import socket, sys\nsocket.sethostname(sys.argv.pop(1))\n"
    return _container(folder, sys.executable, "-c", named + code, name, *args)


def _aged(file, seconds):
    then = time.time() - seconds
    os.utime(file, (then, then))


def _child(pid):
    found = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    return int(found[0]) if found else 0


def _inner(outer):
    """The program inside the container that ``outer`` started."""
    until = time.monotonic() + 30
    while time.monotonic() < until and outer.poll() is None:
        with contextlib.suppress(OSError):
            shell = _child(outer.pid)
            # The first shell sets the container up, and becomes the second.
            if shell and b"mount" not in Path(f"/proc/{shell}/cmdline").read_bytes():
                program = _child(shell)
                if program:
                    return program
        time.sleep(0.01)
    raise AssertionError("the container did not start")


@contextlib.contextmanager
def _stopped_in_a_change(command, folder, new_file, env, cwd=None):
    """Run ``command``, which changes a file in ``folder`` again and again, in
    a container, and stop it in the middle of a change. Gives its number."""
    outer = subprocess.Popen(command, env=env, cwd=cwd)
    try:
        inner = _inner(outer)
        until = time.monotonic() + 90
        while True:
            assert outer.poll() is None and time.monotonic() < until
            os.kill(inner, signal.SIGSTOP)
            time.sleep(0.01)
            with contextlib.suppress(FileNotFoundError):
                if (folder / LOCK).read_text().endswith("\n") and list(folder.glob(new_file)):
                    break
            os.kill(inner, signal.SIGCONT)
            time.sleep(0.002)
        yield inner
    finally:
        # Killing it ends the program inside too (--kill-child).
        outer.kill()
        outer.wait()


def _end(inner):
    os.kill(inner, signal.SIGKILL)
    until = time.monotonic() + 30
    while os.path.exists(f"/proc/{inner}") and time.monotonic() < until:
        time.sleep(0.01)


_COUNTING = """
import time
from vouch.limit_store import FileLimitStore

store = FileLimitStore("/shared/limits.json")
n = 0
while store.swap("mine", None if n == 0 else str(n - 1), str(n), None):
    n += 1
    time.sleep(0.005)
"""

_ONE_CHANGE = """
from vouch.limit_store import FileLimitStore

store = FileLimitStore("/shared/limits.json", wait_seconds=float(sys.argv[1]))
print(store.swap("k", "0", "1", None))
"""


def _one_change(folder, name, env, wait=8):
    command = _python(folder, name, _ONE_CHANGE, wait)
    done = subprocess.run(command, env=env, capture_output=True, text=True)
    return done.stdout.strip() or done.stderr.strip().splitlines()[-1]


def _typescript_counting(folder, many):
    """A container in which the TypeScript store changes a file."""
    command = _ts_command()
    if command is None:
        pytest.skip("TypeScript needs node and npm ci in packages/sdk-ts")
    steps = [
        {
            "op": "swap",
            "path": "/shared/limits.json",
            "key": "mine",
            "old": str(n - 1),
            "new": str(n),
        }
        for n in range(200_000)
    ]
    # The first count has nothing before it.
    steps[0]["old"] = None
    many.write_text(json.dumps(steps))
    return _container(folder, *command, RUNNER, many, f"{many}.out")


# -- a program that forks while it holds the folder ----------------------------------


def _sleeper(wait_on):
    """A forked child that does nothing until the test is over."""
    pid = os.fork()
    if pid == 0:
        os.read(wait_on, 1)
        os._exit(0)
    return pid


@pytest.fixture
def children():
    """Make sleeping children; they end with the test."""
    read, write = os.pipe()
    made = []

    def make():
        made.append(_sleeper(read))

    yield make
    for pid in made:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    os.close(read)
    os.close(write)


def test_a_forked_child_keeps_no_hold_on_the_limit_file(folder, children):
    path = folder / "limits.json"
    store = FileLimitStore(path)
    stop = threading.Event()
    counted = []

    def write():
        while not stop.is_set():
            n = len(counted)
            assert store.swap("mine", None if n == 0 else str(n - 1), str(n), None)
            counted.append(n)

    writer = threading.Thread(target=write)
    writer.start()
    try:
        for _ in range(60):
            children()
            time.sleep(0.003)
    finally:
        stop.set()
        writer.join()
    # The children still run, and hold no one up.
    assert FileLimitStore(path, wait_seconds=1).swap("k", None, "one", None)


def test_a_forked_child_keeps_no_hold_on_a_policy_folder(folder, children, monkeypatch):
    from vouch.policy import _edit

    monkeypatch.setattr(_edit, "LOCK_SECONDS", 1.0)
    file = str(folder / "vouch-policy.json")
    with _edit.one_at_a_time(file):
        children()
    with _edit.one_at_a_time(file):
        pass


def test_a_forked_child_never_lets_go_of_its_parents_lock(folder):
    """It may not write the file either: the parent is changing it."""
    import fcntl

    from vouch.exceptions import PolicyError
    from vouch.policy import _edit

    file = folder / "vouch-policy.json"
    held = _edit.one_at_a_time(str(file))
    held.__enter__()
    child = os.fork()
    if child == 0:
        code = 1
        try:
            _edit.replace_text(str(file), "{}")
        except PolicyError:
            code = 7
        held.__exit__(None, None, None)
        os._exit(code)
    _, status = os.waitpid(child, 0)
    assert os.WEXITSTATUS(status) == 7
    assert (folder / LOCK).exists() and not file.exists()
    other = os.open(folder, os.O_RDONLY)
    with pytest.raises(BlockingIOError):
        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.close(other)
    _edit.replace_text(str(file), "{}")
    held.__exit__(None, None, None)
    assert [p.name for p in folder.iterdir()] == ["vouch-policy.json"]


# -- a container that ends in the middle of a change ---------------------------------


@container
@pytest.mark.parametrize("name", ["first", "second"])
def test_the_next_container_goes_on_after_one_that_was_killed(folder, env, name):
    path = folder / "limits.json"
    assert FileLimitStore(path).swap("k", None, "0", None)
    command = _python(folder, "first", _COUNTING)
    with _stopped_in_a_change(command, folder, "*.new", env) as inner:
        _end(inner)
        assert (folder / LOCK).exists()
        # With the same host name or a new one, and long before a minute is over.
        assert _one_change(folder, name, env) == "True"
    assert FileLimitStore(path).read("k") == "1"
    assert not (folder / LOCK).exists()


@container
@pytest.mark.parametrize("name", ["first", "second"])
def test_a_live_writer_in_another_container_keeps_its_turn(folder, env, tmp_path, name):
    path = folder / "limits.json"
    assert FileLimitStore(path).swap("k", None, "0", None)
    command = _python(folder, "first", _COUNTING)
    with _stopped_in_a_change(command, folder, "*.new", env) as inner:
        lock = folder / LOCK
        text = lock.read_text()
        _aged(lock, 3 * 86_400)
        assert "locked. Nothing was changed" in _one_change(folder, name, env, wait=1)
        with pytest.raises(LimitStoreError, match="locked. Nothing was changed"):
            FileLimitStore(path, wait_seconds=1).swap("k", "0", "1", None)
        if _ts_command() and shutil.which("flock", path="/usr/bin:/bin"):
            swap = {"op": "swap", "path": str(path), "key": "k", "old": "0", "new": "1"}
            assert "locked. Nothing was changed" in _ts([swap], tmp_path)[0]["error"]
        assert lock.read_text() == text
        # It goes on with the change it was making, and with the next ones.
        before = FileLimitStore(path).read("mine")
        os.kill(inner, signal.SIGCONT)
        until = time.monotonic() + 30
        while FileLimitStore(path).read("mine") == before:
            assert time.monotonic() < until
            time.sleep(0.01)
        assert FileLimitStore(path).swap("k", "0", "1", None)


@container
def test_typescript_goes_on_after_a_python_container_that_was_killed(folder, env, tmp_path):
    path = folder / "limits.json"
    assert FileLimitStore(path).swap("k", None, "0", None)
    command = _python(folder, "first", _COUNTING)
    with _stopped_in_a_change(command, folder, "*.new", env) as inner:
        _end(inner)
        swap = {"op": "swap", "path": str(path), "key": "k", "old": "0", "new": "1"}
        if not shutil.which("flock", path="/usr/bin:/bin"):
            _aged(folder / LOCK, 660)
        assert _ts([swap], tmp_path) == [{"swapped": True}]
    assert FileLimitStore(path).read("k") == "1"


@container
def test_a_typescript_container_that_was_killed_holds_no_one_up_after_ten_minutes(
    folder, env, tmp_path
):
    path = folder / "limits.json"
    assert FileLimitStore(path).swap("k", None, "0", None)
    swap = {"op": "swap", "path": str(path), "key": "k"}
    many = tmp_path / "many.json"
    command = _typescript_counting(folder, many)
    for old, ts in (("0", False), ("1", True)):
        with _stopped_in_a_change(command, folder, "*.new", env, cwd=SDK_TS) as inner:
            _end(inner)
            lock = folder / LOCK
            new = str(int(old) + 1)
            # It may still run, as far as anyone can tell.
            _aged(lock, 540)
            with pytest.raises(LimitStoreError, match="by itself 10 minutes after") as no:
                FileLimitStore(path, wait_seconds=0.5).swap("k", old, new, None)
            assert str(lock) in str(no.value)
            _aged(lock, 660)
            if ts:
                assert _ts([{**swap, "old": old, "new": new}], tmp_path) == [{"swapped": True}]
            else:
                assert _one_change(folder, "second", env) == "True"
        assert FileLimitStore(path).read("k") == new
        assert not lock.exists()
        # The next one goes on from the count this one reached.
        reached = json.loads(path.read_text()).get("mine")
        if reached is not None:
            steps = json.loads(many.read_text())[int(reached) + 1 :]
            many.write_text(json.dumps(steps))


# -- vouch revoke ----------------------------------------------------------------------

_REVOKING = """
from vouch.policy import revoke, unrevoke

while True:
    revoke("did:web:other.example", policy="/shared/vouch-policy.json")
    unrevoke("did:web:other.example", policy="/shared/vouch-policy.json")
"""


@container
@pytest.mark.parametrize("name", ["first", "second"])
def test_vouch_revoke_goes_on_after_a_writer_that_was_killed(folder, env, name):
    policy = folder / "vouch-policy.json"
    policy.write_text(
        json.dumps({"version": 1, "target": "crm", "trust": {"roots": ["did:web:root.example"]}})
    )
    policy.chmod(0o600)
    command = _python(folder, "first", _REVOKING)
    with _stopped_in_a_change(command, folder, "*.tmp", env) as inner:
        _end(inner)
        assert (folder / LOCK).exists()
        cli = "from vouch.cli import main\nsys.exit(main())"
        done = subprocess.run(
            _python(folder, name, cli, "revoke", AGENT, "--policy", "/shared/vouch-policy.json"),
            env=env,
            capture_output=True,
            text=True,
        )
        assert done.returncode == 0, done.stderr
    held = json.loads((folder / "vouch-revoked.json").read_text())
    assert AGENT in [entry.get("did") for entry in held["revoked"]]
    assert not (folder / LOCK).exists()
