"""One change at a time to a file that several programs share: the limit file,
the revoked list, the job counter, the MCP signer's record of epochs and the
audit trail, in Python, in the Rust core and in TypeScript.

A program is ended, or stopped for a while, at each step of its change: before
every call to the file system that names something in the folder. Then another
program makes its change. Every change that was said to be made has to be in the
file, and nobody may be locked out. tests/xlang/lock_steps.c does the stopping.
"""

import contextlib
import json
import mmap
import os
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from vouch.accountability.audit_trail import load_trail

from test_limit_file_shared import SDK_TS, _ts_command
from test_lock_after_a_crash import _UNSHARE, _child, _container

ROOT = Path(__file__).resolve().parents[1]
XLANG = ROOT / "tests" / "xlang"
# The store and the line that tests/xlang/lock_steps_runner.py and .ts count in.
_COUNTER = json.loads((ROOT / "test-vectors" / "job" / "counter.json").read_text("utf-8"))
STORE = _COUNTER["storeId"]
KEY = _COUNTER["steps"][0]["check"]["takes"][0]["keyHex"]
TRAIL = "audit.jsonl"
MISSING = "tests/test_lock_steps.py needs Linux and a C compiler"

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux") or shutil.which("cc") is None, reason=MISSING
)


@pytest.fixture(scope="session")
def shim(tmp_path_factory):
    made = tmp_path_factory.mktemp("shim") / "lock_steps.so"
    source = str(XLANG / "lock_steps.c")
    subprocess.run(["cc", "-shared", "-fPIC", "-o", str(made), source, "-ldl"], check=True)
    return made


@pytest.fixture
def folder(tmp_path):
    mine = tmp_path / "shared"
    mine.mkdir(mode=0o700)
    policy = {"version": 1, "target": "crm", "trust": {"roots": ["did:web:root.example"]}}
    (mine / "vouch-policy.json").write_text(json.dumps(policy))
    (mine / "vouch-policy.json").chmod(0o600)
    return mine


class Program:
    """A program that makes one change for each name it is given. ``own_boot``:
    in a container of its own, with the same host name, a boot id of its own
    and the folder at /shared. ``no_flock``: what it locks with ``flock`` holds no one else up."""

    def __init__(self, language, kind, folder, shim, *, own_boot=False, no_flock=False, boot=None):
        home = folder.parent / f"home-{uuid.uuid4().hex}"
        home.mkdir()
        self.count = home / "count"
        self.count.write_bytes(bytes(8))
        with self.count.open("r+b") as f:
            self.numbers = mmap.mmap(f.fileno(), 8)
        env = {k: v for k, v in os.environ.items() if not k.startswith("VOUCH_")}
        env.update(HOME=str(home), PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
        seen = "/shared" if own_boot else str(folder)
        env.update(LOCK_STEPS_COUNT=str(self.count), LOCK_STEPS_FOLDER=f"{seen}/")
        env["LD_PRELOAD"] = str(shim)
        if no_flock:
            env["LOCK_STEPS_NO_FLOCK"] = "1"
        cwd = None
        if language == "node":
            ts = _ts_command()
            if ts is None:
                pytest.skip("TypeScript needs node and npm ci in packages/sdk-ts")
            command, cwd = [*ts, str(XLANG / "lock_steps_runner.ts")], SDK_TS
        else:
            command = [sys.executable, str(XLANG / "lock_steps_runner.py")]
        command += [kind, seen]
        if own_boot:
            file = home / "boot"
            file.write_text(f"{uuid.uuid4()}\n" if boot is None else boot)
            command = _with_boot_id(file, folder, *command)
        self.outer = subprocess.Popen(
            command, env=env, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )
        self.told = b""
        assert self.answer(120) == "ready"
        self.pid = self.outer.pid
        if own_boot:
            # unshare has started a shell, and the shell has started the program.
            self.pid = _child(_child(self.pid))

    def ask(self, name, *, after=0, how=signal.SIGSTOP):
        """Make a change. With ``after``, act just before that many steps."""
        self.numbers[:] = struct.pack("ii", after, how)
        self.outer.stdin.write(f"{name}\n".encode())
        self.outer.stdin.flush()

    def answer(self, seconds=60):
        """What it said, or None when it stands still or has ended."""
        until = time.monotonic() + seconds
        while b"\n" not in self.told:
            assert time.monotonic() < until, "it does not answer"
            if select.select([self.outer.stdout], [], [], 0.001)[0]:
                more = os.read(self.outer.stdout.fileno(), 65536)
                if not more:
                    self.outer.wait()
                    return None
                self.told += more
            elif self.told == b"" and hasattr(self, "pid") and self._stopped():
                return None
        said, _, self.told = self.told.partition(b"\n")
        return said.decode()

    def _stopped(self):
        threads = Path(f"/proc/{self.pid}/task")
        with contextlib.suppress(OSError):
            return all(
                (each / "stat").read_text().rsplit(") ", 1)[1][0] == "T"
                for each in threads.iterdir()
            )
        return False

    def go_on(self):
        os.kill(self.pid, signal.SIGCONT)

    def end(self):
        self.outer.kill()
        self.outer.wait()
        self.outer.stdin.close()
        self.outer.stdout.close()


def _with_boot_id(file, folder, *command):
    """``command`` in a container where ``file`` holds the boot id."""
    whole = _container(folder, *command)
    inside = 'mount --bind "$0" /proc/sys/kernel/random/boot_id && exec "$@"'
    many = len(_UNSHARE)
    return [*whole[:many], "sh", "-c", inside, str(file), *whole[many:]]


def _own_boot_ids():
    if not sys.platform.startswith("linux") or shutil.which("unshare") is None:
        return False
    command = _with_boot_id("/dev/null", "/tmp", "true")
    return subprocess.run(command, capture_output=True).returncode == 0


own_boot = pytest.mark.skipif(not _own_boot_ids(), reason="cannot make a namespace here")


@pytest.fixture
def program(shim, folder):
    made = []

    def make(language, kind, **how):
        made.append(Program(language, kind, folder, shim, **how))
        return made[-1]

    yield make
    for each in made:
        each.end()


def _names(kind, folder):
    """The names of the changes that are in the file. For the job counter, how
    many there are."""
    with contextlib.suppress(FileNotFoundError):
        if kind == "limits":
            return set(json.loads((folder / "limits.json").read_text())["k"].split(","))
        if kind == "job":
            return json.loads((folder / STORE / "lines" / KEY / "count").read_text())["n"]
        if kind == "epochs":
            held = json.loads((folder / "authority-epochs.json").read_text())["epochs"]
            return {each["subject"][len("did:web:") : -len(".example")] for each in held}
        if kind == "trail":
            found = [entry.action for entry in load_trail(str(folder / TRAIL)).entries]
            assert len(found) == len(set(found))
            return set(found)
        held = json.loads((folder / "vouch-revoked.json").read_text())["revoked"]
        return {each["did"][len("did:web:") : -len(".example")] for each in held}
    return 0 if kind == "job" else set()


def _all_there(kind, folder, made, maybe=()):
    held = _names(kind, folder)
    if kind == "job":
        assert len(made) <= held <= len(made) + len(maybe)
    else:
        assert set(made) <= held <= set(made) | set(maybe)


def _locks(folder):
    return [*folder.rglob(".vouch-*.lock")]


def _aged(folder, seconds):
    for lock in _locks(folder):
        with contextlib.suppress(FileNotFoundError):
            os.utime(lock, (time.time() - seconds,) * 2)
    if seconds > 60:
        # The lock of the trail does not go by its age: a person deletes it.
        (folder / f"{TRAIL}.lock").unlink(missing_ok=True)
    for part in folder.glob(f"{TRAIL}.lock.*"):
        if ".turn." not in part.name:
            os.utime(part, (time.time() - 61,) * 2)


def _aged_without_a_name(folder):
    """A lock with nothing in it yet names no program, and goes after a minute."""
    for lock in _locks(folder):
        if not lock.read_text().endswith("\n"):
            os.utime(lock, (time.time() - 61,) * 2)


def _nothing_left(folder):
    left = [*_locks(folder), *folder.rglob("*.new"), *folder.rglob("*.tmp")]
    left += folder.glob(f"{TRAIL}.*")
    assert left == []


#: What is changed, the language of the program that is stopped, and of the other.
PAIRS = [
    ("limits", "python", "node"),
    ("limits", "node", "python"),
    ("limits", "node", "node"),
    ("limits", "python", "python"),
    ("job", "python", "node"),
    ("job", "node", "python"),
    ("job", "node", "node"),
    ("job", "python", "python"),
    ("revoked", "python", "node"),
    ("revoked", "node", "python"),
    ("revoked", "node", "node"),
    ("revoked", "core", "python"),
    ("revoked", "python", "core"),
    ("epochs", "python", "python"),
    ("trail", "python", "node"),
    ("trail", "node", "python"),
    ("trail", "node", "node"),
    ("trail", "python", "python"),
    ("trail", "core", "node"),
    ("trail", "node", "core"),
    ("trail", "core", "python"),
    ("trail", "python", "core"),
]
#: The files whose lock says in which container its program ran.
IN_CONTAINERS = ("limits", "job", "revoked")


def _start(program, language, kind, **how):
    if language == "core":
        language, kind = "python", "trail-core" if kind == "trail" else "core"
    return program(language, kind, **how)


def _each_step(first, second, kind, folder, seconds):
    """Stop ``first`` at each step of a change, and let ``second`` make one."""
    made, step = [], 0
    while True:
        step += 1
        first.ask(f"a{step}", after=step)
        said = first.answer()
        if said is None:
            _aged(folder, seconds)
            _aged_without_a_name(folder)
            second.ask(f"b{step}")
            assert second.answer() == "ok", step
            made.append(f"b{step}")
            _all_there(kind, folder, made, [f"a{step}"])
            first.go_on()
            assert first.answer() == "ok", step
            made.append(f"a{step}")
            _all_there(kind, folder, made)
            _nothing_left(folder)
            continue
        assert said == "ok"
        made.append(f"a{step}")
        _all_there(kind, folder, made)
        # There is a lock, a list of the folder, a read, a new file and more.
        assert step > 10
        return


@pytest.mark.parametrize("kind, one, other", PAIRS)
def test_a_program_stopped_at_any_step_loses_no_change(program, folder, kind, one, other):
    if kind == "epochs" and sys.version_info < (3, 10):
        pytest.skip("the epochs file is kept by the MCP signer server, which needs Python 3.10")
    if one != "node" and other == "node" and kind != "trail":
        pytest.skip("Node sees that the program runs, and waits: the next test has it")
    first = _start(program, one, kind, no_flock=True)
    second = _start(program, other, kind)
    _each_step(first, second, kind, folder, 61)


@own_boot
@pytest.mark.parametrize("kind, one, other", [p for p in PAIRS if p[0] in IN_CONTAINERS])
def test_the_same_with_a_boot_id_for_each_container(program, folder, kind, one, other):
    first = _start(program, one, kind, no_flock=True, own_boot=True)
    second = _start(program, other, kind, own_boot=True)
    _each_step(first, second, kind, folder, 3)


@pytest.mark.parametrize("kind, one, other", [pair for pair in PAIRS if pair[1] != pair[2]])
def test_a_program_ended_at_any_step_holds_no_one_up(program, folder, kind, one, other):
    second = _start(program, other, kind)
    made, maybe, step, said = [], [], 0, None
    while said is None:
        step += 1
        first = _start(program, one, kind)
        first.ask(f"a{step}", after=step, how=signal.SIGKILL)
        said = first.answer()
        first.end()
        (maybe if said is None else made).append(f"a{step}")
        _aged(folder, 3)
        _aged_without_a_name(folder)
        second.ask(f"b{step}")
        assert second.answer() == "ok", step
        made.append(f"b{step}")
        _all_there(kind, folder, made, maybe)
        _nothing_left(folder)
    assert said == "ok" and step > 10


def _dead_lock(folder, kind):
    """The lock file of a program that has ended, an hour old."""
    gone = subprocess.Popen(["true"])
    gone.wait()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    space = os.stat("/proc/self/ns/pid").st_ino
    line = folder / STORE / "lines" / KEY
    lock = line / ".vouch-job.lock" if kind == "job" else folder / ".vouch-revoked.lock"
    if kind == "trail":
        (folder / f"{TRAIL}.lock").write_text(f"{gone.pid}@{socket.gethostname()}")
        return
    if lock.parent.is_dir():
        lock.write_text(f"{gone.pid}@{socket.gethostname()}/{boot}/{space}/1/node/0\n")
        os.utime(lock, (time.time() - 3600,) * 2)


@pytest.mark.parametrize(
    "kind, one, other",
    [p for p in PAIRS if p[0] != "epochs" and "node" in p],
)
def test_two_programs_that_meet_a_lock_left_behind(program, folder, kind, one, other):
    """Both are stopped at one step after another, the second while the first
    stands still. The first goes on and ends its change before the second."""
    how = {"no_flock": True} if kind == "trail" else {}
    if one != other and kind != "trail":
        # In one container Node sees that a program in Python runs, and waits.
        if not _own_boot_ids():
            pytest.skip("cannot make a namespace here")
        how = {"own_boot": True, "no_flock": True}
    first = _start(program, one, kind, **how)
    second = _start(program, other, kind, **how)
    made, at, steps = [], 0, None
    first.ask("start")
    assert first.answer() == "ok"
    made.append("start")
    while steps is None or at < steps:
        at += 1
        for then in range(1 + at % 5, 60, 5):
            _dead_lock(folder, kind)
            first.ask(f"a{at}x{then}", after=at)
            said = first.answer()
            _aged(folder, 61)
            second.ask(f"b{at}x{then}", after=then)
            also = second.answer()
            _aged(folder, 61)
            if said is None:
                first.go_on()
                said = first.answer()
            else:
                steps = steps or at
            assert said == "ok", (at, then)
            if also is None:
                second.go_on()
                also = second.answer()
                past = False
            else:
                past = True
            assert also == "ok", (at, then)
            made += [f"a{at}x{then}", f"b{at}x{then}"]
            _all_there(kind, folder, made)
            _nothing_left(folder)
            if past:
                break
    assert at > 10


@pytest.mark.parametrize("kind", ["limits", "job", "revoked"])
def test_a_worker_thread_that_was_ended_holds_no_one_up_for_long(program, folder, kind):
    ts = _ts_command()
    if ts is None:
        pytest.skip("TypeScript needs node and npm ci in packages/sdk-ts")
    others = [program("python", kind), program("node", kind)]
    command = [*ts, str(XLANG / "lock_steps_runner.ts"), "worker", kind, str(folder)]
    parent = subprocess.Popen(command, cwd=SDK_TS, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert parent.stdout.readline() == b"ended\n"
        (lock,) = _locks(folder)
        assert lock.read_text().startswith(f"{parent.pid}@")
        assert lock.stat().st_mode & 0o777 == 0o644
        text = lock.read_text()
        for n, other in enumerate(others):
            lock.write_text(text)
            _aged(folder, 20)
            other.ask(f"early{n}")
            said = other.answer()
            assert str(lock) in said and "by itself a minute after it was made" in said
            _aged(folder, 61)
            other.ask(f"late{n}")
            assert other.answer() == "ok"
            _nothing_left(folder)
        assert parent.poll() is None
        _all_there(kind, folder, ["late0", "late1"])
    finally:
        parent.kill()
        parent.communicate()


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root reads any file")
@pytest.mark.parametrize("kind, language", [(p[0], p[1]) for p in PAIRS[:14:2]])
def test_a_lock_that_cannot_be_read_is_named_and_goes_in_the_end(program, folder, kind, language):
    other = _start(program, language, kind)
    other.ask("first")
    assert other.answer() == "ok"
    _dead_lock(folder, kind)
    (lock,) = _locks(folder)
    lock.chmod(0)
    _aged(folder, 20)
    other.ask("early")
    said = other.answer()
    assert said.startswith("error") and str(lock) in said
    _aged(folder, 61)
    other.ask("late")
    assert other.answer() == "ok"
    _all_there(kind, folder, ["first", "late"])
    _nothing_left(folder)


@own_boot
@pytest.mark.parametrize("language", ["python", "node"])
def test_a_lock_with_no_boot_id_is_not_judged_by_its_number(program, folder, language):
    """Its program may be one of another computer that shares the folder."""
    other = program(language, "limits", own_boot=True, boot="")
    other.ask("first")
    assert other.answer() == "ok"
    space = os.stat(f"/proc/{other.pid}/ns/pid").st_ino
    lock = folder / ".vouch-revoked.lock"
    lock.write_text(f"4194000@{socket.gethostname()}//{space}/1/node/0\n")
    _aged(folder, 20)
    other.ask("early")
    assert "by itself a minute after it was made" in other.answer()
    _aged(folder, 61)
    other.ask("late")
    assert other.answer() == "ok"
    _all_there("limits", folder, ["first", "late"])


@pytest.mark.parametrize("kind", ["limits", "job", "revoked", "trail"])
def test_many_programs_meet_one_lock_left_behind(program, folder, kind):
    """None of them is turned away, and every change is in the file."""
    everyone = [program(("node", "python")[n % 2], kind) for n in range(8)]
    everyone[0].ask("start")
    assert everyone[0].answer() == "ok"
    made = ["start"]
    for turn in range(6):
        _dead_lock(folder, kind)
        for n, each in enumerate(everyone):
            each.ask(f"p{n}x{turn}")
        assert [each.answer() for each in everyone] == ["ok"] * len(everyone)
        made += [f"p{n}x{turn}" for n in range(len(everyone))]
        _all_there(kind, folder, made)
    _nothing_left(folder)


def test_twenty_programs_all_get_their_turn(program, folder):
    everyone = [program(("node", "python")[n % 2], "limits") for n in range(20)]
    for turn in range(5):
        for n, each in enumerate(everyone):
            each.ask(f"p{n}x{turn}")
        assert [each.answer() for each in everyone] == ["ok"] * len(everyone)
    _all_there("limits", folder, [f"p{n}x{turn}" for n in range(20) for turn in range(5)])
    _nothing_left(folder)
