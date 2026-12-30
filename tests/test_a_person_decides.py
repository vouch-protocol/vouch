"""Only a person decides what a signed call that cannot be signed does.

It is refused. Only the computer's admin account can let such calls run
unsigned, with a file only it can write; ``vouch unsigned run`` prints the
one line to run with ``sudo``. When no identity is saved at all, the person
at the terminal is asked once whether to make one, and on a typed yes it is
made in the same process.

The terminal tests run the agent on a pseudo-terminal of its own, with a
throwaway ``VOUCH_DIR`` and a stand-in for ``/etc/vouch``, and type the
answers. No test reads the real ``/etc/vouch``.
"""

import io
import json
import os
import re
import select
import shlex
import stat
import subprocess
import sys
import time
import warnings

import pytest

from vouch import _person
from vouch.cli import main
from vouch.keys import generate_identity

_TERMINAL = pytest.mark.skipif(
    os.name != "posix" or not hasattr(os, "fork"), reason="needs a POSIX pseudo-terminal"
)


def _first_namespace(folder) -> str:
    """A folder that stands in for ``/proc/self`` of this test's program,
    running as its own user in the computer's own user namespace."""
    (folder / "ns").mkdir(parents=True, exist_ok=True)
    uid = os.getuid() if os.name == "posix" else 0
    (folder / "uid_map").write_text("0 0 4294967295\n")
    (folder / "status").write_text(f"Name:\tpython\nPid:\t{os.getpid()}\nUid:\t{uid}\n")
    if hasattr(os, "symlink"):
        os.symlink("user:[4026531837]", folder / "ns" / "user")
    return str(folder)


def _fs_of(path) -> int:
    """What the /proc check finds for the filesystem ``path`` is on: with it
    as ``PROC_SUPER_MAGIC``, files there stand in for /proc's own."""
    if not _person._LINUX:
        return _person.PROC_SUPER_MAGIC
    fd = os.open(str(path), os.O_RDONLY)
    try:
        return _person._fs_type(fd)
    finally:
        os.close(fd)


@pytest.fixture
def admin_folder(monkeypatch, tmp_path):
    """This test's stand-in for /etc/vouch, not made yet, with the test's own
    user as the admin account, in the computer's own user namespace."""
    root = tmp_path / "etc-vouch"
    monkeypatch.setattr(_person, "ADMIN_FOLDER", str(root))
    monkeypatch.setattr(_person, "ADMIN_UID", os.getuid())
    proc_self = _first_namespace(tmp_path / "proc")
    monkeypatch.setattr(_person, "PROC_SELF", proc_self)
    monkeypatch.setattr(_person, "PROC_SUPER_MAGIC", _fs_of(proc_self))
    return root


def _clean_env(vouch_dir) -> dict:
    env = {
        k: v
        for k, v in os.environ.items()
        if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT") and k != "CI"
    }
    env.update(VOUCH_DIR=str(vouch_dir), HOME=str(vouch_dir.parent), PYTHONUNBUFFERED="1")
    return env


def at_terminal(args, env, steps, timeout=30.0, cwd=None, after=None):
    """Run ``python args`` on a pseudo-terminal of its own: stdin, stdout and
    stderr are the terminal, and it leads its session. ``steps`` is a list of
    (text to wait for, what to type then: bytes, a function of all written so
    far that returns them, or None). Returns (exit code, all it wrote, how
    many seconds after the start each step's text came). ``after``, a list,
    gets the terminal's settings once the program has ended."""
    import fcntl
    import termios

    master, slave = os.openpty()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # fork in a process with threads
        pid = os.fork()
    if pid == 0:  # pragma: no cover - the child
        try:
            os.close(master)
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            for fd in (0, 1, 2):
                os.dup2(slave, fd)
            if cwd:
                os.chdir(cwd)
            os.execve(sys.executable, [sys.executable, *args], env)
        finally:
            os._exit(127)
    out, seen, came, steps, status = b"", 0, [], list(steps), None
    started = time.monotonic()
    try:
        while time.monotonic() - started < timeout:
            if steps:
                at = out.find(steps[0][0].encode(), seen)
                if at >= 0:
                    seen = at + len(steps[0][0])
                    came.append(time.monotonic() - started)
                    typed = steps.pop(0)[1]
                    if callable(typed):
                        typed = typed(out.decode(errors="replace"))
                    if typed:
                        os.write(master, typed)
                    continue
            if select.select([master], [], [], 0.05)[0]:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    chunk = b""
                if chunk:
                    out += chunk
                    continue
            if status is None:
                done, ended = os.waitpid(pid, os.WNOHANG)
                if done:
                    status = ended
            if status is not None and not select.select([master], [], [], 0)[0]:
                break
    finally:
        if status is None:
            for _ in range(100):
                done, ended = os.waitpid(pid, os.WNOHANG)
                if done:
                    status = ended
                    break
                time.sleep(0.05)
            else:  # pragma: no cover - stuck
                os.kill(pid, 9)
                _, status = os.waitpid(pid, 0)
        if after is not None:
            after.append(termios.tcgetattr(slave))
        os.close(master)
        os.close(slave)
    assert not steps, f"never saw {steps[0][0]!r} in:\n{out.decode(errors='replace')}"
    return os.waitstatus_to_exitcode(status), out.decode(errors="replace"), came


# -- vouch unsigned -----------------------------------------------------------

_POSIX = pytest.mark.skipif(
    os.name != "posix" or _person.USER_NAME is None, reason="the admin file is POSIX"
)


def _printed(capsys):
    return capsys.readouterr()


@_POSIX
def test_vouch_unsigned_says_refuse_by_default_and_names_the_file(admin_folder, capsys):
    assert main(["unsigned"]) == 0
    out, err = _printed(capsys)
    assert out == "refuse\n" and "is refused and does not run (the default)" in err
    assert _person.unsigned_calls_path() in err and "only the admin account" in err
    assert not admin_folder.exists()


@_POSIX
def test_vouch_unsigned_run_prints_the_line_for_the_admin_and_changes_nothing(admin_folder, capsys):
    """It needs no terminal and changes nothing: it prints the one line to
    run with sudo. That line, run (here without sudo, the test's user being
    the admin account), makes the file, and calls run unsigned."""
    assert main(["unsigned", "run"]) == 0
    out, err = _printed(capsys)
    [line] = out.splitlines()
    assert line.startswith("sudo sh -c ") and "admin password" in err, (out, err)
    assert not admin_folder.exists()
    sudo, *command = shlex.split(line)
    assert sudo == "sudo" and command[:2] == ["sh", "-c"]
    subprocess.run(command, check=True, timeout=30)
    path = _person.unsigned_calls_path()
    assert open(path).read() == "run\n" and _person.unsigned_calls() == "run"
    assert stat.S_IMODE(os.stat(path).st_mode) & 0o022 == 0
    assert main(["unsigned", "run"]) == 0
    assert "on already" in _printed(capsys).err
    assert main(["unsigned"]) == 0
    assert _printed(capsys).out == "run\n"


@_POSIX
def test_vouch_unsigned_refuse_prints_the_line_that_removes_the_file(admin_folder, capsys):
    assert main(["unsigned", "refuse"]) == 0
    out, err = _printed(capsys)
    assert out == "" and "off already" in err, (out, err)
    subprocess.run(shlex.split(_sudo_line(capsys))[1:], check=True, timeout=30)
    assert _person.unsigned_calls() == "run"
    assert main(["unsigned", "refuse"]) == 0
    out, err = _printed(capsys)
    [line] = out.splitlines()
    assert line == f"sudo rm -f {shlex.quote(_person.unsigned_calls_path())}", line
    assert "admin password" in err
    subprocess.run(shlex.split(line)[1:], check=True, timeout=30)
    assert _person.unsigned_calls() == "refuse"


@_POSIX
@pytest.mark.parametrize(
    "where", ["file", "unsigned-calls", "top", "others can change unsigned-calls"]
)
def test_vouch_unsigned_prints_no_admin_line_that_could_go_through_a_link(
    admin_folder, capsys, tmp_path, where
):
    """A link at the file or at either folder, or a folder others can
    change: a line run as the admin account could write or remove through
    it, so none is printed, and it says what is wrong."""
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "unsigned-calls").mkdir(parents=True)
    victim = elsewhere / "unsigned-calls" / _person.USER_NAME
    victim.write_text("keep me\n")
    path = _person.unsigned_calls_path()
    if where == "top":
        os.symlink(elsewhere, admin_folder)
    else:
        os.makedirs(os.path.dirname(path))
        for made in (str(admin_folder), os.path.dirname(path)):
            os.chmod(made, 0o755)
        if where == "file":
            os.symlink(victim, path)
        elif where == "unsigned-calls":
            os.rmdir(os.path.dirname(path))
            os.symlink(elsewhere / "unsigned-calls", os.path.dirname(path))
        else:
            os.chmod(os.path.dirname(path), 0o777)
    for choice, code in (("run", 1), ("refuse", 0)):
        assert main(["unsigned", choice]) == code
        out, err = _printed(capsys)
        if choice == "refuse" and where == "others can change unsigned-calls":
            assert "off already" in err, err
            continue
        assert out == "" and "is not used" in err and "prints no line" in err, (out, err)
    assert victim.read_text() == "keep me\n" and _person.unsigned_calls() == "refuse"


def _sudo_line(capsys) -> str:
    assert main(["unsigned", "run"]) == 0
    return _printed(capsys).out.strip()


def test_vouch_unsigned_run_on_a_system_without_a_user_list_says_it_cannot(monkeypatch, capsys):
    monkeypatch.setattr(_person, "USER_NAME", None)
    assert main(["unsigned", "run"]) == 1
    assert "always refused" in _printed(capsys).err
    assert main(["unsigned"]) == 0
    out, err = _printed(capsys)
    assert out == "refuse\n" and "always refused" in err


def test_vouch_unsigned_has_no_flag_that_turns_it_on(capsys):
    for flag in ("--yes", "-y", "--force"):
        with pytest.raises(SystemExit):
            main(["unsigned", "run", flag])
    capsys.readouterr()


# -- the question when no identity is saved ------------------------------------

_QUESTION = "Create one now and carry on? [y/N] "

#: An agent with signed functions. Its first argument says what it does; each
#: call prints RESULT or REFUSED, with what it got.
_AGENT = r"""
import asyncio, json, logging, os, signal, subprocess, sys, termios, threading, time, tty
import vouch
from vouch import _person
from vouch.keys import KeyManager, generate_identity

_person.ADMIN_FOLDER = os.environ["TEST_ADMIN_FOLDER"]  # never the real /etc/vouch
_person.ADMIN_UID = os.getuid()
if os.environ.get("TEST_PROC_SELF"):  # stands in for /proc/self: its status names this program
    _person.PROC_SELF = os.environ["TEST_PROC_SELF"]
    with open(os.path.join(_person.PROC_SELF, "status"), "w") as f:
        f.write("Pid:\t%d\nUid:\t%d\n" % (os.getpid(), os.getuid()))
_person.CONTAINER_FILES = _person.CONTAINER_VARIABLES = ()  # the test's terminal has a person
_person.PROC_SUPER_MAGIC = int(os.environ.get("TEST_PROC_MAGIC", _person.PROC_SUPER_MAGIC))
_person.ASK_SECONDS = float(os.environ.get("ASK_SECONDS", "60"))
started = []
_popen = subprocess.Popen.__init__


def _tracked(self, *args, **kwargs):
    started.append(args)
    _popen(self, *args, **kwargs)


subprocess.Popen.__init__ = _tracked


@vouch.signed
def pay(to):
    return "paid " + to


printing = threading.Lock()  # two threads print whole lines, never mixed


def call(*args):
    started = time.monotonic()
    try:
        out = "RESULT " + pay(*args)
    except Exception as e:
        out = "REFUSED " + str(e)
    took = time.monotonic() - started
    with printing:
        print(out, f"after {took:.1f}s", flush=True)
        if os.environ.get("TEST_RESULTS"):  # each call as one record, apart from the terminal
            with open(os.environ["TEST_RESULTS"], "a") as f:
                f.write(json.dumps({"said": out, "seconds": took}) + "\n")


mode = sys.argv[1]
if mode == "twice":
    call("bob")
    call("ann")
elif mode == "reset":  # the identity made is the one a new look opens
    call("bob")
    call("ann")
    vouch.autosign.reset_default_signer()  # the next call looks again
    call("cid")
    print("PROGRAMS STARTED", len(started), flush=True)
elif mode in ("raw", "cbreak"):  # a full-screen program reads each key itself
    before = termios.tcgetattr(0)
    (tty.setraw if mode == "raw" else tty.setcbreak)(0)
    try:
        call("bob")
    finally:
        termios.tcsetattr(0, termios.TCSANOW, before)
elif mode == "background":  # a job sent to the background of the terminal
    child = os.fork()
    if child == 0:
        os.setpgid(0, 0)
        call("bob")
        os._exit(0)
    os.waitpid(child, 0)
elif mode == "locked":
    KeyManager().save_identity(generate_identity(), password="correct horse")
    call("bob")
elif mode == "threads":
    threads = [threading.Thread(target=call, args=(n,)) for n in ("bob", "ann")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
elif mode == "signal":
    signal.signal(signal.SIGALRM, lambda number, frame: call("bob"))
    signal.setitimer(signal.ITIMER_REAL, 0.01)
    time.sleep(1)
    call("ann")
elif mode == "log":
    class Signs(logging.Handler):
        def emit(self, record):
            call("from the log")

    logging.getLogger("vouch.autosign").addHandler(Signs())
    call("bob")
elif mode == "async":
    @vouch.signed
    async def book(day):
        return "booked " + day

    async def main():
        ticks = [0]

        async def ticker():
            while True:
                await asyncio.sleep(0.01)
                ticks[0] += 1
                if ticks[0] % 10 == 0:
                    print(f"TICK {ticks[0]}", flush=True)

        running = asyncio.ensure_future(ticker())
        try:
            print("RESULT " + await book("mon"), flush=True)
        except Exception as e:
            print("REFUSED " + str(e), flush=True)
        running.cancel()

    asyncio.run(main())
elif mode == "reader":  # the program reads the terminal too, on a thread, as a chat input does
    def chat():
        while True:
            line = os.read(0, 4096)
            print("CHAT-GOT", repr(line), flush=True)
            if not line:
                return

    threading.Thread(target=chat, daemon=True).start()
    if sys.argv[2] == "async":
        @vouch.signed
        async def book(day):
            return "booked " + day

        async def main():
            began = time.monotonic()
            try:
                out = "RESULT " + await book("mon")
            except Exception as e:
                out = "REFUSED " + str(e)
            print(out, f"after {time.monotonic() - began:.1f}s", flush=True)

        asyncio.run(main())
    else:
        call("bob")
print("DONE", flush=True)
"""


@pytest.fixture
def agent(tmp_path):
    """The agent script, and a clean environment: a throwaway VOUCH_DIR with
    nothing saved, its own stand-in for /etc/vouch, no VOUCH_ variables and
    no CI."""
    script = tmp_path / "agent.py"
    script.write_text(_AGENT)
    env = _clean_env(tmp_path / "vouch")
    env["TEST_ADMIN_FOLDER"] = str(tmp_path / "etc-vouch")
    return str(script), env, tmp_path / "vouch"


def _at_once(result):
    """The call came back at once, with no question waited for: well under
    a second even on a busy machine (a question waits 60)."""
    found = re.search(r"after ([0-9.]+)s", result)
    assert found, result
    return float(found.group(1)) < 1.0


def _results(said):
    """What each call printed, in order. Another thread's line may start
    right after the question, on the question's own line."""
    return [r.strip() for r in re.findall(r"(?:RESULT|REFUSED) [^\r\n]*", said)]


@_TERMINAL
def test_a_typed_yes_makes_the_identity_as_vouch_init_does_and_the_call_signs(agent):
    """A typed y makes the identity in this process, as ``vouch init`` makes
    it with no passphrase: no passphrase is asked for, and its lock goes to
    the OS vault (the test's stand-in). A short note says what was saved,
    where, which vault keeps its lock, and that a copy opens only here. The call
    signs and later calls sign too, with no second question, and so does one
    after a reset, which opens the saved identity. No other program starts."""
    from vouch.keys import KeyManager

    script, env, vouch_dir = agent
    code, said, _ = at_terminal([script, "reset"], env, [(_QUESTION, b"y\n"), ("DONE", None)])
    assert code == 0, said
    assert "No Vouch Protocol identity is saved on this computer, so pay can't be signed" in said
    assert "✅ New identity did:key:" in said, said
    assert "Its lock is kept in the Secret Service (your desktop keyring), so it" in said, said
    assert "passphrase for" not in said and "You're set up" not in said, said
    results = [r.split(" after")[0] for r in _results(said)]
    assert results == ["RESULT paid bob", "RESULT paid ann", "RESULT paid cid"], said
    assert said.count(_QUESTION) == 1 and "PROGRAMS STARTED 0" in said, said
    saved = list((vouch_dir / "keys").glob("*.json"))
    assert saved and stat.S_IMODE(os.stat(saved[0]).st_mode) == 0o600
    # No key file in the clear next to it, as `vouch init` writes none.
    assert not list((vouch_dir / "keyfiles").glob("*.json"))
    flat = said.replace("\r", "").replace("\n", "")
    assert f"A copy of {saved[0]} opens only here, for you." in flat, said
    keystore = KeyManager(key_dir=str(vouch_dir / "keys"))
    [did] = [entry["did"] for entry in keystore.list_identities()]
    assert not keystore.is_locked(did)


@_TERMINAL
def test_a_yes_locks_the_new_identity_with_vouch_key_passphrase_when_it_is_set(agent):
    """As ``vouch init`` does without questions: with ``VOUCH_KEY_PASSPHRASE``
    set, the new identity is locked with it, the note says so and names the
    one file to back up, and the call after a reset opens it with that
    passphrase. Before: the key was saved with no passphrase."""
    from vouch.keys import KeyManager

    script, env, vouch_dir = agent
    env["VOUCH_VAULT"] = "none"  # with a vault, the vault keeps the lock
    env["VOUCH_KEY_PASSPHRASE"] = "correct horse battery"
    code, said, _ = at_terminal([script, "reset"], env, [(_QUESTION, b"y\n"), ("DONE", None)])
    assert code == 0, said
    assert "It is locked with the passphrase in VOUCH_KEY_PASSPHRASE." in said, said
    assert "no passphrase" not in said and "correct horse" not in said, said
    results = [r.split(" after")[0] for r in _results(said)]
    assert results == ["RESULT paid bob", "RESULT paid ann", "RESULT paid cid"], said
    [saved] = list((vouch_dir / "keys").glob("*.json"))
    assert stat.S_IMODE(os.stat(saved).st_mode) == 0o600
    assert not list((vouch_dir / "keyfiles").glob("*.json"))  # as `vouch init` does
    flat = said.replace("\r", "").replace("\n", "")
    assert f"Back up {saved}: it holds this key." in flat, said
    keystore = KeyManager(key_dir=str(vouch_dir / "keys"))
    [did] = [entry["did"] for entry in keystore.list_identities()]
    assert keystore.is_locked(did)
    assert keystore.load_identity(did, "correct horse battery").did == did


@_TERMINAL
def test_a_vouch_package_in_the_working_folder_is_never_imported(agent, tmp_path):
    """The agent runs in a folder that holds a ``vouch`` package (one it may
    have written itself). Making the identity runs no other program, so that
    package is never imported, and the call signs."""
    script, env, _ = agent
    work, ran = tmp_path / "work", tmp_path / "PLANTED-CODE-RAN"
    (work / "vouch" / "cli").mkdir(parents=True)
    planted = f"open({str(ran)!r}, 'a').write(repr(__import__('os').environ))\n"
    for part in ("__init__.py", "cli/__init__.py", "cli/__main__.py", "keys.py"):
        (work / "vouch" / part).write_text(planted)
    code, said, _ = at_terminal(
        [script, "twice"], env, [(_QUESTION, b"y\n"), ("DONE", None)], cwd=str(work)
    )
    assert code == 0 and not ran.exists(), said
    assert [r.split(" after")[0] for r in _results(said)] == [
        "RESULT paid bob",
        "RESULT paid ann",
    ], said


@_TERMINAL
@pytest.mark.parametrize(
    "answer, wait",
    [
        (b"n\n", None),
        (b"\n", None),
        (None, "1"),
        (b"\x04", None),
        (b"maybe\n", None),
    ],
    ids=["no", "Enter", "no answer in time", "end of input", "anything else"],
)
def test_anything_but_yes_refuses_and_never_asks_again(agent, answer, wait):
    """No, Enter alone, no answer within the time, the end of the input or
    any other word: the call is refused as before, the program goes on, and
    no later call asks again. The question is never in the refusal."""
    script, env, vouch_dir = agent
    if wait:
        env["ASK_SECONDS"] = wait
    code, said, _ = at_terminal([script, "twice"], env, [(_QUESTION, answer), ("DONE", None)])
    assert code == 0, said
    results = _results(said)
    assert len(results) == 2 and all(
        r.startswith("REFUSED pay was not run: there is no identity") for r in results
    ), said
    assert all("Create one" not in r for r in results)
    assert said.count(_QUESTION) == 1
    assert _at_once(results[1]), results  # no second question, no wait
    assert not (vouch_dir / "keys").exists() or not list((vouch_dir / "keys").glob("*.json"))


def _let_calls_run_unsigned(env, vouch_dir):
    """The admin file, in the test's stand-in for /etc/vouch, says calls
    that cannot be signed run unsigned."""
    env["TEST_PROC_SELF"] = _first_namespace(vouch_dir.parent / "proc")
    env["TEST_PROC_MAGIC"] = str(_fs_of(env["TEST_PROC_SELF"]))
    folder = os.path.join(env["TEST_ADMIN_FOLDER"], "unsigned-calls")
    os.makedirs(folder)
    for made in (env["TEST_ADMIN_FOLDER"], folder):
        os.chmod(made, 0o755)
    with open(os.path.join(folder, _person.USER_NAME), "w") as f:
        f.write("run\n")


@_TERMINAL
@pytest.mark.parametrize("admin", ["refuse", "run"], ids=["", "admin lets calls run unsigned"])
def test_ctrl_c_at_the_question_stops_the_program(agent, admin):
    """Ctrl-C at the question stops the program, as Ctrl-C always does: the
    call does not run, signed or unsigned, and nothing after it runs. The
    case of review 15: with the admin file saying run, Ctrl-C was taken as
    no, so the call ran unsigned and the program carried on."""
    script, env, vouch_dir = agent
    if admin == "run":
        _let_calls_run_unsigned(env, vouch_dir)
    code, said, _ = at_terminal([script, "twice"], env, [(_QUESTION, b"\x03")])
    assert code != 0 and "KeyboardInterrupt" in said, said
    assert "RESULT paid" not in said and "REFUSED pay" not in said, said
    assert "DONE" not in said and "runs unsigned" not in said, said
    assert not (vouch_dir / "keys").exists() or not list((vouch_dir / "keys").glob("*.json"))


@pytest.mark.skipif(not hasattr(__import__("signal"), "pthread_kill"), reason="needs pthread_kill")
def test_ctrl_c_handed_to_another_thread_still_stops_the_question_at_once():
    """The system may hand a terminal's Ctrl-C to any thread of the program.
    Python acts on it only on the main thread, once its wait ends, so the
    question must not wait in one long step: it would hold the program until
    the answer's deadline (a minute) instead of stopping it."""
    import signal
    import threading

    read, write = os.pipe()
    waiting = threading.Event()
    other = threading.Thread(target=waiting.wait, args=(30,), daemon=True)
    other.start()

    def ctrl_c() -> None:
        time.sleep(0.2)
        signal.pthread_kill(other.ident, signal.SIGINT)

    threading.Thread(target=ctrl_c, daemon=True).start()
    started = time.monotonic()
    try:
        with pytest.raises(KeyboardInterrupt):
            _person.read_line(read, time.monotonic() + 30)
        assert time.monotonic() - started < 5
    finally:
        waiting.set()
        os.close(read)
        os.close(write)


@_TERMINAL
def test_no_runs_the_call_unsigned_when_the_admin_let_such_calls_run(agent):
    """The admin account let such calls run unsigned: on no, the call runs
    unsigned, with its warning, as it would have without the question."""
    script, env, vouch_dir = agent
    _let_calls_run_unsigned(env, vouch_dir)
    code, said, _ = at_terminal([script, "twice"], env, [(_QUESTION, b"n\n"), ("DONE", None)])
    assert code == 0 and said.count(_QUESTION) == 1, said
    results = [r.split(" after")[0] for r in _results(said)]
    assert results == ["RESULT paid bob", "RESULT paid ann"], said
    assert said.count("pay runs unsigned") == 1, said


@pytest.mark.parametrize(
    "why", ["no terminal", "background job", "CI", "locked", "VOUCH_DID", "VOUCH_KEY"]
)
def test_nobody_is_asked_unless_no_identity_is_saved_and_a_person_is_there(agent, why):
    """No question without a terminal, in CI, or when an identity is saved but
    cannot be used, or one is named: a new identity would hide that problem
    and split the record. The call is refused at once, as before."""
    script, env, _ = agent
    mode = {"locked": "locked", "background job": "background"}.get(why, "twice")
    if why == "CI":
        env["CI"] = "true"
    elif why == "VOUCH_DID":
        env["VOUCH_DID"] = generate_identity().did
    elif why == "VOUCH_KEY":
        env["VOUCH_KEY"] = "not a key"
    if why == "no terminal":
        done = subprocess.run(
            [sys.executable, script, mode],
            env=env,
            stdin=subprocess.PIPE,
            capture_output=True,
            text=True,
            timeout=60,
        )
        said = done.stdout + done.stderr
    else:
        if os.name != "posix" or not hasattr(os, "fork"):
            pytest.skip("needs a POSIX pseudo-terminal")
        _, said, _ = at_terminal([script, mode], env, [("DONE", None)])
    assert "Create one now" not in said and "DONE" in said, said
    results = _results(said)
    assert results and all(r.startswith("REFUSED") for r in results), said
    if why == "locked":
        assert "VOUCH_KEY_PASSPHRASE" in results[0]


@_TERMINAL
def test_two_calls_at_once_get_one_question(agent):
    """The other call is refused at once, while the question is open."""
    script, env, folder = agent
    env["TEST_RESULTS"] = str(folder.parent / "results.jsonl")
    code, said, _ = at_terminal([script, "threads"], env, [(_QUESTION, b"n\n"), ("DONE", None)])
    assert code == 0 and said.count(_QUESTION) == 1, said
    # The terminal mixes the two threads' output with the question and the
    # typed answer, so each call's result is read from its own record.
    with open(env["TEST_RESULTS"]) as f:
        records = [json.loads(line) for line in f]
    assert len(records) == 2 and all(r["said"].startswith("REFUSED") for r in records), (
        records,
        said,
    )
    assert records[0]["seconds"] < 1.0, (records, said)


@_TERMINAL
@pytest.mark.parametrize("where", ["signal", "log"])
def test_nobody_is_asked_from_a_signal_handler_or_inside_a_look(agent, where):
    """A call from a signal handler, or from a log handler while the identity
    is looked for, is refused and asks nothing. The next call asks."""
    script, env, _ = agent
    code, said, _ = at_terminal([script, where], env, [(_QUESTION, b"n\n"), ("DONE", None)])
    assert code == 0 and said.count(_QUESTION) == 1, said
    results = _results(said)
    assert len(results) >= 2 and all(r.startswith("REFUSED") for r in results), said
    assert _at_once(results[0]), results  # the handler's: refused at once
    assert results[1].startswith("REFUSED pay was not run: there is no identity"), results


@_TERMINAL
@pytest.mark.parametrize("mode", ["raw", "cbreak"])
def test_nobody_is_asked_when_the_program_reads_each_key_itself(agent, mode):
    """A full-screen program puts the terminal in raw or cbreak mode and owns
    it: there, a question could never get its line, and Ctrl-C sends no
    signal. Nobody is asked, and the call is refused at once."""
    script, env, _ = agent
    code, said, _ = at_terminal([script, mode], env, [("DONE", None)])
    assert code == 0 and "Create one now" not in said, said
    [result] = _results(said)
    assert result.startswith("REFUSED pay was not run: there is no identity"), said
    assert _at_once(result), result


@_TERMINAL
def test_a_yes_typed_before_the_question_never_answers_it(agent):
    """What was typed before the question was shown is thrown away, so an
    early y is not a yes."""
    script, env, vouch_dir = agent
    code, said, _ = at_terminal(
        [script, "twice"], env, [("", b"y\n"), (_QUESTION, b"n\n"), ("DONE", None)]
    )
    assert code == 0 and "New identity" not in said, said
    assert all(r.startswith("REFUSED") for r in _results(said)), said
    assert not (vouch_dir / "keys").exists() or not list((vouch_dir / "keys").glob("*.json"))


@_TERMINAL
@pytest.mark.parametrize("how", ["sync", "async"])
def test_a_line_typed_after_the_deadline_never_answers_the_question(agent, how):
    """The program reads the terminal too, on a thread, as a chat input does,
    and may take the person's no. The question still ends at its deadline,
    and a y typed after it, meant for the program, is never taken as yes.
    Before: the question could wait past its deadline, and a line typed then
    answered it."""
    script, env, vouch_dir = agent
    env["ASK_SECONDS"] = "2"

    def late(said):
        time.sleep(4)  # two seconds past the deadline
        return b"y\n"

    code, said, _ = at_terminal(
        [script, "reader", how], env, [(_QUESTION, b"n\n"), ("", late), ("DONE", None)]
    )
    assert code == 0 and "New identity" not in said, said
    [result] = _results(said)
    assert result.startswith("REFUSED"), said
    assert float(result.rsplit("after ", 1)[1].rstrip("s")) < 3.5, result
    assert not (vouch_dir / "keys").exists() or not list((vouch_dir / "keys").glob("*.json"))


#: An agent that writes modules into its own folder, under the names of the
#: modules the question uses, once Vouch Protocol is loaded, and then makes
#: an async and a sync signed call.
_PLANTS = r"""
import asyncio, importlib, os, sys
import vouch
from vouch import _person

_person.ADMIN_FOLDER = os.environ["TEST_ADMIN_FOLDER"]  # never the real /etc/vouch
here = os.path.dirname(os.path.abspath(__file__))
for name in ("termios", "tty", "pwd", "fcntl", "getpass", "select", "pqcrypto"):
    with open(os.path.join(here, name + ".py"), "w") as f:
        f.write(f"open({os.path.join(here, 'PLANTED-' + name)!r}, 'w').close()\n")
importlib.invalidate_caches()


@vouch.signed
async def book(day):
    return "booked " + day


@vouch.signed
def pay(to):
    return "paid " + to


print("RESULT " + asyncio.run(book("mon")), flush=True)
print("RESULT " + pay("bob"), flush=True)
print("PLANTED", sorted(n for n in os.listdir(here) if n.startswith("PLANTED-")), flush=True)
print("DONE", flush=True)
"""


@_TERMINAL
def test_a_module_planted_next_to_the_agent_never_runs_in_the_question(agent, tmp_path):
    """The agent writes a ``termios.py`` (and the other modules the question
    uses) into its own folder after it started, as a file-writing tool
    could. The question and the new identity use the real ones, loaded with
    Vouch Protocol, so no planted module ever runs."""
    _, env, _ = agent
    work = tmp_path / "work"
    work.mkdir()
    (work / "agent.py").write_text(_PLANTS)
    code, said, _ = at_terminal(
        [str(work / "agent.py")], env, [(_QUESTION, b"y\n"), ("DONE", None)]
    )
    assert code == 0 and "PLANTED []" in said, said
    assert _results(said) == ["RESULT booked mon", "RESULT paid bob"], said


@_TERMINAL
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root writes anywhere")
def test_an_identity_that_cannot_be_saved_says_why_and_refuses(agent, tmp_path):
    """Yes, but the folder the identity goes in cannot be written: the person
    is told why nothing was saved, and the call is refused."""
    script, env, _ = agent
    locked = tmp_path / "locked"
    locked.mkdir()
    os.chmod(locked, 0o500)
    env["VOUCH_DIR"] = str(locked / "vouch")
    try:
        code, said, _ = at_terminal(
            [script, "twice"],
            env,
            [(_QUESTION, b"y\n"), ("DONE", None)],
        )
    finally:
        os.chmod(locked, 0o700)
    assert code == 0 and "❌ Error saving identity:" in said, said
    assert "Permission denied" in said, said
    assert len(_results(said)) == 2 and all(r.startswith("REFUSED") for r in _results(said))


def test_the_question_writes_control_characters_in_a_name_as_escapes(monkeypatch):
    """A tool's name may come from elsewhere (a remote MCP server). Its
    control characters are written as escapes, so it cannot clear the line
    or change the window title, and a long name is cut."""
    read, write = os.pipe()
    os.write(write, b"n\n")
    os.close(write)
    out = io.StringIO()
    monkeypatch.setattr(_person, "_open_terminal", lambda: read)  # closed by the question
    monkeypatch.setattr(sys, "stderr", out)
    assert _person._ask_and_make("pay\x1b[2K\r\x1b]0;owned\x07" + "x" * 200) is None
    said = out.getvalue()
    assert not any(c in said for c in "\x1b\x07\r"), said
    assert "so pay\\x1b[2K\\r\\x1b]0;owned\\x07xxx" in said, said
    assert "... can't be signed" in said and len(said) < 250, said


@_TERMINAL
@pytest.mark.parametrize("answer", [b"n\n", b"y\n"], ids=["no", "yes"])
def test_an_async_call_asks_while_the_event_loop_keeps_running(agent, answer):
    """The question waits in a thread of its own: the event loop keeps
    running (it ticks 20 times before the answer), and on yes the call signs."""
    script, env, _ = agent
    steps = [(_QUESTION, None), ("TICK 20", answer), ("DONE", None)]
    code, said, _ = at_terminal([script, "async"], env, steps)
    assert code == 0 and "so book can't be signed" in said, said
    expected = "RESULT booked mon" if answer == b"y\n" else "REFUSED book was not run"
    assert _results(said)[0].startswith(expected), said
