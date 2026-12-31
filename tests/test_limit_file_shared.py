"""
FileLimitStore keeps its records in the core's limit file: the one Go, Rust,
C++, .NET, Java, Swift and TypeScript keep too. These tests check that Python,
the Rust core and TypeScript each read what the others wrote in one file.
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from vouch import _corecall
from vouch.limit_store import FileLimitStore, LimitStoreError

ROOT = Path(__file__).resolve().parents[1]
SDK_TS = ROOT / "packages" / "sdk-ts"
EVERYONE = "*S-1-1-0"
WINDOWS = os.name == "nt"


@pytest.fixture
def folder(tmp_path):
    """A folder of this user's own."""
    mine = tmp_path / "limits"
    mine.mkdir(mode=0o700)
    return mine


def _core(rule, path, **members):
    """The Rust core's own answer, as Go, .NET, Java, C++ and Swift get it."""
    return _corecall.call_secret("limits_rules", {"fn": rule, "path": str(path), **members})


def _records(path):
    """The limits' records in the file, without the one that says which file it is."""
    held = json.loads(path.read_text(encoding="utf-8"))
    record = json.loads(held.pop("vouch:file"))
    assert set(record) == {"format", "id", "key", "n"}
    return held


def _record(n, spent):
    fields = {"format": 1, "key": "k", "n": n, "spent": spent}
    return json.dumps(fields, separators=(",", ":"), sort_keys=True)


def _icacls(path, *args):
    subprocess.run(["icacls", str(path), *args], check=True, capture_output=True)


def _ts_command():
    """How to run a TypeScript file with the SDK's own tools, or None."""
    node = shutil.which("node")
    script = SDK_TS / "node_modules" / "vite-node" / "vite-node.mjs"
    if node and script.exists():
        return [node, str(script)]
    if "ts" in os.environ.get("VOUCH_XLANG_REQUIRE", ""):
        raise RuntimeError("VOUCH_XLANG_REQUIRE names ts: run npm ci in packages/sdk-ts")
    return None


def _ts(steps, tmp_path):
    command = _ts_command()
    if command is None:
        pytest.skip("TypeScript needs node and npm ci in packages/sdk-ts")
    src, dst = tmp_path / "steps.json", tmp_path / "answers.json"
    src.write_text(json.dumps(steps), encoding="utf-8")
    runner = ROOT / "tests" / "xlang" / "limit_file_runner.ts"
    done = subprocess.run(
        [*command, str(runner), str(src), str(dst)],
        cwd=SDK_TS,
        capture_output=True,
        text=True,
        timeout=600,
    )
    if done.returncode != 0 or not dst.exists():
        raise RuntimeError(f"the TypeScript runner failed:\n{done.stdout}\n{done.stderr}")
    return json.loads(dst.read_text(encoding="utf-8"))


def test_a_record_is_kept_in_the_core_file(folder):
    path = folder / "limits.json"
    store = FileLimitStore(path)
    # Made as the store is made, with no records yet, as Python makes its file.
    # Only the one that says which file it is.
    assert _records(path) == {}
    assert store.read("k") is None
    assert store.swap("k", None, "one", None)
    # A second writer that saw nothing loses, and so does one that saw another text.
    assert not store.swap("k", None, "two", None)
    assert not store.swap("k", "zero", "two", None)
    assert FileLimitStore(path, create=False).read("k") == "one"
    assert _records(path) == {"k": "one"}
    assert _core("limits.fileRead", path, key="k") == {"stored": "one"}
    assert _core("limits.fileSwap", path, key="k", old="one", new="two") == {"swapped": True}
    assert store.read("k") == "two"


def test_a_file_that_is_not_there_or_not_ours_is_refused(folder):
    path = folder / "limits.json"
    with pytest.raises(LimitStoreError, match="is not there"):
        FileLimitStore(path, create=False)
    assert not path.exists()
    # Refused as the store is made, never read as "nothing spent".
    for text in ("not a limit file", "", '{"k": 1}'):
        path.write_text(text, encoding="utf-8")
        with pytest.raises(LimitStoreError, match="not one of ours"):
            FileLimitStore(path)
    with pytest.raises(LimitStoreError, match="not a file"):
        FileLimitStore(folder)


def test_a_new_folder_is_made_for_the_file(folder):
    path = folder / "new" / "limits.json"
    assert FileLimitStore(path).swap("k", None, "one", None)
    assert FileLimitStore(path).read("k") == "one"


def test_a_folder_other_users_may_change_is_refused(folder):
    path = folder / "limits.json"
    assert FileLimitStore(path).swap("k", None, "one", None)
    if WINDOWS:
        _icacls(folder, "/grant", f"{EVERYONE}:F")
    else:
        folder.chmod(0o777)
    try:
        with pytest.raises(LimitStoreError, match="other users may change the folder"):
            FileLimitStore(path)
    finally:
        if WINDOWS:
            _icacls(folder, "/remove:g", EVERYONE)
        else:
            folder.chmod(0o700)
    assert FileLimitStore(path).read("k") == "one"


@pytest.mark.skipif(not WINDOWS, reason="Windows access lists")
def test_a_file_everyone_may_write_is_refused_with_the_fix(folder):
    path = folder / "limits.json"
    store = FileLimitStore(path)
    assert store.swap("k", None, "one", None)
    _icacls(path, "/grant", f"{EVERYONE}:W")
    with pytest.raises(LimitStoreError, match=r"S-1-1-0.*icacls"):
        store.read("k")
    with pytest.raises(LimitStoreError, match="S-1-1-0"):
        store.swap("k", "one", "two", None)
    _icacls(path, "/remove:g", EVERYONE)
    assert store.read("k") == "one"


@pytest.mark.skipif(not WINDOWS, reason="Windows access lists")
@pytest.mark.parametrize("grant", ["(AD)", "(OI)(IO)M", "(CI)(IO)F"])
def test_a_folder_others_may_add_to_or_that_hands_them_rights_is_refused(folder, grant):
    # Adding a folder is adding to the folder, and a new file, such as the
    # lock file every language takes, gets what the folder hands down.
    path = folder / "limits.json"
    assert FileLimitStore(path).swap("k", None, "one", None)
    _icacls(folder, "/grant", f"{EVERYONE}:{grant}")
    try:
        with pytest.raises(LimitStoreError, match=r"Everyone \(S-1-1-0\).*icacls"):
            FileLimitStore(path)
    finally:
        _icacls(folder, "/remove:g", EVERYONE)
    assert FileLimitStore(path).read("k") == "one"


@pytest.mark.skipif(not WINDOWS, reason="Windows access lists")
def test_a_new_file_is_for_this_user_alone(folder):
    # The folder hands this entry down to new files, unless they refuse it.
    _icacls(folder, "/grant", f"{EVERYONE}:(OI)(IO)R")
    path = folder / "limits.json"
    assert FileLimitStore(path).swap("k", None, "one", None)
    script = (
        "$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; "
        f"$rules = (Get-Acl -LiteralPath '{path}').GetAccessRules($true, $true, "
        "[Security.Principal.SecurityIdentifier]); "
        "$rules | ForEach-Object { $_.IdentityReference.Value }; 'me ' + $me"
    )
    said = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    me = said[said.index("me") + 1]
    assert said[: said.index("me")] == [me]


def test_python_the_core_and_typescript_share_one_file(folder, tmp_path):
    path = str(folder / "limits.json")
    assert FileLimitStore(path).swap("spent", None, "python", None)
    answers = _ts(
        [
            {"op": "read", "path": path, "key": "spent"},
            {"op": "swap", "path": path, "key": "spent", "old": "python", "new": "typescript"},
            # TypeScript saw "python", so a writer that saw nothing loses.
            {"op": "swap", "path": path, "key": "spent", "old": None, "new": "late"},
            {"op": "swap", "path": path, "key": "other", "old": None, "new": "made"},
        ],
        tmp_path,
    )
    assert answers == [
        {"stored": "python"},
        {"swapped": True},
        {"swapped": False},
        {"swapped": True},
    ]
    assert FileLimitStore(path).read("spent") == "typescript"
    assert FileLimitStore(path).read("other") == "made"
    assert _core("limits.fileSwap", path, key="spent", old="typescript", new="core") == {
        "swapped": True
    }
    assert _ts([{"op": "read", "path": path, "key": "spent"}], tmp_path) == [{"stored": "core"}]


@pytest.mark.skipif(WINDOWS, reason="a file in use cannot be moved on Windows")
def test_a_running_program_keeps_to_the_counts_it_saw(folder, tmp_path):
    path = folder / "limits.json"
    store = FileLimitStore(path)
    assert store.swap("k", None, _record(1, "100"), None)
    # The file goes away, and another program makes a new one there.
    path.rename(folder / "aside")
    made = _ts(
        [{"op": "swap", "path": str(path), "key": "other", "old": None, "new": "x"}], tmp_path
    )
    assert made == [{"swapped": True}]
    for call in (
        lambda: store.read("k"),
        lambda: store.swap("k", None, _record(1, "0"), None),
        lambda: FileLimitStore(path),
    ):
        with pytest.raises(LimitStoreError, match="replaced"):
            call()
    (folder / "aside").replace(path)
    assert store.read("k") == _record(1, "100")
    # Emptied by hand.
    right = path.read_bytes()
    path.write_text("{}", encoding="utf-8")
    with pytest.raises(LimitStoreError, match="replaced"):
        store.read("k")
    path.write_bytes(right)
    # Another program goes on from there, and this one follows.
    moved = {"op": "swap", "path": str(path), "key": "k"}
    assert _ts([{**moved, "old": _record(1, "100"), "new": _record(2, "0")}], tmp_path) == [
        {"swapped": True}
    ]
    assert store.read("k") == _record(2, "0")
    path.write_bytes(right)
    with pytest.raises(LimitStoreError, match="went back"):
        store.read("k")


_WRITER = """
import sys
from vouch.limit_store import FileLimitStore

store = FileLimitStore(sys.argv[1])
n = 0
while store.swap("mine", None if n == 0 else str(n - 1), str(n), None):
    n += 1
"""


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="stops a program in the middle")
def test_a_writer_that_stands_still_keeps_its_turn(folder, tmp_path):
    path = folder / "limits.json"
    assert FileLimitStore(path).swap("count", None, "0", None)
    lock = folder / ".vouch-revoked.lock"
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    writer = subprocess.Popen([sys.executable, "-B", "-c", _WRITER, str(path)], env=env)
    try:
        until = time.monotonic() + 60
        while True:
            assert writer.poll() is None and time.monotonic() < until
            os.kill(writer.pid, signal.SIGSTOP)
            time.sleep(0.01)
            if lock.exists() and list(folder.glob("*.new")):
                break
            os.kill(writer.pid, signal.SIGCONT)
            time.sleep(0.002)
        old = time.time() - 3600
        os.utime(lock, (old, old))
        answers = _ts(
            [{"op": "swap", "path": str(path), "key": "count", "old": "0", "new": "3"}], tmp_path
        )
        assert "locked. Nothing was changed" in answers[0]["error"]
        with pytest.raises(LimitStoreError, match="locked. Nothing was changed"):
            FileLimitStore(path, wait_seconds=0).swap("count", "0", "3", None)
    finally:
        # Ended in the middle: its lock and its new file go at the next change.
        writer.kill()
        writer.wait()
    assert FileLimitStore(path).swap("count", "0", "3", None)
    assert _ts([{"op": "read", "path": str(path), "key": "count"}], tmp_path) == [{"stored": "3"}]
    assert [p.name for p in folder.iterdir()] == ["limits.json"]
