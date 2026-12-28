"""Limit stores: one writer wins, no answer is a refusal, and the file store
survives a restart, two processes and a kill."""

import contextlib
import hashlib
import json
import logging
import os
import signal
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

from vouch import Signer, generate_identity, limit_store
from vouch.crypto import data_integrity, jcs
from vouch.limit_store import (
    FileLimitStore,
    LimitRecordError,
    LimitRecordFullError,
    LimitStore,
    LimitStoreBusyError,
    LimitStoreError,
    MemoryLimitStore,
)
from vouch.profiles import budgets as bud

OWNER = generate_identity(domain="owner.example.com")
OWNER_SIGNER = Signer(private_key=OWNER.private_key_jwk, did=OWNER.did)
AGENT = "did:web:agent.example.com"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LATER = time.time() + 3600


@pytest.fixture(params=["memory", "file"])
def store(request, tmp_path):
    return MemoryLimitStore() if request.param == "memory" else FileLimitStore(tmp_path / "l.db")


# ---------------------------------------------------------------------------
# read and swap
# ---------------------------------------------------------------------------


def test_swap_writes_only_over_the_text_it_was_given(store):
    assert store.read("k") is None
    assert store.swap("k", "nothing yet", "a", LATER) is False
    assert store.read("k") is None
    assert store.swap("k", None, "a", LATER) is True
    assert store.swap("k", None, "b", LATER) is False
    assert store.swap("k", "A", "b", None) is False
    assert store.read("k") == "a"
    assert store.swap("k", "a", "b", None) is True
    assert store.read("k") == "b" and store.read("other") is None


def test_a_hundred_threads_swap_and_each_write_counts_once(store):
    wins = []

    def add_one(text):
        return str(int(text or "0") + 1), None, None

    def one():
        limit_store._change(store, "k", add_one)
        wins.append(1)

    count = 100 if isinstance(store, MemoryLimitStore) else 20
    threads = [threading.Thread(target=one) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(wins) == count and store.read("k") == str(count)


def test_a_full_memory_store_refuses_and_drops_no_live_record():
    store = MemoryLimitStore(max_records=2)
    assert store.swap("ended", None, "a", time.time() - 1)
    assert store.swap("live", None, "a", LATER)
    assert store.swap("new", None, "a", None)  # the ended one went
    assert store.read("ended") is None
    with pytest.raises(LimitRecordFullError) as full:
        store.swap("another", None, "a", LATER)
    assert full.value.reason == "limit_record_full"
    assert store.swap("live", "a", "b", LATER) and store.read("new") == "a"
    for bad in (0, -1, True, 1.5, "9"):
        with pytest.raises(ValueError):
            MemoryLimitStore(max_records=bad)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork")
def test_a_forked_child_does_not_wait_on_a_lock_the_parent_held():
    code = (
        "import os\n"
        "from vouch import limit_store as ls\n"
        "store = ls._default_limit_store()\n"
        "store._lock.acquire(); ls._default_lock.acquire(); ls._locks_lock.acquire()\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    ls._change(ls._default_limit_store(), 'k', lambda t: ('a', None, None))\n"
        "    os._exit(0 if store.read('k') == 'a' else 1)\n"
        "print(os.waitpid(pid, 0)[1])\n"
    )
    done = subprocess.run(
        [sys.executable, "-W", "ignore", "-c", code], cwd=ROOT, capture_output=True, timeout=60
    )
    assert done.stdout.strip() == b"0", done.stderr


# ---------------------------------------------------------------------------
# The file
# ---------------------------------------------------------------------------


# On Windows FileLimitStore keeps the core's file, which
# tests/test_limit_file_shared.py covers: these are about the SQLite file.
sqlite_only = pytest.mark.skipif(
    os.name == "nt", reason="the SQLite file of Linux and macOS; Windows keeps the core's file"
)


@sqlite_only
def test_the_file_is_private_and_its_folder_is_made(tmp_path):
    path = tmp_path / "made here" / "a?b#c%20d.db"
    store = FileLimitStore(path)
    assert store.swap("k", None, "a", None) and path.exists()
    assert FileLimitStore(str(path)).read("k") == "a"
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("mode", [0o666, 0o664, 0o660, 0o620, 0o602, 0o777])
def test_a_file_another_user_can_change_is_refused(tmp_path, mode):
    path = tmp_path / "l with a space.db"
    assert FileLimitStore(path).swap("k", None, "a", None)
    path.chmod(mode)
    with pytest.raises(LimitStoreError, match="chmod 600 '.*l with a space.db'"):
        FileLimitStore(path)
    # A link to it is the same file.
    link = tmp_path / "link.db"
    link.symlink_to(path)
    with pytest.raises(LimitStoreError, match="chmod 600"):
        FileLimitStore(link)
    path.chmod(0o600)
    assert FileLimitStore(path).read("k") == "a" == FileLimitStore(link).read("k")


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_file_of_another_user_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "l.db"
    FileLimitStore(path)
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(path).st_uid + 1)
    with pytest.raises(LimitStoreError, match="folder .* belongs to another user"):
        FileLimitStore(path)
    monkeypatch.setattr(limit_store, "_check_folder", lambda folder: None)
    monkeypatch.setattr(limit_store, "_check_above", lambda folder: None)
    with pytest.raises(LimitStoreError, match="another user.*chown"):
        FileLimitStore(path)
    with pytest.raises(LimitStoreError, match="another user"):
        FileLimitStore(path, create=False)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("mode", [0o1777, 0o777, 0o770, 0o730, 0o702])
def test_a_folder_others_can_add_files_to_is_refused(tmp_path, mode):
    folder = tmp_path / "shared"
    folder.mkdir(mode=0o700)
    path = folder / "l.db"
    credential = _budget(daily=100)
    assert _pay(_verifier(credential, FileLimitStore(path)), 100).allowed
    # A folder other users can write is refused, so the totals stay as they
    # were.
    folder.chmod(mode)
    # A shared folder (the sticky bit, like /tmp) is never to be closed.
    advice = "mkdir -m 700" if mode & 0o1000 else "chmod go-w"
    for create in (True, False):
        with pytest.raises(LimitStoreError, match=f"add files to the folder.*{advice}"):
            FileLimitStore(path, create=create)
    # Put right, the total is still there.
    folder.chmod(0o700)
    again = _pay(_verifier(credential, FileLimitStore(path, create=False)), 1)
    assert again.reasons == ["over_daily:100+1>100"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_new_file_in_an_open_folder_is_never_made(tmp_path):
    folder = tmp_path / "open"
    folder.mkdir()
    folder.chmod(0o777)
    with pytest.raises(LimitStoreError, match="chmod go-w"):
        FileLimitStore(folder / "l.db")
    assert not (folder / "l.db").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_link_into_an_open_folder_is_refused(tmp_path):
    open_folder = tmp_path / "open"
    open_folder.mkdir()
    target = open_folder / "l.db"
    FileLimitStore(target)
    open_folder.chmod(0o777)
    link = tmp_path / "mine" / "link.db"
    link.parent.mkdir(mode=0o700)
    link.symlink_to(target)
    with pytest.raises(LimitStoreError, match=f"folder {open_folder} .*chmod go-w"):
        FileLimitStore(link)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("mode", [0o1777, 0o777])
def test_a_link_in_an_open_folder_is_refused(tmp_path, mode):
    mine = tmp_path / "mine"
    mine.mkdir(mode=0o700)
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "limits").symlink_to(mine)
    shared.chmod(mode)
    advice = "mkdir -m 700" if mode & 0o1000 else "chmod go-w"
    with pytest.raises(LimitStoreError, match=f"folder {shared} .*{advice}"):
        FileLimitStore(shared / "limits" / "l.db")
    assert not (mine / "l.db").exists()
    # Folders that are not there yet are not made through the link either.
    with pytest.raises(LimitStoreError, match=f"folder {shared} "):
        FileLimitStore(shared / "limits" / "deep" / "er" / "l.db")
    assert sorted(os.listdir(mine)) == []
    shared.chmod(0o700)
    assert FileLimitStore(shared / "limits" / "l.db").swap("k", None, "a", None)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("mode", [0o1777, 0o777])
def test_a_link_that_leads_to_a_link_in_an_open_folder_is_refused(tmp_path, mode):
    mine, mine2, shared = tmp_path / "mine", tmp_path / "mine2", tmp_path / "shared"
    for folder in (mine, mine2, shared):
        folder.mkdir(mode=0o700)
    FileLimitStore(mine2 / "real.db")
    # mine/chain -> shared/l2 -> mine2: the second link is the one others can
    # change, so the store is refused, whichever way the links are written.
    (shared / "l2").symlink_to(mine2)
    (mine / "chain").symlink_to(shared / "l2")
    (mine / "relative").symlink_to(os.path.join("..", "shared", "l2"))
    # A link to a folder, then a link to the file.
    (shared / "file").symlink_to(mine2 / "real.db")
    (mine / "to-file").symlink_to(shared / "file")
    shared.chmod(mode)
    for path in (
        mine / "chain" / "real.db",
        mine / "relative" / "real.db",
        mine / "to-file",
        mine / "chain" / "new" / "l.db",
    ):
        with pytest.raises(LimitStoreError, match=f"folder {shared} "):
            FileLimitStore(path)
    assert sorted(os.listdir(mine2)) == ["real.db"]
    shared.chmod(0o700)
    assert FileLimitStore(mine / "chain" / "real.db").swap("k", None, "a", None)
    assert FileLimitStore(mine / "to-file").read("k") == "a"


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("mode", [0o777, 0o775])
def test_a_link_under_a_folder_others_can_rename_in_is_refused(tmp_path, mode):
    # Someone who can rename the link's folder could put another folder of
    # this user's in its place, with a link to another file.
    safe, open_folder = tmp_path / "safe", tmp_path / "open"
    safe.mkdir(mode=0o700)
    FileLimitStore(safe / "l.db")
    open_folder.mkdir(mode=0o700)
    mine = open_folder / "mine"
    mine.mkdir(mode=0o700)
    (mine / "l.db").symlink_to(safe / "l.db")
    assert FileLimitStore(mine / "l.db").swap("k", None, "a", None)
    open_folder.chmod(mode)
    with pytest.raises(LimitStoreError, match=f"rename folders in the folder {open_folder} "):
        FileLimitStore(mine / "l.db")
    # A shared folder with the sticky bit, like /tmp, is fine.
    open_folder.chmod(0o1777)
    assert FileLimitStore(mine / "l.db").read("k") == "a"
    open_folder.chmod(0o700)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_loop_of_links_is_refused(tmp_path):
    (tmp_path / "a").symlink_to(tmp_path / "b")
    (tmp_path / "b").symlink_to(tmp_path / "a")
    with pytest.raises(LimitStoreError):
        FileLimitStore(tmp_path / "a" / "l.db")


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("mode", [0o777, 0o775, 0o757])
def test_a_folder_above_that_others_can_rename_in_is_refused(tmp_path, mode):
    # Someone who can rename the private folder could put a folder of their
    # own in its place for one statement and put the real one back after.
    above = tmp_path / "open"
    above.mkdir(mode=0o700)
    real = above / "real"
    real.mkdir(mode=0o700)
    credential = _budget(daily=100)
    store = FileLimitStore(real / "l.db")
    assert _pay(_verifier(credential, store), 100).allowed
    above.chmod(mode)
    for create in (True, False):
        with pytest.raises(
            LimitStoreError, match=f"rename folders in the folder {above} .*chmod go-w"
        ):
            FileLimitStore(real / "l.db", create=create)
    # A store made before says no too.
    assert _pay(_verifier(credential, store), 1).reasons == ["limit_store_unavailable"]
    # A shared folder with the sticky bit, like /tmp, is fine.
    above.chmod(0o1777)
    assert _pay(_verifier(credential, store), 1).reasons == ["over_daily:100+1>100"]
    assert FileLimitStore(real / "l.db", create=False).read("k") is None


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_folder_above_of_another_user_is_refused(tmp_path, monkeypatch):
    real = tmp_path / "mine"
    real.mkdir(mode=0o700)
    real_stat, me = os.stat, os.geteuid()

    def stat_as(path, *args, **kwargs):
        found = real_stat(path, *args, **kwargs)
        if os.fspath(path) == str(tmp_path):
            fields = list(found)
            fields[4] = me + 1
            return os.stat_result(fields)
        return found

    monkeypatch.setattr(limit_store.os, "stat", stat_as)
    with pytest.raises(LimitStoreError, match=f"folder {tmp_path} above .*another user.*mkdir"):
        FileLimitStore(real / "l.db")


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_every_folder_the_store_makes_is_private(tmp_path):
    old = os.umask(0o002)
    try:
        FileLimitStore(tmp_path / "a" / "b" / "c" / "l.db")
    finally:
        os.umask(old)
    for folder in ("a", "a/b", "a/b/c"):
        assert stat.S_IMODE(os.stat(tmp_path / folder).st_mode) == 0o700


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("ending", ["-journal", "-wal", "-shm"])
def test_a_file_next_to_the_limit_file_that_others_could_write_is_refused(tmp_path, ending):
    folder = tmp_path / "lim"
    folder.mkdir(mode=0o700)
    path = folder / "l.db"
    credential = _budget(daily=100)
    store = FileLimitStore(path)
    assert _pay(_verifier(credential, store), 100).allowed
    # While the folder was open, a file was put next to the limit file.
    planted = folder / ("l.db" + ending)
    planted.write_bytes(b"")
    planted.chmod(0o666)
    advice = f"rm {planted}"
    with pytest.raises(LimitStoreError, match=advice):
        store.read("k")
    assert _pay(_verifier(credential, store), 100).reasons == ["limit_store_unavailable"]
    with pytest.raises(LimitStoreError, match=advice):
        FileLimitStore(path, create=False)
    # A link, or a second name for another file, is refused too.
    planted.unlink()
    (tmp_path / "elsewhere").write_bytes(b"")
    (tmp_path / "elsewhere").chmod(0o600)
    os.link(tmp_path / "elsewhere", planted)
    with pytest.raises(LimitStoreError, match=advice):
        store.read("k")
    planted.unlink()
    planted.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(LimitStoreError, match=advice):
        store.read("k")
    # Once it is gone, the total is the one it was.
    planted.unlink()
    assert _pay(_verifier(credential, store), 1).reasons == ["over_daily:100+1>100"]


def _journal_of_an_empty_file(folder):
    """A rollback journal that, replayed by SQLite, puts back a limit file with
    an empty table."""
    import sqlite3
    import struct

    blank = folder / "blank.db"
    with contextlib.closing(sqlite3.connect(str(blank))) as db:
        db.execute(
            "CREATE TABLE limits (key TEXT PRIMARY KEY, record TEXT NOT NULL, keep_until REAL)"
        )
    raw = blank.read_bytes()
    blank.unlink()
    size = struct.unpack(">H", raw[16:18])[0]
    pages = [raw[i : i + size] for i in range(0, len(raw), size)]
    nonce = 7

    def checksum(page):
        total, i = nonce, size - 200
        while i > 0:
            total, i = (total + page[i]) & 0xFFFFFFFF, i - 200
        return total

    head = bytes.fromhex("d9d505f920a163d7") + struct.pack(
        ">IIIII", len(pages), nonce, len(pages), 512, size
    )
    body = b"".join(
        struct.pack(">I", n + 1) + page + struct.pack(">I", checksum(page))
        for n, page in enumerate(pages)
    )
    return head + b"\0" * (512 - len(head)) + body


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("planted_by", ["open mode", "another user"])
def test_a_journal_put_in_while_the_folder_was_open_is_never_read(
    tmp_path, monkeypatch, planted_by
):
    folder = tmp_path / "lim"
    folder.mkdir(mode=0o700)
    path = folder / "l.db"
    credential = _budget(daily=100)
    store = FileLimitStore(path)
    assert _pay(_verifier(credential, store), 100).allowed
    folder.chmod(0o777)
    assert _pay(_verifier(credential, store), 1).reasons == ["limit_store_unavailable"]
    journal = folder / "l.db-journal"
    journal.write_bytes(_journal_of_an_empty_file(tmp_path))
    if planted_by == "open mode":
        journal.chmod(0o666)
    else:
        journal.chmod(0o644)
        real_lstat, me = os.lstat, os.geteuid()

        def lstat_as(where, *args, **kwargs):
            found = real_lstat(where, *args, **kwargs)
            if os.fspath(where) == str(journal):
                fields = list(found)
                fields[4] = me + 1
                return os.stat_result(fields)
            return found

        monkeypatch.setattr(limit_store.os, "lstat", lstat_as)
    folder.chmod(0o755)  # what the advice said
    for verifier in (_verifier(credential, store), None):
        if verifier is None:
            with pytest.raises(LimitStoreError, match="rm "):
                FileLimitStore(path, create=False)
            continue
        assert _pay(verifier, 100).reasons == ["limit_store_unavailable"]
    monkeypatch.undo()
    journal.unlink()
    assert _pay(_verifier(credential, store), 1).reasons == ["over_daily:100+1>100"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_sqlites_own_journal_after_a_stop_is_still_read(tmp_path):
    folder = tmp_path / "lim"
    folder.mkdir(mode=0o700)
    path = folder / "l.db"
    store = FileLimitStore(path)
    assert store.swap("k", None, "a", None)
    journal = folder / "l.db-journal"
    journal.write_bytes(b"")
    journal.chmod(0o600)
    assert store.read("k") == "a"


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_journal_sqlite_took_away_while_it_was_looked_at_is_no_refusal(tmp_path, monkeypatch):
    folder = tmp_path / "lim"
    folder.mkdir(mode=0o700)
    path = folder / "l.db"
    credential = _budget(daily=100)
    store = FileLimitStore(path)
    assert _pay(_verifier(credential, store), 60).allowed
    # Another process finished its write, and SQLite took its journal away
    # between finding the name and reading the file: no name is left on it.
    journal = folder / "l.db-journal"
    journal.write_bytes(b"")
    journal.chmod(0o600)
    real_lstat = os.lstat

    def lstat_gone(where, *args, **kwargs):
        found = real_lstat(where, *args, **kwargs)
        if os.fspath(where) == str(journal):
            fields = list(found)
            fields[3] = 0
            return os.stat_result(fields)
        return found

    monkeypatch.setattr(limit_store.os, "lstat", lstat_gone)
    assert store.swap("k", None, "a", None) and store.read("k") == "a"
    assert FileLimitStore(path, create=False).read("k") == "a"
    assert _pay(_verifier(credential, store), 40).allowed
    assert _pay(_verifier(credential, store), 1).reasons == ["over_daily:100+1>100"]
    # A second name on another file is still refused.
    monkeypatch.undo()
    journal.unlink(missing_ok=True)  # SQLite may have taken it away by now
    (tmp_path / "elsewhere").write_bytes(b"")
    (tmp_path / "elsewhere").chmod(0o600)
    os.link(tmp_path / "elsewhere", journal)
    with pytest.raises(LimitStoreError, match="rm "):
        store.read("k")


THREADED_SPENDER = """
import json, sys, threading
from vouch.limit_store import FileLimitStore
from vouch.profiles.budgets import BudgetVerifier
path, threads, count, credential, key = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), *map(
    json.loads, sys.argv[4:])
answers = []

def spend():
    for _ in range(count):
        budget = BudgetVerifier(credential, public_key=key,
                                agent_did=credential["credentialSubject"]["id"],
                                store=FileLimitStore(path, wait_seconds=60, create=False))
        answers.append(budget.check_and_record(1, currency="USD").reasons)

every = [threading.Thread(target=spend) for _ in range(threads)]
for thread in every:
    thread.start()
for thread in every:
    thread.join()
print(json.dumps(answers))
"""


def test_two_processes_with_many_threads_on_one_file_are_never_refused_for_the_file(tmp_path):
    credential = _budget(daily=100)
    path = tmp_path / "l.db"
    FileLimitStore(path)
    key = json.dumps(json.loads(OWNER.public_key_jwk))
    both = [
        subprocess.Popen(
            [sys.executable, "-c", THREADED_SPENDER, str(path), "6", "12"]
            + [json.dumps(credential), key],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(2)
    ]
    answers = []
    for process in both:
        out, err = process.communicate(timeout=300)
        assert process.returncode == 0, err
        answers += json.loads(out)
    assert len(answers) == 144
    assert answers.count([]) == 100
    assert all(reasons and reasons[0].startswith("over_daily:") for reasons in answers if reasons)
    assert _pay(_verifier(credential, FileLimitStore(path)), 1).reasons == ["over_daily:100+1>100"]


MANY_WRITES = """
import json, sys, threading
from vouch import limit_store
from vouch.limit_store import FileLimitStore, LimitStoreError
path, name, threads, count = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
store = FileLimitStore(path, wait_seconds=120, create=False)
refused = []

def add_one(text):
    return str(int(text or "0") + 1), None, None

def write(n):
    for _ in range(count):
        try:
            limit_store._change(store, f"{name}-{n}", add_one)
        except LimitStoreError as e:
            refused.append(str(e))

every = [threading.Thread(target=write, args=(n,)) for n in range(threads)]
for thread in every:
    thread.start()
for thread in every:
    thread.join()
print(json.dumps(refused))
"""


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_two_processes_writing_many_times_to_one_file_are_never_refused(tmp_path):
    # SQLite makes and removes its journal on every write. The other process
    # keeps looking at it while that happens, and must never take it for a
    # file someone else put there.
    path = tmp_path / "l.db"
    FileLimitStore(path)
    threads, count = 4, 75
    both = [
        subprocess.Popen(
            [sys.executable, "-c", MANY_WRITES, str(path), name, str(threads), str(count)],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for name in ("one", "two")
    ]
    for process in both:
        out, err = process.communicate(timeout=600)
        assert process.returncode == 0, err
        assert json.loads(out) == []
    store = FileLimitStore(path, create=False)
    for name in ("one", "two"):
        for n in range(threads):
            assert store.read(f"{name}-{n}") == str(count)


def test_off_posix_the_file_store_refuses_to_open_and_makes_no_file(tmp_path, monkeypatch):
    # A system that is neither POSIX nor Windows.
    monkeypatch.setattr(limit_store, "_posix", lambda: False)
    monkeypatch.setattr(limit_store, "_windows", lambda: False)
    path = tmp_path / "made" / "l.db"
    with pytest.raises(LimitStoreError) as refused:
        FileLimitStore(path)
    said = str(refused.value)
    assert str(path) in said and "MemoryLimitStore" in said and "store of your own" in said
    assert not path.parent.exists()
    # The same holds for a file that is already there.
    monkeypatch.undo()
    FileLimitStore(tmp_path / "old.db").swap("k", None, "a", None)
    monkeypatch.setattr(limit_store, "_posix", lambda: False)
    monkeypatch.setattr(limit_store, "_windows", lambda: False)
    with pytest.raises(LimitStoreError, match="MemoryLimitStore"):
        FileLimitStore(tmp_path / "old.db", create=False)


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="needs a folder this user may not write"
)
def test_a_folder_this_user_may_not_write_shows_what_to_run(tmp_path):
    folder = tmp_path / "locked"
    folder.mkdir(mode=0o500)
    try:
        with pytest.raises(LimitStoreError) as refused:
            FileLimitStore(folder / "l.db")
    finally:
        folder.chmod(0o700)
    said = str(refused.value)
    assert "Permission denied" in said
    assert "Run: mkdir -m 700 ~/limits, and use ~/limits/limits.db" in said
    assert f"sudo install -d -m 700 -o {os.geteuid()} {folder}" in said


def test_a_memory_store_full_of_text_refuses_and_never_grows_past_its_size():
    default = MemoryLimitStore()
    assert (default._max_records, default._max_chars) == (100_000, 256 * 1024 * 1024)
    store = MemoryLimitStore(max_chars=100)
    assert store.swap("k1", None, "a" * 40, LATER)  # 42 characters with the key
    assert store.swap("k2", None, "b" * 40, None)  # 84
    with pytest.raises(LimitRecordFullError):
        store.swap("k3", None, "c" * 20, LATER)  # 106
    with pytest.raises(LimitRecordFullError):
        store.swap("k1", "a" * 40, "a" * 60, LATER)  # a record that grows
    assert store.read("k1") == "a" * 40 and store.read("k3") is None
    assert store.swap("k1", "a" * 40, "a", LATER)  # a smaller record always fits
    assert store.swap("k3", None, "c" * 20, LATER)
    # A record past its time makes room. A live one never does.
    assert store.swap("k1", "a", "a" * 10, time.time() - 1)
    assert store.swap("k4", None, "d" * 30, None)  # 108 without the ended one
    assert store.read("k1") is None and store.read("k2") == "b" * 40
    for bad in (0, -1, True, 1.5, "9"):
        with pytest.raises(ValueError):
            MemoryLimitStore(max_chars=bad)


def test_budgets_with_no_end_cannot_lock_others_out_of_their_own_store(monkeypatch):
    monkeypatch.setattr(limit_store, "_default_store", MemoryLimitStore(max_records=5))
    stranger = Signer.from_keypair(generate_identity())
    stranger_key = stranger.get_public_key_multikey()

    def strangers_budget(n):
        credential = bud.build_budget_credential(
            stranger, subject_did=f"did:web:agent{n}.example.com", currency="USD", daily=10
        )
        credential["validUntil"] = "9999-12-31T23:59:59Z"
        del credential["proof"]
        credential["proof"] = data_integrity.build_proof(
            credential, bud._raw_priv(stranger), stranger.verification_method_id()
        )
        return credential

    def strangers_payment(n, **options):
        credential = strangers_budget(n)
        verifier = bud.BudgetVerifier(
            credential,
            public_key=stranger_key,
            agent_did=credential["credentialSubject"]["id"],
            **options,
        )
        return _pay(verifier, 1)

    # A service that names the principal it knows takes nothing from a stranger.
    for n in range(10):
        assert strangers_payment(n, issuer_did=OWNER.did).reasons == ["budget_issuer_mismatch"]
    assert limit_store._default_limit_store()._records == {}
    # A service that takes any principal fills the shared store, and then refuses.
    for n in range(5):
        assert strangers_payment(n).allowed
    assert strangers_payment(5).reasons == ["limit_record_full"]
    assert _pay(_verifier(_budget(daily=100), None), 1).reasons == ["limit_record_full"]
    # Only a record whose budget has ended on the real clock makes room.
    store = limit_store._default_limit_store()
    live = dict(store._records)
    ended = next(iter(live))
    store._records[ended] = (live[ended][0], time.time() - 1)
    assert _pay(_verifier(_budget(daily=100), None), 1).allowed
    assert store.read(ended) is None
    assert all(store._records[k] == v for k, v in live.items() if k != ended)
    # A principal with a store of its own still pays.
    own = MemoryLimitStore()
    assert _pay(_verifier(_budget(daily=100), own), 100).allowed
    assert _pay(_verifier(_budget(daily=100), own), 1).reasons == ["over_daily:100+1>100"]


def test_a_clock_set_ahead_never_makes_the_memory_store_drop_a_live_record(monkeypatch):
    store = MemoryLimitStore(max_records=3)
    credential = _budget(daily=100)
    assert _pay(_verifier(credential, store), 100).allowed
    for name in ("a", "b"):
        assert store.swap(name, None, "x", time.time() + 10 * 86400)
    real = time.time
    monkeypatch.setattr(limit_store.time, "time", lambda: real() + 400 * 86400)
    with pytest.raises(LimitRecordFullError):
        store.swap("new", None, "x", None)
    monkeypatch.setattr(limit_store.time, "time", real)
    assert _pay(_verifier(credential, store), 100).reasons == ["over_daily:100+100>100"]
    # Time that has really gone by still ends a record.
    later = time.monotonic() + 11 * 86400
    monkeypatch.setattr(limit_store.time, "monotonic", lambda: later)
    monkeypatch.setattr(limit_store.time, "time", lambda: real() + 11 * 86400)
    assert store.swap("new", None, "x", None)
    assert store.read("a") is None and store.read("b") is None


@sqlite_only
def test_root_gets_the_chmod_advice_for_its_own_folder_and_never_for_a_shared_one(monkeypatch):
    monkeypatch.setattr(limit_store.os, "geteuid", lambda: 0)
    fields = [0o41777, 1, 1, 1, 0, 0, 0, 0, 0, 0]
    with pytest.raises(LimitStoreError) as refused:
        limit_store._check_owned("/tmp", os.stat_result(fields), folder=True)
    assert "mkdir -m 700" in str(refused.value) and "chmod" not in str(refused.value)
    fields[0] = 0o40775  # root's own folder, open to its group, no sticky bit
    with pytest.raises(LimitStoreError, match="chmod go-w /var/lib/myapp"):
        limit_store._check_owned("/var/lib/myapp", os.stat_result(fields), folder=True)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_file_put_in_place_of_the_store_is_never_a_new_start(tmp_path):
    path = tmp_path / "l.db"
    credential = _budget(daily=100)
    store = FileLimitStore(path)
    verifier = _verifier(credential, store)
    assert _pay(verifier, 100).allowed
    assert _pay(verifier, 1).reasons == ["over_daily:100+1>100"]
    # The file is moved away and a new one is made in its place.
    path.rename(tmp_path / "moved.db")
    FileLimitStore(path)
    for call in (lambda: store.read("k"), lambda: store.swap("k", None, "a", None)):
        with pytest.raises(LimitStoreError, match="replaced"):
            call()
    assert _pay(verifier, 100).reasons == ["limit_store_unavailable"]
    # The file it checked, put back, is used again.
    (tmp_path / "moved.db").replace(path)
    assert _pay(verifier, 1).reasons == ["over_daily:100+1>100"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_folder_put_in_place_of_the_stores_folder_is_never_a_new_start(tmp_path):
    folder = tmp_path / "limits"
    folder.mkdir(mode=0o700)
    credential = _budget(daily=100)
    verifier = _verifier(credential, FileLimitStore(folder / "l.db"))
    assert _pay(verifier, 100).allowed
    folder.rename(tmp_path / "old")
    folder.mkdir(mode=0o700)
    FileLimitStore(folder / "l.db")  # a new file, every total at zero
    assert _pay(verifier, 100).reasons == ["limit_store_unavailable"]
    # The same file moved into a new folder is refused too.
    (tmp_path / "old" / "l.db").replace(folder / "l.db")
    assert _pay(verifier, 100).reasons == ["limit_store_unavailable"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_file_or_folder_opened_to_others_later_is_refused(tmp_path):
    folder = tmp_path / "limits"
    folder.mkdir(mode=0o700)
    path = folder / "l.db"
    store = FileLimitStore(path)
    assert store.swap("k", None, "a", None)
    path.chmod(0o666)
    with pytest.raises(LimitStoreError, match="chmod 600"):
        store.read("k")
    path.chmod(0o600)
    folder.chmod(0o777)
    with pytest.raises(LimitStoreError, match="chmod go-w"):
        store.read("k")
    folder.chmod(0o700)
    assert store.read("k") == "a"


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_the_store_keeps_to_the_file_it_checked(tmp_path):
    first, second = tmp_path / "first", tmp_path / "second"
    for folder in (first, second):
        folder.mkdir(mode=0o700)
        FileLimitStore(folder / "l.db")
    link = tmp_path / "limits"
    link.symlink_to(first)
    store = FileLimitStore(link / "l.db")
    assert store.swap("k", None, "a", None)
    link.unlink()
    link.symlink_to(second)
    assert store.read("k") == "a" and FileLimitStore(second / "l.db").read("k") is None


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("owner, mode", [("other", 0o700), ("root", 0o777)])
def test_a_folder_that_is_not_yours_shows_a_command(tmp_path, monkeypatch, owner, mode):
    folder = tmp_path / "theirs"
    folder.mkdir(mode=mode)
    folder.chmod(mode)
    real_stat, me = os.stat, os.geteuid()
    uid = 0 if owner == "root" else me + 1

    def stat_as(path, *args, **kwargs):
        found = real_stat(path, *args, **kwargs)
        if os.fspath(path) == str(folder):
            fields = list(found)
            fields[4] = uid
            return os.stat_result(fields)
        return found

    monkeypatch.setattr(limit_store.os, "stat", stat_as)
    with pytest.raises(LimitStoreError, match="Run: mkdir -m 700 ~/limits"):
        FileLimitStore(folder / "l.db")


def test_a_new_file_is_said_once_with_its_full_path(tmp_path, monkeypatch, caplog):
    monkeypatch.chdir(tmp_path)
    with caplog.at_level(logging.WARNING, logger=limit_store.__name__):
        store = FileLimitStore("limits.db")
        assert store.swap("k", None, "a", None)
        FileLimitStore("limits.db")
        FileLimitStore(tmp_path / "limits.db")
    full = str(tmp_path / "limits.db")
    assert store.path == full
    assert [record.getMessage() for record in caplog.records] == [
        f"started a new limit file at {full}. Every limit in it starts at zero"
    ]
    # The same short name from another folder is another file, and it says so.
    other = tmp_path / "elsewhere"
    other.mkdir()
    monkeypatch.chdir(other)
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger=limit_store.__name__):
        assert FileLimitStore("limits.db").read("k") is None
    assert str(other / "limits.db") in caplog.text


@sqlite_only
def test_a_file_that_was_emptied_is_said_and_never_taken_without_a_word(tmp_path, caplog):
    path = tmp_path / "l.db"
    credential = _budget(daily=10)
    assert _pay(_verifier(credential, FileLimitStore(path)), 10).allowed
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger=limit_store.__name__):
        again = _verifier(credential, FileLimitStore(path))
    assert not caplog.records and _pay(again, 1).reasons == ["over_daily:10+1>10"]
    path.write_bytes(b"")
    with pytest.raises(LimitStoreError, match="holds no limits.*create=False"):
        FileLimitStore(path, create=False)
    with caplog.at_level(logging.WARNING, logger=limit_store.__name__):
        FileLimitStore(path)
    assert "started a new limit file" in caplog.text and str(path) in caplog.text


def test_create_false_never_starts_a_new_file(tmp_path):
    path = tmp_path / "below" / "l.db"
    with pytest.raises(LimitStoreError, match="is not there.*create=False"):
        FileLimitStore(path, create=False)
    assert not path.parent.exists()
    assert FileLimitStore(path).swap("k", None, "a", None)
    kept = FileLimitStore(path, create=False)
    assert kept.read("k") == "a" and kept.swap("k", "a", "b", None)
    path.unlink()
    with pytest.raises(LimitStoreError, match="is not there"):
        FileLimitStore(path, create=False)
    assert not path.exists()
    for bad in ("no", 0, 1, None):
        with pytest.raises(ValueError, match="create"):
            FileLimitStore(path, create=bad)


def test_a_path_that_is_no_usable_file_is_refused(tmp_path):
    with pytest.raises(LimitStoreError, match="not a file"):
        FileLimitStore(tmp_path)
    (tmp_path / "text").write_text("this is not a database, it is a note " * 40)
    with pytest.raises(LimitStoreError):
        FileLimitStore(tmp_path / "text")
    with pytest.raises(LimitStoreError):
        FileLimitStore(tmp_path / "text" / "below.db")


def test_a_file_that_goes_away_is_an_error_and_never_an_empty_store(tmp_path):
    path = tmp_path / "l.db"
    store = FileLimitStore(path)
    assert store.swap("k", None, "a", None)
    path.unlink()
    with pytest.raises(LimitStoreError):
        store.read("k")
    with pytest.raises(LimitStoreError):
        store.swap("k", None, "a", None)
    assert not path.exists()


@sqlite_only
def test_a_file_someone_else_keeps_locked_is_an_error(tmp_path):
    import sqlite3

    store = FileLimitStore(tmp_path / "l.db", wait_seconds=0.05)
    other = sqlite3.connect(str(tmp_path / "l.db"), isolation_level=None)
    other.execute("BEGIN EXCLUSIVE")
    try:
        with pytest.raises(LimitStoreError):
            store.swap("k", None, "a", None)
        with pytest.raises(LimitStoreError):
            store.read("k")
    finally:
        other.execute("ROLLBACK")
        other.close()
    assert store.swap("k", None, "a", None)


@sqlite_only
@pytest.mark.parametrize("hold", ["BEGIN EXCLUSIVE", "BEGIN IMMEDIATE"])
def test_a_lock_that_outlasts_the_wait_is_busy_and_writes_nothing(tmp_path, hold):
    import sqlite3

    store = FileLimitStore(tmp_path / "l.db", wait_seconds=0.3)
    other = sqlite3.connect(str(tmp_path / "l.db"), isolation_level=None)
    other.execute(hold)
    try:
        started = time.monotonic()
        with pytest.raises(LimitStoreBusyError) as busy:
            store.swap("k", None, "a", None)
        assert time.monotonic() - started >= 0.3
        assert busy.value.reason == "limit_store_busy"
        assert str(tmp_path / "l.db") in str(busy.value)
        if hold == "BEGIN EXCLUSIVE":
            with pytest.raises(LimitStoreBusyError):
                store.read("k")
        else:  # a writer that has not started to write yet lets readers in
            assert store.read("k") is None
    finally:
        other.execute("ROLLBACK")
        other.close()
    assert store.read("k") is None
    assert store.swap("k", None, "a", None) is True


@sqlite_only
def test_a_reader_that_stays_past_the_wait_leaves_the_record_as_it_was(tmp_path):
    # The write is ready, but a reader keeps the file. When the wait ends the
    # write is dropped whole: the record is the old one, never half of it.
    import sqlite3

    store = FileLimitStore(tmp_path / "l.db", wait_seconds=0.3)
    assert store.swap("k", None, "a", None) is True
    other = sqlite3.connect(str(tmp_path / "l.db"), isolation_level=None)
    other.execute("BEGIN")
    assert other.execute("SELECT record FROM limits").fetchone() == ("a",)
    try:
        with pytest.raises(LimitStoreBusyError):
            store.swap("k", "a", "b", None)
    finally:
        other.execute("ROLLBACK")
        other.close()
    assert store.read("k") == "a"
    assert store.swap("k", "a", "b", None) is True


@sqlite_only
def test_a_write_waits_for_a_reader_that_leaves_in_time(tmp_path):
    import sqlite3

    store = FileLimitStore(tmp_path / "l.db", wait_seconds=30)
    assert store.swap("k", None, "a", None) is True
    other = sqlite3.connect(str(tmp_path / "l.db"), isolation_level=None, check_same_thread=False)
    other.execute("BEGIN")
    other.execute("SELECT record FROM limits").fetchone()
    leave = threading.Timer(0.3, lambda: other.execute("ROLLBACK"))
    leave.start()
    started = time.monotonic()
    try:
        assert store.swap("k", "a", "b", None) is True
        assert time.monotonic() - started >= 0.25
    finally:
        leave.join()
        other.close()
    assert store.read("k") == "b"


@pytest.mark.parametrize("wait", [-1, float("nan"), float("inf")])
def test_a_wait_that_is_not_a_number_of_seconds_is_refused(tmp_path, wait):
    with pytest.raises(ValueError, match="wait_seconds"):
        FileLimitStore(tmp_path / "l.db", wait_seconds=wait)
    assert not (tmp_path / "l.db").exists()


def _waiting(store, threads, seconds=60):
    """Wait until ``threads`` threads have come for their turn on the file."""
    turns = limit_store._turns(store._identity)
    until = time.monotonic() + seconds
    while turns._next - turns._now < threads:
        assert time.monotonic() < until, "the threads did not come in time"
        time.sleep(0.01)


@sqlite_only
def test_a_writer_that_waits_is_not_overtaken_by_ones_that_came_later(tmp_path):
    # SQLite on its own checks less and less often while it waits, so a writer
    # that came first kept losing to the ones after it and ran out of time.
    import sqlite3

    path = tmp_path / "l.db"
    store = FileLimitStore(path, wait_seconds=120)
    other = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
    other.execute("BEGIN IMMEDIATE")
    done = []

    def write(name):
        assert store.swap(name, None, "a", None) is True
        done.append(name)

    first = threading.Thread(target=write, args=("first",))
    first.start()
    _waiting(store, 1)
    time.sleep(0.5)  # long enough for SQLite's own wait to slow down
    later = [threading.Thread(target=write, args=(f"later-{n}",)) for n in range(6)]
    for thread in later:
        thread.start()
    _waiting(store, 7)
    other.execute("ROLLBACK")
    other.close()
    for thread in [first, *later]:
        thread.join()
    assert len(done) == 7
    # The order the writes reached the file in.
    with contextlib.closing(sqlite3.connect(str(path))) as db:
        written = [key for (key,) in db.execute("SELECT key FROM limits ORDER BY rowid")]
    assert written[0] == "first"


# ---------------------------------------------------------------------------
# Budgets on a store: restarts, processes and kills
# ---------------------------------------------------------------------------


def _budget(**limits):
    return bud.build_budget_credential(
        OWNER_SIGNER, **{"subject_did": AGENT, "currency": "USD", **limits}
    )


def _verifier(credential, store):
    return bud.BudgetVerifier(
        credential, public_key=OWNER.public_key_jwk, agent_did=AGENT, store=store
    )


def _pay(verifier, amount, **options):
    return verifier.check_and_record(amount, **{"currency": "USD", **options})


def test_a_file_store_carries_the_total_over_a_restart(tmp_path):
    credential = _budget(daily=100, per_counterparty={"vendor-a": 50})
    path = tmp_path / "l.db"
    assert _pay(_verifier(credential, FileLimitStore(path)), 40, counterparty="vendor-a").allowed
    # A restart starts with an empty process store, and the file is still there.
    after = _verifier(credential, FileLimitStore(path))
    assert _pay(after, 11, counterparty="vendor-a").reasons == [
        "over_counterparty:vendor-a:40+11>50"
    ]
    assert _pay(after, 61, counterparty="vendor-b").reasons == ["over_daily:40+61>100"]
    assert _pay(after, 60, counterparty="vendor-b").allowed


WORKER = """
import json, sys
from vouch.limit_store import FileLimitStore
from vouch.profiles.budgets import BudgetVerifier
path, count, credential, key = sys.argv[1], int(sys.argv[2]), *map(json.loads, sys.argv[3:])
budget = BudgetVerifier(credential, public_key=key, agent_did=credential["credentialSubject"]["id"],
                        store=FileLimitStore(path, wait_seconds=60))
print("ready", flush=True)
sys.stdin.readline()
for _ in range(count):
    print("yes" if budget.check_and_record(1, currency="USD").allowed else "no", flush=True)
"""


def _spender(path, count, credential):
    """Another process that pays 1 at a time and prints each answer."""
    process = subprocess.Popen(
        [sys.executable, "-c", WORKER, str(path), str(count)]
        + [json.dumps(credential), json.dumps(json.loads(OWNER.public_key_jwk))],
        cwd=ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert process.stdout.readline() == "ready\n"
    return process


def test_two_processes_share_one_limit(tmp_path):
    credential = _budget(daily=30)
    both = [_spender(tmp_path / "l.db", 20, credential) for _ in range(2)]
    for process in both:
        process.stdin.write("go\n")
        process.stdin.flush()
    answers = "".join(process.communicate(timeout=120)[0] for process in both).split()
    assert len(answers) == 40 and answers.count("yes") == 30


@pytest.mark.skipif(not hasattr(signal, "SIGKILL"), reason="needs SIGKILL")
def test_a_killed_process_leaves_every_yes_counted(tmp_path):
    credential = _budget(daily=10_000)
    path = tmp_path / "l.db"
    seen = 0
    for wait in (0.05, 0.12, 0.2):
        process = _spender(path, 10_000, credential)
        process.stdin.write("go\n")
        process.stdin.flush()
        assert process.stdout.readline() == "yes\n"
        time.sleep(wait)
        process.kill()
        seen += 1 + process.communicate(timeout=60)[0].count("yes\n")
        spent = _spent(credential, path)
        assert seen <= spent <= seen + 1  # the one it was writing may be counted
        seen = spent


def _spent(credential, path):
    over = _verifier(credential, FileLimitStore(path)).check_payment(10_001, currency="USD")
    return int(over.reasons[0].split(":")[1].split("+")[0])


# ---------------------------------------------------------------------------
# A store that does not answer, or answers wrongly
# ---------------------------------------------------------------------------


class Broken(LimitStore):
    """A store with one thing wrong. ``inner`` is what really holds the text."""

    def __init__(self, read=None, swap=None):
        self.inner = MemoryLimitStore()
        self._read, self._swap = read, swap
        self.swaps = 0

    def read(self, key):
        return self._read(self, key) if self._read else self.inner.read(key)

    def swap(self, key, old, new, keep_until):
        self.swaps += 1
        if self._swap:
            return self._swap(self, key, old, new, keep_until)
        return self.inner.swap(key, old, new, keep_until)


def _raise(*_):
    raise ConnectionError("the database is away")


async def _later(*_):
    return None


@pytest.mark.parametrize(
    "broken, reason",
    [
        (lambda: Broken(read=_raise), "limit_store_unavailable"),
        (lambda: Broken(swap=_raise), "limit_store_unavailable"),
        (lambda: Broken(swap=lambda *_: None), "limit_store_unavailable"),
        (lambda: Broken(swap=lambda *_: 1), "limit_store_unavailable"),
        (lambda: Broken(swap=lambda *_: "True"), "limit_store_unavailable"),
        (lambda: Broken(read=_later), "limit_store_unavailable"),
        (lambda: Broken(swap=_later), "limit_store_unavailable"),
        (lambda: Broken(swap=lambda *_: False), "limit_store_busy"),
        (lambda: Broken(read=lambda *_: b"{}"), "limit_record_unreadable"),
        (lambda: Broken(read=lambda *_: ""), "limit_record_unreadable"),
        (lambda: Broken(read=lambda *_: "{}"), "limit_record_unreadable"),
        (lambda: Broken(read=lambda *_: "[" * 100_000), "limit_record_unreadable"),
        (lambda: Broken(read=lambda *_: " " * (2 * 1024 * 1024)), "limit_record_unreadable"),
    ],
)
def test_no_answer_is_a_refusal(broken, reason, monkeypatch):
    monkeypatch.setattr(limit_store.time, "sleep", lambda seconds: None)
    store = broken()
    verifier = _verifier(_budget(daily=100), store)
    verdict = _pay(verifier, 1)
    assert not verdict.allowed and verdict.reasons == [reason]
    with pytest.raises(LimitStoreError) as failure:
        verifier.record_payment(1)
    assert failure.value.reason == reason
    if store._read is not None:
        assert verifier.check_payment(1, currency="USD").reasons == [reason]
        assert store.swaps == 0
    # What is wrong with the payment itself is still said.
    assert _pay(verifier, 1, scope="travel").reasons[0] == "scope_not_granted:travel"


def test_a_store_that_stays_busy_is_asked_a_bounded_number_of_times(monkeypatch):
    monkeypatch.setattr(limit_store.time, "sleep", lambda seconds: None)
    store = Broken(swap=lambda *_: False)
    with pytest.raises(LimitStoreBusyError):
        limit_store._change(store, "k", lambda text: ("a", None, None))
    assert store.swaps == 20


def test_a_lost_race_is_checked_again_on_the_new_total():
    credential = _budget(daily=100)

    def someone_first(store, key, old, new, keep_until):
        if store.swaps == 1:
            assert _pay(_verifier(credential, store.inner), 60).allowed
        return store.inner.swap(key, old, new, keep_until)

    verdict = _pay(_verifier(credential, Broken(swap=someone_first)), 60)
    assert verdict.reasons == ["over_daily:60+60>100"]


@pytest.mark.parametrize("store", [False, 0, "limits.db", object(), {}, _raise])
def test_something_that_is_not_a_store_is_refused_when_the_verifier_is_made(store):
    with pytest.raises(TypeError, match="read"):
        _verifier(_budget(daily=100), store)


# ---------------------------------------------------------------------------
# A record that was changed
# ---------------------------------------------------------------------------


def _record(credential, *payments):
    """The key and the record after ``payments``."""
    store = MemoryLimitStore()
    for amount, payee in payments:
        assert _pay(_verifier(credential, store), amount, counterparty=payee).allowed
    ((key, (text, keep_until)),) = store._records.items()
    return key, json.loads(text), keep_until


def _text(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":"))


CHANGES = {
    "format": [2, True, "1", None],
    "key": ["vouch-limit:budget:00", None],
    "n": [-1, 1.0, "1", True, None],
    "day": ["-5", "1e1", "+1", "1_0", "\uff11", "", ".5", 40, None, "NaN", "41", "9" * 101],
    "month": ["-5", "39", None, 40],
    "latest": ["", "2026-13-01T00:00:00Z", "2026-12-24", "2026-12-24T10:00:00.5Z", None, 5],
    "keepUntil": ["soon", 5],
    "caps": [None, [], {"x": None}, {"x": {}}, {"x": {"spent": {}, "until": 5}}],
}


@pytest.mark.parametrize("name, value", [(n, v) for n, values in CHANGES.items() for v in values])
def test_a_changed_record_is_a_refusal_and_never_nothing_spent(name, value):
    credential = _budget(daily=100, per_counterparty={"vendor-a": 50})
    key, record, _ = _record(credential, (40, "vendor-a"))
    store = MemoryLimitStore()
    assert store.swap(key, None, _text(record), None)
    good = _pay(_verifier(credential, store), 61, counterparty="vendor-b")
    assert good.reasons == ["over_daily:40+61>100"]
    changed = MemoryLimitStore()
    assert changed.swap(key, None, _text({**record, name: value}), None)
    verdict = _pay(_verifier(credential, changed), 1, counterparty="vendor-b")
    assert verdict.reasons == ["limit_record_unreadable"]


def test_a_record_with_a_name_too_many_too_few_or_twice_is_a_refusal():
    credential = _budget(daily=100)
    key, record, _ = _record(credential, (40, None))
    twice = _text(record).replace('"day":"40"', '"day":"40","day":"40"')
    fewer = {name: value for name, value in record.items() if name != "caps"}
    for text in (twice, _text({**record, "more": 1}), _text(fewer), json.dumps(record)):
        store = MemoryLimitStore()
        assert store.swap(key, None, text, None)
        assert _pay(_verifier(credential, store), 1).reasons == ["limit_record_unreadable"]


def test_a_total_changed_for_one_payee_is_a_refusal():
    credential = _budget(daily=100, per_counterparty={"vendor-a": 50})
    key, record, _ = _record(credential, (40, "vendor-a"))
    ((digest, held),) = record["caps"].items()
    (payee,) = held["spent"]
    for bad in ("-40", "4e1", 40, None):
        store = MemoryLimitStore()
        spent = {digest: {**held, "spent": {payee: bad}}}
        assert store.swap(key, None, _text({**record, "caps": spent}), None)
        verdict = _pay(_verifier(credential, store), 1, counterparty="vendor-a")
        assert verdict.reasons == ["limit_record_unreadable"]


# ---------------------------------------------------------------------------
# What the record holds and how long it is kept
# ---------------------------------------------------------------------------


def _window(credential, start, end):
    credential = {**credential, "validFrom": start, "validUntil": end}
    del credential["proof"]
    credential["proof"] = data_integrity.build_proof(
        credential, bud._raw_priv(OWNER_SIGNER), OWNER_SIGNER.verification_method_id()
    )
    return credential


def test_the_record_names_nobody_and_is_kept_past_the_budgets_last_month():
    credential = _window(
        _budget(daily=100, per_counterparty={"vendor-a": 50}),
        "2027-01-30T00:00:00Z",
        "2027-02-03T00:00:00Z",
    )
    store = MemoryLimitStore()
    moment = datetime(2027, 1, 31, 10, 0, tzinfo=timezone.utc)
    verifier = _verifier(credential, store)
    assert _pay(verifier, "40.50", counterparty="vendor-a", now=moment).allowed
    ((key, (text, keep_until)),) = store._records.items()
    record = json.loads(text)
    assert key == record["key"] and key.startswith("vouch-limit:budget:") and len(key) == 83
    assert record["day"] == record["month"] == "40.50" and record["n"] == 1
    assert record["latest"] == "2027-01-31T10:00:00Z"
    assert record["keepUntil"] == "2027-03-02T00:00:00Z"
    assert keep_until == datetime(2027, 3, 2, tzinfo=timezone.utc).timestamp()
    for name in ("vendor", "agent.example", "owner.example"):
        assert name not in text
    # A shorter budget for the same agent does not shorten that.
    shorter = _window(credential, "2027-01-30T00:00:00Z", "2027-01-31T12:00:00Z")
    verifier = _verifier(shorter, store)
    assert _pay(verifier, 1, counterparty="vendor-b", now=moment).allowed
    assert store._records[key][1] == keep_until


def test_a_new_month_starts_at_zero_and_the_payee_cap_lasts_as_long_as_its_budget():
    credential = _window(
        _budget(daily=100, monthly=150, per_counterparty={"vendor-a": 60}),
        "2027-01-30T00:00:00Z",
        "2027-02-10T00:00:00Z",
    )
    verifier = _verifier(credential, MemoryLimitStore())
    last, first = (datetime(2027, m, d, 23, 59, tzinfo=timezone.utc) for m, d in ((1, 31), (2, 1)))
    assert _pay(verifier, 50, counterparty="vendor-a", now=last - timedelta(days=1)).allowed
    assert _pay(verifier, 100, counterparty="b", now=last).allowed
    assert _pay(verifier, 1, counterparty="b", now=last).reasons == [
        "over_daily:100+1>100",
        "over_monthly:150+1>150",
    ]
    assert _pay(verifier, 100, counterparty="b", now=first).allowed
    over = _pay(verifier, 11, counterparty="vendor-a", now=first + timedelta(days=1))
    assert over.reasons == ["over_counterparty:vendor-a:50+11>60"]


def test_a_budget_ends_by_the_later_of_the_clock_and_the_last_payment():
    credential = _window(_budget(daily=100), "2027-01-10T00:00:00Z", "2027-01-12T00:00:00Z")
    longer = _window(credential, "2027-01-10T00:00:00Z", "2027-02-12T00:00:00Z")
    store = MemoryLimitStore()
    day = datetime(2027, 1, 11, tzinfo=timezone.utc)
    assert _pay(_verifier(credential, store), 1, now=day).allowed
    assert _pay(_verifier(longer, store), 1, now=day + timedelta(days=9)).allowed
    # By this clock it has two days left. The reasons say what ended it.
    assert _pay(_verifier(credential, store), 1, now=day).reasons == [
        "budget_credential_expired",
        "clock_behind_last_payment:2027-01-20T00:00:00Z",
    ]
    # And it starts by this computer's own clock.
    early = _pay(_verifier(longer, store), 1, now=day - timedelta(days=5))
    assert "budget_credential_not_yet_valid" in early.reasons


def test_which_budgets_share_a_total():
    store = MemoryLimitStore()

    def left(credential, signer=OWNER, agent=AGENT, **options):
        verifier = bud.BudgetVerifier(
            credential, public_key=signer.public_key_jwk, agent_did=agent, store=store
        )
        return verifier.check_payment(100, **{"currency": "USD", **options}).allowed

    assert _pay(_verifier(_budget(daily=100), store), 100).allowed
    assert not left(_budget(daily=100, valid_seconds=600))
    assert not left(_budget(daily=100, scope=["payments", "payments"]))
    assert left(_budget(daily=100, currency="EUR"), currency="EUR")
    assert left(_budget(daily=100, scope=["payments", "tolls"]))
    other = "did:web:other.example.com"
    assert left(_budget(daily=100, subject_did=other), agent=other)
    second = generate_identity(domain="second-owner.example.com")
    signer = Signer(private_key=second.private_key_jwk, did=second.did)
    assert left(
        bud.build_budget_credential(signer, subject_did=AGENT, currency="USD", daily=100), second
    )


def test_a_budget_that_fails_its_checks_touches_no_shared_total():
    store = MemoryLimitStore()
    credential = _budget(daily=100)
    stranger = generate_identity(domain="owner.example.com")  # the owner's name, another key
    forged = bud.BudgetVerifier(
        credential, public_key=stranger.public_key_jwk, agent_did=AGENT, store=store
    )
    forged.record_payment(100)
    assert not _pay(forged, 1).allowed and not store._records
    assert _pay(_verifier(credential, store), 100).allowed


def test_an_outside_mandate_is_checked_on_its_own():
    credential = _budget(daily=100)
    assert (
        bud.BudgetVerifier(credential, public_key=OWNER.public_key_jwk, agent_did=AGENT)
        .check_and_record(100, currency="USD")
        .allowed
    )
    mandate = {"amount": "100", "currency": "USD"}
    assert bud.verify_mandate_within_budget(
        credential, mandate, budget_public_key=OWNER.public_key_jwk, agent_did=AGENT
    ).allowed


def test_a_record_that_is_full_says_so_and_keeps_what_it_held(monkeypatch):
    store = MemoryLimitStore()
    older = _window(
        _budget(daily=100, per_counterparty={"vendor-a": 50}),
        "2027-01-10T00:00:00Z",
        "2027-01-12T00:00:00Z",
    )
    newer = _window(
        _budget(daily=100, per_counterparty={"vendor-b": 50}),
        "2027-01-10T00:00:00Z",
        "2027-02-12T00:00:00Z",
    )
    day = datetime(2027, 1, 11, tzinfo=timezone.utc)
    first, second = _verifier(older, store), _verifier(newer, store)
    assert _pay(first, 10, counterparty="vendor-a", now=day).allowed
    ((key, (text, _)),) = store._records.items()
    monkeypatch.setattr(limit_store, "_MAX_RECORD_CHARS", len(text) + 20)
    # The second budget's cap needs room that the record no longer has.
    assert _pay(second, 10, counterparty="vendor-b", now=day).reasons == ["limit_record_full"]
    with pytest.raises(LimitRecordFullError) as failure:
        second.record_payment(10, counterparty="vendor-b", now=day)
    assert failure.value.reason == "limit_record_full"
    assert isinstance(failure.value, LimitStoreError)
    assert not isinstance(failure.value, LimitRecordError)
    assert store._records[key][0] == text
    # What fits is still counted, on the same totals.
    assert _pay(first, 10, counterparty="vendor-a", now=day).allowed
    over = _pay(first, 100, counterparty="other", now=day)
    assert over.reasons == ["over_daily:20+100>100"]
    # Once the older budget has ended, its caps make room.
    assert _pay(second, 10, counterparty="vendor-b", now=day + timedelta(days=2)).allowed


def test_every_limit_makes_its_key_in_one_way():
    named = {"agent": AGENT, "currency": "USD", "issuer": OWNER.did, "scope": ["payments"]}
    digest = hashlib.sha256(jcs.canonicalize(named)).hexdigest()
    assert limit_store._key("budget", named) == "vouch-limit:budget:" + digest
    store = MemoryLimitStore()
    assert _pay(_verifier(_budget(daily=100), store), 1).allowed
    assert list(store._records) == ["vouch-limit:budget:" + digest]
    assert limit_store._key("epoch", named) == "vouch-limit:epoch:" + digest


def test_a_total_stays_exact_and_refuses_when_it_cannot():
    store = MemoryLimitStore()
    verifier = _verifier(_budget(monthly="0.3"), store)
    for _ in range(3):
        assert _pay(verifier, 0.1).allowed
    assert _pay(verifier, "0.000000000000000000000000000001").reasons == [
        "over_monthly:0.3+1E-30>0.3"
    ]
    key, record, _ = _record(_budget(daily="999999999999999999999999999999"), ("1", None))
    huge = MemoryLimitStore()
    at_the_end = "9" * 50 + "." + "9" * 30
    assert huge.swap(key, None, _text({**record, "month": at_the_end}), None)
    verdict = _pay(_verifier(_budget(), huge), Decimal("0.1"))
    assert verdict.reasons == ["tally_out_of_range"]
