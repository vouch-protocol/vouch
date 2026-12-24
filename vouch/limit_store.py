"""
Where Vouch Protocol keeps the running totals behind a limit.

A limit that adds up over time (what an agent spent this month, the newest
epoch a governor signed) is kept as one small text record in a
:class:`LimitStore`. The store has two methods, ``read`` and ``swap``. It never
adds numbers and never looks inside the text: the code that owns the limit
does that, in exact decimals.

Two stores are provided:

- :class:`MemoryLimitStore` keeps the records in this process. It is the
  default, and one is shared by everything in the process. The records end
  with the process.
- :class:`FileLimitStore` keeps them in one file. They survive a restart, and
  several processes on one computer can share the file.

Example::

    from vouch.limit_store import FileLimitStore
    from vouch.profiles.budgets import BudgetVerifier

    budget = BudgetVerifier(credential, public_key=key, agent_did=agent.did,
                            store=FileLimitStore("/var/lib/myapp/limits.db"))

Give the file's full path. A short name such as ``limits.db`` is looked up in
the folder the program was started from, so a start from another folder would
begin a new file.

For several computers, write your own store over the database you have. In SQL
the swap is ``UPDATE limits SET record = :new WHERE key = :key AND record =
:old``, and one changed row means True. When ``old`` is None it is an
``INSERT`` that writes nothing when the key is already there.
"""

from __future__ import annotations

import contextlib
import hashlib
import inspect
import json
import logging
import os
import pathlib
import random
import shlex
import stat
import threading
import time
import weakref
from abc import ABC, abstractmethod
from typing import Any, Callable, Dict, Iterator, Optional, Tuple, TypeVar

from vouch import _forksafe
from vouch.crypto import jcs
from vouch.exceptions import VouchError

logger = logging.getLogger(__name__)

_DEFAULT_MAX_RECORDS = 100_000
"""The most records the memory store keeps. When it is full of live records,
a new one is refused with ``limit_record_full``."""

_DEFAULT_MAX_CHARS = 256 * 1024 * 1024
"""The most text the memory store keeps, keys and records together (256 MiB:
every record is ASCII, so one character is one byte)."""


def _posix() -> bool:
    """True on Linux, macOS and other POSIX systems, where the file store can
    check who owns its file and folders."""
    return os.name == "posix"


class LimitStoreError(VouchError):
    """The store could not answer, so the limit is not known. Callers refuse."""

    #: What a payment refused for this gives as its reason.
    reason = "limit_store_unavailable"


class LimitStoreBusyError(LimitStoreError):
    """Others kept changing the record, so this change was not written."""

    reason = "limit_store_busy"


class LimitRecordError(LimitStoreError):
    """The record in the store is not one Vouch Protocol wrote."""

    reason = "limit_record_unreadable"


class LimitRecordFullError(LimitStoreError):
    """The record of this limit holds as much as one record can (1 MiB), or
    the memory store is full of live records, so nothing more was written."""

    reason = "limit_record_full"


class LimitStore(ABC):
    """Keeps one text record under each key.

    What a store must promise:

    1. ``swap`` writes ``new`` only when the stored text is exactly ``old``.
       ``old`` is None when no record may exist yet. This is one step for every
       process that shares the store.
    2. It says True only once the write would survive a restart (the memory
       store cannot promise this, and says so).
    3. It raises when it cannot tell. It never guesses.
    4. It keeps a record until ``keep_until``, or for good when that is None.
       When full it raises. It never drops a live record.
    5. It never reads or changes the text.

    A missing record means "nothing spent yet". So never put a cache that
    drops entries behind this.
    """

    @abstractmethod
    def read(self, key: str) -> Optional[str]:
        """The text stored under ``key``, or None when there is none.

        Raises:
          Exception: the store cannot say (any exception counts).
        """

    @abstractmethod
    def swap(self, key: str, old: Optional[str], new: str, keep_until: Optional[float]) -> bool:
        """Write ``new`` under ``key`` if the stored text is still ``old``.

        Args:
          keep_until: seconds since 1970 after which the record may go, or
            None to keep it for good.

        Returns:
          True when ``new`` was written, False when the stored text is not
          ``old``.

        Raises:
          Exception: the store cannot say (any exception counts).
        """


_forks = 0
"""How many times this process forked, counted in the parent and in the child."""


def _count_fork() -> None:
    global _forks
    _forks += 1


if hasattr(os, "register_at_fork"):  # not on Windows
    os.register_at_fork(before=_count_fork)


class MemoryLimitStore(LimitStore):
    """Keeps the records in this process, for one process only.

    The records end with the process. When the process forks, it and its child
    each go on with their own copy, and the store logs that once. Use
    :class:`FileLimitStore`, or a store of your own, where a limit has to
    outlive the process or cover more than one.

    Args:
      max_records: the most records kept. At that size, records past their
        ``keep_until`` go first, and then a new one is refused with
        :class:`LimitRecordFullError` (``limit_record_full``). Whether a
        record is past its time is judged by how long this process has run
        since the record was written, so a clock set ahead never makes a
        record go early.
      max_chars: the most text kept, keys and records together (256 MiB by
        default). A write that would go past it is refused the same way, so a
        full store refuses and never runs the process out of memory.
    """

    def __init__(
        self, max_records: int = _DEFAULT_MAX_RECORDS, *, max_chars: int = _DEFAULT_MAX_CHARS
    ) -> None:
        if isinstance(max_records, bool) or not isinstance(max_records, int) or max_records < 1:
            raise ValueError("max_records must be a whole number above zero")
        if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
            raise ValueError("max_chars must be a whole number above zero")
        self._max_records = max_records
        self._max_chars = max_chars
        self._chars = 0
        self._records: Dict[str, Tuple[str, Optional[float]]] = {}
        #: For each record, a time no later than now (seconds since 1970) and
        #: the time.monotonic() it was taken at.
        self._written: Dict[str, Tuple[float, float]] = {}
        self._lock = threading.Lock()
        self._forks = _forks
        self._fork_said = False
        _forksafe.track(self)

    def _after_fork(self) -> None:
        self._lock = threading.Lock()
        self._fork_said = False

    @property
    def _forked(self) -> bool:
        """True once the process forked while this store was alive. The parent
        and the child then each hold a copy, and neither sees what the other
        writes."""
        return self._forks != _forks

    def _now(self, key: str) -> float:
        """The time now as far as the record under ``key`` can tell: the clock,
        but never later than the time it was written plus the time this
        process has run since. A clock set ahead then never ends a record."""
        now = time.time()
        written = self._written.get(key)
        if written is None:
            return now
        at, then = written
        return min(now, at + max(0.0, time.monotonic() - then))

    def _full(self, new_key: bool, growth: int) -> bool:
        """True when one more record (``new_key``), or ``growth`` more
        characters, would go past what this store keeps."""
        if new_key and len(self._records) >= self._max_records:
            return True
        return growth > 0 and self._chars + growth > self._max_chars

    def read(self, key: str) -> Optional[str]:
        """The text stored under ``key``, or None."""
        with self._lock:
            held = self._records.get(key)
        return None if held is None else held[0]

    def swap(self, key: str, old: Optional[str], new: str, keep_until: Optional[float]) -> bool:
        """Write ``new`` if the stored text is still ``old``.

        Raises:
          LimitRecordFullError: the store is full of live records.
        """
        with self._lock:
            held = self._records.get(key)
            if (None if held is None else held[0]) != old:
                return False
            before = 0 if held is None else len(key) + len(held[0])
            if self._full(held is None, len(key) + len(new) - before):
                ended = [
                    k
                    for k, (_, end) in self._records.items()
                    if k != key and end is not None and end < self._now(k)
                ]
                for gone in ended:
                    self._chars -= len(gone) + len(self._records.pop(gone)[0])
                    del self._written[gone]
                if self._full(held is None, len(key) + len(new) - before):
                    raise LimitRecordFullError("the limit store is full of live records")
            self._written[key] = (self._now(key), time.monotonic())
            self._records[key] = (new, keep_until)
            self._chars += len(key) + len(new) - before
            say = self._forked and not self._fork_said
            self._fork_said = self._fork_said or say
        if say:
            logger.warning(
                "this process forked, so it and its child each keep their own copy of the "
                "limits held in memory. To share one count between processes, use "
                "vouch.limit_store.FileLimitStore"
            )
        return True


_making_file = threading.Lock()


def _check_folder(folder: str) -> None:
    """Raise LimitStoreError unless ``folder`` belongs to this user (or to
    root) and no other user can add a file to it."""
    _check_owned(folder, os.stat(folder), folder=True)  # an OSError is for the caller


def _check_owned(path: str, found: Any, *, folder: bool) -> None:
    """Raise LimitStoreError, with the command that puts it right, unless
    ``path`` belongs to this user (a folder may belong to root too) and no
    other user can change it. ``found`` is its ``os.stat``."""
    me = os.geteuid()
    shown = shlex.quote(path)
    what = f"the folder {path} of the limit file" if folder else f"the limit file {path}"
    elsewhere = "Run: mkdir -m 700 ~/limits, and keep the limit file in that folder"
    if found.st_uid != me and not (folder and found.st_uid == 0):
        if folder:
            raise LimitStoreError(f"{what} belongs to another user. {elsewhere}")
        raise LimitStoreError(f"{what} belongs to another user. Run: sudo chown {me} {shown}")
    if found.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        if not folder:
            raise LimitStoreError(f"other users can change {what}. Run: chmod 600 {shown}")
        # Only a folder of this user's own, that is not meant to be shared,
        # gets the chmod advice. A shared folder such as /tmp stays as it is.
        if found.st_uid == me and not found.st_mode & stat.S_ISVTX:
            raise LimitStoreError(
                f"other users can add files to {what}. Run: chmod go-w {shown}, and "
                "remove any file in it that you did not make, or keep the limit file "
                "in a folder of your own"
            )
        raise LimitStoreError(f"other users can add files to {what}. {elsewhere}")


def _check_above(folder: str) -> None:
    """Raise LimitStoreError unless every folder above ``folder`` belongs to
    this user or to root, and no other user can rename what is in it. A shared
    folder with the sticky bit, such as /tmp, passes: there only the owner of
    a folder in it may rename that folder."""
    me = os.geteuid()
    elsewhere = "Run: mkdir -m 700 ~/limits, and keep the limit file in that folder"
    at = folder
    while True:
        above = os.path.dirname(at)
        if above == at:
            return
        at = above
        found = os.stat(at)  # an OSError is for the caller
        what = f"the folder {at} above the limit file"
        if found.st_uid not in (me, 0):
            raise LimitStoreError(f"{what} belongs to another user. {elsewhere}")
        if found.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and not found.st_mode & stat.S_ISVTX:
            if found.st_uid == me:
                raise LimitStoreError(
                    f"other users can rename folders in {what}. Run: chmod go-w "
                    f"{shlex.quote(at)}, or keep the limit file in a folder of your own"
                )
            raise LimitStoreError(f"other users can rename folders in {what}. {elsewhere}")


_SQLITE_FILES = ("-journal", "-wal", "-shm")
"""The files SQLite keeps next to a database, and reads as part of it."""


def _check_sqlite_files(real: str) -> None:
    """Raise LimitStoreError when a file SQLite keeps next to ``real`` (such
    as ``limits.db-journal``) is there and was not made by this user alone:
    SQLite would read it as part of the limits."""
    me = os.geteuid()
    for ending in _SQLITE_FILES:
        path = real + ending
        try:
            found = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError as e:
            raise LimitStoreError(
                f"cannot check the file {path} next to the limit file: "
                f"{e.strerror or type(e).__name__}"
            ) from None
        if found.st_nlink == 0:
            # SQLite removed it while it was being looked at, as it does after
            # each write. A file with no name left can never be opened again,
            # so it counts as missing. A journal that is there may also be a
            # new one from the next write: only a link (a symlink or a second
            # name) or a file that is not this user's alone is refused.
            continue
        if (
            not stat.S_ISREG(found.st_mode)
            or found.st_uid != me
            or found.st_nlink > 1
            or found.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        ):
            raise LimitStoreError(
                f"the file {path} next to the limit file was not made by this program "
                f"alone, and SQLite would read it as part of the limits. Remove it: "
                f"rm {shlex.quote(path)}"
            )


def _make_folders(folder: str) -> None:
    """Make ``folder`` and each folder above it that is not there yet, each
    one for this user alone."""
    missing = []
    at = folder
    while not os.path.exists(at):
        missing.append(at)
        above = os.path.dirname(at)
        if above == at:
            break
        at = above
    for part in reversed(missing):
        with contextlib.suppress(FileExistsError):
            os.mkdir(part, 0o700)


def _permission_advice(path: str) -> str:
    """What to run when this user may not make or open the limit file."""
    folder = shlex.quote(os.path.dirname(path))
    return (
        ". Keep the limit file in a folder of your own. Run: mkdir -m 700 ~/limits, and "
        "use ~/limits/limits.db. Or let this user have the folder. Run: "
        f"sudo install -d -m 700 -o {os.geteuid()} {folder}"
    )


_MAX_LINKS = 40


def _check_links(path: str) -> None:
    """Raise LimitStoreError unless every link on the way to ``path`` sits in
    a folder that passes :func:`_check_folder`, so nobody else can point it at
    another file. A link that points to another link is followed, one link at
    a time, and each one is checked. Parts of the path that are not there yet
    are left for later."""
    at = os.sep  # the folder reached so far: it holds no link
    left = list(pathlib.PurePath(path).parts[1:])
    links = 0
    while left:
        part = left.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            at = os.path.dirname(at)
            continue
        step = os.path.join(at, part)
        if not os.path.islink(step):
            at = step
            continue
        links += 1
        if links > _MAX_LINKS:
            raise LimitStoreError(f"too many links on the way to the limit file {path}")
        _check_folder(at)  # an OSError is for the caller
        target = pathlib.PurePath(os.readlink(step))
        if target.is_absolute():
            at = os.sep
            left = list(target.parts[1:]) + left
        else:
            left = list(target.parts) + left


class FileLimitStore(LimitStore):
    """Keeps the records in one file, so they survive a restart.

    Several processes on one computer can share the file. Each write is on the
    disk before ``swap`` says True, and a program or a computer that stops in
    the middle of a write leaves the record as it was. The file is an SQLite
    database. Keep it on a local disk, because a network drive may not lock
    files. It never deletes a record.

    Give the file's full path. A short name such as ``limits.db`` is looked up
    in the folder the program was started from. A file that is not there is
    made, for its owner alone, and the store logs one warning with the full
    path, because every limit in a new file starts at zero.

    On Linux and macOS the store also checks who may change the file. A file
    that was there before has to belong to the user the program runs as, and no other
    user may be able to change it. Its folder has to belong to that user (or
    to root), and no other user may be able to add a file to it, because
    SQLite keeps files of its own next to the database. A file SQLite would
    read next to it (such as ``limits.db-journal``) has to be this user's
    alone too. Each folder above it has to belong to that user or to root,
    and no other user may be able to rename what is in it (a shared folder
    with the sticky bit, such as /tmp, is fine). Folders that are not there
    are made, each for its owner alone.
    A link on the way to the file has to sit in such a folder too, and so does
    each link it leads to. The store then keeps to the file it checked: before
    and after each use it checks that the file and its folder are still the
    ones it checked, and still private. When either was replaced, the store
    stops with an error and never starts again from zero.

    On Windows and other systems that are not POSIX, the store cannot check
    who owns the file and its folders, so it does not open: use
    :class:`MemoryLimitStore` or a store of your own there. When this user may
    not make or open the file, the error says what to run.

    Args:
      path: the file. It is made, with its folder, when it is not there.
      wait_seconds: how long to wait for another process to finish its write.
      create: pass False once the file exists, so that a file that went away
        is an error and never a new start at zero.

    Raises:
      LimitStoreError: the file cannot be used, or this system is not POSIX.
        The message says why.
      ValueError: ``create`` is not True or False.
    """

    def __init__(self, path: Any, *, wait_seconds: float = 10.0, create: bool = True) -> None:
        if not isinstance(create, bool):
            raise ValueError("create must be True or False")
        self.path = os.path.abspath(os.fsdecode(path))
        self._wait = float(wait_seconds)
        if not _posix():
            raise LimitStoreError(
                f"cannot use the limit file {self.path}: on this system the store cannot "
                "check who else may change the file or add files next to it. Use "
                "MemoryLimitStore, or a store of your own"
            )
        with _making_file:
            try:
                if create:
                    # The links already there are checked before any folder is
                    # made through them.
                    _check_links(self.path)
                    _make_folders(os.path.dirname(self.path))
                # SQLite reads the files it keeps next to the database (such as
                # "limits.db-journal") as part of it, so the folder has to be
                # private too. A link is judged by the folder of its target
                # too, and by the folder it sits in.
                _check_links(self.path)
                _check_folder(os.path.dirname(self.path))
                if create:
                    with contextlib.suppress(FileExistsError):
                        # Only a new file is opened here. To close one that is in
                        # use would let go of the locks this process has on it.
                        os.close(os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600))
                # From here on the store opens the file itself, never the links
                # on the way to it.
                self._real = os.path.realpath(self.path)
                found = os.stat(self._real)
                _check_folder(os.path.dirname(self._real))
                # Nobody else may rename a folder on the way, so nobody can put
                # a folder of their own in its place and take it away again.
                _check_above(os.path.dirname(self._real))
                folder = os.stat(os.path.dirname(self._real))
            except OSError as e:
                if isinstance(e, FileNotFoundError) and not create:
                    raise LimitStoreError(
                        f"the limit file {self.path} is not there. To start a new one, with "
                        "every limit at zero, leave out create=False"
                    ) from None
                advice = _permission_advice(self.path) if isinstance(e, PermissionError) else ""
                raise LimitStoreError(
                    f"cannot use the limit file {self.path}: "
                    f"{e.strerror or type(e).__name__}{advice}"
                ) from None
        if not stat.S_ISREG(found.st_mode):
            raise LimitStoreError(f"cannot use the limit file {self.path}: it is not a file")
        _check_owned(self.path, found, folder=False)
        #: The file itself: two stores with the same one share every record.
        self._identity: Tuple[int, int] = (found.st_dev, found.st_ino)
        self._folder_identity: Tuple[int, int] = (folder.st_dev, folder.st_ino)
        _, table = self._run("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'limits'")
        if table is None:
            if not create:
                raise LimitStoreError(
                    f"the limit file {self.path} holds no limits. To start it, with every "
                    "limit at zero, leave out create=False"
                )
            self._run(
                "CREATE TABLE IF NOT EXISTS limits "
                "(key TEXT PRIMARY KEY, record TEXT NOT NULL, keep_until REAL)"
            )
            logger.warning(
                "started a new limit file at %s. Every limit in it starts at zero", self.path
            )

    def _run(self, statement: str, values: Tuple[Any, ...] = ()) -> Tuple[int, Any]:
        """Run one statement on a connection of its own. Returns how many rows
        it changed and the first row it gave."""
        try:
            import sqlite3
        except ImportError:  # a Python built without it
            raise LimitStoreError(
                "this Python has no sqlite3 module, which keeps the file"
            ) from None
        # "rw": a file that went away is an error, never an empty store.
        where = pathlib.Path(self._real).as_uri() + "?mode=rw"
        self._still_the_same()
        try:
            with contextlib.closing(
                sqlite3.connect(where, uri=True, timeout=self._wait, isolation_level=None)
            ) as db:
                # A write is on the disk before the statement returns.
                db.execute("PRAGMA synchronous = EXTRA")
                db.execute("PRAGMA fullfsync = ON")
                done = db.execute(statement, values)
                row = done.fetchone()
                changed = done.rowcount
        except (sqlite3.Error, sqlite3.Warning) as e:
            raise LimitStoreError(f"the limit file {self.path} did not answer: {e}") from e
        # A file or folder put in place of these and left there is caught
        # here, and the answer does not count. No other user can put one in
        # and take it away again, because no folder on the way lets them
        # rename what is in it.
        self._still_the_same()
        return changed, row

    def _still_the_same(self) -> None:
        """Raise LimitStoreError unless the file and its folder are the ones
        this store checked when it was made, and still private, and SQLite
        finds no file next to it that someone else made."""
        folder_path = os.path.dirname(self._real)
        try:
            found = os.stat(self._real)
            folder = os.stat(folder_path)
        except OSError as e:
            raise LimitStoreError(
                f"cannot use the limit file {self.path}: {e.strerror or type(e).__name__}"
            ) from None
        if (found.st_dev, found.st_ino) != self._identity or (
            folder.st_dev,
            folder.st_ino,
        ) != self._folder_identity:
            raise LimitStoreError(
                f"the limit file {self.path} is not the one this store checked: it or its "
                "folder was replaced. Each payment is refused until the same file is back "
                "in place, or the program is started again with the right file"
            )
        _check_owned(self._real, found, folder=False)
        _check_owned(folder_path, folder, folder=True)
        try:
            _check_above(folder_path)
        except OSError as e:
            raise LimitStoreError(
                f"cannot use the limit file {self.path}: {e.strerror or type(e).__name__}"
            ) from None
        _check_sqlite_files(self._real)

    def read(self, key: str) -> Optional[str]:
        """The text stored under ``key``, or None.

        Raises:
          LimitStoreError: the file cannot be read.
        """
        _, row = self._run("SELECT record FROM limits WHERE key = ?", (key,))
        if row is None:
            return None
        if not isinstance(row[0], str):
            raise LimitRecordError(f"the limit file {self.path} holds something other than text")
        return row[0]

    def swap(self, key: str, old: Optional[str], new: str, keep_until: Optional[float]) -> bool:
        """Write ``new`` if the stored text is still ``old``. One statement, so
        it is one step for every process that has the file open.

        Raises:
          LimitStoreError: the file cannot be written.
        """
        if old is None:
            changed, _ = self._run(
                "INSERT OR IGNORE INTO limits (key, record, keep_until) VALUES (?, ?, ?)",
                (key, new, keep_until),
            )
        else:
            changed, _ = self._run(
                "UPDATE limits SET record = ?, keep_until = ? WHERE key = ? AND record = ?",
                (new, keep_until, key, old),
            )
        return changed == 1


# ---------------------------------------------------------------------------
# The store everything in this process shares
# ---------------------------------------------------------------------------

_default_lock = threading.Lock()
_default_store: Optional[LimitStore] = None


def _default_limit_store() -> LimitStore:
    """The memory store that everything in this process shares when it is
    given no store of its own."""
    global _default_store
    with _default_lock:
        if _default_store is None:
            _default_store = MemoryLimitStore()
        return _default_store


def _store_or_default(store: Any) -> Any:
    """``store``, or the process's own when it is None.

    Raises:
      TypeError: ``store`` has no ``read`` and ``swap``.
    """
    if store is None:
        return _default_limit_store()
    if not callable(getattr(store, "read", None)) or not callable(getattr(store, "swap", None)):
        raise TypeError("a limit store has read(key) and swap(key, old, new, keep_until)")
    return store


# ---------------------------------------------------------------------------
# Changing a record: read it, work out the new one, swap it in
# ---------------------------------------------------------------------------

_TRIES = 20
_locks_lock = threading.Lock()
_locks: "weakref.WeakValueDictionary[str, Any]" = weakref.WeakValueDictionary()


@_forksafe.on_fork
def _after_fork() -> None:
    global _default_lock, _locks_lock, _locks, _making_file
    _default_lock = threading.Lock()
    _locks_lock = threading.Lock()
    _locks = weakref.WeakValueDictionary()
    _making_file = threading.Lock()


@contextlib.contextmanager
def _in_turn(key: str) -> Iterator[None]:
    """Threads of this process take turns on one key, so they do not race each
    other in the store. Other processes meet in :meth:`LimitStore.swap`."""
    with _locks_lock:
        lock = _locks.get(key)
        if lock is None:
            lock = _locks[key] = threading.RLock()
    with lock:
        yield


def _ask(method: Callable[..., Any], *values: Any) -> Any:
    """What the store says. Whatever it raises is a :class:`LimitStoreError`."""
    try:
        answer = method(*values)
    except LimitStoreError as e:
        logger.warning("the limit store did not answer: %s", e)
        raise
    except Exception as e:  # noqa: BLE001 - a store that cannot say is a refusal
        logger.warning("the limit store did not answer: %s", type(e).__name__)
        raise LimitStoreError(f"the limit store did not answer: {type(e).__name__}") from e
    if _to_await(answer):
        raise LimitStoreError("the limit store is async, and a limit needs one that is not")
    return answer


def _to_await(answer: Any) -> bool:
    """True when ``answer`` is something to await, from a function that is
    async. It is closed, since nothing will run it."""
    if not inspect.isawaitable(answer):
        return False
    close = getattr(answer, "close", None)
    if close is not None:
        close()
    return True


def _read(store: Any, key: str) -> Optional[str]:
    """The text under ``key``, or None.

    Raises:
      LimitStoreError: the store did not say.
    """
    text = _ask(store.read, key)
    if text is not None and not isinstance(text, str):
        raise LimitRecordError(f"the limit store gave {type(text).__name__}, not text")
    return text


def _key(kind: str, named: Dict[str, Any]) -> str:
    """The key of one limit: its kind (such as ``budget`` or ``epoch``), and the
    SHA-256 of the JCS form of what names it. Every language writes it this
    way, so they find each other's records."""
    return f"vouch-limit:{kind}:" + hashlib.sha256(jcs.canonicalize(named)).hexdigest()


_T = TypeVar("_T")


def _change(
    store: Any,
    key: str,
    work: Callable[[Optional[str]], Tuple[Optional[str], Optional[float], _T]],
) -> _T:
    """Change the record under ``key`` in one step.

    ``work`` gets the stored text (None when there is none) and gives back the
    new text, how long to keep it, and the answer. A new text of None writes
    nothing. When another process wrote first, ``work`` runs again on what is
    there now. The answer counts only once the new text is written.

    Raises:
      LimitStoreError: the store did not say, or stayed busy.
    """
    with _in_turn(key):
        for turn in range(_TRIES):
            if turn:  # someone else wrote first: step aside for a moment
                time.sleep(random.uniform(0, min(0.1, 0.001 * 2**turn)))
            old = _read(store, key)
            new, keep_until, answer = work(old)
            if new is None:
                return answer
            wrote = _ask(store.swap, key, old, new, keep_until)
            if wrote is True:
                return answer
            if wrote is not False:
                raise LimitStoreError("the limit store's swap must say True or False")
    raise LimitStoreBusyError("others kept changing this limit; try again")


# ---------------------------------------------------------------------------
# The text of a record
# ---------------------------------------------------------------------------

_FORMAT = 1
_MAX_RECORD_CHARS = 1024 * 1024


def _write_record(key: str, count: int, fields: Dict[str, Any]) -> str:
    """The text of a record: sorted JSON with no spaces, ASCII only. ``count``
    goes up by one with every change, so an old text never comes back.

    Raises:
      LimitRecordFullError: the record would be too large to read again.
    """
    record = {**fields, "format": _FORMAT, "key": key, "n": count}
    text = json.dumps(record, sort_keys=True, separators=(",", ":"))
    if len(text) > _MAX_RECORD_CHARS:
        raise LimitRecordFullError("the record of this limit is full: it holds 1 MiB at most")
    return text


def _read_record(text: str, key: str) -> Dict[str, Any]:
    """A record as :func:`_write_record` wrote it, for this key.

    Raises:
      LimitRecordError: it is anything else.
    """
    record: Any = None
    if len(text) <= _MAX_RECORD_CHARS:
        with contextlib.suppress(ValueError, RecursionError):
            record = json.loads(text)
    if (
        not isinstance(record, dict)
        or not _whole(record.get("format"))
        or record["format"] != _FORMAT
        or record.get("key") != key
        or not _whole(record.get("n"))
        # The one text a record has. A repeated name or a stray space is not it.
        or json.dumps(record, sort_keys=True, separators=(",", ":")) != text
    ):
        raise LimitRecordError("the record of this limit is not one Vouch Protocol wrote")
    return record


def _whole(value: Any) -> bool:
    """True for a whole number of zero or more."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


__all__ = [
    "FileLimitStore",
    "LimitRecordError",
    "LimitRecordFullError",
    "LimitStore",
    "LimitStoreBusyError",
    "LimitStoreError",
    "MemoryLimitStore",
]
