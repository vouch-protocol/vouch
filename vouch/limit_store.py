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
  several processes on one computer can share the file, in any language: it
  is the file the other Vouch Protocol SDKs keep too.

Example::

    from vouch.limit_store import FileLimitStore
    from vouch.profiles.budgets import BudgetVerifier

    budget = BudgetVerifier(credential, public_key=key, agent_did=agent.did,
                            store=FileLimitStore("/var/lib/myapp/limits.json"))

Give the file's full path. A short name such as ``limits.json`` is looked up in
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
import random
import shlex
import threading
import time
import weakref
from abc import ABC, abstractmethod
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple, TypeVar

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


def _windows() -> bool:
    """True on Windows, where the file store is the core's: the file the
    other SDKs use, checked by what Windows says about who may change it."""
    return os.name == "nt"


class LimitStoreError(VouchError):
    """The store could not answer, so the limit is not known. Callers refuse."""

    #: What a payment refused for this gives as its reason.
    reason = "limit_store_unavailable"


class LimitStoreBusyError(LimitStoreError):
    """Others kept changing the record, or kept the file locked, so this
    change was not written."""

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


def _make_folders(folder: str) -> List[str]:
    """Make ``folder`` and each folder above it that is not there yet, each
    one for this user alone. Returns the folders it made, the deepest last."""
    missing = []
    at = folder
    while not os.path.exists(at):
        missing.append(at)
        above = os.path.dirname(at)
        if above == at:
            break
        at = above
    made = []
    for part in reversed(missing):
        with contextlib.suppress(FileExistsError):
            os.mkdir(part, 0o700)
            made.append(part)
    return made


def _permission_advice(path: str) -> str:
    """What to run when this user may not make or open the limit file."""
    if os.name == "nt":
        return (
            ". Keep the limit file in a folder of your own. In Command Prompt run: mkdir "
            '"%LOCALAPPDATA%\\limits", and keep the limit file in that folder'
        )
    folder = shlex.quote(os.path.dirname(path))
    return (
        ". Keep the limit file in a folder of your own. Run: mkdir -m 700 ~/limits, and "
        "use ~/limits/limits.json. Or let this user have the folder. Run: "
        f"sudo install -d -m 700 -o {os.geteuid()} {folder}"
    )


def _make_empty_file(path: str) -> bool:
    """Put a limit file with no records at ``path``, for this user alone, as
    the core makes one. It is written next to it and then linked in, so no
    reader ever sees half a file, and never in place of one. False when a file
    is there already: another program made it first."""
    aside = f"{path}.{os.urandom(8).hex()}.new"
    try:
        if os.name == "nt":
            _make_owner_only_on_windows(aside, b"{}")
        else:
            fd = os.open(aside, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, b"{}")
                os.fsync(fd)
            finally:
                os.close(fd)
        try:
            os.link(aside, path)
        except FileExistsError:
            return False
        return True
    finally:
        with contextlib.suppress(OSError):
            os.unlink(aside)


def _make_owner_only_on_windows(path: str, data: bytes) -> None:
    """Make the file ``path``, holding ``data``, with an access list that names
    the current user alone and takes nothing from its folder. The list is set
    as the file is made, so there is no moment when someone else could open
    it (the core's ``windows_acl::create_owner_only``)."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]
    handle_t = wintypes.HANDLE

    def check(ok: Any) -> None:
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())  # type: ignore[attr-defined]

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    kernel32.GetCurrentProcess.restype = handle_t
    kernel32.CloseHandle.argtypes = [handle_t]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    advapi32.OpenProcessToken.argtypes = [handle_t, wintypes.DWORD, ctypes.POINTER(handle_t)]
    advapi32.GetTokenInformation.argtypes = [
        handle_t,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
    ]
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        handle_t,
    ]
    kernel32.CreateFileW.restype = handle_t
    kernel32.WriteFile.argtypes = [
        handle_t,
        ctypes.c_char_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.FlushFileBuffers.argtypes = [handle_t]

    # The user this process runs as (TOKEN_QUERY, TokenUser). A TOKEN_USER
    # starts with the pointer to the SID, which is in the same buffer.
    token = handle_t()
    check(advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)))
    buffer = (ctypes.c_uint64 * 32)()
    try:
        needed = wintypes.DWORD()
        check(
            advapi32.GetTokenInformation(
                token, 1, buffer, ctypes.sizeof(buffer), ctypes.byref(needed)
            )
        )
    finally:
        kernel32.CloseHandle(token)
    text = ctypes.c_void_p()
    check(advapi32.ConvertSidToStringSidW(ctypes.c_void_p(buffer[0]), ctypes.byref(text)))
    try:
        user = ctypes.wstring_at(text.value)
    finally:
        kernel32.LocalFree(text)
    # P: take no entries from the folder. FA: all access.
    descriptor = ctypes.c_void_p()
    check(
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            f"D:P(A;;FA;;;{user})", 1, ctypes.byref(descriptor), None
        )
    )
    try:
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        # GENERIC_WRITE, no sharing, CREATE_NEW, FILE_ATTRIBUTE_NORMAL.
        handle = kernel32.CreateFileW(path, 0x40000000, 0, ctypes.byref(attributes), 1, 0x80, None)
        failed = ctypes.get_last_error()
    finally:
        kernel32.LocalFree(descriptor)
    if handle is None or handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(failed)  # type: ignore[attr-defined]
    try:
        written = wintypes.DWORD()
        check(kernel32.WriteFile(handle, data, len(data), ctypes.byref(written), None))
        if written.value != len(data):
            raise OSError("the limit file was not written whole")
        check(kernel32.FlushFileBuffers(handle))
    finally:
        kernel32.CloseHandle(handle)


_CHECK_KEY = "vouch:check"
"""The key read as a store is made: reading it runs the core's checks.
Nothing is ever written under it."""

_BUSY = "locked. Nothing was changed"
"""What the core says when another program kept the file's folder locked for
the whole wait."""

_MAX_WAIT_SECONDS = 86_400.0
"""The longest wait the core takes: a day."""


class FileLimitStore(LimitStore):
    """Keeps the records in one file, so they survive a restart.

    Several processes on one computer can share the file, in every language:
    it is the file the Go, Rust, C++, .NET, Java, Swift and TypeScript SDKs
    keep too, so a Python program and, say, a Go program on one computer count
    against the same limits. The Rust core reads and writes it, with the lock
    every language takes. Each write is on the disk before ``swap`` says True,
    and a program or a computer that stops in the middle of a write leaves the
    record as it was. Keep the file on a local disk. It never deletes a record.

    Give the file's full path. A short name such as ``limits.json`` is looked
    up in the folder the program was started from. A file that is not there is
    made, for its owner alone, and the store logs one warning with the full
    path, because every limit in a new file starts at zero. Folders that are
    not there are made, each for its owner alone.

    The store checks who may change the file, the core's way, on every read
    and every write. The file has to belong to the user the program runs as,
    and no other user may be able to change it. Its folder has to belong to
    that user (or to root), and no other user may be able to add a file to
    it. Each folder above it has to belong to that user or to root, and no
    other user may be able to rename what is in it (a shared folder with the
    sticky bit, such as /tmp, is fine). A link on the way to the file has to
    sit in such a folder too, and so does each link it leads to. On Windows the
    same is read from the owner and the access list of each, where this user,
    the system and the Administrators are the ones trusted, and the error
    names the ``icacls`` command that fixes it. The store keeps to the file it
    used: a file that went away, or a folder put in its folder's place, is
    refused and never a new start at zero. So is a file that is not one of
    ours, an empty one too.

    On other systems the store cannot check who owns the file and its
    folders, so it does not open: use :class:`MemoryLimitStore` or a store of
    your own there.

    Args:
      path: the file. It is made, with its folder, when it is not there.
      wait_seconds: how long a write waits for another process to finish with
        the file. A write still waiting then raises
        :class:`LimitStoreBusyError` (``limit_store_busy``) and changes
        nothing. A read never waits: a write puts the new file in place in one
        step.
      create: pass False once the file exists, so that a file that went away
        is an error and never a new start at zero.

    Raises:
      LimitStoreError: the file cannot be used, or this system is neither
        POSIX nor Windows. The message says why.
      ValueError: ``create`` is not True or False, or ``wait_seconds`` is
        not a number of seconds, from zero to a day.
    """

    def __init__(self, path: Any, *, wait_seconds: float = 10.0, create: bool = True) -> None:
        if not isinstance(create, bool):
            raise ValueError("create must be True or False")
        self.path = os.path.abspath(os.fsdecode(path))
        self._wait = float(wait_seconds)
        if not 0 <= self._wait <= _MAX_WAIT_SECONDS:
            raise ValueError("wait_seconds must be a number of seconds, from zero to a day")
        if not (_posix() or _windows()):
            raise LimitStoreError(
                f"cannot use the limit file {self.path}: on this system the store cannot "
                "check who else may change the file. Use MemoryLimitStore, or a store of "
                "your own"
            )
        with _making_file:
            self._open(create)

    def _open(self, create: bool) -> None:
        """Check the file the core's way as the store is made, so a file or a
        folder others may change is refused now and not at the first payment.
        Make it, and its folders, when it is not there."""
        made: List[str] = []
        try:
            try:
                if create:
                    made = _make_folders(os.path.dirname(self.path))
                there = os.path.lexists(self.path)
            except OSError as e:
                raise self._cannot(e) from None
            if not there and not create:
                raise LimitStoreError(
                    f"the limit file {self.path} is not there. To start a new one, with "
                    "every limit at zero, leave out create=False"
                )
            if there and not os.path.isfile(self.path):
                raise LimitStoreError(f"cannot use the limit file {self.path}: it is not a file")
            # Reading checks every folder on the way, and the file when it is
            # there, so nothing is made in a folder that fails.
            self._in_file("limits.fileRead", key=_CHECK_KEY)
        except LimitStoreError:
            # The folders made for a file that cannot be used go again.
            for folder in reversed(made):
                with contextlib.suppress(OSError):
                    os.rmdir(folder)
            raise
        if there:
            return
        try:
            new = _make_empty_file(self.path)
        except OSError as e:
            raise self._cannot(e) from None
        # The new file is checked the core's way too.
        self._in_file("limits.fileRead", key=_CHECK_KEY)
        if new:
            logger.warning(
                "started a new limit file at %s. Every limit in it starts at zero", self.path
            )

    def _cannot(self, e: OSError) -> LimitStoreError:
        advice = _permission_advice(self.path) if isinstance(e, PermissionError) else ""
        return LimitStoreError(
            f"cannot use the limit file {self.path}: {e.strerror or type(e).__name__}{advice}"
        )

    def _in_file(self, rule: str, **members: Any) -> Dict[str, Any]:
        """One call of the core's file store on this file.

        Raises:
          LimitStoreBusyError: another process kept the file's folder locked
            for all of ``wait_seconds``. Nothing was written.
          LimitStoreError: the core could not use the file. The message says
            why, and what to run when others may change it.
        """
        from vouch import _corecall

        try:
            answer = _corecall.call_secret(
                "limits_rules", {"fn": rule, "path": self.path, **members}
            )
        except _corecall.CoreError as e:
            said = _corecall.message(e)
            if _BUSY in said:
                raise LimitStoreBusyError(
                    f"another process kept the limit file {self.path} locked for "
                    f"{self._wait:g} seconds, so nothing was changed; try again"
                ) from None
            raise LimitStoreError(f"cannot use the limit file {self.path}: {said}") from None
        if not isinstance(answer, dict):
            raise LimitStoreError(f"the limit file {self.path} gave no answer")
        return answer

    def read(self, key: str) -> Optional[str]:
        """The text stored under ``key``, or None.

        Raises:
          LimitStoreError: the file cannot be read.
        """
        stored = self._in_file("limits.fileRead", key=key).get("stored")
        if stored is not None and not isinstance(stored, str):
            raise LimitRecordError(f"the limit file {self.path} holds something other than text")
        return stored

    def swap(self, key: str, old: Optional[str], new: str, keep_until: Optional[float]) -> bool:
        """Write ``new`` if the stored text is still ``old``, in one step for
        every process that shares the file. The file keeps every record for
        good, so ``keep_until`` is not written.

        Raises:
          LimitStoreBusyError: another process kept the file locked for all
            of ``wait_seconds``. Nothing was written.
          LimitStoreError: the file cannot be written.
        """
        swapped = self._in_file(
            "limits.fileSwap", key=key, old=old, new=new, waitSeconds=self._wait
        ).get("swapped")
        if not isinstance(swapped, bool):
            raise LimitStoreError(f"the limit file {self.path} gave no answer")
        return swapped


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
