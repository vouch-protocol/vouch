"""
Tamper-evident audit trail and human-oversight attestation (Specification §15).

The Shield flight recorder writes plain JSONL: useful, but any line can be
edited or removed without trace. This module formalizes that output into an
append-only, hash-chained audit trail where each entry commits to the previous
one, so any edit or reorder breaks the chain, and so does deleting an entry from
the middle. Deleting entries from the END of the trail (or the whole trail)
leaves a shorter chain that still verifies by itself; to detect that, keep a
signed head (``signed_head``) somewhere the writer cannot rewrite and verify the
trail against it. It adds a signed export that binds the whole trail to one Data
Integrity proof, and a human-oversight attestation credential. The attestation
shows that its signer named a reviewer and a decision for a specific action; it
does not prove that the named person reviewed anything (the signer can name any
reviewer).

These are open formats and reference implementations. Per-regime compliance
packs and hosted report generators are out of scope here.
"""

from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import re
import secrets
import socket
import stat
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from vouch._corecall import check_whole_numbers, exact_canonical_text
from vouch._limits import too_deep
from vouch.accountability._owner import issuer_of, proof_problem, type_list
from vouch.crypto.record_proofs import POST_QUANTUM_REASONS, sign_record, signer_keys
from vouch._limits import is_count

GENESIS_HASH = "0" * 64

CONTEXT = "https://vouch-protocol.com/audit/v1"
TRAIL_EXPORT_TYPE = "VouchAuditTrailExport"
OVERSIGHT_TYPE = "VouchHumanOversightAttestation"
TRAIL_HEAD_TYPE = "VouchAuditTrailHead"

try:  # The file lock of POSIX systems; absent on Windows
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows only
    _fcntl = None  # type: ignore[assignment]
try:  # The file lock of Windows
    import msvcrt as _msvcrt
except ImportError:
    _msvcrt = None  # type: ignore[assignment]

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
# Windows changes the line ends of a file opened without it.
_O_BINARY = getattr(os, "O_BINARY", 0)

# The one byte Windows locks. It is far past the entries, because Windows
# stops other programs from reading a locked byte.
_LOCK_OFFSET = 2**31 - 2
# A lock that is busy is tried again after a pause, for at most this long
# (seconds), so a program that holds it for ever cannot stop every reader.
_LOCK_PAUSE = 0.05
_LOCK_WAIT = 60.0

# The deepest an entry may nest. A signed export puts it two levels down, and
# the strict reader every SDK shares takes a document of 127 levels.
_MAX_ENTRY_NESTING = 125


def _open_regular(path: str, flags: int) -> Tuple[int, os.stat_result]:
    """
    Open ``path`` without following a symbolic link, and check it is a regular file.

    Returns the descriptor and its ``fstat``. Raises ValueError for a symbolic
    link, a FIFO, a directory or any other non-regular file, and the usual
    OSError (FileNotFoundError when it does not exist) otherwise. Where the OS
    has no ``O_NOFOLLOW``, a link is refused by an ``lstat`` before the open.

    On POSIX it also refuses a file with more than one hard link (another name
    could change it behind the writer's back) and a file owned by any user
    other than the one running the writer (``os.geteuid()``). Only the last
    component of the path is protected this way: a symbolic link in a parent
    directory is followed, so keep the trail in a directory only its writer
    can change.
    """
    if not _O_NOFOLLOW and os.path.islink(path):
        raise ValueError("audit trail path is a symbolic link; refusing to follow it")
    try:
        fd = os.open(path, flags | _O_NOFOLLOW | _O_CLOEXEC | _O_BINARY, 0o600)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK) or os.path.islink(path):
            raise ValueError("audit trail path is a symbolic link; refusing to follow it") from exc
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("audit trail path is not a regular file")
        _check_owner_and_links(info)
    except BaseException:
        os.close(fd)
        raise
    return fd, info


def _windows_lock(fd: int, mode: int) -> None:
    os.lseek(fd, _LOCK_OFFSET, os.SEEK_SET)
    _msvcrt.locking(fd, mode, 1)


def _try_lock(fd: int, shared: bool) -> bool:
    """Take the trail's file lock if nobody holds it the other way; False
    when it is busy. Moves the file position on Windows."""
    if _fcntl is not None:
        mode = _fcntl.LOCK_SH if shared else _fcntl.LOCK_EX
        busy = {errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES}
        try:
            _fcntl.flock(fd, mode | _fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno not in busy:
                raise
            return False
        return True
    busy = {errno.EACCES, getattr(errno, "EDEADLOCK", errno.EACCES)}
    try:
        _windows_lock(fd, _msvcrt.LK_NBLCK)
    except OSError as exc:
        if exc.errno not in busy:
            raise
        return False
    return True


def _take_lock(fd: int, shared: bool) -> None:
    """Wait for the trail's file lock, tried again after a short pause, for at
    most a minute (``_LOCK_WAIT``), the same on every system. Another program
    that holds the lock longer, or a writer that hangs, makes this raise
    TimeoutError rather than wait for ever."""
    until = time.monotonic() + _LOCK_WAIT
    while not _try_lock(fd, shared):
        if time.monotonic() >= until:
            raise TimeoutError("the audit trail stays locked by another program")
        time.sleep(_LOCK_PAUSE)


@contextmanager
def _locked(fd: int, *, shared: bool = False) -> Iterator[None]:
    """Hold the trail's file lock: a writer holds it alone, and readers share
    it (Windows has only the first kind), so nobody reads half a line.

    A writer never writes without the lock, where the system has one. A reader
    of a file system that has no locks reads without it.
    """
    held = _fcntl is not None or _msvcrt is not None
    if held:
        try:
            _take_lock(fd, shared)
        except TimeoutError:
            raise
        except OSError:
            if not shared:
                raise
            held = False
    try:
        yield
    finally:
        if held and _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_UN)
        elif held:
            _windows_lock(fd, _msvcrt.LK_UNLCK)


#: What a trail lock file holds: the writer's process number and computer.
_LOCK_OWNER = re.compile(r"([1-9][0-9]{0,9})@([^\x00-\x1f\x7f-\x9f]{1,255})")


def _open_lock_windows(path: str) -> int:
    """Open the lock for reading on Windows so that its owner can still
    delete it meanwhile (FILE_SHARE_DELETE, which os.open does not ask for),
    and return a file descriptor for it. A link is opened as itself."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    )
    generic_read, share_all, open_existing = 0x80000000, 0x7, 3
    open_reparse_point = 0x00200000
    handle = kernel32.CreateFileW(
        path, generic_read, share_all, None, open_existing, open_reparse_point, None
    )
    if handle is None or handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY)
    except BaseException:
        kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
        kernel32.CloseHandle(handle)
        raise


def _read_lock(path: str) -> Tuple[Optional[str], bool]:
    """The lock's text, and whether it is there but cannot be read. A lock
    that is gone, or (on Windows) is being deleted, gives (None, False)."""
    try:
        if os.name == "nt":
            try:
                fd = _open_lock_windows(path)
            except (AttributeError, ImportError, ValueError):
                # No ctypes here: os.open, whose missing delete sharing the
                # owner's two-second release retry makes up for.
                fd = os.open(path, os.O_RDONLY | _O_BINARY)
        else:
            # Without waiting: a pipe in the lock's place must not hold this up.
            fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC | _O_BINARY)
    except FileNotFoundError:
        return None, False
    except PermissionError:
        return None, os.name != "nt"
    except OSError:
        return None, True
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None, True
        return os.read(fd, 1024).decode("utf-8", errors="replace"), False
    except OSError:
        return None, True
    finally:
        os.close(fd)


def _lock_text(path: str) -> Optional[str]:
    """The lock's text, or None when it cannot be read."""
    return _read_lock(path)[0]


#: What link() fails with where a folder takes no hard links.
_NO_LINKS = {
    code
    for code in (
        getattr(errno, name, None)
        for name in ("EPERM", "ENOTSUP", "EOPNOTSUPP", "EXDEV", "EMLINK", "ENOSYS", "EINVAL")
    )
    if code is not None
}

#: A lock this old that holds no owner (empty, unreadable or garbled) is stale.
_ORPHAN_AGE = 60.0
#: How long a release keeps trying to delete the lock.
_RELEASE_WAIT = 2.0

_log = logging.getLogger(__name__)


def _windows_process_ended(pid: int) -> bool:
    """Whether no program on this Windows computer has the number ``pid``,
    asked with OpenProcess and GetExitCodeProcess."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    process_query_limited_information = 0x1000
    handle = kernel32.OpenProcess(process_query_limited_information, False, pid)
    if not handle:
        # ERROR_INVALID_PARAMETER: no process has this number. Any other
        # error (access denied) means one does.
        return ctypes.get_last_error() == 87
    try:
        code = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return False
        return code.value != 259  # STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def _process_ended(pid: int) -> bool:
    """Whether no program on this computer has the number ``pid``."""
    if os.name == "nt":
        try:
            return _windows_process_ended(pid)
        except (OSError, AttributeError, ValueError):
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    return False


def _older_than(path: str, seconds: float) -> bool:
    try:
        return time.time() - os.lstat(path).st_mtime >= seconds
    except OSError:
        return False


def _clear_stale_lock(lock: str) -> bool:
    """Clear the lock when it names a program on this computer that has
    ended, and say whether it did; False means wait. The lock is moved to a
    name of its own first, and removed only if the moved file still holds the
    same text: a live writer's lock moved in between is put back, by a link
    that never replaces a lock that is there. A lock of another computer, or
    one this user cannot read, is refused at once. A lock with no owner in it
    (a writer of a folder without links, part way through) is cleared only
    when it is a minute old."""
    text, unreadable = _read_lock(lock)
    if text is None:
        if not unreadable:
            return False
        raise TimeoutError(
            f"the audit trail's lock file {lock} cannot be read, so another program may "
            f"hold it. If no program is writing the trail, delete {lock}"
        )
    owner = _LOCK_OWNER.fullmatch(text)
    if owner is None:
        if not _older_than(lock, _ORPHAN_AGE):
            return False
    elif owner.group(2).lower() != socket.gethostname().lower():
        raise TimeoutError(
            f"the audit trail is locked by program {owner.group(1)} on {owner.group(2)}. "
            f"If that program has surely ended, delete {lock}"
        )
    elif not _process_ended(int(owner.group(1))):
        return False
    moved = f"{lock}.stale.{os.getpid()}.{secrets.token_hex(6)}"
    try:
        os.rename(lock, moved)
    except OSError:
        # Gone already, or not ours to move (a shared folder): wait.
        return False
    try:
        if _lock_text(moved) == text:
            return True
        try:
            os.link(moved, lock)
        except OSError:
            pass
        return False
    finally:
        try:
            os.unlink(moved)
        except OSError:
            pass


#: The end of the names writers give their part-made and moved lock files.
_LEFTOVER = re.compile(r"\.(new|stale)\.[0-9]+\.[0-9a-f]+")


def _sweep_leftovers(lock: str) -> None:
    """Delete this user's ``<lock>.new.*`` and ``<lock>.stale.*`` files left
    by a writer that stopped part way, once they are a minute old."""
    folder = os.path.dirname(lock) or "."
    base = os.path.basename(lock)
    try:
        names = os.listdir(folder)
    except OSError:
        return
    geteuid = getattr(os, "geteuid", None)
    for name in names:
        if not (name.startswith(base) and _LEFTOVER.fullmatch(name[len(base) :])):
            continue
        path = os.path.join(folder, name)
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                continue
            if geteuid is not None and st.st_uid != geteuid():
                continue
            if time.time() - st.st_mtime >= _ORPHAN_AGE:
                os.unlink(path)
        except OSError:
            pass


def _busy(error: OSError, lock: str) -> bool:
    """Whether a failure to make the lock means another writer holds it: it
    is there, or (on Windows) it is still there while being deleted."""
    return isinstance(error, FileExistsError) or (
        isinstance(error, PermissionError) and os.path.lexists(lock)
    )


def _cannot_make(lock: str, error: OSError) -> OSError:
    """The error for a lock that cannot be made, in the core's words."""
    reason = (
        "permission denied"
        if isinstance(error, PermissionError)
        else (error.strerror or str(error)).lower()
    )
    trail = lock[: -len(".lock")] if lock.endswith(".lock") else lock
    made = type(error)(f"could not make the lock file of the trail file {trail} ({reason})")
    made.errno = error.errno
    return made


def _make_lock(lock: str, me: str) -> bool:
    """Make the lock file holding ``me``, only if there is none, and say
    whether it did. The text goes to a file of its own first, which is then
    linked to the lock's name: the link fails if a lock is there, and a lock
    is never seen empty or half written. Where the folder takes no links, the
    lock is made with O_EXCL and written."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_CLOEXEC | _O_BINARY
    own = f"{lock}.new.{os.getpid()}.{secrets.token_hex(6)}"
    try:
        fd = os.open(own, flags, 0o600)
    except OSError as error:
        raise _cannot_make(lock, error) from error
    try:
        try:
            _write_all(fd, me.encode("utf-8"))
        finally:
            os.close(fd)
        os.link(own, lock)
        return True
    except OSError as error:
        if _busy(error, lock):
            return False
        if not isinstance(error, PermissionError) and error.errno not in _NO_LINKS:
            raise
    except NotImplementedError:
        pass
    finally:
        try:
            os.unlink(own)
        except OSError:
            pass
    try:
        fd = os.open(lock, flags, 0o600)
    except OSError as error:
        if _busy(error, lock):
            return False
        raise
    try:
        _write_all(fd, me.encode("utf-8"))
    finally:
        os.close(fd)
    return True


def _release_lock(lock: str, me: str) -> None:
    """Delete this writer's own lock. On Windows a delete can fail for a
    moment while another writer reads the lock, so it is tried again for up
    to two seconds; then a warning names the file to delete by hand."""
    if _lock_text(lock) != me:
        return
    until = time.monotonic() + _RELEASE_WAIT
    while True:
        try:
            os.unlink(lock)
            return
        except FileNotFoundError:
            return
        except OSError as error:
            if time.monotonic() >= until:
                _log.warning(
                    "the audit trail's lock file %s could not be deleted (%s). "
                    "Delete it once no program is writing the trail.",
                    lock,
                    error,
                )
                return
            time.sleep(_LOCK_PAUSE)


@contextmanager
def _lock_file(path: str) -> Iterator[None]:
    """Hold ``<trail>.lock``, a file made only when nobody else holds it, as
    the TypeScript SDK and the core do, around a write. Node has no system
    file lock, so this file is what makes writers in every language take
    turns. Waits at most a minute (``_LOCK_WAIT``), then raises TimeoutError."""
    lock = path + ".lock"
    me = f"{os.getpid()}@{socket.gethostname()}"
    until = time.monotonic() + _LOCK_WAIT
    _sweep_leftovers(lock)
    while not _make_lock(lock, me):
        if _clear_stale_lock(lock):
            continue
        if time.monotonic() >= until:
            raise TimeoutError(
                "the audit trail stays locked by another program. "
                f"If no program is writing it, delete {lock}"
            )
        time.sleep(_LOCK_PAUSE)
    try:
        yield
    finally:
        _release_lock(lock, me)


def _check_owner_and_links(info: os.stat_result) -> None:
    """On POSIX, refuse a file with more than one hard link or owned by another user."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:  # pragma: no cover - Windows has neither check
        return
    if info.st_nlink != 1:
        raise ValueError("audit trail file has more than one hard link; refusing it")
    if info.st_uid != geteuid():
        raise ValueError("audit trail file is owned by another user; refusing it")


def _identity(info: os.stat_result) -> Tuple[int, int, int]:
    """Which file this is: device, inode and owner.

    A file deleted and recreated by the same user can be given the same inode
    number back; the owner at least tells another user's file apart.
    """
    return (info.st_dev, info.st_ino, info.st_uid)


def _fingerprint(info: os.stat_result) -> Tuple[int, int, int, int, int]:
    """What a file looked like: device, inode, size, and modification and change times."""
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _last_line(data: bytes) -> bytes:
    """The final line of ``data``, with its newline when it has one."""
    if not data:
        return b""
    end = len(data) - 1 if data.endswith(b"\n") else len(data)
    return data[data.rfind(b"\n", 0, end) + 1 :]


def _read_at(fd: int, offset: int, length: int) -> bytes:
    """Read up to ``length`` bytes from ``offset``."""
    os.lseek(fd, offset, os.SEEK_SET)
    chunks = []
    while length > 0:
        chunk = os.read(fd, min(1 << 20, length))
        if not chunk:
            break
        chunks.append(chunk)
        length -= len(chunk)
    return b"".join(chunks)


def _pubkey(key: Any) -> Any:
    """Accept an Ed25519 key object, Multikey string or JWK, like the rest of the library."""
    from vouch.verifier import _coerce_ed25519_public_key

    return _coerce_ed25519_public_key(key)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hash_entry(content: Dict[str, Any]) -> str:
    """SHA-256 over the JCS-canonical bytes of the entry content. Raises
    ValueError on a whole number outside the 64-bit range."""
    return hashlib.sha256(exact_canonical_text(content).encode("utf-8")).hexdigest()


@dataclass
class AuditEntry:
    """
    One link in the audit chain. `entry_hash` commits to every field above it,
    including `prev_hash`, so the chain is tamper-evident: change any field and
    the hash no longer matches, and every later entry's prev_hash is wrong too.
    """

    seq: int
    timestamp: str
    action: str
    actor: Optional[str] = None
    resource: Optional[str] = None
    decision: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None
    prev_hash: str = GENESIS_HASH
    entry_hash: str = ""

    def content(self) -> Dict[str, Any]:
        """The hashed content: every field except entry_hash, no None values."""
        c = {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "action": self.action,
            "actor": self.actor,
            "resource": self.resource,
            "decision": self.decision,
            "metadata": self.metadata,
            "prev_hash": self.prev_hash,
        }
        return {k: v for k, v in c.items() if v is not None}

    def compute_hash(self) -> str:
        return _hash_entry(self.content())

    def to_dict(self) -> Dict[str, Any]:
        d = self.content()
        d["entry_hash"] = self.entry_hash
        return d

    @classmethod
    def from_dict(cls, d: Any) -> "AuditEntry":
        """
        Build an entry from a dict. Raises ValueError("entry_malformed: ...") on
        bad input, a whole number outside the 64-bit range included.
        """
        if not isinstance(d, dict):
            raise ValueError("entry_malformed: not an object")
        seq = d.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int):
            raise ValueError("entry_malformed: seq")
        for name in ("timestamp", "action"):
            if not isinstance(d.get(name), str):
                raise ValueError(f"entry_malformed: {name}")
        for name in ("actor", "resource", "decision"):
            if d.get(name) is not None and not isinstance(d.get(name), str):
                raise ValueError(f"entry_malformed: {name}")
        if d.get("metadata") is not None and not isinstance(d.get("metadata"), dict):
            raise ValueError("entry_malformed: metadata")
        for name in ("prev_hash", "entry_hash"):
            if name in d and not isinstance(d[name], str):
                raise ValueError(f"entry_malformed: {name}")
        try:
            check_whole_numbers([seq, d.get("metadata")])
        except ValueError as exc:
            raise ValueError(f"entry_malformed: {exc}") from None
        return cls(
            seq=seq,
            timestamp=d["timestamp"],
            action=d["action"],
            actor=d.get("actor"),
            resource=d.get("resource"),
            decision=d.get("decision"),
            metadata=d.get("metadata"),
            prev_hash=d.get("prev_hash", GENESIS_HASH),
            entry_hash=d.get("entry_hash", ""),
        )


class AuditTrail:
    """
    An append-only, hash-chained audit trail. Optionally persists to a JSONL
    file (one entry per line). The chain head (`head`) is the hash of the most
    recent entry and is what a signed export commits to.

    Opening a path that already holds a trail loads it, verifies the chain
    (raising ValueError if it does not verify) and continues from its head. Pass
    ``head`` (a document from ``signed_head``) and ``head_public_key`` to also
    refuse a file that was truncated. ``head_mldsa_public_key`` and
    ``require_post_quantum`` are those of :func:`verify_against_head`. New
    files are created owner-only (0600), appends take an exclusive file lock, on Windows too, and each entry is
    flushed and fsynced. Readers wait for a write to finish.

    The path must name a regular file. It is opened without following a
    symbolic link, and every append checks that the file is still the one this
    writer opened (same device, inode and owner), so a link planted at the path
    or a file swapped in under it is refused with ValueError. On POSIX the file
    must also have exactly one hard link and belong to the user running the
    writer, at open and at every append. Only the last component of the path is
    protected: a symbolic link in a parent directory is followed, so keep the
    trail in a directory only its writer can change.

    Every line must be exactly the canonical serialisation of its entry (the
    line the writer writes for it), so a line with an extra key, a repeated key
    or any other change of form is refused even when the hash chain would still
    verify.

    Before each append the writer checks whether the file changed since it last
    left it: its inode, size, modification time and change time, and its last
    line. When nothing changed it appends at once, without reading the whole
    file. Otherwise it re-reads the file and adopts
    entries another writer added, but only when the file still holds this
    writer's whole chain as a prefix: the bytes it verified must hash the same,
    the entry at this writer's last index must carry the same hash as this
    writer's head, and the head seen at open must still be there. A file that
    was truncated, rewritten or forked behind the writer's back is refused with
    ValueError, and nothing is written.

    A crash in the middle of a write can leave a torn last line, and the file
    then no longer opens. :func:`truncate_torn_tail` removes it; it is never run
    automatically.

    Example:
      ```python
      from vouch import AuditTrail

      trail = AuditTrail()  # in memory; pass a path to keep it in a JSONL file
      trail.append("charge", actor="did:web:agent.example.com", resource="invoices/42", decision="allowed")
      trail.append("refund", actor="did:web:agent.example.com", resource="invoices/42", decision="denied")
      ok, broken_at = trail.verify()
      print(ok, len(trail.entries))  # True 2
      ```
    """

    def __init__(
        self,
        path: Optional[str] = None,
        *,
        head: Optional[Dict[str, Any]] = None,
        head_public_key: Any = None,
        head_mldsa_public_key: Any = None,
        require_post_quantum: bool = True,
    ) -> None:
        self._entries: List[AuditEntry] = []
        self._path = path
        self._lock = threading.RLock()
        # The bytes of the file this writer has verified: their length and hash,
        # and whether they end with a newline.
        self._size = 0
        self._hasher = hashlib.sha256()
        self._ends_newline = True
        self._last = b""
        # The file this writer opened (device, inode, owner), and how it looked when
        # this writer last left it (see _fingerprint).
        self._identity: Optional[Tuple[int, int, int]] = None
        self._seen: Optional[Tuple[int, int, int, int, int]] = None
        data = b""
        if path:
            try:
                fd, info = _open_regular(path, os.O_RDONLY | _O_NONBLOCK)
            except FileNotFoundError:
                fd = -1
            if fd >= 0:
                try:
                    with _locked(fd, shared=True):
                        data = _read_all(fd)
                        after = os.fstat(fd)
                finally:
                    os.close(fd)
                self._identity = _identity(info)
                if after.st_size == len(data):
                    self._seen = _fingerprint(after)
        if data:
            entries = _parse_entries(data)
            if head is not None:
                ok, reasons = verify_against_head(
                    entries,
                    head,
                    head_public_key,
                    mldsa_public_key=head_mldsa_public_key,
                    require_post_quantum=require_post_quantum,
                )
                if not ok:
                    raise ValueError(f"audit trail does not match its signed head: {reasons}")
            ok, broken = verify_entries(entries)
            if not ok:
                raise ValueError(f"audit trail file does not verify (broken at seq {broken})")
            self._entries = entries
            self._size = len(data)
            self._hasher = hashlib.sha256(data)
            self._ends_newline = data.endswith(b"\n")
            self._last = _last_line(data)
        elif head is not None:
            ok, reasons = verify_against_head(
                [],
                head,
                head_public_key,
                mldsa_public_key=head_mldsa_public_key,
                require_post_quantum=require_post_quantum,
            )
            if not ok:
                raise ValueError(f"audit trail file is missing or empty: {reasons}")
        self._opened_count = len(self._entries)
        self._opened_head = self.head

    @property
    def path(self) -> Optional[str]:
        """The file the trail is kept in, or None for one in memory."""
        return self._path or None

    @property
    def head(self) -> str:
        """The hash of the newest entry: what a signed export commits to."""
        return self._entries[-1].entry_hash if self._entries else GENESIS_HASH

    def __len__(self) -> int:
        return len(self._entries)

    @property
    def entries(self) -> List[AuditEntry]:
        """A copy of the entries, oldest first."""
        return list(self._entries)

    @property
    def opened_head(self) -> Tuple[int, str]:
        """The entry count and head hash this writer saw when it opened the file."""
        return self._opened_count, self._opened_head

    def _check_identity(self, info: os.stat_result) -> None:
        """Refuse a file that is not the one this writer opened."""
        if self._identity is not None and _identity(info) != self._identity:
            raise ValueError(
                "audit trail file was replaced: the path no longer names the file this "
                "writer opened"
            )

    def _resync_from_disk(self, fd: int, size_on_disk: int) -> None:
        """
        Under the file lock: adopt entries another writer appended since we looked.

        The file must still hold this writer's whole chain as a prefix. When the
        bytes we verified hash the same, only the new tail is read, parsed and
        checked to link onto our head. Otherwise the whole file is parsed and
        verified, and it is adopted only if the entry at our last index carries
        our head hash and the entry at the open-time index carries the open-time
        head. Anything else is a truncated, rewritten or forked file, and raises
        ValueError before anything is written.
        """
        mine = len(self._entries)
        unchanged = False
        if size_on_disk >= self._size:
            os.lseek(fd, 0, os.SEEK_SET)
            prefix = hashlib.sha256()
            remaining = self._size
            last = b""
            while remaining:
                chunk = os.read(fd, min(1 << 20, remaining))
                if not chunk:
                    break
                prefix.update(chunk)
                remaining -= len(chunk)
                last = chunk[-1:]
            unchanged = (
                remaining == 0
                and prefix.hexdigest() == self._hasher.hexdigest()
                and (self._size == 0 or last == b"\n" or size_on_disk == self._size)
            )
        if unchanged:
            os.lseek(fd, self._size, os.SEEK_SET)
            chunks = []
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                chunks.append(chunk)
            appended = b"".join(chunks)
            if not appended:
                return
            tail = _parse_entries(appended, label="appended line")
            ok, broken = _verify_continuation(tail, mine, self.head)
            if not ok:
                raise ValueError(f"audit trail file does not verify (broken at seq {broken})")
            self._entries = self._entries + tail
            self._hasher.update(appended)
            self._size += len(appended)
            self._ends_newline = appended.endswith(b"\n")
            self._last = _last_line(appended)
            return
        data = _read_all(fd)
        disk = _parse_entries(data)
        ok, broken = verify_entries(disk)
        if not ok:
            raise ValueError(f"audit trail file does not verify (broken at seq {broken})")
        if len(disk) < mine:
            raise ValueError(
                f"audit trail file was truncated: it holds {len(disk)} entries, "
                f"this writer holds {mine}"
            )
        if mine and disk[mine - 1].entry_hash != self.head:
            raise ValueError(
                f"audit trail file was rewritten or forked: entry {mine - 1} no "
                "longer carries this writer's head hash"
            )
        opened_count, opened_head = self.opened_head
        if opened_count and disk[opened_count - 1].entry_hash != opened_head:
            raise ValueError("audit trail file was rewritten: the head seen at open is gone")
        self._entries = disk
        self._size = len(data)
        self._hasher = hashlib.sha256(data)
        self._ends_newline = not data or data.endswith(b"\n")
        self._last = _last_line(data)

    def _unchanged_since_last_write(self, fd: int, info: os.stat_result) -> bool:
        """
        True when the file is as this writer left it, judged without reading it all.

        Its inode, size, modification time and change time must match what this
        writer saw after its last write, and its last line must still be the
        line this writer last knew. A rewrite that leaves the file a valid chain
        has to change the last line, because every entry's hash feeds the next
        one, so the second check catches one made within the clock tick of the
        last write, when the times cannot show it.
        """
        if self._seen is None or _fingerprint(info) != self._seen:
            return False
        if not self._last:
            return True
        return _read_at(fd, self._size - len(self._last), len(self._last)) == self._last

    def append(
        self,
        action: str,
        actor: Optional[str] = None,
        resource: Optional[str] = None,
        decision: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        timestamp: Optional[str] = None,
    ) -> AuditEntry:
        """Add one entry, chained to the one before it, and return it.

        With a file, the entry is also written to it before this returns. The
        trail keeps its own copy of ``metadata``.

        An entry a reader would refuse is refused here, before anything is
        written: ``action`` is text, ``actor``, ``resource``, ``decision`` and
        ``timestamp`` are text or left out, and ``metadata`` is a dict of JSON
        values that nests at most 124 levels and holds no whole number outside
        the 64-bit range (write such an amount as text).

        Raises:
          ValueError / TypeError: the entry is refused, or the file is not the
            one this writer knows (see the class).
        """
        given = (action, actor, resource, decision, metadata, timestamp)
        with self._lock:
            if not self._path:
                entry, _ = self._build(*given)
                self._entries.append(entry)
                return entry
            with _lock_file(self._path):
                return self._append_to_file(given)

    def _append_to_file(self, given: Tuple[Any, ...]) -> AuditEntry:
        """The part of append that writes, under the trail's lock file."""
        fd, info = _open_regular(self._path, os.O_RDWR | os.O_APPEND | os.O_CREAT)
        try:
            with _locked(fd):
                info = os.fstat(fd)
                self._check_identity(info)
                if self._identity is None:
                    self._identity = _identity(info)
                if not self._unchanged_since_last_write(fd, info):
                    self._resync_from_disk(fd, info.st_size)
                entry, text = self._build(*given)
                line = (text + "\n").encode("utf-8")
                if self._size and not self._ends_newline:
                    line = b"\n" + line
                _write_all(fd, line)
                os.fsync(fd)
                self._size += len(line)
                self._hasher.update(line)
                self._ends_newline = True
                self._last = line.lstrip(b"\n")
                after = os.fstat(fd)
                self._seen = _fingerprint(after) if after.st_size == self._size else None
        finally:
            os.close(fd)
        self._entries.append(entry)
        return entry

    def _build(
        self, action, actor, resource, decision, metadata, timestamp
    ) -> Tuple[AuditEntry, str]:
        """The next entry and its line, exactly as a reader will read it."""
        given = AuditEntry(
            seq=len(self._entries),
            timestamp=_now_iso() if timestamp is None or timestamp == "" else timestamp,
            action=action,
            actor=actor,
            resource=resource,
            decision=decision,
            metadata=metadata,
            prev_hash=self.head,
        )
        content = given.content()
        if too_deep(content, _MAX_ENTRY_NESTING):
            raise ValueError("entry_malformed: the metadata is nested too deeply")
        AuditEntry.from_dict(content)
        try:
            # A new entry holds only what a signed export can carry: a float
            # such as 1e20 is written with every digit there, so it is
            # refused here, as it is when signed. Old entries still open.
            check_whole_numbers(content.get("metadata"), floats=True)
        except ValueError as exc:
            raise ValueError(f"entry_malformed: {exc}") from None
        given.entry_hash = given.compute_hash()
        line = _serialise(given)
        # Read back, the entry shares nothing with the caller's metadata.
        return _parse_line(line), line

    def verify(self) -> Tuple[bool, Optional[int]]:
        """
        Recompute the chain. Returns (ok, first_broken_seq). ok=True means every
        entry's hash matches its content and links to the prior entry.
        """
        return verify_entries(self._entries)

    @classmethod
    def from_flight_recorder(cls, log_entries: Iterable[Any]) -> "AuditTrail":
        """
        Build a tamper-evident trail from existing flight-recorder LogEntry
        objects (or their dicts). This formalizes the plain JSONL output.
        """
        trail = cls()
        for le in log_entries:
            d = le.to_dict() if hasattr(le, "to_dict") else dict(le)
            trail.append(
                action=d.get("event", d.get("action", "UNKNOWN")),
                actor=d.get("did") or d.get("actor"),
                resource=d.get("tool") or d.get("resource"),
                decision=d.get("reason"),
                metadata=d.get("metadata"),
                timestamp=d.get("timestamp"),
            )
        return trail


def _read_all(fd: int) -> bytes:
    """Read a file descriptor from its start to its end."""
    os.lseek(fd, 0, os.SEEK_SET)
    chunks = []
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def _write_all(fd: int, data: bytes) -> None:
    """Write every byte; os.write may write fewer than asked."""
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _serialise(entry: AuditEntry) -> str:
    """The one line a writer puts in the file for ``entry``, without its newline."""
    return json.dumps(entry.to_dict())


def _parse_line(line: str) -> AuditEntry:
    """
    Parse one trail line, which must be exactly the writer's serialisation of its entry.

    The line is parsed, rebuilt into an entry, and serialised again, and the
    two must match byte for byte. So a line with a key the entry does not have,
    a key given twice, a null field, different spacing or a different number
    form is refused, even when its hash chain would still verify. A line may
    end the way Windows ends lines, as earlier versions wrote them there.
    Raises ValueError("entry_malformed: ...").
    """
    if line.endswith("\r"):
        line = line[:-1]
    entry = AuditEntry.from_dict(json.loads(line))
    try:
        canonical = _serialise(entry)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("entry_malformed: the entry cannot be serialised") from exc
    if canonical != line:
        raise ValueError("entry_malformed: the line is not the canonical form of its entry")
    return entry


def _parse_entries(data: bytes, label: str = "line") -> List[AuditEntry]:
    """
    Parse JSONL bytes into entries. Raises ValueError("line N: entry_malformed: ...").

    Every line must be exactly the canonical serialisation of its entry (see
    :func:`_parse_line`). Empty lines are skipped.
    """
    entries: List[AuditEntry] = []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("entry_malformed: the file is not UTF-8") from exc
    for n, line in enumerate(text.split("\n"), 1):
        if not line:
            continue
        try:
            entries.append(_parse_line(line))
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"{label} {n}: {exc}") from exc
    return entries


def _verify_continuation(
    tail: List[AuditEntry], start: int, prev: str
) -> Tuple[bool, Optional[int]]:
    """Check that ``tail`` continues a verified chain of ``start`` entries ending at ``prev``."""
    for offset, e in enumerate(tail):
        i = start + offset
        if e.seq != i or e.prev_hash != prev:
            return False, i
        try:
            computed = e.compute_hash()
        except (TypeError, ValueError, RecursionError):
            return False, i
        if computed != e.entry_hash:
            return False, i
        prev = e.entry_hash
    return True, None


def verify_entries(entries: List[AuditEntry]) -> Tuple[bool, Optional[int]]:
    prev = GENESIS_HASH
    for i, e in enumerate(entries):
        if e.seq != i:
            return False, i
        if e.prev_hash != prev:
            return False, i
        try:
            computed = e.compute_hash()
        except (TypeError, ValueError, RecursionError):
            return False, i
        if computed != e.entry_hash:
            return False, i
        prev = e.entry_hash
    return True, None


def load_trail(
    path: str,
    *,
    head: Optional[Dict[str, Any]] = None,
    head_public_key: Any = None,
    head_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> AuditTrail:
    """Load a trail from a JSONL file without re-hashing (call ``verify`` on it).

    Raises ValueError("entry_malformed: ...") on a line that is not a valid
    entry. With ``head`` (from ``signed_head``) and ``head_public_key``, also
    raises ValueError when the file is shorter than, or disagrees with, the
    signed head. ``head_mldsa_public_key`` and ``require_post_quantum`` are
    those of :func:`verify_against_head`.
    """
    trail = AuditTrail()
    with open(path, "rb") as fh:
        with _locked(fh.fileno(), shared=True):
            data = _read_all(fh.fileno())
    trail._entries = _parse_entries(data)
    if head is not None:
        ok, reasons = verify_against_head(
            trail._entries,
            head,
            head_public_key,
            mldsa_public_key=head_mldsa_public_key,
            require_post_quantum=require_post_quantum,
        )
        if not ok:
            raise ValueError(f"audit trail does not match its signed head: {reasons}")
    return trail


def truncate_torn_tail(path: str) -> int:
    """
    Remove a torn last line from an audit trail file. Returns the bytes removed.

    A crash in the middle of a write can leave the file ending in part of a
    line, and then the file no longer opens. This cuts the file back to the end
    of its last complete line. It touches nothing else: when the last line is
    complete, or is a whole entry that only lacks its newline, it removes
    nothing and returns 0. Call it on purpose, after looking at the file; no
    writer runs it by itself. It takes the same lock as a writer and refuses a
    symbolic link or a file that is not a regular file (ValueError).
    """
    fd, _ = _open_regular(path, os.O_RDWR)
    try:
        with _lock_file(path):
            return _cut_torn_tail(fd)
    finally:
        os.close(fd)


def _cut_torn_tail(fd: int) -> int:
    """The part of truncate_torn_tail done under the trail's lock file."""
    with _locked(fd):
        data = _read_all(fd)
        if not data or data.endswith(b"\n"):
            return 0
        cut = data.rfind(b"\n") + 1
        last = data[cut:]
        try:
            if last.strip():
                AuditEntry.from_dict(json.loads(last.decode("utf-8")))
                return 0
        except (ValueError, RecursionError):
            pass
        os.ftruncate(fd, cut)
        os.fsync(fd)
        return len(data) - cut


# ---------------------------------------------------------------------------
# Signed export
# ---------------------------------------------------------------------------


def _proof_reasons(
    document: Dict[str, Any],
    party: Any,
    public_key: Any,
    prefix: str,
    mldsa_public_key: Any,
    require_post_quantum: bool,
) -> List[str]:
    """Why ``document`` is not one ``party`` signed with its keys."""
    key, mldsa = signer_keys(public_key, mldsa_public_key, party)
    problem = proof_problem(
        document,
        party,
        _pubkey(key) if key is not None else None,
        mldsa_public_key=mldsa,
        require_post_quantum=require_post_quantum,
    )
    if problem is None:
        return []
    if problem in POST_QUANTUM_REASONS:
        return [prefix + problem]
    return [
        f"{prefix}proof_not_by_signer" if problem == "not_by_party" else f"{prefix}proof_invalid"
    ]


def signed_export(trail: AuditTrail, signer: Any, *, post_quantum: bool = True) -> Dict[str, Any]:
    """
    Produce a signed export that commits to the whole trail. The export binds
    the entry count, the genesis prev_hash, and the chain head; signing it makes
    the entire chain non-repudiable. Verifiers recompute the chain and check the
    head matches before trusting the proof.

    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    entries = trail.entries
    manifest = {
        "@context": CONTEXT,
        "type": TRAIL_EXPORT_TYPE,
        "count": len(entries),
        "head": trail.head,
        "exportedBy": signer.get_did(),
        "exportedAt": _now_iso(),
        "entries": [e.to_dict() for e in entries],
    }
    return sign_record(signer, manifest, post_quantum=post_quantum)


def verify_export(
    manifest: Dict[str, Any],
    public_key,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Tuple[bool, List[str]]:
    """
    Verify a signed audit-trail export: that it is one, the Data Integrity proof,
    the chain integrity, and that the declared head matches the recomputed head.
    The proof must name a key of the party in ``exportedBy``, and ``public_key``
    is that party's key: an Ed25519 key object, a Multikey string or a JWK.
    With ``mldsa_public_key``, the party's ML-DSA key (raw bytes or a "u"
    Multikey), the export must carry both proofs, and one with the Ed25519
    proof alone is ``post_quantum_required``. ``public_key`` may also be the
    party's own identity, which holds both keys. ``require_post_quantum=False``
    checks the Ed25519 proof alone, for a record made with an older version. A malformed manifest or entry gives a reason (``manifest_malformed``,
    ``entry_malformed:<i>``), never an exception.
    """
    if not isinstance(manifest, dict) or not isinstance(manifest.get("entries", []), list):
        return False, ["manifest_malformed"]
    if manifest.get("type") != TRAIL_EXPORT_TYPE:
        return False, ["not_a_trail_export"]
    reasons = _proof_reasons(
        manifest,
        manifest.get("exportedBy"),
        public_key,
        "",
        mldsa_public_key,
        require_post_quantum,
    )

    entries: List[AuditEntry] = []
    for i, d in enumerate(manifest.get("entries", [])):
        try:
            entry = AuditEntry.from_dict(d)
            # An entry is exactly what the writer exported: the same members,
            # no default filled in and no null in place of a value. So every
            # member of it is covered by its entry hash.
            exact = entry.to_dict() == d
        except ValueError:
            exact = False
        if not exact:
            reasons.append(f"entry_malformed:{i}")
            return False, reasons
        entries.append(entry)
    ok, broken = verify_entries(entries)
    if not ok:
        reasons.append(f"chain_broken_at_seq:{broken}")

    declared_head = manifest.get("head", GENESIS_HASH)
    actual_head = entries[-1].entry_hash if entries else GENESIS_HASH
    if declared_head != actual_head:
        reasons.append("head_mismatch")
    if not is_count(manifest.get("count")) or manifest["count"] != len(entries):
        reasons.append("count_mismatch")

    return (not reasons), reasons


def signed_head(trail: AuditTrail, signer: Any, *, post_quantum: bool = True) -> Dict[str, Any]:
    """
    Sign the trail's current length and head hash. Store the result somewhere
    the trail's writer cannot rewrite (another system, a transparency log, a
    printed page). A trail that later loses entries from its end no longer
    matches it, which is the only way tail truncation shows up.

    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    doc = {
        "@context": CONTEXT,
        "type": TRAIL_HEAD_TYPE,
        "count": len(trail),
        "head": trail.head,
        "signedBy": signer.get_did(),
        "signedAt": _now_iso(),
    }
    return sign_record(signer, doc, post_quantum=post_quantum)


def verify_against_head(
    entries: List[AuditEntry],
    head_doc: Dict[str, Any],
    public_key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Tuple[bool, List[str]]:
    """
    Check a trail against a signed head: the head's proof, the chain itself, that
    the trail is not shorter than the head's count (``truncated``), and that the
    entry at that count still hashes to the head (``head_mismatch``). Entries
    appended after the head was signed are fine. The proof must name a key of
    the party in ``signedBy`` (``head_proof_not_by_signer``), and ``public_key``
    is that party's key. With ``mldsa_public_key``, its ML-DSA key, the head
    must carry both proofs, and one with the Ed25519 proof alone is
    ``head_post_quantum_required``. ``require_post_quantum`` is that of
    :func:`verify_export`.

    An older head also passes with an older copy of the trail, so keep the
    newest head you have.
    """
    if not isinstance(head_doc, dict) or head_doc.get("type") != TRAIL_HEAD_TYPE:
        return False, ["head_malformed"]
    count = head_doc.get("count")
    declared = head_doc.get("head")
    if not is_count(count) or not isinstance(declared, str):
        return False, ["head_malformed"]
    reasons = _proof_reasons(
        head_doc,
        head_doc.get("signedBy"),
        public_key,
        "head_",
        mldsa_public_key,
        require_post_quantum,
    )
    ok, broken = verify_entries(entries)
    if not ok:
        reasons.append(f"chain_broken_at_seq:{broken}")
    if len(entries) < count:
        reasons.append("truncated")
    else:
        actual = entries[count - 1].entry_hash if count > 0 else GENESIS_HASH
        if actual != declared:
            reasons.append("head_mismatch")
    return (not reasons), reasons


# ---------------------------------------------------------------------------
# Human-oversight attestation credential
# ---------------------------------------------------------------------------


def build_human_oversight_attestation(
    signer: Any,
    *,
    reviewer: str,
    action_ref: str,
    decision: str,
    note: Optional[str] = None,
    reviewed_at: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    A signed credential in which the signer states that a named reviewer reached
    a decision (for example "approved" or "rejected") on a specific action.

    This is a statement by the signer, not proof about the reviewer: nothing
    here checks that the named reviewer exists, saw the action, or agreed. A
    relying party should require that the issuer is the reviewer (or an
    authority it trusts to speak for them).

    Args:
      signer: the reviewer's (or the system's) Signer.
      reviewer: DID or identifier of the human who reviewed.
      action_ref: what was reviewed: an audit entry_hash, a credential id, or a
        URL identifying the action.
      decision: the reviewer's decision, e.g. "approved" or "rejected".
      note: optional free-text rationale.
      post_quantum: False signs with the Ed25519 key alone.
    """
    credential = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            CONTEXT,
        ],
        "type": ["VerifiableCredential", OVERSIGHT_TYPE],
        "issuer": signer.get_did(),
        "validFrom": reviewed_at or _now_iso(),
        "credentialSubject": {
            "reviewer": reviewer,
            "actionRef": action_ref,
            "decision": decision,
        },
    }
    if note:
        credential["credentialSubject"]["note"] = note
    return sign_record(signer, credential, post_quantum=post_quantum)


def verify_human_oversight_attestation(
    credential: Dict[str, Any],
    public_key,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> bool:
    """Verify a human-oversight attestation: that it is one, and its Data
    Integrity proof, which must name a key of its ``issuer``.

    A True result means the issuer signed it. It does not mean the named
    reviewer reviewed anything. ``public_key`` is the issuer's key: a key
    object, Multikey or JWK. ``mldsa_public_key`` is its ML-DSA key (raw bytes
    or a "u" Multikey), and the attestation must then carry both proofs. Any
    other kind of record is False. ``require_post_quantum`` is that of
    :func:`verify_export`.
    """
    if OVERSIGHT_TYPE not in type_list(credential) or public_key is None:
        return False
    return not _proof_reasons(
        credential,
        issuer_of(credential),
        public_key,
        "",
        mldsa_public_key,
        require_post_quantum,
    )
