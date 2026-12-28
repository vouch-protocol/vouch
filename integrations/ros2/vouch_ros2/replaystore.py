# Copyright 2026 Vouch Protocol Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
A replay store that survives a restart, for the action gate.

The gate accepts each signed action request once. An in-memory store forgets
every request it has seen when the gate restarts, so a request captured off
the ROS graph could be sent again after a restart and still be inside its
short validity window. :class:`FileReplayStore` keeps the same memory in a
small append-only file instead: each accepted request adds one line, and the
file is read back when the gate starts.

Each line is a JSON object ``{"k": <SHA-256 of the replay key>, "u": <keep
until, epoch seconds>}``.

The store stays small while the gate runs. Entries well past their keep-until
time are dropped from memory as new requests come in, and once the file holds more
dead lines than live ones it is rewritten with the live ones only. It never
holds more than ``max_entries`` live requests: past that it refuses new ones
(:class:`vouch.replay.ReplayStoreFullError`) rather than forget a live one.

Set the clock back to before the keep-until time of a request that was dropped,
and the store cannot say what was accepted before: it raises
:class:`vouch.replay.ReplayStoreError` until the clock is past that time. The file
remembers it too, as a line for no request (its key is all zeros).

Only one gate may use a store at a time: it holds an exclusive lock on
``<path>.lock`` for as long as it is open.

The store and its lock can be changed by the user the gate runs as, and no one
else. On Linux and macOS they are created with mode 0o600. On Windows, where
modes do nothing, they get an access list for the current user alone, and a
store or lock file that other users or groups can change is refused.

The folder the store is in is checked first, because whoever can add or delete
files there can delete or replace the store. On Linux and macOS it must belong
to this user or root, and not be writable by group or others unless it has the
sticky bit (as ``/tmp`` does); a store or lock file another user made there is
refused. On Windows no one but this user, SYSTEM and Administrators may add or
delete files in it. A folder the gate creates itself is for its user alone.

Plain Python, no ROS, so it is unit testable off-robot.
"""

from __future__ import annotations

import errno
import hashlib
import heapq
import json
import math
import os
import secrets
import shlex
import stat
import tempfile
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple, Union

from vouch import replay as _replay
from vouch.replay import ReplayStoreError, ReplayStoreFullError, ReplayStore

from . import _winacl

try:  # pragma: no cover - which one is there depends on the platform
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]
    import msvcrt

#: Most live entries a store holds by default.
DEFAULT_MAX_ENTRIES = 1_000_000
#: A file is rewritten once it holds this many dead lines and more dead than live.
COMPACT_AFTER_DEAD_LINES = 1024
#: Seconds an entry stays after its keep-until time, so a clock that is set back
#: a little still gets an answer. It is the one in vouch.replay (120 seconds,
#: also with an older vouch-protocol that does not name it).
KEEP_ENDED_SECONDS: float = getattr(_replay, 'KEEP_ENDED_SECONDS', 120.0)

#: The key of the line that says until when dropped requests were kept.
_DROPPED = '0' * 64

_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
#: Windows opens files in text mode unless told not to.
_BINARY = getattr(os, 'O_BINARY', 0)


def _lock_file(fd: int) -> None:
    """Lock an open file for this holder alone, or raise OSError at once."""
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    else:  # pragma: no cover - Windows
        # Locks one byte from the start of the file, which may be empty.
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)


def _unlock_file(fd: int) -> None:
    """Release the lock before the file is closed."""
    if fcntl is None:  # pragma: no cover - Windows; closing is enough elsewhere
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)


def _make_folders(folder: str) -> None:
    """Create ``folder`` and any missing folder above it, for this user alone."""
    missing: List[str] = []
    while not os.path.exists(folder) and os.path.dirname(folder) != folder:
        missing.append(folder)
        folder = os.path.dirname(folder)
    for name in reversed(missing):
        try:
            if os.name == 'nt':  # pragma: no cover - Windows
                _winacl.create_folder(name)
            else:
                os.mkdir(name, 0o700)
        except FileExistsError:  # pragma: no cover - made by someone in between
            pass


def _folder_mode_problem(folder: str, mode: int, owner: int, user: int) -> Optional[str]:
    """
    Say why a Linux or macOS folder is not safe for the store, and how to fix it.

    ``mode`` and ``owner`` are the folder's, ``user`` is who the gate runs as.
    """
    quoted = shlex.quote(folder)
    if owner not in (user, 0):
        return (
            f'it belongs to another user (uid {owner}). Fix it with: '
            f'sudo chown {user} {quoted} && chmod 700 {quoted}'
        )
    if mode & (stat.S_IWGRP | stat.S_IWOTH) and not mode & stat.S_ISVTX:
        return (
            f'other users can create or delete files in it (mode {stat.S_IMODE(mode):o}). '
            f'Fix it with: chmod 700 {quoted}'
        )
    return None


def _check_folder(folder: str) -> None:
    """Refuse a folder in which other users could delete or replace the store."""
    if os.name == 'nt':  # pragma: no cover - Windows
        found = _winacl.folder_problem(folder)
        problem = None if found is None else f'{found[0]}. Fix it with: {found[1]}'
    else:
        status = os.stat(folder)
        problem = _folder_mode_problem(folder, status.st_mode, status.st_uid, os.geteuid())
    if problem is not None:
        raise ReplayStoreError(
            f'refusing the replay store folder {folder}: {problem} (or set '
            'request.replay_store_path to a file in a folder of your own)'
        )


def _open_owner_only(path: str, flags: int) -> int:
    """
    Open ``path`` for ``flags``, creating it for this user alone if it is missing.

    A file that is already there is refused when it belongs to another user, or
    on Windows when other users or groups can change it.
    """
    if os.name != 'nt':
        return _check_owner(path, os.open(path, flags | os.O_CREAT | _NOFOLLOW, 0o600))
    try:  # pragma: no cover - Windows
        return _winacl.create(path)
    except FileExistsError:  # pragma: no cover - Windows
        return _open_checked(path, flags)


def _check_owner(path: str, fd: int) -> int:
    """Return ``fd``, or close it and refuse a file another user made (not Windows)."""
    owner = os.fstat(fd).st_uid
    if owner not in (os.geteuid(), 0):
        os.close(fd)
        raise ReplayStoreError(
            f'refusing {path}: it belongs to another user (uid {owner}). Check where it '
            'came from, then delete it'
        )
    return fd


def _open_checked(path: str, flags: int) -> int:
    """Open a file that is there; refuse one others made or, on Windows, can change."""
    fd = os.open(path, flags | _NOFOLLOW | _BINARY)
    if os.name == 'nt':  # pragma: no cover - Windows
        try:
            reason = _winacl.problem(fd)
        except BaseException:
            os.close(fd)
            raise
        if reason is not None:
            os.close(fd)
            raise ReplayStoreError(
                f'refusing {path}: a replay store and its lock must be writable by their '
                f'owner only, but {reason}. Check that no one else has changed it. Then '
                f'give it to your user alone: icacls "{path}" /inheritance:r /grant:r '
                f'"%USERNAME%:F", and remove any other entry that icacls "{path}" lists'
            )
        return fd
    return _check_owner(path, fd)


def _new_temp(directory: str, base: str) -> Tuple[int, str]:
    """Create a new file with an unpredictable name next to the store."""
    if os.name != 'nt':
        # mkstemp: created exclusively (O_EXCL) with mode 0o600, so a link
        # planted next to the store is never written through.
        return tempfile.mkstemp(prefix=f'.{base}.', suffix='.tmp', dir=directory)
    for _ in range(100):  # pragma: no cover - Windows
        name = os.path.join(directory, f'.{base}.{secrets.token_hex(8)}.tmp')
        try:
            return _winacl.create(name), name
        except FileExistsError:
            continue
    raise FileExistsError(f'no free temporary file name in {directory}')  # pragma: no cover


def _replace(source: str, target: str) -> None:
    """Put ``source`` in place of ``target`` so that a crash keeps one or the other."""
    if os.name == 'nt':  # pragma: no cover - Windows; on disk when this returns
        _winacl.replace(source, target)
    else:
        os.replace(source, target)


def _sync_folder(directory: str) -> None:
    """Put a rename in ``directory`` on disk (Linux and macOS)."""
    if os.name == 'nt':  # pragma: no cover - Windows; MoveFileEx wrote it through
        return
    folder = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(folder)
    except OSError as exc:
        # EINVAL: the file system cannot sync a folder, so there is nothing to wait for.
        if exc.errno != errno.EINVAL:
            raise
    finally:
        os.close(folder)


def _read_at(fd: int, size: int, offset: int) -> bytes:
    """Read from ``offset``; writes go to the end whatever the position is."""
    os.lseek(fd, offset, os.SEEK_SET)
    return os.read(fd, size)


def _hashed(key: str) -> str:
    if not isinstance(key, str) or not key:
        raise ReplayStoreError('a replay key is a non-empty string')
    return hashlib.sha256(key.encode('utf-8')).hexdigest()


def _seconds(value: Union[int, float], what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ReplayStoreError(f'{what} is a number of seconds since the epoch')
    number = float(value)
    if not math.isfinite(number):
        raise ReplayStoreError(f'{what} must be finite')
    return number


class FileReplayStore(ReplayStore):
    """
    Remembers accepted requests in a file, so a restart does not forget them.

    ``path`` is created if it does not exist (readable by its owner only); a
    path that is a symbolic link is refused, and so is a file on Windows that
    other users or groups can change, and a folder in which other users could
    delete or replace the store (see above). A line the gate cannot read in
    the middle of the file means the file was changed by something else, so
    the store refuses to start rather than guess. A cut-off last line (a
    crash or a full disk during a write) is dropped.

    A write that fails raises :class:`vouch.replay.ReplayStoreError`, which the
    verifier turns into a refusal: a request is accepted only once it is on
    disk. Each record is one ``write`` call, and a half-written last line is
    cut back to the last whole line before the next record, so a record never
    lands on a half line.

    Call :meth:`close` to release the lock (a process that exits releases it
    too).
    """

    def __init__(
        self,
        path: str,
        *,
        clock: Optional[Callable[[], float]] = None,
        max_entries: int = DEFAULT_MAX_ENTRIES,
    ) -> None:
        if not path:
            raise ReplayStoreError('a file replay store needs a path')
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ReplayStoreError('max_entries must be a positive integer')
        self.path = path
        # The folder with its links resolved, so the folder that is checked is
        # the one that is used.
        self._folder = os.path.realpath(os.path.dirname(path) or '.')
        self._file = os.path.join(self._folder, os.path.basename(path))
        self.max_entries = max_entries
        self._clock = clock or time.time
        self._lock = threading.Lock()
        self._entries: Dict[str, float] = {}
        # The latest keep-until time of any entry that is no longer held.
        self._dropped = -math.inf
        # (keep until, key), so expired entries come off in expiry order.
        self._expiries: List[Tuple[float, str]] = []
        self._lines = 0
        self._fd: Optional[int] = None
        self._lock_fd: Optional[int] = None
        self._take_lock()
        try:
            self._load()
        except BaseException:
            self.close()
            raise

    # -- startup -------------------------------------------------------------

    def _take_lock(self) -> None:
        try:
            _make_folders(self._folder)
            _check_folder(self._folder)
            self._lock_fd = _open_owner_only(f'{self._file}.lock', os.O_RDWR)
        except OSError as exc:
            raise ReplayStoreError(
                f'cannot open the replay store lock {self.path}.lock: {exc}'
            ) from exc
        try:
            _lock_file(self._lock_fd)
        except OSError as exc:
            os.close(self._lock_fd)
            self._lock_fd = None
            raise ReplayStoreError(
                f'the replay store {self.path} is in use by another gate: two gates '
                'sharing one store could each accept the same request'
            ) from exc

    def _load(self) -> None:
        moment = self._clock()
        if os.path.islink(self._file):
            raise ReplayStoreError(f'the replay store {self.path} is a symbolic link')
        try:
            fd = _open_checked(self._file, os.O_RDONLY)
        except FileNotFoundError:
            lines: List[str] = []
        except OSError as exc:
            raise ReplayStoreError(f'cannot read the replay store {self.path}: {exc}') from exc
        else:
            with os.fdopen(fd, 'rb') as handle:
                lines = handle.read().decode('utf-8', errors='replace').split('\n')
        # The text after the last newline is either empty or a cut-off write.
        complete = lines[:-1] if lines else []
        for number, line in enumerate(complete, start=1):
            if not line.strip():
                continue
            key, until = self._parse(line, number)
            if key == _DROPPED or until < moment - KEEP_ENDED_SECONDS:
                self._dropped = max(self._dropped, until)
            elif until > self._entries.get(key, -math.inf):
                self._entries[key] = until
        self._rewrite()

    def _parse(self, line: str, number: int) -> Tuple[str, float]:
        try:
            record = json.loads(line)
            key = record['k']
            until = _seconds(record['u'], 'keep-until')
        except (ValueError, KeyError, TypeError, ReplayStoreError, RecursionError) as exc:
            raise ReplayStoreError(
                f'replay store {self.path} line {number} is not a replay entry; '
                'refusing to start on a store that was changed'
            ) from exc
        if not isinstance(key, str) or len(key) != 64:
            raise ReplayStoreError(f'replay store {self.path} line {number} has a malformed key')
        return key, until

    def _rewrite(self) -> None:
        """Write the live entries to a fresh file and put it in place."""
        temp: Optional[str] = None
        closed = False
        try:
            fd, temp = _new_temp(self._folder, os.path.basename(self._file))
            with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as handle:
                if self._dropped > -math.inf:
                    handle.write(json.dumps({'k': _DROPPED, 'u': self._dropped}) + '\n')
                for key, until in self._entries.items():
                    handle.write(json.dumps({'k': key, 'u': until}) + '\n')
                handle.flush()
                os.fsync(handle.fileno())
            # Windows cannot replace a file that is still open.
            if os.name == 'nt' and self._fd is not None:  # pragma: no cover
                os.close(self._fd)
                self._fd = None
                closed = True
            _replace(temp, self._file)
            temp = None
        except OSError as exc:
            if closed:  # pragma: no cover - Windows; keep using the old file
                self._reopen()
            raise ReplayStoreError(f'cannot write the replay store {self.path}: {exc}') from exc
        finally:
            if temp is not None:
                try:
                    os.remove(temp)
                except OSError:
                    pass
        self._expiries = [(until, key) for key, until in self._entries.items()]
        heapq.heapify(self._expiries)
        self._lines = len(self._entries)
        self._reopen()
        try:
            _sync_folder(self._folder)
        except OSError as exc:
            raise ReplayStoreError(f'cannot write the replay store {self.path}: {exc}') from exc

    def _reopen(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        try:
            self._fd = _open_checked(self._file, os.O_RDWR | os.O_APPEND)
        except OSError as exc:
            raise ReplayStoreError(f'cannot open the replay store {self.path}: {exc}') from exc

    # -- while running ---------------------------------------------------------

    def _prune(self, moment: float) -> None:
        while self._expiries and self._expiries[0][0] < moment:
            until, key = heapq.heappop(self._expiries)
            if self._entries.get(key) == until:
                del self._entries[key]
                self._dropped = max(self._dropped, until)

    def _check_clock(self, moment: float) -> None:
        check = getattr(_replay, 'check_clock', None)
        if check is not None:
            check(moment, self._dropped)
        elif moment <= self._dropped:  # pragma: no cover - an older vouch-protocol
            raise ReplayStoreError(
                'the clock was set back, so the replay store cannot say what was used before'
            )

    def _heal_tail(self) -> None:
        """
        Cut a half-written last line back to the last newline.

        A failed write leaves one. After this the next record starts on a line of
        its own.
        """
        assert self._fd is not None
        size = os.fstat(self._fd).st_size
        if size == 0 or _read_at(self._fd, 1, size - 1) == b'\n':
            return
        end = size
        while end > 0:
            start = max(0, end - 4096)
            chunk = _read_at(self._fd, end - start, start)
            cut = chunk.rfind(b'\n')
            if cut >= 0:
                os.ftruncate(self._fd, start + cut + 1)
                return
            end = start
        os.ftruncate(self._fd, 0)

    def _append(self, stored: str, until: float) -> None:
        assert self._fd is not None
        record = (json.dumps({'k': stored, 'u': until}) + '\n').encode('utf-8')
        try:
            self._heal_tail()
            before = os.fstat(self._fd).st_size
            written = os.write(self._fd, record)
            if written != len(record):
                os.ftruncate(self._fd, before)
                raise OSError('short write')
            os.fsync(self._fd)
        except OSError as exc:
            raise ReplayStoreError(f'cannot write the replay store {self.path}: {exc}') from exc
        self._lines += 1

    def check_and_mark_sync(
        self, key: str, expires_at: Union[int, float], now: Optional[float] = None
    ) -> bool:
        """Record ``key`` until ``expires_at``; False when it was already recorded."""
        stored = _hashed(key)
        until = _seconds(expires_at, 'expires_at')
        with self._lock:
            if self._fd is None:
                raise ReplayStoreError(f'the replay store {self.path} is closed')
            moment = self._clock() if now is None else _seconds(now, 'now')
            # Entries go by the store's own clock, never by a later moment a
            # caller passes in, so a check at another time cannot drop what the
            # live clock still holds.
            at = min(moment, self._clock())
            self._prune(at - KEEP_ENDED_SECONDS)
            current = self._entries.get(stored)
            if current is not None and moment <= current:
                return False
            self._check_clock(moment)
            # A request that has already ended is kept too, for the keep time,
            # the same as in every language.
            if current is not None:
                until = max(until, current)
            if len(self._entries) >= self.max_entries:
                self._prune(at)
            if len(self._entries) >= self.max_entries:
                raise ReplayStoreFullError('replay store is full of live entries')
            dead = self._lines - len(self._entries)
            if dead >= COMPACT_AFTER_DEAD_LINES and dead > len(self._entries):
                self._rewrite()
            self._append(stored, until)
            self._entries[stored] = until
            heapq.heappush(self._expiries, (until, stored))
            return True

    def close(self) -> None:
        """Close the file and release the lock."""
        with self._lock:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None
            if self._lock_fd is not None:
                try:
                    _unlock_file(self._lock_fd)
                finally:
                    os.close(self._lock_fd)
                self._lock_fd = None

    def __len__(self) -> int:
        return len(self._entries)

    async def check_and_mark(
        self, key: str, expires_at: Union[int, float], now: Optional[float] = None
    ) -> bool:
        return self.check_and_mark_sync(key, expires_at, now)

    async def is_used(self, jti: str) -> bool:
        with self._lock:
            until, moment = self._entries.get(_hashed(jti)), self._clock()
            if until is not None and moment <= until:
                return True
            self._check_clock(moment)
            return False

    async def mark_used(self, jti: str, expires_at: int) -> None:
        self.check_and_mark_sync(jti, expires_at)

    async def cleanup_expired(self) -> int:
        with self._lock:
            before = len(self._entries)
            self._prune(self._clock() - KEEP_ENDED_SECONDS)
            if len(self._entries) != before:
                self._rewrite()
            return before - len(self._entries)


__all__ = ['FileReplayStore', 'DEFAULT_MAX_ENTRIES']
