"""Counting a task grant's uses against its ``rate``.

A Vouch Protocol grant may carry ``intent.rate``, ``{"limit": n, "window":
<ISO 8601 duration>}``, and attenuation keeps a child's rate within its
parent's. Counting uses at action time is left to the verifier.
:class:`~vouch.profiles.governor.calls.TaskGrantGuard` counts them here, per
task grant (keyed by its digest), over the grant's whole life: a task
grant's window covers its lifetime, so its limit is the most calls it allows.

A use counter has the replay store's shape. It answers
``check_and_increment_sync(key, limit, expires_at, now)`` atomically: True
when fewer than ``limit`` uses of ``key`` are recorded, recording one more;
False when ``limit`` are. A count lives until ``expires_at`` (seconds since
the Unix epoch). A counter that cannot answer raises, and the call is
refused. Two ship:

- :class:`ReplayStoreUseCounter` keeps the count in a replay store, one key
  per use, so it is shared wherever that store is shared. The tool guard
  uses it over its own replay store unless it is given another counter.
- :class:`MemoryUseCounter` keeps counts in this process.

A tool served by several replicas needs one shared counter, as its replay
check needs one shared replay store. With a counter per replica, each
replica would allow the full limit.
"""

from __future__ import annotations

import hashlib
import threading
import time
from typing import Any, Dict, Optional, Protocol, Tuple

from vouch.crypto import jcs
from vouch.replay import NonceStoreError, NonceStoreFullError

#: The most uses a task grant's rate may allow.
MAX_USES = 100

_SLOT = "tool-governor:use:"


class UseCounter(Protocol):
    """Where a tool counts task grant uses (see the module docs)."""

    def check_and_increment_sync(
        self, key: str, limit: int, expires_at: float, now: Optional[float] = None
    ) -> bool: ...


def answer(value: Any) -> bool:
    """A store's answer as a bool. Anything else (an unawaited coroutine,
    say) is closed and treated as no answer."""
    if value is True or value is False:
        return value
    close = getattr(value, "close", None)
    if callable(close):
        close()
    raise NonceStoreError(f"not an answer: {type(value).__name__}")


def first_mark(store: Any, key: str, expires_at: float, now: float) -> bool:
    """Mark ``key`` in a replay store; True when it was not marked before."""
    return answer(store.check_and_mark_sync(key, expires_at, now))


def _moment(key: Any, limit: Any, now: Optional[float]) -> float:
    if not isinstance(key, str) or not key:
        raise ValueError("a use key is a non-empty string")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 0 <= limit <= MAX_USES:
        raise ValueError(f"a use limit is 0 to {MAX_USES}")
    return time.time() if now is None else float(now)


class MemoryUseCounter:
    """Use counts in this process: for one tool process, not for replicas.

    Holds at most ``max_size`` live counts; when full it first drops expired
    ones, then refuses (``NonceStoreFullError``) rather than forget one.
    """

    def __init__(self, max_size: int = 100_000) -> None:
        if isinstance(max_size, bool) or not isinstance(max_size, int) or max_size < 1:
            raise ValueError("max_size must be a positive integer")
        self._counts: Dict[str, Tuple[int, float]] = {}
        self._max = max_size
        self._lock = threading.Lock()

    def check_and_increment_sync(
        self, key: str, limit: int, expires_at: float, now: Optional[float] = None
    ) -> bool:
        moment = _moment(key, limit, now)
        until = float(expires_at)
        with self._lock:
            if until < moment:
                return False  # past its end: no use is left
            entry = self._counts.get(key)
            used, kept = entry if entry is not None and entry[1] >= moment else (0, until)
            if used >= limit:
                return False
            if entry is None and len(self._counts) >= self._max:
                self._counts = {k: v for k, v in self._counts.items() if v[1] >= moment}
                if len(self._counts) >= self._max:
                    raise NonceStoreFullError("the use counter is full of live counts")
            self._counts[key] = (used + 1, max(kept, until))
            return True


class ReplayStoreUseCounter:
    """Use counts kept in a replay store (anything with
    ``check_and_mark_sync``): use ``i`` of a key is its own entry, so the
    count is as shared as the store. At most ``limit`` entries are tried."""

    def __init__(self, store: Any) -> None:
        if not callable(getattr(store, "check_and_mark_sync", None)):
            raise ValueError("a replay store has check_and_mark_sync")
        self._store = store

    def check_and_increment_sync(
        self, key: str, limit: int, expires_at: float, now: Optional[float] = None
    ) -> bool:
        moment = _moment(key, limit, now)
        if float(expires_at) < moment:
            return False  # past its end: no use is left
        for i in range(limit):
            slot = _SLOT + hashlib.sha256(jcs.canonicalize([key, i])).hexdigest()
            if first_mark(self._store, slot, float(expires_at), moment):
                return True
        return False
