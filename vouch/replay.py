"""
Vouch Protocol replay tracking.

A replay store remembers which credentials a verifier has already accepted,
so the same signed credential cannot be presented twice. Each credential is
remembered under a fixed-size key (see :func:`replay_key`: the issuer plus the
SHA-256 of the proof value the verifier checked) until its ``validUntil`` plus
the largest clock skew any verifier may allow (120 seconds), after which every
verifier's validity window refuses it anyway. So verifiers that share a store
agree, whatever clock skew each one allows.

The one call a verifier makes is :meth:`ReplayStore.check_and_mark`:
it checks and records in one atomic step and answers True for a first use and
False for a replay. Store failures raise :class:`ReplayStoreError`; a verifier
treats that as a refusal (fail closed). A full in-memory store first drops
expired entries and then refuses new ones rather than forget live ones
(:class:`ReplayStoreFullError`). When the clock is set back to before the end
of an entry it dropped, it cannot say what was used before, and raises that
error until the clock is past that end.

Two stores are provided: :class:`MemoryReplayStore` (one process) and
:class:`RedisReplayStore` (shared by every verifier instance, using
``SET key 1 NX EX ttl``).

These are the names every Vouch Protocol SDK uses. Each one is the same
class as its earlier name, which keeps working:

==========================  ==========================
Shared name                 Earlier name
==========================  ==========================
``ReplayStore``             ``NonceTrackerInterface``
``MemoryReplayStore``       ``MemoryNonceTracker``
``RedisReplayStore``        ``RedisNonceTracker``
``ReplayStoreError``        ``NonceStoreError``
``ReplayStoreFullError``    ``NonceStoreFullError``
==========================  ==========================
"""

import hashlib
import heapq
import inspect
import logging
import math
import threading
import time
from abc import ABC, abstractmethod
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional, Union

from vouch import _forksafe

logger = logging.getLogger(__name__)


# The most live entries the in-memory store keeps (the same default in every
# language). Entries leave when their credential expires.
DEFAULT_MAX_LIVE_ENTRIES = 1_000_000

#: How long an in-memory store keeps an entry after its end (the same in every
#: language). A check that began a moment ago, or a clock that is set back a
#: little, still gets an answer.
KEEP_ENDED_SECONDS = 120.0


class NonceStoreError(Exception):
    """The replay store could not answer. Callers refuse the credential."""


def check_clock(moment: float, dropped: float) -> None:
    """Raise :class:`NonceStoreError` when ``moment`` is not past ``dropped``,
    the latest end of an entry a store no longer holds. Such an entry may still
    count at ``moment``, so the store cannot say whether it was used."""
    if moment <= dropped:
        raise NonceStoreError(
            "the clock was set back, so the replay store cannot say what was used before"
        )


class NonceStoreFullError(NonceStoreError):
    """The in-memory store is full of live entries and cannot take another."""


@dataclass
class NonceEntry:
    """Represents a tracked nonce with expiration."""

    jti: str
    expires_at: float


def _store_key(key: str) -> str:
    """The fixed-size form a key is stored under (SHA-256, hex)."""
    if not isinstance(key, str) or not key:
        raise NonceStoreError("a replay key is a non-empty string")
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _expiry(expires_at: Union[int, float]) -> float:
    if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
        raise NonceStoreError("expires_at is a number of seconds since the epoch")
    value = float(expires_at)
    if not math.isfinite(value):
        raise NonceStoreError("expires_at must be finite")
    return value


def check_replay_window(seconds: Union[int, float]) -> float:
    """Return ``seconds`` when it is a usable replay window (a positive number).

    The window is the longest validity a credential may have and still be
    remembered as used. Zero would track nothing and a negative window means
    nothing at all, so both are refused rather than silently accepted.

    Raises:
        ValueError: not a number (``bool`` counts as not a number), not finite,
            zero, or negative.
    """
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        raise ValueError(
            f"max_replay_window must be a number of seconds, not {type(seconds).__name__}"
        )
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("max_replay_window must be a positive, finite number of seconds")
    return float(seconds)


def replay_key(issuer: str, proof_value: str) -> str:
    """The replay key for a credential: its issuer and the SHA-256 of the proof value.

    ``proof_value`` is the ``proofValue`` of the proof the verifier checked
    (for a proof set, the Ed25519 proof). The result is 64 hex characters:
    ``SHA-256(issuer UTF-8 || 0x00 || SHA-256(proofValue UTF-8))``. A DID
    never contains a NUL, so the two parts cannot run together.

    Raises:
        NonceStoreError: either part is not a non-empty string.
    """
    if not isinstance(issuer, str) or not issuer:
        raise NonceStoreError("issuer must be a non-empty string")
    if not isinstance(proof_value, str) or not proof_value:
        raise NonceStoreError("proofValue must be a non-empty string")
    inner = hashlib.sha256(proof_value.encode("utf-8")).digest()
    return hashlib.sha256(issuer.encode("utf-8") + b"\x00" + inner).hexdigest()


def replay_expiry(
    valid_until: Union[str, datetime], clock_skew_seconds: Union[int, float]
) -> float:
    """Seconds since the epoch until which a credential must stay remembered:
    its ``validUntil`` plus the largest clock skew any verifier may allow
    (:data:`vouch.timefmt.MAX_CLOCK_SKEW_SECONDS`, 120 seconds).

    The time is the same for every ``clock_skew_seconds``. A store may be
    shared by verifiers that each allow a different skew, and every one of
    them must still see the credential as used while it could accept it.
    ``clock_skew_seconds`` is still checked, so a wrong setting is caught.

    Raises:
        vouch.timefmt.ProtocolTimeError: ``valid_until`` is malformed or naive,
            or the skew is outside 0..120.
    """
    from vouch import timefmt

    timefmt.check_clock_skew(clock_skew_seconds)
    if isinstance(valid_until, datetime):
        until = timefmt.require_aware(valid_until, "valid_until")
    else:
        until = timefmt.parse_protocol_time(valid_until)
    return until.timestamp() + float(timefmt.MAX_CLOCK_SKEW_SECONDS)


class NonceTrackerInterface(ABC):
    """Abstract interface for replay stores."""

    async def check_and_mark(
        self, key: str, expires_at: Union[int, float], now: Optional[float] = None
    ) -> bool:
        """Atomically record ``key`` until ``expires_at`` (epoch seconds).

        Returns True when the key was not seen before (first use, now
        recorded) and False when it was (a replay).

        Raises:
            NonceStoreError: the store cannot answer; refuse the credential.
        """
        raise NonceStoreError(f"{type(self).__name__} has no atomic check_and_mark")

    def check_and_mark_sync(
        self, key: str, expires_at: Union[int, float], now: Optional[float] = None
    ) -> bool:
        """Synchronous :meth:`check_and_mark`, for synchronous verifiers.

        Raises:
            NonceStoreError: the store cannot answer, or has no synchronous form.
        """
        raise NonceStoreError(f"{type(self).__name__} has no synchronous check_and_mark")

    @abstractmethod
    async def is_used(self, jti: str) -> bool:
        """Check if a nonce has already been used.

        Checking with ``is_used`` and then recording with ``mark_used`` is
        not atomic: two presentations at the same moment can both pass. Use
        :meth:`check_and_mark` to decide whether to accept a credential.
        """

    @abstractmethod
    async def mark_used(self, jti: str, expires_at: int) -> None:
        """Mark a nonce as used, with expiration timestamp."""

    @abstractmethod
    async def cleanup_expired(self) -> int:
        """Remove expired nonces. Returns count removed."""


class MemoryNonceTracker(NonceTrackerInterface):
    """
    In-memory replay store with automatic expiration.

    Suitable for single-instance deployments. For several servers or very
    high traffic, use the shared Redis store (RedisNonceTracker).

    Each entry lives until its credential's ``validUntil`` plus 120 seconds
    (see :func:`replay_expiry`), so ``max_size`` (default 1,000,000) bounds
    the credentials used within that time. Size it for that. Keys
    are stored as SHA-256 hashes, so a long key costs no more memory than a
    short one. When the store holds ``max_size`` live entries it first drops
    expired ones, then refuses new ones (:class:`NonceStoreFullError`) instead
    of forgetting a live one, which would let that credential be replayed.

    Set the clock back to before the end of an entry that was dropped, and the
    store cannot say what was used before: it raises :class:`NonceStoreError`
    until the clock is past that end.

    Example:
        >>> tracker = MemoryNonceTracker()
        >>> key = replay_key(issuer_did, proof["proofValue"])
        >>> keep = replay_expiry(valid_until, 30)  # validUntil + 120 s, any skew
        >>> if not tracker.check_and_mark_sync(key, keep):
        ...     raise ValueError("credential already used")
    """

    def __init__(self, max_size: int = DEFAULT_MAX_LIVE_ENTRIES, cleanup_interval: int = 60):
        """
        Initialize the memory replay store.

        Args:
            max_size: Most live entries kept. At that size, expired entries
                are dropped and, if none are, new entries are refused.
            cleanup_interval: Seconds between automatic cleanup runs.
        """
        if isinstance(max_size, bool) or not isinstance(max_size, int) or max_size < 1:
            raise ValueError("max_size must be a positive integer")
        self._nonces: "OrderedDict[str, float]" = OrderedDict()  # hashed key -> expires_at
        # (expires_at, key) in expiry order, so dropping expired entries costs
        # O(log n) each instead of a scan of the whole store.
        self._expiries: "list[tuple[float, str]]" = []
        # The latest end of any entry that is no longer held.
        self._dropped = -math.inf
        self._max_size = max_size
        self._cleanup_interval = cleanup_interval
        # A thread lock, not an asyncio one: nothing is awaited while it is
        # held, and it works from any thread and any event loop (an asyncio
        # lock made here fails outside a running loop on Python 3.9).
        self._lock = threading.Lock()
        self._last_cleanup = self._clock()
        self._stats = {"tracked": 0, "replays_blocked": 0, "evicted": 0, "refused_full": 0}
        _forksafe.track(self)

    def _after_fork(self) -> None:
        self._lock = threading.Lock()

    def _clock(self) -> float:
        """The store's own clock. Entries are dropped by it, never by a later
        moment a caller passes in, so a check at another time cannot drop what
        the live clock still holds."""
        return time.time()

    def check_and_mark_sync(
        self, key: str, expires_at: Union[int, float], now: Optional[float] = None
    ) -> bool:
        """Synchronous :meth:`check_and_mark`, for synchronous verifiers."""
        stored = _store_key(key)
        until = _expiry(expires_at)
        with self._lock:
            moment = self._clock() if now is None else _expiry(now)
            self._maybe_cleanup_now(moment)
            current = self._nonces.get(stored)
            # Up to and including its keep-until time the credential is still
            # accepted by the window check, so it is still a replay.
            if current is not None and moment <= current:
                self._stats["replays_blocked"] += 1
                return False
            check_clock(moment, self._dropped)
            # An entry that has already ended is kept too, for the keep time,
            # the same as in every language.
            if current is not None:
                until = max(until, current)
            else:
                self._make_room(moment)
            self._nonces[stored] = until
            heapq.heappush(self._expiries, (until, stored))
            self._stats["tracked"] += 1
            return True

    async def check_and_mark(
        self, key: str, expires_at: Union[int, float], now: Optional[float] = None
    ) -> bool:
        """Atomically record ``key``; False when it was already recorded."""
        return self.check_and_mark_sync(key, expires_at, now)

    def _release_sync(self, key: str) -> None:
        """Forget ``key``, which this guard marked for a call it then refused
        (its audit entry could not be written). Not part of the public API."""
        with self._lock:
            self._nonces.pop(_store_key(key), None)

    async def is_used(self, jti: str) -> bool:
        """Check if a nonce was already used (not atomic with mark_used).

        Raises:
            NonceStoreError: the clock was set back, so the store cannot say.
        """
        stored = _store_key(jti)
        with self._lock:
            self._maybe_cleanup_now()
            moment, expires_at = self._clock(), self._nonces.get(stored)
            if expires_at is not None and moment <= expires_at:
                self._stats["replays_blocked"] += 1
                return True
            check_clock(moment, self._dropped)
            return False

    async def mark_used(self, jti: str, expires_at: int) -> None:
        """Mark a nonce as used.

        Raises:
            NonceStoreFullError: the store is full of live entries.
        """
        stored = _store_key(jti)
        until = _expiry(expires_at)
        with self._lock:
            if stored not in self._nonces:
                self._make_room(self._clock())
            self._nonces[stored] = until
            heapq.heappush(self._expiries, (until, stored))
            self._stats["tracked"] += 1

    async def cleanup_expired(self) -> int:
        """Remove the entries that ended more than the keep time ago."""
        with self._lock:
            return self._cleanup_now(self._clock() - KEEP_ENDED_SECONDS)

    async def _cleanup_internal(self) -> int:
        """Internal cleanup without lock."""
        return self._cleanup_now(self._clock() - KEEP_ENDED_SECONDS)

    def _make_room(self, moment: float) -> None:
        """In a full store, drop what ended a while ago, and only then what has
        just ended. Raise when that leaves no room. The caller holds the lock."""
        at = min(moment, self._clock())
        for ended_by in (at - KEEP_ENDED_SECONDS, at):
            if len(self._nonces) >= self._max_size:
                self._cleanup_now(ended_by)
        if len(self._nonces) >= self._max_size:
            self._stats["refused_full"] += 1
            raise NonceStoreFullError("replay store is full of live entries")

    def _cleanup_now(self, now: Optional[float] = None) -> int:
        """Remove expired nonces, soonest first. The caller holds the lock."""
        moment = self._clock() if now is None else now
        removed = 0
        heap = self._expiries
        while heap and heap[0][0] < moment:
            until, key = heapq.heappop(heap)
            # Skip a heap entry left behind when the key was re-recorded.
            if self._nonces.get(key) == until:
                del self._nonces[key]
                self._dropped = max(self._dropped, until)
                removed += 1
        if len(heap) > 2 * len(self._nonces) + 1024:
            self._expiries = [(exp, key) for key, exp in self._nonces.items()]
            heapq.heapify(self._expiries)
        self._stats["evicted"] += removed
        return removed

    async def _maybe_cleanup(self) -> None:
        """Run cleanup if interval has passed."""
        self._maybe_cleanup_now()

    def _maybe_cleanup_now(self, moment: Optional[float] = None) -> None:
        """Run cleanup if the interval has passed. The caller holds the lock.

        Expiry is judged at ``moment`` (the caller's clock when it gave one)
        or at the store's own clock, whichever is earlier, so an entry is never
        dropped while either still counts it live.
        """
        now = self._clock()
        if not 0 <= now - self._last_cleanup < self._cleanup_interval:
            at = now if moment is None else min(moment, now)
            self._cleanup_now(at - KEEP_ENDED_SECONDS)
            self._last_cleanup = now

    @property
    def stats(self) -> dict:
        """Return tracking statistics."""
        return {**self._stats, "active": len(self._nonces), "max_size": self._max_size}


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


class RedisNonceTracker(NonceTrackerInterface):
    """
    Redis-backed replay store for distributed deployments.

    ``check_and_mark`` is one ``SET key 1 NX EX ttl``: Redis records the key
    only if it is absent, so two verifier instances can never both accept the
    same credential. Any Redis error raises :class:`NonceStoreError` (fail
    closed). Keys are ``key_prefix`` plus the SHA-256 of the replay key.

    Keep the Redis server's clock and every verifier's clock within
    ``grace_period`` seconds of each other (NTP).

    Works with an async client (``redis.asyncio.Redis``) or a sync one.

    Example:
        >>> import redis.asyncio as redis
        >>> tracker = RedisNonceTracker(redis.Redis(host="localhost", port=6379))
        >>> key = replay_key(issuer_did, proof["proofValue"])
        >>> keep = replay_expiry(valid_until, 30)  # validUntil + 120 s, any skew
        >>> if not await tracker.check_and_mark(key, keep):
        ...     raise ValueError("credential already used")
    """

    def __init__(self, redis_client, key_prefix: str = "vouch:nonce:", grace_period: int = 60):
        """
        Initialize Redis replay store.

        Args:
            redis_client: A Redis client (redis.asyncio.Redis or redis.Redis).
            key_prefix: Prefix for keys.
            grace_period: Extra seconds to keep a key after ``expires_at``.
        """
        self._redis = redis_client
        self._prefix = key_prefix
        self._grace_period = grace_period

    def _key(self, jti: str) -> str:
        """Generate the prefixed, fixed-size key."""
        return f"{self._prefix}{_store_key(jti)}"

    def _ttl(self, expires_at: Union[int, float], now: Optional[float]) -> Optional[int]:
        """Seconds to keep a key, or None when it is already past its window."""
        moment = time.time() if now is None else _expiry(now)
        until = _expiry(expires_at)
        if until < moment:
            return None
        # At the boundary itself the key must still be kept: at least 1 second.
        return max(int(math.ceil(until - moment)) + max(int(self._grace_period), 0), 1)

    def check_and_mark_sync(
        self, key: str, expires_at: Union[int, float], now: Optional[float] = None
    ) -> bool:
        """Synchronous :meth:`check_and_mark`, for a sync Redis client.

        Raises:
            NonceStoreError: on any Redis error, or when the client is async.
        """
        name = self._key(key)
        ttl = self._ttl(expires_at, now)
        if ttl is None:
            return True  # already past its window: nothing to remember
        try:
            created = self._redis.set(name, "1", nx=True, ex=ttl)
        except Exception as exc:  # noqa: BLE001 - any store failure fails closed
            raise NonceStoreError("replay store unavailable") from exc
        if inspect.isawaitable(created):
            close = getattr(created, "close", None)
            if close is not None:
                close()
            raise NonceStoreError("an async Redis client needs the async check_and_mark")
        return bool(created)

    async def check_and_mark(
        self, key: str, expires_at: Union[int, float], now: Optional[float] = None
    ) -> bool:
        """Atomically record ``key`` with ``SET NX EX``; False when it was already there.

        Raises:
            NonceStoreError: on any Redis error.
        """
        name = self._key(key)
        ttl = self._ttl(expires_at, now)
        if ttl is None:
            return True  # already past its window: nothing to remember
        try:
            created = await _maybe_await(self._redis.set(name, "1", nx=True, ex=ttl))
        except Exception as exc:  # noqa: BLE001 - any store failure fails closed
            raise NonceStoreError("replay store unavailable") from exc
        return bool(created)

    def _release_sync(self, key: str) -> None:
        """Forget ``key``, which this guard marked for a call it then refused
        (its audit entry could not be written). Not part of the public API."""
        gone = self._redis.delete(self._key(key))
        close = getattr(gone, "close", None)
        if inspect.isawaitable(gone) and callable(close):
            close()  # an async client: the key stays until its time ends

    async def is_used(self, jti: str) -> bool:
        """Check if a key exists in Redis (not atomic with mark_used).

        Raises:
            NonceStoreError: on any Redis error.
        """
        try:
            exists = await _maybe_await(self._redis.exists(self._key(jti)))
        except Exception as exc:  # noqa: BLE001 - any store failure fails closed
            raise NonceStoreError("replay store unavailable") from exc
        return bool(exists)

    async def mark_used(self, jti: str, expires_at: int) -> None:
        """Mark a key as used with a TTL matching its expiry.

        Raises:
            NonceStoreError: on any Redis error.
        """
        ttl = self._ttl(expires_at, None)
        if ttl is None:
            return
        try:
            await _maybe_await(self._redis.setex(self._key(jti), ttl, "1"))
        except Exception as exc:  # noqa: BLE001 - any store failure fails closed
            raise NonceStoreError("replay store unavailable") from exc

    async def cleanup_expired(self) -> int:
        """Redis handles expiration automatically via TTL."""
        return 0  # No manual cleanup needed

    async def ping(self) -> bool:
        """Check Redis connectivity."""
        try:
            return bool(await _maybe_await(self._redis.ping()))
        except Exception:
            return False


class NonceTrackerFactory:
    """Factory for creating appropriate nonce tracker."""

    @staticmethod
    def create_memory(max_size: int = DEFAULT_MAX_LIVE_ENTRIES) -> MemoryNonceTracker:
        """Create an in-memory nonce tracker."""
        return MemoryNonceTracker(max_size=max_size)

    @staticmethod
    def create_redis(redis_client, key_prefix: str = "vouch:nonce:") -> RedisNonceTracker:
        """Create a Redis-backed nonce tracker."""
        return RedisNonceTracker(redis_client, key_prefix=key_prefix)


#: The names every Vouch Protocol SDK uses. Each is the same class as the
#: earlier name beside it: one class, two names.
ReplayStore = NonceTrackerInterface
MemoryReplayStore = MemoryNonceTracker
RedisReplayStore = RedisNonceTracker
ReplayStoreError = NonceStoreError
ReplayStoreFullError = NonceStoreFullError


__all__ = [
    "DEFAULT_MAX_LIVE_ENTRIES",
    "ReplayStore",
    "MemoryReplayStore",
    "RedisReplayStore",
    "ReplayStoreError",
    "ReplayStoreFullError",
    "NonceStoreError",
    "NonceStoreFullError",
    "NonceEntry",
    "NonceTrackerInterface",
    "MemoryNonceTracker",
    "RedisNonceTracker",
    "NonceTrackerFactory",
    "replay_key",
    "replay_expiry",
    "check_replay_window",
]
