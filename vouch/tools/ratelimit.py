"""
Vouch Protocol Rate Limiting.

Provides rate limiting for verification endpoints to prevent
abuse and ensure fair resource usage.
"""

import asyncio
import logging
import math
import time
import uuid
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass
class RateLimitResult:
    """Result of a rate limit check."""

    allowed: bool
    remaining: int
    reset_at: float
    retry_after: Optional[float] = None
    reason: Optional[str] = None


def _validate_limit(key: Any, max_requests: Any, window_seconds: Any) -> None:
    """Refuse nonsense arguments instead of dividing by zero or allowing everything."""
    if not isinstance(key, str) or not key:
        raise ValueError("rate limit key must be a non-empty string")
    if isinstance(max_requests, bool) or not isinstance(max_requests, int) or max_requests < 1:
        raise ValueError("max_requests must be an integer >= 1")
    if (
        isinstance(window_seconds, bool)
        or not isinstance(window_seconds, (int, float))
        or not math.isfinite(window_seconds)
        or window_seconds <= 0
    ):
        raise ValueError("window_seconds must be a finite number > 0")


class RateLimiterInterface(ABC):
    """Abstract interface for rate limiter implementations."""

    @abstractmethod
    async def check_limit(
        self, key: str, max_requests: int, window_seconds: int
    ) -> RateLimitResult:
        """
        Check if a request is allowed under rate limits, counting it if so.

        Args:
            key: Identifier for rate limiting (e.g., DID, IP).
            max_requests: Maximum requests allowed in window (integer >= 1).
            window_seconds: Time window in seconds (> 0).

        Returns:
            RateLimitResult with allowed status and metadata.

        Raises:
            ValueError: max_requests or window_seconds is not valid.
        """
        pass

    async def peek_limit(self, key: str, max_requests: int, window_seconds: int) -> RateLimitResult:
        """Like check_limit but counts nothing. Needed by CompositeRateLimiter."""
        raise NotImplementedError("this limiter cannot peek")

    @abstractmethod
    async def reset(self, key: str) -> None:
        """Reset rate limit for a key."""
        pass


class MemoryRateLimiter(RateLimiterInterface):
    """
    In-memory sliding-window rate limiter: at most ``max_requests`` allowed
    requests in any ``window_seconds`` span.

    Suitable for single-instance deployments. For multi-instance
    deployments, use RedisRateLimiter. (An earlier version was a token bucket,
    which lets up to about twice max_requests through across a window edge.)

    Example:
        >>> limiter = MemoryRateLimiter()
        >>> result = await limiter.check_limit(
        ...     key="did:web:agent.com",
        ...     max_requests=100,
        ...     window_seconds=60
        ... )
        >>> if not result.allowed:
        ...     raise HTTPException(429, f"Retry after {result.retry_after}s")
    """

    def __init__(self, cleanup_interval: int = 300):
        """
        Initialize the rate limiter.

        Args:
            cleanup_interval: Seconds between cleanup runs.
        """
        # key -> (timestamps of allowed requests, window)
        self._buckets: Dict[str, Tuple[Deque[float], float]] = {}
        self._lock_obj: Optional[asyncio.Lock] = None
        self._cleanup_interval = cleanup_interval
        self._last_cleanup = time.time()

    @property
    def _lock(self) -> asyncio.Lock:
        # Made on first use, inside a running loop (Python 3.9 needs a
        # loop when an asyncio.Lock is made).
        if self._lock_obj is None:
            self._lock_obj = asyncio.Lock()
        return self._lock_obj

    def _decide(
        self, key: str, max_requests: int, window_seconds: float, consume: bool
    ) -> RateLimitResult:
        now = time.time()
        stamps, _ = self._buckets.get(key, (deque(), window_seconds))
        while stamps and stamps[0] <= now - window_seconds:
            stamps.popleft()
        if len(stamps) < max_requests:
            if consume:
                stamps.append(now)
                self._buckets[key] = (stamps, window_seconds)
                remaining = max_requests - len(stamps)
            else:
                remaining = max_requests - len(stamps) - 1
            return RateLimitResult(allowed=True, remaining=remaining, reset_at=now + window_seconds)
        retry_after = max(0.0, stamps[0] + window_seconds - now)
        return RateLimitResult(
            allowed=False, remaining=0, reset_at=now + retry_after, retry_after=retry_after
        )

    async def check_limit(
        self, key: str, max_requests: int, window_seconds: int
    ) -> RateLimitResult:
        """Check the sliding window; an allowed request is counted."""
        _validate_limit(key, max_requests, window_seconds)
        async with self._lock:
            await self._maybe_cleanup()
            return self._decide(key, max_requests, window_seconds, True)

    async def peek_limit(self, key: str, max_requests: int, window_seconds: int) -> RateLimitResult:
        """Check the sliding window without counting the request."""
        _validate_limit(key, max_requests, window_seconds)
        async with self._lock:
            return self._decide(key, max_requests, window_seconds, False)

    async def reset(self, key: str) -> None:
        """Reset rate limit for a key."""
        async with self._lock:
            if key in self._buckets:
                del self._buckets[key]

    async def _maybe_cleanup(self) -> None:
        """Drop keys whose newest request is older than their window."""
        now = time.time()
        if now - self._last_cleanup >= self._cleanup_interval:
            expired = [
                k
                for k, (stamps, win) in self._buckets.items()
                if not stamps or stamps[-1] <= now - win
            ]
            for key in expired:
                del self._buckets[key]
            self._last_cleanup = now


# One round trip, one atomic step: trim, count, add if room. A unique member per
# request so two requests in the same instant cannot collapse into one entry.
_REDIS_SCRIPT = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local max = tonumber(ARGV[3])
local member = ARGV[4]
local consume = ARGV[5] == '1'
redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
local count = redis.call('ZCARD', key)
if count < max then
  if consume then
    redis.call('ZADD', key, now, member)
    redis.call('PEXPIRE', key, math.ceil(window * 1000) + 1000)
    count = count + 1
  end
  return {1, max - count, '0'}
end
local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
return {0, 0, oldest[2]}
"""


class RedisRateLimiter(RateLimiterInterface):
    """
    Redis-backed sliding window rate limiter.

    Provides consistent rate limiting across all instances using a Redis sorted
    set. Trim, count and add run in one Lua script, so concurrent requests
    cannot all pass the same remaining headroom. Timestamps come from the
    calling host's clock; keep instance clocks in sync.

    If Redis is unreachable the limiter DENIES by default (``fail_open=False``),
    because a limiter that opens on error is an attacker's off switch. Pass
    ``fail_open=True`` only where availability matters more than the limit.

    Example:
        >>> import redis.asyncio as redis
        >>> client = redis.Redis(host='localhost', port=6379)
        >>> limiter = RedisRateLimiter(client)
        >>> result = await limiter.check_limit(
        ...     key="did:web:agent.com",
        ...     max_requests=1000,
        ...     window_seconds=60
        ... )
    """

    def __init__(
        self, redis_client, key_prefix: str = "vouch:ratelimit:", *, fail_open: bool = False
    ):
        """
        Initialize Redis rate limiter.

        Args:
            redis_client: An async Redis client (must support ``eval``).
            key_prefix: Prefix for rate limit keys.
            fail_open: Allow requests when Redis errors. Default False (deny).
        """
        self._redis = redis_client
        self._prefix = key_prefix
        self._fail_open = fail_open

    def _key(self, key: str) -> str:
        """Generate prefixed key."""
        return f"{self._prefix}{key}"

    async def _run(
        self, key: str, max_requests: int, window_seconds: float, consume: bool
    ) -> RateLimitResult:
        _validate_limit(key, max_requests, window_seconds)
        now = time.time()
        try:
            res = await self._redis.eval(
                _REDIS_SCRIPT,
                1,
                self._key(key),
                repr(now),
                repr(float(window_seconds)),
                str(max_requests),
                f"{now!r}:{uuid.uuid4().hex}",
                "1" if consume else "0",
            )
            allowed = int(res[0]) == 1
            if allowed:
                return RateLimitResult(
                    allowed=True,
                    remaining=max(0, int(res[1])),
                    reset_at=now + window_seconds,
                )
            oldest = res[2]
            if isinstance(oldest, bytes):
                oldest = oldest.decode()
            retry_after = max(0.0, float(oldest) + window_seconds - now)
            return RateLimitResult(
                allowed=False, remaining=0, reset_at=now + retry_after, retry_after=retry_after
            )
        except Exception as e:
            logger.error("Redis rate limit error (fail_open=%s): %s", self._fail_open, e)
            if self._fail_open:
                return RateLimitResult(
                    allowed=True,
                    remaining=max_requests,
                    reset_at=time.time() + window_seconds,
                    reason="redis_error_fail_open",
                )
            return RateLimitResult(
                allowed=False,
                remaining=0,
                reset_at=time.time() + window_seconds,
                retry_after=float(window_seconds),
                reason="redis_error_fail_closed",
            )

    async def check_limit(
        self, key: str, max_requests: int, window_seconds: int
    ) -> RateLimitResult:
        """Check rate limit using the sliding window; an allowed request is counted."""
        return await self._run(key, max_requests, window_seconds, True)

    async def peek_limit(self, key: str, max_requests: int, window_seconds: int) -> RateLimitResult:
        """Check the sliding window without counting the request."""
        return await self._run(key, max_requests, window_seconds, False)

    async def reset(self, key: str) -> None:
        """Reset rate limit for a key. A Redis error propagates."""
        await self._redis.delete(self._key(key))


class CompositeRateLimiter:
    """
    Composite rate limiter combining multiple limits.

    Useful for applying different limits per DID and per IP. Every configured
    limit must be given a key: a missing or empty key is a denial, not a skip.
    All limits are checked first without counting; requests are counted only
    when every limit has room, so a denial by a later limit does not use up
    earlier ones. (Under heavy concurrency an earlier limit may rarely be
    charged for a request a racing peer then denied; that errs on the strict
    side.) The base limiter must support ``peek_limit``.

    Example:
        >>> limiter = CompositeRateLimiter(base_limiter)
        >>> limiter.add_limit("per_did", max_requests=1000, window_seconds=60)
        >>> limiter.add_limit("per_ip", max_requests=10000, window_seconds=60)
        >>>
        >>> result = await limiter.check_all({
        ...     "per_did": "did:web:agent.com",
        ...     "per_ip": "192.168.1.1"
        ... })
    """

    def __init__(self, base_limiter: RateLimiterInterface):
        """
        Initialize composite rate limiter.

        Args:
            base_limiter: The underlying rate limiter to use.
        """
        if type(base_limiter).peek_limit is RateLimiterInterface.peek_limit:
            raise TypeError("the base limiter must implement peek_limit")
        self._limiter = base_limiter
        self._limits: Dict[str, Tuple[int, int]] = {}  # name -> (max, window)

    def add_limit(self, name: str, max_requests: int, window_seconds: int) -> None:
        """Add a named rate limit. Raises ValueError on invalid arguments."""
        _validate_limit(name, max_requests, window_seconds)
        self._limits[name] = (max_requests, window_seconds)

    async def check_all(self, keys: Dict[str, str]) -> RateLimitResult:
        """
        Check all configured limits.

        Args:
            keys: Dict mapping limit name to the key to check.

        Returns:
            RateLimitResult - denied if ANY limit is exceeded or a configured
            limit has no key.
        """
        now = time.time()
        for name in self._limits:
            key = keys.get(name)
            if not isinstance(key, str) or not key:
                return RateLimitResult(
                    allowed=False,
                    remaining=0,
                    reset_at=now,
                    reason=f"missing_key:{name}",
                )

        for name, (max_req, window) in self._limits.items():
            result = await self._limiter.peek_limit(f"{name}:{keys[name]}", max_req, window)
            if not result.allowed:
                return result

        for name, (max_req, window) in self._limits.items():
            result = await self._limiter.check_limit(f"{name}:{keys[name]}", max_req, window)
            if not result.allowed:
                return result

        # All limits passed
        return RateLimitResult(
            allowed=True,
            remaining=-1,  # Unknown in composite
            reset_at=time.time() + 60,
        )
