"""
HTTP fetcher for BitstringStatusListCredential (Specification §11.2).

Provides a reference verifier-side fetcher with an in-memory TTL cache. The
spec's `Implementations SHOULD cache status lists locally and refresh them
on verification failure` requirement is implemented here.

Every fetch goes through :mod:`vouch.net.ssrf`: https only, public addresses only,
the connection pinned to a checked address, one deadline for the whole fetch,
a byte cap, and no redirects (a 3xx answer is an error). The JSON body is
refused when it nests too deeply. A cached list is kept no longer than the
cache TTL and never past the list's own ``validUntil``. Failures are never
cached. Callers get their own copy of the list, so changing it cannot change
the cache.

Production deployments with multiple verifier instances SHOULD substitute a
shared cache (Redis, CDN).
"""

from __future__ import annotations

import copy
import json
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional

from vouch.net import ssrf
from vouch import _forksafe, timefmt

DEFAULT_CACHE_TTL_SECONDS = 300  # 5 minutes
DEFAULT_MAX_CACHE_ENTRIES = 1024
DEFAULT_MAX_CACHE_BYTES = 64 * 1024 * 1024

STATUS_LIST_ACCEPT = "application/vc+ld+json, application/ld+json, application/json"


class StatusListFetchError(Exception):
    """Raised when fetching a status list credential fails."""


@dataclass
class _CacheEntry:
    credential: Dict[str, Any]
    expires_at: float  # time.monotonic()
    size: int  # bytes, as it was sent


# (url, timeout_seconds, max_bytes) -> body of a 200 answer
Transport = Callable[[str, float, int], bytes]


def _ssrf_transport(url: str, timeout: float, max_bytes: int) -> bytes:
    # fetch_bytes bounds the whole fetch by three times `timeout`, so a third
    # of the caller's budget is passed. max_redirects=0: a redirect is an
    # error, never followed.
    return ssrf.fetch_bytes(
        url,
        timeout=timeout / 3.0,
        max_bytes=max_bytes,
        max_redirects=0,
        accept=STATUS_LIST_ACCEPT,
        framed=True,
    )


@dataclass
class StatusListFetcher:
    """
    Synchronous HTTP fetcher for BitstringStatusListCredential URLs.

    Uses an in-memory cache keyed by URL. On a cache hit that has not expired,
    returns a copy of the cached credential. On a miss or expiry, fetches the
    list again.

    Attributes:
      cache_ttl_seconds: How long to consider a cached credential fresh.
        Default 300 (5 minutes). A list is never served past its own
        ``validUntil``, whatever the TTL.
      timeout_seconds: The most seconds one whole fetch may take, from the
        DNS lookup to the last byte. Default 10.
      max_response_bytes: Reject responses larger than this. Default 5 MiB.
      max_cache_entries: The most URLs kept in the cache. Default 1024.
      max_cache_bytes: The most the kept lists may hold together, as they were
        sent. Default 64 MiB.
      transport: ``(url, timeout_seconds, max_bytes) -> body bytes`` of a 200
        answer, raising on anything else. Defaults to
        :func:`vouch.net.ssrf.fetch_bytes` with redirects refused; tests replace
        it.
    """

    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS
    timeout_seconds: float = 10.0
    max_response_bytes: int = 5 * 1024 * 1024
    max_cache_entries: int = DEFAULT_MAX_CACHE_ENTRIES
    transport: Optional[Transport] = None
    max_cache_bytes: int = DEFAULT_MAX_CACHE_BYTES
    _cache: Dict[str, _CacheEntry] = field(default_factory=dict, init=False, repr=False)
    _lock: Any = field(default_factory=threading.Lock, init=False, repr=False)

    def __post_init__(self) -> None:
        _forksafe.track(self)

    def _after_fork(self) -> None:
        self._lock = threading.Lock()

    def get(
        self,
        url: str,
        *,
        force_refresh: bool = False,
        validate: Optional[Callable[[Dict[str, Any]], bool]] = None,
        usable: Optional[Callable[[Dict[str, Any]], bool]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Fetch the BitstringStatusListCredential at `url`.

        Args:
          url: HTTPS URL of the status list credential.
          force_refresh: If True, bypass the cache and fetch unconditionally.
            Verifiers SHOULD set this on verification failure to handle
            the case where the cached list is stale.
          validate: Optional check run on a freshly fetched list before it is
            cached. When it returns False (or raises), the list is returned
            but not cached, so only lists that passed the caller's checks
            (signature, issuer, window) are ever served from the cache.
          usable: Optional check run on a cached list. When it returns False
            (the list is too old for this caller, say), the list is fetched
            again.
          timeout: Optional seconds this fetch may take at most (a verifier's
            remaining fetch budget); the smaller of it and ``timeout_seconds``
            applies. Zero or less refuses without fetching.

        Returns:
          The parsed credential as a dict (the caller's own copy).

        Raises:
          StatusListFetchError: on an unsafe URL, a fetch failure, a non-200
            answer (redirects included), an oversized response, or a body
            that is not a JSON object.
        """
        if not isinstance(url, str) or not url:
            raise StatusListFetchError("url is required")
        if not url.startswith("https://"):
            raise StatusListFetchError("status list URL must be https://")

        if not force_refresh:
            with self._lock:
                entry = self._cache.get(url)
                if entry is not None:
                    if time.monotonic() >= entry.expires_at:
                        del self._cache[url]
                        entry = None
            if entry is not None:
                credential = copy.deepcopy(entry.credential)
                if usable is None or usable(credential):
                    return credential

        # The lock is not held during the fetch.
        body = self._fetch(url, timeout)
        credential = _parse_body(body)
        ttl = self._ttl_for(credential)
        if ttl > 0 and validate is not None:
            try:
                if not validate(copy.deepcopy(credential)):
                    ttl = 0
            except Exception:  # noqa: BLE001 - a list that fails the check is not cached
                ttl = 0
        if ttl > 0 and len(body) <= self.max_cache_bytes:
            with self._lock:
                self._cache.pop(url, None)
                if self._full_locked(len(body)):
                    self._purge_expired_locked()
                while self._cache and self._full_locked(len(body)):
                    # Make room by dropping the entry closest to expiry.
                    del self._cache[min(self._cache, key=lambda k: self._cache[k].expires_at)]
                self._cache[url] = _CacheEntry(
                    credential=copy.deepcopy(credential),
                    expires_at=time.monotonic() + ttl,
                    size=len(body),
                )
        return credential

    def _fetch(self, url: str, timeout: Optional[float] = None) -> bytes:
        send = self.transport or _ssrf_transport
        limit = self.timeout_seconds if timeout is None else min(self.timeout_seconds, timeout)
        if limit <= 0:
            raise StatusListFetchError("no time left to fetch the status list")
        try:
            body = send(url, limit, self.max_response_bytes)
        except Exception as exc:  # noqa: BLE001 - every fetch failure is one error type
            raise StatusListFetchError("status list could not be fetched") from exc
        if not isinstance(body, (bytes, bytearray)):
            raise StatusListFetchError("status list could not be fetched")
        if len(body) > self.max_response_bytes:
            raise StatusListFetchError("status list response is too large")
        return bytes(body)

    def _ttl_for(self, credential: Dict[str, Any]) -> float:
        ttl = float(self.cache_ttl_seconds)
        if "validUntil" in credential:
            valid_until = credential["validUntil"]
            try:
                until = timefmt.parse_protocol_time(valid_until)
            except timefmt.ProtocolTimeError:
                return 0.0  # unreadable: the verifier refuses it; never cache it
            ttl = min(ttl, (until - datetime.now(timezone.utc)).total_seconds())
        return ttl

    def _full_locked(self, more: int) -> bool:
        held = sum(entry.size for entry in self._cache.values())
        return len(self._cache) >= self.max_cache_entries or held + more > self.max_cache_bytes

    def _purge_expired_locked(self) -> None:
        now = time.monotonic()
        for key in [k for k, v in self._cache.items() if v.expires_at <= now]:
            del self._cache[key]

    def invalidate(self, url: Optional[str] = None) -> None:
        """
        Drop a cached entry for `url`, or the entire cache if `url` is None.
        """
        with self._lock:
            if url is None:
                self._cache.clear()
            else:
                self._cache.pop(url, None)

    def close(self) -> None:
        """Drop the cache. No connection is kept open between fetches."""
        self.invalidate()


def _parse_body(body: bytes) -> Dict[str, Any]:
    from vouch.keys import _json_too_deep

    # Checked on the raw text first, so a deeply nested document is refused
    # before the parser, or anything that walks the result, can recurse on it.
    if _json_too_deep(body, ssrf.MAX_JSON_DEPTH):
        raise StatusListFetchError("status list JSON is nested too deeply")
    if ssrf._too_many_values(body):
        raise StatusListFetchError("status list holds too many values")
    try:
        credential = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise StatusListFetchError("status list is not valid JSON") from exc
    if not isinstance(credential, dict):
        raise StatusListFetchError("status list is not a JSON object")
    return credential


_default_lock = threading.Lock()
_default_instance: Optional[StatusListFetcher] = None


@_forksafe.on_fork
def _after_fork() -> None:
    global _default_lock
    _default_lock = threading.Lock()


def default_fetcher() -> StatusListFetcher:
    """The process-wide fetcher used when a caller does not supply one."""
    global _default_instance
    with _default_lock:
        if _default_instance is None:
            _default_instance = StatusListFetcher()
        return _default_instance


__all__ = [
    "DEFAULT_CACHE_TTL_SECONDS",
    "DEFAULT_MAX_CACHE_BYTES",
    "DEFAULT_MAX_CACHE_ENTRIES",
    "StatusListFetchError",
    "StatusListFetcher",
    "default_fetcher",
]
