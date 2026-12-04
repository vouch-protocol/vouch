"""
Vouch Protocol Key Revocation Registry.

Provides key revocation tracking to prevent use of compromised keys.
Supports memory, Redis, and HTTP (remote registry) backends.
"""

import asyncio
import concurrent.futures
import json
import logging
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


class RevocationUnavailable(Exception):
    """Revocation status could not be established (a store or fetch failed, or
    the published list is malformed). Callers must treat the DID as refused."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass
class RevocationRecord:
    """
    Represents a key revocation event.

    Attributes:
        did: The revoked DID.
        revoked_at: Unix timestamp of revocation.
        reason: Reason for revocation.
        revoked_by: DID of authority that issued revocation.
        effective_from: Optional timestamp from which tokens should be rejected.
    """

    did: str
    revoked_at: int
    reason: str
    revoked_by: Optional[str] = None
    effective_from: Optional[int] = None

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "RevocationRecord":
        """Create from dictionary.

        Fields this class does not know are ignored, so a publisher that adds a
        field does not break readers. The known fields must have their types.

        Raises:
            ValueError: ``data`` is not an object or a field has the wrong type.
        """
        if not isinstance(data, dict):
            raise ValueError("a revocation record is a JSON object")
        did = data.get("did")
        reason = data.get("reason")
        revoked_at = data.get("revoked_at")
        revoked_by = data.get("revoked_by")
        effective_from = data.get("effective_from")
        if not isinstance(did, str) or not did:
            raise ValueError("revocation record: did must be a non-empty string")
        if not _is_int(revoked_at):
            raise ValueError("revocation record: revoked_at must be an integer")
        if not isinstance(reason, str):
            raise ValueError("revocation record: reason must be a string")
        if revoked_by is not None and not isinstance(revoked_by, str):
            raise ValueError("revocation record: revoked_by must be a string")
        if effective_from is not None and not _is_int(effective_from):
            raise ValueError("revocation record: effective_from must be an integer")
        return cls(
            did=did,
            revoked_at=revoked_at,
            reason=reason,
            revoked_by=revoked_by,
            effective_from=effective_from,
        )

    def in_effect(self, now: Optional[float] = None) -> bool:
        """True once ``effective_from`` (if any) has passed."""
        moment = time.time() if now is None else now
        return self.effective_from is None or moment >= self.effective_from


class RevocationStoreInterface(ABC):
    """Abstract interface for revocation storage backends.

    ``is_revoked`` raises :class:`RevocationUnavailable` when it cannot answer;
    it never answers "not revoked" because a store failed.
    """

    @abstractmethod
    async def add_revocation(self, record: RevocationRecord) -> None:
        """Add a revocation record."""

    @abstractmethod
    async def is_revoked(self, did: str) -> bool:
        """Check if a DID is revoked."""

    @abstractmethod
    async def get_revocation(self, did: str) -> Optional[RevocationRecord]:
        """Get revocation record for a DID."""

    @abstractmethod
    async def list_revocations(self) -> List[RevocationRecord]:
        """List all revocations."""

    @abstractmethod
    async def remove_revocation(self, did: str) -> bool:
        """Remove a revocation (reinstate key)."""


class MemoryRevocationStore(RevocationStoreInterface):
    """
    In-memory revocation store for testing and single-instance deployments.

    Example:
        >>> store = MemoryRevocationStore()
        >>> await store.add_revocation(RevocationRecord(
        ...     did="did:web:compromised-agent.com",
        ...     revoked_at=int(time.time()),
        ...     reason="Key compromised"
        ... ))
        >>> await store.is_revoked("did:web:compromised-agent.com")
        True
    """

    def __init__(self):
        self._revocations: Dict[str, RevocationRecord] = {}
        # A thread lock, not an asyncio one: nothing is awaited while it is
        # held, and it works from any thread and any event loop (an asyncio
        # lock made here fails outside a running loop on Python 3.9).
        self._lock = threading.Lock()

    async def add_revocation(self, record: RevocationRecord) -> None:
        """Add a revocation record."""
        with self._lock:
            self._revocations[record.did] = record
            logger.info(f"Revoked DID: {record.did} - Reason: {record.reason}")

    async def is_revoked(self, did: str) -> bool:
        """Check if DID is revoked."""
        with self._lock:
            record = self._revocations.get(did)
            return record is not None and record.in_effect()

    async def get_revocation(self, did: str) -> Optional[RevocationRecord]:
        """Get revocation record."""
        with self._lock:
            return self._revocations.get(did)

    async def list_revocations(self) -> List[RevocationRecord]:
        """List all revocations."""
        with self._lock:
            return list(self._revocations.values())

    def list_revocations_sync(self) -> List[RevocationRecord]:
        """List all revocations without an event loop."""
        with self._lock:
            return list(self._revocations.values())

    async def remove_revocation(self, did: str) -> bool:
        """Remove revocation (reinstate key)."""
        with self._lock:
            if did in self._revocations:
                del self._revocations[did]
                logger.info(f"Reinstated DID: {did}")
                return True
            return False


class RedisRevocationStore(RevocationStoreInterface):
    """
    Redis-backed revocation store for distributed deployments.

    Every read raises :class:`RevocationUnavailable` when Redis cannot answer
    or holds a record that does not parse: a revoked DID never reads as
    active because Redis was down.

    Example:
        >>> import redis.asyncio as redis
        >>> client = redis.Redis(host='localhost', port=6379)
        >>> store = RedisRevocationStore(client)
    """

    def __init__(self, redis_client, key_prefix: str = "vouch:revoked:"):
        self._redis = redis_client
        self._prefix = key_prefix
        self._list_key = f"{key_prefix}:list"

    def _key(self, did: str) -> str:
        """Generate prefixed key."""
        return f"{self._prefix}{did}"

    async def add_revocation(self, record: RevocationRecord) -> None:
        """Add revocation to Redis."""
        try:
            await self._redis.set(self._key(record.did), json.dumps(record.to_dict()))
            await self._redis.sadd(self._list_key, record.did)
            logger.info(f"Revoked DID: {record.did}")
        except Exception as e:
            logger.error(f"Redis revocation error: {type(e).__name__}")
            raise

    async def _read(self, did: str) -> Optional[RevocationRecord]:
        try:
            data = await self._redis.get(self._key(did))
        except Exception as e:  # noqa: BLE001 - any store failure fails closed
            raise RevocationUnavailable("revocation store unavailable") from e
        if data is None:
            return None
        try:
            if isinstance(data, (bytes, bytearray)):
                data = bytes(data).decode("utf-8")
            return RevocationRecord.from_dict(json.loads(data))
        except (ValueError, UnicodeDecodeError, RecursionError) as e:
            raise RevocationUnavailable("revocation store holds a malformed record") from e

    async def is_revoked(self, did: str) -> bool:
        """Check if DID is revoked.

        Raises:
            RevocationUnavailable: Redis failed or the record is malformed.
        """
        record = await self._read(did)
        return record is not None and record.in_effect()

    async def get_revocation(self, did: str) -> Optional[RevocationRecord]:
        """Get revocation record from Redis.

        Raises:
            RevocationUnavailable: Redis failed or the record is malformed.
        """
        return await self._read(did)

    async def list_revocations(self) -> List[RevocationRecord]:
        """List all revocations.

        Raises:
            RevocationUnavailable: Redis failed or a record is malformed.
        """
        try:
            dids = await self._redis.smembers(self._list_key)
        except Exception as e:  # noqa: BLE001 - any store failure fails closed
            raise RevocationUnavailable("revocation store unavailable") from e
        records = []
        for did in dids:
            did_str = did.decode() if isinstance(did, bytes) else did
            record = await self._read(did_str)
            if record:
                records.append(record)
        return records

    async def remove_revocation(self, did: str) -> bool:
        """Remove revocation from Redis.

        Raises:
            RevocationUnavailable: Redis failed (the DID may still be revoked).
        """
        try:
            deleted = await self._redis.delete(self._key(did))
            await self._redis.srem(self._list_key, did)
        except Exception as e:  # noqa: BLE001 - a failed reinstatement is not a success
            raise RevocationUnavailable("revocation store unavailable") from e
        return deleted > 0


# (url, timeout_seconds, max_bytes) -> the body of a 200 answer, or None for 404.
RegistryTransport = Callable[[str, float, int], Optional[bytes]]

_MAX_REGISTRY_BYTES = 1024 * 1024
_MAX_CACHED_DOMAINS = 1024


def _ssrf_registry_transport(url: str, timeout: float, max_bytes: int) -> Optional[bytes]:
    """GET through vouch.net.ssrf with no redirects; None when the host answers 404."""
    from vouch.net import ssrf

    try:
        return ssrf.fetch_bytes(
            url,
            timeout=timeout / 3.0,  # fetch_bytes bounds the whole fetch by 3 x timeout
            max_bytes=max_bytes,
            max_redirects=0,
            accept="application/json",
        )
    except ssrf.FetchError as e:
        # A 404 is the domain saying it publishes no revocations.
        if str(e).startswith("HTTP 404 from "):
            return None
        raise


def _parse_registry(body: bytes) -> List[RevocationRecord]:
    """The records in a did-revocations.json body. Malformed is an error."""
    from vouch.keys import _json_too_deep

    if _json_too_deep(body, 64):
        raise ValueError("revocation list is nested too deeply")
    data = json.loads(body.decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("revocations"), list):
        raise ValueError("revocation list must be an object with a revocations array")
    return [RevocationRecord.from_dict(item) for item in data["revocations"]]


class HTTPRevocationStore(RevocationStoreInterface):
    """
    HTTP-based revocation store that fetches from remote .well-known endpoints.

    Fetches revocation list from:
    https://{host}[:{port}]/.well-known/did-revocations.json

    The host and port come from the did:web identifier through
    :func:`vouch.did.web.parse_did_web` (``%3A`` before a port is decoded, IP
    literals and other odd hosts are refused), and the fetch goes through
    :mod:`vouch.net.ssrf` (https only, public addresses only, no redirects, a byte
    cap and one deadline). A 404 means the domain publishes no revocations.
    Any other failure, and any malformed list, raises
    :class:`RevocationUnavailable`, and failures are never cached. A list is
    cached per domain for ``cache_ttl`` seconds; no lock is held while it is
    fetched, and checks for the same domain that arrive during a fetch wait for
    that one fetch instead of starting their own.

    Example:
        >>> store = HTTPRevocationStore(cache_ttl=300)
        >>> await store.is_revoked("did:web:example.com:agent1")
    """

    def __init__(
        self,
        cache_ttl: int = 300,
        http_timeout: float = 10.0,
        *,
        transport: Optional[RegistryTransport] = None,
        max_bytes: int = _MAX_REGISTRY_BYTES,
    ):
        """
        Args:
            cache_ttl: Seconds a fetched list is reused.
            http_timeout: The most seconds one whole fetch may take.
            transport: ``(url, timeout, max_bytes) -> body or None (404)``;
                defaults to vouch.net.ssrf. Tests replace it.
            max_bytes: The largest list accepted.
        """
        self._cache: Dict[str, Tuple[List[RevocationRecord], float]] = {}
        self._cache_ttl = cache_ttl
        self._timeout = http_timeout
        self._transport = transport or _ssrf_registry_transport
        self._max_bytes = max_bytes
        # Guards the cache and in-flight dicts only; never held while fetching.
        self._lock = threading.Lock()
        # One fetch per domain at a time: later callers wait for it.
        self._inflight: Dict[str, "concurrent.futures.Future[List[RevocationRecord]]"] = {}

    @staticmethod
    def _authority(did: str) -> Optional[str]:
        """``host[:port]`` for a did:web or did:webvh DID (the domain that
        hosts it), None for any other method.

        Raises:
            RevocationUnavailable: a did:web or did:webvh identifier that is
                not well formed.
        """
        if not isinstance(did, str):
            return None
        if did.startswith("did:webvh:"):
            from vouch.did import webvh as did_webvh

            try:
                parsed = did_webvh.parse_did_webvh(did)
            except did_webvh.DIDWebVHError as e:
                raise RevocationUnavailable("not a well-formed did:webvh identifier") from e
            return parsed.host if parsed.port is None else f"{parsed.host}:{parsed.port}"
        if not did.startswith("did:web:"):
            return None
        from vouch.did import web as did_web

        try:
            host, port, _segments = did_web.parse_did_web(did)
        except ValueError as e:
            raise RevocationUnavailable("not a well-formed did:web identifier") from e
        return host if port is None else f"{host}:{port}"

    def _extract_domain(self, did: str) -> Optional[str]:
        """The ``host[:port]`` a did:web DID names (kept for compatibility)."""
        try:
            return self._authority(did)
        except RevocationUnavailable:
            return None

    async def _fetch_revocations(self, authority: str) -> List[RevocationRecord]:
        """Fetch and parse the revocation list of one domain.

        Raises:
            RevocationUnavailable: the fetch failed or the list is malformed.
        """
        url = f"https://{authority}/.well-known/did-revocations.json"
        loop = asyncio.get_running_loop()
        try:
            body = await loop.run_in_executor(
                None, self._transport, url, self._timeout, self._max_bytes
            )
        except Exception as e:  # noqa: BLE001 - any fetch failure fails closed
            logger.debug("revocation list fetch failed for %s: %s", authority, type(e).__name__)
            raise RevocationUnavailable("revocation list could not be fetched") from e
        if body is None:
            return []
        if not isinstance(body, (bytes, bytearray)) or len(body) > self._max_bytes:
            raise RevocationUnavailable("revocation list could not be fetched")
        try:
            return _parse_registry(bytes(body))
        except (ValueError, UnicodeDecodeError, RecursionError) as e:
            raise RevocationUnavailable("revocation list is malformed") from e

    async def _records(self, authority: str) -> List[RevocationRecord]:
        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(authority)
            if cached is not None and now - cached[1] < self._cache_ttl:
                return cached[0]
            shared = self._inflight.get(authority)
            if shared is None:
                shared = concurrent.futures.Future()
                self._inflight[authority] = shared
                owner = True
            else:
                owner = False
        if not owner:
            # Another check is fetching this domain's list: wait for its answer
            # (a thread-safe future, so this works from any event loop).
            return await asyncio.wrap_future(shared)
        try:
            records = await self._fetch_revocations(authority)  # raises: nothing cached
        except BaseException as exc:
            with self._lock:
                self._inflight.pop(authority, None)
            if isinstance(exc, RevocationUnavailable):
                shared.set_exception(exc)
            else:
                shared.set_exception(RevocationUnavailable("revocation list could not be fetched"))
            raise
        with self._lock:
            if authority not in self._cache and len(self._cache) >= _MAX_CACHED_DOMAINS:
                oldest = min(self._cache, key=lambda k: self._cache[k][1])
                del self._cache[oldest]
            self._cache[authority] = (records, time.monotonic())
            self._inflight.pop(authority, None)
        shared.set_result(records)
        return records

    async def is_revoked(self, did: str) -> bool:
        """Check if a did:web or did:webvh DID is revoked by querying its domain.

        Returns False for a DID of any other method (no domain to ask).

        Raises:
            RevocationUnavailable: the list could not be fetched or is malformed.
        """
        authority = self._authority(did)
        if authority is None:
            return False
        records = await self._records(authority)
        return any(r.did == did and r.in_effect() for r in records)

    async def add_revocation(self, record: RevocationRecord) -> None:
        """HTTP store is read-only."""
        raise NotImplementedError("HTTP revocation store is read-only")

    async def get_revocation(self, did: str) -> Optional[RevocationRecord]:
        """Get the cached revocation record if one exists."""
        authority = self._extract_domain(did)
        if not authority:
            return None
        with self._lock:
            cached = self._cache.get(authority)
        if cached is not None:
            for r in cached[0]:
                if r.did == did:
                    return r
        return None

    async def list_revocations(self) -> List[RevocationRecord]:
        """List cached revocations."""
        with self._lock:
            entries = list(self._cache.values())
        all_records: List[RevocationRecord] = []
        for records, _ in entries:
            all_records.extend(records)
        return all_records

    async def remove_revocation(self, did: str) -> bool:
        """HTTP store is read-only."""
        raise NotImplementedError("HTTP revocation store is read-only")


class RevocationRegistry:
    """
    High-level revocation registry with multiple backend support.

    Combines local store (write) with remote HTTP check (read) for
    comprehensive revocation checking.

    Example:
        >>> registry = RevocationRegistry()
        >>>
        >>> # Revoke a key
        >>> await registry.revoke(
        ...     did="did:web:compromised.com",
        ...     reason="Private key leaked",
        ...     revoked_by="did:web:authority.com"
        ... )
        >>>
        >>> # Check before verification
        >>> if await registry.is_revoked(agent_did):
        ...     raise ValueError("Agent key has been revoked")
    """

    def __init__(
        self,
        local_store: Optional[RevocationStoreInterface] = None,
        check_remote: bool = True,
        remote_cache_ttl: int = 300,
    ):
        """
        Initialize the revocation registry.

        Args:
            local_store: Local store for tracking revocations.
            check_remote: Whether to check remote .well-known endpoints.
            remote_cache_ttl: TTL for remote revocation cache.
        """
        self._local = local_store or MemoryRevocationStore()
        self._remote = HTTPRevocationStore(cache_ttl=remote_cache_ttl) if check_remote else None

    async def revoke(
        self,
        did: str,
        reason: str,
        revoked_by: Optional[str] = None,
        effective_from: Optional[int] = None,
    ) -> RevocationRecord:
        """
        Revoke a DID.

        Args:
            did: The DID to revoke.
            reason: Reason for revocation.
            revoked_by: Authority issuing the revocation.
            effective_from: Optional future timestamp for delayed revocation.

        Returns:
            The created RevocationRecord.
        """
        record = RevocationRecord(
            did=did,
            revoked_at=int(time.time()),
            reason=reason,
            revoked_by=revoked_by,
            effective_from=effective_from,
        )

        await self._local.add_revocation(record)
        return record

    async def is_revoked(self, did: str) -> bool:
        """
        Check if a DID is revoked (local or remote).

        Args:
            did: The DID to check.

        Returns:
            True if revoked, False otherwise.

        Raises:
            RevocationUnavailable: a store or the remote list could not answer.
                Treat the DID as refused.
        """
        # Check local first
        if await self._local.is_revoked(did):
            return True

        # Check remote if enabled
        if self._remote:
            if await self._remote.is_revoked(did):
                return True

        return False

    async def get_revocation(self, did: str) -> Optional[RevocationRecord]:
        """Get revocation details for a DID."""
        record = await self._local.get_revocation(did)
        if record:
            return record

        if self._remote:
            return await self._remote.get_revocation(did)

        return None

    async def reinstate(self, did: str) -> bool:
        """
        Reinstate a revoked DID (remove local revocation).

        Args:
            did: The DID to reinstate.

        Returns:
            True if reinstated, False if not found.
        """
        return await self._local.remove_revocation(did)

    async def list_local_revocations(self) -> List[RevocationRecord]:
        """List all local revocations."""
        return await self._local.list_revocations()

    async def export_for_wellknown_async(self) -> dict:
        """Export revocations for .well-known/did-revocations.json (async form)."""
        records = await self._local.list_revocations()
        return {"revocations": [r.to_dict() for r in records], "updated_at": int(time.time())}

    def export_for_wellknown(self) -> dict:
        """
        Export revocations for .well-known/did-revocations.json

        Works with or without a running event loop: inside one (an async
        server), the export runs on a short-lived worker thread.

        Returns:
            Dictionary suitable for JSON serialization.
        """
        sync_list = getattr(self._local, "list_revocations_sync", None)
        if sync_list is not None:
            records = sync_list()
            return {"revocations": [r.to_dict() for r in records], "updated_at": int(time.time())}
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.export_for_wellknown_async())
        box: Dict[str, Any] = {}

        def run() -> None:
            try:
                box["value"] = asyncio.run(self.export_for_wellknown_async())
            except BaseException as e:  # re-raised in the caller's thread
                box["error"] = e

        worker = threading.Thread(target=run, name="vouch-revocation-export")
        worker.start()
        worker.join()
        if "error" in box:
            raise box["error"]
        return box["value"]
