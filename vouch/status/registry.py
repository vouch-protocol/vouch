"""
Vouch Protocol Key Revocation Registry.

Provides key revocation tracking to prevent use of compromised keys.
Supports memory, Redis, and HTTP (remote registry) backends.
"""

import asyncio
import concurrent.futures
import contextvars
import functools
import inspect
import json
import logging
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from vouch import _forksafe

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


# -- asking without an event loop ------------------------------------------------

#: Seconds left to answer a question in.
TimeLeft = Callable[[], float]


def _in_daemon_thread(run: Callable[[], None], name: str) -> None:
    """Start ``run`` on a thread of its own, with the caller's context
    variables. A daemon thread, so one that hangs never holds up the exit."""
    context = contextvars.copy_context()
    threading.Thread(target=context.run, args=(run,), name=name, daemon=True).start()


async def _await_shared(shared: "concurrent.futures.Future[Any]") -> Any:
    """The answer another thread puts in ``shared``, from any event loop.
    Giving up on the wait leaves ``shared`` and its thread alone."""
    loop = asyncio.get_running_loop()
    done: "asyncio.Future[Any]" = loop.create_future()

    def settle() -> None:
        if done.done():
            return
        error = shared.exception()
        if isinstance(error, StopIteration):  # no asyncio future can hold one
            done.set_exception(RevocationUnavailable("StopIteration"))
        elif error is not None:
            done.set_exception(error)
        else:
            done.set_result(shared.result())

    def notify(_shared: Any) -> None:
        try:
            loop.call_soon_threadsafe(settle)
        except RuntimeError:  # the loop is closed, so nobody waits any more
            pass

    shared.add_done_callback(notify)
    return await done


async def _off_loop(call: Callable[..., Any], *args: Any) -> Any:
    """Run a blocking ``call`` on a thread of its own and await its answer."""
    shared: "concurrent.futures.Future[Any]" = concurrent.futures.Future()

    def run() -> None:
        try:
            answer = call(*args)
        except BaseException as e:  # noqa: BLE001 - handed to the caller
            shared.set_exception(e)
        else:
            shared.set_result(answer)

    _in_daemon_thread(run, "vouch-revocation-call")
    return await _await_shared(shared)


#: Questions one store may leave unanswered past their deadline, with their
#: threads still running, before a guard refuses without asking it again.
MAX_LEFT_BEHIND = 8

_left_behind: Dict[int, int] = {}
_left_behind_lock = threading.Lock()


@_forksafe.on_fork
def _forget_left_behind() -> None:
    global _left_behind, _left_behind_lock
    _left_behind, _left_behind_lock = {}, threading.Lock()


class _Question:
    """One question to a store that answers with an awaitable, run on a
    short-lived thread with an event loop of its own."""

    def __init__(self, store: Any, awaitable: Awaitable[Any]) -> None:
        # Held until the thread ends, so id(store) names this store and no other.
        self._store = store
        self._awaitable = awaitable
        self._shared: "concurrent.futures.Future[Any]" = concurrent.futures.Future()
        self._cancel: Optional[Callable[[], None]] = None
        self._late = False
        self._ended = False
        self._counts = _left_behind

    def answer(self, seconds: float) -> Any:
        with _left_behind_lock:
            refused = _left_behind.get(id(self._store), 0) >= MAX_LEFT_BEHIND
        if refused:
            close = getattr(self._awaitable, "close", None)
            if callable(close):
                close()
            raise RevocationUnavailable("the revocation store still owes earlier answers")
        _in_daemon_thread(self._run, "vouch-revocation-question")
        try:
            return self._shared.result(max(0.0, seconds))
        except concurrent.futures.TimeoutError:
            if self._shared.done():  # the store itself raised a timeout
                raise
            self._give_up()
            raise RevocationUnavailable("the revocation store did not answer in time") from None

    def _give_up(self) -> None:
        key = id(self._store)
        with _left_behind_lock:
            self._late = True
            if not self._ended:
                count = self._counts.get(key, 0) + 1
                self._counts[key] = count
                if count == MAX_LEFT_BEHIND:
                    logger.warning(
                        "A revocation store left %d questions unanswered past their deadline; "
                        "calls are refused until some of them end",
                        count,
                    )
            cancel = self._cancel
        if cancel is not None:
            cancel()

    def _result(self) -> Any:
        return asyncio.run(self._ask())

    def _run(self) -> None:
        try:
            answer = self._result()
        except BaseException as e:  # noqa: BLE001 - handed to the asker, who refuses
            self._shared.set_exception(
                e if isinstance(e, Exception) else RevocationUnavailable(type(e).__name__)
            )
        else:
            self._shared.set_result(answer)
        finally:
            key = id(self._store)
            with _left_behind_lock:
                self._ended = True
                if self._late:
                    left = self._counts.get(key, 1) - 1
                    if left > 0:
                        self._counts[key] = left
                    else:
                        self._counts.pop(key, None)

    async def _ask(self) -> Any:
        loop = asyncio.get_running_loop()
        task = asyncio.current_task()

        def cancel() -> None:
            try:
                loop.call_soon_threadsafe(task.cancel)  # type: ignore[union-attr]
            except RuntimeError:  # it ended by itself
                pass

        with _left_behind_lock:
            self._cancel = cancel
            late = self._late
        if late:
            cancel()
        return await self._awaitable


class _BlockingQuestion(_Question):
    """One question to a blocking client. The client may try several times,
    each with its own time limit, so the asker's deadline is kept here."""

    def __init__(self, store: Any, call: Callable[[], Any]) -> None:
        super().__init__(store, call)  # type: ignore[arg-type]
        self._blocking = call

    def _result(self) -> Any:
        return self._blocking()


def ask_is_revoked(target: Any, did: str, left: TimeLeft) -> Any:
    """What ``target.is_revoked(did)`` answers, without needing an event loop
    and with or without one running in this thread.

    ``target`` is a store or a registry, ours or anyone's, with ``is_revoked``
    sync or async. Our own classes are read directly. A subclass, a proxy or a
    patched object is asked through its own ``is_revoked``, so what its author
    wrote always runs. The caller treats anything but True or False, and every
    exception, as "unknown".
    """
    method = target.is_revoked
    owner = getattr(method, "__self__", None)
    original, direct = _DIRECT.get(type(owner), (None, None))
    if direct is not None and getattr(method, "__func__", None) is original:
        return direct(owner, did, left)
    answer = method(did)
    if inspect.isawaitable(answer):
        return _Question(target, answer).answer(left())
    return answer


def _yes_or_no(answer: Any) -> bool:
    if answer is True or answer is False:
        return answer
    raise RevocationUnavailable("a revocation store answered neither True nor False")


async def _ask_from_loop(store: Any, did: str) -> bool:
    """:func:`ask_is_revoked` for a caller on an event loop, which a store
    with a plain ``is_revoked`` must not hold up."""
    method = store.is_revoked
    if inspect.iscoroutinefunction(method):
        return _yes_or_no(await method(did))
    answer = await _off_loop(method, did)
    if inspect.isawaitable(answer):
        answer = await answer
    return _yes_or_no(answer)


class RevocationStoreInterface(ABC):
    """Abstract interface for revocation storage backends.

    ``is_revoked`` raises :class:`RevocationUnavailable` when it cannot answer;
    it never answers "not revoked" because a store failed. It answers True or
    False; a guard refuses the call on anything else.

    A guard asks in the middle of a check and waits for the answer. Write
    ``is_revoked`` as a plain ``def`` when the store has a blocking client (give
    that client its own time limit: the guard cannot interrupt it). Written as
    ``async def``, each question runs in an event loop of its own that ends
    with the answer, so open the connection inside the call and do not keep it
    between calls. At the guard's ``network.fetchBudget`` the question is
    cancelled and the call refused.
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
        _forksafe.track(self)

    def _after_fork(self) -> None:
        self._lock = threading.Lock()

    def _answer(self, did: str, left: "TimeLeft") -> bool:
        with self._lock:
            record = self._revocations.get(did)
        return record is not None and record.in_effect()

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

    Use a blocking client with a time limit (``redis.Redis``). A guard waits
    for the answer in the middle of a check, and this client works from every
    thread. The store's async methods run it on a thread, so they never hold
    up an event loop. An async client (``redis.asyncio``) works for the async
    methods alone; a guard refuses to start with one.

    Example:
        >>> import redis
        >>> client = redis.Redis.from_url("redis://localhost:6379", socket_timeout=2)
        >>> store = RedisRevocationStore(client)
    """

    def __init__(self, redis_client, key_prefix: str = "vouch:revoked:"):
        self._redis = redis_client
        self._prefix = key_prefix
        self._list_key = f"{key_prefix}:list"

    async def _call(self, command: str, *args: Any) -> Any:
        """One Redis command, from an event loop, with either kind of client."""
        run = getattr(self._redis, command)
        if _is_async_redis(self._redis):
            return await run(*args)
        answer = await _off_loop(run, *args)
        return await answer if inspect.isawaitable(answer) else answer

    def _key(self, did: str) -> str:
        """Generate prefixed key."""
        return f"{self._prefix}{did}"

    async def add_revocation(self, record: RevocationRecord) -> None:
        """Add revocation to Redis."""
        try:
            await self._call("set", self._key(record.did), json.dumps(record.to_dict()))
            await self._call("sadd", self._list_key, record.did)
            logger.info(f"Revoked DID: {record.did}")
        except Exception as e:
            logger.error(f"Redis revocation error: {type(e).__name__}")
            raise

    async def _read(self, did: str) -> Optional[RevocationRecord]:
        try:
            data = await self._call("get", self._key(did))
        except Exception as e:  # noqa: BLE001 - any store failure fails closed
            raise RevocationUnavailable("revocation store unavailable") from e
        return self._record(data)

    @staticmethod
    def _record(data: Any) -> Optional[RevocationRecord]:
        if data is None:
            return None
        try:
            if isinstance(data, (bytes, bytearray)):
                data = bytes(data).decode("utf-8")
            return RevocationRecord.from_dict(json.loads(data))
        except (ValueError, TypeError, RecursionError) as e:
            raise RevocationUnavailable("revocation store holds a malformed record") from e

    def _answer(self, did: str, left: TimeLeft) -> bool:
        def read() -> Any:
            return self._redis.get(self._key(did))

        try:
            data = _BlockingQuestion(self, read).answer(left())
        except RevocationUnavailable:
            raise
        except Exception as e:  # noqa: BLE001 - any store failure fails closed
            raise RevocationUnavailable("revocation store unavailable") from e
        if inspect.isawaitable(data):
            close = getattr(data, "close", None)
            if callable(close):
                close()
            logger.warning("%s", _USE_A_BLOCKING_CLIENT)
            raise RevocationUnavailable("the revocation store has an async Redis client")
        record = self._record(data)
        return record is not None and record.in_effect()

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
            dids = await self._call("smembers", self._list_key)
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
            deleted = await self._call("delete", self._key(did))
            await self._call("srem", self._list_key, did)
        except Exception as e:  # noqa: BLE001 - a failed reinstatement is not a success
            raise RevocationUnavailable("revocation store unavailable") from e
        return deleted > 0


_USE_A_BLOCKING_CLIENT = (
    "a guard needs a blocking Redis client with a time limit: "
    "RedisRevocationStore(redis.Redis.from_url(url, socket_timeout=2))"
)


def _is_async_redis(client: Any) -> bool:
    try:
        import redis.asyncio as aio
    except ImportError:
        aio = None  # type: ignore[assignment]
    if aio is not None:
        kinds = tuple(
            kind
            for kind in (getattr(aio, "Redis", None), getattr(aio, "RedisCluster", None))
            if kind
        )
        if isinstance(client, kinds):
            return True
    return inspect.iscoroutinefunction(getattr(client, "get", None))


def _default_time_limit(connection_class: Any) -> Any:
    """The socket_timeout a redis connection has when none is given: None up to
    redis 7, 5 seconds from redis 8."""
    for kind in getattr(connection_class, "__mro__", ()):
        init = vars(kind).get("__init__")
        try:
            named = inspect.signature(init).parameters.get("socket_timeout") if init else None
        except (TypeError, ValueError):
            return None
        if named is not None:
            return None if named.default is inspect.Parameter.empty else named.default
    return None


def _redis_problem(client: Any) -> Optional[str]:
    """Why a guard cannot wait for this Redis client, or None."""
    if _is_async_redis(client):
        return _USE_A_BLOCKING_CLIENT
    settings = pool = None
    for holder in ("connection_pool", "nodes_manager"):  # a cluster has the second
        pool = getattr(client, holder, None)
        found = getattr(pool, "connection_kwargs", None)
        if isinstance(found, dict):
            settings = found
            break
    if settings is None:
        logger.warning(
            "The time limit of the revocation store's Redis client cannot be read; "
            "make sure it has a socket_timeout"
        )
        return None
    if "socket_timeout" in settings:
        limit = settings["socket_timeout"]
    else:
        limit = _default_time_limit(getattr(pool, "connection_class", None))
    if isinstance(limit, (int, float)) and not isinstance(limit, bool) and limit > 0:
        return None
    return _USE_A_BLOCKING_CLIENT


def guard_problem(registry: Any) -> Optional[str]:
    """Why a guard cannot ask this registry, or None. Raises nothing."""
    stores = [registry]
    if isinstance(registry, RevocationRegistry):
        stores = [getattr(registry, "_local", None)]
    for store in stores:
        if isinstance(store, RedisRevocationStore):
            return _redis_problem(getattr(store, "_redis", None))
    return None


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
    """The records in a did-revocations.json body. Malformed is an error, and so
    is a member named twice: readers differ on which one counts. NaN and
    Infinity are not JSON, so a list that holds one is malformed too."""
    from vouch.keys import _JSONProblem, _load_json_text

    try:
        data = _load_json_text(body.decode("utf-8"), unique_members=True)
    except _JSONProblem as e:
        raise ValueError(f"revocation list cannot be read: {e}") from None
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
        _forksafe.track(self)

    def _after_fork(self) -> None:
        self._lock = threading.Lock()
        self._inflight = {}  # the threads that fetch are the parent's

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

    def _fetch_revocations(self, authority: str) -> List[RevocationRecord]:
        """Fetch and parse the revocation list of one domain.

        Raises:
            RevocationUnavailable: the fetch failed or the list is malformed.
        """
        url = f"https://{authority}/.well-known/did-revocations.json"
        try:
            body = self._transport(url, self._timeout, self._max_bytes)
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

    def _claim(self, authority: str) -> Tuple[Optional[List[RevocationRecord]], Any, bool]:
        """(the cached list, the fetch in progress, whether the caller must do
        that fetch)."""
        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(authority)
            if cached is not None and now - cached[1] < self._cache_ttl:
                return cached[0], None, False
            shared = self._inflight.get(authority)
            if shared is not None:
                return None, shared, False
            shared = concurrent.futures.Future()
            self._inflight[authority] = shared
            return None, shared, True

    def _fetch_into(
        self, authority: str, shared: "concurrent.futures.Future[List[RevocationRecord]]"
    ) -> None:
        """Fetch one domain's list, cache it, and answer everyone who waits
        on ``shared``. A failed fetch is not cached."""
        try:
            records = self._fetch_revocations(authority)
        except BaseException as e:  # noqa: BLE001 - handed to everyone who waits
            with self._lock:
                self._inflight.pop(authority, None)
            known = isinstance(e, RevocationUnavailable)
            shared.set_exception(
                e if known else RevocationUnavailable("revocation list could not be fetched")
            )
            if not isinstance(e, Exception):  # Ctrl-C in the thread that asks
                raise
            return
        with self._lock:
            if authority not in self._cache and len(self._cache) >= _MAX_CACHED_DOMAINS:
                oldest = min(self._cache, key=lambda k: self._cache[k][1])
                del self._cache[oldest]
            self._cache[authority] = (records, time.monotonic())
            self._inflight.pop(authority, None)
        shared.set_result(records)

    async def _records(self, authority: str) -> List[RevocationRecord]:
        """From an event loop: the fetch has a thread of its own, so it goes
        on for the others when this caller gives up."""
        records, shared, mine = self._claim(authority)
        if records is not None:
            return records
        if mine:
            fetch = functools.partial(self._fetch_into, authority, shared)
            try:
                _in_daemon_thread(fetch, "vouch-revocation-fetch")
            except BaseException as e:  # no thread to be had: the next caller tries again
                with self._lock:
                    self._inflight.pop(authority, None)
                shared.set_exception(RevocationUnavailable("revocation list could not be fetched"))
                if not isinstance(e, Exception):
                    raise
        return await _await_shared(shared)

    def _answer(self, did: str, left: TimeLeft) -> bool:
        authority = self._authority(did)
        if authority is None:
            return False
        records, shared, mine = self._claim(authority)
        if records is None:
            if mine:
                self._fetch_into(authority, shared)
            try:
                records = shared.result(max(0.0, left()))
            except concurrent.futures.TimeoutError:
                raise RevocationUnavailable("revocation list did not arrive in time") from None
        return any(r.did == did and r.in_effect() for r in records)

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
      ```python
      import asyncio
      from vouch import RevocationRegistry

      async def main():
          registry = RevocationRegistry(check_remote=False)
          await registry.revoke(did="did:web:lost-laptop.example.com", reason="device lost")
          print(await registry.is_revoked("did:web:lost-laptop.example.com"))  # True

      asyncio.run(main())
      ```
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
        if await _ask_from_loop(self._local, did):
            return True

        # Check remote if enabled
        if self._remote is not None:
            return await _ask_from_loop(self._remote, did)

        return False

    def _answer(self, did: str, left: TimeLeft) -> bool:
        for store in (self._local, self._remote):
            if store is not None and _yes_or_no(ask_is_revoked(store, did, left)):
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


# Each of our classes: the is_revoked it was written with, and the same answer
# without an event loop.
_DIRECT: Dict[type, Tuple[Any, Callable[[Any, str, TimeLeft], bool]]] = {
    cls: (cls.__dict__["is_revoked"], cls.__dict__["_answer"])
    for cls in (
        MemoryRevocationStore,
        HTTPRevocationStore,
        RedisRevocationStore,
        RevocationRegistry,
    )
}
