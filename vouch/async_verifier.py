"""
Vouch Protocol Async Verifier - verification for async services.

Runs the same checks as :class:`vouch.verifier.Verifier`, on a worker thread
so DID document and status list fetches never hold up the event loop, and
adds replay tracking through an async replay store.
"""

import asyncio
import concurrent.futures
import functools
import inspect
import json
import logging
import threading
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Union

from jwcrypto import jwk
import httpx

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vouch.verifier import (
    DEFAULT_FETCH_BUDGET_SECONDS,
    DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
    REASON_REPLAYED,
    Passport,
    CredentialPassport,
    VerificationError,
    Verifier,
    VerifyOutcome,
    replay_identity,
    replay_window_too_long,
)
from vouch.cache import CacheInterface, MemoryCache
from vouch.nonce import NonceStoreError
from vouch import did_web, did_webvh


logger = logging.getLogger(__name__)

__all__ = [
    "AsyncVerifier",
    "CredentialPassport",
    "Passport",
    "VerificationError",
    "VerificationResult",
]


@dataclass
class VerificationResult:
    """Result of a batch verification."""

    token_index: int
    is_valid: bool
    passport: Optional[Passport]
    error: Optional[str] = None


class AsyncVerifier:
    """
    Async Vouch Credential verifier.

    Every check of :class:`~vouch.verifier.Verifier` applies: the proof is
    always checked (with no key given, the issuer's key is found from its
    did:key, its did:web document or its did:webvh log), the delegation chain
    needs trusted roots, and credentialStatus is checked by default.

    Replay: Vouch Protocol remembers every short-lived credential (valid 12
    hours or less) it accepts until it expires, so the same credential can never be used twice. Each
    AsyncVerifier keeps its own in-memory store by default; if you run more
    than one server, give them one shared store (for example
    :class:`~vouch.nonce.RedisNonceTracker`) as ``nonce_tracker``. The store is
    asked after every other check passes, in one atomic step, and a store error
    refuses the credential. ``nonce_tracker=False`` turns replay protection off.
    Single use applies to credentials valid ``max_replay_window`` (12 hours by
    default) or less; a longer-lived credential, such as a badge or a
    certificate, is meant to be shown many times and is not remembered.

    Fetching: verification runs on this verifier's own worker threads, so DID
    document and status list fetches never hold up the event loop or another
    library's threads. Each DID document fetch takes at most ``http_timeout``
    seconds and one verification spends at most ``fetch_budget_seconds``
    fetching. Fetched DID documents are kept in ``cache`` for five minutes.

    Example:
      >>> from vouch.async_verifier import AsyncVerifier
      >>>
      >>> verifier = AsyncVerifier()
      >>> async with verifier:
      ...   valid, passport = await verifier.verify(credential, public_key)
    """

    def __init__(
        self,
        trusted_roots: Optional[Dict[str, str]] = None,
        cache: Optional[CacheInterface] = None,
        nonce_tracker: Optional[Any] = None,
        allow_did_resolution: bool = True,
        clock_skew_seconds: int = 30,
        http_timeout: float = 10.0,
        max_connections: int = 100,
        *,
        check_status: bool = True,
        status_fetch: Optional[Callable[[str], Dict[str, Any]]] = None,
        require_post_quantum: bool = False,
        max_replay_window: Union[int, float] = DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
        fetch_budget_seconds: float = DEFAULT_FETCH_BUDGET_SECONDS,
        max_workers: int = 8,
        did_webvh_record: Optional[Any] = None,
        did_log_fetcher: Optional[Callable[[str], Any]] = None,
    ):
        """
        Initialize the async verifier.

        Args:
          trusted_roots: Dict mapping DIDs (or bare domains) to their public
            JWK strings; also the trusted starting points of delegation chains.
          cache: Cache for fetched DID documents (and legacy JWK lookups).
          nonce_tracker: Replay store. By default an in-memory store of this
            verifier's own; a shared store for several servers; False to turn
            replay protection off.
          allow_did_resolution: If True, fetch did:web documents and did:webvh
            logs for keys.
            With False nothing is fetched at all, status lists included.
          clock_skew_seconds: Allowed clock drift, 0 to 120 seconds.
          http_timeout: The most seconds one DID document fetch may take.
          max_connections: Max concurrent HTTP connections (legacy client).
          check_status: Check a credential's credentialStatus (default on).
          status_fetch: Optional ``url -> status list credential`` fetcher.
          require_post_quantum: Require the post-quantum proof everywhere.
          max_replay_window: With replay protection on, credentials valid this
            long or less (default 12 hours) are single use; longer-lived ones
            are not remembered.
          fetch_budget_seconds: The most time one verification spends fetching.
          max_workers: Worker threads of this verifier's own pool.
          did_webvh_record: The record of the highest version seen of each
            did:webvh issuer, so a log served later rolled back or forked is
            refused: by default ``vouch.did_webvh.DEFAULT_RECORD``, or your
            own (anything with ``get`` and ``put``), or False for none.
          did_log_fetcher: Optional ``url -> bytes`` (a plain or an ``async``
            function) that gets did:webvh logs instead of the built-in HTTPS
            fetch. The log is checked in full either way.

        Raises:
          ValueError: the clock skew is outside 0 to 120 seconds.
          TypeError: ``did_webvh_record`` or ``did_log_fetcher`` is not usable.
        """
        from vouch.nonce import MemoryNonceTracker

        self._sync = Verifier(
            trusted_roots=trusted_roots,
            allow_did_resolution=allow_did_resolution,
            clock_skew_seconds=clock_skew_seconds,
            check_status=check_status,
            status_fetch=status_fetch,
            require_post_quantum=require_post_quantum,
            replay_store=False,
            fetch_budget_seconds=fetch_budget_seconds,
            did_webvh_record=did_webvh_record,
            did_log_fetcher=did_log_fetcher,
        )
        self._trusted_roots: Dict[str, jwk.JWK] = self._sync._trusted_roots
        self._cache = cache or MemoryCache()
        if nonce_tracker is False:
            self._nonce_tracker = None
        elif nonce_tracker is None or nonce_tracker is True:
            self._nonce_tracker = MemoryNonceTracker()
        else:
            self._nonce_tracker = nonce_tracker
        self._allow_resolution = allow_did_resolution
        self._clock_skew = clock_skew_seconds
        self._check_status = check_status
        self._status_fetch = status_fetch
        self._require_post_quantum = require_post_quantum
        from vouch.nonce import check_replay_window

        self._max_replay_window = check_replay_window(max_replay_window)
        self._fetch_budget = fetch_budget_seconds
        self._http_timeout = http_timeout
        self._max_connections = max_connections
        self._max_workers = max(1, int(max_workers))
        self._executor: Optional[concurrent.futures.ThreadPoolExecutor] = None
        self._executor_lock = threading.Lock()
        self._http_client: Optional[httpx.AsyncClient] = None

        # Stats
        self._stats = {
            "verifications": 0,
            "successes": 0,
            "failures": 0,
            "cache_hits": 0,
            "did_resolutions": 0,
            "replays_blocked": 0,
        }

    async def __aenter__(self):
        """Async context manager entry."""
        self._http_client = httpx.AsyncClient(
            timeout=self._http_timeout, limits=httpx.Limits(max_connections=self._max_connections)
        )
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        if self._http_client:
            await self._http_client.aclose()
            self._http_client = None
        self.close()

    def close(self) -> None:
        """Stop this verifier's worker threads (they start again on next use)."""
        with self._executor_lock:
            executor, self._executor = self._executor, None
        if executor is not None:
            executor.shutdown(wait=False)

    def _pool(self) -> concurrent.futures.ThreadPoolExecutor:
        with self._executor_lock:
            if self._executor is None:
                self._executor = concurrent.futures.ThreadPoolExecutor(
                    max_workers=self._max_workers, thread_name_prefix="vouch-async-verifier"
                )
            return self._executor

    async def _get_public_key(self, did: str) -> Optional[str]:
        """Get public key from trusted roots, cache, or DID resolution (legacy)."""

        # Check trusted roots first
        if did in self._trusted_roots:
            return self._trusted_roots[did].export_public()

        # Check cache
        cached = await self._cache.get(did)
        if cached:
            self._stats["cache_hits"] += 1
            return cached

        # Attempt DID resolution
        if self._allow_resolution and did.startswith("did:web:"):
            self._stats["did_resolutions"] += 1
            resolved = await self._resolve_did_web(did)
            if resolved:
                await self._cache.set(did, resolved)
                return resolved

        return None

    async def _resolve_did_web(self, did: str) -> Optional[str]:
        """Async DID resolution: the first Ed25519 key the DID document
        publishes as a JWK, as JSON text, or None (legacy helper; credential
        verification uses the key each proof names instead).

        The document is fetched by vouch.did_web on a worker thread, so the
        fetch is bounded in time and size and goes only to a checked public
        address.
        """
        try:
            doc = await did_web.resolve_did_web(did, timeout=self._http_timeout)
            for method in doc.verification_methods:
                pub_key_jwk = method.public_key_jwk
                if (
                    isinstance(pub_key_jwk, dict)
                    and pub_key_jwk.get("kty") == "OKP"
                    and pub_key_jwk.get("crv") == "Ed25519"
                ):
                    return json.dumps(pub_key_jwk)

            return None

        except Exception as e:
            logger.debug(f"DID resolution failed ({type(e).__name__})")
            return None

    def add_trusted_root(self, did: str, public_key_jwk: str) -> None:
        """Add a trusted DID (or bare domain) and its public key."""
        self._sync.add_trusted_root(did, public_key_jwk)

    async def clear_cache(self) -> None:
        """Clear the key cache."""
        await self._cache.clear()

    @property
    def stats(self) -> Dict[str, int]:
        """Return verification statistics."""
        return self._stats.copy()

    # ------------------------------------------------------------------
    # Modern path: Verifiable Credentials with Data Integrity proofs
    # ------------------------------------------------------------------

    async def _in_worker(self, call: Callable[..., VerifyOutcome]) -> VerifyOutcome:
        loop = asyncio.get_running_loop()
        loader = self._document_loader(loop)
        return await loop.run_in_executor(self._pool(), functools.partial(call, loader))

    def _document_loader(self, loop: asyncio.AbstractEventLoop) -> Callable[[str, float], Any]:
        """Load a DID document from this verifier's cache, else fetch it
        (within ``timeout``) and keep it for five minutes. Runs on a worker
        thread; the cache is asked on the event loop.

        A did:webvh log is checked against this verifier's version record and
        fetched with its ``did_log_fetcher`` when it has one (an ``async``
        fetcher runs on the event loop)."""

        def run(coro: Any, timeout: float) -> Any:
            return asyncio.run_coroutine_threadsafe(coro, loop).result(timeout=max(timeout, 0.1))

        async def awaited(answer: Any) -> Any:
            return await answer

        def log_fetcher(timeout: float) -> Optional[Callable[[str], Any]]:
            fetcher = self._sync._did_log_fetcher
            if fetcher is None:
                return None

            def fetch(url: str) -> Any:
                answer = fetcher(url)
                if inspect.isawaitable(answer):
                    try:
                        answer = run(awaited(answer), timeout)
                    except concurrent.futures.TimeoutError:
                        raise did_webvh.DIDWebVHError(
                            did_webvh.TIMEOUT, "fetching the DID log took too long"
                        ) from None
                return answer

            return fetch

        def load(did: str, timeout: float) -> Any:
            budget = min(timeout, self._http_timeout)
            if did.startswith(did_webvh.PREFIX):
                # Not kept in this verifier's cache: vouch.did_webvh keeps a
                # state fetched over HTTPS only while the version record has
                # seen nothing newer (and no longer than the log's ttl), and
                # checks a log from the caller's fetcher every time.
                self._stats["did_resolutions"] += 1
                return did_webvh._resolve_for_verifier(
                    did,
                    timeout=budget,
                    record=self._sync._webvh_record_for(),
                    fetch=log_fetcher(budget),
                ).document
            key = "vouch:did-document:" + did
            try:
                cached = run(self._cache.get(key), timeout)
            except Exception:  # noqa: BLE001 - a cache that cannot answer is a miss
                cached = None
            if cached:
                self._stats["cache_hits"] += 1
                return did_web.DIDDocument.from_json(json.loads(cached))
            self._stats["did_resolutions"] += 1
            keep_for = 300
            document = did_web.resolve_did_web_sync(did, timeout=budget)
            if keep_for > 0:
                try:
                    run(self._cache.set(key, json.dumps(document.raw), keep_for), timeout)
                except Exception:  # noqa: BLE001 - not caching is not a failure
                    pass
            return document

        return load

    async def _finish(self, outcome: VerifyOutcome, now=None) -> VerifyOutcome:
        """Count the outcome and, for a valid one, mark it in the replay store
        (at the verifier's own ``now`` when the caller gave one)."""
        self._stats["verifications"] += 1
        if outcome[0] and self._nonce_tracker is not None:
            passport = outcome[1]
            credential = passport.raw_credential
            if replay_window_too_long(credential, self._max_replay_window):
                # Long-lived: meant to be shown again, so not remembered.
                self._stats["successes"] += 1
                return outcome
            mark = getattr(self._nonce_tracker, "check_and_mark", None)
            if not callable(mark):
                self._stats["failures"] += 1
                return VerifyOutcome(False, None, "the replay store has no check-and-mark")
            try:
                key, expires_at = replay_identity(credential, self._clock_skew, now)
                moment = None if now is None else now.timestamp()
                first_use = await mark(key, expires_at, moment)
            except (NonceStoreError, ValueError, TypeError):
                self._stats["failures"] += 1
                return VerifyOutcome(False, None, "the replay store could not answer")
            if first_use is not True:
                self._stats["replays_blocked"] += 1
                self._stats["failures"] += 1
                return VerifyOutcome(False, None, REASON_REPLAYED)
        self._stats["successes" if outcome[0] else "failures"] += 1
        return outcome

    def _roots(self, trusted_roots: Optional[Any]) -> Optional[Any]:
        if trusted_roots is not None:
            return trusted_roots
        if self._trusted_roots:
            return {did: key for did, key in self._trusted_roots.items()}
        return None

    async def verify(
        self,
        credential,
        public_key=None,
        *,
        key_resolver: Optional[Callable[[str], Any]] = None,
        trusted_roots: Optional[Any] = None,
        now=None,
        mldsa44_public_key=None,
        require_post_quantum: Optional[bool] = None,
        expected_resource: Optional[str] = None,
        check_status: Optional[bool] = None,
        max_depth: Optional[int] = None,
    ) -> VerifyOutcome:
        """
        Verify a W3C Vouch Credential: :meth:`Verifier.verify` with this
        verifier's skew, DID resolution, status, post-quantum, fetch and
        replay settings, and its trusted roots as the chain's starting points
        (unless `trusted_roots` is given).

        With no `public_key`, the issuer's key is found from its did:key, its
        did:web document or the latest state of its did:webvh log; when it
        cannot be, the answer is "not valid".
        """

        def call(loader: Callable[[str, float], Any]) -> VerifyOutcome:
            return self._sync._check(
                credential,
                public_key=public_key,
                key_resolver=key_resolver,
                trusted_roots=self._roots(trusted_roots),
                mldsa44_public_key=mldsa44_public_key,
                now=now,
                expected_resource=expected_resource,
                check_status=check_status,
                replay_store=False,
                require_post_quantum=require_post_quantum,
                max_depth=max_depth,
                document_loader=loader,
                fetch_timeout=self._http_timeout,
            )

        return await self._finish(await self._in_worker(call), now)

    async def check_vouch_credential(
        self,
        credential,
        *,
        key_resolver: Optional[Callable[[str], Any]] = None,
        trusted_roots: Optional[Any] = None,
        mldsa44_public_key=None,
        now=None,
        expected_resource: Optional[str] = None,
        check_status: Optional[bool] = None,
        require_post_quantum: Optional[bool] = None,
        max_depth: Optional[int] = None,
    ) -> VerifyOutcome:
        """
        Async equivalent of `Verifier.check_vouch_credential`: the issuer's
        key comes from this verifier's trusted roots, did:key, or the did:web
        document or did:webvh log's latest state (the key the proof names,
        listed under assertionMethod),
        including the ML-DSA-44 key of a post-quantum proof. Delegation chains
        use `key_resolver` and `trusted_roots` exactly as the sync verifier
        does. Replay is tracked as described on the class.
        """

        def call(loader: Callable[[str, float], Any]) -> VerifyOutcome:
            return self._sync._check(
                credential,
                key_resolver=key_resolver,
                trusted_roots=trusted_roots,
                mldsa44_public_key=mldsa44_public_key,
                now=now,
                expected_resource=expected_resource,
                check_status=check_status,
                replay_store=False,
                require_post_quantum=require_post_quantum,
                max_depth=max_depth,
                document_loader=loader,
                fetch_timeout=self._http_timeout,
            )

        return await self._finish(await self._in_worker(call), now)

    async def _resolve_credential_public_key_async(
        self,
        did: str,
        verification_method_id: Optional[str] = None,
    ) -> Optional[Ed25519PublicKey]:
        """Async form of `Verifier._resolve_credential_public_key`."""
        call = functools.partial(
            self._sync._resolve_credential_public_key, did, verification_method_id
        )
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._pool(), call)
