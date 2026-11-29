"""
Vouch Protocol Async Verifier - verification for async services.

Runs the same checks as :class:`vouch.verifier.Verifier`, on a worker thread
so DID document and status list fetches never hold up the event loop, and
adds replay tracking through an async replay store.
"""

import asyncio
import functools
import json
import logging
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

from jwcrypto import jwk
import httpx

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vouch.verifier import (
    Passport,
    CredentialPassport,
    VerificationError,
    Verifier,
    VerifyOutcome,
    replay_identity,
)
from vouch.cache import CacheInterface, MemoryCache
from vouch.nonce import NonceStoreError, NonceTrackerInterface
from vouch import did_web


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
    did:key or its did:web document), the delegation chain needs trusted
    roots, and credentialStatus is checked by default.

    Replay: with a ``nonce_tracker`` (for example
    :class:`~vouch.nonce.MemoryNonceTracker` or
    :class:`~vouch.nonce.RedisNonceTracker`), a credential is accepted once;
    the store is asked after every other check passes, in one atomic step, and
    a store error refuses the credential. Without a ``nonce_tracker`` there is
    no replay tracking at all: the same credential verifies again until it
    expires.

    Example:
      >>> from vouch.async_verifier import AsyncVerifier
      >>> from vouch.nonce import MemoryNonceTracker
      >>>
      >>> verifier = AsyncVerifier(nonce_tracker=MemoryNonceTracker())
      >>> async with verifier:
      ...   valid, passport = await verifier.verify(credential, public_key)
    """

    def __init__(
        self,
        trusted_roots: Optional[Dict[str, str]] = None,
        cache: Optional[CacheInterface] = None,
        nonce_tracker: Optional[NonceTrackerInterface] = None,
        allow_did_resolution: bool = True,
        clock_skew_seconds: int = 30,
        http_timeout: float = 10.0,
        max_connections: int = 100,
        *,
        check_status: bool = True,
        status_fetch: Optional[Callable[[str], Dict[str, Any]]] = None,
        require_post_quantum: bool = False,
    ):
        """
        Initialize the async verifier.

        Args:
          trusted_roots: Dict mapping DIDs (or bare domains) to their public
            JWK strings; also the trusted starting points of delegation chains.
          cache: Cache implementation for public keys (legacy JWK lookups).
          nonce_tracker: Replay store. Without one, there is no replay
            tracking.
          allow_did_resolution: If True, fetch did:web documents for keys.
          clock_skew_seconds: Allowed clock drift, 0 to 120 seconds.
          http_timeout: Timeout for DID resolution requests.
          max_connections: Max concurrent HTTP connections (legacy client).
          check_status: Check a credential's credentialStatus (default on).
          status_fetch: Optional ``url -> status list credential`` fetcher.
          require_post_quantum: Require the post-quantum proof everywhere.

        Raises:
          ValueError: the clock skew is outside 0 to 120 seconds.
        """
        self._sync = Verifier(
            trusted_roots=trusted_roots,
            allow_did_resolution=allow_did_resolution,
            clock_skew_seconds=clock_skew_seconds,
            check_status=check_status,
            status_fetch=status_fetch,
            require_post_quantum=require_post_quantum,
        )
        self._trusted_roots: Dict[str, jwk.JWK] = self._sync._trusted_roots
        self._cache = cache or MemoryCache()
        self._nonce_tracker = nonce_tracker
        self._allow_resolution = allow_did_resolution
        self._clock_skew = clock_skew_seconds
        self._check_status = check_status
        self._status_fetch = status_fetch
        self._require_post_quantum = require_post_quantum
        self._http_timeout = http_timeout
        self._max_connections = max_connections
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

    async def _in_worker(self, call: Callable[[], VerifyOutcome]) -> VerifyOutcome:
        loop = asyncio.get_running_loop()
        # The DID fetch pool: slow DID hosts never hold the loop's default
        # executor, which asyncio also uses for DNS lookups.
        return await loop.run_in_executor(did_web._fetch_pool(), call)

    async def _finish(self, outcome: VerifyOutcome) -> VerifyOutcome:
        """Count the outcome and, for a valid one, mark it in the replay store."""
        self._stats["verifications"] += 1
        if outcome[0] and self._nonce_tracker is not None:
            passport = outcome[1]
            try:
                key, expires_at = replay_identity(passport.raw_credential, self._clock_skew)
                first_use = await self._nonce_tracker.check_and_mark(key, expires_at)
            except (NonceStoreError, ValueError):
                self._stats["failures"] += 1
                return VerifyOutcome(False, None, "the replay store could not answer")
            if not first_use:
                self._stats["replays_blocked"] += 1
                self._stats["failures"] += 1
                return VerifyOutcome(False, None, "the credential was already used (replay)")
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
        verifier's skew, DID resolution, status and post-quantum settings,
        its trusted roots as the chain's starting points (unless
        `trusted_roots` is given), and replay tracking when it has a
        `nonce_tracker`.

        With no `public_key`, the issuer's key is found from its did:key or
        its did:web document; when it cannot be, the answer is "not valid".
        """
        call = functools.partial(
            Verifier.verify,
            credential,
            public_key=public_key,
            clock_skew_seconds=self._clock_skew,
            key_resolver=key_resolver,
            trusted_roots=self._roots(trusted_roots),
            now=now,
            mldsa44_public_key=mldsa44_public_key,
            allow_did_resolution=self._allow_resolution,
            require_post_quantum=(
                self._require_post_quantum if require_post_quantum is None else require_post_quantum
            ),
            expected_resource=expected_resource,
            check_status=self._check_status if check_status is None else check_status,
            status_fetch=self._status_fetch,
            max_depth=max_depth,
        )
        return await self._finish(await self._in_worker(call))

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
        document (the key the proof names, listed under assertionMethod),
        including the ML-DSA-44 key of a post-quantum proof. Delegation chains
        use `key_resolver` and `trusted_roots` exactly as the sync verifier
        does. Replay is tracked when this verifier has a `nonce_tracker`.
        """
        call = functools.partial(
            self._sync.check_vouch_credential,
            credential,
            key_resolver=key_resolver,
            trusted_roots=trusted_roots,
            mldsa44_public_key=mldsa44_public_key,
            now=now,
            expected_resource=expected_resource,
            check_status=check_status,
            require_post_quantum=require_post_quantum,
            max_depth=max_depth,
        )
        return await self._finish(await self._in_worker(call))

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
        return await loop.run_in_executor(did_web._fetch_pool(), call)
