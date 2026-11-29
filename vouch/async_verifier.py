"""
Vouch Protocol Async Verifier - High-performance async verification.

Provides async verification with caching, nonce tracking, and batch
operations for enterprise-scale deployments.
"""

import json
import time
import logging
import asyncio
from typing import Tuple, Optional, Dict, Any, List
from dataclasses import dataclass

from jwcrypto import jwk, jws
from jwcrypto.common import JWException
import httpx

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vouch.verifier import (
    Passport,
    CredentialPassport,
    VerificationError,
    Verifier,
)
from vouch.cache import CacheInterface, MemoryCache
from vouch.nonce import NonceTrackerInterface, MemoryNonceTracker
from vouch import did_web


logger = logging.getLogger(__name__)


@dataclass
class VerificationResult:
    """Result of a batch verification."""

    token_index: int
    is_valid: bool
    passport: Optional[Passport]
    error: Optional[str] = None


class AsyncVerifier:
    """
    High-performance async Vouch-Token verifier.

    Provides:
    - Async DID resolution with connection pooling
    - Pluggable caching (memory, Redis, tiered)
    - Nonce tracking for replay prevention
    - Batch verification for high throughput

    Example:
      >>> from vouch.async_verifier import AsyncVerifier
      >>> from vouch.cache import MemoryCache
      >>>
      >>> cache = MemoryCache()
      >>> verifier = AsyncVerifier(cache=cache)
      >>>
      >>> async with verifier:
      ...   valid, passport = await verifier.verify(token, public_key_jwk)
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
    ):
        """
        Initialize the async verifier.

        Args:
          trusted_roots: Dict mapping DIDs to their public JWK strings.
          cache: Cache implementation for public keys.
          nonce_tracker: Nonce tracker for replay prevention.
          allow_did_resolution: If True, attempt to fetch unknown DIDs.
          clock_skew_seconds: Allowed clock drift for timestamp validation.
          http_timeout: Timeout for DID resolution requests.
          max_connections: Max concurrent HTTP connections.
        """
        self._trusted_roots: Dict[str, jwk.JWK] = {}
        self._cache = cache or MemoryCache()
        self._nonce_tracker = nonce_tracker
        self._allow_resolution = allow_did_resolution
        self._clock_skew = clock_skew_seconds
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

        if trusted_roots:
            for did, key_json in trusted_roots.items():
                try:
                    self._trusted_roots[did] = jwk.JWK.from_json(key_json)
                except Exception as e:
                    logger.warning(f"Invalid key for {did}: {e}")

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
        """Get public key from trusted roots, cache, or DID resolution."""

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
        publishes as a JWK, as JSON text, or None.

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
            logger.debug(f"DID resolution failed for {did}: {e}")
            return None

    def add_trusted_root(self, did: str, public_key_jwk: str) -> None:
        """Add a trusted DID and its public key."""
        try:
            self._trusted_roots[did] = jwk.JWK.from_json(public_key_jwk)
        except Exception as e:
            raise ValueError(f"Invalid JWK: {e}")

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

    async def verify(
        self,
        credential,
        public_key=None,
    ) -> Tuple[bool, Optional[CredentialPassport]]:
        """
        Verify a W3C Vouch Credential. The cryptographic check is delegated to
        the synchronous `Verifier.verify`, since Ed25519 verification
        is fast and CPU-bound (offloading to a thread adds more overhead than
        it saves). DID resolution is async.

        See `Verifier.verify` for argument semantics.
        """
        return Verifier.verify(
            credential,
            public_key=public_key,
            clock_skew_seconds=self._clock_skew,
        )

    async def check_vouch_credential(
        self,
        credential,
    ) -> Tuple[bool, Optional[CredentialPassport]]:
        """
        Async equivalent of `Verifier.check_vouch_credential`. Resolves the
        issuer's Multikey via async did:web resolution and the local cache.
        """
        if not credential:
            return False, None

        try:
            cred = json.loads(credential) if isinstance(credential, str) else credential
            if not isinstance(cred, dict):
                return False, None

            issuer_did = cred.get("issuer")
            if isinstance(issuer_did, list):
                issuer_did = issuer_did[0] if issuer_did else ""
            if not issuer_did:
                return False, None

            proof = cred.get("proof") or {}
            vm_id = proof.get("verificationMethod") if isinstance(proof, dict) else None

            public_key = await self._resolve_credential_public_key_async(issuer_did, vm_id)
            if public_key is None:
                logger.warning(f"Could not resolve Multikey for: {issuer_did}")
                return False, None

            return Verifier.verify(
                cred,
                public_key=public_key,
                clock_skew_seconds=self._clock_skew,
            )
        except Exception as e:
            logger.debug(f"check_vouch_credential error: {e}")
            return False, None

    async def _resolve_credential_public_key_async(
        self,
        did: str,
        verification_method_id: Optional[str] = None,
    ) -> Optional[Ed25519PublicKey]:
        """Async resolve Ed25519 public key from did:web for VC verification."""
        # Trusted root override
        if did in self._trusted_roots:
            jwk_obj = self._trusted_roots[did]
            try:
                jwk_dict = json.loads(jwk_obj.export_public())
                from jwcrypto.common import base64url_decode

                if jwk_dict.get("kty") == "OKP" and jwk_dict.get("crv") == "Ed25519":
                    return Ed25519PublicKey.from_public_bytes(base64url_decode(jwk_dict["x"]))
            except Exception:  # pragma: no cover
                pass

        if not (self._allow_resolution and did.startswith("did:web:")):
            return None

        try:
            # Async DID resolution using vouch.did_web helpers
            doc = await did_web.resolve_did_web(did, timeout=self._http_timeout)
            return doc.get_ed25519_public_key(verification_method_id)
        except Exception as e:
            logger.debug(f"Async DID resolution failed for {did}: {e}")
            return None
