"""
did:web DID Resolution

Resolves did:web identifiers to DID Documents without requiring a central registry.
The domain itself is the root of trust.

Usage:
  did = "did:web:optum.com"
  doc = await resolve_did_web(did)
  public_key = extract_public_key(doc)
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import functools
import json
import threading
import urllib.parse
from typing import Optional, List
from dataclasses import dataclass

import httpx

from . import ssrf


@dataclass
class VerificationMethod:
    """A verification method from a DID Document."""

    id: str
    type: str
    controller: str
    public_key_jwk: Optional[dict] = None
    public_key_multibase: Optional[str] = None


@dataclass
class DIDDocument:
    """Parsed DID Document."""

    id: str
    verification_methods: List[VerificationMethod]
    authentication: List[str]
    assertion_method: List[str]

    @classmethod
    def from_json(cls, data: dict) -> "DIDDocument":
        """Parse a DID Document from JSON."""
        methods = []
        for vm in data.get("verificationMethod", []):
            methods.append(
                VerificationMethod(
                    id=vm.get("id", ""),
                    type=vm.get("type", ""),
                    controller=vm.get("controller", ""),
                    public_key_jwk=vm.get("publicKeyJwk"),
                    public_key_multibase=vm.get("publicKeyMultibase"),
                )
            )

        return cls(
            id=data.get("id", ""),
            verification_methods=methods,
            authentication=data.get("authentication", []),
            assertion_method=data.get("assertionMethod", []),
        )

    def get_public_key_jwk(self, key_id: Optional[str] = None) -> Optional[dict]:
        """
        Get a public key JWK from the document.

        Args:
          key_id: Optional specific key ID to find. If None, returns first available.

        Returns:
          JWK dict or None if not found.
        """
        for vm in self.verification_methods:
            if key_id and vm.id != key_id:
                continue
            if vm.public_key_jwk:
                return vm.public_key_jwk
        return None

    def get_public_key_multibase(self, key_id: Optional[str] = None) -> Optional[str]:
        """
        Get a Multikey (multibase + multicodec) public key string from the document.

        This is the verification-method format used by Data Integrity
        (`eddsa-jcs-2022`). Algorithm-agnostic across Ed25519, ML-DSA, etc.
        See Specification §4.3.

        Args:
          key_id: Optional specific key ID to find. If None, returns first
            Multikey verification method available.

        Returns:
          The `publicKeyMultibase` string (z-prefixed base58btc) or None.
        """
        for vm in self.verification_methods:
            if key_id and vm.id != key_id:
                continue
            if vm.public_key_multibase and vm.type == "Multikey":
                return vm.public_key_multibase
        return None

    def get_mldsa44_public_key_multibase(self, key_id: Optional[str] = None) -> Optional[str]:
        """The `publicKeyMultibase` of the document's ML-DSA-44 Multikey
        verification method (the post-quantum half of a dual-proof key pair),
        or None. With `key_id`, only that verification method is considered."""
        from . import multikey

        for vm in self.verification_methods:
            if key_id and vm.id != key_id:
                continue
            if vm.type != "Multikey" or not vm.public_key_multibase:
                continue
            try:
                alg, _ = multikey.decode(vm.public_key_multibase)
            except ValueError:
                continue
            if alg == "ML-DSA-44":
                return vm.public_key_multibase
        return None

    def get_mldsa44_public_key(self, key_id: Optional[str] = None) -> Optional[bytes]:
        """The raw ML-DSA-44 public key from this document, or None."""
        from . import multikey

        mk = self.get_mldsa44_public_key_multibase(key_id)
        if mk is None:
            return None
        return multikey.decode(mk)[1]

    def get_ed25519_public_key(self, key_id: Optional[str] = None):
        """
        Resolve an Ed25519 public key from this DID Document.

        Tries the modern Multikey format first, then falls back to a JWK
        verification method if present. This lets a single Verifier handle
        both legacy (`Ed25519VerificationKey2020` + JWK) and modern (`Multikey`)
        DID Documents during the v0.x to v1.0 migration.

        Returns:
          An `Ed25519PublicKey` object, or None if no compatible key is found.
        """
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )

        from . import multikey

        # Modern Multikey path
        mk = self.get_public_key_multibase(key_id)
        if mk:
            try:
                alg, raw = multikey.decode(mk)
                if alg == "Ed25519":
                    return Ed25519PublicKey.from_public_bytes(raw)
            except ValueError:
                pass

        # Legacy JWK fallback (Ed25519 OKP)
        jwk_dict = self.get_public_key_jwk(key_id)
        if jwk_dict and jwk_dict.get("kty") == "OKP" and jwk_dict.get("crv") == "Ed25519":
            from jwcrypto.common import base64url_decode

            x = jwk_dict.get("x")
            if x:
                try:
                    return Ed25519PublicKey.from_public_bytes(base64url_decode(x))
                except Exception:
                    pass

        return None


def did_web_to_url(did: str) -> str:
    """
    Convert a did:web identifier to a URL.

    Examples:
      did:web:example.com → https://example.com/.well-known/did.json
      did:web:example.com:user:alice → https://example.com/user/alice/did.json
      did:web:example.com%3A8080 → https://example.com:8080/.well-known/did.json

    Args:
      did: A did:web identifier

    Returns:
      URL string to fetch the DID Document

    Raises:
      ValueError: If the DID is not a valid did:web identifier
    """
    if not did.startswith("did:web:"):
        raise ValueError(f"Not a did:web identifier: {did}")

    # Remove the did:web: prefix
    domain_and_path = did[8:]

    # Split by colons (path segments)
    parts = domain_and_path.split(":")

    # First part is the domain (URL-decoded)
    domain = urllib.parse.unquote(parts[0])

    # Remaining parts are path segments
    path_segments = parts[1:] if len(parts) > 1 else []

    # Build the URL
    if path_segments:
        path = "/" + "/".join(path_segments) + "/did.json"
    else:
        path = "/.well-known/did.json"

    return f"https://{domain}{path}"


class DIDWebFetchError(httpx.TransportError, ssrf.FetchError):
    """The DID document could not be fetched. It is an httpx.HTTPError, as this
    module has always raised for a failed request, and a vouch.ssrf.FetchError."""


def _fetch_document(did: str, timeout: float, verify_ssl: bool) -> DIDDocument:
    url = did_web_to_url(did)
    try:
        # One bounded, pinned fetch: the host is looked up once, every address
        # is checked, and the connection goes to a checked address, so a second
        # DNS answer cannot point it at an internal service.
        body = ssrf._fetch(
            url,
            deadline=timeout,
            max_bytes=ssrf.DEFAULT_MAX_BYTES,
            max_redirects=0,
            accept="application/did+json, application/json",
            verify=verify_ssl,
        )
    except ssrf.SSRFError:
        raise
    except ssrf.FetchError as e:
        raise DIDWebFetchError(str(e)) from None
    return DIDDocument.from_json(json.loads(body))


async def resolve_did_web(
    did: str,
    timeout: float = 10.0,
    verify_ssl: bool = True,
) -> DIDDocument:
    """
    Resolve a did:web identifier to a DID Document.

    This fetches the DID Document from the domain specified in the DID.
    The domain is the root of trust - no central registry required. The
    fetch runs on a worker thread, so it never holds up the event loop.

    Args:
      did: A did:web identifier (e.g., "did:web:optum.com")
      timeout: The most seconds the whole fetch may take, from the DNS lookup
        to the last byte
      verify_ssl: Whether to verify SSL certificates

    Returns:
      Parsed DIDDocument

    Raises:
      ValueError: If the DID is invalid, or the document is not JSON
      vouch.ssrf.SSRFError: If the DID's host is not a public address
      httpx.HTTPError: If the request fails (a DIDWebFetchError)
    """
    loop = asyncio.get_running_loop()
    # A pool of its own, so slow DID hosts never hold the loop's default
    # executor (which asyncio also uses for DNS lookups).
    return await loop.run_in_executor(
        _fetch_pool(), functools.partial(_fetch_document, did, timeout, verify_ssl)
    )


_FETCH_WORKERS = 8
_fetch_pool_lock = threading.Lock()
_fetch_pool_instance: Optional[concurrent.futures.ThreadPoolExecutor] = None


def _fetch_pool() -> concurrent.futures.ThreadPoolExecutor:
    global _fetch_pool_instance
    with _fetch_pool_lock:
        if _fetch_pool_instance is None:
            _fetch_pool_instance = concurrent.futures.ThreadPoolExecutor(
                max_workers=_FETCH_WORKERS, thread_name_prefix="vouch-did-web"
            )
        return _fetch_pool_instance


def resolve_did_web_sync(
    did: str,
    timeout: float = 10.0,
    verify_ssl: bool = True,
) -> DIDDocument:
    """
    Synchronous version of resolve_did_web.

    For use in non-async contexts.
    """
    return _fetch_document(did, timeout, verify_ssl)


# =============================================================================
# Utility Functions
# =============================================================================


def extract_domain_from_did_web(did: str) -> str:
    """
    Extract the domain from a did:web identifier.

    Args:
      did: A did:web identifier

    Returns:
      The domain portion of the DID
    """
    if not did.startswith("did:web:"):
        raise ValueError(f"Not a did:web identifier: {did}")

    parts = did[8:].split(":")
    return urllib.parse.unquote(parts[0])


def is_did_web(did: str) -> bool:
    """Check if a string is a did:web identifier."""
    return did.startswith("did:web:")


def create_did_web(domain: str, path: Optional[List[str]] = None) -> str:
    """
    Create a did:web identifier from a domain and optional path.

    Args:
      domain: The domain (e.g., "optum.com" or "example.com:8080")
      path: Optional path segments (e.g., ["user", "alice"])

    Returns:
      A did:web identifier string
    """
    # URL-encode the domain (for ports)
    encoded_domain = urllib.parse.quote(domain, safe="")

    if path:
        return "did:web:" + encoded_domain + ":" + ":".join(path)
    return "did:web:" + encoded_domain
