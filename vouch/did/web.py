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
import re
import threading
from typing import Any, Dict, Optional, List, Tuple
from dataclasses import dataclass, field

import httpx

from vouch import _forksafe
from vouch.net import ssrf


class UnusableDocumentError(ValueError):
    """An answer came for a DID document, and it is not a JSON object that can
    be read. A document that could not be fetched raises something else."""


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
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_json(cls, data: dict) -> "DIDDocument":
        """Parse a DID Document from JSON.

        Raises:
          UnusableDocumentError: (a ValueError) the document is not a JSON
            object.
        """
        if not isinstance(data, dict):
            raise UnusableDocumentError("a DID document must be a JSON object")
        methods = []
        for vm in _list(data, "verificationMethod"):
            if not isinstance(vm, dict):
                continue
            methods.append(
                VerificationMethod(
                    id=vm.get("id", "") if isinstance(vm.get("id"), str) else "",
                    type=vm.get("type", "") if isinstance(vm.get("type"), str) else "",
                    controller=vm.get("controller", "")
                    if isinstance(vm.get("controller"), str)
                    else "",
                    public_key_jwk=vm.get("publicKeyJwk")
                    if isinstance(vm.get("publicKeyJwk"), dict)
                    else None,
                    public_key_multibase=vm.get("publicKeyMultibase")
                    if isinstance(vm.get("publicKeyMultibase"), str)
                    else None,
                )
            )

        doc_id = data.get("id", "")
        return cls(
            id=doc_id if isinstance(doc_id, str) else "",
            verification_methods=methods,
            authentication=_list(data, "authentication"),
            assertion_method=_list(data, "assertionMethod"),
            raw=data,
        )

    # -- the strict lookup every verifier uses ---------------------------------

    def assertion_key(self, did: str, verification_method: str, algorithm: str) -> bytes:
        """The raw public key a proof names, when this document lets ``did``
        use it for assertions.

        Every rule must hold, or the key is refused:

          - the document's ``id`` is exactly ``did``;
          - ``verification_method`` is ``did`` plus a fragment (or just the
            fragment), and exactly one method in the document has that id
            (ids written relative to the document, "#key-1", count);
          - the method's ``controller`` is ``did``;
          - the method is listed in ``assertionMethod``, by reference (absolute
            or relative) or embedded there;
          - the method carries one kind of key material, of the right kind:
            ``Multikey`` or ``Ed25519VerificationKey2020`` with
            ``publicKeyMultibase``, or ``JsonWebKey2020`` / ``JsonWebKey`` (or
            the earlier ``Ed25519VerificationKey2020``) with a public Ed25519
            ``publicKeyJwk`` meant for signatures;
          - the key is a well-formed ``algorithm`` key ("Ed25519",
            "ML-DSA-44" or "SLH-DSA-SHA2-128s"), decoded strictly.

        Raises:
          ValueError: with the first rule that failed.
        """
        from vouch.crypto._proofcore import proof_rules, unb64

        from vouch import _corecall

        answer = proof_rules(
            "documentKey",
            # The rules read no number, so one past 64 bits goes over as 0.
            document=_corecall.wide_numbers_as_zero(self.raw),
            did=did,
            verificationMethod=verification_method,
            algorithm=algorithm,
        )
        return unb64(answer["publicKey"])

    def _publishes(self, did: str) -> Dict[str, bool]:
        """Which post-quantum assertion keys the document lists for ``did``
        (the core's rule)."""
        from vouch.crypto._proofcore import proof_rules

        from vouch import _corecall

        if not isinstance(did, str):
            # Never the document's id: it lists no key for it.
            return {"mldsa": False, "slhdsa128": False}
        try:
            # The rules read no number, so one past 64 bits goes over as 0.
            document = _corecall.wide_numbers_as_zero(self.raw)
        except ValueError:
            return {"mldsa": True, "slhdsa128": True}
        if not _corecall.readable(document, _corecall._RULE_DEPTH):
            # A document with a value the core cannot be shown (a lone
            # surrogate in a method id, a NaN): a cleaned copy could drop a
            # post-quantum key, so both proofs are required (closed by
            # default, as the TypeScript SDK does).
            return {"mldsa": True, "slhdsa128": True}
        try:
            return proof_rules("documentPublishes", document=document, did=did)
        except (TypeError, ValueError):
            # A document the core cannot read: require the post-quantum
            # proofs rather than drop them (closed by default).
            return {"mldsa": True, "slhdsa128": True}

    def publishes_mldsa_assertion_key(self, did: str) -> bool:
        """True when the document lists, for ``did``'s assertions, a method
        whose Multikey names an ML-DSA codec (any level). A verifier then requires the
        post-quantum proof, so it cannot be dropped from a credential."""
        return bool(self._publishes(did)["mldsa"])

    def publishes_slhdsa128_assertion_key(self, did: str) -> bool:
        """True when the document lists, for ``did``'s assertions, a method
        whose Multikey is an SLH-DSA-SHA2-128s key. A verifier then requires
        the ``slhdsa128-jcs-2024`` proof, so it cannot be dropped from a
        credential."""
        return bool(self._publishes(did)["slhdsa128"])

    def _all_methods(self) -> List[Dict[str, Any]]:
        """Every method object: the verificationMethod list, then the methods
        embedded in assertionMethod."""
        found = [vm for vm in _list(self.raw, "verificationMethod") if isinstance(vm, dict)]
        found += [vm for vm in _list(self.raw, "assertionMethod") if isinstance(vm, dict)]
        return found

    def _assertion_ids(self, did: str) -> List[str]:
        ids: List[str] = []
        for ref in _list(self.raw, "assertionMethod"):
            vm_id = _absolute(ref.get("id") if isinstance(ref, dict) else ref, did)
            if vm_id:
                ids.append(vm_id)
        return ids

    def assertion_methods(self) -> List[str]:
        """The ids of the methods listed for this DID's own assertions."""
        return self._assertion_ids(self.id)

    # -- older lookups, kept for callers outside the verifiers ----------------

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

    def get_mldsa_public_key_multibase(self, key_id: Optional[str] = None) -> Optional[str]:
        """The `publicKeyMultibase` of the document's ML-DSA Multikey (any level)
        verification method (the post-quantum half of a dual-proof key pair),
        or None.

        With `key_id`, only that method is considered, and it must be one this
        document lists for the DID's assertions (see :meth:`assertion_key`).
        """
        from vouch.crypto import multikey

        if key_id:
            try:
                return multikey.encode_mldsa_public(self.assertion_key(self.id, key_id, "ML-DSA"))
            except ValueError:
                return None
        for vm in self.verification_methods:
            if vm.type != "Multikey" or not vm.public_key_multibase:
                continue
            try:
                alg, _ = multikey.decode(vm.public_key_multibase)
            except ValueError:
                continue
            if alg in multikey.MLDSA_ALGORITHMS:
                return vm.public_key_multibase
        return None

    def get_mldsa_public_key(self, key_id: Optional[str] = None) -> Optional[bytes]:
        """The raw ML-DSA public key (any level) from this document, or None. With
        `key_id`, the same rules as :meth:`assertion_key` apply."""
        from vouch.crypto import multikey

        mk = self.get_mldsa_public_key_multibase(key_id)
        if mk is None:
            return None
        return multikey.decode(mk)[1]

    def get_slhdsa128_public_key_multibase(self, key_id: Optional[str] = None) -> Optional[str]:
        """The `publicKeyMultibase` of the document's SLH-DSA-SHA2-128s
        Multikey verification method (the key of an ``slhdsa128-jcs-2024``
        proof), or None.

        With `key_id`, only that method is considered, and it must be one this
        document lists for the DID's assertions (see :meth:`assertion_key`).
        """
        from vouch.crypto import multikey

        if key_id:
            try:
                return multikey.encode_slhdsa128_public(
                    self.assertion_key(self.id, key_id, multikey.SLHDSA128)
                )
            except ValueError:
                return None
        for vm in self.verification_methods:
            if vm.type != "Multikey" or not vm.public_key_multibase:
                continue
            try:
                alg, _ = multikey.decode(vm.public_key_multibase)
            except ValueError:
                continue
            if alg == multikey.SLHDSA128:
                return vm.public_key_multibase
        return None

    def get_slhdsa128_public_key(self, key_id: Optional[str] = None) -> Optional[bytes]:
        """The raw SLH-DSA-SHA2-128s public key (32 bytes) from this document,
        or None. With `key_id`, the same rules as :meth:`assertion_key`
        apply."""
        from vouch.crypto import multikey

        mk = self.get_slhdsa128_public_key_multibase(key_id)
        if mk is None:
            return None
        return multikey.decode(mk)[1]

    def get_ed25519_public_key(self, key_id: Optional[str] = None):
        """
        Resolve an Ed25519 public key from this DID Document.

        With `key_id` (what a verifier passes: the proof's verificationMethod),
        the key must pass every rule of :meth:`assertion_key`: the document is
        the DID's own, the method is listed once, is controlled by the DID, is
        listed in assertionMethod, and carries one well-formed Ed25519 key.

        Without `key_id`, the first well-formed Ed25519 key is returned (for
        display and tooling, never for checking a proof).

        Returns:
          An `Ed25519PublicKey` object, or None if no compatible key is found.
        """
        from vouch.crypto.ed25519_check import public_key_from_bytes

        if key_id:
            try:
                return public_key_from_bytes(self.assertion_key(self.id, key_id, "Ed25519"))
            except ValueError:
                return None
        from vouch.crypto._proofcore import proof_rules, unb64

        from vouch import _corecall

        # The first method whose key passes the same strict rules a proof's
        # key does (type, one kind of material, the decoding).
        for vm in self._all_methods():
            try:
                raw = proof_rules("methodKey", method=_corecall.json_view(vm), algorithm="Ed25519")
            except (TypeError, ValueError):
                continue
            return public_key_from_bytes(unb64(raw["publicKey"]))
        return None


def _list(doc: Any, key: str) -> List[Any]:
    value = doc.get(key) if isinstance(doc, dict) else None
    return value if isinstance(value, list) else []


def _absolute(ref: Any, did: str) -> Optional[str]:
    if not isinstance(ref, str) or not ref:
        return None
    return did + ref if ref.startswith("#") else ref


# did:web host and path rules (the method's text is the only input, so every
# check happens before anything is fetched).
_LABEL = re.compile(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)", re.ASCII)
_PORT = re.compile(r"[1-9][0-9]{0,4}", re.ASCII)
_HOST_AND_PORT = re.compile(r"([^%]*)%3[Aa]([^%]*)", re.ASCII)
_SEGMENT = re.compile(r"[A-Za-z0-9._~!$&'()*+,;=@%-]+", re.ASCII)
_PERCENT = re.compile(r"%([0-9A-Fa-f]{2})", re.ASCII)
# What a path segment may not hold once decoded: anything that would change
# which path the request names (or be decoded again by a server).
_SEGMENT_FORBIDDEN = set("/\\?#%") | {chr(c) for c in range(0x21)} | {chr(0x7F)}


def parse_did_web(did: str) -> Tuple[str, Optional[int], List[str]]:
    """Split a did:web identifier into (host, port, path segments), strictly.

    The rules, checked before anything is fetched:

      - the host is one or more LDH labels (letters, digits and hyphens, 1 to
        63 characters, no leading or trailing hyphen; punycode "xn--" labels
        are LDH), at most 253 characters, with no empty label;
      - the host is not an IP address in any form;
      - the only percent-encoding allowed in the host part is "%3A" before a
        port, and the port is 1 to 65535;
      - every path segment is non-empty, is not "." or "..", and holds no
        "/", "?", "#", "\\", "%"-escape of those, or whitespace, raw or
        percent-encoded.

    Raises:
      ValueError: the identifier breaks one of the rules.
    """
    import socket

    if not isinstance(did, str) or not did.startswith("did:web:"):
        raise ValueError("not a did:web identifier")
    parts = did[len("did:web:") :].split(":")
    host_part, segments = parts[0], parts[1:]

    port: Optional[int] = None
    if "%" in host_part:
        m = _HOST_AND_PORT.fullmatch(host_part)
        if m is None:
            raise ValueError("a did:web host may only percent-encode the colon before a port")
        host_part, port_text = m.group(1), m.group(2)
        if not _PORT.fullmatch(port_text) or int(port_text) > 65535:
            raise ValueError("a did:web port must be 1 to 65535")
        port = int(port_text)
    host = host_part
    if not host or len(host) > 253:
        raise ValueError("a did:web host must be 1 to 253 characters")
    labels = host.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels):
        raise ValueError("a did:web host must be letters, digits, hyphens and dots")
    if labels[-1].isdigit():
        raise ValueError("a did:web host must be a domain name, not an IP address")
    try:
        socket.inet_aton(host)
    except OSError:
        pass
    else:
        raise ValueError("a did:web host must be a domain name, not an IP address")

    for segment in segments:
        if not segment or not _SEGMENT.fullmatch(segment):
            raise ValueError("a did:web path segment is empty or holds a forbidden character")
        if "%" in segment and _PERCENT.sub("", segment).count("%"):
            raise ValueError("a did:web path segment holds a broken percent-escape")
        decoded = _PERCENT.sub(lambda m: chr(int(m.group(1), 16)), segment)
        if decoded in (".", "..") or any(ch in _SEGMENT_FORBIDDEN for ch in decoded):
            raise ValueError("a did:web path segment holds a forbidden character")
    return host, port, segments


def did_web_to_url(did: str) -> str:
    """
    Convert a did:web identifier to a URL.

    Examples:
      did:web:example.com → https://example.com/.well-known/did.json
      did:web:example.com:user:alice → https://example.com/user/alice/did.json
      did:web:example.com%3A8080 → https://example.com:8080/.well-known/did.json

    The identifier is checked first with :func:`parse_did_web`, so the URL
    always names the host the DID names.

    Args:
      did: A did:web identifier

    Returns:
      URL string to fetch the DID Document

    Raises:
      ValueError: If the DID is not a valid did:web identifier
    """
    host, port, segments = parse_did_web(did)
    authority = host if port is None else f"{host}:{port}"
    if segments:
        path = "/" + "/".join(segments) + "/did.json"
    else:
        path = "/.well-known/did.json"
    return f"https://{authority}{path}"


class DIDWebFetchError(httpx.TransportError, ssrf.FetchError):
    """The DID document could not be fetched. It is an httpx.HTTPError, as this
    module has always raised for a failed request, and a vouch.net.ssrf.FetchError."""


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
    return DIDDocument.from_json(_parse_document(body))


def _parse_document(body: bytes) -> Any:
    """Parse a fetched DID document: UTF-8 JSON, nested no deeper than
    vouch.net.ssrf.MAX_JSON_DEPTH, with at most
    vouch.net.ssrf.MAX_DOCUMENT_VALUES values, and no member name repeated
    (readers differ on which copy wins).

    Raises:
      UnusableDocumentError: (a ValueError) the body is not such a document.
    """
    from vouch.keys import _json_too_deep, _unique_members

    if _json_too_deep(body, ssrf.MAX_JSON_DEPTH):
        raise UnusableDocumentError("the DID document is nested too deeply")
    if ssrf._too_many_values(body, ssrf.MAX_DOCUMENT_VALUES):
        raise UnusableDocumentError("the DID document holds too many values")
    try:
        return json.loads(body.decode("utf-8"), object_pairs_hook=_unique_members)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise UnusableDocumentError("the DID document is not valid JSON") from None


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
      vouch.net.ssrf.SSRFError: If the DID's host is not a public address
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


@_forksafe.on_fork
def _after_fork() -> None:
    global _fetch_pool_lock, _fetch_pool_instance
    _fetch_pool_lock = threading.Lock()
    _fetch_pool_instance = None  # its threads are the parent's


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
      The domain portion of the DID ("host" or "host:port")

    Raises:
      ValueError: the DID breaks a rule of :func:`parse_did_web`.
    """
    host, port, _segments = parse_did_web(did)
    return host if port is None else f"{host}:{port}"


def is_did_web(did: str) -> bool:
    """Check if a string is a did:web identifier."""
    return isinstance(did, str) and did.startswith("did:web:")


def create_did_web(domain: str, path: Optional[List[str]] = None) -> str:
    """
    Create a did:web identifier from a domain and optional path.

    Args:
      domain: The domain (e.g., "optum.com" or "example.com:8080")
      path: Optional path segments (e.g., ["user", "alice"])

    Returns:
      A did:web identifier string

    Raises:
      ValueError: the result would not be a valid did:web identifier.
    """
    # The colon before a port is the one character did:web percent-encodes.
    encoded_domain = domain.replace(":", "%3A")

    did = "did:web:" + encoded_domain
    if path:
        did += ":" + ":".join(path)
    parse_did_web(did)
    return did
