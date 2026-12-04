"""
did:webvh v1.0 resolution (DIF did:webvh v1.0, identity.foundation/didwebvh/v1.0).

A did:webvh DID looks like a did:web DID with one extra part, the SCID:

    did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com

The DID document is not one file. It is a log (``did.jsonl``), one signed
entry per version, each entry chained to the one before by a hash. The SCID is
a hash of the first entry, so the DID itself commits to where its history
starts. A resolver reads every entry, checks every hash and signature, and
uses the last entry's ``state`` as the DID document.

This module is the reference that the TypeScript, Go and Rust ports follow.
Every rule lives here, and every refusal has a stable code and a fixed text.

What is supported
-----------------

  - ``"method": "did:webvh:1.0"`` logs, with SHA-256 multihashes and
    ``eddsa-jcs-2022`` log proofs only.
  - The full DID syntax with A-label (ASCII, ``xn--``) domains, a port, and
    path segments; the DID-to-HTTPS transformation.
  - Full log verification: SCID, entry hashes, versionId numbering,
    versionTime order, parameters, authorized keys, pre-rotation, state ids.
  - The latest state plus metadata; ``version_id``, ``version_time`` and
    ``version_number`` as resolver options (credential verification always
    uses the latest entry).
  - A record of the highest version seen per DID, so a log that is later
    served truncated (rolled back) or forked is refused. The verifiers keep
    one by default (:data:`DEFAULT_RECORD`).
  - Creating a new DID: :func:`create_log` writes the first entry of a log
    for an Ed25519 key. Updates and key rotation are left to the DIF
    did:webvh tools.

What is refused, explicitly
---------------------------

  - Witnesses (a non-empty ``witness`` parameter): code ``unsupported``.
  - A ``state.id`` that changes: ``invalidDid`` when the DID is not portable,
    ``unsupported`` when it is (moving a DID). ``portable: true`` in the first
    entry is accepted while the DID stays where it is.
  - Other method versions (``did:webvh:0.5``, ``did:webvh:2.0``): ``unsupported``.
  - A domain whose ``%XX`` escapes decode to non-ASCII text (a U-label):
    ``unsupported`` (write the A-label form). Raw non-ASCII characters in
    the DID, single-label domains, IP addresses in any form and
    ``localhost`` are ``invalidDid``.
  - DID URLs (a path, query or fragment): ``unsupported``. No DID URL is
    dereferenced and no implicit ``#files`` or ``#whois`` service is added.
  - A deactivated DID: ``deactivated``.
  - ``null`` in parameters (old v0.5 logs): ``invalidDid``.
  - Watchers are reported in the metadata and never contacted. A did:webvh
    DID is never treated as the did:web DID at the same location.

Error codes
-----------

``DIDWebVHError`` is a ``ValueError`` with a ``code`` and a fixed text (its
``str``), plus ``entry``, the 1-based log line the problem is in when there is
one. The codes are ``invalidDid`` (the DID or its log is not valid),
``notFound`` (no log, or no version matching a query), ``unsupported``,
``deactivated``, ``tooLarge`` (a size or count limit), ``timeout`` and
``fetchFailed``. Mistakes by the caller (a wrong argument type, two version
queries at once, bad limits) raise a plain ``TypeError`` or ``ValueError``.

The order of the checks
-----------------------

When a log has several problems, the first check that fails decides the
error, so every port runs the checks in this order:

  1. The bytes: the size limit, no byte order mark, UTF-8, then the lines
     (split on ``\\n``; one final newline is allowed, no blank line, at most
     ``max_entries`` lines, each at most ``max_line_bytes``). Each line, in
     order, must be one JSON object: no CRLF, nesting at most 64 levels, no
     repeated member name, no number outside +/-(2^53 - 1), no lone
     surrogate; exactly the members versionId, versionTime, parameters, state
     and proof, of the right types; ``proof`` a non-empty list of at most
     ``max_proofs`` objects. All lines are read before any entry is verified.
  2. Then each entry, in order: no entry after a deactivated one, or after
     ``updateKeys`` was emptied when pre-rotation is off; the versionId (one
     dash, its number, the entry hash's form); the versionTime (UTC, later
     than the one before, at
     most five minutes ahead of ``now``); the parameters (unknown members,
     then null, then the three the first entry must set, then method, scid,
     updateKeys, nextKeyHashes, witness, watchers, portable, deactivated,
     ttl); the pre-rotation commitment; the SCID (first entry: the log's scid
     is the DID's, then the hash); the entry hash; every proof, in order; the
     state's id.
  3. Then the log as a whole: some entry's ``state.id`` is the DID; the
     version seen before is still in the log; the version query; and last,
     that the selected version is not the deactivated one.

Any failure invalidates the whole log, even for a version query that names
an earlier entry. Log proofs are checked with
:func:`vouch.crypto.data_integrity.hash_data` and strict Ed25519
(:mod:`vouch.crypto.ed25519_check`), never with ``data_integrity.verify_proof``,
which also accepts an older signing input. When resolving, the deadline is
checked before each entry, so a large log cannot run past it.

Usage::

    from vouch import did_webvh

    record = did_webvh.MemoryVersionRecord()         # one, kept for good
    result = did_webvh.resolve_did_webvh_sync(did, record=record)
    result.document        # a vouch.did.web.DIDDocument
    result.metadata        # versionId, versionTime, created, updated, ...

    # Offline, from bytes you already hold:
    result = did_webvh.verify_did_webvh_log(did, log_bytes, now=now)

    # A new DID for a key, and the log to host for it:
    did, log_bytes = did_webvh.create_log(private_key, "example.com")
"""

from __future__ import annotations

import asyncio
import copy
import functools
import hashlib
import inspect
import json
import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from vouch.did import web as did_web
from vouch.crypto import multikey
from vouch.net import ssrf
from vouch import timefmt

__all__ = [
    "DEACTIVATED",
    "DEFAULT_RECORD",
    "DIDWebVH",
    "DIDWebVHError",
    "FETCH_FAILED",
    "INVALID_DID",
    "MemoryVersionRecord",
    "NOT_FOUND",
    "TIMEOUT",
    "TOO_LARGE",
    "UNSUPPORTED",
    "WebvhLimits",
    "WebvhResolution",
    "create_log",
    "did_webvh_to_url",
    "is_did_webvh",
    "parse_did_webvh",
    "resolve_did_webvh",
    "resolve_did_webvh_sync",
    "verify_did_webvh_log",
]

PREFIX = "did:webvh:"
METHOD = "did:webvh:1.0"
CRYPTOSUITE = "eddsa-jcs-2022"
PROOF_TYPE = "DataIntegrityProof"
PROOF_PURPOSE = "assertionMethod"
SCID_PLACEHOLDER = "{SCID}"
# How far ahead of the resolver's clock a versionTime may be (spec: "SHOULD
# use a tolerance of no more than 5 minutes").
MAX_FUTURE_SECONDS = 300
DEFAULT_TTL = 3600
MAX_TTL = 2**31
# Numbers every reader holds exactly (JavaScript and Go read JSON numbers as
# doubles), so a log hashes to the same bytes in every language.
MAX_SAFE_INTEGER = 2**53 - 1
# The largest log any caller may allow (the spec's suggested default cap).
HARD_MAX_BYTES = 5 * 1024 * 1024
# The highest counts any caller may allow. Every proof hashes its entry's
# proof options and every entry is hashed a few times, so these bound the work
# one log can ask for.
HARD_MAX_ENTRIES = 1000
HARD_MAX_PROOFS = 4
HARD_MAX_UPDATE_KEYS = 32
HARD_MAX_NEXT_KEY_HASHES = 32
# The longest a verifier keeps a resolved state before fetching the log
# again, in seconds (less when the log's ttl says so; ttl 0 means never).
MAX_CACHE_SECONDS = 300
# How deeply one log line may nest objects and lists: the limit the sidecars
# already share across Python, Go and TypeScript (vouch.keys._MAX_JSON_DEPTH),
# counted the same way (vouch.keys._json_too_deep). Every entry is
# canonicalized for hashing, and a much deeper line would exhaust Python's
# recursion limit there, and Rust's serde_json default (128) too.
MAX_LOG_DEPTH = 64

# -- error codes (stable) -----------------------------------------------------

INVALID_DID = "invalidDid"
NOT_FOUND = "notFound"
UNSUPPORTED = "unsupported"
DEACTIVATED = "deactivated"
TOO_LARGE = "tooLarge"
TIMEOUT = "timeout"
FETCH_FAILED = "fetchFailed"


class DIDWebVHError(ValueError):
    """A did:webvh DID, log or resolution was refused.

    Attributes:
      code: one of the module's error codes (``invalidDid``, ``notFound``,
        ``unsupported``, ``deactivated``, ``tooLarge``, ``timeout``,
        ``fetchFailed``).
      text: the fixed text, also the exception's ``str``.
      entry: the 1-based log line the problem is in, or None.
      latest_version_id: for ``deactivated``, the versionId of the log's
        last entry (the log itself verified); otherwise None.
    """

    def __init__(self, code: str, text: str, entry: Optional[int] = None) -> None:
        super().__init__(text)
        self.code = code
        self.text = text
        self.entry = entry
        self.latest_version_id: Optional[str] = None


def _fail(code: str, text: str, entry: Optional[int] = None) -> DIDWebVHError:
    return DIDWebVHError(code, text, entry)


# =============================================================================
# The DID: syntax and the DID-to-HTTPS transformation (spec 3.3, 3.4)
# =============================================================================


@dataclass(frozen=True)
class DIDWebVH:
    """A did:webvh DID, split into its parts.

    Attributes:
      did: the DID, exactly as given.
      scid: the 46-character SCID.
      host: the domain, percent-decoded once and lower-cased (the A-label form
        a TLS certificate names).
      port: the port, or None.
      path: the path segments, each percent-decoded once.
    """

    did: str
    scid: str
    host: str
    port: Optional[int]
    path: Tuple[str, ...]


_SCID = re.compile(r"[1-9A-HJ-NP-Za-km-z]{46}", re.ASCII)
_DOMAIN_CHARS = re.compile(r"(?:[A-Za-z0-9.-]|%[0-9A-Fa-f]{2})+", re.ASCII)
_SEGMENT_CHARS = re.compile(r"(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})+", re.ASCII)
_ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})", re.ASCII)
_PORT = re.compile(r"[1-9][0-9]{0,4}", re.ASCII)
_LDH = re.compile(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)", re.ASCII)
_HEX_LABEL = re.compile(r"0[xX][0-9A-Fa-f]*", re.ASCII)
_UNRESERVED = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
# Unicode White_Space, written out so every language uses the same set.
_WHITESPACE = frozenset(
    [chr(c) for c in range(0x09, 0x0E)]
    + [" ", "\u0085", " ", " "]
    + [chr(c) for c in range(0x2000, 0x200B)]
    + [" ", " ", " ", " ", "　"]
)


def _decode_once(text: str) -> bytes:
    """Percent-decode ``text`` exactly once (every ``%`` already starts a
    valid two-digit escape)."""
    out = bytearray()
    i = 0
    while i < len(text):
        if text[i] == "%":
            out.append(int(text[i + 1 : i + 3], 16))
            i += 3
        else:
            out.append(ord(text[i]))
            i += 1
    return bytes(out)


def _c_number(part: str) -> Optional[int]:
    """A number the way C's ``strtoul(.., 0)`` reads one inside ``inet_aton``
    ("0x" hex, a leading "0" octal, else decimal), up to 2^64 - 1. None when
    it is not one. The same rule as the Rust core's ``c_number``."""
    if part[:2] in ("0x", "0X"):
        digits, pattern, radix = part[2:], r"[0-9A-Fa-f]+", 16
    elif len(part) > 1 and part.startswith("0"):
        digits, pattern, radix = part[1:], r"[0-7]+", 8
    else:
        digits, pattern, radix = part, r"[0-9]+", 10
    if not re.fullmatch(pattern, digits, re.ASCII):
        return None
    value = int(digits, radix)
    return value if value <= 2**64 - 1 else None


def _is_inet_aton_address(host: str) -> bool:
    """True when ``host`` is an IPv4 address in any form ``inet_aton`` accepts
    ("127.0.0.1", "127.1", "0x7f000001", "017700000001", ...)."""
    parts = host.split(".")
    if not parts or len(parts) > 4:
        return False
    values = []
    for part in parts:
        value = _c_number(part)
        if value is None:
            return False
        values.append(value)
    if any(v > 255 for v in values[:-1]):
        return False
    return values[-1] < (1 << (8 * (5 - len(parts))))


def _parse_domain(component: str) -> Tuple[str, Optional[int]]:
    """The host and port of the domain component (spec 3.3, "webvh-domain").

    Raises:
      DIDWebVHError: the component breaks a rule.
    """
    if not _DOMAIN_CHARS.fullmatch(component):
        raise _fail(INVALID_DID, "the domain holds a character a did:webvh domain cannot")
    colons = [m.start() for m in _ESCAPE.finditer(component) if m.group(1).lower() == "3a"]
    port: Optional[int] = None
    if len(colons) > 1:
        raise _fail(INVALID_DID, "the domain has more than one port separator")
    if colons:
        port_text = component[colons[0] + 3 :]
        if not re.fullmatch(r"[0-9]+", port_text, re.ASCII):
            raise _fail(INVALID_DID, "a percent-encoded colon may only come before the port")
        if not _PORT.fullmatch(port_text) or int(port_text) > 65535:
            raise _fail(INVALID_DID, "the port must be 1 to 65535, with no leading zero")
        port = int(port_text)
        component = component[: colons[0]]
    raw_labels = component.split(".")
    if any(not label for label in raw_labels):
        raise _fail(INVALID_DID, "a did:webvh domain label is empty")
    if len(raw_labels) < 2:
        raise _fail(INVALID_DID, "a did:webvh domain needs at least two labels")
    decoded = _decode_once(component)
    if any(b >= 0x80 for b in decoded):
        try:
            decoded.decode("utf-8")
        except UnicodeDecodeError:
            raise _fail(INVALID_DID, "the domain does not decode to UTF-8 text") from None
        raise _fail(
            UNSUPPORTED,
            "internationalized domains must be written in their A-label (xn--) form",
        )
    host = decoded.decode("ascii")
    labels = host.split(".")
    if any(not label for label in labels):
        raise _fail(INVALID_DID, "a did:webvh domain label is empty")
    if not all(_LDH.fullmatch(label) for label in labels):
        raise _fail(
            INVALID_DID,
            "a domain label must be 1 to 63 letters, digits or hyphens, "
            "not starting or ending with a hyphen",
        )
    if len(host) > 253:
        raise _fail(INVALID_DID, "the domain is longer than 253 characters")
    last = labels[-1]
    if last.isdigit() or _HEX_LABEL.fullmatch(last) or _is_inet_aton_address(host):
        raise _fail(INVALID_DID, "the domain is an IP address, not a domain name")
    if last.lower() == "localhost":
        raise _fail(INVALID_DID, "localhost is not a did:webvh domain")
    return host.lower(), port


def _parse_segment(segment: str) -> str:
    """One path segment, percent-decoded once (spec 3.3, "webvh-path-segment").

    Raises:
      DIDWebVHError: the segment breaks a rule.
    """
    if not segment:
        raise _fail(INVALID_DID, "a did:webvh path segment is empty")
    if not _SEGMENT_CHARS.fullmatch(segment):
        raise _fail(INVALID_DID, "a did:webvh path segment holds a character it cannot")
    try:
        decoded = _decode_once(segment).decode("utf-8")
    except UnicodeDecodeError:
        raise _fail(INVALID_DID, "a did:webvh path segment does not decode to UTF-8 text") from None
    if decoded in (".", ".."):
        raise _fail(INVALID_DID, "a did:webvh path segment is . or ..")
    if any(ch in "/\\" or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded):
        raise _fail(INVALID_DID, "a did:webvh path segment holds /, \\ or a control character")
    if decoded[0] in _WHITESPACE or decoded[-1] in _WHITESPACE:
        raise _fail(INVALID_DID, "a did:webvh path segment begins or ends with whitespace")
    return decoded


def parse_did_webvh(did: str) -> DIDWebVH:
    """Split a did:webvh DID into its parts, strictly (spec 3.3).

    The rules, all checked before anything is fetched:

      - the DID starts with ``did:webvh:``; the SCID is exactly 46 base58btc
        characters (so the ``{SCID}`` placeholder never parses);
      - the domain is letters, digits, hyphens, dots and ``%XX`` escapes. A
        ``%3A`` (either case) followed by 1 to 5 digits at its end is the
        port, 1 to 65535 with no leading zero; any other ``%3A`` is refused.
        It is percent-decoded once, must be ASCII (a U-label is
        ``unsupported``), and must then be two or more LDH labels of 1 to 63
        characters, at most 253 characters in all, not an IP address in any
        form ``inet_aton`` or a URL parser reads (last label all digits or
        ``0x`` hex), and not ``localhost`` or a name under it;
      - every path segment is letters, digits, ``.``, ``-``, ``_`` and ``%XX``
        escapes, decoded once to UTF-8 text that is not ``.`` or ``..``,
        holds no ``/``, ``\\`` or control character, and does not begin or end
        with whitespace;
      - a DID URL (anything after ``/``, ``?`` or ``#``) is refused as
        ``unsupported``, after the DID before it has been checked.

    Args:
      did: the DID.

    Returns:
      The parts of the DID.

    Raises:
      DIDWebVHError: ``invalidDid`` or ``unsupported``, with the rule that
        failed.
    """
    if not isinstance(did, str) or not did.startswith(PREFIX):
        raise _fail(INVALID_DID, "not a did:webvh DID")
    cut = len(did)
    for mark in "/?#":
        index = did.find(mark)
        if index != -1:
            cut = min(cut, index)
    bare, suffix = did[:cut], did[cut:]
    parts = bare[len(PREFIX) :].split(":")
    if not _SCID.fullmatch(parts[0]):
        raise _fail(INVALID_DID, "the SCID is not 46 base58btc characters")
    if len(parts) < 2:
        raise _fail(INVALID_DID, "a did:webvh DID needs a domain after the SCID")
    host, port = _parse_domain(parts[1])
    path = tuple(_parse_segment(segment) for segment in parts[2:])
    if suffix:
        raise _fail(UNSUPPORTED, "did:webvh DID URLs (a path, query or fragment) are not supported")
    return DIDWebVH(did=bare, scid=parts[0], host=host, port=port, path=path)


def is_did_webvh(did: Any) -> bool:
    """True when ``did`` is a string that starts with ``did:webvh:``."""
    return isinstance(did, str) and did.startswith(PREFIX)


def _encode_segment(segment: str) -> str:
    """Percent-encode a decoded path segment for a URL (RFC 3986): unreserved
    characters stay as they are, every other byte becomes uppercase ``%XX``."""
    return "".join(
        chr(b) if b in _UNRESERVED else "%{:02X}".format(b) for b in segment.encode("utf-8")
    )


def _log_url(parsed: DIDWebVH) -> str:
    authority = parsed.host if parsed.port is None else f"{parsed.host}:{parsed.port}"
    if parsed.path:
        return (
            "https://"
            + authority
            + "/"
            + "/".join(_encode_segment(s) for s in parsed.path)
            + "/did.jsonl"
        )
    return f"https://{authority}/.well-known/did.jsonl"


def did_webvh_to_url(did: str) -> str:
    """The HTTPS URL of a did:webvh DID's log (spec 3.4).

    ``https://{host}[:{port}]/{path}/did.jsonl``, or
    ``https://{host}[:{port}]/.well-known/did.jsonl`` with no path. Each path
    segment is decoded once and encoded again with uppercase hex.

    Examples:
      did:webvh:{SCID}:example.com -> https://example.com/.well-known/did.jsonl
      did:webvh:{SCID}:example.com%3A3000:dids:issuer
        -> https://example.com:3000/dids/issuer/did.jsonl

    Raises:
      DIDWebVHError: the DID breaks a rule of :func:`parse_did_webvh`.
    """
    return _log_url(parse_did_webvh(did))


# =============================================================================
# Limits and results
# =============================================================================


@dataclass(frozen=True)
class WebvhLimits:
    """Size and count limits for one log. Each may be lowered. ``max_bytes``
    may be raised up to 5 MiB, and ``max_line_bytes`` may be raised too (a
    line is never longer than the log); the others may not go past their
    defaults. Every limit is a whole number from 1 to 2**53 - 1.

    Attributes:
      max_bytes: the largest log, at most 5 MiB (default 1 MiB).
      max_entries: the most entries (default and most 1000).
      max_line_bytes: the longest line, without its newline (default 128 KiB;
        it may be raised).
      max_proofs: the most proofs on one entry (default and most 4).
      max_update_keys: the most keys in one ``updateKeys`` (default and
        most 32).
      max_next_key_hashes: the most hashes in one ``nextKeyHashes`` (default
        and most 32).
    """

    max_bytes: int = 1024 * 1024
    max_entries: int = 1000
    max_line_bytes: int = 128 * 1024
    max_proofs: int = 4
    max_update_keys: int = 32
    max_next_key_hashes: int = 32

    def __post_init__(self) -> None:
        for name in (
            "max_bytes",
            "max_entries",
            "max_line_bytes",
            "max_proofs",
            "max_update_keys",
            "max_next_key_hashes",
        ):
            value = getattr(self, name)
            # Within +-(2**53 - 1), as every port can hold it exactly.
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 2**53 - 1:
                raise ValueError(f"{name} must be a positive whole number")
        if self.max_bytes > HARD_MAX_BYTES:
            raise ValueError(f"max_bytes may be at most {HARD_MAX_BYTES} (5 MiB)")
        for name, most in (
            ("max_entries", HARD_MAX_ENTRIES),
            ("max_proofs", HARD_MAX_PROOFS),
            ("max_update_keys", HARD_MAX_UPDATE_KEYS),
            ("max_next_key_hashes", HARD_MAX_NEXT_KEY_HASHES),
        ):
            if getattr(self, name) > most:
                raise ValueError(f"{name} may be at most {most}")


@dataclass(frozen=True)
class WebvhResolution:
    """A verified did:webvh log, resolved to one version.

    Attributes:
      document: the selected entry's ``state`` as a DID document. Its ``id``
        is exactly the DID.
      metadata: the DID document metadata (spec 3.6.2): ``versionId``,
        ``versionTime`` (of the selected entry), ``created`` and ``updated``
        (the first and last entries' times), ``scid``, ``portable``,
        ``deactivated``, ``ttl`` (a string), ``witness`` and ``watchers``
        (active after the last entry).
      version_number: the selected entry's version number.
      latest_version_id: the versionId of the log's last entry, to remember
        so a later, shorter log can be refused.
    """

    document: did_web.DIDDocument
    metadata: Dict[str, Any]
    version_number: int
    latest_version_id: str


# =============================================================================
# Reading the log (step 1 of the check order)
# =============================================================================

_ENTRY_MEMBERS = ("versionId", "versionTime", "parameters", "state", "proof")
_PROOF_MEMBERS = frozenset(
    ("type", "cryptosuite", "verificationMethod", "created", "proofPurpose", "proofValue")
)
_PROOF_REQUIRED = ("type", "cryptosuite", "verificationMethod", "proofPurpose", "proofValue")
_PARAMETERS = (
    "method",
    "scid",
    "updateKeys",
    "nextKeyHashes",
    "witness",
    "watchers",
    "portable",
    "deactivated",
    "ttl",
)


class _Repeated(ValueError):
    pass


class _OutOfRange(ValueError):
    pass


def _unique_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _Repeated(key)
        result[key] = value
    return result


def _bounded_int(text: str) -> int:
    if len(text) - text.startswith("-") > 16:  # 2^53 - 1 has 16 digits
        raise _OutOfRange(text[:24])
    value = int(text)
    if abs(value) > MAX_SAFE_INTEGER:
        raise _OutOfRange(text)
    return value


def _bounded_float(text: str) -> float:
    value = float(text)
    if not abs(value) <= MAX_SAFE_INTEGER:  # also refuses inf (1e400)
        raise _OutOfRange(text[:24])
    return value


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _has_lone_surrogate(value: Any) -> bool:
    """True when a string anywhere in ``value`` (member names too) holds a
    code point U+D800 to U+DFFF, which no UTF-8 text can carry."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError:
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


def _read_line(line: bytes, number: int, limits: WebvhLimits) -> Dict[str, Any]:
    """One log line as an entry object, checked for shape (step 1).

    Raises:
      DIDWebVHError: with the first rule the line breaks.
    """
    from vouch.keys import _json_too_deep

    if not line:
        raise _fail(INVALID_DID, "the DID log has a blank line", number)
    if len(line) > limits.max_line_bytes:
        raise _fail(TOO_LARGE, "a DID log line is longer than the limit", number)
    if line.endswith(b"\r"):
        raise _fail(INVALID_DID, "the DID log uses CRLF line endings", number)
    if line[:1] != b"{" or line[-1:] != b"}":
        raise _fail(INVALID_DID, "a DID log line is not one JSON object", number)
    if _json_too_deep(line, MAX_LOG_DEPTH):
        raise _fail(INVALID_DID, "a DID log line is nested too deeply", number)
    try:
        entry = json.loads(
            line.decode("utf-8"),
            object_pairs_hook=_unique_pairs,
            parse_int=_bounded_int,
            parse_float=_bounded_float,
            parse_constant=_no_constant,
        )
    except _Repeated:
        raise _fail(INVALID_DID, "a DID log line repeats a member name", number) from None
    except _OutOfRange:
        raise _fail(
            INVALID_DID,
            "a DID log line holds a number beyond 2^53 - 1, which not every reader holds exactly",
            number,
        ) from None
    except (ValueError, RecursionError):
        raise _fail(INVALID_DID, "a DID log line is not valid JSON", number) from None
    if not isinstance(entry, dict):
        raise _fail(INVALID_DID, "a DID log line is not one JSON object", number)
    if _has_lone_surrogate(entry):
        raise _fail(INVALID_DID, "a DID log line holds text that is not valid Unicode", number)
    if any(name not in entry for name in _ENTRY_MEMBERS):
        raise _fail(INVALID_DID, "a DID log entry is missing a member", number)
    if len(entry) != len(_ENTRY_MEMBERS):
        raise _fail(INVALID_DID, "a DID log entry has a member did:webvh does not define", number)
    if not (
        isinstance(entry["versionId"], str)
        and isinstance(entry["versionTime"], str)
        and isinstance(entry["parameters"], dict)
        and isinstance(entry["state"], dict)
    ):
        raise _fail(INVALID_DID, "a DID log entry member has the wrong type", number)
    proofs = entry["proof"]
    if not isinstance(proofs, list) or not proofs:
        raise _fail(INVALID_DID, "a DID log entry's proof is not a non-empty list", number)
    if len(proofs) > limits.max_proofs:
        raise _fail(TOO_LARGE, "a DID log entry has more proofs than the limit", number)
    if not all(isinstance(proof, dict) for proof in proofs):
        raise _fail(INVALID_DID, "a DID log entry's proof is not a JSON object", number)
    return entry


def _read_log(log_bytes: bytes, limits: WebvhLimits) -> List[Dict[str, Any]]:
    """Every entry of a log, read and shape-checked (step 1)."""
    if len(log_bytes) > limits.max_bytes:
        raise _fail(TOO_LARGE, "the DID log is larger than the limit")
    if log_bytes.startswith(b"\xef\xbb\xbf"):
        raise _fail(INVALID_DID, "the DID log starts with a byte order mark")
    try:
        log_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise _fail(INVALID_DID, "the DID log is not UTF-8 text") from None
    lines = log_bytes.split(b"\n")
    if lines[-1] == b"":
        lines.pop()  # the final newline
    if not lines:
        raise _fail(INVALID_DID, "the DID log is empty")
    if len(lines) > limits.max_entries:
        raise _fail(TOO_LARGE, "the DID log has more entries than the limit")
    return [_read_line(line, number, limits) for number, line in enumerate(lines, 1)]


# =============================================================================
# Hashes (spec 3.7.2, 3.7.3, 3.7.6)
# =============================================================================


def _multihash_b58(data: bytes) -> str:
    """base58btc(0x12 0x20 || SHA-256(data)): a SHA-256 multihash."""
    return multikey._b58encode(b"\x12\x20" + hashlib.sha256(data).digest())


def _jcs_hash(value: Any) -> str:
    from vouch.crypto import jcs

    return _multihash_b58(jcs.canonicalize(value))


def _is_sha256_multihash(text: str) -> bool:
    try:
        raw = multikey._b58decode(text)
    except ValueError:
        return False
    return len(raw) == 34 and raw[:2] == b"\x12\x20" and multikey._b58encode(raw) == text


def _key_hash(key: str) -> str:
    """A pre-rotation hash: base58btc(multihash(UTF-8 of the Multikey))."""
    return _multihash_b58(key.encode("utf-8"))


def _strings_and_keys(value: Any) -> Tuple[List[str], List[str]]:
    """Every member name and every string value in ``value``."""
    keys: List[str] = []
    strings: List[str] = []
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            strings.append(item)
        elif isinstance(item, dict):
            keys.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return keys, strings


def _with_placeholder(value: Any, scid: str) -> Any:
    """``value`` with every occurrence of the SCID in a string replaced by
    ``{SCID}`` (member names hold no SCID; that was checked)."""
    if isinstance(value, str):
        return value.replace(scid, SCID_PLACEHOLDER)
    if isinstance(value, dict):
        return {k: _with_placeholder(v, scid) for k, v in value.items()}
    if isinstance(value, list):
        return [_with_placeholder(v, scid) for v in value]
    return value


def _check_scid(entry: Dict[str, Any], scid: str) -> None:
    """The SCID is the hash of the first entry with the SCID written as
    ``{SCID}`` (spec 3.7.2, "Verify SCID").

    The replacement is done on the parsed strings, so an escaped spelling of
    the SCID is replaced too. A first entry that names the SCID in a member
    name, or holds the literal ``{SCID}``, is refused: readers that replace
    text and readers that replace values would hash it differently.
    """
    body = {k: v for k, v in entry.items() if k != "proof"}
    keys, strings = _strings_and_keys(body)
    if any(scid in key for key in keys):
        raise _fail(INVALID_DID, "the first entry uses the SCID in a member name", 1)
    if any(SCID_PLACEHOLDER in text for text in keys + strings):
        raise _fail(INVALID_DID, "the first entry holds the literal {SCID}", 1)
    preliminary = _with_placeholder(body, scid)
    preliminary["versionId"] = SCID_PLACEHOLDER
    if _jcs_hash(preliminary) != scid:
        raise _fail(INVALID_DID, "the SCID is not the hash of the first entry", 1)


# =============================================================================
# Verifying the entries (step 2 of the check order)
# =============================================================================

_METHOD_VERSION = re.compile(r"did:webvh:(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})", re.ASCII)


def _check_method(value: Any, number: int) -> None:
    if not isinstance(value, str):
        raise _fail(INVALID_DID, "method is not a did:webvh method version", number)
    if value == METHOD:
        return
    m = _METHOD_VERSION.fullmatch(value)
    if m is None:
        raise _fail(INVALID_DID, "method is not a did:webvh method version", number)
    if number > 1 and (int(m.group(1)), int(m.group(2))) < (1, 0):
        raise _fail(INVALID_DID, "a did:webvh log cannot move to a lower method version", number)
    raise _fail(UNSUPPORTED, "only did:webvh:1.0 logs are supported", number)


def _string_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _check_parameters(
    given: Dict[str, Any], active: Dict[str, Any], number: int, limits: WebvhLimits
) -> Dict[str, Any]:
    """Check one entry's parameters and return the parameters active after
    it (spec 3.7.1). The members are checked in a fixed order: unknown names,
    then null, then that the first entry sets method, scid and updateKeys,
    then each parameter in ``_PARAMETERS`` order.

    Raises:
      DIDWebVHError: with the first rule broken.
    """
    if any(name not in _PARAMETERS for name in given):
        raise _fail(
            INVALID_DID, "the parameters hold a member did:webvh v1.0 does not define", number
        )
    if any(value is None for value in given.values()):
        raise _fail(INVALID_DID, "a did:webvh parameter is null", number)
    first = number == 1
    for required in ("method", "scid", "updateKeys"):
        if first and required not in given:
            raise _fail(INVALID_DID, f"the first entry does not set {required}", number)

    if "method" in given:
        _check_method(given["method"], number)
    if "scid" in given:
        if not first:
            raise _fail(INVALID_DID, "only the first entry may set scid", number)
        if not isinstance(given["scid"], str) or not _SCID.fullmatch(given["scid"]):
            raise _fail(INVALID_DID, "scid is not 46 base58btc characters", number)
    if "updateKeys" in given:
        keys = given["updateKeys"]
        if not _string_list(keys):
            raise _fail(INVALID_DID, "updateKeys must be a list of Multikey strings", number)
        if len(keys) > limits.max_update_keys:
            raise _fail(TOO_LARGE, "updateKeys holds more keys than the limit", number)
        for key in keys:
            try:
                algorithm, _raw = multikey.decode(key)
            except ValueError:
                algorithm = None
            if algorithm != "Ed25519":
                raise _fail(INVALID_DID, "an updateKeys entry is not an Ed25519 Multikey", number)
        if len(set(keys)) != len(keys):
            raise _fail(INVALID_DID, "updateKeys lists a key twice", number)
    if "nextKeyHashes" in given:
        hashes = given["nextKeyHashes"]
        if not _string_list(hashes):
            raise _fail(INVALID_DID, "nextKeyHashes must be a list of strings", number)
        if len(hashes) > limits.max_next_key_hashes:
            raise _fail(TOO_LARGE, "nextKeyHashes holds more hashes than the limit", number)
        if len(set(hashes)) != len(hashes):
            raise _fail(INVALID_DID, "nextKeyHashes lists a hash twice", number)
    if "witness" in given:
        if not isinstance(given["witness"], dict):
            raise _fail(INVALID_DID, "witness must be a JSON object", number)
        if given["witness"]:
            raise _fail(UNSUPPORTED, "did:webvh witnesses are not supported", number)
    if "watchers" in given:
        watchers = given["watchers"]
        if not _string_list(watchers):
            raise _fail(INVALID_DID, "watchers must be a list of strings", number)
        if len(set(watchers)) != len(watchers):
            raise _fail(INVALID_DID, "watchers lists a URL twice", number)
    if "portable" in given:
        if not isinstance(given["portable"], bool):
            raise _fail(INVALID_DID, "portable must be true or false", number)
        if given["portable"] and not first:
            raise _fail(INVALID_DID, "only the first entry may set portable to true", number)
    if "deactivated" in given and not isinstance(given["deactivated"], bool):
        raise _fail(INVALID_DID, "deactivated must be true or false", number)
    if "ttl" in given:
        ttl = given["ttl"]
        whole = isinstance(ttl, int) or (isinstance(ttl, float) and ttl.is_integer())
        if isinstance(ttl, bool) or not whole or not 0 <= ttl <= MAX_TTL:
            raise _fail(INVALID_DID, "ttl must be a whole number of seconds from 0 to 2^31", number)

    after = (
        dict(active)
        if not first
        else {
            "nextKeyHashes": [],
            "witness": {},
            "watchers": [],
            "portable": False,
            "deactivated": False,
            "ttl": DEFAULT_TTL,
        }
    )
    for name, value in given.items():
        after[name] = copy.deepcopy(value)
    if "ttl" in given:
        after["ttl"] = int(given["ttl"])
    return after


def _proof_key(verification_method: Any, number: int) -> str:
    """The Multikey a log proof's ``did:key:<key>#<key>`` names (spec 3.7.4,
    3.7.8: the body and the fragment must be the same)."""
    if not isinstance(verification_method, str) or not verification_method.startswith("did:key:"):
        raise _fail(
            INVALID_DID,
            "a log entry proof's verificationMethod must be did:key:<key>#<key>",
            number,
        )
    body, hash_mark, fragment = verification_method[len("did:key:") :].partition("#")
    if not hash_mark or body != fragment:
        raise _fail(
            INVALID_DID,
            "a log entry proof's verificationMethod must be did:key:<key>#<key>",
            number,
        )
    try:
        algorithm, _raw = multikey.decode(body)
    except ValueError:
        algorithm = None
    if algorithm != "Ed25519":
        raise _fail(INVALID_DID, "a log entry proof's key is not an Ed25519 Multikey", number)
    return body


def _check_proofs(entry: Dict[str, Any], authorized: List[str], number: int) -> None:
    """Every proof on the entry is a valid eddsa-jcs-2022 proof by an
    authorized update key (spec 3.6.2 step 2, 3.7.4).

    The signing input is ``data_integrity.hash_data``: SHA-256 of the JCS
    proof configuration (the proof without proofValue) joined with SHA-256 of
    the JCS entry without its proof. The entry's half is computed once and
    shared by every proof. The key and the signature are checked with the
    strict Ed25519 rules.
    """
    from cryptography.exceptions import InvalidSignature

    from vouch.crypto import data_integrity, jcs
    from vouch.crypto.ed25519_check import public_key_from_bytes

    document = data_integrity.unsecured_document(entry)
    document_hash: Optional[bytes] = None
    for proof in entry["proof"]:
        if any(name not in _PROOF_MEMBERS for name in proof):
            raise _fail(INVALID_DID, "a log entry proof has a member it may not have", number)
        if any(name not in proof for name in _PROOF_REQUIRED):
            raise _fail(INVALID_DID, "a log entry proof is missing a member", number)
        if proof["type"] != PROOF_TYPE:
            raise _fail(INVALID_DID, "a log entry proof is not a DataIntegrityProof", number)
        if proof["cryptosuite"] != CRYPTOSUITE:
            raise _fail(INVALID_DID, "a log entry proof must use eddsa-jcs-2022", number)
        if proof["proofPurpose"] != PROOF_PURPOSE:
            raise _fail(
                INVALID_DID, "a log entry proof's proofPurpose must be assertionMethod", number
            )
        if "created" in proof and not timefmt.is_protocol_time(proof["created"]):
            raise _fail(INVALID_DID, "a log entry proof's created is not a valid time", number)
        key = _proof_key(proof["verificationMethod"], number)
        if key not in authorized:
            raise _fail(
                INVALID_DID, "a log entry proof is not made by an authorized update key", number
            )
        try:
            signature = data_integrity.decode_proof_value(proof["proofValue"])
        except ValueError:
            raise _fail(
                INVALID_DID, "a log entry proof's proofValue is not an Ed25519 signature", number
            ) from None
        unsigned = {k: v for k, v in proof.items() if k != "proofValue"}
        public_key = public_key_from_bytes(multikey.decode(key)[1])
        if document_hash is None:
            document_hash = hashlib.sha256(jcs.canonicalize(document)).digest()
        config = data_integrity.proof_configuration(document, unsigned)
        signing_input = hashlib.sha256(jcs.canonicalize(config)).digest() + document_hash
        try:
            public_key.verify(signature, signing_input)
        except InvalidSignature:
            raise _fail(INVALID_DID, "a log entry proof does not verify", number) from None


def _check_state_id(
    state: Dict[str, Any], scid: str, first_id: Optional[str], portable: bool, number: int
) -> str:
    """The state's ``id`` parses as a did:webvh DID with the log's SCID
    (spec 3.6.2 step 6), and is the first entry's id: a DID that is not
    portable may not move (spec 3.7.7), and moves of a portable DID are not
    supported."""
    state_id = state.get("id")
    if not isinstance(state_id, str):
        raise _fail(INVALID_DID, "the state has no id", number)
    try:
        parsed = parse_did_webvh(state_id)
    except DIDWebVHError:
        raise _fail(INVALID_DID, "the state id is not a bare did:webvh DID", number) from None
    if parsed.scid != scid:
        raise _fail(INVALID_DID, "the state id's SCID is not the DID's SCID", number)
    if first_id is not None and state_id != first_id:
        if not portable:
            raise _fail(INVALID_DID, "the state id changed, but the DID is not portable", number)
        raise _fail(UNSUPPORTED, "did:webvh DIDs that move (portability) are not supported", number)
    return state_id


@dataclass
class _Verified:
    entries: List[Dict[str, Any]]
    after: List[Dict[str, Any]]  # the parameters active after each entry
    times: List[int]  # each entry's versionTime, in nanoseconds


def _check_deadline(deadline: Optional[float]) -> None:
    """Refuse once the resolution's deadline (a ``time.monotonic`` value) has
    passed. None means no deadline (offline verification)."""
    if deadline is not None and time.monotonic() > deadline:
        raise _fail(TIMEOUT, "resolving the DID took too long")


def _verify_entries(
    did: DIDWebVH,
    entries: List[Dict[str, Any]],
    now_ns: int,
    limits: WebvhLimits,
    deadline: Optional[float] = None,
) -> _Verified:
    """Verify every entry in order (step 2), then that the DID appears. The
    deadline, when there is one, is checked before each entry."""
    active: Dict[str, Any] = {}
    after_each: List[Dict[str, Any]] = []
    times: List[int] = []
    previous_id = ""
    previous_ns: Optional[int] = None
    first_id: Optional[str] = None
    matches = 0
    scid = did.scid
    limit_ns = now_ns + MAX_FUTURE_SECONDS * 1_000_000_000

    for number, entry in enumerate(entries, 1):
        _check_deadline(deadline)
        pre_rotation = number > 1 and bool(active["nextKeyHashes"])
        if number > 1 and active["deactivated"]:
            raise _fail(
                INVALID_DID, "the DID log has an entry after the DID was deactivated", number
            )
        if number > 1 and not pre_rotation and not active["updateKeys"]:
            raise _fail(
                INVALID_DID, "the DID log has an entry after updateKeys was emptied", number
            )

        # versionId: "<number>-<entryHash>" (spec 3.6.2 step 3).
        version_id = entry["versionId"]
        pieces = version_id.split("-")
        if len(pieces) != 2:
            raise _fail(
                INVALID_DID, "a versionId must be its number, one dash and the entry hash", number
            )
        if not re.fullmatch(r"[1-9][0-9]*", pieces[0], re.ASCII):
            raise _fail(
                INVALID_DID, "a versionId number must be written without leading zeros", number
            )
        if len(pieces[0]) > 9 or int(pieces[0]) != number:
            raise _fail(INVALID_DID, "the versionId numbers must run 1, 2, 3 and so on", number)
        if not _is_sha256_multihash(pieces[1]):
            raise _fail(INVALID_DID, "the entry hash is not a SHA-256 multihash", number)

        # versionTime (spec 3.6.2 step 4).
        version_time = entry["versionTime"]
        try:
            moment_ns = timefmt.parse_protocol_time_ns(version_time)
        except timefmt.ProtocolTimeError:
            raise _fail(INVALID_DID, "a versionTime is not a valid time", number) from None
        if not (version_time.endswith("Z") or version_time.endswith("+00:00")):
            raise _fail(INVALID_DID, "a versionTime must be in UTC (Z or +00:00)", number)
        if previous_ns is not None and moment_ns <= previous_ns:
            raise _fail(INVALID_DID, "each versionTime must be later than the one before", number)
        if moment_ns > limit_ns:
            raise _fail(
                INVALID_DID, "a versionTime is more than five minutes in the future", number
            )

        # Parameters (spec 3.6.2 step 1, 3.7.1).
        given = entry["parameters"]
        after = _check_parameters(given, active, number, limits)

        # Pre-rotation (spec 3.6.2 step 7, 3.7.6).
        if pre_rotation:
            if "updateKeys" not in given:
                raise _fail(
                    INVALID_DID, "under pre-rotation every entry must set updateKeys", number
                )
            committed = active["nextKeyHashes"]
            if any(_key_hash(key) not in committed for key in given["updateKeys"]):
                raise _fail(
                    INVALID_DID,
                    "an updateKeys key is not committed in the previous nextKeyHashes",
                    number,
                )
            if "nextKeyHashes" not in given:
                raise _fail(
                    INVALID_DID, "under pre-rotation every entry must set nextKeyHashes", number
                )

        # SCID (spec 3.6.2 step 5, 3.7.2).
        if number == 1:
            if given["scid"] != scid:
                raise _fail(INVALID_DID, "the log's scid is not the DID's SCID", number)
            _check_scid(entry, scid)

        # Entry hash (spec 3.6.2 step 3, 3.7.3).
        body = {k: v for k, v in entry.items() if k != "proof"}
        body["versionId"] = scid if number == 1 else previous_id
        if _jcs_hash(body) != pieces[1]:
            raise _fail(INVALID_DID, "the entry hash does not match the entry", number)

        # Proofs by an authorized key (spec 3.6.2 step 2, 3.7.4, 3.7.5).
        if number == 1 or pre_rotation:
            authorized = list(given["updateKeys"])
        else:
            authorized = list(active["updateKeys"])
        _check_proofs(entry, authorized, number)

        # The state's id (spec 3.6.2 step 6).
        state_id = _check_state_id(entry["state"], scid, first_id, after["portable"], number)
        if first_id is None:
            first_id = state_id
        if state_id == did.did:
            matches += 1

        active = after
        after_each.append(after)
        times.append(moment_ns)
        previous_id = version_id
        previous_ns = moment_ns

    if matches == 0:
        raise _fail(INVALID_DID, "no entry's state id is the DID being resolved")
    return _Verified(entries=entries, after=after_each, times=times)


def _version_number(version_id: str) -> Optional[int]:
    head = version_id.split("-", 1)[0]
    if "-" not in version_id or not re.fullmatch(r"[1-9][0-9]{0,8}", head, re.ASCII):
        return None
    return int(head)


def _check_seen(verified: _Verified, seen_version_id: str) -> None:
    """The version remembered from an earlier resolution is still in the log
    (spec 4, "Truncation or withholding of log entries" and "split view")."""
    seen_number = _version_number(seen_version_id)
    if seen_number is None:
        raise ValueError("seen_version_id is not a did:webvh versionId")
    if seen_number > len(verified.entries):
        raise _fail(INVALID_DID, "the DID log is older than a version seen before")
    if verified.entries[seen_number - 1]["versionId"] != seen_version_id:
        raise _fail(INVALID_DID, "the DID log does not include a version seen before")


def _select(
    verified: _Verified,
    version_id: Optional[str],
    version_time: Optional[Union[str, datetime]],
    version_number: Optional[int],
) -> int:
    """The index of the entry a query names, else of the last entry."""
    entries = verified.entries
    if version_id is not None:
        for index, entry in enumerate(entries):
            if entry["versionId"] == version_id:
                return index
        raise _fail(NOT_FOUND, "no entry has that versionId")
    if version_number is not None:
        if 1 <= version_number <= len(entries):
            return version_number - 1
        raise _fail(NOT_FOUND, "no entry has that version number")
    if version_time is not None:
        if isinstance(version_time, datetime):
            wanted = timefmt.datetime_to_ns(version_time)
        else:
            try:
                wanted = timefmt.parse_protocol_time_ns(version_time)
            except timefmt.ProtocolTimeError:
                raise _fail(INVALID_DID, "the versionTime query is not a valid time") from None
        found = None
        for index, moment in enumerate(verified.times):
            if moment <= wanted:
                found = index
        if found is None:
            raise _fail(NOT_FOUND, "the DID did not exist at that time")
        return found
    return len(entries) - 1


def verify_did_webvh_log(
    did: str,
    log_bytes: bytes,
    *,
    now: Optional[datetime] = None,
    version_id: Optional[str] = None,
    version_time: Optional[Union[str, datetime]] = None,
    version_number: Optional[int] = None,
    limits: Optional[WebvhLimits] = None,
    seen_version_id: Optional[str] = None,
) -> WebvhResolution:
    """Verify a did:webvh log you already hold and resolve one version of it.

    Pure and offline: nothing is fetched. Every entry is checked, in the
    order the module docstring lists (spec 3.6.2, "Read (Resolve)"), and any
    failure refuses the whole log.

    Args:
      did: the DID being resolved (a bare did:webvh DID).
      log_bytes: the ``did.jsonl`` bytes.
      now: the resolver's time (an aware datetime); the current time when
        None. No versionTime may be more than five minutes after it.
      version_id: resolve the entry with exactly this versionId.
      version_time: resolve the entry active at this time (the last entry
        whose versionTime is at or before it): a protocol-time string or an
        aware datetime.
      version_number: resolve the entry with this version number.
      limits: size and count limits (``WebvhLimits()`` when None).
      seen_version_id: the latest versionId seen for this DID before. The log
        must still contain it, so a log rolled back or forked since is refused.

    Returns:
      The resolution: the selected state as a DID document, and metadata.

    Raises:
      DIDWebVHError: the DID or the log is refused (see the module docstring
        for the codes), a query names no entry (``notFound``), or the selected
        version is the deactivated one (``deactivated``).
      TypeError: an argument has the wrong type.
      ValueError: more than one query, or a malformed ``seen_version_id``.
    """
    return _verify_log(
        did,
        log_bytes,
        now=now,
        version_id=version_id,
        version_time=version_time,
        version_number=version_number,
        limits=limits,
        seen_version_id=seen_version_id,
        deadline=None,
    )


def _verify_log(
    did: str,
    log_bytes: bytes,
    *,
    now: Optional[datetime],
    version_id: Optional[str],
    version_time: Optional[Union[str, datetime]],
    version_number: Optional[int],
    limits: Optional[WebvhLimits],
    seen_version_id: Optional[str],
    deadline: Optional[float],
) -> WebvhResolution:
    """:func:`verify_did_webvh_log`, with the resolution's deadline (a
    ``time.monotonic`` value, or None) checked after the lines are read and
    before each entry."""
    parsed = parse_did_webvh(did)
    if not isinstance(log_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("log_bytes must be bytes")
    if limits is None:
        limits = WebvhLimits()
    elif not isinstance(limits, WebvhLimits):
        raise TypeError("limits must be a WebvhLimits")
    queries = [q for q in (version_id, version_time, version_number) if q is not None]
    if len(queries) > 1:
        raise ValueError("give at most one of version_id, version_time and version_number")
    if version_id is not None and not isinstance(version_id, str):
        raise TypeError("version_id must be a string")
    if version_number is not None and (
        isinstance(version_number, bool) or not isinstance(version_number, int)
    ):
        raise TypeError("version_number must be an int")
    if version_time is not None and not isinstance(version_time, (str, datetime)):
        raise TypeError("version_time must be a string or a datetime")
    if seen_version_id is not None and not isinstance(seen_version_id, str):
        raise TypeError("seen_version_id must be a string")
    now_ns = timefmt.datetime_to_ns(timefmt.resolve_now(now))

    entries = _read_log(bytes(log_bytes), limits)
    verified = _verify_entries(parsed, entries, now_ns, limits, deadline)
    if seen_version_id is not None:
        _check_seen(verified, seen_version_id)
    index = _select(verified, version_id, version_time, version_number)

    last = verified.after[-1]
    if index == len(entries) - 1 and last["deactivated"]:
        error = _fail(DEACTIVATED, "the DID is deactivated")
        # The whole log verified, so its latest version is known: a caller
        # records it, and a log from before the deactivation is then refused.
        error.latest_version_id = entries[-1]["versionId"]
        raise error
    selected = entries[index]
    metadata = {
        "versionId": selected["versionId"],
        "versionTime": selected["versionTime"],
        "created": entries[0]["versionTime"],
        "updated": entries[-1]["versionTime"],
        "scid": parsed.scid,
        "portable": last["portable"],
        "deactivated": last["deactivated"],
        "ttl": str(last["ttl"]),
        "witness": copy.deepcopy(last["witness"]),
        "watchers": list(last["watchers"]),
    }
    return WebvhResolution(
        document=did_web.DIDDocument.from_json(copy.deepcopy(selected["state"])),
        metadata=metadata,
        version_number=index + 1,
        latest_version_id=entries[-1]["versionId"],
    )


# =============================================================================
# The highest version seen, per DID
# =============================================================================


class MemoryVersionRecord:
    """Remembers the latest versionId resolved for each DID, in memory.

    Give it to :func:`resolve_did_webvh_sync` as ``record``: a later log that
    no longer holds that version (served truncated, or forked) is refused.
    Make one and keep it for as long as the program runs; a new record each
    time remembers nothing. The verifiers already keep one,
    :data:`DEFAULT_RECORD`. Any object with the same ``get`` and ``put``
    methods works (a shared store, for several servers).

    It holds up to ``max_dids`` DIDs. When it is full, the DID used least
    recently is forgotten first. A pinned DID (:meth:`pin`; the verifiers pin
    every did:webvh trusted root) is never forgotten and does not count
    toward ``max_dids``.
    """

    def __init__(self, max_dids: int = 65536) -> None:
        if isinstance(max_dids, bool) or not isinstance(max_dids, int) or max_dids < 1:
            raise ValueError("max_dids must be a positive whole number")
        self._max = max_dids
        self._seen: "OrderedDict[str, str]" = OrderedDict()  # least recently used first
        self._pinned: Dict[str, Optional[str]] = {}
        self._lock = threading.Lock()

    def get(self, did: str) -> Optional[str]:
        """The latest versionId recorded for ``did``, or None."""
        with self._lock:
            if did in self._pinned:
                return self._pinned[did]
            version_id = self._seen.get(did)
            if version_id is not None:
                self._seen.move_to_end(did)
            return version_id

    def put(self, did: str, version_id: str) -> None:
        """Record ``version_id`` as the latest version of ``did``. A version
        number lower than the one recorded is ignored."""
        number = _version_number(version_id)
        if number is None:
            raise ValueError("not a did:webvh versionId")
        with self._lock:
            if did in self._pinned:
                current = self._pinned[did]
                if current is None or (_version_number(current) or 0) <= number:
                    self._pinned[did] = version_id
                return
            current = self._seen.get(did)
            if current is None or (_version_number(current) or 0) <= number:
                self._seen[did] = version_id
            self._seen.move_to_end(did)
            while len(self._seen) > self._max:
                self._seen.popitem(last=False)  # the DID used least recently

    def pin(self, did: str) -> None:
        """Never forget ``did`` (a trusted root), whatever else is recorded."""
        if not isinstance(did, str):
            raise TypeError("did must be a string")
        with self._lock:
            if did not in self._pinned:
                self._pinned[did] = self._seen.pop(did, None)


#: The record of the highest version seen that :func:`vouch.verify`,
#: :class:`vouch.verifier.Verifier` (sync and async),
#: :func:`vouch.verifier.verify_delegation_chain` and status list checks use
#: unless they are given their own (``did_webvh_record=``) or told to keep
#: none (``did_webvh_record=False``). One per process.
DEFAULT_RECORD = MemoryVersionRecord()


class _StateCache:
    """Verified resolutions the verifiers reuse, per DID, for at most
    :data:`MAX_CACHE_SECONDS` and never longer than the log's ttl asks (a ttl
    of 0 is never kept). Bounded: the DID used least recently goes first."""

    def __init__(self, max_dids: int = 1024) -> None:
        self._max = max_dids
        self._items: "OrderedDict[str, Tuple[float, WebvhResolution]]" = OrderedDict()
        self._lock = threading.Lock()

    def get(self, did: str) -> Optional[WebvhResolution]:
        with self._lock:
            item = self._items.get(did)
            if item is None:
                return None
            if time.monotonic() >= item[0]:
                del self._items[did]
                return None
            self._items.move_to_end(did)
            return item[1]

    def put(self, did: str, resolution: WebvhResolution) -> None:
        try:
            seconds = min(MAX_CACHE_SECONDS, int(resolution.metadata["ttl"]))
        except (KeyError, TypeError, ValueError):
            seconds = 0
        with self._lock:
            self._items.pop(did, None)
            if seconds <= 0:
                return
            self._items[did] = (time.monotonic() + seconds, resolution)
            while len(self._items) > self._max:
                self._items.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


_STATES = _StateCache()


# =============================================================================
# Fetching and resolving
# =============================================================================

_ACCEPT = "text/jsonl, application/jsonl, application/json"


def _fetch_log(url: str, deadline: float, max_bytes: int, verify_ssl: bool) -> bytes:
    """GET the log through vouch.net.ssrf: https only, public addresses only, the
    connection pinned to a checked address, no redirects, one deadline and a
    byte cap (Content-Length first).

    Raises:
      DIDWebVHError: ``notFound`` (HTTP 404 or 410), ``tooLarge``,
        ``timeout`` or ``fetchFailed`` (any other failure, a host that is not
        public included).
    """
    try:
        return ssrf._fetch(
            url,
            deadline=deadline,
            max_bytes=max_bytes,
            max_redirects=0,
            accept=_ACCEPT,
            verify=verify_ssl,
        )
    except ssrf.SSRFError as e:
        raise _fail(FETCH_FAILED, "the DID log host does not resolve to a public address") from e
    except ssrf.FetchError as e:
        text = str(e)
        if text.startswith(("HTTP 404 ", "HTTP 410 ")):
            raise _fail(NOT_FOUND, "the DID log was not found") from e
        if "larger than" in text:
            raise _fail(TOO_LARGE, "the DID log is larger than the limit") from e
        if "took longer than" in text:
            raise _fail(TIMEOUT, "fetching the DID log took too long") from e
        raise _fail(FETCH_FAILED, "the DID log could not be fetched") from e


def _checked_limits(limits: Optional[WebvhLimits]) -> WebvhLimits:
    if limits is None:
        return WebvhLimits()
    if not isinstance(limits, WebvhLimits):
        raise TypeError("limits must be a WebvhLimits")
    return limits


def _checked_timeout(timeout: Any) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise TypeError("timeout must be a number of seconds")
    seconds = float(timeout)
    if not seconds > 0 or seconds == float("inf"):
        raise ValueError("timeout must be a positive number of seconds")
    return seconds


def _checked_fetch(fetch: Any) -> Optional[Callable[[str], Any]]:
    if fetch is not None and not callable(fetch):
        raise TypeError("fetch must be a function that takes the log's URL and returns its bytes")
    return fetch


def _fetched_body(body: Any, started: float, timeout: float, max_bytes: int) -> bytes:
    """What a caller's fetcher returned, held to the same rules as the
    built-in fetch: within the deadline, bytes, no larger than the limit.

    Raises:
      DIDWebVHError: ``timeout``, ``fetchFailed`` (not bytes) or ``tooLarge``.
    """
    if time.monotonic() - started > timeout:
        raise _fail(TIMEOUT, "fetching the DID log took too long")
    if not isinstance(body, (bytes, bytearray, memoryview)):
        raise _fail(FETCH_FAILED, "the DID log could not be fetched")
    body = bytes(body)
    if len(body) > max_bytes:
        raise _fail(TOO_LARGE, "the DID log is larger than the limit")
    return body


def _fetch_through(fetch: Callable[[str], Any], url: str, timeout: float, max_bytes: int) -> bytes:
    """GET the log with the caller's fetcher. A ``DIDWebVHError`` it raises
    keeps its code (``notFound`` for HTTP 404 or 410, say); any other failure
    is ``fetchFailed``. A fetcher cannot be interrupted, so one that returns
    after the deadline is refused with ``timeout``.
    """
    started = time.monotonic()
    try:
        body = fetch(url)
    except DIDWebVHError:
        raise
    except Exception as e:  # noqa: BLE001 - any fetcher failure is a fetch failure
        raise _fail(FETCH_FAILED, "the DID log could not be fetched") from e
    if inspect.isawaitable(body):
        # An async fetcher belongs to resolve_did_webvh, not to this call.
        close = getattr(body, "close", None)
        if callable(close):
            close()
        raise _fail(FETCH_FAILED, "the DID log could not be fetched")
    return _fetched_body(body, started, timeout, max_bytes)


def _finish(
    did: str,
    body: bytes,
    *,
    deadline: float,
    record: Optional[Any],
    now: Optional[datetime],
    version_id: Optional[str],
    version_time: Optional[Union[str, datetime]],
    version_number: Optional[int],
    limits: WebvhLimits,
) -> WebvhResolution:
    """Verify fetched bytes against the record, inside the deadline, and
    record the log's latest version once it verifies. A log that verifies
    but ends in a deactivation is recorded too, before it is refused, so a
    copy of the log from before the deactivation is refused later."""
    seen = record.get(did) if record is not None else None
    try:
        result = _verify_log(
            did,
            body,
            now=now,
            version_id=version_id,
            version_time=version_time,
            version_number=version_number,
            limits=limits,
            seen_version_id=seen,
            deadline=deadline,
        )
    except DIDWebVHError as e:
        if record is not None and e.latest_version_id is not None:
            _record_latest(record, did, e.latest_version_id)
        raise
    _check_deadline(deadline)
    if record is not None:
        _record_latest(record, did, result.latest_version_id)
    return result


def _record_latest(record: Any, did: str, version_id: str) -> None:
    """Record ``version_id`` for ``did`` unless the record already holds a
    later version (another verifier sharing the record may have put one
    since this one read it). A shared record should also make its own
    ``put`` keep the higher version, as :class:`MemoryVersionRecord` does."""
    current = record.get(did)
    if current is not None and (_version_number(current) or 0) > (_version_number(version_id) or 0):
        return
    record.put(did, version_id)


def resolve_did_webvh_sync(
    did: str,
    *,
    timeout: float = 10.0,
    verify_ssl: bool = True,
    now: Optional[datetime] = None,
    version_id: Optional[str] = None,
    version_time: Optional[Union[str, datetime]] = None,
    version_number: Optional[int] = None,
    limits: Optional[WebvhLimits] = None,
    record: Optional[Any] = None,
    fetch: Optional[Callable[[str], bytes]] = None,
) -> WebvhResolution:
    """Fetch a did:webvh DID's log and resolve it (spec 3.6.2).

    The DID is checked first (:func:`parse_did_webvh`), so a bad DID is
    refused before anything is fetched. The log is fetched once, from the URL
    :func:`did_webvh_to_url` names, with no redirects; ``did-witness.json``
    and watchers are never fetched. Then :func:`verify_did_webvh_log` runs on
    the bytes. Fetching and verifying share one deadline, checked again
    before each entry.

    Args:
      did: the DID.
      timeout: the most seconds the whole resolution may take.
      verify_ssl: verify the server's certificate (leave on outside tests).
      now, version_id, version_time, version_number, limits: as for
        :func:`verify_did_webvh_log`.
      record: optional :class:`MemoryVersionRecord` (or anything with its
        ``get``/``put``): the version seen before must still be in the log,
        and the log's latest version is recorded after it verifies. Keep one
        record and pass it every time.
      fetch: optional ``fetch(url) -> bytes`` that gets the log instead of
        the built-in HTTPS fetch (a local file, a cache, a test). Its answer
        must come back within ``timeout`` and be no larger than
        ``limits.max_bytes``. It may raise :class:`DIDWebVHError` to report
        its own code; any other exception is ``fetchFailed``.

    Returns:
      The resolution.

    Raises:
      DIDWebVHError: as for :func:`verify_did_webvh_log`, plus ``notFound``,
        ``tooLarge``, ``timeout`` and ``fetchFailed`` for the fetch.
      TypeError, ValueError: a bad ``timeout``, ``limits`` or ``fetch``.
    """
    started = time.monotonic()
    url = did_webvh_to_url(did)
    limits = _checked_limits(limits)
    seconds = _checked_timeout(timeout)
    fetch = _checked_fetch(fetch)
    if fetch is None:
        body = _fetch_log(url, seconds, limits.max_bytes, verify_ssl)
    else:
        body = _fetch_through(fetch, url, seconds, limits.max_bytes)
    return _finish(
        did,
        body,
        deadline=started + seconds,
        record=record,
        now=now,
        version_id=version_id,
        version_time=version_time,
        version_number=version_number,
        limits=limits,
    )


async def resolve_did_webvh(
    did: str,
    *,
    timeout: float = 10.0,
    verify_ssl: bool = True,
    now: Optional[datetime] = None,
    version_id: Optional[str] = None,
    version_time: Optional[Union[str, datetime]] = None,
    version_number: Optional[int] = None,
    limits: Optional[WebvhLimits] = None,
    record: Optional[Any] = None,
    fetch: Optional[Callable[[str], Any]] = None,
) -> WebvhResolution:
    """:func:`resolve_did_webvh_sync` for async code. The fetch and the
    checks run on a worker thread (the pool did:web resolution uses), so they
    never hold up the event loop.

    ``fetch`` may be a plain function or an ``async`` one. Either way the
    deadline is enforced while it runs: one that has not answered within
    ``timeout`` is ``timeout``.
    """
    loop = asyncio.get_running_loop()
    pool = did_web._fetch_pool()
    if fetch is None:
        return await loop.run_in_executor(
            pool,
            functools.partial(
                resolve_did_webvh_sync,
                did,
                timeout=timeout,
                verify_ssl=verify_ssl,
                now=now,
                version_id=version_id,
                version_time=version_time,
                version_number=version_number,
                limits=limits,
                record=record,
            ),
        )
    started = time.monotonic()
    url = did_webvh_to_url(did)
    limits = _checked_limits(limits)
    seconds = _checked_timeout(timeout)
    fetch = _checked_fetch(fetch)

    async def get() -> Any:
        if inspect.iscoroutinefunction(fetch):
            answer = fetch(url)
        else:
            answer = await loop.run_in_executor(pool, fetch, url)
        if inspect.isawaitable(answer):
            answer = await answer
        return answer

    try:
        body = await asyncio.wait_for(get(), timeout=seconds)
    except DIDWebVHError:
        raise
    except asyncio.TimeoutError:
        raise _fail(TIMEOUT, "fetching the DID log took too long") from None
    except Exception as e:  # noqa: BLE001 - any fetcher failure is a fetch failure
        raise _fail(FETCH_FAILED, "the DID log could not be fetched") from e
    body = _fetched_body(body, started, seconds, limits.max_bytes)
    return await loop.run_in_executor(
        pool,
        functools.partial(
            _finish,
            did,
            body,
            deadline=started + seconds,
            record=record,
            now=now,
            version_id=version_id,
            version_time=version_time,
            version_number=version_number,
            limits=limits,
        ),
    )


def _resolve_for_verifier(
    did: str,
    *,
    timeout: float,
    record: Optional[Any] = None,
    fetch: Optional[Callable[[str], Any]] = None,
) -> WebvhResolution:
    """The latest state of a did:webvh DID, for credential verification.

    A state fetched over HTTPS is kept and reused for :data:`MAX_CACHE_SECONDS`
    at most, and never longer than the log's ``ttl`` (0: never kept), so a
    busy verifier does not fetch and check the same log for every credential.
    A kept state is used only while ``record`` has seen nothing newer for the
    DID. Logs from a caller's ``fetch`` are checked every time.
    """
    if fetch is None:
        cached = _STATES.get(did)
        if cached is not None:
            seen = record.get(did) if record is not None else None
            if seen is None or seen == cached.latest_version_id:
                if record is not None and seen is None:
                    record.put(did, cached.latest_version_id)
                return cached
    result = resolve_did_webvh_sync(did, timeout=timeout, record=record, fetch=fetch)
    if fetch is None:
        _STATES.put(did, result)
    return result


# =============================================================================
# Creating a DID (spec 3.6.1)
# =============================================================================

_CONTEXT = ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"]
# Bytes a did:webvh path segment may hold as they are; the rest are %XX.
_SEGMENT_SAFE = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._")
# A stand-in SCID, so the rest of a DID can be checked before its SCID exists.
_STAND_IN_SCID = "1" * 46


def _did_segment(segment: str) -> str:
    """A path segment written for a did:webvh DID: letters, digits, ``-``,
    ``.`` and ``_`` as they are, every other UTF-8 byte as uppercase ``%XX``."""
    return "".join(
        chr(b) if b in _SEGMENT_SAFE else "%{:02X}".format(b) for b in segment.encode("utf-8")
    )


def _location(domain: str, path: Optional[Union[str, Sequence[str]]] = None) -> str:
    """The part of a did:webvh DID after its SCID, for a domain (``host`` or
    ``host:port``) and an optional path, checked by :func:`parse_did_webvh`'s
    rules.

    Raises:
      TypeError: ``domain`` or ``path`` is not text.
      DIDWebVHError: the domain or path breaks a did:webvh rule (the code
        and text say which).
    """
    if not isinstance(domain, str):
        raise TypeError("domain must be a string, such as example.com")
    host, colon, port = domain.partition(":")
    component = host.lower() + ("%3A" + port if colon else "")
    _parse_domain(component)  # a "/", "?" or "#" here is part of no domain
    if path is None:
        segments: List[str] = []
    elif isinstance(path, str):
        trimmed = path.strip("/")
        segments = trimmed.split("/") if trimmed else []
    else:
        segments = list(path)
        if not all(isinstance(segment, str) for segment in segments):
            raise TypeError("path must be a string or a list of strings")
    location = ":".join([component] + [_did_segment(segment) for segment in segments])
    parse_did_webvh(PREFIX + _STAND_IN_SCID + ":" + location)
    return location


def _private_key_from_jwk(text: str) -> Any:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from jwcrypto import jwk
    from jwcrypto.common import base64url_decode

    try:
        key = jwk.JWK.from_json(text)
        if key.get("kty") != "OKP" or key.get("crv") != "Ed25519" or not key.get("d"):
            raise ValueError("not a private Ed25519 JWK")
        return Ed25519PrivateKey.from_private_bytes(base64url_decode(key.get("d")))
    except Exception as e:  # noqa: BLE001 - one plain error for any bad key text
        raise ValueError("the key is not a private Ed25519 JWK") from e


def _signing_key(key: Any) -> Tuple[str, Callable[[bytes], Any]]:
    """The Ed25519 Multikey and a ``sign(signing_input)`` function for a key
    given as an ``Ed25519PrivateKey``, a :class:`vouch.Signer` (one made with
    ``Signer.from_backend`` too), a :class:`vouch.keys.KeyPair` or a private
    Ed25519 JWK string."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.signer import Signer

    if isinstance(key, Ed25519PrivateKey):
        return multikey.encode_ed25519_public(raw_public_key(key.public_key())), key.sign
    if isinstance(key, Signer):
        inner = key._credential_signer()
        if isinstance(inner, Ed25519PrivateKey):
            return _signing_key(inner)
        return key.get_public_key_multikey(), inner
    text = getattr(key, "private_key_jwk", key)
    if isinstance(text, str):
        return _signing_key(_private_key_from_jwk(text))
    raise TypeError(
        "the key must be an Ed25519PrivateKey, a vouch Signer, a KeyPair or a private "
        "Ed25519 JWK string"
    )


def _first_entry(did: str, scid: str, update_key: str, version_time: str) -> Dict[str, Any]:
    """The first log entry, without its proof, for ``did`` (which may hold
    the ``{SCID}`` placeholder, with ``scid`` the placeholder too). Its
    versionId is the SCID, which is what the first entry hash chains to."""
    return {
        "versionId": scid,
        "versionTime": version_time,
        "parameters": {
            "method": METHOD,
            "scid": scid,
            "updateKeys": [update_key],
            "portable": False,
        },
        "state": {
            "@context": list(_CONTEXT),
            "id": did,
            "verificationMethod": [
                {
                    "id": did + "#key-1",
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": update_key,
                }
            ],
            "authentication": [did + "#key-1"],
            "assertionMethod": [did + "#key-1"],
        },
    }


def create_log(
    private_key_or_signer: Any,
    domain: str,
    path: Optional[Union[str, Sequence[str]]] = None,
    now: Optional[datetime] = None,
) -> Tuple[str, bytes]:
    """Create a new did:webvh DID for an Ed25519 key, with its log (spec
    3.6.1, "Create (Register)").

    The log has one entry. Its parameters are ``method`` ``did:webvh:1.0``,
    the SCID, ``updateKeys`` (the key's Multikey) and ``portable: false``.
    Its state is a DID document that lists the same key as ``<did>#key-1``,
    with the DID as its controller, under ``authentication`` and
    ``assertionMethod``, so credentials a :class:`vouch.Signer` makes for the
    DID verify against it. The entry is signed with the key
    (``eddsa-jcs-2022``, :func:`vouch.crypto.data_integrity.hash_data`), and the
    finished log is checked with :func:`verify_did_webvh_log` before it is
    returned.

    Host the bytes at :func:`did_webvh_to_url` of the DID. The same key,
    domain, path and ``now`` always give the same DID and the same bytes.
    Updating the log later (new keys, pre-rotation, deactivation) is done
    with the DIF did:webvh tools; the entry that adds a version must be
    signed by this key.

    Args:
      private_key_or_signer: an ``Ed25519PrivateKey``, a :class:`vouch.Signer`
        (its DID is not used), a :class:`vouch.keys.KeyPair` or a private
        Ed25519 JWK string.
      domain: where the log is hosted: ``example.com``, or
        ``example.com:8443`` with a port. It follows the did:webvh domain
        rules (two or more labels, ASCII ``xn--`` form, no IP address, not
        ``localhost``).
      path: optional path segments, as a list (``["dids", "issuer"]``) or a
        string (``"dids/issuer"``). Without one the log goes under
        ``/.well-known/``.
      now: the entry's versionTime (an aware datetime, cut to whole
        seconds); the current time when None.

    Returns:
      ``(did, log_bytes)``: the new DID and the ``did.jsonl`` contents.

    Raises:
      DIDWebVHError: the domain or path breaks a did:webvh rule.
      TypeError: an argument has the wrong type.
      ValueError: the key is not a usable Ed25519 key.
    """
    from vouch.crypto import data_integrity

    location = _location(domain, path)
    update_key, sign = _signing_key(private_key_or_signer)
    moment = timefmt.resolve_now(now).astimezone(timezone.utc).replace(microsecond=0)
    # Four-digit years always: strftime writes year 1 as "1" on some systems.
    version_time = (
        f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}T"
        f"{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}Z"
    )

    template = f"{PREFIX}{SCID_PLACEHOLDER}:{location}"
    scid = _jcs_hash(_first_entry(template, SCID_PLACEHOLDER, update_key, version_time))
    did = f"{PREFIX}{scid}:{location}"
    entry = _first_entry(did, scid, update_key, version_time)
    entry["versionId"] = "1-" + _jcs_hash(entry)
    proof: Dict[str, Any] = {
        "type": PROOF_TYPE,
        "cryptosuite": CRYPTOSUITE,
        "verificationMethod": f"did:key:{update_key}#{update_key}",
        "created": version_time,
        "proofPurpose": PROOF_PURPOSE,
    }
    signature = sign(data_integrity.hash_data(entry, proof))
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        raise ValueError("the signing key gave no Ed25519 signature")
    proof["proofValue"] = "z" + multikey._b58encode(bytes(signature))
    entry["proof"] = [proof]
    log_bytes = (json.dumps(entry, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
        "utf-8"
    )
    verify_did_webvh_log(did, log_bytes, now=moment)
    return did, log_bytes
