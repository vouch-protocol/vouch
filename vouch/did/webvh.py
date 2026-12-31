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
import base64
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
from vouch import _forksafe, timefmt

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
    parsed, _url = _parse(did)
    return parsed


def _parse(did: Any) -> Tuple[DIDWebVH, str]:
    """:func:`parse_did_webvh` in the core, with the log URL."""
    from vouch import _corecall

    if not isinstance(did, str) or not did.startswith(PREFIX):
        raise _fail(INVALID_DID, "not a did:webvh DID")
    # A lone surrogate has no UTF-8 form to hand over; no rule allows any
    # non-ASCII character where it can stand, so U+FFFD gets the same answer.
    text = "".join("\ufffd" if "\ud800" <= c <= "\udfff" else c for c in did)
    out = _corecall.call("parse_did_webvh", {"did": text})
    if "error" in out:
        raise _fail(out["error"]["code"], out["error"]["text"])
    return (
        DIDWebVH(
            did=did,
            scid=out["scid"],
            host=out["host"],
            port=out["port"],
            path=tuple(out["path"]),
        ),
        out["url"],
    )


def is_did_webvh(did: Any) -> bool:
    """True when ``did`` is a string that starts with ``did:webvh:``."""
    return isinstance(did, str) and did.startswith(PREFIX)


def _log_url(parsed: DIDWebVH) -> str:
    return _parse(parsed.did)[1]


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
    return _parse(did)[1]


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


def _check_deadline(deadline: Optional[float]) -> None:
    """Refuse once the resolution's deadline (a ``time.monotonic`` value) has
    passed. None means no deadline (offline verification)."""
    if deadline is not None and time.monotonic() > deadline:
        raise _fail(TIMEOUT, "resolving the DID took too long")


def _version_number(version_id: str) -> Optional[int]:
    head = version_id.split("-", 1)[0]
    if "-" not in version_id or not re.fullmatch(r"[1-9][0-9]{0,8}", head, re.ASCII):
        return None
    return int(head)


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
    ``time.monotonic`` value, or None) checked before and after the core
    verifies the log. Every rule of the log runs in the Rust core
    (``verify_did_webvh_log``)."""
    from vouch import _corecall

    parse_did_webvh(did)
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
    options: Dict[str, Any] = {
        "limits": {
            "maxBytes": limits.max_bytes,
            "maxEntries": limits.max_entries,
            "maxLineBytes": limits.max_line_bytes,
            "maxProofs": limits.max_proofs,
            "maxUpdateKeys": limits.max_update_keys,
            "maxNextKeyHashes": limits.max_next_key_hashes,
        }
    }
    if version_id is not None:
        options["versionId"] = version_id
    if version_number is not None:
        options["versionNumber"] = version_number
    if version_time is not None:
        options["versionTime"] = (
            _time_text(version_time) if isinstance(version_time, datetime) else version_time
        )
    if seen_version_id is not None:
        options["seenVersionId"] = seen_version_id
    request = {
        "did": did,
        "logB64": base64.b64encode(bytes(log_bytes)).decode("ascii"),
        "now": _time_text(timefmt.resolve_now(now)),
        "options": options,
        "withLatestVersionId": True,
    }
    _check_deadline(deadline)
    try:
        out = _corecall.call("verify_did_webvh_log", request)
    except _corecall.CoreError as exc:
        text = _corecall.message(exc)
        if text == "seenVersionId is not a did:webvh versionId":
            text = "seen_version_id is not a did:webvh versionId"
        raise ValueError(text) from None
    _check_deadline(deadline)
    if "error" in out:
        error = _fail(out["error"]["code"], out["error"]["text"], out["error"]["entry"])
        if error.code == DEACTIVATED:
            # The whole log verified, so its latest version is known: a caller
            # records it, and a log from before the deactivation is then refused.
            error.latest_version_id = out.get("latestVersionId")
        raise error
    return WebvhResolution(
        document=did_web.DIDDocument.from_json(out["document"]),
        metadata=out["metadata"],
        version_number=out["versionNumber"],
        latest_version_id=out["latestVersionId"],
    )


def _time_text(moment: datetime) -> str:
    """An aware datetime as a protocol time, to the microsecond."""
    u = timefmt.require_aware(moment)
    return (
        f"{u.year:04d}-{u.month:02d}-{u.day:02d}T{u.hour:02d}:{u.minute:02d}:"
        f"{u.second:02d}.{u.microsecond:06d}Z"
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
        _forksafe.track(self)

    def _after_fork(self) -> None:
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
        _forksafe.track(self)

    def _after_fork(self) -> None:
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
            framed=True,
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
    if any(mark in component for mark in "/?#") or ":" in component:
        # A "/", "?" or "#" here is part of no domain.
        raise _fail(INVALID_DID, "the domain holds a character a did:webvh domain cannot")
    parse_did_webvh(PREFIX + _STAND_IN_SCID + ":" + component)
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


def _own_mldsa_public(key: Any) -> Optional[bytes]:
    """The ML-DSA public key that a :class:`vouch.Signer` or a
    :class:`vouch.keys.KeyPair` holds, or None (any other key, or one with
    no ML-DSA key)."""
    from vouch.signer import Signer

    if isinstance(key, Signer):
        if getattr(key, "_mldsa_secret", None) is None and not key.has_saved_mldsa_key():
            return None
        return key.public_key_mldsa()
    pair = getattr(key, "mldsa_keypair", None)
    if callable(pair):
        found = pair()
        return None if found is None else bytes(found[0])
    return None


def _first_entry(
    did: str, scid: str, update_key: str, version_time: str, mldsa_key: Optional[str] = None
) -> Dict[str, Any]:
    """The first log entry, without its proof, for ``did`` (which may hold
    the ``{SCID}`` placeholder, with ``scid`` the placeholder too). Its
    versionId is the SCID, which is what the first entry hash chains to.
    ``mldsa_key`` (an ML-DSA Multikey) is listed as ``#key-2`` too."""
    methods = [did + "#key-1"]
    entry: Dict[str, Any] = {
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
            "assertionMethod": methods,
        },
    }
    if mldsa_key is not None:
        entry["state"]["verificationMethod"].append(
            {
                "id": did + "#key-2",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": mldsa_key,
            }
        )
        methods.append(did + "#key-2")
    return entry


def create_log(
    private_key_or_signer: Any,
    domain: str,
    path: Optional[Union[str, Sequence[str]]] = None,
    now: Optional[datetime] = None,
    mldsa_public_key: Optional[bytes] = None,
    post_quantum: bool = True,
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
      mldsa_public_key: the identity's ML-DSA public key (raw bytes, any
        level), listed as ``#key-2`` for its assertions. Verifiers that read
        the log then require the ML-DSA proof on what the DID signs. Left
        out, it is the ML-DSA key of ``private_key_or_signer`` when that is a
        :class:`vouch.Signer` or a :class:`vouch.keys.KeyPair` holding one.
      post_quantum: list the identity's own ML-DSA key as ``#key-2`` (the
        default). False leaves it out, for an identity that signs with its
        Ed25519 key alone. A ``mldsa_public_key`` given is always listed.

    Returns:
      ``(did, log_bytes)``: the new DID and the ``did.jsonl`` contents.

    Raises:
      DIDWebVHError: the domain or path breaks a did:webvh rule.
      TypeError: an argument has the wrong type.
      ValueError: the key is not a usable Ed25519 key.
    """
    from vouch.crypto import data_integrity

    if post_quantum is not True and post_quantum is not False:
        raise TypeError("post_quantum is True or False")
    location = _location(domain, path)
    update_key, sign = _signing_key(private_key_or_signer)
    if mldsa_public_key is None and post_quantum:
        mldsa_public_key = _own_mldsa_public(private_key_or_signer)
    mldsa_key = None if mldsa_public_key is None else multikey.encode_mldsa_public(mldsa_public_key)
    moment = timefmt.resolve_now(now).astimezone(timezone.utc).replace(microsecond=0)
    # Four-digit years always: strftime writes year 1 as "1" on some systems.
    version_time = (
        f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}T"
        f"{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}Z"
    )

    template = f"{PREFIX}{SCID_PLACEHOLDER}:{location}"
    scid = _jcs_hash(_first_entry(template, SCID_PLACEHOLDER, update_key, version_time, mldsa_key))
    did = f"{PREFIX}{scid}:{location}"
    entry = _first_entry(did, scid, update_key, version_time, mldsa_key)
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
