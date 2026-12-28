"""
Reference resolver for identity-first routing (proof of concept).

This is the piece UDNA needs and the reference SDK does not yet have: a way to
resolve a DID to the agent's current network location, with the mapping signed
by the agent itself. It answers the one question ``did:key`` cannot, "where is
this agent right now," without DNS and without a domain.

The contract is three steps:

  1. **Announce.** An agent publishes a :class:`RouteRecord`, a small object that
     binds its DID to a current endpoint and an expiry, signed by the DID's
     Ed25519 key. Because it is signed, anyone can verify the agent itself
     asserted this route.
  2. **Resolve.** A sender looks up a DID, the registry returns the latest valid
     record, and the sender verifies the signature and the expiry before using
     the endpoint.
  3. **Deliver.** The sender sends to the resolved endpoint.

The lookup here is a single in-memory :class:`RendezvousRegistry`, deliberately
not a distributed hash table. It proves the announce-resolve-verify contract end
to end so the design can be exercised and tested. Swapping the single rendezvous
for a real overlay (a Kademlia DHT, or an existing one like libp2p) is a later
step and does not change this record format or the verification logic, which are
the parts worth pinning down first.

:class:`RendezvousChannel` adapts this resolver to the :class:`UdnaChannel`
protocol, so it drops in behind the rest of the transport stack: resolve the
DID, then deliver the bytes to the registered inbox for that endpoint.
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable, Dict, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch.crypto import jcs
from vouch import timefmt
from vouch.crypto.multikey import _b58decode, _b58encode
from vouch.did.key import ed25519_public_from_did_key, is_did_key
from vouch.profiles.transport.udna import DEFAULT_FACET

ROUTE_RECORD_TYPE = "UdnaRouteRecord"
DEFAULT_TTL_SECONDS = 3600
#: The longest a route record may live (from now). A record signed once with a
#: far expiry could otherwise be replayed for ever.
MAX_TTL_SECONDS = 24 * 3600
#: How many route records (one per DID and facet) a registry holds at most.
DEFAULT_MAX_RECORDS = 100_000
#: How many bytes of route records a registry holds at most (the size of each
#: record's fields plus a fixed allowance per record for the objects holding
#: them).
DEFAULT_MAX_BYTES = 128 * 1024 * 1024
#: The longest endpoint a registry stores, in characters.
MAX_ENDPOINT_LENGTH = 2048
#: The longest facet a registry stores, in characters.
MAX_FACET_LENGTH = 64
#: The longest nonce a registry stores, in characters.
MAX_NONCE_LENGTH = 64
#: How many new route records (for a DID and facet the registry holds nothing
#: for) one announcing source may add per window, by default.
DEFAULT_MAX_NEW_PER_SOURCE = 30
#: The length of that window, in seconds.
DEFAULT_SOURCE_WINDOW_SECONDS = 60.0
#: How many announcing sources a registry tracks at once (the oldest is
#: forgotten first).
MAX_TRACKED_SOURCES = 65_536
#: The fixed allowance per record, in bytes, counted toward ``max_bytes``.
_RECORD_OVERHEAD_BYTES = 512
_SEQ_LOCK = threading.Lock()
_LAST_SEQ = 0


def _next_seq() -> int:
    """A sequence number that grows with every record built in this process
    (microseconds since the epoch, and always above the last one given)."""
    global _LAST_SEQ
    with _SEQ_LOCK:
        _LAST_SEQ = max(time.time_ns() // 1000, _LAST_SEQ + 1)
        return _LAST_SEQ


def route_fingerprint(did: str) -> str:
    """
    The routing key for a DID: ``sha256(did)`` as hex.

    This is the handle an overlay would index on, matching the fingerprint the
    UDNA SDK uses for DHT routing. The identity is the key; no location leaks
    into it.
    """
    return hashlib.sha256(did.encode("utf-8")).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _end_after(seconds: int) -> datetime:
    """Now plus ``seconds``, rounded up to a whole second.

    Protocol times keep whole seconds. Rounding down would let a record end
    sooner than asked: one for 1 second, made at 12:00:00.98, would end 20 ms
    later.
    """
    end = _now() + timedelta(seconds=seconds)
    if end.microsecond:
        end = end.replace(microsecond=0) + timedelta(seconds=1)
    return end


def route_record_size_problem(record: "RouteRecord") -> Optional[str]:
    """Why ``record`` is too large to store, or None.

    The endpoint may be at most :data:`MAX_ENDPOINT_LENGTH` characters, and
    the facet and the nonce at most :data:`MAX_FACET_LENGTH` and
    :data:`MAX_NONCE_LENGTH` characters each.
    """
    if len(record.endpoint) > MAX_ENDPOINT_LENGTH:
        return f"the endpoint is longer than {MAX_ENDPOINT_LENGTH} characters"
    if len(record.facet) > MAX_FACET_LENGTH:
        return f"the facet is longer than {MAX_FACET_LENGTH} characters"
    if len(record.nonce) > MAX_NONCE_LENGTH:
        return f"the nonce is longer than {MAX_NONCE_LENGTH} characters"
    return None


def _record_bytes(record: "RouteRecord") -> int:
    """What one stored record counts toward a registry's ``max_bytes``."""
    size = _RECORD_OVERHEAD_BYTES
    for value in (
        record.did,
        record.endpoint,
        record.facet,
        record.expires,
        record.nonce,
        record.signature or "",
    ):
        size += len(value.encode("utf-8", "surrogatepass"))
    return size


def _format_iso8601(dt: datetime) -> str:
    return timefmt.format_protocol_time(dt)


def _parse_iso8601(value: str) -> datetime:
    """Parse a protocol time with the one strict grammar (vouch.timefmt)."""
    return timefmt.parse_protocol_time(value)


@dataclass
class RouteRecord:
    """
    A signed mapping from a DID to its current endpoint.

    The signature covers everything except itself, so the record is
    tamper-evident and self-authenticating: the verifier recovers the public key
    from the DID and checks that the holder of that key produced this route.
    """

    did: str
    endpoint: str
    facet: str = DEFAULT_FACET
    expires: str = ""
    nonce: str = ""
    signature: Optional[str] = None
    #: A sequence number the DID holder signs. A rendezvous keeps only a record
    #: whose number is above the one it holds, so an older record cannot be put
    #: back. 0 means a legacy record without one.
    seq: int = 0

    def _unsigned(self) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "type": ROUTE_RECORD_TYPE,
            "did": self.did,
            "endpoint": self.endpoint,
            "facet": self.facet,
            "expires": self.expires,
            "nonce": self.nonce,
        }
        if self.seq:
            body["seq"] = self.seq
        return body

    def to_wire(self) -> Dict[str, Any]:
        body = self._unsigned()
        if self.signature is not None:
            body["signature"] = self.signature
        return body

    @classmethod
    def from_wire(cls, data: Dict[str, Any]) -> "RouteRecord":
        """Read a record from its wire form.

        Raises:
          TypeError: ``data`` is not an object, or a field has the wrong type.
          KeyError: ``did`` or ``endpoint`` is missing.
        """
        if not isinstance(data, dict):
            raise TypeError("a route record is a JSON object")
        did = data["did"]
        endpoint = data["endpoint"]
        facet = data.get("facet", DEFAULT_FACET)
        expires = data.get("expires", "")
        nonce = data.get("nonce", "")
        signature = data.get("signature")
        seq = data.get("seq", 0)
        for name, value in (
            ("did", did),
            ("endpoint", endpoint),
            ("facet", facet),
            ("expires", expires),
            ("nonce", nonce),
        ):
            if not isinstance(value, str):
                raise TypeError(f"{name} must be a string")
        if signature is not None and not isinstance(signature, str):
            raise TypeError("signature must be a string")
        if isinstance(seq, bool) or not isinstance(seq, int) or not 0 <= seq < 2**63:
            raise TypeError("seq must be a non-negative integer")
        return cls(
            did=did,
            endpoint=endpoint,
            facet=facet,
            expires=expires,
            nonce=nonce,
            signature=signature,
            seq=seq,
        )

    def is_expired(self, at: Optional[datetime] = None) -> bool:
        """True once ``expires`` has passed. A malformed ``expires`` counts as
        expired; a naive ``at`` is refused (vouch.timefmt.ProtocolTimeError)."""
        if not self.expires:
            return True
        moment = timefmt.resolve_now(at, "at")
        try:
            return moment >= _parse_iso8601(self.expires)
        except timefmt.ProtocolTimeError:
            return True

    def verify(self) -> bool:
        """
        True when the signature is valid, the DID owns the signing key, and the
        record has not expired. Only ``did:key`` is supported here, since the key
        is in the identifier and needs no network lookup. The signature is
        checked in the Rust core with the strict Ed25519 rules, so every SDK
        gives the same answer.
        """
        from vouch.crypto._proofcore import b64, proof_rules

        if self.signature is None or not self.signature.startswith("z"):
            return False
        if not is_did_key(self.did):
            return False
        if self.is_expired():
            return False
        try:
            # A record may not live longer than the cap, so one signed with a
            # far expiry cannot be replayed for ever.
            if (_parse_iso8601(self.expires) - _now()).total_seconds() > MAX_TTL_SECONDS + 60:
                return False
        except timefmt.ProtocolTimeError:
            return False
        try:
            raw_pub = ed25519_public_from_did_key(self.did)
        except ValueError:
            return False
        try:
            sig = _b58decode(self.signature[1:])
            answer = proof_rules(
                "ed25519Verify",
                publicKey=b64(raw_pub),
                message=b64(jcs.canonicalize(self._unsigned())),
                signature=b64(sig),
            )
            return answer["valid"] is True
        except ValueError:
            return False


def build_route_record(
    *,
    did: str,
    endpoint: str,
    private_key: Ed25519PrivateKey,
    facet: str = DEFAULT_FACET,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
) -> RouteRecord:
    """
    Build and sign a :class:`RouteRecord`. The agent calls this to announce
    where it can currently be reached. ``private_key`` must be the Ed25519 key
    behind ``did`` (a ``did:key``).
    """
    if not 0 < ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError(f"ttl_seconds must be between 1 and {MAX_TTL_SECONDS}")
    record = RouteRecord(
        did=did,
        endpoint=endpoint,
        facet=facet,
        expires=_format_iso8601(_end_after(ttl_seconds)),
        nonce=os.urandom(12).hex(),
        seq=_next_seq(),
    )
    sig = private_key.sign(jcs.canonicalize(record._unsigned()))
    record.signature = "z" + _b58encode(sig)
    return record


class RendezvousFullError(ValueError):
    """The registry holds as many route records as it may; a record for a
    new DID and facet cannot be added until older records expire."""


class RendezvousRateLimitError(RendezvousFullError):
    """One announcing source added more new route records in the window
    than the registry allows; it can try again when the window ends."""


class RendezvousRegistry:
    """
    A single in-memory rendezvous point: agents announce signed route records,
    senders resolve them by DID. This is the simplest thing that proves the
    contract; a production deployment replaces it with a real overlay while
    keeping the same record format and verification.

    Memory is bounded three ways:

    * at most ``max_records`` records are held (one per DID and facet), and
      at most ``max_bytes`` bytes of them (each record's fields plus a fixed
      allowance per record). A record whose endpoint, facet or nonce is longer
      than :data:`MAX_ENDPOINT_LENGTH`, :data:`MAX_FACET_LENGTH` or
      :data:`MAX_NONCE_LENGTH` is refused.
    * when a record expires it is dropped, and only its sequence number is
      kept as a floor, until no record signed before it can still be live.
      At most ``max_floors`` floors are kept, in a store of their own. A floor
      is never dropped early: while the floor store is full, an expired record
      stays held (it is never served) and acts as its own floor.
      A floor lives until no record signed before its record can still be
      live: the time the registry first stored that record (the record was
      signed no later) plus :data:`MAX_TTL_SECONDS` and a minute of skew.
      This relies on the DID holder signing records that expire within
      :data:`MAX_TTL_SECONDS` of signing, as :func:`build_route_record` does.
    * when either store is full, a record for a DID and facet the registry
      holds nothing for is refused with :class:`RendezvousFullError`. Records
      already held can still be replaced by newer ones, and a DID and facet
      that holds a floor can always replace its own floor with a newer record.
    * when ``announce`` is told the announcing source (the HTTP app passes the
      client address), one source may add at most ``max_new_per_source`` new
      DIDs and facets per ``source_window_seconds``; more are refused with
      :class:`RendezvousRateLimitError`. Updates to records already held are
      not counted.

    Args:
      max_records: the most route records held at once.
      max_bytes: the most bytes of route records held at once.
      max_floors: the most floors (sequence numbers of dropped records) kept
        at once; defaults to ``max_records``.
      max_new_per_source: the most new DIDs and facets one source may add
        per window.
      source_window_seconds: the length of that window, in seconds.
    """

    def __init__(
        self,
        max_records: int = DEFAULT_MAX_RECORDS,
        *,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_floors: Optional[int] = None,
        max_new_per_source: int = DEFAULT_MAX_NEW_PER_SOURCE,
        source_window_seconds: float = DEFAULT_SOURCE_WINDOW_SECONDS,
    ) -> None:
        if max_records < 1:
            raise ValueError("max_records must be at least 1")
        if max_bytes < 1:
            raise ValueError("max_bytes must be at least 1")
        if max_floors is None:
            max_floors = max_records
        if max_floors < 1:
            raise ValueError("max_floors must be at least 1")
        if max_new_per_source < 1:
            raise ValueError("max_new_per_source must be at least 1")
        if not source_window_seconds > 0:
            raise ValueError("source_window_seconds must be above 0")
        self._max_new_per_source = max_new_per_source
        self._source_window = float(source_window_seconds)
        # source -> (start of its window, new records added in it)
        self._sources: "OrderedDict[str, Tuple[float, int]]" = OrderedDict()
        self._max_records = max_records
        self._max_bytes = max_bytes
        self._max_floors = max_floors
        # (fingerprint, facet) -> RouteRecord
        self._records: Dict[Tuple[str, str], RouteRecord] = {}
        self._bytes = 0
        # (fingerprint, facet) -> epoch seconds the held record was stored
        self._stored_at: Dict[Tuple[str, str], float] = {}
        # (fingerprint, facet) -> (seq of a dropped record, epoch seconds after
        # which no record older than it can still be live)
        self._floors: Dict[Tuple[str, str], Tuple[int, float]] = {}
        self._last_purge = 0.0
        self._last_floor_sweep = 0.0
        self._lock = threading.Lock()

    def __len__(self) -> int:
        """The number of route records held (expired ones until dropped)."""
        return len(self._records)

    @property
    def held_bytes(self) -> int:
        """The bytes the held records count toward ``max_bytes``."""
        return self._bytes

    def _remove_locked(self, key: Tuple[str, str]) -> None:
        record = self._records.pop(key)
        self._stored_at.pop(key, None)
        self._bytes -= _record_bytes(record)

    def _drop_locked(self, key: Tuple[str, str], record: RouteRecord, now: float) -> bool:
        """Drop an expired record, keeping its sequence number as a floor for
        as long as a record signed before it could still be live. When the
        floor store is full the record stays held (as its own floor) and
        False is returned. The lock must be held."""
        if self._records.get(key) is not record:
            return True  # already replaced or dropped
        try:
            expiry = _parse_iso8601(record.expires).timestamp()
        except timefmt.ProtocolTimeError:
            expiry = now
        # A record signed before this one expires at most MAX_TTL_SECONDS
        # (plus the skew allowance) after this one was signed, and this one
        # was signed no later than the registry stored it.
        signed_by = min(expiry, self._stored_at.get(key, expiry))
        until = signed_by + MAX_TTL_SECONDS + 60
        if until > now:
            if (
                key not in self._floors
                and len(self._floors) >= self._max_floors
                and now - self._last_floor_sweep >= 1.0
            ):
                # At most once a second, so a full floor store cannot be made
                # to scan itself on every request.
                self._expire_floors_locked(now)
            if key not in self._floors and len(self._floors) >= self._max_floors:
                return False  # never drop a live floor: keep the record instead
            self._floors[key] = (record.seq, until)
        self._remove_locked(key)
        return True

    def _expire_floors_locked(self, now: float) -> None:
        self._last_floor_sweep = now
        for key, (_seq, until) in list(self._floors.items()):
            if until <= now:
                del self._floors[key]

    def _purge_locked(self, now: float) -> int:
        """Drop every expired record and every floor no live record can be
        under any more. The lock must be held."""
        self._last_purge = now
        self._expire_floors_locked(now)
        removed = 0
        for key, record in list(self._records.items()):
            if record.is_expired() and self._drop_locked(key, record, now):
                removed += 1
        return removed

    def purge_expired(self) -> int:
        """Drop expired records now. Returns how many records were dropped."""
        with self._lock:
            return self._purge_locked(time.time())

    def _charge_source_locked(self, source: str, now: float) -> None:
        """Count one new record against ``source``, or raise
        RendezvousRateLimitError when its window is used up. The lock must
        be held."""
        start, count = self._sources.pop(source, (now, 0))
        if now - start >= self._source_window or now < start:
            start, count = now, 0
        if count >= self._max_new_per_source:
            self._sources[source] = (start, count)
            raise RendezvousRateLimitError(
                "too many new route records from this source; try again later"
            )
        self._sources[source] = (start, count + 1)
        while len(self._sources) > MAX_TRACKED_SOURCES:
            self._sources.popitem(last=False)

    def announce(self, record: RouteRecord, *, source: Optional[str] = None) -> None:
        """
        Store a route record after verifying it. A record that fails
        verification (bad signature, wrong DID, expired, or a lifetime above
        the cap) or whose endpoint, facet or nonce is too long is rejected, so
        the registry never serves a route the DID holder did not sign. A
        record is also rejected unless its sequence number is above the one
        already held for that DID and facet (or the one an expired record left
        behind), so re-posting an older record cannot roll the route back.

        Args:
          record: the signed route record.
          source: who is announcing (for example the client address). When
            given, new DIDs and facets from one source are rate limited.

        Raises:
          RendezvousRateLimitError: ``source`` added too many new DIDs and
            facets in the current window.
          RendezvousFullError: the registry (or its floor store) is full and
            the record is for a DID and facet it does not hold, or the record
            does not fit in the byte budget.
          ValueError: the record is too long, fails verification or is not
            newer.
        """
        too_large = route_record_size_problem(record)
        if too_large is not None:
            raise ValueError(f"route record is too large: {too_large}; not announced")
        if not record.verify():
            raise ValueError("route record failed verification; not announced")
        if record.seq <= 0:
            raise ValueError("route record has no sequence number; not announced")
        key = (route_fingerprint(record.did), record.facet)
        size = _record_bytes(record)
        with self._lock:
            now = time.time()
            held = self._records.get(key)
            floor: Optional[int] = None
            if held is not None:
                floor = held.seq
                if held.is_expired():
                    self._drop_locked(key, held, now)
            elif key in self._floors:
                floor = self._floors[key][0]
            if floor is not None and record.seq <= floor:
                raise ValueError("route record is not newer than the one held; not announced")
            held = self._records.get(key)
            held_size = _record_bytes(held) if held is not None else 0
            if held is None:
                # A key that holds a floor replaces it, so it never needs
                # room in the floor store.
                def _full() -> bool:
                    return len(self._records) >= self._max_records or (
                        key not in self._floors and len(self._floors) >= self._max_floors
                    )

                # A full sweep at most once a second, so a full registry
                # cannot be made to scan itself on every request.
                if (_full() or self._bytes + size > self._max_bytes) and (
                    now - self._last_purge >= 1.0
                ):
                    self._purge_locked(now)
                if _full():
                    raise RendezvousFullError("rendezvous is full; not announced")
            if self._bytes - held_size + size > self._max_bytes:
                raise RendezvousFullError("rendezvous is full; not announced")
            if held is None and source is not None:
                self._charge_source_locked(source, now)
            self._floors.pop(key, None)
            if held is not None:
                self._remove_locked(key)
            self._records[key] = record
            self._stored_at[key] = now
            self._bytes += size

    def _live(self, key: Tuple[str, str]) -> Optional[RouteRecord]:
        record = self._records.get(key)
        if record is None:
            return None
        if record.is_expired():
            with self._lock:
                self._drop_locked(key, record, time.time())
            return None
        return record if record.verify() else None

    def resolve(self, did: str, facet: str = DEFAULT_FACET) -> Optional[str]:
        """
        Return the current endpoint for ``did`` on ``facet``, or ``None`` if the
        DID is unknown or its record has expired. The record is re-verified on
        read, so an entry that aged out is not served (and is dropped).
        """
        record = self._live((route_fingerprint(did), facet))
        return record.endpoint if record is not None else None

    def get(self, fingerprint: str, facet: str = DEFAULT_FACET) -> Optional[RouteRecord]:
        """
        Return the full signed :class:`RouteRecord` indexed under ``fingerprint``
        on ``facet``, re-verified on read, or ``None``. An HTTP rendezvous serves
        by fingerprint (the DID never appears in the request path) and returns
        the whole signed record so the client can verify it for itself.
        """
        return self._live((fingerprint, facet))


# An inbox handler takes a request frame and returns a reply frame.
InboxHandler = Callable[[bytes], Awaitable[bytes]]


class RendezvousChannel:
    """
    A :class:`UdnaChannel` backed by a :class:`RendezvousRegistry`.

    It proves the full identity-first path with no DNS: resolve a ``udna://``
    address to the DID's current endpoint, then deliver the frame to the inbox
    registered for that endpoint. Delivery here is in-process (a registered
    coroutine), which keeps the proof self-contained; a real channel would carry
    the same frame to that endpoint over the network.
    """

    def __init__(self, registry: RendezvousRegistry) -> None:
        self._registry = registry
        self._inboxes: Dict[str, InboxHandler] = {}

    def register_inbox(self, endpoint: str, handler: InboxHandler) -> None:
        """Bind an endpoint string to an in-process handler (the loopback)."""
        self._inboxes[endpoint] = handler

    @staticmethod
    def _split(udna_address: str) -> Tuple[str, str]:
        body = udna_address.split("://", 1)[1] if "://" in udna_address else udna_address
        if "/" in body:
            did, facet = body.rsplit("/", 1)
            return did, facet
        return body, DEFAULT_FACET

    async def reachable(self, udna_address: str) -> bool:
        did, facet = self._split(udna_address)
        endpoint = self._registry.resolve(did, facet)
        return endpoint is not None and endpoint in self._inboxes

    async def exchange(self, udna_address: str, frame: bytes) -> bytes:
        did, facet = self._split(udna_address)
        endpoint = self._registry.resolve(did, facet)
        if endpoint is None:
            raise KeyError(f"no route record for {did} on facet {facet}")
        handler = self._inboxes.get(endpoint)
        if handler is None:
            raise KeyError(f"no inbox registered for endpoint {endpoint}")
        return await handler(frame)

    async def close(self) -> None:
        self._inboxes.clear()
