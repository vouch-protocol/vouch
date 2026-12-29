"""The family view: who made whom under a job card, what each may do, what
each has used, and who is quiet, paused or stopped. For the card's owner
only, and read-only.

The vitals service that counts a card sees every call under it, so it keeps
a small record of the family beside the counter (:class:`FamilyWatch`):
each agent's DID, the agent that made it, whether it is a replica, the
actions its grant allows, the slots it took on each limited line, its
refusals, and when it joined and last called. The core's ``job.family``
turns that record into the tree, each member's state and the growth note,
so every language reads the same answer.

The owner reads it three ways:

- ``POST /family`` with ``{card, read}``: the family now. ``read`` is a
  credential the owner signs for this one read (action ``read_job_family``,
  resource ``family/<card id>``), used once, as for ``/requests``.
- ``POST /family/events`` with the same body: the family as a stream of
  Server-Sent Events, one for each change (a new agent, a count, a
  refusal, a state, a stop, growth), in order. ``vouch job watch`` reads it.
- The page at ``GET /family/view``, on this machine only. ``POST
  /family/code`` (an owner-signed read again) gives a one-time code; the
  link carries it in the URL fragment, which the browser never sends. The
  page trades it once at ``POST /family/session`` for a view token, kept in
  the page's memory, and streams ``GET /family/events`` with it.

Nothing here approves or stops anything: the owner still does that with
signed commands. Unusual growth is shown as information and never refuses a
call. The record is for people to read: the counter's own counts decide
every call.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from collections import OrderedDict, deque
from typing import Any, Callable, Deque, Dict, Iterator, List, Mapping, Optional, Tuple

from vouch.job._rules import rule

logger = logging.getLogger("vouch.vitals")

#: The action and resource prefix of the owner's signed read of a family.
READ_ACTION = "read_job_family"
READ_PREFIX = "family/"
#: How long a one-time code from ``POST /family/code`` may wait to be used.
CODE_SECONDS = 120.0
#: How long a view token lasts. A job card lasts at most 24 hours.
TOKEN_SECONDS = 12 * 3600.0
#: The most codes and view tokens kept at once; the oldest goes first.
MAX_CODES = 32
MAX_TOKENS = 32
#: The most streams open at once, and for one card.
MAX_STREAMS = 16
MAX_STREAMS_PER_CARD = 4
#: The longest one stream stays open, in seconds; then the reader asks again.
MAX_STREAM_SECONDS = 12 * 3600.0
#: The most cards one vitals service keeps a family record for.
MAX_CARDS = 64
#: The most members kept for one card. Calls by more are still counted by
#: the counter; the view says how many it could not show. It keeps one
#: snapshot small enough for the page and quick to build.
MAX_MEMBERS = 5_000
#: The most DIDs past ``MAX_MEMBERS`` told apart for the "not shown" count.
MAX_LEFT_OUT = 100_000
#: The most recent changes kept for a stream that falls behind or comes back.
EVENTS_KEPT = 20_000
#: The most refusal lines written to one card's record file. Past it,
#: refusals are no longer written (they are still shown while the service
#: runs); members, counts and the stop always are, up to ``MAX_LOG_LINES``.
MAX_REFUSAL_LINES = 100_000
MAX_LOG_LINES = 2_000_000
#: A card's record is read back after a restart until this long after the
#: card ended, in seconds.
KEEP_AFTER_END = 7 * 86400
#: A member with no call for this many seconds is quiet.
QUIET_AFTER = 60.0
#: How often a stream looks for state changes, and sends a keepalive.
SWEEP_SECONDS = 1.0
#: How often a sweep reads the counter's store for a stop or a hold.
STORE_READ_SECONDS = 10.0
KEEPALIVE_SECONDS = 15.0
#: The cookie that holds the browser key of a page's view token: one name
#: for each token, so two pages in one browser keep their own.
BROWSER_COOKIE = "vouch_family_browser"
#: The header a page sends a fresh nonce in, each time it connects.
NONCE_HEADER = "x-family-nonce"
_NONCE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def browser_cookie(token: str) -> str:
    """The name of the cookie that holds the browser key of ``token``."""
    return f"{BROWSER_COOKIE}_{_sha(token)[:16]}"


#: How often a stream checks that its reader may still read.
CHECK_SECONDS = 5.0

#: The refusal codes that come only after the call's signatures and chain
#: were checked (the guard's job step). Others are never put on a member.
_COUNTED_REFUSALS = frozenset(
    {
        "job_outside",
        "job_full",
        "job_ask",
        "job_stopped",
        "job_arguments_mismatch",
        "job_no_card",
        "job_card_misplaced",
        "job_wrong_store",
    }
)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _chain_start(digest: str) -> bytes:
    return hashlib.sha256(b"vouch-family-record\x00" + digest.encode("utf-8")).digest()


def _line_text(record: Mapping[str, Any]) -> str:
    return json.dumps(record, separators=(",", ":"), sort_keys=True)


#: What the vitals key signs for a record line comes after this, so the
#: signature is good for nothing else.
RECORD_LINE = b"vouch-family-record-line\x00"


class RecordRefused(ValueError):
    """A family record file that does not check out under the vitals key."""


def _issuer(doc: Mapping[str, Any]) -> Any:
    issuer = doc.get("issuer")
    return issuer.get("id") if isinstance(issuer, Mapping) else issuer


class _Family:
    """The record of one card's family."""

    def __init__(self, digest: str, card: Mapping[str, Any]) -> None:
        from vouch.job._rules import job_of

        self.digest = digest
        self.card = dict(card)
        self.title = str((job_of(self.card) or {}).get("title", ""))[:200]
        self.owner = _issuer(self.card)
        self.lines: List[Dict[str, Any]] = []
        for line in rule("job.lines", card=self.card)["lines"]:
            limit = line.get("max")
            if limit is None and isinstance(line.get("total"), Mapping):
                limit = line["total"].get("max")
            if "max" not in line and "total" not in line and not line.get("ask"):
                continue  # a free line: nothing is counted
            self.lines.append(
                {
                    "keyHex": line["keyHex"],
                    "action": line.get("action"),
                    "counts": line.get("counts"),
                    "limit": limit,
                    "kind": "total" if "total" in line else ("ask" if line.get("ask") else "count"),
                }
            )
        self.known_keys = {line["keyHex"] for line in self.lines}
        self.members: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self.values: Dict[str, set] = {}
        self.totals: Dict[str, int] = {}
        self.sessions: Dict[str, str] = {}
        self.left_out: set = set()
        self.stopped = False
        self.seq = 0
        self.events: Deque[Tuple[int, str, Dict[str, Any]]] = deque(maxlen=EVENTS_KEPT)
        self.states: Dict[str, Tuple[str, Any]] = {}
        self.growth: Optional[Dict[str, Any]] = None
        self.note_last = 0
        self.note_at: Optional[int] = None
        self.lock = threading.RLock()
        self.sweep_lock = threading.Lock()
        self.log_lines = 0
        self.refusal_lines = 0
        self.swept_at = 0.0
        self.store_read_at = 0.0
        self.holds: set = set()
        self.streams = 0
        self.file: Any = None
        self.note_text: Optional[str] = None
        #: The hash chain of the signed record: each line's signature covers
        #: this and the line, so no line can be changed, moved or taken out
        #: from the middle.
        self.chain = _chain_start(digest)
        #: When the page link was used, and when someone tried it again.
        self.viewer: Dict[str, float] = {}
        #: Said when the earlier record was refused or missing.
        self.record_note: Optional[str] = None

    def emit(self, name: str, data: Dict[str, Any]) -> None:
        self.seq += 1
        self.events.append((self.seq, name, data))


#: What the vitals key signs for a line of the heads file comes after this.
HEADS_LINE = b"vouch-family-heads-line\x00"


class _Heads:
    """How long each family record is, and the hash its chain reached, kept
    in a hash-chained file of their own, next to the job counter. Each line
    is signed by the vitals key over the lines before it. A record shorter
    than its head says, or with another head, is refused: cutting lines off
    the end of a record no longer goes unnoticed."""

    def __init__(self, path: str, key: Any, public: Any) -> None:
        self.path = path
        self._key = key
        self._public = public
        self.entries: Dict[str, Tuple[int, str]] = {}
        self._chain = self._start()
        self._file: Any = None
        self._lock = threading.Lock()
        if os.path.exists(path):
            self._read()
            self._compact()

    @staticmethod
    def _start() -> bytes:
        return hashlib.sha256(b"vouch-family-heads\x00").digest()

    def _signed(self, entry: Mapping[str, Any], chain: bytes) -> Tuple[str, bytes]:
        chain = hashlib.sha256(chain + _line_text(entry).encode("utf-8")).digest()
        sig = base64.urlsafe_b64encode(self._key.sign(HEADS_LINE + chain)).decode("ascii")
        line = json.dumps({**entry, "sig": sig.rstrip("=")}, separators=(",", ":"))
        return line + "\n", chain

    def _read(self) -> None:
        from cryptography.exceptions import InvalidSignature

        chain = self._start()
        with open(self.path, "rb") as f:
            for raw in f:
                if not raw.endswith(b"\n"):
                    break  # cut short by a crash; the records it names still check
                try:
                    entry = json.loads(raw.decode("utf-8"))
                    sig_text = entry.pop("sig")
                    sig = base64.urlsafe_b64decode(sig_text + "=" * (-len(sig_text) % 4))
                    name, n, head = entry["f"], entry["n"], entry["h"]
                except (ValueError, KeyError, TypeError, AttributeError):
                    raise RecordRefused(
                        f"the family heads file {self.path} holds a line it did not write"
                    ) from None
                chain = hashlib.sha256(chain + _line_text(entry).encode("utf-8")).digest()
                try:
                    self._public.verify(sig, HEADS_LINE + chain)
                except InvalidSignature:
                    raise RecordRefused(
                        f"the family heads file {self.path} is not signed by this vitals service"
                    ) from None
                if not (isinstance(name, str) and isinstance(n, int) and isinstance(head, str)):
                    raise RecordRefused(f"the family heads file {self.path} holds a bad line")
                self.entries[name] = (n, head)

    def _compact(self) -> None:
        """Write the file again with the last head of each record only."""
        chain = self._start()
        text = []
        for name, (n, head) in sorted(self.entries.items()):
            line, chain = self._signed({"f": name, "n": n, "h": head}, chain)
            text.append(line)
        part = self.path + ".new"
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("".join(text))
        os.replace(part, self.path)
        self._chain = chain

    def note(self, name: str, n: int, head: bytes) -> None:
        """Keep record ``name``'s length and head. Raises OSError."""
        with self._lock:
            if self._file is None:
                fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                self._file = os.fdopen(fd, "a", encoding="utf-8", buffering=1)
            line, chain = self._signed({"f": name, "n": n, "h": head.hex()}, self._chain)
            self._file.write(line)
            self._chain = chain
            self.entries[name] = (n, head.hex())

    def close(self) -> None:
        with self._lock:
            if self._file is not None:
                self._file.close()
                self._file = None


class FamilyWatch:
    """The family record beside a :class:`~vouch.servers.vitals.count.VitalsCounter`.

    It attaches itself as ``counter.family``; the counter tells it of each
    count and stop. Anything it fails at is logged and never changes what
    the counter answers.

    Args:
      counter: the vitals counter.
      folder: where each card's record is kept, one file per card, so a
        restart keeps it. None keeps it in memory only.
      coordinator: the heartbeat coordinator, to show a member whose
        session lapsed as stopped.
      revocation: the vitals service's revocation registry, to show a
        revoked member (and the helpers below it) as stopped.
      quiet_after: seconds without a call after which a member is quiet.
      heads: the file that keeps each record's length and head hash, next
        to the job counter. Default: beside ``folder``.

    Raises:
      RecordRefused: the heads file holds a line this vitals service did
        not write (a ``ValueError``).
    """

    def __init__(
        self,
        counter: Any,
        *,
        folder: Optional[str] = None,
        coordinator: Any = None,
        revocation: Any = None,
        quiet_after: float = QUIET_AFTER,
        heads: Optional[str] = None,
    ) -> None:
        self.counter = counter
        self.folder = folder
        self.coordinator = coordinator
        self.revocation = revocation
        self.quiet_after = float(quiet_after)
        self._cards: "OrderedDict[str, _Family]" = OrderedDict()
        self._lock = threading.Lock()
        self._codes: "OrderedDict[str, Tuple[str, float]]" = OrderedDict()
        self._tokens: "OrderedDict[str, Tuple[str, float, str]]" = OrderedDict()
        self._secrets_lock = threading.Lock()
        self._streams = 0
        self._per_card: Dict[str, int] = {}
        self._reader: Any = None
        self._digests: Dict[str, str] = {}
        self._used_codes: "OrderedDict[str, Tuple[str, float]]" = OrderedDict()
        #: Set when the vitals service shuts down: every open stream ends.
        self.closing = threading.Event()
        # The vitals service's own key signs each line of the record and each
        # answer, so a record or an answer that is not its own never checks out.
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        self._key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(counter._seed))
        self._public = self._key.public_key()
        #: Records refused or missing since the start, by file name.
        self._lost: set = set()
        self._heads: Optional[_Heads] = None
        if folder:
            os.makedirs(folder, mode=0o700, exist_ok=True)
            self._heads = _Heads(
                heads or os.path.normpath(folder) + ".heads.jsonl", self._key, self._public
            )
            self._load()
        counter.family = self

    # -- time ---------------------------------------------------------------------

    def _now(self) -> float:
        return float(self.counter._clock().timestamp())

    # -- the record ---------------------------------------------------------------

    def _digest_of(self, card: Mapping[str, Any]) -> Optional[str]:
        key = _sha(json.dumps(card, sort_keys=True, separators=(",", ":"), default=str))
        found = self._digests.get(key)
        if found is not None:
            return found
        try:
            digest = rule("job.lines", card=dict(card))["cardDigest"]
        except ValueError:
            return None
        if len(self._digests) > 4 * MAX_CARDS:
            self._digests.clear()
        self._digests[key] = digest
        return digest

    def _family(self, digest: str, card: Optional[Mapping[str, Any]]) -> Optional[_Family]:
        with self._lock:
            fam = self._cards.get(digest)
            if fam is not None:
                self._cards.move_to_end(digest)
                return fam
            path = self._path(digest)
            if path is not None and os.path.exists(path):
                # Put aside earlier to make room: read it back from its file.
                try:
                    fam = self._load_file(path)
                except Exception as e:  # noqa: BLE001 - a record that cannot be read
                    logger.warning("vouch vitals: a family record could not be read (%s)", e)
                    fam = None
                if fam is not None and fam.digest == digest:
                    self._keep(fam)
                    return fam
                if os.path.exists(path):
                    return None
            if card is None:
                return None
            try:
                fam = _Family(digest, card)
            except (ValueError, KeyError, TypeError):
                return None
            name = os.path.basename(path) if path is not None else None
            if name is not None and (name in self._lost or self._expected(name) is not None):
                logger.warning(
                    "vouch vitals: the earlier family record of a card did not check out or "
                    "is missing; its family view starts again now"
                )
                fam.record_note = (
                    "The earlier record of this family did not check out or is missing, so "
                    "the family shown starts now."
                )
            self._keep(fam)
            self._write(fam, {"t": "card", "card": fam.card})
            return fam

    def _keep(self, fam: _Family) -> None:
        """Hold ``fam`` in memory; past ``MAX_CARDS``, the one used longest
        ago is put aside (its file keeps it). Call with ``_lock`` held."""
        self._cards[fam.digest] = fam
        self._cards.move_to_end(fam.digest)
        while len(self._cards) > MAX_CARDS:
            _, dropped = self._cards.popitem(last=False)
            with dropped.lock:
                if dropped.file is not None:
                    try:
                        dropped.file.close()
                    except OSError:
                        pass
                    dropped.file = None
                # Nothing more is written from this copy: the card is read
                # back from its file, whole, when it is used again.
                dropped.log_lines = MAX_LOG_LINES

    def _member(
        self, fam: _Family, entry: Mapping[str, Any], at: float
    ) -> Optional[Dict[str, Any]]:
        """The member for ``entry`` (from ``job.familyOf``), added when new."""
        did = entry.get("did")
        if not isinstance(did, str) or not did:
            return None
        found = fam.members.get(did)
        if found is not None:
            return found
        if len(fam.members) >= MAX_MEMBERS:
            if len(fam.left_out) < MAX_LEFT_OUT:
                fam.left_out.add(did)
            return None
        parent = entry.get("parent") if isinstance(entry.get("parent"), str) else None
        may = [a for a in entry.get("may") or [] if isinstance(a, str)][:64]
        member = {
            "did": did,
            "parent": parent,
            "replica": bool(entry.get("replica")),
            "may": may,
            "used": {},
            "refused": 0,
            "seenAt": at,
            "activeAt": at,
        }
        fam.members[did] = member
        fam.emit(
            "member",
            {"did": did, "parent": parent, "replica": member["replica"], "may": may, "seenAt": at},
        )
        self._write(
            fam,
            {
                "t": "m",
                "did": did,
                "parent": parent,
                "replica": member["replica"],
                "may": may,
                "at": at,
            },
        )
        return member

    def counted(
        self,
        credential: Mapping[str, Any],
        checked: Optional[Mapping[str, Any]],
        taken: Optional[Mapping[str, Any]],
        decision: Any,
        live_pass: Any = None,
    ) -> None:
        """The counter checked one call: record who made it, what it used
        and whether it was refused. Only a call whose signatures and chain
        the counter's guard checked reaches a member: an allowed take, or a
        refusal from the job step."""
        from vouch.servers.vitals.count import _root_card

        code = getattr(decision, "code", None)
        allowed_take = isinstance(taken, Mapping) and taken.get("answer") == "allowed"
        refused = not getattr(decision, "allowed", False) and code in _COUNTED_REFUSALS
        if not (allowed_take or refused or getattr(decision, "allowed", False)):
            return
        card = _root_card(credential)
        if card is None:
            return
        digest = (checked or {}).get("cardDigest") or self._digest_of(card)
        if not isinstance(digest, str):
            return
        fam = self._family(digest, card)
        if fam is None:
            return
        caller = _issuer(credential)
        entries: List[Mapping[str, Any]] = []
        if caller not in fam.members:
            # Read the chain only for a caller not seen yet.
            try:
                entries = rule("job.familyOf", credential=dict(credential))["members"]
            except ValueError:
                return
        at = self._now()
        with fam.lock:
            member = fam.members.get(caller) if isinstance(caller, str) else None
            for entry in entries:
                found = self._member(fam, entry, at)
                if entry.get("did") == caller:
                    member = found
            if member is None:
                return
            member["activeAt"] = at
            session = _session_of(live_pass)
            if session is not None:
                fam.sessions[member["did"]] = session
            if allowed_take:
                for take in (checked or {}).get("takes") or []:
                    self._took(fam, member, take, at)
            elif refused:
                member["refused"] += 1
                intent = (credential.get("credentialSubject") or {}).get("intent") or {}
                event = {
                    "did": member["did"],
                    "action": str(intent.get("action", ""))[:100],
                    "code": code,
                    "reason": str(getattr(decision, "reason", "") or "")[:200],
                    "at": at,
                }
                fam.emit("refusal", event)
                if fam.refusal_lines < MAX_REFUSAL_LINES:
                    fam.refusal_lines += 1
                    self._write(fam, {"t": "r", **event})

    def _took(
        self, fam: _Family, member: Dict[str, Any], take: Mapping[str, Any], at: float
    ) -> None:
        """One take of an allowed call: the slot it used, as the counter
        counts it (a value already counted uses none)."""
        key = take.get("keyHex")
        if not isinstance(key, str) or key not in fam.known_keys:
            return
        kind = take.get("kind")
        inc = 0
        value = None
        if kind in ("calls", "ask"):
            inc = 1
        elif kind == "different":
            value = take.get("valueDigest")
            seen = fam.values.setdefault(key, set())
            if isinstance(value, str) and value not in seen:
                seen.add(value)
                inc = 1
        elif kind == "total":
            amount = take.get("amount")
            if isinstance(amount, int) and not isinstance(amount, bool) and amount > 0:
                inc = amount
        if not inc:
            return
        self._add(fam, member, key, inc, at)
        record: Dict[str, Any] = {"t": "c", "did": member["did"], "key": key, "inc": inc, "at": at}
        if value is not None:
            record["v"] = value
        self._write(fam, record)

    def _add(self, fam: _Family, member: Dict[str, Any], key: str, inc: int, at: float) -> None:
        member["used"][key] = member["used"].get(key, 0) + inc
        fam.totals[key] = fam.totals.get(key, 0) + inc
        fam.emit(
            "count",
            {
                "did": member["did"],
                "keyHex": key,
                "used": member["used"][key],
                "lineUsed": fam.totals[key],
                "at": at,
            },
        )

    def stopped(self, digest: str) -> None:
        """The owner's stop of one card reached the counter."""
        fam = self._family(digest, None)
        if fam is None:
            return
        with fam.lock:
            if fam.stopped:
                return
            fam.stopped = True
            at = self._now()
            fam.emit("stop", {"at": at})
            self._write(fam, {"t": "s", "at": at})

    # -- the file -----------------------------------------------------------------

    def _path(self, digest: str) -> Optional[str]:
        if not self.folder:
            return None
        return os.path.join(self.folder, f"{_sha(digest)[:32]}.jsonl")

    def _write(self, fam: _Family, record: Mapping[str, Any]) -> None:
        path = self._path(fam.digest)
        if path is None or fam.log_lines >= MAX_LOG_LINES:
            return
        with fam.lock:
            if fam.log_lines >= MAX_LOG_LINES:
                return
            try:
                if fam.file is None:
                    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                    fam.file = os.fdopen(fd, "a", encoding="utf-8", buffering=1)
                chain = hashlib.sha256(fam.chain + _line_text(record).encode("utf-8")).digest()
                sig = base64.urlsafe_b64encode(self._key.sign(RECORD_LINE + chain))
                line = {**record, "sig": sig.decode("ascii").rstrip("=")}
                fam.file.write(json.dumps(line, separators=(",", ":")) + "\n")
                fam.chain = chain
                fam.log_lines += 1
                if self._heads is not None:
                    self._heads.note(os.path.basename(path), fam.log_lines, chain)
            except OSError as e:
                # A line half written would break the chain: write no more.
                fam.log_lines = MAX_LOG_LINES
                logger.warning("vouch vitals: cannot keep the family record (%s)", type(e).__name__)

    def _load(self) -> None:
        """Read back the newest cards' records after a restart: at most
        ``MAX_CARDS``, and none that ended more than ``KEEP_AFTER_END`` ago.
        An older one is read when its card is used again."""
        assert self.folder is not None
        paths = [
            os.path.join(self.folder, name)
            for name in os.listdir(self.folder)
            if name.endswith(".jsonl")
        ]
        paths.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        kept = 0
        for path in paths:
            if kept >= MAX_CARDS:
                break
            try:
                fam = self._load_file(path)
            except Exception as e:  # noqa: BLE001 - one bad record never stops the start
                logger.warning(
                    "vouch vitals: a family record could not be read (%s)", type(e).__name__
                )
                continue
            if fam is None or self._ended_long_ago(fam):
                continue
            with self._lock:
                self._keep(fam)
            kept += 1

    def _ended_long_ago(self, fam: _Family) -> bool:
        from datetime import datetime

        until = fam.card.get("validUntil")
        if not isinstance(until, str):
            return False
        try:
            ends = datetime.fromisoformat(until.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return False
        return self._now() > ends + KEEP_AFTER_END

    def _load_file(self, path: str) -> Optional[_Family]:
        """One card's record as its file holds it, or None. A record that
        does not check out under the vitals key is put aside (renamed to end
        in ``.refused``) and never read: the card starts a new record."""
        try:
            fam = self._read_record(path)
            if fam is None:
                raise RecordRefused("the record holds no card")
            return fam
        except (RecordRefused, OSError, ValueError, KeyError, TypeError) as e:
            self._lost.add(os.path.basename(path))
            aside = f"{path}.{int(time.time() * 1000)}.refused"
            try:
                os.replace(path, aside)
            except OSError as moved:
                logger.warning(
                    "vouch vitals: a family record does not check out (%s), and cannot be "
                    "put aside (%s)",
                    type(e).__name__ if not isinstance(e, RecordRefused) else e,
                    type(moved).__name__,
                )
                return None
            logger.warning(
                "vouch vitals: a family record does not check out (%s); it is kept as %s "
                "and not read",
                e if isinstance(e, RecordRefused) else type(e).__name__,
                os.path.basename(aside),
            )
            return None

    def _checked_line(self, raw: str, chain: bytes) -> Tuple[Dict[str, Any], bytes]:
        """One record line, checked: the vitals key's signature over the
        chain so far and the line. Raises RecordRefused."""
        from cryptography.exceptions import InvalidSignature

        try:
            record = json.loads(raw)
        except ValueError:
            raise RecordRefused("a line is not JSON") from None
        if not isinstance(record, dict) or not isinstance(record.get("sig"), str):
            raise RecordRefused("a line is not a signed record line")
        sig_text = record.pop("sig")
        try:
            sig = base64.urlsafe_b64decode(sig_text + "=" * (-len(sig_text) % 4))
        except ValueError:
            raise RecordRefused("a line's signature is not base64url") from None
        chain = hashlib.sha256(chain + _line_text(record).encode("utf-8")).digest()
        try:
            self._public.verify(sig, RECORD_LINE + chain)
        except InvalidSignature:
            raise RecordRefused("a line is not signed by this vitals service") from None
        return record, chain

    def _expected(self, name: str) -> Optional[Tuple[int, str]]:
        return self._heads.entries.get(name) if self._heads is not None else None

    def _read_record(self, path: str) -> Optional[_Family]:
        fam: Optional[_Family] = None
        lines = refusals = 0
        chain = b""
        expected = self._expected(os.path.basename(path))
        at_head: Optional[bytes] = None
        whole = 0
        torn = False
        with open(path, "rb") as f:
            for line in f:
                if not line.endswith(b"\n"):
                    torn = True  # the last line, cut short by a crash: never signed whole
                    break
                whole += len(line)
                try:
                    raw = line.decode("utf-8")
                except UnicodeDecodeError:
                    raise RecordRefused("a line is not UTF-8") from None
                lines += 1
                if fam is None:
                    try:
                        first = json.loads(raw)
                    except ValueError:
                        raise RecordRefused("the first line is not JSON") from None
                    card = first.get("card") if isinstance(first, dict) else None
                    digest = self._digest_of(card) if isinstance(card, dict) else None
                    if digest is None or self._path(digest) != path:
                        raise RecordRefused("the first line is not this file's card")
                    chain = _chain_start(digest)
                record, chain = self._checked_line(raw, chain)
                if expected is not None and lines == expected[0]:
                    at_head = chain
                kind = record.get("t")
                if kind == "card":
                    if fam is not None:
                        raise RecordRefused("the card comes twice")
                    fam = _Family(digest, record["card"])
                    continue
                if fam is None:
                    raise RecordRefused("the first line is not the card")
                did = record.get("did")
                try:
                    at = float(record.get("at") or 0)
                except (TypeError, ValueError):
                    continue
                if kind == "m" and isinstance(did, str) and did not in fam.members:
                    if len(fam.members) >= MAX_MEMBERS:
                        continue
                    fam.members[did] = {
                        "did": did,
                        "parent": record.get("parent")
                        if isinstance(record.get("parent"), str)
                        else None,
                        "replica": bool(record.get("replica")),
                        "may": [a for a in record.get("may") or [] if isinstance(a, str)][:64],
                        "used": {},
                        "refused": 0,
                        "seenAt": at,
                        "activeAt": at,
                    }
                member = fam.members.get(did) if isinstance(did, str) else None
                if kind == "c" and member is not None:
                    key, inc = record.get("key"), record.get("inc")
                    if key not in fam.known_keys or not isinstance(inc, int) or inc < 1:
                        continue
                    if isinstance(record.get("v"), str):
                        fam.values.setdefault(key, set()).add(record["v"])
                    member["used"][key] = member["used"].get(key, 0) + inc
                    fam.totals[key] = fam.totals.get(key, 0) + inc
                    member["activeAt"] = at
                elif kind == "r" and member is not None:
                    refusals += 1
                    member["refused"] += 1
                    member["activeAt"] = at
                elif kind == "s":
                    fam.stopped = True
        if expected is not None:
            if lines < expected[0]:
                raise RecordRefused(
                    f"the record has {lines} lines and the counter kept {expected[0]}: "
                    "lines were cut off its end"
                )
            if at_head is None or at_head.hex() != expected[1]:
                raise RecordRefused("the record's lines are not the ones the counter kept")
        if torn:
            # Cut the torn line off, so the next line starts on a line of its own.
            os.truncate(path, whole)
        if fam is not None:
            fam.log_lines = lines
            fam.refusal_lines = refusals
            fam.chain = chain
            fam.events.clear()
        return fam

    # -- reading ------------------------------------------------------------------

    def _store_facts(self, fam: _Family) -> Dict[str, Any]:
        """What the counter's store says of the card: stopped or not, its
        line counts, and who is held."""
        try:
            held = self.counter._store._store.read()
        except Exception:  # noqa: BLE001 - the view shows what it has
            return {}
        stopped = bool(held.get("stopped")) or fam.digest in (held.get("stoppedCards") or [])
        counts = {line.get("keyHex"): line for line in held.get("lines") or []}
        holds = {
            h.get("did")
            for h in held.get("holds") or []
            if isinstance(h, Mapping) and h.get("cardDigest") in (None, fam.digest)
        }
        return {"stopped": stopped, "counts": counts, "holds": holds}

    def _revoked(self) -> set:
        store = getattr(self.revocation, "_local", None) or getattr(
            self.revocation, "local_store", None
        )
        listed = getattr(store, "list_revocations_sync", None)
        if listed is None:
            return set()
        try:
            return {r.did for r in listed() if r.in_effect()}
        except Exception:  # noqa: BLE001
            return set()

    def _lapsed(self, did: str, session: Optional[str]) -> Optional[str]:
        if session is None or self.coordinator is None:
            return None
        from vouch.servers.vitals.server import _session_latch

        try:
            latch = _session_latch(self.coordinator, did, session)
        except Exception:  # noqa: BLE001
            return None
        if latch is None:
            return None
        return {
            "session_lapsed": "its heartbeat stopped",
            "canary_chain_broken": "its heartbeat chain broke",
        }.get(latch, "its session ended")

    def _view(
        self, fam: _Family, facts: Optional[Dict[str, Any]] = None
    ) -> Tuple[Dict[str, Any], int]:
        """The family as ``job.family`` reads it, and the last change it
        includes."""
        revoked = self._revoked()
        holds = (facts or {}).get("holds") or set()
        # Only copies under the lock: the counter takes it on every call.
        with fam.lock:
            seq = fam.seq
            stopped = fam.stopped or bool((facts or {}).get("stopped"))
            members = [dict(m, used=dict(m["used"])) for m in fam.members.values()]
            sessions = dict(fam.sessions)
            totals = dict(fam.totals)
            note_last, note_at = fam.note_last, fam.note_at
            left_out = len(fam.left_out)
        for entry in members:
            if entry["did"] in revoked:
                entry["revoked"] = True
            if entry["did"] in holds:
                entry["held"] = True
            why = self._lapsed(entry["did"], sessions.get(entry["did"]))
            if why is not None:
                entry["lapsed"] = why
        request: Dict[str, Any] = {
            "members": members,
            "now": self._now(),
            "stopped": stopped,
            "quietAfter": self.quiet_after,
            "last": note_last,
        }
        if note_at is not None:
            request["lastAt"] = note_at
        view = rule("job.family", **request)
        counts = (facts or {}).get("counts")
        lines = []
        for line in fam.lines:
            used = totals.get(line["keyHex"], 0)
            if counts is not None:
                got = counts.get(line["keyHex"]) or {}
                used = int(got.get("total" if line["kind"] == "total" else "n", used) or 0)
            lines.append(dict(line, used=used))
        view.update(
            {
                "title": fam.title,
                "cardDigest": fam.digest,
                "owner": fam.owner,
                "now": request["now"],
                "quietAfter": self.quiet_after,
                "stopped": stopped,
                "lines": lines,
                "leftOut": left_out,
            }
        )
        return view, seq

    def snapshot(self, digest: str) -> Optional[Dict[str, Any]]:
        """The family of one card now, with the counter's own line counts,
        or None when no call under it was seen."""
        fam = self._family(digest, None)
        if fam is None:
            return None
        view, seq = self._view(fam, self._store_facts(fam))
        view["seq"] = seq
        if not view.get("note"):
            view["note"] = fam.note_text
        if fam.viewer:
            view["viewer"] = dict(fam.viewer)
        if fam.record_note:
            view["recordNote"] = fam.record_note
            view["note"] = view.get("note") or fam.record_note
        return view

    def sweep(self, digest: str) -> None:
        """Look for changes that come with time, not with a call: a member
        gone quiet, paused or stopped, the growth, and the growth note."""
        fam = self._family(digest, None)
        if fam is None or not fam.sweep_lock.acquire(blocking=False):
            return
        try:
            # One sweep a second for the card, however many streams follow it.
            moment = time.monotonic()
            if moment - fam.swept_at < SWEEP_SECONDS:
                return
            fam.swept_at = moment
            facts: Dict[str, Any] = {}
            if moment - fam.store_read_at >= STORE_READ_SECONDS:
                # The store is read now and then: a stop the counter was
                # told of is already in the record.
                fam.store_read_at = moment
                facts = self._store_facts(fam)
                fam.holds = facts.get("holds") or set()
                if facts.get("stopped"):
                    self.stopped(digest)
            facts.pop("counts", None)
            facts["holds"] = fam.holds
            view, _ = self._view(fam, facts)
            with fam.lock:
                for m in view["members"]:
                    now = (m.get("state"), m.get("why"))
                    before = fam.states.get(m["did"])
                    if before != now:
                        fam.states[m["did"]] = now
                        if before is not None or now[0] != "running":
                            fam.emit("state", {"did": m["did"], "state": now[0], "why": now[1]})
                growth = view.get("growth")
                if growth is not None and growth != fam.growth:
                    fam.growth = growth
                    fam.emit("growth", growth)
                if view.get("note"):
                    fam.note_last = int(view.get("helpers") or 0)
                    fam.note_at = int(view["now"])
                    fam.note_text = str(view["note"])
                    fam.emit("note", {"text": view["note"]})
        finally:
            fam.sweep_lock.release()

    def since(
        self, digest: str, seq: int
    ) -> Tuple[Optional[List[Tuple[int, str, Dict[str, Any]]]], int]:
        """The changes after ``seq``, in order, and the last one. None when
        some were dropped already (the reader starts again from a snapshot)."""
        fam = self._family(digest, None)
        if fam is None:
            return [], seq
        with fam.lock:
            if seq > fam.seq:
                return None, fam.seq
            if seq < fam.seq and (not fam.events or fam.events[0][0] > seq + 1):
                return None, fam.seq
            return [e for e in fam.events if e[0] > seq], fam.seq

    # -- the owner's read ---------------------------------------------------------

    def owner_read(
        self, card: Any, read: Any
    ) -> Tuple[Optional[str], Optional[Tuple[int, Dict[str, Any]]]]:
        """The card's digest when ``read`` is the card owner's fresh signed
        read of this card's family at this vitals service, used once; else
        the refusal to send."""
        from vouch.guard import Call, Guard
        from vouch.policy import Rules
        from vouch.servers.vitals.count import _card_id, _no

        counter = self.counter
        if not counter._held():
            return None, (503, _no("data_dir_not_held"))
        if not counter._owners:
            return None, (503, _no("no_trusted_owners"))
        digest, refused = counter._card_here(card)
        if refused is not None:
            return None, refused
        if not isinstance(read, dict):
            return None, (403, _no("not_the_owners_read"))
        if self._reader is None:
            rules = Rules(target=counter.vitals, issuers=list(counter._owners)).allow(
                READ_ACTION, resource=f"{READ_PREFIX}*"
            )
            self._reader = Guard(
                rules,
                replay_store=counter._replay,
                clock=counter._clock,
                audit=False,
                revocation_registry=counter._revocation or self.revocation,
            )
        decision = self._reader.check(
            read, Call(action=READ_ACTION, resource=f"{READ_PREFIX}{_card_id(card)}")
        )
        if not decision.allowed or _issuer(read) != _issuer(card):
            return None, (403, _no("not_the_owners_read"))
        self._family(digest, card)
        return digest, None

    # -- signed answers -----------------------------------------------------------

    def answer(self, asked: Mapping[str, Any], said: Mapping[str, Any]) -> Dict[str, Any]:
        """The vitals service's signed family answer to the very request
        ``asked`` (``job.countAnswer`` of kind ``family``): its DID, its store
        and a digest of the request, good for 30 seconds. Raises ValueError
        when it cannot be signed."""
        from vouch.job._rules import now_text

        c = self.counter
        return dict(
            rule(
                "job.countAnswer",
                vitals=c.vitals,
                seed=c._seed,
                kind="family",
                request=dict(asked),
                store=c.store_id,
                said=dict(said),
                now=now_text(c._clock()),
            )["answer"]
        )

    def signed_events(
        self, asked: Mapping[str, Any], events: List[Tuple[int, str, Dict[str, Any]]]
    ) -> bytes:
        """The Server-Sent Events of ``events``, each one signed as an answer
        to ``asked``."""
        return b"".join(
            _sse(seq, name, self.answer(asked, {"event": {"seq": seq, "name": name, "data": data}}))
            for seq, name, data in events
        )

    # -- codes and view tokens ----------------------------------------------------

    def _tell_viewer(self, digest: str, what: str) -> None:
        """Tell the card's stream that its page link was used, or tried again."""
        fam = self._family(digest, None)
        if fam is None:
            return
        with fam.lock:
            at = self._now()
            fam.viewer[what] = at
            fam.emit("viewer", {what: True, "at": at})

    def new_code(self, digest: str) -> str:
        """A one-time code for the page, for one card, good for
        ``CODE_SECONDS``."""
        code = secrets.token_urlsafe(24)
        with self._secrets_lock:
            self._codes[_sha(code)] = (digest, time.monotonic() + CODE_SECONDS)
            while len(self._codes) > MAX_CODES:
                self._codes.popitem(last=False)
        return code

    def redeem(self, code: Any) -> Optional[Tuple[str, str, str]]:
        """Trade a one-time code for a view token: ``(token, browser key,
        card digest)``, or None. A code works once, for the first browser
        that uses it: the token works only with the browser key, which that
        browser keeps as a cookie no script can read. The card's stream is
        told when the code is used, and when anyone tries it again."""
        if not isinstance(code, str) or not 8 <= len(code) <= 128:
            return None
        now = time.monotonic()
        with self._secrets_lock:
            held = self._codes.pop(_sha(code), None)
            if held is None or held[1] < now:
                again = self._used_codes.get(_sha(code))
                tried = again[0] if again is not None and again[1] >= now else None
                held = None
            else:
                tried = None
                # A used code is remembered for as long as its view token
                # lasts, so a late try is still reported.
                self._used_codes[_sha(code)] = (held[0], now + TOKEN_SECONDS)
                while len(self._used_codes) > MAX_CODES:
                    self._used_codes.popitem(last=False)
                token = secrets.token_urlsafe(32)
                browser = secrets.token_urlsafe(32)
                self._tokens[_sha(token)] = (held[0], now + TOKEN_SECONDS, _sha(browser))
                while len(self._tokens) > MAX_TOKENS:
                    self._tokens.popitem(last=False)
        if held is None:
            if tried is not None:
                self._tell_viewer(tried, "refused")
            return None
        self._tell_viewer(held[0], "opened")
        return token, browser, held[0]

    def token_card(self, token: Any, browser: Any) -> Optional[str]:
        """The card a view token reads, while it lasts, for the browser that
        holds its browser key."""
        if not isinstance(token, str) or not 8 <= len(token) <= 128:
            return None
        if not isinstance(browser, str) or not 8 <= len(browser) <= 128:
            return None
        with self._secrets_lock:
            held = self._tokens.get(_sha(token))
            if held is None:
                return None
            if held[1] < time.monotonic():
                self._tokens.pop(_sha(token), None)
                return None
            if not hmac.compare_digest(held[2], _sha(browser)):
                return None
            return held[0]

    def title(self, digest: str) -> str:
        fam = self._family(digest, None)
        return fam.title if fam is not None else ""

    # -- the stream ---------------------------------------------------------------

    def open_stream(self, digest: str) -> bool:
        """Take a stream slot for one card: at most ``MAX_STREAMS`` in all
        and ``MAX_STREAMS_PER_CARD`` for one card."""
        with self._secrets_lock:
            mine = self._per_card.get(digest, 0)
            if self._streams >= MAX_STREAMS or mine >= MAX_STREAMS_PER_CARD:
                return False
            self._streams += 1
            self._per_card[digest] = mine + 1
            return True

    def close_stream(self, digest: str) -> None:
        with self._secrets_lock:
            self._streams = max(0, self._streams - 1)
            left = self._per_card.get(digest, 0) - 1
            if left > 0:
                self._per_card[digest] = left
            else:
                self._per_card.pop(digest, None)

    def close_streams(self) -> None:
        """End every open stream at once, as the vitals service shuts down."""
        self.closing.set()

    def owner_revoked(self, digest: str) -> bool:
        """True when the owner of the card is revoked at this vitals service."""
        fam = self._family(digest, None)
        return fam is not None and fam.owner in self._revoked()


def _session_of(live_pass: Any) -> Optional[str]:
    if not isinstance(live_pass, Mapping):
        return None
    for holder in (live_pass, live_pass.get("credentialSubject")):
        if isinstance(holder, Mapping):
            found = holder.get("sessionId")
            if isinstance(found, str) and 0 < len(found) <= 200:
                return found
    return None


def _sse(seq: int, name: str, data: Mapping[str, Any]) -> bytes:
    body = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    return f"id: {seq}\nevent: {name}\ndata: {body}\n\n".encode("utf-8")


async def stream(
    watch: FamilyWatch,
    digest: str,
    after: Optional[int],
    still_ok: Optional[Callable[[], bool]] = None,
    asked: Optional[Mapping[str, Any]] = None,
) -> Any:
    """The Server-Sent Events of one card's family: a snapshot first (or,
    with ``after``, the changes since then when they are still kept), then
    each change as it comes, in order. Each is the vitals service's signed
    answer to ``asked``, the request that opened the stream. It ends when
    ``still_ok`` says no (checked every few seconds: the view token ran
    out, the owner was revoked), after ``MAX_STREAM_SECONDS``, and when an
    answer cannot be signed."""
    from starlette.concurrency import run_in_threadpool

    opened = time.monotonic()
    request: Dict[str, Any] = dict(asked or {})

    async def signed(events: List[Tuple[int, str, Dict[str, Any]]]) -> Optional[bytes]:
        try:
            return await run_in_threadpool(watch.signed_events, request, events)
        except ValueError as e:
            logger.warning("vouch vitals: a family change could not be signed (%s)", e)
            return None

    try:
        cursor: Optional[int] = None
        if after is not None:
            events, last = await run_in_threadpool(watch.since, digest, after)
            if events is not None:
                chunk = await signed(list(events))
                if chunk is None:
                    return
                if chunk:
                    yield chunk
                cursor = last
        last_sweep = last_check = 0.0
        last_sent = time.monotonic()
        while time.monotonic() - opened < MAX_STREAM_SECONDS and not watch.closing.is_set():
            if still_ok is not None and time.monotonic() - last_check >= CHECK_SECONDS:
                last_check = time.monotonic()
                if not await run_in_threadpool(still_ok):
                    return
            if cursor is None:
                view = await run_in_threadpool(watch.snapshot, digest)
                if view is None:
                    view = {
                        "members": [],
                        "count": 0,
                        "helpers": 0,
                        "depth": 0,
                        "lines": [],
                        "title": watch.title(digest),
                        "cardDigest": digest,
                        "seq": 0,
                    }
                cursor = int(view.get("seq") or 0)
                chunk = await signed([(cursor, "snapshot", view)])
                if chunk is None:
                    return
                yield chunk
                last_sent = time.monotonic()
            if time.monotonic() - last_sweep >= SWEEP_SECONDS:
                last_sweep = time.monotonic()
                await run_in_threadpool(watch.sweep, digest)
            events, last = await run_in_threadpool(watch.since, digest, cursor)
            if events is None:
                cursor = None
                continue
            chunk = await signed(list(events)) if events else b""
            if chunk is None:
                return
            if chunk:
                cursor = last
                yield chunk
                last_sent = time.monotonic()
            elif time.monotonic() - last_sent >= KEEPALIVE_SECONDS:
                # A signed keepalive: the reader knows the stream is live and
                # nothing was held back since the change numbered ``cursor``.
                chunk = await signed([(cursor, "alive", {})])
                if chunk is None:
                    return
                yield chunk
                last_sent = time.monotonic()
            await asyncio.sleep(0.2)
    finally:
        watch.close_stream(digest)


# ---------------------------------------------------------------------------
# The routes
# ---------------------------------------------------------------------------

_VIEW_FILE = os.path.join(os.path.dirname(__file__), "family_view.html")


def _loopback_request(request: Any) -> bool:
    """True when the request came from this machine and names this machine:
    the page and its token routes answer nothing else."""
    import ipaddress

    from vouch.servers.common import host_name, is_loopback_host

    # A request that came through a proxy names its first sender in these
    # headers, and the server may take that name as the client's: such a
    # request is never taken as one from this machine.
    for name in ("forwarded", "x-forwarded-for", "x-forwarded-host", "x-real-ip"):
        if request.headers.get(name) is not None:
            return False
    client = getattr(request, "client", None)
    try:
        if client is None or not ipaddress.ip_address(client.host).is_loopback:
            return False
    except ValueError:
        return False
    host = host_name(request.headers.get("host", ""))
    return host is not None and is_loopback_host(host)


def _bearer(request: Any) -> Optional[str]:
    scheme, _, presented = request.headers.get("authorization", "").partition(" ")
    return presented if scheme.lower() == "bearer" and presented else None


def add_routes(app: Any, watch: FamilyWatch, count_token: Optional[str]) -> None:
    """Add the family routes to the vitals app."""
    from fastapi import Request
    from fastapi.responses import JSONResponse, Response, StreamingResponse
    from starlette.concurrency import run_in_threadpool

    from vouch.servers.vitals.count import MAX_COUNT_BYTES, _no
    from vouch.servers.vitals.server import _is_json, _parse_json, _read_limited, _refused

    def token_ok(request: Request) -> bool:
        if count_token is None:
            return True
        presented = _bearer(request) or ""
        return hmac.compare_digest(presented.encode("utf-8"), count_token.encode("utf-8"))

    Owner = Tuple[Optional[str], Dict[str, Any], Optional[JSONResponse]]

    async def owner_body(request: Request) -> Owner:
        """The card digest of an owner-signed ``{card, read}`` body, and the body."""
        if not token_ok(request):
            return None, {}, _refused("unauthorized", 401)
        if not _is_json(request):
            return None, {}, _refused("content_type_must_be_application_json", 415)
        raw, status = await _read_limited(request, MAX_COUNT_BYTES)
        if status == 413:
            return None, {}, _refused("body_too_large", 413)
        if status:
            return None, {}, _refused("bad_content_length")
        try:
            body = await run_in_threadpool(_parse_json, raw)
        except (ValueError, RecursionError):
            return None, {}, _refused("body_not_json")
        if not isinstance(body, dict) or set(body) != {"card", "read"}:
            return None, {}, JSONResponse(_no("not_a_family_read", "send {card, read}"), 400)
        try:
            digest, refused = await run_in_threadpool(watch.owner_read, body["card"], body["read"])
        except Exception as e:  # noqa: BLE001 - a read that cannot be checked is refused
            logger.warning("vouch vitals: a family read failed (%s)", type(e).__name__)
            return None, {}, JSONResponse(_no("counter_unavailable"), 503)
        if refused is not None:
            return None, {}, JSONResponse(refused[1], refused[0])
        return digest, body, None

    async def answered(asked: Mapping[str, Any], said: Mapping[str, Any]) -> JSONResponse:
        try:
            signed = await run_in_threadpool(watch.answer, asked, said)
        except ValueError as e:
            logger.warning("vouch vitals: a family answer could not be signed (%s)", e)
            return JSONResponse(_no("answer_not_signed"), 503)
        return JSONResponse({"ok": True, "answer": signed})

    def page_reader(request: Request) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
        """What a page request asks (its view token and the fresh nonce it
        sent, which every answer is bound to) and the card it reads, when the
        token is good for the browser that sends it."""
        token = _bearer(request)
        nonce = request.headers.get(NONCE_HEADER) or ""
        if not (16 <= len(nonce) <= 64 and all(ch in _NONCE_CHARS for ch in nonce)):
            return None, None
        browser = request.cookies.get(browser_cookie(token)) if token else None
        digest = watch.token_card(token, browser)
        if digest is None or token is None or watch.owner_revoked(digest):
            return None, None
        return {"view": token, "nonce": nonce}, digest

    def event_stream(
        digest: str,
        request: Request,
        asked: Mapping[str, Any],
        token: Optional[str] = None,
    ) -> Response:
        browser = request.cookies.get(browser_cookie(token)) if token else None

        def still_ok() -> bool:
            if watch.owner_revoked(digest):
                return False
            return token is None or watch.token_card(token, browser) == digest

        if not watch.open_stream(digest):
            return _refused("too_many_streams", 429)
        after: Optional[int] = None
        last = request.headers.get("last-event-id", "")
        if last.isdigit() and len(last) <= 18:
            after = int(last)
        return StreamingResponse(
            stream(watch, digest, after, still_ok, asked),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    @app.post("/family")
    async def family(request: Request) -> JSONResponse:
        # The family of one card now, for its owner (an owner-signed read).
        digest, body, refused = await owner_body(request)
        if refused is not None:
            return refused
        assert digest is not None
        view = await run_in_threadpool(watch.snapshot, digest)
        return await answered(body, {"family": view or {"members": [], "count": 0}})

    @app.post("/family/events")
    async def family_events_signed(request: Request) -> Response:
        # The family as a live stream, for its owner (an owner-signed read).
        digest, body, refused = await owner_body(request)
        if refused is not None:
            return refused
        assert digest is not None
        return event_stream(digest, request, body)

    @app.post("/family/code")
    async def family_code(request: Request) -> JSONResponse:
        # A one-time code for the page, for the owner (an owner-signed read).
        digest, body, refused = await owner_body(request)
        if refused is not None:
            return refused
        assert digest is not None
        return await answered(body, {"code": watch.new_code(digest)})

    @app.post("/family/session")
    async def family_session(request: Request) -> JSONResponse:
        # The page trades its one-time code for a view token, once. This
        # machine only.
        if not _loopback_request(request):
            return _refused("this_machine_only", 403)
        if not _is_json(request):
            return _refused("content_type_must_be_application_json", 415)
        raw, status = await _read_limited(request, 1024)
        if status:
            return _refused("bad_request")
        try:
            body = _parse_json(raw)
        except (ValueError, RecursionError):
            return _refused("body_not_json")
        held = watch.redeem(body.get("code") if isinstance(body, dict) else None)
        if held is None:
            return JSONResponse(_no("code_not_valid"), 403)
        token, browser, digest = held
        reply = JSONResponse({"ok": True, "token": token, "title": watch.title(digest)})
        # The token works only with this cookie, so only in this browser.
        reply.set_cookie(
            browser_cookie(token),
            browser,
            max_age=int(TOKEN_SECONDS),
            path="/family",
            httponly=True,
            samesite="strict",
        )
        return reply

    @app.get("/family")
    async def family_with_token(request: Request) -> JSONResponse:
        # The family now, for the page (its view token). This machine only.
        if not _loopback_request(request):
            return _refused("this_machine_only", 403)
        asked, digest = page_reader(request)
        if digest is None or asked is None:
            return _refused("unauthorized", 401)
        view = await run_in_threadpool(watch.snapshot, digest)
        return await answered(asked, {"family": view or {"members": [], "count": 0}})

    @app.get("/family/events")
    async def family_events(request: Request) -> Response:
        # The live stream, for the page (its view token). This machine only.
        if not _loopback_request(request):
            return _refused("this_machine_only", 403)
        asked, digest = page_reader(request)
        if digest is None or asked is None:
            return _refused("unauthorized", 401)
        return event_stream(digest, request, asked, asked["view"])

    @app.get("/family/view")
    async def family_view(request: Request) -> Response:
        # The page. It holds no data; it asks with the code in its link.
        if not _loopback_request(request):
            return _refused("this_machine_only", 403)
        nonce = secrets.token_urlsafe(18)
        try:
            with open(_VIEW_FILE, encoding="utf-8") as f:
                page = f.read().replace("{{NONCE}}", nonce)
        except OSError:
            return _refused("view_not_installed", 404)
        csp = (
            f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
            "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; "
            "frame-ancestors 'none'"
        )
        return Response(
            page,
            media_type="text/html; charset=utf-8",
            headers={
                "Content-Security-Policy": csp,
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            },
        )


__all__ = ["FamilyWatch", "READ_ACTION", "add_routes", "stream"]
