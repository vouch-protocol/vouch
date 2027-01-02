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

Each card's record is a signed log (``vouch.job.signed_log.SignedLog``) in
the family folder, one per card, with its head beside it and a copy of the
head in the job counter's folder. A record changed, cut short or put back
is set aside at start, and the view of that card starts again and says so.

Nothing here approves or stops anything: the owner still does that with
signed commands. Unusual growth is shown as information and never refuses a
call. The record is for people to read: the counter's own counts decide
every call.
"""

import asyncio
import hashlib
import hmac
import json
import logging
import os
import queue
import secrets
import threading
import time
from collections import OrderedDict, deque
from types import SimpleNamespace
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
#: How often a sweep reads the counter's store for a stop.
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
        "job_paused",
        "job_frozen",
        "job_arguments_mismatch",
        "job_no_card",
        "job_card_misplaced",
        "job_wrong_store",
    }
)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _short(e: BaseException) -> str:
    return str(e)[:200] or type(e).__name__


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
        self.pauses: Dict[str, str] = {}
        self.streams = 0
        #: The card's signed record (``SignedLog``), once it is written to.
        self.log: Any = None
        self.note_text: Optional[str] = None
        #: When the page link was used, and when someone tried it again.
        self.viewer: Dict[str, float] = {}
        #: Said when the earlier record was refused or missing.
        self.record_note: Optional[str] = None

    def emit(self, name: str, data: Dict[str, Any]) -> None:
        self.seq += 1
        self.events.append((self.seq, name, data))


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
      anchor_folder: the job counter's folder, which keeps a copy of the
        head of each card's record, so a record put back is noticed.
        Default: the folder of the counter's store. Needed with ``folder``.

    Raises:
      ValueError: ``folder`` is given and there is no counter folder for
        the anchors.
    """

    def __init__(
        self,
        counter: Any,
        *,
        folder: Optional[str] = None,
        coordinator: Any = None,
        revocation: Any = None,
        quiet_after: float = QUIET_AFTER,
        anchor_folder: Optional[str] = None,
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
        self._signer = counter._signer
        #: Records refused or missing since the start, by file name.
        self._lost: set = set()
        self._anchors: Optional[str] = None
        if folder:
            store = getattr(getattr(counter, "_store", None), "_store", None)
            anchors = anchor_folder or getattr(store, "folder", None)
            if not isinstance(anchors, str) or not anchors:
                raise ValueError(
                    "a family record kept in a folder needs the job counter's folder for the "
                    "copies of its heads: give anchor_folder"
                )
            self._anchors = anchors
            os.makedirs(folder, mode=0o700, exist_ok=True)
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
            if name is not None and (name in self._lost or self._left_behind(digest)):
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
                dropped.log = None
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

    @staticmethod
    def _log_name(path: str) -> str:
        """The name of a record's anchor in the counter's folder."""
        return "family-" + os.path.basename(path)[: -len(".jsonl")]

    def _open_log(self, path: str, each: Any = None) -> Any:
        from vouch.job.signed_log import SignedLog

        assert self._anchors is not None
        # Not written to disk line by line: the record is for people to
        # read, and the counter's own counts decide every call. After a
        # power cut a record that does not check out is set aside.
        return SignedLog(
            path,
            self._signer,
            self._anchors,
            name=self._log_name(path),
            each=each,
            durable=False,
            **self.counter.log_rule,
        )

    def _parts(self, path: str) -> List[str]:
        """The files of one record: the log, its head and its anchor."""
        assert self._anchors is not None
        anchor = os.path.join(self._anchors, "anchors", self._log_name(path) + ".json")
        return [path, path + ".head", anchor]

    def _left_behind(self, digest: str) -> bool:
        """True when a part of an earlier record of the card is still here
        (its head or its anchor), so the record itself is missing."""
        path = self._path(digest)
        return path is not None and any(os.path.exists(p) for p in self._parts(path))

    def _set_aside(self, path: str) -> List[str]:
        """Rename every part of a record to end in ``.refused``, so it is
        never read and the card can start a new one. The names it got."""
        stamp = int(time.time() * 1000)
        moved = []
        for part in self._parts(path):
            if os.path.exists(part):
                aside = f"{part}.{stamp}.refused"
                os.replace(part, aside)
                moved.append(os.path.basename(aside))
        return moved

    def _write(self, fam: _Family, record: Mapping[str, Any]) -> None:
        path = self._path(fam.digest)
        if path is None or fam.log_lines >= MAX_LOG_LINES:
            return
        with fam.lock:
            if fam.log_lines >= MAX_LOG_LINES:
                return
            try:
                if fam.log is None:
                    if self._left_behind(fam.digest) and not os.path.exists(path):
                        self._set_aside(path)
                    fam.log = self._open_log(path)
                fam.log.append(dict(record))
                fam.log_lines += 1
            except (OSError, ValueError) as e:
                # A record that cannot be written as it should: write no more.
                fam.log_lines = MAX_LOG_LINES
                logger.warning("vouch vitals: cannot keep the family record (%s)", _short(e))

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
            fam = self._load_file(path)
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
        does not check out (a line changed, added, moved or taken out, cut
        short, put back, or not signed by this vitals service) is set aside,
        every part renamed to end in ``.refused``, and never read: the card
        starts a new record, and its view says so.

        Raises:
          OneSignatureError: the record has one signature.
        """
        from vouch.job.signed_log import OneSignatureError

        try:
            return self._read_record(path)
        except OneSignatureError:
            raise  # a record made with an older version: it says how to read it, and stays
        except (OSError, ValueError, KeyError, TypeError) as e:
            self._lost.add(os.path.basename(path))
            try:
                moved = self._set_aside(path)
            except OSError as e2:
                logger.warning(
                    "vouch vitals: a family record does not check out (%s), and cannot be "
                    "set aside (%s)",
                    _short(e),
                    type(e2).__name__,
                )
                return None
            logger.warning(
                "vouch vitals: a family record does not check out (%s); it is kept as %s "
                "and not read",
                _short(e),
                ", ".join(moved),
            )
            return None

    def _read_record(self, path: str) -> _Family:
        """The family a record holds. Raises ValueError when it does not
        check out."""
        got: Dict[str, Any] = {"fam": None, "refusals": 0}

        def take(record: Dict[str, Any]) -> None:
            fam = got["fam"]
            kind = record.get("t")
            if fam is None:
                card = record.get("card") if kind == "card" else None
                digest = self._digest_of(card) if isinstance(card, dict) else None
                if digest is None or self._path(digest) != path:
                    raise ValueError("the first line is not this record's card")
                got["fam"] = _Family(digest, card)
                return
            if kind == "card":
                raise ValueError("the card comes twice")
            did = record.get("did")
            try:
                at = float(record.get("at") or 0)
            except (TypeError, ValueError):
                return
            if kind == "m" and isinstance(did, str) and did not in fam.members:
                if len(fam.members) >= MAX_MEMBERS:
                    return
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
                    return
                if isinstance(record.get("v"), str):
                    fam.values.setdefault(key, set()).add(record["v"])
                member["used"][key] = member["used"].get(key, 0) + inc
                fam.totals[key] = fam.totals.get(key, 0) + inc
                member["activeAt"] = at
            elif kind == "r" and member is not None:
                got["refusals"] += 1
                member["refused"] += 1
                member["activeAt"] = at
            elif kind == "s":
                fam.stopped = True

        log = self._open_log(path, each=take)
        fam = got["fam"]
        if fam is None:
            raise ValueError("the record holds no card")
        fam.log = log
        fam.log_lines = log.count
        fam.refusal_lines = got["refusals"]
        fam.events.clear()
        return fam

    # -- reading ------------------------------------------------------------------

    def _paused(self, fam: _Family) -> Dict[str, str]:
        """The agents the counter has paused under the card, each with how far
        its pause reaches: ``below`` (the owner's pause: the helpers below it
        too, as the core's ``job.family`` shows), ``self`` (a rule's pause:
        that agent alone, and any helper below it first seen after the pause)
        or ``family`` (every member of the card)."""
        pauses = getattr(self.counter, "pauses", None)
        try:
            active = pauses.active() if pauses is not None else []
        except Exception:  # noqa: BLE001 - the view shows what it has
            return {}
        reach = {"below": 0, "self": 1, "family": 2}
        out: Dict[str, str] = {}
        for p in active:
            if p.get("card") != fam.digest or p.get("did") is None:
                continue
            said = p.get("reach") if p.get("reach") in reach else "family"
            had = out.get(p["did"])
            if had is None or reach[said] > reach[had]:
                out[p["did"]] = said
        if not any(p.get("card") == fam.digest and p.get("reach") == "self" for p in active):
            return out
        # A rule's pause also holds a helper below the paused agent that the
        # vitals service first saw after the pause: ask the core, as the
        # count does, for each member no pause names.
        with fam.lock:
            parents = {d: m.get("parent") for d, m in fam.members.items()}
        store = getattr(self.counter, "_store", None)
        for did in parents:
            if did in out:
                continue
            chain, at, seen = [], did, set()
            while isinstance(at, str) and at in parents and at not in seen:
                seen.add(at)
                chain.append({"did": at, "parent": parents[at]})
                at = parents[at]
            check = {"cardDigest": fam.digest, "family": chain[::-1], "caller": did}
            first = store.seen_at(fam.digest, did) if store is not None else None
            try:
                said = pauses.covering(check, {did: first} if first is not None else {})
            except Exception:  # noqa: BLE001 - the view shows what it has
                continue
            if said is not None and said.get("reach") == "self":
                out[did] = "self"
        return out

    def _store_facts(self, fam: _Family) -> Dict[str, Any]:
        """What the counter says of the card: stopped or not, its line
        counts, and who is paused."""
        facts: Dict[str, Any] = {"pauses": self._paused(fam)}
        try:
            kept = self.counter._store._store.read()
        except Exception:  # noqa: BLE001 - the view shows what it has
            return facts
        stopped = bool(kept.get("stopped")) or fam.digest in (kept.get("stoppedCards") or [])
        facts["stopped"] = stopped
        facts["counts"] = {line.get("keyHex"): line for line in kept.get("lines") or []}
        return facts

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
        pauses = (facts or {}).get("pauses") or {}
        everyone = "family" in pauses.values()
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
            reach = pauses.get(entry["did"])
            if everyone or reach == "below":
                entry["paused"] = True
            elif reach == "self":
                entry["pausedAlone"] = True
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
                if facts.get("stopped"):
                    self.stopped(digest)
            facts.pop("counts", None)
            # The pauses are in the counter's memory: read them each sweep.
            fam.pauses = self._paused(fam)
            facts["pauses"] = fam.pauses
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
        from vouch.servers.vitals.count import _card_id, _no

        counter = self.counter
        if not counter._held():
            return None, (503, _no("data_dir_not_held"))
        if not counter._owners:
            return None, (503, _no("no_trusted_owners"))
        digest, refused = counter._card_here(card)
        if refused is not None:
            return None, refused
        if not isinstance(read, dict) or _issuer(read) != _issuer(card):
            return None, (403, _no("not_the_owners_read"))
        # The owner's keys: pinned, or the ones its DID document lists.
        rules = counter.owner_rules(card, counter.vitals)
        if rules is None:
            return None, (403, _no("not_the_owners_read"))
        reader = Guard(
            rules.allow(READ_ACTION, resource=f"{READ_PREFIX}*"),
            replay_store=counter._replay,
            clock=counter._clock,
            audit=False,
            revocation_registry=counter._revocation or self.revocation,
        )
        decision = reader.check(
            read, Call(action=READ_ACTION, resource=f"{READ_PREFIX}{_card_id(card)}")
        )
        if not decision.allowed:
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
                **c.answer_keys(),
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


class _Closed(Exception):
    """The vitals service is stopping: the stream ends now."""


#: How often a stream waiting on a reply looks whether the service is stopping.
_CLOSING_POLL_SECONDS = 0.05

#: The worker threads that do the streams' reads and signatures, for all
#: streams together.
STREAM_WORKERS = 4


class _StreamPool:
    """A fixed set of daemon worker threads, shared by every open stream,
    with a bounded queue. Daemon threads: a worker busy with a slow
    signature never holds up the end of the process."""

    def __init__(self, size: int, depth: int) -> None:
        self._size = size
        self._jobs: "queue.Queue[Callable[[], None]]" = queue.Queue(depth)
        self._lock = threading.Lock()
        self._workers: List[threading.Thread] = []

    def _run(self) -> None:
        while True:
            self._jobs.get()()

    def offer(self, job: Callable[[], None]) -> bool:
        """Queue ``job``; False when the queue is full."""
        with self._lock:
            while len(self._workers) < self._size:
                worker = threading.Thread(target=self._run, name="vouch-family-stream", daemon=True)
                worker.start()
                self._workers.append(worker)
        try:
            self._jobs.put_nowait(job)
        except queue.Full:
            return False
        return True


# Each open stream waits on one job at a time; room for twice that, so the
# jobs of streams that just ended never keep a new one out.
_POOL = _StreamPool(STREAM_WORKERS, 2 * MAX_STREAMS)


async def _unless_closing(watch: FamilyWatch, fn: Callable[..., Any], *args: Any) -> Any:
    """``fn(*args)`` on the shared stream workers, or `_Closed` as soon as
    the vitals service starts stopping. Only for calls that change nothing
    (a read, a signature): a stop leaves them to finish on their own, and a
    job not started yet is skipped."""
    loop = asyncio.get_running_loop()
    done: "asyncio.Future[Any]" = loop.create_future()
    dropped = threading.Event()

    def settle(result: Any, error: Optional[BaseException]) -> None:
        if done.done():
            return
        if error is not None:
            done.set_exception(error)
        else:
            done.set_result(result)

    def job() -> None:
        if dropped.is_set():
            return
        result: Any = None
        error: Optional[BaseException] = None
        try:
            result = fn(*args)
        except BaseException as e:  # noqa: BLE001 - handed back to the stream as is
            error = e
        try:
            loop.call_soon_threadsafe(settle, result, error)
        except RuntimeError:
            pass  # the event loop is closed: nobody waits for this answer any more

    try:
        # A full queue: wait for room, never more threads.
        while not _POOL.offer(job):
            if watch.closing.is_set():
                raise _Closed()
            await asyncio.sleep(_CLOSING_POLL_SECONDS)
        while True:
            if watch.closing.is_set():
                raise _Closed()
            await asyncio.wait({done}, timeout=_CLOSING_POLL_SECONDS)
            if done.done():
                return done.result()
    finally:
        # Left early (a stop, or the reader went away): the answer that
        # comes later is dropped.
        dropped.set()
        done.cancel()


async def _pause(watch: FamilyWatch, seconds: float) -> None:
    """Wait ``seconds``, or raise `_Closed` as soon as the service starts stopping."""
    end = time.monotonic() + seconds
    while not watch.closing.is_set():
        left = end - time.monotonic()
        if left <= 0:
            return
        await asyncio.sleep(min(left, _CLOSING_POLL_SECONDS))
    raise _Closed()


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
    out, the owner was revoked), after ``MAX_STREAM_SECONDS``, when an
    answer cannot be signed, and at once when the vitals service stops, even
    in the middle of a read or a signature."""
    from starlette.concurrency import run_in_threadpool

    opened = time.monotonic()
    request: Dict[str, Any] = dict(asked or {})

    async def signed(events: List[Tuple[int, str, Dict[str, Any]]]) -> Optional[bytes]:
        try:
            return await _unless_closing(watch, watch.signed_events, request, events)
        except ValueError as e:
            logger.warning("vouch vitals: a family change could not be signed (%s)", e)
            return None

    try:
        cursor: Optional[int] = None
        if after is not None:
            events, last = await _unless_closing(watch, watch.since, digest, after)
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
                if not await _unless_closing(watch, still_ok):
                    return
            if cursor is None:
                view = await _unless_closing(watch, watch.snapshot, digest)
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
            events, last = await _unless_closing(watch, watch.since, digest, cursor)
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
            await _pause(watch, 0.2)
    except _Closed:
        return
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
