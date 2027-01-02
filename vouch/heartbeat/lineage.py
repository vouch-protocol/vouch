"""
Session lineage for the Heartbeat Protocol (Specification §11.10).

An agent's heartbeat sessions form a chain. The first heartbeat of a session
(its opening, `interval_index` 0) names the session it follows in its signed
body: `"predecessor": {"session": "<previous session id>"}`, or
`"predecessor": "genesis"` for the agent's first session. A vitals service keeps
one chain head per agent DID: the session it accepted an opening for last.

- A vitals service that has never seen the DID takes any predecessor (first use)
  and records it.
- An opening for the head's own session is a resend, never a conflict.
- An opening that names the head starts the next session. A live head is
  then superseded: its session is refused from now on (`session_superseded`).
  A lapsed head may be followed too (lapse is no evidence of a copy), unless
  the vitals service asks for an operator's reset first (`lapse_requires_reset`).
- An opening that names anything else, "genesis" included, is refused
  (`predecessor_mismatch`), unless it carries the earlier openings
  (`lineage`, up to 4, outside the signed body: each is signed on its own)
  that link the head to it. A vitals service that missed some sessions (it failed
  over, or lagged) catches up that way. The refusal carries the head and
  its signed opening (`lineage_head`), so an agent can tell its own head
  from another key holder's, and an agent that lost its lineage file can
  follow it.
- Two openings with the same subject, the same key and the same predecessor
  session but different session ids prove the key is held twice. The
  vitals service freezes the DID for that key (`agent_frozen`) and keeps both
  openings as an equivocation proof that anyone can check with
  `verify_equivocation_proof`. Two openings that both name "genesis" are
  never a proof: an honest agent that starts again without its lineage file
  sends those, and a real second key holder is caught at its next
  succession. A freeze never runs out and holds for each key proven to be
  held twice. The operator's reset after a key rotation names the new key;
  a reset that names a frozen key is refused.

Two heartbeats of one session are never an equivocation (a resend, a
re-dated resend, a resend without its audience, or the next interval).

The mode (`--session-lineage`): `off` ignores lineage; `report` (the default
for this release) records heads and proofs and reports problems without
refusing anything, and takes openings without a predecessor; `enforce`
refuses as described and asks every new session for a predecessor
(`lineage_required`).

Limits: heads are per vitals service, so a copy that uses other vitals services is not
seen here (live_passes carry `sessionId` so verifiers can spot overlapping
sessions). `GET /equivocations/{did}` publishes the signed heartbeats of the
proof. Set `require_audience` so an opening cannot be replayed to another
vitals service.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from vouch import _forksafe
from vouch._durable import fsync_dir, make_folders

logger = logging.getLogger(__name__)

GENESIS = "genesis"
MAX_LINEAGE_LINKS = 4
# An opening with both signatures is about 4.4 KB, and at most about 9 KB with
# the largest ML-DSA keys and 16 vitals services. An opening past this cap is
# still taken: see `LineageRegistry` for what is kept of it.
MAX_OPENING_BYTES = 12_288
EQUIVOCATION_TYPE = "VouchHeartbeatEquivocation"

LINEAGE_OFF = "off"
LINEAGE_REPORT = "report"
LINEAGE_ENFORCE = "enforce"
LINEAGE_MODES = (LINEAGE_OFF, LINEAGE_REPORT, LINEAGE_ENFORCE)
DEFAULT_LINEAGE_MODE = LINEAGE_REPORT

REASON_PREDECESSOR_MISMATCH = "predecessor_mismatch"
REASON_PREDECESSOR_LAPSED = "predecessor_lapsed"
REASON_LINEAGE_REQUIRED = "lineage_required"
REASON_AGENT_FROZEN = "agent_frozen"
REASON_SESSION_SUPERSEDED = "session_superseded"
LINEAGE_REASONS = (
    REASON_PREDECESSOR_MISMATCH,
    REASON_PREDECESSOR_LAPSED,
    REASON_LINEAGE_REQUIRED,
)

# Heartbeat fields that ride along outside the signed body.
SIDECAR_FIELDS = ("authorityState", "lineage")

# How many proofs `proof_applies_to` checks for one DID (proofs for other
# DIDs are skipped first and never count).
MAX_PROOFS_CHECKED = 16

# Caps of the vitals service's lineage records.
DEFAULT_MAX_HEADS = 20_000
# Opening text kept for agents that are not listed, all together. Past it,
# the least recently used unlisted heads are let go (a lineage reset for
# those agents).
DEFAULT_MAX_UNLISTED_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_UNLISTED_FREEZES = 5_000
# How many freezes of unlisted agents keep a heartbeat past MAX_OPENING_BYTES
# in their proof. Past it the freeze is kept, with the heartbeat's size alone.
MAX_LONG_PROOFS = 32
MAX_SUCCESSORS_PER_AGENT = 8
MAX_SESSION_ID_LENGTH = 256


def _later(seen: str, kept: Any) -> bool:
    """Whether `seen` is after `kept`, both protocol times. They are compared
    as times, never as text: "12:00:01Z" and "12:00:01.5Z" sort the wrong way
    as text. A kept time that cannot be read never holds a new one back."""
    from vouch.timefmt import ProtocolTimeError, parse_protocol_time_ns

    if not isinstance(kept, str):
        return True
    try:
        before = parse_protocol_time_ns(kept)
    except ProtocolTimeError:
        return True
    return parse_protocol_time_ns(seen) > before


class LineageError(Exception):
    """Raised on a lineage store that cannot be used."""


def _lineage_rule(rule: str, **arguments: Any) -> Any:
    """One heartbeat lineage rule, run in the Rust core."""
    from vouch._corecall import call

    return call("lineage_rules", dict(arguments, fn=rule))["ok"]


def predecessor_problem(value: Any) -> Optional[str]:
    """Why a `predecessor` value is not well formed, or None.

    A predecessor is the text "genesis" (the agent's first session) or
    exactly ``{"session": "<id>"}`` with an id of 1 to
    MAX_SESSION_ID_LENGTH characters."""
    try:
        return _lineage_rule("predecessorProblem", value=value)
    except (TypeError, ValueError):
        return 'predecessor must be "genesis" or {"session": "<session id>"}'


def predecessor_key(value: Any) -> str:
    """A stable text for a well-formed predecessor: "genesis" or
    "session:<id>"."""
    return _lineage_rule("predecessorKey", value=value)


def session_key_of(session_id: str) -> str:
    return "session:" + session_id


def strip_sidecars(heartbeat: Dict[str, Any]) -> Dict[str, Any]:
    """The heartbeat without the fields that ride outside its signed body."""
    return {k: v for k, v in heartbeat.items() if k not in SIDECAR_FIELDS}


def opening_text(heartbeat: Dict[str, Any]) -> Optional[str]:
    """An opening as JCS text (sidecars left out), whatever its size. None when
    it has no JCS form."""
    from vouch.crypto import jcs

    try:
        raw = jcs.canonicalize(strip_sidecars(heartbeat))
    except (ValueError, TypeError, RecursionError):
        return None
    return raw.decode("utf-8")


def _bytes_of(text: Optional[str]) -> int:
    return len(text.encode("utf-8")) if text is not None else 0


def _too_long(text: Optional[str]) -> bool:
    return _bytes_of(text) > MAX_OPENING_BYTES


def _shown_did(did: str) -> str:
    """``did`` for one log line."""
    return "".join(c if c.isprintable() else "?" for c in did[:256])


def key_fingerprint(public_key: Any) -> Optional[str]:
    """The Multikey text of an Ed25519 public key, or None."""
    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.crypto.multikey import encode_ed25519_public

    try:
        return encode_ed25519_public(raw_public_key(public_key))
    except Exception:  # noqa: BLE001 - no usable key
        return None


# ---------------------------------------------------------------------------
# Equivocation proofs
# ---------------------------------------------------------------------------


def build_equivocation_proof(
    agent: str, first: Dict[str, Any], second: Dict[str, Any]
) -> Dict[str, Any]:
    """The proof that `agent`'s key signed two openings that follow the
    same predecessor in different sessions."""
    return {
        "type": EQUIVOCATION_TYPE,
        "agent": agent,
        "heartbeats": [strip_sidecars(first), strip_sidecars(second)],
    }


def _key_text(public_key: Any) -> Optional[str]:
    """The agent's key as the core reads it: a did:key DID, or the raw
    Ed25519 key in base64. None when the key is not usable."""
    if isinstance(public_key, str) and public_key.startswith("did:key:"):
        return public_key
    key = _coerce_key(public_key)
    if key is None:
        return None
    from cryptography.hazmat.primitives import serialization

    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def verify_equivocation_proof(
    proof: Any,
    public_key: Any,
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Tuple[bool, str]:
    """Check an equivocation proof against the agent's public keys.

    It holds when both heartbeats are well-formed heartbeats of `agent`, both
    are signed by `public_key` for assertionMethod (proof method of the
    agent's DID), both are openings naming the same predecessor session, and
    their session ids differ. Two heartbeats of one session never prove
    anything, and neither do two openings that both name "genesis": an
    honest agent that starts again without its lineage file sends those.

    Each heartbeat needs both the agent's signatures. Give its ML-DSA key as
    `mldsa_public_key`, or give `public_key` as {"ed25519": key, "mldsa":
    "u..."}, the agent's identity or its DID document. With one signature the
    reason is `post_quantum_required`, and with no ML-DSA key
    `mldsa_key_missing`. `require_post_quantum=False` checks the Ed25519
    signatures alone, for heartbeats made with an older version.
    The check runs in the Rust core, as in every SDK.

    Returns:
      (True, "equivocation_proven") or (False, reason).
    """
    if not isinstance(proof, dict) or proof.get("type") != EQUIVOCATION_TYPE:
        return False, "proof_malformed:type"
    from vouch.crypto.record_proofs import check_rule, note, signer_keys

    ed25519, mldsa = signer_keys(public_key, mldsa_public_key, proof.get("agent"))
    key = _key_text(ed25519)
    if key is None:
        return False, "proof_key_unusable"
    check_rule(require_post_quantum)
    try:
        verdict = _lineage_rule(
            "verifyEquivocationProof",
            proof=proof,
            publicKey=key,
            mldsaPublicKey=mldsa,
            requirePostQuantum=require_post_quantum,
        )
    except (TypeError, ValueError):
        return False, "proof_malformed:heartbeat"
    note(verdict["reason"], proof.get("agent"))
    return bool(verdict["valid"]), verdict["reason"]


def proof_applies_to(proofs: Any, did: str, public_key: Any) -> Optional[Dict[str, Any]]:
    """The first proof in `proofs` that holds for `did` under `public_key`.

    It is evidence against an agent, so the Ed25519 signatures alone are
    enough here: a second signature that is missing or cannot be checked never
    lets a copied key through.

    Proofs for other DIDs are skipped first; at most MAX_PROOFS_CHECKED
    proofs that name `did` are checked, wherever they sit in the list."""
    items = [p for p in proofs or [] if isinstance(p, dict) and p.get("agent") == did]
    key = _key_text(public_key)
    if not items or key is None:
        return None
    try:
        index = _lineage_rule("proofAppliesTo", proofs=items, did=did, publicKey=key)
    except (TypeError, ValueError):
        return None
    return items[index] if index >= 0 else None


# ---------------------------------------------------------------------------
# Vitals service side
# ---------------------------------------------------------------------------


@dataclass
class LineageDecision:
    """What the lineage rules say about one heartbeat of a new session."""

    accept: bool = True
    reason: Optional[str] = None
    proof: Optional[Dict[str, Any]] = None
    superseded: Optional[str] = None
    # (predecessor key, session id, opening text) to record as successions.
    successions: List[Tuple[str, str, Optional[str]]] = field(default_factory=list)
    new_head: Optional[Tuple[str, Optional[str]]] = None
    warnings: List[str] = field(default_factory=list)
    # With predecessor_mismatch or lineage_required: the chain head kept
    # here, {"session": id, "opening": the signed opening or None}, so the
    # agent can tell its own head from another key holder's.
    head: Optional[Dict[str, Any]] = None


def long_opening(decision: LineageDecision) -> Optional[int]:
    """The size of the longest opening `decision` records past
    MAX_OPENING_BYTES, or None when each one fits."""
    sizes = [_bytes_of(text) for _, _, text in decision.successions if _too_long(text)]
    return max(sizes) if sizes else None


def _head_view(head: Dict[str, Any]) -> Dict[str, Any]:
    text = head.get("opening")
    opening = None
    if isinstance(text, str):
        try:
            opening = json.loads(text)
        except ValueError:
            opening = None
    return {"session": head["session"], "opening": opening}


def _entry_problem(entry: Any) -> Optional[str]:
    """Why a journal entry does not have the shape this version writes, or
    None."""
    if not isinstance(entry, dict):
        return "an entry is not an object"
    op = entry.get("op")

    def record_ok(record: Any) -> bool:
        return (
            isinstance(record, dict)
            and isinstance(record.get("session"), str)
            and (record.get("key") is None or isinstance(record.get("key"), str))
            and (record.get("opening") is None or isinstance(record.get("opening"), str))
        )

    if op in ("head", "succ", "freeze", "drop_head", "unfreeze"):
        if not isinstance(entry.get("did"), str):
            return f"a {op} entry names no DID"
    if op == "head":
        return None if record_ok(entry.get("entry")) else "a head entry is malformed"
    if op == "succ":
        if not isinstance(entry.get("pred"), str) or not record_ok(entry.get("entry")):
            return "a succession entry is malformed"
        return None
    if op == "freeze":
        record = entry.get("entry")
        keys = record.get("keys") if isinstance(record, dict) else None
        if not isinstance(keys, dict) or not all(
            isinstance(k, str) and isinstance(v, dict) for k, v in keys.items()
        ):
            return "a freeze entry is malformed"
        return None
    if op in ("drop_head", "unfreeze"):
        return None
    if op == "auth":
        record = entry.get("entry")
        if (
            not isinstance(entry.get("key"), str)
            or not isinstance(record, dict)
            or not isinstance(record.get("epoch"), int)
        ):
            return "an authority entry is malformed"
        return None
    if op == "auth_drop":
        return None if isinstance(entry.get("key"), str) else "an authority drop is malformed"
    return f"unknown entry {op!r}"


def _opening_bytes(record: Any) -> int:
    text = record.get("opening") if isinstance(record, dict) else None
    return len(text) if isinstance(text, str) else 0


class LineageRegistry:
    """A vitals service's lineage records: chain heads, successions, freezes with
    their proofs, and the authority records of authority state by reference.

    An opening longer than MAX_OPENING_BYTES is never dropped without a word:
    the log names the agent and the size. A listed agent's is kept whole with
    its succession. For another agent the size is kept (`bytes`), so a second
    opening that follows the same session still freezes the DID, with the
    signed opening that came last as its proof.

    Memory only, or kept in a journal file (`path`, in the vitals service's data
    directory) written and fsynced before the vitals service answers. A line torn
    by a crash at the end of the journal is cut off at the next start; a
    damaged line anywhere else stops the vitals service from starting
    (`LineageError`), so no record is silently lost. Compaction writes a copy
    of the records to a new file off the request path and swaps it in.

    Heads of agents in `exempt` (the vitals service's listed agents) are never let
    go; heads of other agents are kept in a least-recently-used set of at
    most `max_heads`, whose opening text takes at most `max_unlisted_bytes`
    in all, and letting one go is a lineage reset for that agent (its next
    session is a first use). A HeartbeatVitals with `lapse_requires_reset`
    in enforce mode keeps every head it could still have to refuse a
    successor for (`keep_heads_of`): only a head whose session is still
    beating is let go. When none can go, `room_for` says so, and that
    vitals service refuses a new agent that is not listed instead. For an agent
    that is not listed, only the
    opening of its last succession keeps its text. Freezes never run out: a
    freeze holds for each key proven to be held twice; those of agents not in
    `exempt` share at most `max_unlisted_freezes` places (the oldest goes
    first when full). Authority records are kept per (issuer, subject) until
    an operator's reset.
    """

    def __init__(
        self,
        *,
        path: Optional[str] = None,
        exempt: Any = (),
        max_heads: int = DEFAULT_MAX_HEADS,
        max_unlisted_freezes: int = DEFAULT_MAX_UNLISTED_FREEZES,
        max_unlisted_bytes: int = DEFAULT_MAX_UNLISTED_BYTES,
        background_compaction: bool = True,
    ) -> None:
        self._lock = threading.RLock()
        self._path = path
        self._exempt = frozenset(exempt)
        self._max_heads = max_heads
        self._max_unlisted_freezes = max_unlisted_freezes
        self._max_unlisted_bytes = max_unlisted_bytes
        self._background = background_compaction
        self._heads: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._succ: Dict[str, "OrderedDict[str, Dict[str, Any]]"] = {}
        self._freezes: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._authority: Dict[str, Dict[str, Any]] = {}
        self._bytes: Dict[str, int] = {}
        self._journal_lines = 0
        # While a compaction writes its copy: the lines appended meanwhile,
        # which go into the new file too.
        self._compacting: Optional[List[str]] = None
        self._compactor: Optional[threading.Thread] = None
        # Set by HeartbeatVitals that keep lapses until a reset: a head
        # any of them keeps (`keep(did, head)` is true) is never let go.
        self._keep_head: List[Callable[[str, Dict[str, Any]], bool]] = []
        # The unlisted heads a rule might still let go, least recently used
        # first. A head a rule kept leaves it until the head changes or is
        # dropped: what a rule keeps is a session that lapsed, and a lapse
        # holds until a reset. So making room never asks the rules twice
        # about one kept head.
        self._evictable: "OrderedDict[str, None]" = OrderedDict()
        self._unlisted = 0
        self._held = 0
        if path is not None:
            self._load()

    def keep_heads_of(self, keep: Callable[[str, Dict[str, Any]], bool]) -> None:
        """Never let go of a head `keep(did, head)` is true for. Each call
        adds one more rule, and a rule is never taken away, so vitals services
        that share this registry keep every head any of them needs."""
        with self._lock:
            if keep not in self._keep_head:
                self._keep_head.append(keep)

    def _kept_locked(self, did: str) -> bool:
        head = self._heads.get(did)
        return head is not None and any(keep(did, dict(head)) for keep in self._keep_head)

    def _set_bytes(self, did: str, total: Optional[int]) -> None:
        self._held -= self._bytes.pop(did, 0)
        if total is not None:
            self._bytes[did] = total
            self._held += total

    def room_for(self, did: str, opening: Optional[Dict[str, Any]] = None) -> bool:
        """Whether a head for `did` fits under the caps, letting go only of
        heads no rule keeps. Always true for a listed agent or one with a
        head already."""
        with self._lock:
            if did in self._exempt or did in self._heads:
                return True
            text = opening_text(opening) if opening is not None else None
            return self._evict_plan(did, 0 if _too_long(text) else len(text or ""))[1]

    def touch_head(self, did: str, session_id: str, seen: str) -> None:
        """Record that `did`'s head session `session_id` was still beating at
        `seen` (ISO text, the form the vitals service writes), so a restart
        knows it was alive then. A time older than the one kept is left out.
        The line is written under the lock and synced to disk after it is let
        go, before this returns."""
        with self._lock:
            head = self._heads.get(did)
            if head is None or head.get("session") != session_id:
                return
            if not _later(seen, head.get("seen")):
                return
            fd = self._write(
                [{"op": "head", "did": did, "entry": dict(head, seen=seen)}], sync=False
            )
        if fd is not None:
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    def unlisted_heads(self) -> List[Tuple[str, Dict[str, Any]]]:
        """The heads of agents not in `exempt`, as (did, head) pairs."""
        with self._lock:
            return [(d, dict(h)) for d, h in self._heads.items() if d not in self._exempt]

    def lists(self, did: str) -> bool:
        """Whether `did` is one of this registry's listed agents (`exempt`)."""
        return did in self._exempt

    def drop_head(self, did: str, session_id: str) -> bool:
        """The operator's reset of `did`'s head when it is `session_id`: the
        agent's next session is then a first use. Returns True when it was."""
        with self._lock:
            head = self._heads.get(did)
            if head is None or head.get("session") != session_id:
                return False
            self._write([{"op": "drop_head", "did": did}])
            return True

    # -- persistence -------------------------------------------------------

    def _load(self) -> None:
        assert self._path is not None
        try:
            with open(self._path, "rb") as handle:
                raw = handle.read()
        except FileNotFoundError:
            return
        complete = raw.rfind(b"\n") + 1
        if complete < len(raw):
            # A line torn by a crash mid-write: cut it off, so the next
            # append starts on a line of its own.
            with open(self._path, "r+b") as handle:
                handle.truncate(complete)
                handle.flush()
                os.fsync(handle.fileno())
        for number, line in enumerate(raw[:complete].split(b"\n")[:-1], start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                entry = None
                problem: Optional[str] = "the line is not JSON"
            else:
                problem = _entry_problem(entry)
            if problem is not None:
                raise LineageError(
                    f"the lineage journal {self._path} is damaged at line {number} "
                    f"({problem}): restore it from a backup, or move it aside to start "
                    "with no lineage records"
                )
            self._replay(entry)
            self._journal_lines += 1

    def _replay(self, entry: Dict[str, Any]) -> None:
        op = entry.get("op")
        did = entry.get("did")
        if op == "head" and isinstance(did, str):
            if did not in self._heads and did not in self._exempt:
                self._unlisted += 1
            self._heads[did] = entry["entry"]
            self._heads.move_to_end(did)
            if did not in self._exempt:
                self._evictable[did] = None
                self._evictable.move_to_end(did)
            self._recount(did)
        elif op == "drop_head" and isinstance(did, str):
            if self._heads.pop(did, None) is not None and did not in self._exempt:
                self._unlisted -= 1
            self._evictable.pop(did, None)
            self._succ.pop(did, None)
            self._set_bytes(did, None)
        elif op == "succ" and isinstance(did, str):
            succ = self._succ.setdefault(did, OrderedDict())
            succ.pop(entry["pred"], None)
            succ[entry["pred"]] = entry["entry"]
            while len(succ) > MAX_SUCCESSORS_PER_AGENT:
                succ.popitem(last=False)
            if did not in self._exempt:
                # Only the last succession keeps its opening text.
                for pred in list(succ)[:-1]:
                    if succ[pred].get("opening") is not None:
                        succ[pred] = dict(succ[pred], opening=None)
            self._recount(did)
        elif op == "freeze" and isinstance(did, str):
            self._freezes[did] = entry["entry"]
            self._freezes.move_to_end(did)
        elif op == "unfreeze" and isinstance(did, str):
            self._freezes.pop(did, None)
        elif op == "auth":
            self._authority[entry["key"]] = entry["entry"]
        elif op == "auth_drop":
            self._authority.pop(entry["key"], None)

    def _recount(self, did: str) -> None:
        if did in self._exempt:
            return
        total = _opening_bytes(self._heads.get(did))
        total += sum(_opening_bytes(r) for r in self._succ.get(did, {}).values())
        self._set_bytes(did, total)

    def _write(self, entries: List[Dict[str, Any]], sync: bool = True) -> Optional[int]:
        """Replay and append `entries`. With `sync` the lines are on disk on
        return; without it, the open file is returned for the caller to sync
        and close once it lets go of the lock (a compaction that swaps the
        file meanwhile copies these lines into the new one and syncs it)."""
        for entry in entries:
            self._replay(entry)
        if self._path is None or not entries:
            return None
        text = "".join(json.dumps(e, separators=(",", ":"), sort_keys=True) + "\n" for e in entries)
        made = not os.path.exists(self._path)
        fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        handed = False
        try:
            os.write(fd, text.encode("utf-8"))
            if sync or made:
                os.fsync(fd)
            if not sync:
                handed = True
        finally:
            if not handed:
                os.close(fd)
        if made:
            # A new journal's name is on disk only once its folder is flushed:
            # a power cut could otherwise take the whole file, and every
            # freeze in it, away.
            fsync_dir(os.path.dirname(self._path))
        if self._compacting is not None:
            self._compacting.append(text)
        self._journal_lines += len(entries)
        if self._compacting is None and self._journal_lines > 4 * self._size() + 1000:
            try:
                self._start_compaction()
            except BaseException:
                if handed:
                    os.close(fd)
                raise
        return fd if handed else None

    def _size(self) -> int:
        return (
            len(self._heads)
            + sum(len(s) for s in self._succ.values())
            + len(self._freezes)
            + len(self._authority)
        )

    def _snapshot(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for did, entry in self._heads.items():
            out.append({"op": "head", "did": did, "entry": entry})
        for did, succ in self._succ.items():
            for pred, entry in succ.items():
                out.append({"op": "succ", "did": did, "pred": pred, "entry": entry})
        for did, entry in self._freezes.items():
            out.append({"op": "freeze", "did": did, "entry": entry})
        for key, entry in self._authority.items():
            out.append({"op": "auth", "key": key, "entry": entry})
        return out

    def _start_compaction(self) -> None:
        """Copy the records as text (under the lock) and write the new
        journal off the request path. Lines appended meanwhile go to the old
        journal as always, and into the new one before it is swapped in."""
        lines = self._snapshot()
        text = "".join(json.dumps(e, separators=(",", ":"), sort_keys=True) + "\n" for e in lines)
        self._compacting = []
        if self._background:
            self._compactor = threading.Thread(
                target=self._finish_compaction, args=(text, len(lines)), daemon=True
            )
            self._compactor.start()
        else:
            self._finish_compaction(text, len(lines))

    def _finish_compaction(self, text: str, count: int) -> None:
        assert self._path is not None
        temp = self._path + ".tmp"
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, text.encode("utf-8"))
                with self._lock:
                    appended = self._compacting or []
                    for later in appended:
                        os.write(fd, later.encode("utf-8"))
                    os.fsync(fd)
                    os.close(fd)
                    fd = -1
                    os.replace(temp, self._path)
                    fsync_dir(os.path.dirname(self._path))
                    self._journal_lines = count + sum(t.count("\n") for t in appended)
                    self._compacting = None
            finally:
                if fd >= 0:
                    os.close(fd)
        except OSError:
            # The old journal holds every record: compaction is tried again
            # later.
            with self._lock:
                self._compacting = None

    def wait_for_compaction(self) -> None:
        """Wait until a compaction running in the background is done."""
        thread = self._compactor
        if thread is not None:
            thread.join()

    # -- heads, successions, freezes ----------------------------------------

    def head(self, did: str) -> Optional[Dict[str, Any]]:
        """The chain head kept for `did`: {"session", "key", "opening"}."""
        with self._lock:
            return self._head_locked(did)

    def _head_locked(self, did: str) -> Optional[Dict[str, Any]]:
        """The head of `did` with its opening, which is kept once: with the
        head, or with the succession that made it one."""
        entry = self._heads.get(did)
        if entry is None:
            return None
        head = dict(entry)
        if head.get("opening") is None:
            for record in self._succ.get(did, {}).values():
                text = record.get("opening")
                if record["session"] == head["session"] and not _too_long(text):
                    head["opening"] = text
        return head

    def frozen(self, did: str, key: Optional[str]) -> Optional[Dict[str, Any]]:
        """The equivocation proof that freezes `did` for `key`, or None. Only
        a key proven to be held twice is frozen; a key the agent rotated to
        is not."""
        with self._lock:
            entry = self._freezes.get(did)
            if entry is None or key is None:
                return None
            proof = entry["keys"].get(key)
            return dict(proof) if proof is not None else None

    def frozen_keys(self, did: str) -> List[str]:
        """The keys `did` is frozen for."""
        with self._lock:
            entry = self._freezes.get(did)
            return list(entry["keys"]) if entry is not None else []

    def equivocations(self, did: str) -> List[Dict[str, Any]]:
        """The equivocation proofs kept for `did`, one per frozen key
        (published, see N4)."""
        with self._lock:
            entry = self._freezes.get(did)
            return [dict(p) for p in entry["keys"].values()] if entry is not None else []

    def decide(
        self,
        *,
        did: str,
        key: Optional[str],
        session_id: str,
        opening: Optional[Dict[str, Any]],
        predecessor: Any,
        links: Optional[List[Any]],
        head_state: Callable[[str], Optional[str]],
        lapse_requires_reset: bool = False,
        mldsa_key: Optional[str] = None,
        require_post_quantum: bool = True,
    ) -> LineageDecision:
        """The lineage verdict for the first heartbeat this vitals service sees of
        session `session_id`. `opening` is the heartbeat when it is an opening
        (it carries `predecessor`), else None. `head_state(session)` says
        whether a session is "lapsed", "broken", "superseded" or live (None).
        Each of `links` needs both signatures of the agent: `key` checks the
        first and `mldsa_key` (its ML-DSA Multikey) the second.
        Nothing is recorded here: call `apply` once the heartbeat is accepted
        (and `freeze` at once for a proof).

        An opening that names "genesis" while a head is kept is never a
        proof (an honest agent that lost its lineage file sends one): it is
        answered `predecessor_mismatch` with the head, and a real second key
        holder is caught at its next succession."""
        second = (mldsa_key, require_post_quantum)
        with self._lock:
            text = opening_text(opening) if opening is not None else None
            head = self._head_locked(did)
            pk = predecessor_key(predecessor) if predecessor is not None else None
            if pk is None and links and key is not None:
                # A later heartbeat of a session whose opening this vitals service
                # missed, sent with that opening beside it.
                for link in links[: MAX_LINEAGE_LINKS + 1]:
                    parsed = _checked_link(link, did, key, second)
                    if parsed is not None and parsed[1] == session_id:
                        pk, text = parsed[0], parsed[2]
                        break
            if head is None:
                decision = LineageDecision(new_head=(session_id, text))
                if pk is not None:
                    decision.successions.append((pk, session_id, text))
                return decision
            if head["session"] == session_id:
                return LineageDecision()
            if pk is None:
                return LineageDecision(
                    accept=False,
                    reason=REASON_LINEAGE_REQUIRED,
                    new_head=(session_id, text),
                    superseded=head["session"] if head_state(head["session"]) is None else None,
                    head=_head_view(head),
                )
            succ = self._succ.get(did, OrderedDict())
            if pk != GENESIS:
                proof = self._conflict(did, key, succ, pk, session_id, text)
                if proof is not None:
                    return LineageDecision(accept=False, reason=REASON_AGENT_FROZEN, proof=proof)
            head_key = session_key_of(head["session"])
            state = head_state(head["session"])
            if pk == head_key:
                if state == "lapsed" and lapse_requires_reset:
                    return LineageDecision(accept=False, reason=REASON_PREDECESSOR_LAPSED)
                return LineageDecision(
                    superseded=head["session"] if state is None else None,
                    successions=[(pk, session_id, text)],
                    new_head=(session_id, text),
                )
            path = self._link_path(did, key, head_key, pk, links, second)
            if path is None:
                return LineageDecision(
                    accept=False, reason=REASON_PREDECESSOR_MISMATCH, head=_head_view(head)
                )
            for link_pred, link_session, link_text in path:
                proof = self._conflict(did, key, succ, link_pred, link_session, link_text)
                if proof is not None:
                    return LineageDecision(accept=False, reason=REASON_AGENT_FROZEN, proof=proof)
            if state == "lapsed" and lapse_requires_reset:
                return LineageDecision(accept=False, reason=REASON_PREDECESSOR_LAPSED)
            return LineageDecision(
                superseded=head["session"] if state is None else None,
                successions=path + [(pk, session_id, text)],
                new_head=(session_id, text),
            )

    def _conflict(
        self,
        did: str,
        key: Optional[str],
        succ: "OrderedDict[str, Dict[str, Any]]",
        pk: str,
        session_id: str,
        text: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        prior = succ.get(pk)
        if (
            pk == GENESIS
            or prior is None
            or prior.get("session") == session_id
            or key is None
            or prior.get("key") != key
            or text is None
        ):
            return None
        if not prior.get("opening"):
            if "bytes" not in prior:
                return None
            # This vitals service checked the earlier opening's signature when it
            # came, and it was too long to keep.
            return {
                "type": EQUIVOCATION_TYPE,
                "agent": did,
                "heartbeats": [strip_sidecars(json.loads(text))],
                "notKept": [{"session": prior["session"], "bytes": prior["bytes"]}],
            }
        return build_equivocation_proof(did, json.loads(prior["opening"]), json.loads(text))

    def _link_path(
        self,
        did: str,
        key: Optional[str],
        head_key: str,
        target: str,
        links: Optional[List[Any]],
        second: Tuple[Optional[str], bool],
    ) -> Optional[List[Tuple[str, str, Optional[str]]]]:
        """The earlier openings in `links` that lead from the head to the
        session `target` names, each checked as a signed opening of `did`
        under `key`. None when they do not."""
        if not links or key is None:
            return None
        checked: Dict[str, Tuple[str, Optional[str]]] = {}
        for link in links[: MAX_LINEAGE_LINKS + 1]:
            parsed = _checked_link(link, did, key, second)
            if parsed is None:
                continue
            link_pred, link_session, link_text = parsed
            checked[link_pred] = (link_session, link_text)
        path: List[Tuple[str, str, Optional[str]]] = []
        current = head_key
        for _ in range(MAX_LINEAGE_LINKS):
            step = checked.get(current)
            if step is None:
                return None
            path.append((current, step[0], step[1]))
            current = session_key_of(step[0])
            if current == target:
                return path
        return None

    def apply(
        self, did: str, key: Optional[str], decision: LineageDecision, at: Optional[str] = None
    ) -> None:
        """Record an accepted decision (written before the answer). `at`, when
        given, is kept with a new head as the time its session started."""
        with self._lock:
            entries: List[Dict[str, Any]] = []
            listed = did in self._exempt
            for pred, session, text in decision.successions:
                kept: Dict[str, Any] = {"session": session, "key": key, "opening": text}
                if _too_long(text):
                    kept["bytes"] = _bytes_of(text)
                    if not listed:
                        kept["opening"] = None
                    logger.warning(
                        "the opening of a session of %s is %d bytes, over the %d kept: %s",
                        _shown_did(did),
                        kept["bytes"],
                        MAX_OPENING_BYTES,
                        "kept whole, since the agent is listed" if listed else "its size is kept",
                    )
                entries.append({"op": "succ", "did": did, "pred": pred, "entry": kept})
            if decision.new_head is not None:
                session, text = decision.new_head
                if _too_long(text) or any(s == session and t for _, s, t in decision.successions):
                    text = None  # its succession keeps it
                record: Dict[str, Any] = {"session": session, "key": key, "opening": text}
                if at is not None:
                    record["at"] = at
                entries.append({"op": "head", "did": did, "entry": record})
            adding = sum(len(e["entry"]["opening"] or "") for e in entries)
            entries.extend(self._evict_heads(did, adding))
            self._write(entries)

    def _evict_heads(self, adding: str, adding_bytes: int = 0) -> List[Dict[str, Any]]:
        return self._evict_plan(adding, adding_bytes)[0]

    def _evict_plan(self, adding: str, adding_bytes: int = 0) -> Tuple[List[Dict[str, Any]], bool]:
        """The least recently used unlisted heads to let go while over a cap,
        and whether that brings the heads under the caps. A head a
        `keep_heads_of` rule keeps is skipped, and is not asked about again
        until it changes, so the work done is bounded by the heads let go
        plus the heads newly found kept."""
        over = self._unlisted + (0 if adding in self._heads or adding in self._exempt else 1)
        held = self._held
        if adding not in self._exempt:
            held += adding_bytes
        out: List[Dict[str, Any]] = []
        kept: List[str] = []
        for did in self._evictable:
            if not (over > self._max_heads or held > self._max_unlisted_bytes):
                break
            if did == adding:
                continue
            if self._kept_locked(did):
                kept.append(did)
                continue
            out.append({"op": "drop_head", "did": did})
            over -= 1
            held -= self._bytes.get(did, 0)
        for did in kept:
            del self._evictable[did]
        return out, not (over > self._max_heads or held > self._max_unlisted_bytes)

    def freeze(self, did: str, key: Optional[str], proof: Dict[str, Any]) -> None:
        """Freeze `did` for `key` with its proof. Never runs out. Another key
        proven to be held twice later is added to the DID's frozen keys."""
        if key is None:
            return
        with self._lock:
            existing = self._freezes.get(did)
            keys = dict(existing["keys"]) if existing is not None else {}
            if key in keys:
                return
            keys[key] = self._proof_to_keep(did, proof)
            entries = [{"op": "freeze", "did": did, "entry": {"keys": keys}}]
            if did not in self._exempt and existing is None:
                unlisted = [d for d in self._freezes if d not in self._exempt and d != did]
                while len(unlisted) + 1 > self._max_unlisted_freezes and unlisted:
                    entries.append({"op": "unfreeze", "did": unlisted.pop(0)})
            self._write(entries)

    def _proof_to_keep(self, did: str, proof: Dict[str, Any]) -> Dict[str, Any]:
        """`proof`, without its heartbeats past MAX_OPENING_BYTES when `did` is
        not listed and MAX_LONG_PROOFS such proofs are kept already."""
        beats = proof.get("heartbeats") or []
        sizes = [_bytes_of(opening_text(b)) for b in beats]
        if did in self._exempt or all(size <= MAX_OPENING_BYTES for size in sizes):
            return proof
        held = sum(
            1
            for other, entry in self._freezes.items()
            if other not in self._exempt
            for kept in entry["keys"].values()
            if kept.get("long") is True
        )
        if held < MAX_LONG_PROOFS:
            return dict(proof, long=True)
        logger.warning(
            "the proof that freezes %s holds a heartbeat of %d bytes and there is no room for "
            "it: the freeze is kept without it",
            _shown_did(did),
            max(sizes),
        )
        gone = list(proof.get("notKept") or [])
        short = []
        for beat, size in zip(beats, sizes):
            if size <= MAX_OPENING_BYTES:
                short.append(beat)
            else:
                gone.append({"session": beat.get("session_id"), "bytes": size})
        return dict(proof, heartbeats=short, notKept=gone)

    def rotate_key(self, did: str, new_key: str) -> bool:
        """The operator's reset after a key rotation: openings signed with
        `new_key` start a new lineage; every frozen key stays frozen. Returns
        True when the DID was frozen.

        Raises:
          LineageError: `new_key` is one of the DID's frozen keys
            ("new_key_is_frozen"): a reset never unfreezes a copied key.
        """
        with self._lock:
            existing = self._freezes.get(did)
            if existing is not None and new_key in existing["keys"]:
                raise LineageError("new_key_is_frozen")
            self._write([{"op": "drop_head", "did": did}])
            return existing is not None

    # -- authority records ---------------------------------------------------

    @staticmethod
    def _auth_key(issuer: str, subject: str) -> str:
        return json.dumps([issuer, subject], separators=(",", ":"))

    def authority_record(self, issuer: str, subject: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            entry = self._authority.get(self._auth_key(issuer, subject))
            return dict(entry) if entry is not None else None

    def authority_records_of(self, subject: str) -> List[Dict[str, Any]]:
        """Every authority record kept for `subject` (with its issuer)."""
        with self._lock:
            out = []
            for key, entry in self._authority.items():
                issuer, who = json.loads(key)
                if who == subject:
                    out.append(dict(entry, issuer=issuer))
            return out

    def put_authority(self, issuer: str, subject: str, record: Dict[str, Any]) -> None:
        """Keep a verified state when its epoch is at least the one held."""
        with self._lock:
            key = self._auth_key(issuer, subject)
            held = self._authority.get(key)
            if held is not None and held["epoch"] > record["epoch"]:
                return
            if held == record:
                return
            self._write([{"op": "auth", "key": key, "entry": record}])

    def reset_authority(self, subject: str, issuer: Optional[str] = None) -> int:
        """The operator's reset of a subject's authority records (all, or one
        issuer's). Returns how many were dropped."""
        with self._lock:
            keys = [
                key
                for key in self._authority
                if json.loads(key)[1] == subject
                and (issuer is None or json.loads(key)[0] == issuer)
            ]
            self._write([{"op": "auth_drop", "key": key} for key in keys])
            return len(keys)


def _checked_link(
    link: Any,
    did: str,
    key: str,
    second: Tuple[Optional[str], bool],
    *,
    any_name: bool = False,
) -> Optional[Tuple[str, str, Optional[str]]]:
    """(predecessor key, session id, text) of a lineage link that is a
    well-formed opening of `did` signed with `key`, else None. `second` is the
    agent's ML-DSA key and whether its signature is asked for. The proof names
    the key the way it is published, as a vitals service asks of a heartbeat. With
    `any_name`, any name under `did` will do: an agent reads what a vitals service
    shows it that way, since only its key can have signed it."""
    from vouch.crypto.record_proofs import proofs_of, signature_problem
    from vouch.heartbeat.session import HeartbeatError, HeartbeatRequest, _first_heartbeat_problem
    from vouch.crypto import data_integrity
    from vouch.crypto.multikey import decode

    if not isinstance(link, dict):
        return None
    text = opening_text(link)
    if text is None:
        return None
    signed = strip_sidecars(link)
    try:
        request = HeartbeatRequest.from_dict(signed)
    except (HeartbeatError, ValueError, TypeError, RecursionError):
        return None
    if request.subject_did != did or request.predecessor is None:
        return None
    signatures = proofs_of(signed)
    if not signatures or not all(isinstance(p, dict) for p in signatures):
        return None
    if any_name:
        methods = [p.get("verificationMethod") for p in signatures]
        if any(not isinstance(m, str) or m.split("#", 1)[0] != did for m in methods):
            return None
    # The vitals service's own rule: a proof for assertionMethod naming the agent.
    elif _first_heartbeat_problem(request) is not None or not all(
        data_integrity._proof_bound_to_issuer(p, did) for p in signatures
    ):
        return None
    try:
        from vouch.crypto.ed25519_check import public_key_from_bytes

        alg, raw = decode(key)
        if alg != "Ed25519" or signature_problem(
            signed,
            did,
            public_key_from_bytes(raw),
            mldsa_public_key=second[0],
            require_post_quantum=second[1],
        ):
            return None
    except Exception:  # noqa: BLE001 - a link that does not verify is no link
        return None
    return predecessor_key(request.predecessor), request.session_id, text


# ---------------------------------------------------------------------------
# Agent side
# ---------------------------------------------------------------------------


def default_lineage_dir() -> str:
    """Where agents keep their lineage files: `lineage/` in the key store."""
    from vouch.keys import KEYS_DIR

    return os.path.join(KEYS_DIR, "lineage")


class AgentLineageStore:
    """An agent's lineage on disk, one file per DID, held under a lock.

    The file keeps the agent's chain head (the session it opened last), the
    opening it sent for it and whether a vitals service confirmed it, the last
    few openings (sent along as `lineage`), and the digests of the openings
    it signed (to tell its own openings in an equivocation proof from
    another key holder's). It is written and fsynced before an opening is
    sent. Only one process may hold a DID's lineage at a time: a second one
    is refused (two processes with one key would fork the chain).

    The store never makes up a history. Pass `create=True` once, when the
    agent's key is made: the file then records that the agent starts at
    "genesis". Without it, a missing file means the agent's history is not
    known here (the file was lost, or never kept): its next session names no
    predecessor, and the scheduler follows the chain head a vitals service
    answers with.

    A store belongs to the process that opened it. A forked copy of that
    process holds no lock and cannot write: it opens a store of its own.
    """

    def __init__(self, did: str, directory: Optional[str] = None, *, create: bool = False) -> None:
        import hashlib

        from vouch.keys import _try_lock

        self.did = did
        self._process = _forksafe.process_mark()
        self.directory = directory or default_lineage_dir()
        make_folders(os.path.abspath(self.directory))
        name = hashlib.sha256(did.encode("utf-8")).hexdigest()[:32]
        self.path = os.path.join(self.directory, name + ".json")
        self._lock_fd = os.open(self.path + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            _try_lock(self._lock_fd)
        except OSError:
            os.close(self._lock_fd)
            raise LineageError(
                f"another process holds the lineage of {did}: two processes with one "
                "key would fork the session chain"
            ) from None
        self.data = self._read()
        if create and not self.data.get("exists"):
            # A new key: its first session follows "genesis".
            self.data["genesis"] = True
            self._save()
        _forksafe.track(self)

    def _after_fork(self) -> None:
        """In a forked copy: let go of the copied lock file, without the
        unlock call that would also unlock it for the first process."""
        fd, self._lock_fd = self._lock_fd, None  # type: ignore[assignment]
        if fd is not None:
            os.close(fd)

    def _in_a_copy(self) -> bool:
        return _forksafe.process_mark() != self._process

    def _check_process(self) -> None:
        if self._in_a_copy():
            raise LineageError(
                "this process is a copy (a fork) of the one that opened this lineage store, "
                "and two processes cannot share one history. Open a new AgentLineageStore in "
                "this process, once the first process has closed its own"
            )

    def _read(self) -> Dict[str, Any]:
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except FileNotFoundError:
            return {"did": self.did, "head": None, "pending": None, "openings": [], "digests": []}
        except ValueError as e:
            raise LineageError(f"the lineage file {self.path} is damaged: {e}") from None
        if not isinstance(data, dict) or data.get("did") != self.did:
            raise LineageError(f"the lineage file {self.path} belongs to another DID")
        data["exists"] = True
        return data

    @property
    def known(self) -> bool:
        """True when the store holds the agent's history: it was made with
        the key (`create=True`) or holds an opening."""
        return bool(self.data.get("genesis")) or self.data.get("head") is not None

    @property
    def starts_at_genesis(self) -> bool:
        """True when the agent's next session is its first ("genesis")."""
        return bool(self.data.get("genesis")) and self.data.get("head") is None

    def _save(self) -> None:
        self._check_process()
        temp = self.path + ".tmp"
        data = {k: v for k, v in self.data.items() if k != "exists"}
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(data, separators=(",", ":")).encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, self.path)
        fsync_dir(os.path.dirname(self.path))
        self.data["exists"] = True

    @property
    def head(self) -> Optional[str]:
        return self.data.get("head")

    @property
    def pending(self) -> Optional[Dict[str, Any]]:
        """The last opening sent, when no vitals service confirmed it yet."""
        pending = self.data.get("pending")
        return dict(pending) if isinstance(pending, dict) else None

    @property
    def openings(self) -> List[Dict[str, Any]]:
        return [dict(o) for o in self.data.get("openings") or []]

    @property
    def digests(self) -> List[str]:
        return list(self.data.get("digests") or [])

    def record_opening(self, session_id: str, opening: Dict[str, Any], digest: str) -> None:
        """Write the new head and its opening (unconfirmed) before sending."""
        self._check_process()
        stripped = strip_sidecars(opening)
        openings = [o for o in self.openings if o.get("session_id") != session_id]
        openings.append(stripped)
        digests = [d for d in self.digests if d != digest] + [digest]
        self.data.update(
            head=session_id,
            pending=stripped,
            openings=openings[-MAX_LINEAGE_LINKS - 1 :],
            digests=digests[-64:],
        )
        self._save()

    def confirm(self, session_id: str) -> None:
        """A vitals service accepted the opening of `session_id`."""
        pending = self.data.get("pending")
        if isinstance(pending, dict) and pending.get("session_id") == session_id:
            self._check_process()
            self.data["pending"] = None
            self._save()

    def close(self) -> None:
        from vouch.keys import _unlock

        if self._lock_fd is not None:
            try:
                if not self._in_a_copy():
                    _unlock(self._lock_fd)
            finally:
                os.close(self._lock_fd)
                self._lock_fd = None  # type: ignore[assignment]


def opening_digest(heartbeat: Dict[str, Any]) -> Optional[str]:
    """The digest an agent keeps of an opening it signed (its content without
    issued_at, audience or sidecars)."""
    from vouch.heartbeat.session import HeartbeatError, HeartbeatRequest

    try:
        return HeartbeatRequest.from_dict(strip_sidecars(heartbeat)).content_digest(
            include_audience=False
        )
    except (HeartbeatError, ValueError, TypeError, RecursionError):
        return None


def freeze_verdict(
    proof: Any,
    did: str,
    public_key: Any,
    own_digests: List[str],
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> str:
    """An agent's reading of a freeze answer: "key_copy_proven" when the
    proof holds and one of its openings is not one this agent signed,
    "lineage_bug" when the proof holds but both openings are its own (it
    lost track of its own chain), "key_copy_or_lineage_lost" when the proof
    holds but this agent keeps no record of the openings it signed (a second
    key holder, or this agent lost its lineage file), "unproven" otherwise."""
    if not isinstance(proof, dict) or proof.get("agent") != did:
        return "unproven"
    ok, _ = verify_equivocation_proof(
        proof,
        public_key,
        mldsa_public_key=mldsa_public_key,
        require_post_quantum=require_post_quantum,
    )
    if not ok:
        return "unproven"
    mine = set(own_digests)
    if not mine:
        return "key_copy_or_lineage_lost"
    digests = [opening_digest(b) for b in proof["heartbeats"]]
    if all(d is not None and d in mine for d in digests):
        return "lineage_bug"
    return "key_copy_proven"


def foreign_head_opening(
    head: Any,
    did: str,
    public_key: Any,
    own_digests: List[str],
    *,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> bool:
    """True when a vitals service's chain head (`{"session", "opening"}` from a
    `predecessor_mismatch` answer) is an opening signed with this agent's key
    that this agent never signed: only another holder of the key can have
    made it. False when it cannot be shown (no opening, another key, or no
    record of this agent's own openings)."""
    if not own_digests or not isinstance(head, dict):
        return False
    opening = head.get("opening")
    if not isinstance(opening, dict):
        return False
    key = key_fingerprint(_coerce_key(public_key))
    from vouch.crypto.record_proofs import mldsa_multikey

    second = (mldsa_multikey(mldsa_public_key), require_post_quantum)
    if key is None or _checked_link(opening, did, key, second, any_name=True) is None:
        return False
    digest = opening_digest(opening)
    return digest is not None and digest not in set(own_digests)


def _coerce_key(public_key: Any) -> Any:
    from vouch.verifier import _coerce_ed25519_public_key, _resolve_did_key

    if isinstance(public_key, str) and public_key.startswith("did:key:"):
        return _resolve_did_key(public_key)
    return _coerce_ed25519_public_key(public_key)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


__all__ = [
    "GENESIS",
    "MAX_LINEAGE_LINKS",
    "MAX_OPENING_BYTES",
    "EQUIVOCATION_TYPE",
    "LINEAGE_MODES",
    "DEFAULT_LINEAGE_MODE",
    "LINEAGE_OFF",
    "LINEAGE_REPORT",
    "LINEAGE_ENFORCE",
    "REASON_PREDECESSOR_MISMATCH",
    "REASON_PREDECESSOR_LAPSED",
    "REASON_LINEAGE_REQUIRED",
    "REASON_AGENT_FROZEN",
    "REASON_SESSION_SUPERSEDED",
    "LineageError",
    "LineageDecision",
    "LineageRegistry",
    "AgentLineageStore",
    "build_equivocation_proof",
    "verify_equivocation_proof",
    "proof_applies_to",
    "freeze_verdict",
    "foreign_head_opening",
    "MAX_PROOFS_CHECKED",
    "opening_digest",
    "predecessor_problem",
    "default_lineage_dir",
]
