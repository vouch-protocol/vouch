"""
Session lineage for the Heartbeat Protocol (Specification §11.10).

An agent's heartbeat sessions form a chain. The first heartbeat of a session
(its opening, `interval_index` 0) names the session it follows in its signed
body: `"predecessor": {"session": "<previous session id>"}`, or
`"predecessor": "genesis"` for the agent's first session. A validator keeps
one chain head per agent DID: the session it accepted an opening for last.

- A validator that has never seen the DID takes any predecessor (first use)
  and records it.
- An opening for the head's own session is a resend, never a conflict.
- An opening that names the head starts the next session. A live head is
  then superseded: its session is refused from now on (`session_superseded`).
  A lapsed head may be followed too (lapse is no evidence of a copy), unless
  the validator asks for an operator's reset first (`lapse_requires_reset`).
- An opening that names anything else, "genesis" included, is refused
  (`predecessor_mismatch`), unless it carries the earlier openings
  (`lineage`, up to 4, outside the signed body: each is signed on its own)
  that link the head to it. A validator that missed some sessions (it failed
  over, or lagged) catches up that way. The refusal carries the head and
  its signed opening (`lineage_head`), so an agent can tell its own head
  from another key holder's, and an agent that lost its lineage file can
  follow it.
- Two openings with the same subject, the same key and the same predecessor
  session but different session ids prove the key is held twice. The
  validator freezes the DID for that key (`agent_frozen`) and keeps both
  openings as an equivocation proof that anyone can check with
  `verify_equivocation_proof`. It checks every opening the way a proof is
  checked before it takes it, so the proof holds. Two openings that both
  name "genesis" are never a proof: an honest agent that starts again
  without its lineage file sends those, and a real second key holder is
  caught at its next succession. A freeze never runs out and holds for each
  key held twice. The operator's reset after a key rotation names the new
  key; a reset that names a frozen key is refused.
- A registry may keep an opening without its text, or one written under
  other rules. When a second opening under the same key follows the same
  session as such a record, the validator freezes the key too, and shows
  no proof: it checked both signatures itself, and nobody else can.

Two heartbeats of one session are never an equivocation (a resend, a
re-dated resend, a resend without its audience, or the next interval).

The mode (`--session-lineage`): `off` ignores lineage; `report` (the default
for this release) records heads and proofs and reports problems without
refusing anything, and takes openings without a predecessor; `enforce`
refuses as described, asks every new session for a predecessor
(`lineage_required`), and takes a session's first heartbeat only when it is
at most MAX_OPENING_BYTES long, so its text is always kept.

Limits: heads are per validator, so a copy that uses other validators is not
seen here (vouchers carry `sessionId` so verifiers can spot overlapping
sessions). `GET /equivocations/{did}` publishes the signed heartbeats of the
proof. Set `require_audience` so an opening cannot be replayed to another
validator.
"""

from __future__ import annotations

import base64
import json
import os
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from vouch import _forksafe

GENESIS = "genesis"
MAX_LINEAGE_LINKS = 4
# An opening is kept (as JCS text) for proofs and links only when it is at
# most this long.
MAX_OPENING_BYTES = 4096
EQUIVOCATION_TYPE = "VouchHeartbeatEquivocation"
# What a registry keeps for a key it froze without a proof to show.
_UNPROVEN_FREEZE_TYPE = "VouchHeartbeatUnprovenFreeze"
# What the proof check says of a proof made of one opening twice, when that
# opening can stand in a proof.
_OPENING_CHECKS = (False, "proof_same_session")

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

# Caps of the validator's lineage records.
DEFAULT_MAX_HEADS = 20_000
# Opening text kept for agents that are not listed, all together. Past it,
# the least recently used unlisted heads are let go (a lineage reset for
# those agents).
DEFAULT_MAX_UNLISTED_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_UNLISTED_FREEZES = 5_000
MAX_SUCCESSORS_PER_AGENT = 8
MAX_SESSION_ID_LENGTH = 256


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
    """An opening as JCS text (sidecars left out), when it is small enough
    to keep."""
    from vouch.crypto import jcs

    try:
        raw = jcs.canonicalize(strip_sidecars(heartbeat))
    except (ValueError, TypeError, RecursionError):
        return None
    return raw.decode("utf-8") if len(raw) <= MAX_OPENING_BYTES else None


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


def verify_equivocation_proof(proof: Any, public_key: Any) -> Tuple[bool, str]:
    """Check an equivocation proof against the agent's public key.

    It holds when both heartbeats are well-formed heartbeats of `agent`, both
    are signed by `public_key` for assertionMethod (proof method of the
    agent's DID), both are openings naming the same predecessor session, and
    their session ids differ. Two heartbeats of one session never prove
    anything, and neither do two openings that both name "genesis": an
    honest agent that starts again without its lineage file sends those.
    The check runs in the Rust core, as in every SDK.

    Returns:
      (True, "equivocation_proven") or (False, reason).
    """
    if not isinstance(proof, dict) or proof.get("type") != EQUIVOCATION_TYPE:
        return False, "proof_malformed:type"
    key = _key_text(public_key)
    if key is None:
        return False, "proof_key_unusable"
    try:
        verdict = _lineage_rule("verifyEquivocationProof", proof=proof, publicKey=key)
    except (TypeError, ValueError):
        return False, "proof_malformed:heartbeat"
    return bool(verdict["valid"]), verdict["reason"]


def _opening_problem(
    opening: Dict[str, Any], did: str, key: str, *, must_keep: bool = False
) -> Optional[str]:
    """Why a validator does not take `opening` (a signed first heartbeat,
    sidecars left out) of `did` under `key` (Multikey text), or None.

    An opening kept as text is checked the way a proof is: a proof made of
    it twice must pass every check up to the last one (shape, subject, key
    name, signature and predecessor), so two such openings always make a
    proof that holds. With `must_keep` (enforce mode), an opening too long to
    keep as text is refused too."""
    text = opening_text(opening)
    if text is None:
        if must_keep:
            return f"a session's first heartbeat is at most {MAX_OPENING_BYTES} bytes long"
        return None
    kept = json.loads(text)
    trial = build_equivocation_proof(did, kept, kept)
    if verify_equivocation_proof(trial, "did:key:" + key) != _OPENING_CHECKS:
        return "a session's first heartbeat must be one a proof can hold"
    return None


def proof_applies_to(proofs: Any, did: str, public_key: Any) -> Optional[Dict[str, Any]]:
    """The first proof in `proofs` that holds for `did` under `public_key`.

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
# Validator side
# ---------------------------------------------------------------------------


@dataclass
class LineageDecision:
    """What the lineage rules say about one heartbeat of a new session."""

    accept: bool = True
    reason: Optional[str] = None
    proof: Optional[Dict[str, Any]] = None
    # With agent_frozen and no proof: what the registry keeps for the freeze
    # (two openings under one key follow one session, and it cannot be shown).
    unproven: Optional[Dict[str, Any]] = None
    superseded: Optional[str] = None
    # (predecessor key, session id, opening text) to record as successions.
    successions: List[Tuple[str, str, Optional[str]]] = field(default_factory=list)
    new_head: Optional[Tuple[str, Optional[str]]] = None
    warnings: List[str] = field(default_factory=list)
    # With predecessor_mismatch or lineage_required: the chain head kept
    # here, {"session": id, "opening": the signed opening or None}, so the
    # agent can tell its own head from another key holder's.
    head: Optional[Dict[str, Any]] = None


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


def _is_proof(kept: Any) -> bool:
    """True for a kept freeze record that is a proof to show."""
    return isinstance(kept, dict) and kept.get("type") != _UNPROVEN_FREEZE_TYPE


def _opening_bytes(record: Any) -> int:
    text = record.get("opening") if isinstance(record, dict) else None
    return len(text) if isinstance(text, str) else 0


class LineageRegistry:
    """A validator's lineage records: chain heads, successions, freezes with
    their proofs, and the authority records of authority state by reference.

    Memory only, or kept in a journal file (`path`, in the validator's data
    directory) written and fsynced before the validator answers. A line torn
    by a crash at the end of the journal is cut off at the next start; a
    damaged line anywhere else stops the validator from starting
    (`LineageError`), so no record is silently lost. Compaction writes a copy
    of the records to a new file off the request path and swaps it in.

    Heads of agents in `exempt` (the validator's listed agents) are never let
    go; heads of other agents are kept in a least-recently-used set of at
    most `max_heads`, whose opening text takes at most `max_unlisted_bytes`
    in all, and letting one go is a lineage reset for that agent (its next
    session is a first use). A HeartbeatValidator with `lapse_requires_reset`
    in enforce mode has the head of every agent its session store holds a
    session of kept as well, so a kept lapse is never cleared this way; the
    caps then give way to it. For an agent that is not listed, only the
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
        # Set by a HeartbeatValidator that keeps lapses until a reset: the
        # heads of agents it holds a session of are never let go.
        self._keep_head: Optional[Callable[[str], bool]] = None
        if path is not None:
            self._load()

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
            self._heads[did] = entry["entry"]
            self._heads.move_to_end(did)
            self._recount(did)
        elif op == "drop_head" and isinstance(did, str):
            self._heads.pop(did, None)
            self._succ.pop(did, None)
            self._bytes.pop(did, None)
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
        self._bytes[did] = total

    def _write(self, entries: List[Dict[str, Any]]) -> None:
        for entry in entries:
            self._replay(entry)
        if self._path is None or not entries:
            return
        text = "".join(json.dumps(e, separators=(",", ":"), sort_keys=True) + "\n" for e in entries)
        fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, text.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        if self._compacting is not None:
            self._compacting.append(text)
        self._journal_lines += len(entries)
        if self._compacting is None and self._journal_lines > 4 * self._size() + 1000:
            self._start_compaction()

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
                    _fsync_dir(self._path)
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
            entry = self._heads.get(did)
            return dict(entry) if entry is not None else None

    def is_frozen(self, did: str, key: Optional[str]) -> bool:
        """Whether `did` is frozen for `key`, with a proof or without one.
        Only a key held twice is frozen; a key the agent rotated to is not."""
        with self._lock:
            entry = self._freezes.get(did)
            return entry is not None and key is not None and key in entry["keys"]

    def frozen(self, did: str, key: Optional[str]) -> Optional[Dict[str, Any]]:
        """The equivocation proof that freezes `did` for `key`, or None (also
        for a key frozen without a proof to show: ask `is_frozen`)."""
        with self._lock:
            entry = self._freezes.get(did)
            if entry is None or key is None:
                return None
            proof = entry["keys"].get(key)
            return dict(proof) if _is_proof(proof) else None

    def frozen_keys(self, did: str) -> List[str]:
        """The keys `did` is frozen for."""
        with self._lock:
            entry = self._freezes.get(did)
            return list(entry["keys"]) if entry is not None else []

    def equivocations(self, did: str) -> List[Dict[str, Any]]:
        """The equivocation proofs kept for `did`, one per key frozen with a
        proof (published, see N4)."""
        with self._lock:
            entry = self._freezes.get(did)
            kept = entry["keys"].values() if entry is not None else []
            return [dict(p) for p in kept if _is_proof(p)]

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
    ) -> LineageDecision:
        """The lineage verdict for the first heartbeat this validator sees of
        session `session_id`. `opening` is the heartbeat when it is an opening
        (it carries `predecessor`), else None. `head_state(session)` says
        whether a session is "lapsed", "broken", "superseded" or live (None).
        Nothing is recorded here: call `apply` once the heartbeat is accepted
        (and `freeze` at once for a proof).

        An opening that names "genesis" while a head is kept is never a
        proof (an honest agent that lost its lineage file sends one): it is
        answered `predecessor_mismatch` with the head, and a real second key
        holder is caught at its next succession."""
        with self._lock:
            text = opening_text(opening) if opening is not None else None
            head = self._heads.get(did)
            pk = predecessor_key(predecessor) if predecessor is not None else None
            if pk is None and links and key is not None:
                # A later heartbeat of a session whose opening this validator
                # missed, sent with that opening beside it.
                for link in links[: MAX_LINEAGE_LINKS + 1]:
                    parsed = _checked_link(link, did, key)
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
            conflict = self._conflict(did, key, succ, pk, session_id, text)
            if conflict is not None:
                return conflict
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
            path = self._link_path(did, key, head_key, pk, links)
            if path is None:
                return LineageDecision(
                    accept=False, reason=REASON_PREDECESSOR_MISMATCH, head=_head_view(head)
                )
            for link_pred, link_session, link_text in path:
                conflict = self._conflict(did, key, succ, link_pred, link_session, link_text)
                if conflict is not None:
                    return conflict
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
    ) -> Optional[LineageDecision]:
        """The freeze for a second opening under `key` that follows the same
        session as a recorded one, or None when there is no such record. It
        comes with a proof when both texts are kept and the proof holds the
        way everyone else checks it, and without one otherwise."""
        prior = succ.get(pk)
        if (
            pk == GENESIS
            or prior is None
            or prior.get("session") == session_id
            or key is None
            or prior.get("key") != key
        ):
            return None
        if prior.get("opening") and text is not None:
            proof = build_equivocation_proof(did, json.loads(prior["opening"]), json.loads(text))
            if verify_equivocation_proof(proof, "did:key:" + key)[0]:
                return LineageDecision(accept=False, reason=REASON_AGENT_FROZEN, proof=proof)
        return LineageDecision(
            accept=False,
            reason=REASON_AGENT_FROZEN,
            unproven={
                "type": _UNPROVEN_FREEZE_TYPE,
                "agent": did,
                "predecessor": pk,
                "sessions": [prior["session"], session_id],
            },
        )

    def _link_path(
        self,
        did: str,
        key: Optional[str],
        head_key: str,
        target: str,
        links: Optional[List[Any]],
    ) -> Optional[List[Tuple[str, str, Optional[str]]]]:
        """The earlier openings in `links` that lead from the head to the
        session `target` names, each checked as a signed opening of `did`
        under `key`. None when they do not."""
        if not links or key is None:
            return None
        checked: Dict[str, Tuple[str, Optional[str]]] = {}
        for link in links[: MAX_LINEAGE_LINKS + 1]:
            parsed = _checked_link(link, did, key)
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

    def apply(self, did: str, key: Optional[str], decision: LineageDecision) -> None:
        """Record an accepted decision (written before the answer)."""
        with self._lock:
            entries: List[Dict[str, Any]] = []
            for pred, session, text in decision.successions:
                entries.append(
                    {
                        "op": "succ",
                        "did": did,
                        "pred": pred,
                        "entry": {"session": session, "key": key, "opening": text},
                    }
                )
            if decision.new_head is not None:
                session, text = decision.new_head
                entries.append(
                    {
                        "op": "head",
                        "did": did,
                        "entry": {"session": session, "key": key, "opening": text},
                    }
                )
            adding = sum(len(e["entry"]["opening"] or "") for e in entries)
            entries.extend(self._evict_heads(did, adding))
            self._write(entries)

    def _evict_heads(self, adding: str, adding_bytes: int = 0) -> List[Dict[str, Any]]:
        """Let go of the least recently used unlisted heads while over a cap.
        A head `_keep_head` keeps is skipped: then the caps may be passed,
        by at most what the validator's session store holds."""
        over = len([d for d in self._heads if d not in self._exempt]) + (
            0 if adding in self._heads or adding in self._exempt else 1
        )
        held = sum(self._bytes.values())
        if adding not in self._exempt:
            held += adding_bytes
        out: List[Dict[str, Any]] = []
        keep = self._keep_head
        for did in list(self._heads):
            if not (over > self._max_heads or held > self._max_unlisted_bytes):
                break
            if did in self._exempt or did == adding or (keep is not None and keep(did)):
                continue
            out.append({"op": "drop_head", "did": did})
            over -= 1
            held -= self._bytes.get(did, 0)
        return out

    def freeze(self, did: str, key: Optional[str], proof: Dict[str, Any]) -> None:
        """Freeze `did` for `key` with its proof (or with a decision's
        `unproven` record, which is kept here and never shown as a proof).
        Never runs out. Another key held twice later is added to the DID's
        frozen keys."""
        if key is None:
            return
        with self._lock:
            existing = self._freezes.get(did)
            keys = dict(existing["keys"]) if existing is not None else {}
            if key in keys:
                return
            keys[key] = proof
            entries = [{"op": "freeze", "did": did, "entry": {"keys": keys}}]
            if did not in self._exempt and existing is None:
                unlisted = [d for d in self._freezes if d not in self._exempt and d != did]
                while len(unlisted) + 1 > self._max_unlisted_freezes and unlisted:
                    entries.append({"op": "unfreeze", "did": unlisted.pop(0)})
            self._write(entries)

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


def _fsync_dir(path: str) -> None:
    try:
        dir_fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _checked_link(
    link: Any, did: str, key: str, *, any_name: bool = False
) -> Optional[Tuple[str, str, Optional[str]]]:
    """(predecessor key, session id, text) of a lineage link that is a
    well-formed opening of `did` signed with `key`, else None. The proof names
    the key the way it is published. With `any_name`, any name under `did`
    will do: an agent reads what a validator shows it that way, since only
    its key can have signed it."""
    from vouch.crypto import data_integrity
    from vouch.heartbeat.session import HeartbeatError, HeartbeatRequest, _first_heartbeat_problem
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
    signature = signed.get("proof")
    if not isinstance(signature, dict):
        return None
    if any_name:
        method = signature.get("verificationMethod")
        if not isinstance(method, str) or method.split("#", 1)[0] != did:
            return None
    elif (
        _first_heartbeat_problem(request) is not None
        or signature.get("proofPurpose") != "assertionMethod"
        or not data_integrity.proof_names_issuer(signature, did)
    ):
        return None
    try:
        from vouch.crypto.ed25519_check import public_key_from_bytes

        alg, raw = decode(key)
        if alg != "Ed25519" or not data_integrity.verify_proof(signed, public_key_from_bytes(raw)):
            return None
        if not any_name and _opening_problem(signed, did, key) is not None:
            # Recorded links are kept for proofs, so each must hold in one.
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
    opening it sent for it and whether a validator confirmed it, the last
    session a validator took, the last
    few openings (sent along as `lineage`), and the digests of the openings
    it signed (to tell its own openings in an equivocation proof from
    another key holder's). It is written and fsynced before an opening is
    sent. Only one process may hold a DID's lineage at a time: a second one
    is refused (two processes with one key would fork the chain).

    The store never makes up a history. Pass `create=True` once, when the
    agent's key is made: the file then records that the agent starts at
    "genesis". Without it, a missing file means the agent's history is not
    known here (the file was lost, or never kept): its next session names no
    predecessor, and the scheduler follows the chain head a validator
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
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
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
        self.data["exists"] = True

    @property
    def head(self) -> Optional[str]:
        return self.data.get("head")

    @property
    def pending(self) -> Optional[Dict[str, Any]]:
        """The last opening sent, when no validator confirmed it yet."""
        pending = self.data.get("pending")
        return dict(pending) if isinstance(pending, dict) else None

    @property
    def confirmed(self) -> Optional[str]:
        """The last session a validator took a heartbeat of, when the file
        says (a file written before this was kept does not)."""
        confirmed = self.data.get("confirmed")
        return confirmed if isinstance(confirmed, str) else None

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
        """A validator accepted a heartbeat of `session_id`. Written only
        when it changes what the file says."""
        pending = self.data.get("pending")
        waiting = isinstance(pending, dict) and pending.get("session_id") == session_id
        if waiting or self.data.get("confirmed") != session_id:
            self._check_process()
            if waiting:
                self.data["pending"] = None
            self.data["confirmed"] = session_id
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


def freeze_verdict(proof: Any, did: str, public_key: Any, own_digests: List[str]) -> str:
    """An agent's reading of a freeze answer: "key_copy_proven" when the
    proof holds and one of its openings is not one this agent signed,
    "lineage_bug" when the proof holds but both openings are its own (it
    lost track of its own chain), "key_copy_or_lineage_lost" when the proof
    holds but this agent keeps no record of the openings it signed (a second
    key holder, or this agent lost its lineage file), "unproven" otherwise."""
    if not isinstance(proof, dict) or proof.get("agent") != did:
        return "unproven"
    ok, _ = verify_equivocation_proof(proof, public_key)
    if not ok:
        return "unproven"
    mine = set(own_digests)
    if not mine:
        return "key_copy_or_lineage_lost"
    digests = [opening_digest(b) for b in proof["heartbeats"]]
    if all(d is not None and d in mine for d in digests):
        return "lineage_bug"
    return "key_copy_proven"


def foreign_head_opening(head: Any, did: str, public_key: Any, own_digests: List[str]) -> bool:
    """True when a validator's chain head (`{"session", "opening"}` from a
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
    if key is None or _checked_link(opening, did, key, any_name=True) is None:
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
