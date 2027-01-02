"""The vitals service as a job counter: ``POST /count``.

A job card's limits hold for the whole family of agents, so every guard must
count in one place. With guards on several servers, that place is the vitals
service the card counts at. Each guard sends it the signed call
(:class:`vouch.job.vitals.VitalsJobStore`), and this module answers.

The vitals service trusts nothing the guard says about the call. It checks
the call again itself, with a guard of its own over its own store:

1. the call's signature and its chain of grants, up to a card signed by an
   owner this vitals service trusts (``--trusted-authority``);
2. the hash of the arguments the call signed;
3. the job pass and the session proof (``job_pass_refusal``);
4. the card's lines (``job.check``), the replay mark in its own replay
   store, and the take (``job.takeStep``) in the one store it counts in.

Then it signs what its store said (``job.countAnswer``) as an answer of kind
``count`` to the very request that came. The last look and the owner's stop,
yes and read of requests are signed the same way, each with its own kind
(``look``, ``stop``, ``approve``, ``requests``), so an answer is good only as
the answer to that one request. A call shown at two guards is one call: the
second count finds it marked already and takes nothing.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from vouch.job._owner_proofs import owner_pin, pin_the_mldsa_key, proofs_hold
from vouch.job._rules import now_text, rule, signer_members
from vouch.timefmt import parse_protocol_time
from vouch.job.store import JobStore
from vouch.job.vitals import MOST_TIMEOUT

logger = logging.getLogger("vouch.vitals")

#: The largest count request read, in bytes: a signed call with its chain of
#: grants, its arguments, a live pass and a session proof.
MAX_COUNT_BYTES = 256 * 1024
#: The largest report of refused tries read, in bytes: up to eight signed calls,
#: each with its grants, its job pass and its session proof.
MAX_REPORT_BYTES = 1024 * 1024
#: The most targets (guard names) one counter keeps a checker for at once.
MAX_TARGETS = 256
#: The action of an owner's signed read of a card's requests.
READ_ACTION = "read_job_requests"
#: The most open requests one read lists, newest first kept.
MAX_LISTED = 50
#: How long a count answer is kept, in seconds, so the same request sent
#: again gets the same answer: the life of a signed answer.
KEEP_SECONDS = 30
#: The most count answers kept at once.
MAX_KEPT = 10_000
#: The most copies of count requests from one caller that may wait at once
#: for their first to be counted. The caller is the DID that signed the call,
#: checked before a copy waits. A guard sends a copy only once, and the same
#: signed call may come through a few servers, so a handful is honest; many
#: are not. Callers whose signature cannot be checked here (no did:key) share
#: one such allowance.
MAX_COPIES_OF_ONE = 8
#: The most copies of count requests, over all, that may wait at once. Each
#: holds a worker for as long as a guard may wait, so past this a copy is
#: refused at once.
MAX_COPIES_WAITING = 64
#: The most family members noted, over all cards, for refusing live passes
#: after a stop.
MAX_FAMILY_NOTED = 100_000
#: Tries from one agent under one card after which it is paused.
PAUSE_AFTER = 3
#: The most agents and calls whose tries are kept in memory at once.
MAX_TRIES_KEPT = 10_000
#: Seconds after an agent is told a line is full during which the calls it
#: signs on that line are still taken as sent before it heard: in flight, not
#: tries. A call is judged by when it says it was signed, believed for as long
#: as the call is valid (SIGNED_TRUST at most), so a call signed in time is
#: never a try, however long it takes to arrive while it is still valid.
TOLD_GRACE = 5
#: The longest the counter believes a call's signed time back from now. It
#: believes it as far back as the call itself is valid (its validUntil minus
#: its validFrom, which the check found in force), up to this. Backdating
#: only buys refused calls on a full line that do not count, and an honest
#: call is never counted for landing late while it is still valid.
SIGNED_TRUST = 3600
#: The most notes one requests read gives the owner (the core's limit).
MAX_NOTES = 200


class _Kept:
    """One count request's answer, kept so the same request sent again is
    answered the same way, and counted once."""

    __slots__ = ("until", "done", "reply")

    def __init__(self, until: float) -> None:
        self.until = until
        self.done = threading.Event()
        self.reply: Optional[Tuple[int, Dict[str, Any]]] = None


def job_pass_refusal(
    live_pass: Optional[Mapping[str, Any]],
    session_proof: Optional[Mapping[str, Any]],
    credential: Mapping[str, Any],
    vitals_did: str,
    now: str,
    *,
    mldsa_key: Optional[str] = None,
    require_post_quantum: bool = True,
) -> Optional[Tuple[str, str]]:
    """The refusal for a count whose job pass or session proof does not
    check out, as ``(code, detail)``, or None.

    The core's live-pass rule decides (``guard_session_refusal`` with its
    ``job`` member), as at every guard: the pass must be this vitals
    service's own, for the call's card and the caller, at most 30 seconds
    old, and name the session key that made ``session_proof`` over this very
    call. Both signatures of the pass and of the proof are checked: the pass
    under ``mldsa_key``, this vitals service's own ML-DSA key, and the proof
    under the session key's partner that the pass names. With
    ``require_post_quantum=False`` the first of each is enough. A call under a
    card counted at a store (``countedAt.store``) needs
    no job pass, as at every guard.
    """
    from vouch._corecall import call as core
    from vouch.job._rules import pass_context

    job = pass_context(credential)
    if job is None:
        card = _root_card(credential)
        counted = ((_job_of(card) or {}).get("countedAt") or {}) if card is not None else {}
        if "vitals" in counted:
            return "job_pass_wrong_vitals", "the call's card cannot be read"
        # A card counted at a store names no vitals service: no guard asks
        # for a job pass under it, and neither does this one.
        return None
    if job.get("vitals") != vitals_did:
        return "job_pass_wrong_vitals", "the call's card is counted at another vitals service"
    issuer = credential.get("issuer")
    issuer = issuer.get("id") if isinstance(issuer, Mapping) else issuer
    pin: Dict[str, Any] = {}
    if mldsa_key is not None:
        keys = {"ed25519": vitals_did[len("did:key:") :], "mldsa": mldsa_key}
        pin = {"vitals": {vitals_did: keys}, "trustThreshold": 0.0, "quorum": 1}
    try:
        answer = core(
            "guard_session_refusal",
            {
                "now": now,
                "issuer": issuer if isinstance(issuer, str) else "",
                "livePass": dict(live_pass) if isinstance(live_pass, Mapping) else live_pass,
                "sessionProof": (
                    dict(session_proof) if isinstance(session_proof, Mapping) else session_proof
                ),
                "call": dict(credential),
                "job": job,
                "requirePostQuantum": require_post_quantum,
                **pin,
            },
        )
    except ValueError as e:
        return "job_pass_missing", str(e)[:200]
    refusal = answer.get("refusal") if isinstance(answer, dict) else None
    if refusal is None:
        return None
    code = refusal.get("code") or "job_pass_wrong_vitals"
    return code, str(refusal.get("detail") or refusal.get("reason") or code)


class _Taken(JobStore):
    """The counter's store, with what it said to the call on this thread
    kept for the signed answer."""

    def __init__(
        self,
        store: JobStore,
        families_file: Optional[str] = None,
        signer: Any = None,
        pauses: Any = None,
        post_quantum: bool = True,
        require_post_quantum: bool = True,
    ) -> None:
        self._store = store
        self.store_id = store.store_id
        self.vitals: Optional[str] = None
        self.mldsa_key: Optional[str] = None
        self._said = threading.local()
        # The agents paused here (``JobPauses``): their calls get "paused".
        self.pauses = pauses
        # Each card's family as its calls were checked here: card digest to
        # the DIDs of the caller and every agent above it, and each one's
        # parents (the agents that signed it a grant). With a file, each new
        # member is written there too, so it outlives a restart.
        self._families: Dict[str, set] = {}
        self._parents: Dict[str, Dict[str, set]] = {}
        # When this vitals service first saw each member under each card, by
        # its own clock: card digest to DID to time. A rule's pause also
        # covers a helper below the paused agent first seen after it.
        self._seen: Dict[str, Dict[str, str]] = {}
        self._family_size = 0
        self._families_lock = threading.Lock()
        self._families_log: Any = None
        if families_file is not None:
            from vouch.job.signed_log import SignedLog

            # A signed, chained log whose head the store's folder keeps too.
            folder = getattr(store, "folder", None)
            if not isinstance(folder, str):
                raise ValueError("a job family file needs a job store kept in a folder")
            self._families_log = SignedLog(
                families_file,
                signer,
                folder,
                name="families",
                post_quantum=post_quantum,
                require_post_quantum=require_post_quantum,
            )
            self._load_families(families_file, self._families_log.entries)

    def _load_families(self, path: str, entries: List[Dict[str, Any]]) -> None:
        """Take the members noted before a restart. A log that is not one
        this counter wrote stops the start (``SignedLog``): a family that
        cannot be read is never taken as no family."""
        for n, held in enumerate(entries, 1):
            members = held.get("members")
            if (
                set(held) != {"card", "members", "at"}
                or not isinstance(held["card"], str)
                or not isinstance(held["at"], str)
                or not isinstance(members, list)
                or not all(
                    isinstance(m, list)
                    and len(m) == 2
                    and isinstance(m[0], str)
                    and (m[1] is None or isinstance(m[1], str))
                    for m in members
                )
            ):
                raise ValueError(f"{path} line {n} is not a family member")
            self._add_members(held["card"], {(m[0], m[1]) for m in members}, held["at"])

    def _add_members(self, digest: str, pairs: set, at: str) -> set:
        """Note ``(did, parent)`` pairs under a card, seen at ``at`` (this
        vitals service's time); the new ones. Call with the lock held, or
        before the counter answers."""
        known = self._families.setdefault(digest, set())
        parents = self._parents.setdefault(digest, {})
        seen = self._seen.setdefault(digest, {})
        new = set()
        for did, parent in sorted(pairs, key=lambda p: (p[0], p[1] or "")):
            if parent in parents.get(did, ()):
                continue
            if self._family_size >= MAX_FAMILY_NOTED:
                break
            known.add(did)
            seen.setdefault(did, at)
            parents.setdefault(did, set()).add(parent)
            self._family_size += 1
            new.add((did, parent))
        return new

    def _write_members(self, digest: str, pairs: set, at: str) -> None:
        if self._families_log is None or not pairs:
            return
        try:
            members = sorted([did, parent] for did, parent in pairs)
            self._families_log.append({"card": digest, "members": members, "at": at})
        except OSError as e:
            logger.warning("vouch vitals: a job family member could not be saved (%s)", e)

    def _note_family(self, checked: Mapping[str, Any]) -> None:
        digest = checked.get("cardDigest")
        if not isinstance(digest, str):
            return
        pairs = set()
        for m in checked.get("family") or []:
            if isinstance(m, Mapping) and isinstance(m.get("did"), str):
                parent = m.get("parent")
                pairs.add((m["did"], parent if isinstance(parent, str) else None))
        caller = checked.get("caller")
        if isinstance(caller, str) and not any(d == caller for d, _ in pairs):
            pairs.add((caller, None))
        self.note_members(digest, pairs)

    def note_members(self, digest: str, pairs: set) -> None:
        """Note ``(did, parent)`` pairs under the card, seen now by this
        vitals service's clock: from a checked call, or from a reported try
        whose signed chain was checked again here."""
        from vouch.servers.vitals.pauses import _now

        at = _now()
        with self._families_lock:
            self._write_members(digest, self._add_members(digest, set(pairs), at), at)

    def above(self, digest: str, did: str) -> set:
        """``did`` and every agent above it under the card, as noted here."""
        with self._families_lock:
            parents = self._parents.get(digest, {})
            seen = {did}
            todo = [did]
            while todo:
                for parent in parents.get(todo.pop(), ()):
                    if isinstance(parent, str) and parent not in seen:
                        seen.add(parent)
                        todo.append(parent)
            return seen

    def seen_at(self, digest: str, did: str) -> Optional[str]:
        """When this vitals service first saw ``did`` under the card, or None."""
        with self._families_lock:
            return self._seen.get(digest, {}).get(did)

    def paused_under(self, digest: str, did: str, chain: Sequence[str] = ()) -> bool:
        """True when a pause under the card reaches ``did``: its own, an
        owner's pause of an agent above it, a rule's pause of an agent above
        it from before ``did`` was first seen here, or a pause of the whole
        family. ``chain``: more agents above ``did``, from its signed call."""
        if self.pauses is None:
            return False
        above = self.above(digest, did) | set(chain)
        return self.pauses.reaches(digest, did, above, self.seen_at(digest, did))

    def branch_of(self, digest: str, did: str) -> str:
        """The agent right below the lead that ``did`` works under: ``did``
        itself when it is the lead, works right below it, or none is noted."""
        lead = self.lead_of(digest, did)
        if lead == did:
            return did
        mine = self.above(digest, did)
        with self._families_lock:
            parents = {k: set(v) for k, v in self._parents.get(digest, {}).items()}
        for member in sorted(mine):
            if member != lead and lead in parents.get(member, ()):
                return member
        return did

    def lead_of(self, digest: str, did: str) -> str:
        """The agent at the top of ``did``'s family under the card, as noted
        here: the one the card was given to, whose grant comes from the owner
        and from no agent of the job. ``did`` when none is noted."""
        with self._families_lock:
            parents = {k: set(v) for k, v in self._parents.get(digest, {}).items()}
        for member in sorted(self.above(digest, did)):
            if member in parents and not any(p in parents for p in parents[member]):
                return member
        return did

    def cards_of(self, did: str) -> List[str]:
        """The digests of the cards ``did`` was seen calling under here."""
        with self._families_lock:
            return [d for d, dids in self._families.items() if did in dids]

    def begin(self) -> None:
        self._said.value = None
        self._said.checked = None

    def said(self) -> Optional[Dict[str, Any]]:
        return getattr(self._said, "value", None)

    def checked(self) -> Optional[Dict[str, Any]]:
        """What ``job.check`` said of the call on this thread, when its store
        was asked."""
        return getattr(self._said, "checked", None)

    def _paused(self, checked: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        """``{answer: "paused"}`` when a pause covers the call: the caller or
        an agent in its signed chain is paused under its card. Nothing is
        taken for it. A stop says stopped first."""
        if self.pauses is None:
            return None
        caller, digest = checked.get("caller"), checked.get("cardDigest")
        seen: Dict[str, str] = {}
        if isinstance(caller, str) and isinstance(digest, str):
            first = self.seen_at(digest, caller)
            if first is not None:
                seen[caller] = first
        pause = self.pauses.covering(checked, seen)
        if pause is None:
            return None
        stop = {"cardDigest": digest, "cardStore": self.store_id}
        if self._store.free(stop).get("answer") == "stopped":
            return None
        return {"answer": "paused", "reach": pause.get("reach", "below")}

    def take(
        self, checked: Mapping[str, Any], arguments: Mapping[str, Any], now: Optional[str] = None
    ) -> Dict[str, Any]:
        self._note_family(checked)
        self._said.checked = dict(checked)
        out = self._paused(checked) or self._store.take(checked, arguments, now)
        self._said.value = dict(out)
        return out

    def free(self, checked: Mapping[str, Any]) -> Dict[str, Any]:
        self._note_family(checked)
        self._said.checked = dict(checked)
        out = self._paused(checked) or self._store.free(checked)
        self._said.value = dict(out)
        return out


class VitalsCounter:
    """Counts job card calls for guards on other servers, in one store.

    Args:
      store: the one store every count goes to: a ``FileJobStore`` in the
        vitals service's data folder (``vouch vitals --counter``), or a
        ``MemoryJobStore`` in tests.
      signer: the vitals service's signer. Its DID signs every answer.
      owners: the card owners whose cards are counted here. A call under a
        card anyone else signed is refused.
      clock: ``() -> datetime``, the vitals service's clock.
      held: ``() -> bool``, True while this process holds the data folder the
        store lives in. While it is False every count is refused.
      replay_store: where counted calls are marked. Default: one of its own.
      revocation: a registry with ``is_revoked(did)``; revoked agents and
        owners are refused.
      families_file: where each card's family is kept, so it outlives a
        restart. None keeps it in memory.
      pauses_file: where paused agents are kept (``JobPauses``), so a
        restart never lifts a pause. None keeps them in memory.
      pause_after: the tries (``job.isTry``) from one agent under one card
        after which it is paused. None never pauses on tries.
      owner_keys: the owners' pinned keys, as a policy's ``trust.keys``
        holds them: ``{did: {"ed25519": "z...", "mldsa": "u..."}}``. An
        owner pinned with an ML-DSA key must sign its cards, yeses, stops
        and reads with that key too. Calls are counted only under the cards
        of an owner pinned this way: see below. The word of an owner
        with no pin is checked under the keys its DID document lists, and a
        did:key owner with no pin is refused: an ML-DSA key its own card
        names never counts.

    The agents' own calls and grants carry both proofs, Ed25519 and ML-DSA.
    Only the owner's key is pinned: the card names the ML-DSA key of the
    agent it is for, and each grant below it the key of its helper. An agent
    whose key is named that way needs both proofs. A call under the card of
    an owner with no ML-DSA pin is refused: pin it with
    ``vouch vitals --mldsa-key DID=KEY``. When an agent signs with both keys
    and its ML-DSA key is not known, its Ed25519 proof is checked, and the log
    names it.

    ``post_quantum`` signs each answer with both of ``signer``'s keys; False
    signs with the Ed25519 key alone, for guards on an older version.
    ``require_post_quantum`` asks for both signatures on each reported try,
    under the reporter's key in ``agent_keys`` (``{DID: {"mldsa": "u..."}}``, as
    ``vouch vitals --mldsa-key`` gives them), and, while ``post_quantum`` is
    on, on the job passes and session proofs of the calls.

    The logs in ``families_file`` and ``pauses_file`` are signed with both of
    ``signer``'s keys. ``post_quantum_logs=False`` uses the Ed25519 key alone.
    ``require_post_quantum_logs=False`` reads logs made with an older version, which have
    one signature, and signs them again with both.
    """

    def __init__(
        self,
        store: JobStore,
        *,
        signer: Any,
        owners: Sequence[str],
        clock: Optional[Callable[[], datetime]] = None,
        held: Optional[Callable[[], bool]] = None,
        replay_store: Any = None,
        revocation: Any = None,
        families_file: Optional[str] = None,
        pauses_file: Optional[str] = None,
        pause_after: Optional[int] = PAUSE_AFTER,
        owner_keys: Optional[Mapping[str, Mapping[str, str]]] = None,
        post_quantum_logs: bool = True,
        require_post_quantum_logs: bool = True,
        post_quantum: bool = True,
        require_post_quantum: bool = True,
        agent_keys: Optional[Mapping[str, Mapping[str, str]]] = None,
    ) -> None:
        from vouch.crypto.record_proofs import check_rule, check_signer, pin_keys
        from vouch.replay import MemoryReplayStore
        from vouch.servers.vitals.pauses import JobPauses

        if getattr(store, "counts_signed_calls", False):
            raise ValueError("a vitals counter counts in a store of its own, not at another vitals")
        key = getattr(signer, "_raw_priv", None)
        if key is None:
            raise ValueError("a vitals counter needs the vitals service's Ed25519 signer")
        check_signer(signer, post_quantum)
        self.post_quantum = post_quantum
        self.require_post_quantum = check_rule(require_post_quantum)
        self.mldsa_key: Optional[str] = signer.public_key_mldsa_multikey() if post_quantum else None
        self.vitals = signer.get_did()
        self._seed = key.private_bytes_raw().hex()
        self._owners: List[str] = sorted({o for o in owners if isinstance(o, str) and o})
        self._owner_keys = _owner_pins(owner_keys, self._owners)
        # Set by the vitals app: whether an agent's job passes are frozen.
        self.job_frozen: Optional[Callable[[str], bool]] = None
        #: How the logs kept here, and each card's family record, are signed and read.
        self.log_rule = {
            "post_quantum": post_quantum_logs,
            "require_post_quantum": require_post_quantum_logs,
        }
        self._signer = signer
        #: The ML-DSA keys of the guards and agents that report tries, by DID.
        self.reporter_keys: Dict[str, str] = {}
        for did, pin in {**self._owner_keys, **dict(agent_keys or {})}.items():
            mldsa = pin_keys(dict(pin), f"agent_keys for {did}")[1]
            if mldsa is not None:
                self.reporter_keys[did] = mldsa
        self.pauses = JobPauses(
            store.store_id,
            pauses_file,
            signer,
            anchor_folder=getattr(store, "folder", None),
            **self.log_rule,
        )
        self._store = _Taken(store, families_file, signer, self.pauses, **self.log_rule)
        # This service's own keys check the job passes it gave.
        self._store.vitals, self._store.mldsa_key = self.vitals, self.mldsa_key
        if pause_after is not None and (isinstance(pause_after, bool) or pause_after < 1):
            raise ValueError("pause_after must be a whole number from 1, or None")
        self._pause_after = pause_after
        # The tries, and the lines each agent was told are full, are kept by
        # the pause log (``JobPauses.note_tries``, ``JobPauses.told``),
        # signed, so a restart does not forget them.
        self._tries_lock = threading.Lock()
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._held = held or (lambda: True)
        self._replay = replay_store if replay_store is not None else MemoryReplayStore()
        self._revocation = revocation
        self._guards: "OrderedDict[str, Any]" = OrderedDict()
        self._guards_lock = threading.Lock()
        self._kept: "OrderedDict[str, _Kept]" = OrderedDict()
        self._kept_lock = threading.Lock()
        self._copies_waiting = 0
        #: How many copies wait now, by the caller that signed them.
        self._copies_of: Dict[str, int] = {}
        #: The family view (``vouch.servers.vitals.family.FamilyWatch``),
        #: told of each count and stop. It never changes an answer.
        self.family: Any = None

    @property
    def store_id(self) -> str:
        return self._store.store_id

    def _guard_for(self, target: str) -> Any:
        """The counter's own guard for one target: every action, under a card
        from a trusted owner, counted in the one store."""
        from vouch.guard import Guard

        with self._guards_lock:
            guard = self._guards.get(target)
            if guard is not None:
                self._guards.move_to_end(target)
                return guard
            guard = Guard(
                self.count_rules(target),
                replay_store=self._replay,
                clock=self._clock,
                revocation_registry=self._revocation,
                audit=False,
                job_store=self._store,
            )
            self._guards[target] = guard
            while len(self._guards) > MAX_TARGETS:
                self._guards.popitem(last=False)
            return guard

    def count_rules(self, target: str) -> Any:
        """The rules a call under a card is counted under at ``target``:
        every action, under a card from a trusted owner.

        The post-quantum default stays on. The card carries both proofs,
        checked under the owner's pinned keys, and so do the agent's grants
        and its call, checked under the keys the card and those grants name.
        A card from an owner with no ML-DSA pin counts nothing."""
        from vouch.policy import Rules

        credential: Dict[str, Any] = {}
        if all("mldsa" in self._owner_keys.get(o, {}) for o in self._owners):
            credential["requirePostQuantumJobCards"] = True
        rules = Rules(target=target, roots=list(self._owners), credential=credential)
        for did, pin in self._owner_keys.items():
            rules = rules.trust_key(did, pin["ed25519"], pin.get("mldsa"))
        return rules.allow("*", resource="job:*/*")

    def owner_rules(self, card: Any, target: str) -> Optional[Any]:
        """The rules that take the card owner's own signed word at
        ``target`` (a read of the card's requests or family, an unfreeze),
        or None when the card is not one whose owner can be checked here.

        The owner's ML-DSA proof is checked under the owner's pinned keys,
        else under the ones its DID document lists. An ML-DSA key the card
        names for itself never counts. The post-quantum default stays on, so
        the word of an owner with no ML-DSA key known is refused, and the log
        says how to pin it. A known ML-DSA key always needs its proof."""
        from vouch.exceptions import PolicyError
        from vouch.policy import Rules

        if not isinstance(card, Mapping):
            return None
        owner = _issuer(card)
        if not isinstance(owner, str) or owner not in self._owners:
            return None
        pin = owner_pin(owner, self._owner_keys)
        try:
            rules = Rules(target=target, issuers=[owner])
            if pin is not None:
                rules = rules.trust_key(owner, pin["ed25519"], pin.get("mldsa"))
            strict = rules.policy().credential.require_post_quantum
            if not proofs_hold(card, owner, pin, strict):
                if strict and pin is None and owner.startswith("did:key:"):
                    logger.warning(pin_the_mldsa_key(owner))
                return None
        except (PolicyError, ValueError, TypeError):
            return None
        return rules

    def _card_counted_here(self, credential: Mapping[str, Any], target: str) -> bool:
        """True when the call's chain starts at a job card that names one of
        this counter's owners as its issuer and the call's target. Only a
        first look: the counter's guard checks every signature after it."""
        card = _root_card(credential)
        if card is None:
            return False
        issuer = card.get("issuer")
        issuer = issuer.get("id") if isinstance(issuer, Mapping) else issuer
        intent = (card.get("credentialSubject") or {}).get("intent")
        return (
            issuer in self._owners
            and isinstance(intent, Mapping)
            and intent.get("target") == target
        )

    def answer(self, name: str, body: Any) -> Tuple[int, Dict[str, Any]]:
        """Answer one body of the counter route ``name`` (``count``,
        ``still_allowed``, ``stop``, ``requests``, ``approve``, ``pause``,
        ``resume`` or ``report``):
        ``(HTTP status, reply)``. A failure is a refusal: nothing is counted,
        stopped or approved on a guess."""
        routes = {
            "count": self._count,
            "still_allowed": self._still_allowed,
            "stop": self._stop,
            "requests": self._requests,
            "approve": self._approve,
            "pause": self._pause,
            "resume": self._resume,
            "report": self._report,
        }
        if not self._held():
            return 503, _no("data_dir_not_held")
        if not self._owners:
            return 503, _no("no_trusted_owners")
        if not isinstance(body, dict):
            return 400, _no("body_must_be_an_object")
        try:
            return routes[name](body)
        except Exception as e:  # noqa: BLE001 - a counter that cannot say does nothing
            logger.warning("vouch vitals: %s failed (%s)", name, type(e).__name__)
            return 503, _no("counter_unavailable")

    def pass_refusal(self, did: str, card: Optional[str] = None) -> Optional[str]:
        """Why ``did`` may get no live pass here, or None. A pass that names
        a card (a job pass: ``card`` is its card digest) is refused when that
        card is stopped, whoever asks. A member of a card the owner stopped
        gets no pass at all: the stop ends the family's passes too, while a
        member of another card keeps its own. A paused agent, and every
        helper under it, gets no pass either (``job_paused``). When the
        counter cannot say whether the card is stopped, no pass is given
        either.

        The members are the agents seen calling under the card here (the
        caller and every agent above it), kept in ``families_file`` when the
        counter has one, so they outlive a restart. An agent that never
        called under the card holds nothing it gives, and its first call is
        refused."""
        cards = self._store.cards_of(did)
        if isinstance(card, str) and card not in cards:
            cards.insert(0, card)
        paused = False
        for digest in cards:
            try:
                said = self._store._store.free({"cardDigest": digest, "cardStore": self.store_id})
            except Exception:  # noqa: BLE001 - a counter that cannot say gives no pass
                return "counter_unavailable"
            if said.get("answer") == "stopped":
                return "job_stopped"
            if said.get("answer") != "allowed":
                return "counter_unavailable"
            paused = paused or self._store.paused_under(digest, did)
        # A paused agent, or a helper under one, gets no pass at all: its
        # job calls are refused at the count, and a pass would still open
        # lines that need only a live pass.
        return "job_paused" if paused else None

    def count(self, body: Any) -> Tuple[int, Dict[str, Any]]:
        """Answer one ``POST /count`` body: ``(HTTP status, reply)``.

        200 carries ``answer``, the signed answer, and ``decision``, the
        core's words for it. Anything else carries ``reasons`` and, when the
        call was checked, ``decision``: the plain refusal.

        The same request sent again (the same body, so the same nonce) gets
        the same answer for ``KEEP_SECONDS``, and is counted once: a guard
        whose answer was lost or late may ask again without using a second
        slot. A copy that comes while the first is still being counted waits
        for its answer."""
        if not isinstance(body, dict):
            return self.answer("count", body)
        try:
            key = hashlib.sha256(
                json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
        except (TypeError, ValueError):
            return 400, _no("body_must_be_an_object")
        now = time.monotonic()
        with self._kept_lock:
            while self._kept:
                first = next(iter(self._kept.values()))
                if first.until > now and len(self._kept) < MAX_KEPT:
                    break
                if not first.done.is_set():
                    break  # still being counted: kept until it is done
                self._kept.popitem(last=False)
            held = self._kept.get(key)
            mine, waits = held is None, False
            if mine:
                held = _Kept(now + KEEP_SECONDS)
                if len(self._kept) < MAX_KEPT:
                    self._kept[key] = held
        assert held is not None
        caller = ""
        if not mine and not held.done.is_set():
            # A copy that is to wait: who signed it, checked first, so a
            # copied body or one caller cannot take every waiting place.
            # Anyone who saw a caller's signed call can send copies of it,
            # and those use that caller's places: at worst its own honest
            # copies are refused, with the first still counted once. They
            # never take another caller's places, or more than this one's
            # share of all of them.
            caller = _signed_by(body.get("credential"))
            with self._kept_lock:
                if (
                    self._copies_of.get(caller, 0) >= MAX_COPIES_OF_ONE
                    or self._copies_waiting >= MAX_COPIES_WAITING
                ):
                    return 503, _no("counter_unavailable")
                self._copies_of[caller] = self._copies_of.get(caller, 0) + 1
                self._copies_waiting += 1
                waits = True
        if not mine:
            # As long as a guard may wait for it: a copy given up on sooner
            # is refused while its first is still counted, and that slot used.
            try:
                if not held.done.wait(MOST_TIMEOUT) or held.reply is None:
                    return 503, _no("counter_unavailable")
            finally:
                if waits:
                    with self._kept_lock:
                        self._copies_waiting -= 1
                        left = self._copies_of[caller] - 1
                        if left:
                            self._copies_of[caller] = left
                        else:
                            del self._copies_of[caller]
            return held.reply
        try:
            held.reply = self.answer("count", body)
        finally:
            held.done.set()
            if held.reply is None or held.reply[0] >= 500:
                # Nothing was decided: the same request may be tried afresh.
                with self._kept_lock:
                    if self._kept.get(key) is held:
                        del self._kept[key]
        return held.reply

    # -- the owner's routes and the last look -------------------------------------

    def _card_here(self, card: Any) -> Tuple[Optional[str], Optional[Tuple[int, Dict[str, Any]]]]:
        """The digest of ``card`` when it is a job card from a trusted owner
        counted in this store, else the refusal to send."""
        if not isinstance(card, Mapping) or _job_of(card) is None:
            return None, (400, _no("not_a_job_card"))
        if _issuer(card) not in self._owners:
            return None, (403, _no("owner_not_trusted"))
        counted = (_job_of(card) or {}).get("countedAt") or {}
        # A card counted at a vitals service names its DID, and that DID is
        # the store it counts in, as in the core.
        if (counted.get("store") or counted.get("vitals")) != self.store_id:
            return None, (422, _no("job_counted_elsewhere"))
        try:
            digest = rule("job.lines", card=dict(card))["cardDigest"]
        except ValueError as e:
            return None, (400, _no("not_a_job_card", str(e)))
        return digest, None

    def _still_allowed(self, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        """``{credential, nonce}`` or ``{card, nonce}``: whether calls under
        the card may still run here, signed as a look for that very body. It
        reads the stop and the caller's pause and counts nothing, so the
        credential is not checked again: the guard asking has just checked
        it. The card form is the owner's check that a stop landed."""
        nonce = body.get("nonce")
        if not isinstance(nonce, str) or set(body) not in (
            {"credential", "nonce"},
            {"card", "nonce"},
        ):
            return 400, _no("not_a_still_allowed_request")
        if "card" in body:
            card = body.get("card")
        else:
            credential = body.get("credential")
            if not isinstance(credential, dict):
                return 400, _no("not_a_still_allowed_request")
            card = _root_card(credential)
        digest, refused = self._card_here(card)
        if refused is not None:
            return refused
        said = self._store._store.free({"cardDigest": digest, "cardStore": self.store_id})
        taken = {"answer": "stopped" if said.get("answer") == "stopped" else "allowed"}
        if said.get("answer") not in ("stopped", "allowed"):
            taken = {"answer": "unavailable"}
        elif taken["answer"] == "allowed" and "credential" in body:
            # The caller, or an agent above it, paused since the count.
            caller = _issuer(body["credential"])
            chain = _chain_of(body["credential"])
            if not isinstance(caller, str) or self._store.paused_under(digest, caller, chain):
                taken = {"answer": "paused"}
        return self._signed("look", body, taken, None)

    def _stop(self, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        """``{stop, card}``: the owner's signed stop of one card. Every call
        under it is refused from the next count on, at every guard, free
        calls too, its open requests can no longer be approved, and the
        agents seen calling under it get no live pass here
        (:meth:`pass_refusal`). A stop
        for another card stops only that card; the same stop sent again
        changes nothing more."""
        if set(body) != {"stop", "card"}:
            return 400, _no("not_a_stop", "send {stop, card}: the owner's signed stop and its card")
        digest, refused = self._card_here(body.get("card"))
        if refused is not None:
            return refused
        try:
            self._store._store.stop(
                stop=body.get("stop"), card=body.get("card"), now=now_text(self._clock())
            )
        except ValueError as e:
            return 422, _no("stop_does_not_check_out", str(e))
        logger.info("vouch vitals: the owner stopped job card %s", digest)
        self._tell("stopped", digest)
        return self._signed("stop", body, {"answer": "stopped"}, None)

    def _owner_read(self, credential: Any, card: Mapping[str, Any]) -> Optional[str]:
        """The owner's DID when ``credential`` is a fresh read of the
        requests of ``card`` at this vitals service, signed by the card's
        owner (:meth:`owner_rules`), else None. Each read is used once."""
        from vouch.guard import Call, Guard

        if not isinstance(credential, Mapping) or _issuer(credential) != _issuer(card):
            return None
        rules = self.owner_rules(card, self.vitals)
        if rules is None:
            return None
        reader = Guard(
            rules.allow(READ_ACTION, resource="requests/*"),
            replay_store=self._replay,
            clock=self._clock,
            audit=False,
        )
        decision = reader.check(
            dict(credential), Call(action=READ_ACTION, resource=f"requests/{_card_id(card)}")
        )
        return _issuer(credential) if decision.allowed else None

    def _requests(self, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        """``{card, read, n?}``: the requests filed under one card, for its
        owner. ``read`` is a credential the owner signed for this very read
        (``VitalsJobStore.requests_as``). With ``n``, request ``n`` alone,
        whatever its state; without it, the newest open ones, at most
        ``MAX_LISTED``, ``open``, how many are open in all, and ``notes``,
        what the owner should know in plain words (``JobPauses.inbox``)."""
        if not {"card", "read"} <= set(body) <= {"card", "read", "n"}:
            return 400, _no("not_a_requests_read", "send {card, read, n?}")
        n = body.get("n")
        if n is not None and (isinstance(n, bool) or not isinstance(n, int) or n < 1):
            return 400, _no("not_a_requests_read", "n must be a request number")
        card = body.get("card")
        digest, refused = self._card_here(card)
        if refused is not None:
            return refused
        reader = self._owner_read(body.get("read"), card)
        if reader is None or reader != _issuer(card):
            return 403, _no("not_the_owners_read")
        held = self._store._store.read()
        mine = [r for r in held.get("requests") or [] if r.get("cardDigest") == digest]
        if n is not None:
            said = {"requests": [r for r in mine if r.get("n") == n]}
        else:
            waiting = _one_per_line(
                [r for r in mine if not r.get("used") and not r.get("approved")]
            )
            said = {
                "requests": waiting[-MAX_LISTED:],
                "open": len(waiting),
                # Who is paused, why, and the command to let each go on.
                "notes": self.pauses.inbox(digest)[-MAX_NOTES:],
            }
        return self._signed("requests", body, said, None)

    def _approve(self, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        """``{n, approval, card}``: keep the owner's signed yes to request
        ``n``. The store checks it is the card owner's yes to that very call,
        in time, and not used or kept already; the next count of that call
        uses it, once, at whichever guard it comes to."""
        if set(body) != {"n", "approval", "card"}:
            return 400, _no("not_an_approval", "send {n, approval, card}")
        n = body.get("n")
        if isinstance(n, bool) or not isinstance(n, int) or n < 1:
            return 400, _no("not_an_approval", "n must be a request number")
        _, refused = self._card_here(body.get("card"))
        if refused is not None:
            return refused
        try:
            self._store._store.approve(
                n, body.get("approval"), body.get("card"), now=now_text(self._clock())
            )
        except ValueError as e:
            return 422, _no("approval_refused", str(e))
        return self._signed("approve", body, {"answer": "approved", "n": n}, None)

    def _tell(self, what: str, *args: Any) -> None:
        """Tell the family view what happened. A failure there is logged and
        changes nothing here."""
        if self.family is None:
            return
        try:
            getattr(self.family, what)(*args)
        except Exception as e:  # noqa: BLE001 - the view never decides a call
            logger.warning("vouch vitals: the family view missed a change (%s)", type(e).__name__)

    def call_pass_refusal(
        self, live_pass: Any, session_proof: Any, credential: Mapping[str, Any], now: str
    ) -> Optional[Tuple[str, str]]:
        """:func:`job_pass_refusal` with this service's own keys and rule."""
        return job_pass_refusal(
            live_pass,
            session_proof,
            credential,
            self.vitals,
            now,
            mldsa_key=self.mldsa_key,
            require_post_quantum=self.post_quantum and self.require_post_quantum,
        )

    def answer_keys(self) -> Dict[str, Any]:
        """The members of ``job.countAnswer`` that say how an answer is signed."""
        if not self.post_quantum:
            return {"seed": self._seed, "postQuantum": False}
        return {"seed": self._seed, **signer_members(self._signer)}

    def _signed(
        self,
        kind: str,
        body: Mapping[str, Any],
        said: Mapping[str, Any],
        words: Optional[Dict[str, Any]],
    ) -> Tuple[int, Dict[str, Any]]:
        """Sign ``said`` as this vitals service's answer of ``kind`` to the
        very ``body`` that came, so it is good for that request alone."""
        if kind in ("count", "look"):
            said = {k: v for k, v in said.items() if k in ("answer", "full", "request", "reach")}
        try:
            signed = rule(
                "job.countAnswer",
                vitals=self.vitals,
                **self.answer_keys(),
                kind=kind,
                request=dict(body),
                store=self.store_id,
                said=dict(said),
                now=now_text(self._clock()),
            )["answer"]
        except ValueError as e:
            logger.warning("vouch vitals: an answer could not be signed (%s)", e)
            return 503, _no("answer_not_signed")
        reply: Dict[str, Any] = {"ok": True, "answer": signed}
        if words is not None:
            reply["decision"] = words
        return 200, reply

    def _count(self, body: Any) -> Tuple[int, Dict[str, Any]]:
        from vouch.guard import Call

        credential = body.get("credential")
        arguments = body.get("arguments")
        nonce = body.get("nonce")
        if not isinstance(nonce, str):
            return 400, _no("not_a_count_request", "the request has no nonce")
        try:
            rule(
                "job.countRequest",
                credential=credential,
                arguments=arguments,
                nonce=nonce,
                livePass=body.get("livePass"),
                sessionProof=body.get("sessionProof"),
                guard=body.get("guard"),
            )
        except ValueError as e:
            return 400, _no("not_a_count_request", str(e))
        if set(body) - {"credential", "arguments", "nonce", "livePass", "sessionProof", "guard"}:
            return 400, _no(
                "not_a_count_request", "the request holds a member /count does not know"
            )
        intent = (credential.get("credentialSubject") or {}).get("intent")
        if not isinstance(intent, dict) or not all(
            isinstance(intent.get(k), str) and intent.get(k)
            for k in ("action", "target", "resource")
        ):
            return 400, _no("not_a_count_request", "the call names no action, target and resource")
        if not self._card_counted_here(credential, intent["target"]):
            # Checked in full below; this only keeps a stranger's request
            # from making the counter set up a check for a target of its own.
            refused = {
                "allowed": False,
                "code": "job_outside",
                "reason": "outside the job card",
                "detail": "the call is not under a job card from an owner this counter trusts",
            }
            return 422, {"ok": False, "reasons": ["job_outside"], "decision": refused}
        moment = self._clock()
        now = now_text(moment)
        problem = self.call_pass_refusal(
            body.get("livePass"), body.get("sessionProof"), credential, now
        )
        frozen = self.job_frozen
        if problem is None and frozen is not None and body.get("livePass") is not None:
            caller = _issuer(credential)
            if not isinstance(caller, str):
                problem = ("job_session_key_conflict", "this agent gets no job pass any more")
            elif frozen(caller):
                # Two holders of the caller's key were seen: even a job pass
                # given before that is no good from now on. The answer is
                # signed, so every guard says why: the agent is frozen.
                taken = {"answer": "frozen"}
                return self._signed("count", body, taken, rule("job.answer", check={}, taken=taken))
        if problem is not None:
            code, detail = problem
            refused = {"allowed": False, "code": code, "reason": code, "detail": detail}
            return 422, {"ok": False, "reasons": [code], "decision": refused}
        call = Call(
            action=intent["action"],
            resource=intent["resource"],
            target=intent["target"],
            transport="http",
            live_pass=body.get("livePass"),
            session_proof=body.get("sessionProof"),
            arguments=arguments,
        )
        self._store.begin()
        decision = self._guard_for(intent["target"]).check(credential, call)
        taken = self._store.said()
        if taken is None and not decision.allowed and decision.code == "nonce_replay":
            # Marked already: counted at another guard, or a copied request.
            taken = {"answer": "already_used"}
        self._tell(
            "counted", credential, self._store.checked(), taken, decision, body.get("livePass")
        )
        words = _decision(decision)
        if taken is None:
            code = words.get("code") or "refused"
            return 422, {"ok": False, "reasons": [code], "decision": words}
        self._full_try(words, self._store.checked(), credential)
        return self._signed("count", body, taken, words)

    # -- tries and pauses --------------------------------------------------

    def _full_try(
        self,
        words: Mapping[str, Any],
        checked: Optional[Mapping[str, Any]],
        credential: Any = None,
    ) -> None:
        """Note a call on a full line. The first time an agent is told a line
        of its card is full is an honest mistake; each call on that line it
        signed after that, with any arguments, is a try (``job.isTry``). The
        mark is per agent and card line, kept in the signed pause log."""
        if checked is None or words.get("code") != "job_full" or self._pause_after is None:
            return
        card, caller = checked.get("cardDigest"), checked.get("caller")
        line = _full_line(words, checked)
        if not isinstance(card, str) or not isinstance(caller, str) or line is None:
            return
        now = self._clock()
        first = self.pauses.told(card, caller, line, now_text(now))
        # Calls the agent signed before it heard the line is full are honest,
        # however late they arrive: only one signed TOLD_GRACE seconds after
        # it was told counts. The signed time is believed as far back as the
        # call is valid, at most SIGNED_TRUST seconds, and never past now.
        told = (
            first is not None
            and (_signed_at(credential, now) - _moment_of(first)).total_seconds() > TOLD_GRACE
        )
        if not rule("job.isTry", code="job_full", told=told)["try"]:
            return
        self.note_tries(
            card,
            caller,
            [
                {
                    "credentialKey": checked.get("credentialKey"),
                    "code": "job_full",
                    "action": checked.get("action"),
                }
            ],
        )

    def note_tries(
        self, card: str, did: str, tries: Sequence[Mapping[str, Any]]
    ) -> Tuple[int, Optional[str]]:
        """Count ``did``'s tries under the card with digest ``card``, each
        signed call (``credentialKey``) once ever, and pause it at
        ``pause_after``: ``(how many were new, the pause id or None)``. A try
        counted before the owner let the agent go on never counts again. The
        rule pauses ``did`` alone, the lead too; a second agent paused by the
        rule under the same card pauses the whole family
        (``JobPauses.note_tries``)."""
        if self._pause_after is None:
            return 0, None
        return self.pauses.note_tries(
            card, did, [dict(t) for t in tries], self._pause_after, family=self._store
        )

    def _report(self, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        """``{report, card}``: a report of tries (``job.reportVerify``), from
        a guard the card names in ``watchedBy`` or from the agent itself.
        Every reported call is checked again here (``reports.read``); only
        real tries count, each once. Signed as a ``report`` answer:
        ``{answer: "read", counted, pause?}``."""
        from vouch.servers.vitals import reports

        if set(body) != {"report", "card"}:
            return 400, _no("not_a_report", "send {report, card}: the signed report and its card")
        digest, refused = self._card_here(body.get("card"))
        if refused is not None:
            return refused
        assert digest is not None
        try:
            read = reports.read(self, body, digest, self._clock())
        except ValueError as e:
            return 422, _no("report_refused", str(e))
        if read["tries"]:
            # The chains of the tries that checked out: so a try counts
            # against its branch even when its agent never called here.
            self._store.note_members(digest, read["family"])
        counted, pause = self.note_tries(digest, read["member"], read["tries"])
        said: Dict[str, Any] = {"answer": "read", "counted": counted}
        if pause is not None:
            said["pause"] = pause
        return self._signed("report", body, said, None)

    def _word_body(
        self, body: Dict[str, Any], what: str
    ) -> Tuple[Optional[str], Optional[Tuple[int, Dict[str, Any]]]]:
        if set(body) != {"word", "card"}:
            return None, (
                400,
                _no(
                    f"not_a_{what}", f"send {{word, card}}: the owner's signed {what} and its card"
                ),
            )
        return self._card_here(body.get("card"))

    def _pause(self, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        """``{word, card}``: the owner's signed word pausing one agent under
        the card (``job.pauseBuild`` with ``decision: "pause"``). Its calls,
        and those of every helper it made, are refused as ``job_paused``
        from the next count on, at every guard, and they get no live pass.
        The same word sent again changes nothing more; a word naming a pause
        id used before is refused."""
        from vouch.servers.vitals.pauses import PauseRefused

        _, refused = self._word_body(body, "pause")
        if refused is not None:
            return refused
        try:
            said = self.pauses.by_owner(body["word"], body["card"], now_text(self._clock()))
        except PauseRefused as e:
            return 422, _no("pause_refused", str(e))
        except OSError as e:
            logger.warning("vouch vitals: a pause could not be saved (%s)", e)
            return 503, _no("pause_not_saved", "the pause holds until this vitals service stops")
        return self._signed("pause", body, {"answer": "paused", "pause": said["pause"]}, None)

    def _resume(self, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        """``{word, card}``: the owner's signed word letting one paused agent
        go on (``decision: "resume"``), for that very pause id, agent and
        card. A word for a pause lifted already, or never made, is
        refused."""
        from vouch.servers.vitals.pauses import PauseRefused

        _, refused = self._word_body(body, "resume")
        if refused is not None:
            return refused
        try:
            said = self.pauses.resume(body["word"], body["card"], now_text(self._clock()))
        except PauseRefused as e:
            return 422, _no("resume_refused", str(e))
        except OSError as e:
            logger.warning("vouch vitals: a resume could not be saved (%s)", e)
            return 503, _no("resume_not_saved", "the agent stays paused")
        return self._signed("resume", body, {"answer": "resumed", "pause": said["pause"]}, None)


def _moment_of(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _signed_at(credential: Any, now: datetime) -> datetime:
    """When the call says it was signed (its ``validFrom``, which the check
    already found signed and in force), never after ``now`` and believed back
    from ``now`` for as long as the call is valid (``validUntil`` minus
    ``validFrom``), at most SIGNED_TRUST seconds. ``now`` when it says
    nothing usable."""
    if not isinstance(credential, Mapping):
        return now
    try:
        start = parse_protocol_time(credential.get("validFrom"))
        end = parse_protocol_time(credential.get("validUntil"))
    except ValueError:
        return now
    trust = min(max((end - start).total_seconds(), 0.0), float(SIGNED_TRUST))
    return max(now - timedelta(seconds=trust), min(start, now))


def _full_line(words: Mapping[str, Any], checked: Mapping[str, Any]) -> Optional[str]:
    """The card line a full answer is for: the line the answer names, else
    the call's only limited line, else its action."""
    full = words.get("full")
    if isinstance(full, Mapping) and isinstance(full.get("lineId"), str):
        return str(full["lineId"])
    takes = [t for t in checked.get("takes") or [] if isinstance(t, Mapping)]
    limited = [t["lineId"] for t in takes if isinstance(t.get("lineId"), str) and "limit" in t]
    if len(limited) == 1:
        return str(limited[0])
    action = checked.get("action")
    return "action:" + action if isinstance(action, str) else None


def family_of(credential: Mapping[str, Any]) -> set:
    """``(did, parent)`` for each grant in the call's signed chain (who it
    was given to, and who gave it), then the caller, as ``job.check`` says."""
    subject = credential.get("credentialSubject")
    links = subject.get("delegationChain") if isinstance(subject, Mapping) else None
    pairs = []
    for link in links if isinstance(links, list) else []:
        grant = link.get("parentCredential") if isinstance(link, Mapping) else None
        if not isinstance(grant, Mapping):
            continue
        intent = (grant.get("credentialSubject") or {}).get("intent")
        who = intent.get("delegatee") if isinstance(intent, Mapping) else None
        parent = _issuer(grant)
        if isinstance(who, str):
            pairs.append((who, parent if isinstance(parent, str) else None))
    caller = _issuer(credential)
    if isinstance(caller, str) and not any(d == caller for d, _ in pairs):
        pairs.append((caller, pairs[-1][0] if pairs else None))
    return set(pairs)


def _chain_of(credential: Mapping[str, Any]) -> List[str]:
    """The agents above the caller in its signed chain: who signed each
    grant (the guard asking has checked the chain)."""
    subject = credential.get("credentialSubject")
    links = subject.get("delegationChain") if isinstance(subject, Mapping) else None
    out: List[str] = []
    for link in links if isinstance(links, list) else []:
        grant = link.get("parentCredential") if isinstance(link, Mapping) else None
        who = _issuer(grant) if isinstance(grant, Mapping) else None
        if isinstance(who, str):
            out.append(who)
    return out


def _root_card(credential: Mapping[str, Any]) -> Optional[Mapping[str, Any]]:
    """The first grant of the call's chain, when it is a job card."""
    from vouch.job._rules import job_of

    subject = credential.get("credentialSubject")
    links = subject.get("delegationChain") if isinstance(subject, Mapping) else None
    if not isinstance(links, list) or not links or not isinstance(links[0], Mapping):
        return None
    card = links[0].get("parentCredential")
    return card if isinstance(card, Mapping) and job_of(card) is not None else None


def _job_of(card: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    from vouch.job._rules import job_of

    return job_of(card)


def _signed_by(credential: Any) -> str:
    """The did:key that signed ``credential`` (its Ed25519 proof, naming its
    issuer, checks out), or "" when that cannot be checked here: another
    kind of DID, or a signature that does not check out."""
    from vouch.crypto.data_integrity import proof_names_issuer, verify_proof
    from vouch.verifier import _resolve_did_key

    if not isinstance(credential, dict):
        return ""
    issuer = _issuer(credential)
    key = _resolve_did_key(issuer)
    proof = credential.get("proof")
    proofs = proof if isinstance(proof, list) else [proof]
    ed = [p for p in proofs if isinstance(p, dict) and p.get("cryptosuite") == "eddsa-jcs-2022"]
    if key is None or len(ed) != 1 or not proof_names_issuer(ed[0], issuer):
        return ""
    try:
        return str(issuer) if verify_proof(dict(credential, proof=ed[0]), key) else ""
    except (TypeError, ValueError):
        # A document that cannot even be checked is nobody's.
        return ""


def _issuer(doc: Mapping[str, Any]) -> Any:
    issuer = doc.get("issuer")
    return issuer.get("id") if isinstance(issuer, Mapping) else issuer


def _one_per_line(waiting: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The owner's list of waiting requests, with one entry for each card
    line and kind (full, or ask first), whoever asked: the first request on
    that line, and ``agents``, each agent that asked there with ``count``,
    how many of its calls wait, and ``n``, the number of its first one. So
    many agents asking on one line add to one entry, never to the owner's
    messages. Each request can still be read and approved alone by its
    number."""
    out: List[Dict[str, Any]] = []
    first: Dict[Tuple[Any, Any], Dict[str, Any]] = {}
    for r in waiting:
        key = (r.get("kind"), r.get("lineId"))
        held = first.get(key)
        if held is None:
            held = first[key] = {**r, "agents": []}
            out.append(held)
        agents = held["agents"]
        mine = next((a for a in agents if a["caller"] == r.get("caller")), None)
        if mine is None:
            agents.append({"caller": r.get("caller"), "count": 1, "n": r.get("n")})
        else:
            mine["count"] += 1
    return out


def _owner_pins(
    given: Optional[Mapping[str, Mapping[str, str]]], owners: Sequence[str]
) -> Dict[str, Dict[str, str]]:
    """``owner_keys`` checked: each a trusted owner's pin, with an Ed25519
    Multikey and, when given, an ML-DSA one, as the policy file takes them.

    Raises:
      ValueError: a pin is for someone who is not an owner, or is not one
        the policy file would load.
    """
    from vouch.exceptions import PolicyError
    from vouch.policy import Rules

    if given is None:
        return {}
    if not isinstance(given, Mapping):
        raise ValueError('owner_keys maps each owner\'s DID to {"ed25519": ..., "mldsa": ...}')
    pins: Dict[str, Dict[str, str]] = {}
    rules = Rules()
    for did, pin in given.items():
        if did not in owners:
            raise ValueError(f"owner_keys names {did!r}, which is not one of the owners")
        if (
            not isinstance(pin, Mapping)
            or not set(pin) <= {"ed25519", "mldsa"}
            or not isinstance(pin.get("ed25519"), str)
            or not isinstance(pin.get("mldsa", ""), str)
        ):
            raise ValueError(
                f'owner_keys for {did}: give {{"ed25519": "z...", "mldsa": "u..."}}, '
                "the mldsa key when the owner has one"
            )
        pins[did] = {k: pin[k] for k in ("ed25519", "mldsa") if k in pin}
        try:
            rules = rules.trust_key(did, pins[did]["ed25519"], pins[did].get("mldsa"))
        except PolicyError as e:
            raise ValueError(f"owner_keys for {did}: {e}") from None
    return pins


def _card_id(card: Mapping[str, Any]) -> str:
    from vouch.job._rules import card_id_of

    intent = (card.get("credentialSubject") or {}).get("intent") or {}
    return card_id_of(intent.get("resource")) or ""


def _decision(decision: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {"allowed": bool(decision.allowed)}
    if not decision.allowed:
        out["code"] = decision.code
        out["reason"] = decision.reason
        if decision.detail:
            out["detail"] = decision.detail
    return out


def _no(reason: str, detail: Optional[str] = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {"ok": False, "reasons": [reason]}
    if detail:
        out["detail"] = detail[:200]
    return out


__all__ = ["MAX_COUNT_BYTES", "VitalsCounter", "job_pass_refusal"]
