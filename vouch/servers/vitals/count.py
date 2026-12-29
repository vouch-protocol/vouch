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
import os
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from vouch.job._rules import now_text, rule
from vouch.job.store import JobStore

logger = logging.getLogger("vouch.vitals")

#: The largest count request read, in bytes: a signed call with its chain of
#: grants, its arguments, a live pass and a session proof.
MAX_COUNT_BYTES = 256 * 1024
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
#: The most family members noted, over all cards, for refusing live passes
#: after a stop.
MAX_FAMILY_NOTED = 100_000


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
) -> Optional[Tuple[str, str]]:
    """The refusal for a count whose job pass or session proof does not
    check out, as ``(code, detail)``, or None.

    The core's live-pass rule decides (``guard_session_refusal`` with its
    ``job`` member), as at every guard: the pass must be this vitals
    service's own, for the call's card and the caller, at most 30 seconds
    old, and name the session key that made ``session_proof`` over this very
    call. A call under a card counted at a store (``countedAt.store``) needs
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

    def __init__(self, store: JobStore, families_file: Optional[str] = None) -> None:
        self._store = store
        self.store_id = store.store_id
        self._said = threading.local()
        # Each card's family as its calls were checked here: card digest to
        # the DIDs of the caller and every agent above it. With a file, each
        # new member is written there too, so it outlives a restart.
        self._families: Dict[str, set] = {}
        self._family_size = 0
        self._families_lock = threading.Lock()
        self._families_file = families_file
        if families_file is not None:
            self._load_families(families_file)

    def _load_families(self, path: str) -> None:
        """Read the members noted before a restart. A line that is not one
        this counter wrote stops the start: a family that cannot be read is
        never taken as no family."""
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()
        except FileNotFoundError:
            return
        for n, line in enumerate(lines, 1):
            if not line.strip():
                continue
            try:
                held = json.loads(line)
            except ValueError:
                raise ValueError(f"{path} line {n} is not a family member") from None
            if (
                not isinstance(held, dict)
                or set(held) != {"card", "did"}
                or not all(isinstance(held[k], str) for k in ("card", "did"))
            ):
                raise ValueError(f"{path} line {n} is not a family member")
            known = self._families.setdefault(held["card"], set())
            if held["did"] not in known and self._family_size < MAX_FAMILY_NOTED:
                known.add(held["did"])
                self._family_size += 1

    def _write_members(self, digest: str, dids: set) -> None:
        if self._families_file is None or not dids:
            return
        text = "".join(
            json.dumps({"card": digest, "did": d}, sort_keys=True) + "\n" for d in sorted(dids)
        )
        try:
            fd = os.open(self._families_file, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, text.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as e:
            logger.warning("vouch vitals: a job family member could not be saved (%s)", e)

    def _note_family(self, checked: Mapping[str, Any]) -> None:
        digest = checked.get("cardDigest")
        if not isinstance(digest, str):
            return
        dids = {m.get("did") for m in checked.get("family") or [] if isinstance(m, Mapping)}
        dids.add(checked.get("caller"))
        dids = {d for d in dids if isinstance(d, str)}
        with self._families_lock:
            known = self._families.setdefault(digest, set())
            new = dids - known
            if self._family_size + len(new) > MAX_FAMILY_NOTED:
                new = set(list(new)[: max(0, MAX_FAMILY_NOTED - self._family_size)])
            known |= new
            self._family_size += len(new)
            self._write_members(digest, new)

    def cards_of(self, did: str) -> List[str]:
        """The digests of the cards ``did`` was seen calling under here."""
        with self._families_lock:
            return [d for d, dids in self._families.items() if did in dids]

    def begin(self) -> None:
        self._said.value = None
        self._said.checked = None

    def said(self) -> Optional[Dict[str, Any]]:
        return getattr(self._said, "value", None)

    def checked(self) -> Optional[Mapping[str, Any]]:
        """What the core's check said of the call on this thread, when the
        store was asked."""
        return getattr(self._said, "checked", None)

    def take(
        self, checked: Mapping[str, Any], arguments: Mapping[str, Any], now: Optional[str] = None
    ) -> Dict[str, Any]:
        self._note_family(checked)
        out = self._store.take(checked, arguments, now)
        self._said.value = dict(out)
        self._said.checked = checked
        return out

    def free(self, checked: Mapping[str, Any]) -> Dict[str, Any]:
        self._note_family(checked)
        out = self._store.free(checked)
        self._said.value = dict(out)
        self._said.checked = checked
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
    ) -> None:
        from vouch.replay import MemoryNonceTracker

        if getattr(store, "counts_signed_calls", False):
            raise ValueError("a vitals counter counts in a store of its own, not at another vitals")
        key = getattr(signer, "_raw_priv", None)
        if key is None:
            raise ValueError("a vitals counter needs the vitals service's Ed25519 signer")
        self.vitals = signer.get_did()
        self._seed = key.private_bytes_raw().hex()
        self._owners: List[str] = sorted({o for o in owners if isinstance(o, str) and o})
        # Set by the vitals app: whether an agent's job passes are frozen.
        self.job_frozen: Optional[Callable[[str], bool]] = None
        self._store = _Taken(store, families_file)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._held = held or (lambda: True)
        self._replay = replay_store if replay_store is not None else MemoryNonceTracker()
        self._revocation = revocation
        self._guards: "OrderedDict[str, Any]" = OrderedDict()
        self._guards_lock = threading.Lock()
        self._reader: Any = None
        self._kept: "OrderedDict[str, _Kept]" = OrderedDict()
        self._kept_lock = threading.Lock()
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
        from vouch.policy import Rules

        with self._guards_lock:
            guard = self._guards.get(target)
            if guard is not None:
                self._guards.move_to_end(target)
                return guard
            rules = Rules(target=target, roots=list(self._owners)).allow("*", resource="job:*/*")
            guard = Guard(
                rules,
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
        ``still_allowed``, ``stop``, ``requests`` or ``approve``):
        ``(HTTP status, reply)``. A failure is a refusal: nothing is counted,
        stopped or approved on a guess."""
        routes = {
            "count": self._count,
            "still_allowed": self._still_allowed,
            "stop": self._stop,
            "requests": self._requests,
            "approve": self._approve,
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
        member of another card keeps its own. When the counter cannot say
        whether the card is stopped, no pass is given either.

        The members are the agents seen calling under the card here (the
        caller and every agent above it), kept in ``families_file`` when the
        counter has one, so they outlive a restart. An agent that never
        called under the card holds nothing it gives, and its first call is
        refused."""
        cards = self._store.cards_of(did)
        if isinstance(card, str) and card not in cards:
            cards.insert(0, card)
        for digest in cards:
            try:
                said = self._store._store.free({"cardDigest": digest, "cardStore": self.store_id})
            except Exception:  # noqa: BLE001 - a counter that cannot say gives no pass
                return "counter_unavailable"
            if said.get("answer") == "stopped":
                return "job_stopped"
            if said.get("answer") != "allowed":
                return "counter_unavailable"
        return None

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
            mine = held is None
            if mine:
                held = _Kept(now + KEEP_SECONDS)
                if len(self._kept) < MAX_KEPT:
                    self._kept[key] = held
        assert held is not None
        if not mine:
            if not held.done.wait(10) or held.reply is None:
                return 503, _no("counter_unavailable")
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
        reads the stop and counts nothing, so the credential is not checked
        again: the guard asking has just checked it. The card form is the
        owner's check that a stop landed."""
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

    def _owner_read(self, credential: Any, card_id: str) -> Optional[str]:
        """The owner's DID when ``credential`` is a fresh owner-signed read of
        the requests of card ``card_id`` at this vitals service, else None.
        Each read is used once."""
        from vouch.guard import Call, Guard
        from vouch.policy import Rules

        if self._reader is None:
            rules = Rules(target=self.vitals, issuers=list(self._owners)).allow(
                READ_ACTION, resource="requests/*"
            )
            self._reader = Guard(rules, replay_store=self._replay, clock=self._clock, audit=False)
        decision = self._reader.check(
            credential, Call(action=READ_ACTION, resource=f"requests/{card_id}")
        )
        return _issuer(credential) if decision.allowed else None

    def _requests(self, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        """``{card, read, n?}``: the requests filed under one card, for its
        owner. ``read`` is a credential the owner signed for this very read
        (``VitalsJobStore.requests_as``). With ``n``, request ``n`` alone,
        whatever its state; without it, the newest open ones, at most
        ``MAX_LISTED``, and ``open``, how many are open in all."""
        if not {"card", "read"} <= set(body) <= {"card", "read", "n"}:
            return 400, _no("not_a_requests_read", "send {card, read, n?}")
        n = body.get("n")
        if n is not None and (isinstance(n, bool) or not isinstance(n, int) or n < 1):
            return 400, _no("not_a_requests_read", "n must be a request number")
        card = body.get("card")
        digest, refused = self._card_here(card)
        if refused is not None:
            return refused
        reader = self._owner_read(body.get("read"), _card_id(card))
        if reader is None or reader != _issuer(card):
            return 403, _no("not_the_owners_read")
        held = self._store._store.read()
        mine = [r for r in held.get("requests") or [] if r.get("cardDigest") == digest]
        if n is not None:
            said = {"requests": [r for r in mine if r.get("n") == n]}
        else:
            waiting = [r for r in mine if not r.get("used") and not r.get("approved")]
            said = {"requests": waiting[-MAX_LISTED:], "open": len(waiting)}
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
            said = {k: v for k, v in said.items() if k in ("answer", "full", "request")}
        try:
            signed = rule(
                "job.countAnswer",
                vitals=self.vitals,
                seed=self._seed,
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
        problem = job_pass_refusal(
            body.get("livePass"), body.get("sessionProof"), credential, self.vitals, now
        )
        frozen = self.job_frozen
        if problem is None and frozen is not None and body.get("livePass") is not None:
            caller = _issuer(credential)
            if not isinstance(caller, str) or frozen(caller):
                # Two holders of the caller's key were seen: even a job pass
                # given before that is no good from now on.
                problem = ("job_session_key_conflict", "this agent gets no job pass any more")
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
        return self._signed("count", body, taken, words)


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


def _issuer(doc: Mapping[str, Any]) -> Any:
    issuer = doc.get("issuer")
    return issuer.get("id") if isinstance(issuer, Mapping) else issuer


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
