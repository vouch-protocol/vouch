"""Count a job card at a vitals service, for guards on many servers.

A job card's limits hold for the whole family of agents, so every guard must
count in one place. When the guards run on different servers, that place is
the vitals service the card counts at (``vouch vitals --counter``). Give each
guard a :class:`VitalsJobStore`::

    from vouch import Guard
    from vouch.job.vitals import VitalsJobStore

    store = VitalsJobStore("http://127.0.0.1:8088", vitals=vitals_did, store_id=store_id)
    guard = Guard(rules, job_store=store)

For each limited or ask-first call, the guard sends the signed call to the
vitals service (``POST /count``). The vitals service checks the call again
itself, counts it in its own store with the core's ``job.takeStep``, and
signs its answer. The guard takes the answer only when it is that vitals
service's answer to this very call and this very request (the core's
``job.countVerify``).

When no answer comes within ``timeout`` seconds (2 by default), the guard
sends the very same request once more: the vitals service keeps each answer
for 30 seconds and gives a request sent again the same answer, counted once,
so a slow counter is waited for and not taken for a missing one. When the
second try gets no answer either, or an answer does not check out, the call
is refused as ``job_store_unavailable``. Free calls ask too, so that a stop
reaches them at once, and they are refused in the same way while the counter
cannot answer.

A slot can be used by a call that never runs, and this is the only way the
count and the calls that ran can differ: the counter counted the call, and
then the guard refused it, because neither answer came back in time, or
because the last look found the job stopped or got no answer. A call never
runs without its slot, so a limit is never passed.

The owner works with the same store: :meth:`VitalsJobStore.stop` sends the
owner's signed stop (every guard refuses the card's calls from its next
count on), :meth:`VitalsJobStore.requests_as` reads a card's ask-first
requests with an owner-signed read, and :meth:`VitalsJobStore.approve` keeps
the owner's signed yes there, used once at whichever guard the call comes to.
``vouch.job.approve_request(owner, store, n, card)`` does the last two.
Once the count says yes, the guard takes a last look at the vitals service
(:meth:`VitalsJobStore.last_look`, ``POST /still-allowed``) as its last step
before the tool runs. A stop that landed after the count, or a counter that
cannot answer at that moment, refuses the call; the slot it took stays used,
so a limit is never passed. :meth:`VitalsJobStore.still_allowed` asks the
same, for code that runs the tool later.
"""

from __future__ import annotations

import copy
import json
import logging
import math
import secrets
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Mapping, Optional, Sequence

from vouch.job._rules import now_text, rule
from vouch.job.store import JobStore

logger = logging.getLogger("vouch.job")

#: The longest count answer read, in bytes.
MAX_ANSWER_BYTES = 64 * 1024
#: How long a guard waits for the vitals service by default, in seconds.
DEFAULT_TIMEOUT = 2.0
#: The longest a guard may wait for each try, in seconds. The vitals service
#: makes a copy of a request still being counted wait this long for its answer.
MOST_TIMEOUT = 30.0
#: The most seconds of waiting an answer's check counts (the core's
#: ``MOST_WAITED_SECONDS``): two tries at the longest wait, 30 seconds.
MOST_WAITED_SECONDS = 120
#: The action of an owner's signed read of a card's requests.
READ_ACTION = "read_job_requests"
#: How long an owner's signed read lasts, in seconds.
READ_SECONDS = 60


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A count request goes to the vitals service it names, and nowhere else."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _is_loopback(host: str) -> bool:
    """True when ``host`` names this machine only: ``localhost`` or a
    loopback address (the rule the servers listen by)."""
    import ipaddress

    if host.lower() == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return (address if mapped is None else mapped).is_loopback


def _json_object(value: Any, or_list: bool = False) -> Any:
    """A live pass or a session proof from its value or its JSON: an object,
    or with ``or_list`` also a list (the two proofs of a session proof).
    None for anything else."""
    if isinstance(value, Mapping):
        return dict(value)
    if or_list and isinstance(value, list):
        return value
    if isinstance(value, (str, bytes)):
        try:
            parsed = json.loads(value)
        except ValueError:
            return None
        return parsed if isinstance(parsed, (dict, list) if or_list else dict) else None
    return None


class VitalsJobStore(JobStore):
    """The job counter at a vitals service, over ``POST /count``.

    Args:
      url: the vitals service, such as ``http://127.0.0.1:8088``. Plain
        ``http`` only to this machine; ``https`` to any other.
      vitals: the vitals service's DID (a did:key). Only answers signed by it
        count.
      mldsa_key: the vitals service's ML-DSA key (``"u..."``), which
        ``vouch vitals`` prints beside its DID when it starts. Every answer
        carries two signatures, and this key checks the second. A guard whose
        policy pins the service's keys (``trust.keys``) needs no key here.
      require_post_quantum: False takes an answer on its Ed25519 signature
        alone, for a vitals service on an older version.
      store_id: the id of the store the vitals service counts in, as the
        card's ``countedAt.store``.
      token: the vitals service's count token (``VOUCH_VITALS_COUNT_TOKEN``),
        sent as ``Authorization: Bearer``. A vitals service that listens
        beyond this machine requires it.
      timeout: seconds to wait for an answer. Past it, the same request is
        sent once more; past a second wait, the call is refused.

    Raises:
      ValueError: the URL is not one a count request may go to.
    """

    #: The guard hands this store the signed call, not only the check.
    counts_signed_calls = True

    def __init__(
        self,
        url: str,
        *,
        vitals: str,
        store_id: str,
        token: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        mldsa_key: Optional[str] = None,
        require_post_quantum: bool = True,
    ) -> None:
        from vouch.crypto.record_proofs import check_rule, mldsa_multikey

        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"{url!r} is not a vitals service address: use http(s)://host:port")
        if parts.scheme == "http" and not _is_loopback(parts.hostname):
            raise ValueError(
                f"{url!r} is plain http to another machine: the signed calls and the count "
                "token would travel in the clear. Use https (a TLS proxy in front of vouch vitals)"
            )
        if not isinstance(vitals, str) or not vitals.startswith("did:key:"):
            raise ValueError("vitals must be the vitals service's did:key")
        if not 0 < timeout <= MOST_TIMEOUT:
            raise ValueError(f"timeout must be more than 0 and at most {MOST_TIMEOUT:g} seconds")
        self.url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        self.vitals = vitals
        self.mldsa_key = mldsa_multikey(mldsa_key, "mldsa_key")
        self.require_post_quantum = check_rule(require_post_quantum)
        self.store_id = store_id
        self.timeout = float(timeout)
        self._token = token or None
        handlers: list = [_NoRedirect()]
        if _is_loopback(parts.hostname):
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    @classmethod
    def of(
        cls,
        url: str,
        card: Mapping[str, Any],
        *,
        vitals_did: Optional[str] = None,
        token: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        mldsa_key: Optional[str] = None,
        require_post_quantum: bool = True,
    ) -> "VitalsJobStore":
        """The store for ``card`` at the vitals service ``url``, for its owner.

        The vitals service's DID comes from the card (``countedAt.vitals``)
        or from ``vitals_did``, pinned by whoever asks; never from the
        service itself. Every answer must be signed by that DID, so a
        program on the way that names its own DID is not believed.

        Raises:
          ValueError: the URL is not one a request may go to, the card names
            no store, neither the card nor ``vitals_did`` names the vitals
            service, or the two name different ones.
        """
        from vouch.job._rules import job_of

        counted = (job_of(dict(card)) or {}).get("countedAt") or {}
        named = counted.get("vitals")
        store_id = counted.get("store") or named
        if not isinstance(store_id, str):
            raise ValueError("this is not a job card: it names no store")
        for did in (named, vitals_did):
            if did is not None and (not isinstance(did, str) or not did.startswith("did:key:")):
                raise ValueError(f"the vitals service must be a did:key, not {did!r}")
        if named is not None and vitals_did is not None and named != vitals_did:
            raise ValueError(
                f"the card names the vitals service {named}, and the DID given is {vitals_did}"
            )
        vitals = named or vitals_did
        if vitals is None:
            raise MissingVitalsDid(
                "the card does not name its vitals service, so give its DID: the did:key "
                "`vouch vitals` prints when it starts"
            )
        return cls(
            url,
            vitals=vitals,
            store_id=store_id,
            token=token,
            timeout=timeout,
            mldsa_key=mldsa_key,
            require_post_quantum=require_post_quantum,
        )

    def _with_key(self, mldsa_key: str) -> "VitalsJobStore":
        """This store with the vitals service's ML-DSA key: for one card that
        names it (``countedAt.vitalsKeys``)."""
        from vouch.crypto.record_proofs import mldsa_multikey

        store = copy.copy(self)
        store.mldsa_key = mldsa_multikey(mldsa_key, "mldsa_key")
        return store

    # -- what the guard calls --------------------------------------------------

    def count(
        self,
        checked: Mapping[str, Any],
        arguments: Mapping[str, Any],
        now: Optional[str] = None,
        *,
        credential: Mapping[str, Any],
        live_pass: Any = None,
        session_proof: Any = None,
    ) -> Dict[str, Any]:
        """Count one call at the vitals service: ``{answer, full?, request?}``,
        as a store's ``take`` (or ``free``) says it. An answer that cannot be
        had or does not check out is ``unavailable``, free calls too: until
        the job pass bounds how long a free call may go on without the
        counter, a guard that cannot reach it refuses."""
        try:
            return self._count(checked, arguments, now, credential, live_pass, session_proof)
        except _NoAnswer as e:
            return {"answer": "unavailable", "why": str(e)}

    def still_allowed(self, credential: Mapping[str, Any], now: Optional[str] = None) -> bool:
        """True only when the counter says, signed for this call, that calls
        under its card may still run. No answer, or one that does not check
        out, is no. The guard asks this itself right before the tool runs
        (:meth:`last_look`)."""
        return self.last_look(credential, now) == "allowed"

    def last_look(self, credential: Mapping[str, Any], now: Optional[str] = None) -> str:
        """The counter's word on the call's card right now: ``allowed``,
        ``stopped``, ``paused`` (the caller, or an agent above it), or
        ``unavailable`` when it cannot be had or does not check out. Nothing
        is counted."""
        try:
            made = rule("job.countRequest", credential=dict(credential), arguments={})
            look = {"credential": dict(credential), "nonce": made["nonce"]}
            asked = time.monotonic()
            try:
                reply = self._post("/still-allowed", look)
            except _NoReply:
                reply = self._post("/still-allowed", look)
            signed = reply.get("answer")
            if not isinstance(signed, dict):
                return "unavailable"
            taken = self._verified("look", look, signed, now, asked)
        except (_NoAnswer, ValueError) as e:
            logger.warning("Vouch Protocol: the vitals service's answer was not taken (%s)", e)
            return "unavailable"
        said = taken.get("answer")
        return said if said in ("allowed", "stopped", "paused") else "unavailable"

    def look_card(self, card: Mapping[str, Any], now: Optional[str] = None) -> str:
        """The vitals service's signed word on ``card`` right now, for its
        owner: ``allowed``, ``stopped``, or ``unavailable`` when it cannot be
        had or does not check out. This is how a stop is confirmed."""
        try:
            look = {"card": dict(card), "nonce": secrets.token_hex(16)}
            asked = time.monotonic()
            try:
                reply = self._post("/still-allowed", look)
            except _NoReply:
                reply = self._post("/still-allowed", look)
            signed = reply.get("answer")
            if not isinstance(signed, dict):
                return "unavailable"
            said = self._verified("look", look, signed, now, asked).get("answer")
        except (_NoAnswer, ValueError) as e:
            logger.warning("Vouch Protocol: the vitals service's answer was not taken (%s)", e)
            return "unavailable"
        return said if said in ("allowed", "stopped") else "unavailable"

    def _verified(
        self,
        kind: str,
        sent: Mapping[str, Any],
        signed: Any,
        now: Optional[str] = None,
        asked: Optional[float] = None,
    ) -> Dict[str, Any]:
        """What the vitals service said in ``signed``: its answer of ``kind``
        to the very body ``sent``, from this store, fresh. Raises ValueError
        for anything else. Without ``now``, the time is the signers' time
        (``vouch.timefmt.resolve_now``), the same clock the owner signs by.

        ``asked`` is when the body was sent (``time.monotonic``). An answer
        that came slowly, but within this store's wait, is checked as fresh
        when it came: ``now`` plus the seconds waited."""
        from vouch import timefmt

        if now is None:
            now, waited = now_text(timefmt.resolve_now()), 0
        else:
            waited = _seconds_since(asked)
        if self.require_post_quantum and self.mldsa_key is None:
            raise ValueError(
                f"mldsa_key_missing: the ML-DSA key of the vitals service {self.vitals} is not "
                "known, so its answers cannot be checked. Give the store the key that "
                '`vouch vitals` prints when it starts: mldsa_key="u...". For a service on an '
                "older version, give require_post_quantum=False"
            )
        return dict(
            rule(
                "job.countVerify",
                answer=signed,
                vitals=self.vitals,
                mldsaPublicKey=self.mldsa_key,
                requirePostQuantum=self.require_post_quantum,
                kind=kind,
                request=dict(sent),
                store=self.store_id,
                now=now,
                waited=waited,
            )["said"]
        )

    def take(
        self,
        checked: Mapping[str, Any],
        arguments: Mapping[str, Any],
        now: Optional[str] = None,
    ) -> Dict[str, Any]:
        return {
            "answer": "unavailable",
            "why": "a vitals counter needs the signed call: give this store to a Guard",
        }

    def free(self, checked: Mapping[str, Any]) -> Dict[str, Any]:
        return self.take(checked, {})

    def stop(self, stop: Any = None, card: Any = None, now: Optional[str] = None) -> None:
        """Send the owner's signed stop of ``card`` (``vouch.job.sign_stop``)
        to the vitals service. Every guard refuses the card's calls from its
        next count on, free calls too, and the vitals service gives no live
        pass to the agents it saw calling under the card.

        It returns only when the vitals service signed that it stopped this
        very stop's card. Confirm it again with :meth:`look_card`.

        Raises:
          ValueError: no signed stop was given, or the vitals service refused
            it, could not be reached, or sent no signed answer to this stop
            (then the stop is not confirmed: the job may still be running).
        """
        if stop is None or card is None:
            raise ValueError(
                "a vitals counter takes only the owner's signed stop: "
                "store.stop(sign_stop(owner, card), card)"
            )
        said = self._owner_post("/stop", {"stop": dict(stop), "card": dict(card)}, "stop", now)
        if said.get("answer") != "stopped":
            raise NotConfirmed("the vitals service did not say the job is stopped")

    def read(self) -> Dict[str, Any]:
        raise ValueError(
            "the counts are at the vitals service; read a card's requests as its owner "
            "with store.requests_as(owner, card)"
        )

    def requests_as(
        self, owner: Any, card: Mapping[str, Any], n: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        """The requests filed under ``card``, read as its owner (an
        ``AgentIdentity`` or ``Signer`` with the owner key): each read is a
        credential the owner signs for this vitals service, used once.
        With ``n``, request ``n`` alone (or nothing); without it, the newest
        50 that still wait for the owner.

        Raises:
          ValueError: the vitals service refused the read or could not be
            reached.
        """
        requests = self._owner_read(owner, card, n).get("requests")
        if not isinstance(requests, list):
            raise ValueError("the vitals service sent no requests")
        return [dict(r) for r in requests if isinstance(r, dict)]

    def inbox_as(self, owner: Any, card: Mapping[str, Any]) -> Dict[str, Any]:
        """What the owner of ``card`` should know, read as its owner (an
        ``AgentIdentity`` or ``Signer`` with the owner key), signed by the
        vitals service: ``{notes, requests, open}``. Each note is
        ``{kind, words, did?, pause?, at?, command?}``, in plain words: who
        is paused, why, and the exact command to let it go on; or that many
        of the job keep trying. ``requests`` are the newest that wait for
        the owner, and ``open`` how many wait in all.

        Raises:
          ValueError: the vitals service refused the read or could not be
            reached.
        """
        said = self._owner_read(owner, card, None)
        notes = said.get("notes") or []
        requests = said.get("requests")
        if not isinstance(requests, list) or not isinstance(notes, list):
            raise ValueError("the vitals service sent no requests")
        return {
            "notes": [dict(n) for n in notes if isinstance(n, dict)],
            "requests": [dict(r) for r in requests if isinstance(r, dict)],
            "open": int(said.get("open") or 0),
        }

    def _owner_read(self, owner: Any, card: Mapping[str, Any], n: Optional[int]) -> Dict[str, Any]:
        from vouch.job._rules import card_id_of

        intent = (card.get("credentialSubject") or {}).get("intent") or {}
        card_id = card_id_of(intent.get("resource"))
        if card_id is None:
            raise ValueError("this is not a job card")
        signer = getattr(owner, "_signer", owner)
        read = signer.sign(
            action=READ_ACTION,
            target=self.vitals,
            resource=f"requests/{card_id}",
            valid_seconds=READ_SECONDS,
        )
        body: Dict[str, Any] = {"card": dict(card), "read": read}
        if n is not None:
            body["n"] = n
        return dict(self._owner_post("/requests", body, "requests"))

    def approve(self, n: int, approval: Any, card: Any, now: Optional[str] = None) -> None:
        """Keep the owner's signed yes to request ``n`` at the vitals service.
        It is used once, at whichever guard the call comes to.

        It returns only when the vitals service signed that it kept this very
        yes for request ``n``.

        Raises:
          ValueError: the vitals service refused it (not the owner's yes to
            that call, out of time, used or kept already, the job stopped),
            could not be reached, or sent no signed answer to this yes (then
            the yes is not confirmed).
        """
        body = {"n": n, "approval": dict(approval), "card": dict(card)}
        said = self._owner_post("/approve", body, "approve", now)
        if said.get("answer") != "approved" or said.get("n") != n:
            raise NotConfirmed("the vitals service did not say it kept this yes")

    def pause(
        self, word: Mapping[str, Any], card: Mapping[str, Any], now: Optional[str] = None
    ) -> str:
        """Send the owner's signed word pausing one agent
        (``vouch.job.sign_pause``). From the next count on, every guard
        refuses its calls, and those of every helper it made, as
        ``job_paused``, and the vitals service gives them no live pass. The
        rest of the family keeps working. The pause id.

        It returns only when the vitals service signed that it paused under
        this very word.

        Raises:
          ValueError: the vitals service refused it (not the card owner's
            word, out of time, a pause id used before), could not be reached,
            or sent no signed answer to it (then the pause is not confirmed).
        """
        said = self._owner_post("/pause", {"word": dict(word), "card": dict(card)}, "pause", now)
        if said.get("answer") != "paused" or not isinstance(said.get("pause"), str):
            raise NotConfirmed("the vitals service did not say the agent is paused")
        return str(said["pause"])

    def resume(
        self, word: Mapping[str, Any], card: Mapping[str, Any], now: Optional[str] = None
    ) -> str:
        """Send the owner's signed word letting one paused agent go on
        (``vouch.job.sign_pause(..., resume=True)``). The pause id it lifted.

        Raises:
          ValueError: the vitals service refused it (not the card owner's
            word, for another agent, card or pause, lifted already), could not
            be reached, or sent no signed answer to it (then the agent may
            still be paused).
        """
        said = self._owner_post("/resume", {"word": dict(word), "card": dict(card)}, "resume", now)
        if said.get("answer") != "resumed" or not isinstance(said.get("pause"), str):
            raise NotConfirmed("the vitals service did not say the agent may go on")
        return str(said["pause"])

    def report(self, report: Mapping[str, Any], card: Mapping[str, Any]) -> Dict[str, Any]:
        """Send a signed report of tries (``job.reportBuild``) to the vitals
        service: ``{counted, pause?}``, how many of its tries were new real
        ones, and the pause id when they paused the agent. A guard made with
        ``Guard(identity=...)`` sends these itself.

        Raises:
          ValueError: the vitals service refused it (a guard the card does
            not name, another card), could not be reached, or sent no signed
            answer to it.
        """
        said = self._owner_post("/report", {"report": dict(report), "card": dict(card)}, "report")
        if said.get("answer") != "read":
            raise NotConfirmed("the vitals service did not say it read the report")
        out: Dict[str, Any] = {"counted": said.get("counted")}
        if said.get("pause") is not None:
            out["pause"] = said["pause"]
        return out

    def self_report(
        self,
        agent: Any,
        card: Mapping[str, Any],
        refused: Sequence[Mapping[str, Any]],
        *,
        post_quantum: bool = True,
    ) -> Dict[str, Any]:
        """Report calls ``agent`` (its own ``AgentIdentity`` or ``Signer``)
        refused itself before signing them: ``[{action, target, resource,
        at}]``, 1 to 8. Signed by the agent with both its keys, so it can only
        pause the agent itself. ``post_quantum=False`` signs with the Ed25519
        key alone. ``{counted, pause?}``, as for :meth:`report`.

        Raises:
          ValueError: as for :meth:`report`, or the agent was never seen
            working under the card here.
        """
        from vouch.crypto.record_proofs import check_signer
        from vouch.job._rules import signer_members

        signer = getattr(agent, "_signer", agent)
        key = getattr(signer, "_raw_priv", None)
        if key is None:
            raise ValueError("a self-report is signed with the agent's own Ed25519 key")
        check_signer(signer, post_quantum)
        digest = rule("job.lines", card=dict(card))["cardDigest"]
        report = rule(
            "job.reportBuild",
            kind="self",
            by=signer.get_did(),
            seed=key.private_bytes_raw().hex(),
            postQuantum=post_quantum,
            **(signer_members(signer) if post_quantum else {}),
            job=digest,
            refused=[dict(r) for r in refused],
            now=now_text(),
        )["report"]
        return self.report(report, card)

    def frozen(self, did: str) -> Dict[str, Any]:
        """Whether the vitals service gives ``did`` no job pass:
        ``{did, frozen, kind?, proofDigest?}``. The answer is signed for this
        one read, and checked as every other answer of the vitals service is.

        Raises:
          NotConfirmed: the answer does not check out.
          ValueError: the vitals service could not be reached or refused.
        """
        nonce = secrets.token_hex(16)
        headers = {"Authorization": f"Bearer {self._token}"} if self._token is not None else {}
        request = urllib.request.Request(
            self.url + "/job-freezes/" + urllib.parse.quote(did, safe=":") + "?nonce=" + nonce,
            headers=headers,
            method="GET",
        )
        asked = time.monotonic()
        try:
            reply = self._send(request)
        except _NoAnswer as e:
            raise ValueError(str(e)) from None
        if "ok" not in reply and "frozen" in reply:
            raise ValueError(
                "the vitals service is older than this vouch and does not sign its freeze "
                "answers: update it"
            )
        if reply.get("ok") is not True:
            reasons = reply.get("reasons")
            said = reasons[0] if isinstance(reasons, list) and reasons else "refused"
            raise ValueError(f"the vitals service said {said}")
        try:
            said = self._verified(
                "freeze", {"did": did, "nonce": nonce}, reply.get("answer"), None, asked
            )
        except ValueError as e:
            raise NotConfirmed(f"the vitals service's answer does not check out ({e})") from None
        out: Dict[str, Any] = {"did": said["did"], "frozen": said["frozen"]}
        if said.get("proofKind") is not None:
            out["kind"] = said["proofKind"]
        if said.get("proofDigest") is not None:
            out["proofDigest"] = said["proofDigest"]
        return out

    def unfreeze(self, owner: Any, card: Mapping[str, Any], did: str) -> bool:
        """Lift the job pass freeze of ``did`` with the owner's signed word
        (``owner``: an ``AgentIdentity`` or ``Signer`` holding the key that
        signed ``card``). The word names what froze it, so it lifts that one
        freeze, once. True when it was lifted; False when ``did`` was not
        frozen.

        Raises:
          NotConfirmed: no answer came in time, or none that checks out, so
            the freeze may be lifted or not: ask again with :meth:`frozen`.
          ValueError: the vitals service refused the word or could not be
            reached, or the freeze is still there after it.
        """
        from vouch.heartbeat.job_freezes import UNFREEZE_ACTION

        try:
            now = self.frozen(did)
        except NotConfirmed as e:
            # Nothing was sent yet: the freeze is as it was.
            raise ValueError(f"{e}, so no unfreeze was sent") from None
        if not now["frozen"]:
            return False
        digest = now.get("proofDigest")
        if not isinstance(digest, str):
            raise ValueError("the vitals service did not say what froze the agent")
        signer = getattr(owner, "_signer", owner)
        word = signer.sign(
            action=UNFREEZE_ACTION,
            target=self.vitals,
            resource=f"agents/{did}/{digest}",
            valid_seconds=READ_SECONDS,
        )
        said = self._owner_post(
            "/job-unfreeze", {"did": did, "card": dict(card), "word": word}, "unfreeze"
        )
        if said.get("answer") != "unfrozen":
            raise NotConfirmed("the vitals service did not say the freeze is lifted")
        try:
            still = self.frozen(did)["frozen"]
        except ValueError as e:
            raise NotConfirmed(f"{e}, so the freeze is lifted but not checked again") from None
        if still:
            raise ValueError("the vitals service still shows the agent frozen")
        return True

    def _owner_post(
        self, path: str, body: Mapping[str, Any], kind: str, now: Optional[str] = None
    ) -> Dict[str, Any]:
        """Send the owner's ``body`` and give back what the vitals service
        signed in answer, checked as its answer of ``kind`` to that body."""
        asked = time.monotonic()
        try:
            reply = self._post(path, body)
        except _NoReplyInTime as e:
            raise NotConfirmed(_MAY_HAVE_HAPPENED.format(e)) from None
        except _NoAnswer as e:
            raise ValueError(str(e)) from None
        if reply.get("ok") is not True:
            reasons = reply.get("reasons")
            said = reasons[0] if isinstance(reasons, list) and reasons else "refused"
            if said == "answer_not_signed":
                # The change was made, and only its signed answer failed.
                raise NotConfirmed(
                    _MAY_HAVE_HAPPENED.format("the vitals service did not sign its answer")
                )
            detail = reply.get("detail")
            raise ValueError(f"the vitals service said {said}" + (f": {detail}" if detail else ""))
        try:
            return self._verified(kind, body, reply.get("answer"), now, asked)
        except ValueError as e:
            raise NotConfirmed(f"the vitals service's answer does not check out ({e})") from None

    # -- the parts ---------------------------------------------------------------

    def _count(
        self,
        checked: Mapping[str, Any],
        arguments: Mapping[str, Any],
        now: Optional[str],
        credential: Mapping[str, Any],
        live_pass: Any,
        session_proof: Any,
    ) -> Dict[str, Any]:
        from vouch.guard._resource import json_ready

        try:
            made = rule(
                "job.countRequest",
                credential=dict(credential),
                arguments=json_ready(dict(arguments)),
                livePass=_json_object(live_pass),
                sessionProof=_json_object(session_proof, or_list=True),
            )
        except ValueError as e:
            raise _NoAnswer(f"the count request could not be made: {e}") from None
        asked = time.monotonic()
        try:
            reply = self._post("/count", made["request"])
        except _NoReply:
            # The same request again: counted once, and answered as before.
            reply = self._post("/count", made["request"])
        signed = reply.get("answer")
        if not isinstance(signed, dict):
            reasons = reply.get("reasons")
            said = reasons[0] if isinstance(reasons, list) and reasons else "no answer"
            raise _NoAnswer(f"the vitals service did not count the call: {said}")
        try:
            return self._verified("count", made["request"], signed, now, asked)
        except ValueError as e:
            raise _NoAnswer(f"the count answer does not check out: {e}") from None

    def _post(self, path: str, body: Mapping[str, Any]) -> Dict[str, Any]:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._token is not None:
            headers["Authorization"] = f"Bearer {self._token}"
        request = urllib.request.Request(self.url + path, data=data, headers=headers, method="POST")
        return self._send(request)

    def _send(self, request: urllib.request.Request) -> Dict[str, Any]:
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                raw = response.read(MAX_ANSWER_BYTES + 1)
        except urllib.error.HTTPError as e:
            try:
                raw = e.read(MAX_ANSWER_BYTES + 1)
            except Exception:  # noqa: BLE001 - a refusal with no body says nothing more
                raw = b""
            finally:
                e.close()
        except Exception as e:  # noqa: BLE001 - down, slow or cut off: no answer
            if _never_sent(e):
                raise _NoReply(
                    f"the vitals service could not be reached ({type(e).__name__})"
                ) from None
            if _timed_out(e):
                raise _NoReplyInTime(
                    f"the vitals service gave no answer within {self.timeout:g} seconds"
                ) from None
            raise _NoReplyInTime(
                f"the vitals service's answer was cut off ({type(e).__name__})"
            ) from None
        if len(raw) > MAX_ANSWER_BYTES:
            raise _NoAnswer("the vitals service's answer is too large")
        try:
            reply = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise _NoAnswer("the vitals service's answer is not JSON") from None
        if not isinstance(reply, dict):
            raise _NoAnswer("the vitals service's answer is not an object")
        return reply


def _seconds_since(asked: Optional[float]) -> int:
    """Whole seconds, rounded up, since ``asked`` (``time.monotonic``), at
    most the two minutes the core takes; 0 without ``asked``."""
    if asked is None:
        return 0
    return min(MOST_WAITED_SECONDS, max(0, math.ceil(time.monotonic() - asked)))


class MissingVitalsDid(ValueError):
    """Neither the card nor the caller names the vitals service's DID."""


class NotConfirmed(ValueError):
    """The vitals service sent no signed answer to the owner's stop, yes or
    read that checks out, so it is not confirmed that it happened."""


class _NoAnswer(Exception):
    """The vitals service gave no answer this guard can use."""


class _NoReply(_NoAnswer):
    """Nothing came back in time: down, slow or cut off."""


class _NoReplyInTime(_NoReply):
    """The request may have gone out, and no whole answer came: the wait ran
    out, or the connection was cut. The vitals service may have done what it
    asked."""


#: The words for an owner's change sent, with no answer in time.
_MAY_HAVE_HAPPENED = "{}, so the change may have been made there"


def _never_sent(e: BaseException) -> bool:
    """Whether ``e`` says the request never reached the vitals service: the
    connection was refused, or its name did not resolve. Anything else (a
    reset, a closed connection, a broken pipe, a wait that ran out) may come
    after the service got the request."""
    reason = getattr(e, "reason", None)
    return any(isinstance(x, (ConnectionRefusedError, socket.gaierror)) for x in (e, reason))


def _timed_out(e: BaseException) -> bool:
    """Whether ``e`` is a wait that ran out, not a service that is down."""
    reason = getattr(e, "reason", None)
    return isinstance(e, (TimeoutError, socket.timeout)) or isinstance(
        reason, (TimeoutError, socket.timeout)
    )


__all__ = [
    "DEFAULT_TIMEOUT",
    "MAX_ANSWER_BYTES",
    "MissingVitalsDid",
    "NotConfirmed",
    "VitalsJobStore",
]
