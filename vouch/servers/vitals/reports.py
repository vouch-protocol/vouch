"""Reports of tries at a vitals service's job counter.

A guard refuses a call outside the job card on its own, so the counter never
sees it. A guard the card's owner named in ``watchedBy`` tells the counter
(``POST /report``) with a ``VouchGuardReport``: the agent-signed calls it
refused, with their arguments, job passes and session proofs. The counter
believes none of the guard's words. It checks every call again, with a guard
of its own, at the moment the agent made it (the time in its session proof,
kept inside its job pass's life),
and counts a call only when that check says it is outside the card
(``job.isTry``). A call inside the card, a call by another agent than the one
reported, a call whose signature, arguments, job pass or session proof do not
check out, and a call older than ``REPORT_WINDOW`` count for nothing. Each
signed call counts once, however often it is reported.

An agent's own SDK may also report the calls it refused before signing them
(``VouchRefusalReport``). Signed by the agent itself, it is believed: it can
only hurt the agent that sent it.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional

from vouch.job._rules import now_text, rule
from vouch.job.store import JobStore

#: A try older than this, in seconds, is not counted.
REPORT_WINDOW = 600
#: How far ahead of the vitals service's clock a try may be, in seconds.
AHEAD = 5


def _digest(value: Any) -> str:
    from vouch.crypto import jcs

    return "sha256:" + hashlib.sha256(jcs.canonicalize(value)).hexdigest()


class _Dry(JobStore):
    """A store that only notes it was asked: the call was inside the card."""

    def __init__(self, counter: Any) -> None:
        self.store_id = counter.store_id
        self.vitals, self.mldsa_key = counter.vitals, counter.mldsa_key
        self.asked = False

    def take(
        self, checked: Mapping[str, Any], arguments: Mapping[str, Any], now: Optional[str] = None
    ) -> Dict[str, Any]:
        self.asked = True
        return {"answer": "unavailable", "why": "a report is only read"}

    def free(self, checked: Mapping[str, Any]) -> Dict[str, Any]:
        return self.take(checked, {})


def _moment(text: Any) -> Optional[datetime]:
    if not isinstance(text, str):
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def _recheck(
    counter: Any, attempt: Mapping[str, Any], member: str, digest: str, now: datetime
) -> Optional[Dict[str, Any]]:
    """One reported try, checked again at the counter: ``{credentialKey,
    code, action}`` when it is a try by ``member`` under the card with digest
    ``digest``, else None."""
    from vouch.guard import Call, Guard
    from vouch.replay import MemoryReplayStore
    from vouch.servers.vitals.count import _issuer, _root_card

    credential = attempt.get("credential")
    arguments = attempt.get("arguments")
    if not isinstance(credential, dict) or not isinstance(arguments, dict):
        return None
    if _issuer(credential) != member:
        return None
    card = _root_card(credential)
    if card is None:
        return None
    try:
        if rule("job.lines", card=dict(card))["cardDigest"] != digest:
            return None
    except ValueError:
        return None
    intent = (credential.get("credentialSubject") or {}).get("intent")
    if not isinstance(intent, dict) or not all(
        isinstance(intent.get(k), str) and intent.get(k) for k in ("action", "target", "resource")
    ):
        return None
    if not counter._card_counted_here(credential, intent["target"]):
        return None
    proof = attempt.get("sessionProof")
    # Two proofs name one time; the check below refuses two that do not.
    first = proof[0] if isinstance(proof, list) and proof else proof
    when = _moment(first.get("created") if isinstance(first, Mapping) else None)
    when = when or _moment(credential.get("validFrom"))
    if when is None or when > now + timedelta(seconds=AHEAD):
        return None
    if now - when > timedelta(seconds=REPORT_WINDOW):
        return None
    live_pass = attempt.get("livePass")
    # The time in the session proof is the agent's word: the check runs at a
    # moment inside the job pass's life, whatever the agent wrote.
    if isinstance(live_pass, Mapping):
        start, end = _moment(live_pass.get("validFrom")), _moment(live_pass.get("validUntil"))
        if start is not None and when < start:
            when = start
        if end is not None and when > end:
            when = end
    at = now_text(when)
    if counter.call_pass_refusal(live_pass, proof, credential, at) is not None:
        return None
    rules = counter.count_rules(intent["target"])
    dry = _Dry(counter)
    guard = Guard(
        rules,
        replay_store=MemoryReplayStore(),
        clock=lambda: when,
        revocation_registry=counter._revocation,
        audit=False,
        job_store=dry,
    )
    decision = guard.check(
        credential,
        Call(
            action=intent["action"],
            resource=intent["resource"],
            target=intent["target"],
            transport="http",
            live_pass=live_pass,
            session_proof=proof,
            arguments=arguments,
        ),
    )
    if dry.asked or decision.allowed:
        return None
    if not rule("job.isTry", code=decision.code or "")["try"]:
        return None
    return {"credentialKey": _digest(credential), "code": decision.code, "action": intent["action"]}


def read(counter: Any, body: Mapping[str, Any], digest: str, now: datetime) -> Dict[str, Any]:
    """The tries in one report that check out: ``{member, tries, family}``.
    ``family`` holds ``(did, parent)`` from the signed chains of the guard's
    tries that checked out.

    Raises:
      ValueError: the report is not one this card's owner allows: not signed
        by a guard the card names, or by the agent itself, for this card.
    """
    from vouch.servers.vitals.count import _job_of

    card = body["card"]
    watched = (_job_of(card) or {}).get("watchedBy") or []
    said = rule(
        "job.reportVerify",
        report=body["report"],
        now=now_text(now),
        watchedBy=watched,
        mldsaKeys=counter.reporter_keys,
        requirePostQuantum=counter.require_post_quantum,
    )
    if said["job"] != digest:
        raise ValueError("this report is for another job card")
    member = said["member"]
    tries: List[Dict[str, Any]] = []
    family: set = set()
    if said["kind"] == "self":
        if digest not in counter._store.cards_of(member):
            raise ValueError("this agent was never seen working under this job card here")
        for entry in said["refused"]:
            tries.append(
                {
                    "credentialKey": "self:" + _digest(entry),
                    "code": "job_outside",
                    "action": entry["action"],
                    "by": "self",
                }
            )
    else:
        from vouch.servers.vitals.count import family_of

        for attempt in said["tries"]:
            counted = _recheck(counter, attempt, member, digest, now)
            if counted is not None:
                counted["by"] = said["by"]
                tries.append(counted)
                family |= family_of(attempt["credential"])
    return {"member": member, "tries": tries, "family": family}


__all__ = ["REPORT_WINDOW", "read"]
