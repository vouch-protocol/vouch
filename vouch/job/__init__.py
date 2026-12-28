"""
Job cards: one owner-signed grant for a whole job.

You give your agent one prompt. A job card says what the agent, and every
helper it makes, is free to do, may do only so many times, and must ask you
about first. You sign it once. Every call goes through a guard, which checks
it against the card and counts it in one place, so the whole family shares
one set of limits.

The rules are the Rust core's (``job_rules``), so every language decides the
same way. This package holds the Python side: the counters
(:class:`FileJobStore`, :class:`MemoryJobStore`) and thin calls into the core.

Example::

    from vouch import AgentIdentity, Guard
    from vouch.job import MemoryJobStore, issue_card
    from vouch.policy import Rules

    owner = AgentIdentity(persist=False)
    agent = AgentIdentity(persist=False)
    store = MemoryJobStore()
    card = issue_card(owner, agent.did, {
        "title": "Look up customers", "endsIn": 3600,
        "lines": [{"action": "crm_lookup", "different": "customer_id", "max": 20}],
    }, store_id=store.store_id, target="acme-dev")
    guard = Guard(Rules(target="acme-dev", roots=[owner.did]).allow("crm_lookup", "job:**"),
                  job_store=store)
"""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional

from vouch.job._rules import (
    RESOURCE_PREFIX,
    answer,
    call_resource,
    card_id_of,
    check,
    issue,
    job_of,
    jobs_folder,
    new_ids,
    now_text,
    rule,
)
from vouch.job.store import FileJobStore, JobStore, MemoryJobStore, store_for


def issue_card(
    owner: Any,
    agent_did: str,
    body: Mapping[str, Any],
    *,
    store_id: str,
    target: str,
    card_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Sign a job card for ``agent_did`` with ``owner`` (an ``AgentIdentity``
    or a ``Signer``). ``body`` is ``{title, endsIn, lines}``; the core numbers
    the lines and sorts the actions, so the same body gives the same card.

    The owner signs the card as a root grant: never sign one under a grant
    you hold. The signer refuses a card below the first grant of a chain.

    Raises:
      ValueError: the body is not a card the core reads, or the owner and the
        agent are one identity.
    """
    signer = getattr(owner, "_signer", owner)
    owner_did = signer.get_did()
    issued = issue(
        body,
        card_id=card_id or new_ids()["cardId"],
        store_id=store_id,
        now=now_text(),
        owner_did=owner_did,
        agent_did=agent_did,
        target=target,
    )
    from vouch._operator_grant import NO_GRANT

    made = NO_GRANT.grant(signer, issued["intent"], valid_seconds=issued["validSeconds"])
    return made if isinstance(made, dict) else made[-1]


def approve_request(
    owner: Any,
    store: JobStore,
    n: int,
    card: Mapping[str, Any],
    *,
    seconds: int = 300,
) -> Dict[str, Any]:
    """Say yes to request ``n`` of ``store`` as the card's owner: sign the
    approval of that one exact call with ``owner`` (an ``AgentIdentity`` or a
    ``Signer`` holding the owner key) and keep it at the counter. The next
    take of that call uses it, once. It lasts ``seconds`` (at most 900).

    Raises:
      ValueError: there is no such request, the job was stopped, the key is
        not the card owner's, or the request was approved already.
    """
    request = next((r for r in store.read()["requests"] if r.get("n") == n), None)
    if request is None:
        raise ValueError(f"there is no request {n}")
    signer = getattr(owner, "_signer", owner)
    key = getattr(signer, "_raw_priv", None)
    if key is None:
        raise ValueError("this identity holds no Ed25519 key it can sign an approval with")
    seed = key.private_bytes_raw()
    approval = rule(
        "approval.build",
        card=dict(card),
        request=request,
        now=now_text(),
        seconds=seconds,
        seed=seed.hex(),
    )["approval"]
    store.approve(n, approval, card)
    return approval


__all__ = [
    "approve_request",
    "FileJobStore",
    "JobStore",
    "MemoryJobStore",
    "RESOURCE_PREFIX",
    "answer",
    "call_resource",
    "card_id_of",
    "check",
    "issue",
    "issue_card",
    "job_of",
    "jobs_folder",
    "new_ids",
    "now_text",
    "rule",
    "store_for",
]
