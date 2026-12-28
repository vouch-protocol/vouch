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

from typing import Any, Callable, Dict, Mapping, Optional, Sequence

from vouch.job._rules import (
    RESERVED_ARGUMENT,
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


def _tool_entry(tool: Any) -> Dict[str, Any]:
    """A tool as the suggester reads it: a name, a dict, or a function (its
    name and its argument names)."""
    if isinstance(tool, str):
        return {"name": tool}
    if isinstance(tool, Mapping):
        return dict(tool)
    if callable(tool):
        import inspect

        name = getattr(tool, "__name__", None)
        if not isinstance(name, str):
            raise ValueError(f"{tool!r} has no name to put on a job card")
        try:
            parameters = inspect.signature(tool).parameters
        except (TypeError, ValueError):
            parameters = {}
        arguments = [
            n
            for n, p in parameters.items()
            if n != RESERVED_ARGUMENT
            and p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
        ]
        return {"name": name, "arguments": arguments}
    raise ValueError(f"{tool!r} is not a tool: give a name, a dict or a function")


def _ask_at_terminal(screen: str, body: Mapping[str, Any]) -> bool:
    import sys

    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise ValueError(
            "no one is at a terminal to say yes to this job card. Pass approve= (a function "
            "that shows the card and returns True on yes), or run: vouch job"
        )
    print(screen)
    return input("Sign this job card? [y/N] ").strip().lower() in ("y", "yes")


def job_card(
    owner: Any,
    prompt: str,
    *,
    to: str,
    tools: Sequence[Any],
    target: str,
    approve: Optional[Callable[[str, Dict[str, Any]], bool]] = None,
    suggest: Optional[Callable[..., Mapping[str, Any]]] = None,
    contacts: Optional[Sequence[Mapping[str, Any]]] = None,
    ends_in: Optional[int] = None,
    workspace: Optional[str] = None,
    store: Optional[JobStore] = None,
    key_locked: bool = True,
) -> Dict[str, Any]:
    """Make and sign a job card for the agent ``to``, for a service owner.

    The prompt and the tools become a card body with no model (the core's
    suggester). With ``suggest=``, your own model proposes the body instead
    (``suggest(prompt=..., tools=..., contacts=...)`` returns ``{title,
    endsIn, lines}``), and the core puts it through the same floor: anything
    it loosens is put back. The card's screen goes to ``approve(screen,
    body)``; only True signs. With no ``approve``, a person at a terminal is
    asked; with no terminal, nothing is signed.

    Args:
      owner: the owner's ``AgentIdentity`` or ``Signer``. Never the agent's.
      prompt: the job, in the owner's words.
      to: the agent's DID.
      tools: the agent's tools: names, dicts or functions.
      target: the guard's target.
      ends_in: seconds the card lasts (60 to 86400), instead of the prompt's.
      workspace: the folder file tools stay inside.
      store: the counter. Default: a new one on this computer.

    Raises:
      ValueError: the request, the proposal or the card is not one the core
        takes, nobody is there to say yes, or the owner said no.
    """
    entries = [_tool_entry(t) for t in tools]
    request: Dict[str, Any] = {"prompt": prompt, "tools": entries}
    if contacts:
        request["contacts"] = [dict(c) for c in contacts]
    if workspace:
        request["workspace"] = workspace
    if suggest is None:
        body = rule("job.suggest", **request)["body"]
    else:
        proposal = suggest(prompt=prompt, tools=entries, contacts=request.get("contacts"))
        body = rule("job.review", proposal=dict(proposal), **request)["body"]
    if ends_in is not None:
        body["endsIn"] = ends_in
    labels = {e["name"]: e["label"] for e in entries if e.get("label")}
    screen = rule(
        "job.show", body=body, agentDid=to, labels=labels, fence="off", keyLocked=key_locked
    )["text"]
    if not (approve or _ask_at_terminal)(screen, body):
        raise ValueError("the owner said no, so no job card was signed")
    counter = store if store is not None else FileJobStore(new_ids()["storeId"], create=True)
    return issue_card(owner, to, body, store_id=counter.store_id, target=target)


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
    "job_card",
    "job_of",
    "jobs_folder",
    "new_ids",
    "now_text",
    "rule",
    "store_for",
]
