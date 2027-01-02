"""
Job cards: one owner-signed grant for a whole job.

You give your agent one prompt. A job card says what the agent, and every
helper it makes, is free to do, may do only so many times, and must ask you
about first. You sign it once. Each tool sits behind a guard, which checks
each call against the card and counts it in one place, so the whole family
shares one set of limits. A tool called as a plain function, with no guard,
is not checked: wrap it with ``sign_tools(tools, guard=guard)``, or serve it
behind a guard.

The rules are the Rust core's (``job_rules``), so every language decides the
same way. This package holds the Python side: :func:`job_card` for owners who
run a service, :func:`approve_request` for the owner's yes, and the counters
(:class:`FileJobStore`, :class:`MemoryJobStore`). From a terminal, ``vouch job``
does all of it.

Example::

    from vouch import AgentIdentity, Guard
    from vouch.job import MemoryJobStore
    from vouch.policy import Rules

    owner = AgentIdentity(persist=False)
    agent = AgentIdentity(persist=False)
    store = MemoryJobStore()
    card = owner.job_card(
        "Look up 20 customers", to=agent, tools=["crm_lookup"], target="acme-dev",
        approve=lambda screen, body: True, store=store,
    )
    # Pin the owner's keys: a did:key names only its Ed25519 key, and the
    # card carries the owner's ML-DSA proof too.
    rules = Rules(target="acme-dev", roots=[owner.did]).trust_key(owner)
    guard = Guard(rules.allow("crm_lookup", resource="job:*/*"), job_store=store)
    call = agent.sign_call("crm_lookup", parent_credential=card, customer_id="C1")
    print(guard.check_call(call).allowed)  # True
"""

from __future__ import annotations

import base64
import json
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Union

from vouch.job._rules import CREDENTIAL_ARG as _CREDENTIAL_ARG
from vouch.job._rules import issue_card as _issue_card
from vouch.job._rules import new_ids as _new_ids
from vouch.job._rules import now_text as _now_text
from vouch.job._rules import owner_mldsa as _owner_mldsa
from vouch.job._rules import rule as _rule
from vouch.job._rules import vitals_keys
from vouch.job.store import FileJobStore, JobStore, MemoryJobStore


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
            if n != _CREDENTIAL_ARG
            and p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
        ]
        return {"name": name, "arguments": arguments}
    raise ValueError(f"{tool!r} is not a tool: give a name, a dict or a function")


def limits_text(text: str, title: str) -> str:
    """The owner's limits as a whole card text: a ``job:`` line with
    ``title`` and ``ends_in: 1h`` are added when the text has none."""
    lines = ["\n" + line.strip() for line in text.splitlines()]
    head = []
    if not any(line.startswith("\njob:") for line in lines):
        one_line = " ".join(title.split())
        if len(one_line) > 200:
            one_line = one_line[:197].rstrip() + "..."
        head.append("job: " + json.dumps(one_line or "My job", ensure_ascii=False))
    if not any(line.startswith("\nends_in:") for line in lines):
        head.append("ends_in: 1h")
    return "\n".join([*head, text]) if head else text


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
    to: Any,
    tools: Sequence[Any] = (),
    target: str,
    limits: Optional[Union[str, Mapping[str, Any]]] = None,
    policy: Optional[Union[str, Mapping[str, Any]]] = None,
    approve: Optional[Callable[[str, Dict[str, Any]], bool]] = None,
    suggest: Optional[Callable[..., Mapping[str, Any]]] = None,
    contacts: Optional[Sequence[Mapping[str, Any]]] = None,
    ends_in: Optional[int] = None,
    workspace: Optional[str] = None,
    store: Optional[JobStore] = None,
    key_locked: bool = False,
    vitals: Optional[str] = None,
    vitals_did: Optional[str] = None,
) -> Dict[str, Any]:
    """Make and sign a job card for the agent ``to``, for a service owner.

    The main way: write the limits yourself, in the card's YAML, and pass
    them as ``limits``::

        limits = '''
        free:
          - read_sales
        limited:
          - send_email: { max: 1, to: asha@acme.com }
        ask_first:
          - deploy
        '''

    Without ``limits``, the prompt and the tools give a draft for you to
    check (the core's suggester: word rules, no model). It does not
    understand the prompt. It starts from your own rules (each tool's
    ``group``, and ``policy`` when you give it) and only narrows them: a
    tool the prompt does not clearly name asks first, pay, health, personal
    and secret data is never free unless your rules say so, and a broad tool
    such as ``run_sql`` or a shell always asks first. A prompt too vague to
    go on puts every tool in ask-first, and the screen starts with one short
    question. With ``suggest=``, your own model proposes the draft instead
    (``suggest(prompt=..., tools=..., contacts=...)`` returns ``{title,
    endsIn, lines}``), and the core puts it through the same floor.

    Either way the card's screen goes to ``approve(screen, body)``; only
    True signs. With no ``approve``, a person at a terminal is asked; with
    no terminal, nothing is signed. Vouch Protocol then checks each action
    against the signed card. It checks actions, not what the agent thinks.

    Args:
      owner: the owner's ``AgentIdentity`` or ``Signer``. Never the agent's.
      prompt: the job, in the owner's words. It is the card's title when
        ``limits`` has no ``job:`` line.
      to: the agent: its ``AgentIdentity``, or its line (what ``vouch whoami
        --keys`` prints where the agent is). The card then names the agent's
        ML-DSA key, and a guard needs no pin for it. With a DID alone, each
        guard must have that key in its policy.
      tools: the agent's tools: names, dicts or functions. Needed for a
        draft; with ``limits``, only their labels are used, for the screen.
      target: the guard's target.
      limits: your own limits: the card's YAML text, as ``vouch job`` shows
        it, or a card body ``{title, endsIn, lines}``. No draft is made.
      policy: your guard's policy (JSON text or a dict). A draft never goes
        past it: a tool it does not allow is left off, a critical tier asks
        first, and a sensitive tier is at most limited.
      ends_in: seconds the card lasts (60 to 86400), instead of the prompt's.
      workspace: the folder file tools stay inside.
      store: the counter. Give the guard the same one as ``job_store``.
        Default: a new folder under ``$VOUCH_DIR/jobs`` (``~/.vouch/jobs``),
        which keeps the signed card beside its counts, so ``vouch job`` can
        show it. Tests and samples pass a ``MemoryJobStore`` or a
        ``FileJobStore`` with an explicit ``folder``.
      key_locked: True only when the owner's key is locked with a passphrase.
        Otherwise the card's screen says the key is not locked.
      vitals: the address of the vitals service that counts the card, such
        as ``http://127.0.0.1:8088``, for a family whose guards run on
        several servers. Give ``vitals_did`` with it.
      vitals_did: that service's did:key, or its line: the did:key, ``=`` and
        its ML-DSA key. With the line the card names that key too, and nobody
        has to pin it. The card names the service
        (``countedAt.vitals``), so every guard believes only its answers, and
        every agent gets its job passes from it. Each guard then counts with
        ``VitalsJobStore.of(vitals, card)``.

    Raises:
      ValueError: the request, the proposal or the card is not one the core
        takes, nobody is there to say yes, or the owner said no.
    """
    if (vitals is None) != (vitals_did is None):
        raise ValueError(
            "give both vitals= (the vitals service's address) and vitals_did= (its did:key)"
        )
    if vitals is not None and store is not None:
        raise ValueError(
            "a card counted at a vitals service is counted there: leave store out, and give "
            "each guard VitalsJobStore.of(vitals, card)"
        )
    from vouch.delegation.grants import delegatee_members, read_agent_line

    if vitals is not None:
        from vouch.job.vitals import VitalsJobStore

        # The same checks a guard's store makes: a real address and a did:key.
        service = read_agent_line(str(vitals_did))[0]
        VitalsJobStore(vitals, vitals=service, store_id=service)
    agent_did = delegatee_members(to)["delegatee"]
    entries = [_tool_entry(t) for t in tools]
    question: Optional[str] = None
    if limits is not None:
        if isinstance(limits, str):
            body = _rule("job.fromText", text=limits_text(limits, prompt))["body"]
        else:
            body = dict(limits)
    else:
        if not entries:
            raise ValueError("give the agent's tools, or write the limits yourself with limits=")
        request: Dict[str, Any] = {"prompt": prompt, "tools": entries}
        if contacts:
            request["contacts"] = [dict(c) for c in contacts]
        if workspace:
            request["workspace"] = workspace
        if policy is not None:
            request.update(policy=policy, agentDid=agent_did, target=target)
        if suggest is None:
            suggested = _rule("job.suggest", **request)
            body, question = suggested["body"], suggested.get("question")
        else:
            proposal = suggest(prompt=prompt, tools=entries, contacts=request.get("contacts"))
            body = _rule("job.review", proposal=dict(proposal), **request)["body"]
    if ends_in is not None:
        body["endsIn"] = ends_in
    if vitals_did is not None:
        body["vitals"] = vitals_did
    labels = {e["name"]: e["label"] for e in entries if e.get("label")}
    screen = _rule(
        "job.show", body=body, agentDid=agent_did, labels=labels, fence="off", keyLocked=key_locked
    )["text"]
    if question:
        screen = f"{question}\n\n{screen}"
    if not (approve or _ask_at_terminal)(screen, body):
        raise ValueError("the owner said no, so no job card was signed")
    if vitals_did is not None:
        return _issue_card(owner, to, body, store_id=_new_ids()["storeId"], target=target)
    counter = store if store is not None else FileJobStore(_new_ids()["storeId"], create=True)
    card = _issue_card(owner, to, body, store_id=counter.store_id, target=target)
    if isinstance(counter, FileJobStore):
        counter.keep_card(card)
    return card


def _owner_seed(owner: Any) -> str:
    signer = getattr(owner, "_signer", owner)
    key = getattr(signer, "_raw_priv", None)
    if key is None:
        raise ValueError("this identity holds no Ed25519 key it can sign with")
    return key.private_bytes_raw().hex()


def _owner_keys(owner: Any) -> Dict[str, str]:
    """The owner's keys for the core to sign a yes or a stop with: the
    Ed25519 seed, and the ML-DSA secret key when the owner keeps one. The
    core signs with both only when the card names the owner's ML-DSA key."""
    keys = {"seed": _owner_seed(owner)}
    if _owner_mldsa(owner) is not None:
        signer = getattr(owner, "_signer", owner)
        keys["mldsaSecretKey"] = base64.b64encode(signer._mldsa_secret).decode()
    return keys


def sign_approval(
    owner: Any,
    card: Mapping[str, Any],
    request: Mapping[str, Any],
    *,
    seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """Sign the owner's yes to one filed request, to keep at a counter or to
    carry to a device as a file.

    A yes to a request a device filed on its own (it names its ``store``)
    names that store, so only that device may spend it, and it lasts until the
    card ends by default. Any other yes lasts 300 seconds by default and at
    most 900. A card that names the owner's ML-DSA key gets a yes with both
    proofs, Ed25519 and ML-DSA.

    Raises:
      ValueError: the key is not the card owner's, or the request is not one
        the core takes.
    """
    extra: Dict[str, Any] = {} if seconds is None else {"seconds": seconds}
    return _rule(
        "approval.build",
        card=dict(card),
        request=dict(request),
        now=_now_text(),
        **_owner_keys(owner),
        **extra,
    )["approval"]


def sign_stop(owner: Any, card: Mapping[str, Any]) -> Dict[str, Any]:
    """Sign the owner's stop of a card: a file every device that counts the
    card honours (``store.stop(stop, card)``), for the card's whole window. A
    card that names the owner's ML-DSA key gets a stop with both proofs.

    Raises:
      ValueError: the key is not the card owner's.
    """
    return _rule("job.stopBuild", card=dict(card), **_owner_keys(owner))["stop"]


def sign_pause(
    owner: Any,
    card: Mapping[str, Any],
    did: str,
    *,
    pause: Optional[str] = None,
    resume: bool = False,
    seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """Sign the owner's word pausing agent ``did`` under ``card``, or, with
    ``resume=True``, letting pause ``pause`` go on. Send it to the vitals
    service the card counts at (``VitalsJobStore.pause`` and ``.resume``).

    A new pause gets a new random id (``pz_...``) unless ``pause`` names one.
    The word lasts ``seconds`` (by default 300, at most 900), names one
    agent, one card and one pause id, and is used once.

    Raises:
      ValueError: the key is not the card owner's, ``resume`` names no
        pause, or a value is not one the core takes.
    """
    if resume and pause is None:
        raise ValueError(
            "name the pause to let go on: sign_pause(owner, card, did, pause=..., resume=True)"
        )
    if pause is None:
        pause = _rule("job.pauseNew")["pause"]
    extra: Dict[str, Any] = {} if seconds is None else {"seconds": seconds}
    return _rule(
        "job.pauseBuild",
        card=dict(card),
        did=did,
        pause=pause,
        decision="resume" if resume else "pause",
        now=_now_text(),
        **extra,
        **_owner_keys(owner),
    )["word"]


def approve_request(
    owner: Any,
    store: JobStore,
    n: int,
    card: Mapping[str, Any],
    *,
    seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """Say yes to request ``n`` of ``store`` as the card's owner: sign the
    approval of that one exact call with ``owner`` (an ``AgentIdentity`` or a
    ``Signer`` holding the owner key) and keep it at the counter. The next
    take of that call uses it, once. It lasts ``seconds`` (by default 300, at
    most 900; for a device on its own, until the card ends).

    Raises:
      ValueError: there is no such request, the job was stopped, the key is
        not the card owner's, or the request was approved already.
    """
    # A counter on another server shows a card's requests to its owner only.
    requests_as = getattr(store, "requests_as", None)
    filed = requests_as(owner, card, n) if callable(requests_as) else store.read()["requests"]
    request = next((r for r in filed if r.get("n") == n), None)
    if request is None:
        raise ValueError(f"there is no request {n}")
    approval = sign_approval(owner, card, request, seconds=seconds)
    store.approve(n, approval, card)
    return approval


__all__ = [
    "FileJobStore",
    "JobStore",
    "MemoryJobStore",
    "approve_request",
    "job_card",
    "sign_approval",
    "sign_pause",
    "sign_stop",
    "vitals_keys",
]
