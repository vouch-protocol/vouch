"""Call a tool on a guarded MCP server from plain Python: :meth:`vouch.AgentIdentity.call`.

One line signs the call and sends it::

    row = await agent_id.call(session, "read_customer", id=1, target="crm")

What is signed is what the server publishes for the tool in its listing, in
``_meta["com.vouch-protocol/intent"]``:

* ``{"resource": "customers/{id}"}``: the template, filled from the call's
  arguments the way the guard fills it.
* ``{"arguments": "all"}``: the JSON form (JCS) of every argument, which is
  what a guarded tool checks by default.

Either may say ``"amount": "<argument>"``: the argument that holds what the
call spends. Nothing is guessed. When the server says nothing for the tool,
or says something unclear, or the arguments do not fit it, the call is not
sent and :class:`vouch.exceptions.CallNotSent` says why.

The target is the caller's (``target=``), or the one the agent's grant is
for. It is never read from the server: a server could then ask for a
credential that another server accepts.

Each call gets a credential of its own, valid for 60 seconds. On MCP 2.x a
tool may ask for more input and expect the call again: each round is signed
afresh, just before it is sent, up to :data:`~vouch._mcp_sign.MAX_ROUNDS`
rounds for one call, and at most one later round that answers nothing.

The signing itself is :class:`vouch._mcp_sign.CallSigning`, the
same path :class:`~vouch.integrations.langchain.mcp.SignEachCall` signs
through, with ``strict=True``: only what the server publishes, read in full
(:func:`~vouch._mcp_sign.read_listing`), and never unsigned. This
module adds what plain Python needs around it: the arguments as they will be
sent, the target, the MCP line, and the rounds.
"""

from __future__ import annotations

import inspect
import json
from typing import Any, Dict, List, Mapping, Optional, Tuple

from vouch.exceptions import CallNotSent
from vouch._corecall import WholeNumberError, check_whole_numbers
from vouch._template import WIDE_FIELD
from vouch.guard._resource import CREDENTIAL_ARG, json_ready
from vouch._mcp_sign import (
    MAX_ROUNDS,
    MAX_STATE_ONLY_ROUNDS,
    TOO_MANY_ROUNDS,
    CallSigning,
    NotSent,
    _published,
    check_strictly,
    read_listing,
)

__all__ = ["call_tool", "VALID_SECONDS"]

#: How long each credential stays valid. One call needs only a moment.
VALID_SECONDS = 60


async def call_tool(
    agent: Any,
    session: Any,
    tool: str,
    arguments: Optional[Mapping[str, Any]] = None,
    *,
    target: Optional[str] = None,
    parent_credential: Any = None,
    more: Optional[Mapping[str, Any]] = None,
    post_quantum: bool = True,
) -> Any:
    """Sign one call to ``tool`` for exactly what the server publishes, and send it.

    Args:
      agent: the :class:`vouch.AgentIdentity` that signs.
      session: an MCP 1.x ``ClientSession``, an MCP 2.x ``Client``, or an MCP
        2.x ``ClientSession``.
      tool: the tool's name.
      arguments: the call's arguments, as a dict.
      target: the target the server checks calls against. Default: the one
        the agent's grant is for.
      parent_credential: the grant (or grant chain) to sign under. Default:
        the one ``VOUCH_GRANT`` names, when there is one.
      more: more arguments, given by name.
      post_quantum: sign with both proofs, Ed25519 and ML-DSA (the default).
        False signs with the Ed25519 key alone.

    Returns:
      What ``session.call_tool`` returns. A refusal by the server comes back
      the same way, as an error result.

    Raises:
      CallNotSent: the call was not sent (see the module documentation).
      ValueError: ``tool``, ``arguments`` or ``target`` is not of a usable kind.
    """
    from vouch.autosign import (
        SigningRefusedError,
        _current_credential,
        _parent_intent,
        signing_grant,
    )

    # Nothing signed yet for this call: no earlier credential may stand in for it.
    _current_credential.set(None)
    if not isinstance(tool, str) or not tool:
        raise ValueError('call() takes the tool\'s name as text, such as "read_customer"')
    given = _arguments(arguments, more)
    if target is not None and (not isinstance(target, str) or not target):
        raise ValueError('target= must be the target\'s name as text, such as "crm"')

    not_sent = f"{tool} was not sent"
    signing = CallSigning(
        signer=agent.signer,
        parent=parent_credential,
        valid_seconds=VALID_SECONDS,
        strict=True,
        post_quantum=post_quantum,
    )
    try:
        grant = signing_grant(tool, agent.signer, parent_credential, "was not sent")
        if target is None:
            granted = _parent_intent(grant.parent).get("target")
            if not isinstance(granted, str) or not granted or "*" in granted:
                raise NotSent(
                    f"{not_sent}: say which server this is, with target= (the name its policy "
                    "checks calls against, by default the server's own name). It is never read "
                    "from the server, so that a credential for one server cannot be used at "
                    "another"
                )
            target = granted
        sent = _as_sent(given, not_sent)
        low, client = _sides(session, not_sent)
        listed = await read_listing(session, low, tool, not_sent)
        if listed.target is not None and listed.target != target:
            raise NotSent(
                f"{not_sent}: the server says it checks calls for the target "
                f"{_published(json.dumps(listed.target))}, and this call is for "
                f"{json.dumps(target, ensure_ascii=False)}. Check target="
            )
        check_strictly(tool, listed, sent, grant.parent)
        try:
            intent = signing.intent(tool, sent, target, listed.intent, grant.parent)
        except ValueError as e:  # the template, or the amount, does not fit the call
            raise NotSent(f"{not_sent}: {e}") from e
    except (NotSent, SigningRefusedError) as e:
        raise CallNotSent(str(e)) from e

    rounds: List[int] = []

    async def sign() -> Dict[str, Any]:
        """A credential of its own for this round, in the call's ``_meta``."""
        rounds.append(1)
        try:
            return await signing.sign(tool, intent, grant)
        except (NotSent, SigningRefusedError) as e:
            text = str(e)
            if len(rounds) > 1 and text.startswith(not_sent):
                text = f"the next round of {tool} was not sent" + text[len(not_sent) :]
            raise CallNotSent(text) from e

    if client is None:  # MCP 1.x: one round
        return await low.call_tool(tool, sent, meta=await sign())
    return await _rounds(session, low, tool, sent, sign)


# -- the arguments ---------------------------------------------------------------


def _arguments(
    arguments: Optional[Mapping[str, Any]], more: Optional[Mapping[str, Any]]
) -> Dict[str, Any]:
    if arguments is not None and not isinstance(arguments, Mapping):
        raise ValueError("call() takes the arguments as a dict, or by name")
    given = dict(arguments or {})
    for name, value in (more or {}).items():
        if name in given:
            raise ValueError(f"the argument {name!r} is given twice: in the dict and by name")
        given[name] = value
    return given


def _as_sent(given: Dict[str, Any], not_sent: str) -> Dict[str, Any]:
    """The arguments as JSON sends them. They are signed in this form, and sent
    in it, so what is signed is what is sent."""
    for name in given:
        if not isinstance(name, str):
            raise CallNotSent(f"{not_sent}: an argument's name must be text, not {name!r}")
    if CREDENTIAL_ARG in given:
        raise CallNotSent(
            f"{not_sent}: it has an argument named {CREDENTIAL_ARG!r}, which is where a guarded "
            "server reads a credential. The credential goes in the call's _meta by itself"
        )
    try:
        text = json.dumps(json_ready(given), allow_nan=False, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError) as e:
        raise CallNotSent(f"{not_sent}: an argument has no JSON form ({e})") from e
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as e:
        raise CallNotSent(
            f"{not_sent}: an argument holds half of a Unicode character (a lone surrogate), "
            "which cannot be sent"
        ) from e
    sent: Dict[str, Any] = json.loads(text)
    try:
        # The rule a signed document and the audit trail keep, floats too:
        # JSON writes a whole float such as 1e20 with every digit. A whole
        # float from 1e21 up is refused here as well, as TypeScript refuses
        # it: JavaScript and Go read it as the same number as its digits.
        check_whole_numbers(sent, floats=True)
        if _whole_float_past_64_bits(sent):
            raise WholeNumberError("a whole float outside the 64-bit range")
    except WholeNumberError:
        # The core's message holds the number's first digits; this one goes
        # into a log, so it leaves the value out.
        raise CallNotSent(f"{not_sent}: an argument {WIDE_FIELD}") from None
    return sent


def _whole_float_past_64_bits(value: Any) -> bool:
    """Whether ``value``, read from JSON, holds a whole float outside the
    64-bit range, such as ``1e21``."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, float):
            if item.is_integer() and not -(2.0**63) <= item < 2.0**64:
                return True
        elif isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


# -- the session ------------------------------------------------------------------


def _sides(session: Any, not_sent: str) -> Tuple[Any, Any]:
    """``(the session calls go on, the MCP 2.x Client or session that drives
    the rounds, else None)``."""
    low = getattr(session, "session", None)
    if low is None or not callable(getattr(low, "call_tool", None)):
        low = session
    call = getattr(low, "call_tool", None)
    if not callable(call) or not callable(getattr(session, "list_tools", None)):
        raise CallNotSent(
            f"{not_sent}: call() takes an MCP ClientSession, or on MCP 2.x a Client, "
            f"not {type(session).__name__}"
        )
    try:
        takes = inspect.signature(call).parameters
    except (TypeError, ValueError):
        takes = {}
    if "meta" not in takes:
        raise CallNotSent(
            f"{not_sent}: this MCP SDK cannot send _meta on a tool call; upgrade it: "
            "pip install -U mcp"
        )
    return low, (session if "allow_input_required" in takes else None)


# -- sending ------------------------------------------------------------------------


async def _rounds(session: Any, low: Any, tool: str, sent: Dict[str, Any], sign: Any) -> Any:
    """MCP 2.x: send the call, and each round a tool asks for, each with a
    credential of its own.

    A later round is signed only while the call stays within
    :data:`MAX_ROUNDS` rounds, and at most :data:`MAX_STATE_ONLY_ROUNDS` of
    them carry no answers (the server sent only a request state). Past that,
    :class:`CallNotSent` says the server asked for too many rounds."""
    counted = {"rounds": 0, "state_only": 0}

    async def send(responses: Any, state: Optional[str]) -> Any:
        counted["rounds"] += 1
        if counted["rounds"] > 1 and not responses:
            counted["state_only"] += 1
        if counted["rounds"] > MAX_ROUNDS or counted["state_only"] > MAX_STATE_ONLY_ROUNDS:
            raise CallNotSent(TOO_MANY_ROUNDS.format(tool=tool))
        return await low.call_tool(
            tool,
            sent,
            input_responses=responses,
            request_state=state,
            meta=await sign(),
            allow_input_required=True,
        )

    try:  # before anything is sent, so that no call is left half done
        from mcp.client._input_required import (
            DEFAULT_INPUT_REQUIRED_MAX_ROUNDS,
            run_input_required_driver,
        )
        from mcp.client.session import ClientRequestContext
        from mcp.types import InputRequiredResult
    except ImportError as e:
        raise CallNotSent(
            f"{tool} was not sent: on this MCP release a tool may ask for more input during a "
            "call, and vouch-protocol cannot sign the rounds that answer it with this release. "
            "Update vouch-protocol, or use the 1.x line of mcp"
        ) from e
    first = await send(None, None)
    if not isinstance(first, InputRequiredResult):
        return first

    async def dispatch(key: str, request: Any) -> Any:
        params = getattr(request, "params", None)
        context = ClientRequestContext(
            session=low, request_id=key, meta=getattr(params, "meta", None) if params else None
        )
        return await low.dispatch_input_request(context, request)

    # The client's own limit still applies when it is lower; ours is checked
    # in send(), before a round is signed.
    rounds = getattr(session, "input_required_max_rounds", DEFAULT_INPUT_REQUIRED_MAX_ROUNDS)
    return await run_input_required_driver(first, dispatch=dispatch, retry=send, max_rounds=rounds)
