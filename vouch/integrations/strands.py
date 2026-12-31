"""
Vouch Protocol for AWS Strands Agents (``strands-agents``).

Every tool call a Strands agent makes is signed as a Vouch Credential, with
the agent's identity, before the tool runs. Two ways in:

- :func:`sign_tools` signs the tools you hand to ``Agent(tools=[...])``:
  ``@tool`` functions, other ``AgentTool`` objects, or plain functions.
- :func:`signing_middleware` is an ``ExecuteToolStage`` middleware handler.
  Register it with ``agent.add_middleware(ExecuteToolStage, ...)`` and every
  tool call the agent makes is signed, including the tools an MCP server
  (``MCPClient``) provides. It signs the call after any Input middleware has
  run, so it signs what the tool runs with.

Use one or the other for a tool, so each call is signed once.

Under a grant (``parent_credential=``) every call is signed as a link of the grant's
chain. A call outside the grant, over its ``maxSpend``, under an expired
grant, or with no identity to sign it does not run: the model gets the
refusal as an error tool result and the run goes on. Pass
``on_refused="raise"`` to raise :class:`SigningRefusedError` instead.

Example::

    from strands import Agent, tool
    from vouch.integrations.strands import sign_tools

    @tool
    def read_day(user: str, day: str) -> str:
        '''Read one day of a calendar.'''
        ...

    agent = Agent(model=model, tools=sign_tools([read_day], target="calendar"))

Install with ``pip install "vouch-protocol[strands]"``.
"""

from __future__ import annotations

import functools
from typing import TYPE_CHECKING, Any, AsyncGenerator, Callable, Dict, List, Optional, Sequence

from strands.types.events import ToolResultEvent
from strands.types.tools import AgentTool

from vouch._wrapped import (
    Envelope,
    Original,
    SignsItself,
    Given,
    each_step_handed_over,
    function_is_signed,
    is_signed,
    settings_of,
    signed_copy,
    signed_outside,
)
from vouch.autosign import AmountField, IntentField, OnSigned, to_wrap
from vouch.guard._resource import what_it_takes
from vouch.integrations._toolclass import is_frameworks
from vouch.integrations._toolsign import (
    ActionField,
    CallSigner,
    SigningRefusedError,
    refusal_text,
    wrap_callable,
)
from vouch.signer import ParentCredential, Signer

if TYPE_CHECKING:
    from vouch.guard import Guard

__all__ = ["sign_tools", "signing_middleware", "SigningRefusedError", "refusal_text"]

_FRAMEWORK = "strands"


def _signing(**options: Any) -> CallSigner:
    return CallSigner(_FRAMEWORK, **options)


def _model_input(tool_input: Any) -> Dict[str, Any]:
    """The model's arguments: the tool use's input, without what Strands puts
    in for a direct call (the agent itself, the tool context)."""
    if not isinstance(tool_input, dict):
        return {}
    return {k: v for k, v in tool_input.items() if not _is_framework_object(v)}


def _is_framework_object(value: Any) -> bool:
    return any(
        cls.__name__ in ("Agent", "ToolContext") and (cls.__module__ or "").startswith("strands")
        for cls in type(value).__mro__
    )


def _refusal_event(
    tool_use: Any, signing: CallSigner, error: SigningRefusedError
) -> ToolResultEvent:
    text = signing.refused(error)
    return ToolResultEvent(
        {
            "toolUseId": str(tool_use.get("toolUseId")),
            "status": "error",
            "content": [{"text": text}],
        },
        exception=error,
    )


def _takes(tool: Optional[AgentTool]) -> Dict[str, Any]:
    """What a tool takes, from the JSON Schema of its input, which Strands
    does not hold the model's arguments to."""
    return what_it_takes(
        None if tool is None else tool.tool_spec.get("inputSchema", {}).get("json")
    )


class SignedTool(AgentTool, SignsItself):
    """An ``AgentTool`` whose every call is signed before the tool it holds runs.

    Make these with :func:`sign_tools`. The name, spec and type are the held
    tool's, so the model sees the same tool.
    """

    def __init__(self, tool: AgentTool, signing: CallSigner) -> None:
        super().__init__()
        self._tool = tool
        self._signing = signing

    @property
    def tool_name(self) -> str:
        return self._tool.tool_name

    @property
    def tool_spec(self) -> Any:
        return self._tool.tool_spec

    @property
    def tool_type(self) -> str:
        return self._tool.tool_type

    @property
    def supports_hot_reload(self) -> bool:
        return self._tool.supports_hot_reload

    def get_display_properties(self) -> Dict[str, str]:
        return self._tool.get_display_properties()

    async def stream(
        self, tool_use: Any, invocation_state: Dict[str, Any], **kwargs: Any
    ) -> AsyncGenerator[Any, None]:
        # A @tool function holds the function it was made from.
        function = getattr(self._tool, "_tool_func", None)
        steps = self._tool.stream(tool_use, invocation_state, **kwargs)
        given = _model_input(tool_use.get("input"))
        # The function of a module tool takes the tool use itself, and the state.
        envelope = Envelope(tool_use, invocation_state)
        handed = signed_outside(self, lambda: Given(None, given))
        if handed is not None:  # signed by the middleware around this tool
            async for event in each_step_handed_over(
                function, steps, handed.credential, given, envelope
            ):
                yield event
            return
        try:
            check = await self._signing.acheck(
                self.tool_name, lambda: _model_input(tool_use.get("input")), _takes(self._tool)
            )
        except SigningRefusedError as e:
            # The tool does not run: the model gets the refusal as its result.
            yield _refusal_event(tool_use, self._signing, e)
            return
        with check.counted():
            async for event in each_step_handed_over(
                function, steps, check.credential, check.now(), envelope
            ):
                yield event


def sign_tools(
    tools: Sequence[Any],
    *,
    signer: Optional[Signer] = None,
    parent_credential: Optional[ParentCredential] = None,
    action: Optional[ActionField] = None,
    target: Optional[IntentField] = None,
    resource: Optional[IntentField] = None,
    amount: Optional[AmountField] = None,
    valid_seconds: Optional[int] = None,
    on_signed: Optional[OnSigned] = None,
    on_refused: str = "answer",
    post_quantum: Optional[bool] = None,
    guard: Optional[Guard] = None,
) -> List[AgentTool]:
    """Sign every tool in a list for ``Agent(tools=...)``.

    A ``@tool`` function or any other ``AgentTool`` is held by a
    :class:`SignedTool`; a plain function is made a tool with ``strands.tool``
    first. A ``@tool`` function you passed is signed too, for the first agent;
    signed for a second agent, it refuses to run. Any other ``AgentTool`` you
    passed still runs unsigned: hand the agent only the list that comes back.
    Each call is signed under the tool's name with the input the model
    gave. Anything else (a module, a file path) raises ``TypeError``, so a
    tool is never passed through unsigned.

    The options are those of :class:`vouch.integrations._toolsign.CallSigner`:
    each call carries both proofs, Ed25519 and ML-DSA (a helper's calls under
    its job card, the Ed25519 proof alone), and ``post_quantum=False`` signs with the Ed25519 key
    alone.

    Raises:
        TypeError: an entry is not a tool or a function.
        ValueError: ``on_refused`` is not ``"answer"`` or ``"raise"``.
    """
    signing = _signing(
        signer=signer,
        parent_credential=parent_credential,
        action=action,
        target=target,
        resource=resource,
        amount=amount,
        valid_seconds=valid_seconds,
        on_signed=on_signed,
        on_refused=on_refused,
        post_quantum=post_quantum,
        guard=guard,
    )
    out: List[AgentTool] = []
    options = signing.has_options
    for t in tools:
        if isinstance(t, SignedTool):
            out.append(SignedTool(t._tool, signing.over(t._signing)) if options else t)
        elif isinstance(t, AgentTool):
            out.append(_signed_tool(t, signing))
        elif callable(t) and not isinstance(t, type):
            from strands import tool as make_tool

            unsigned = to_wrap(t, signing.given_settings)
            out.append(
                make_tool(t)
                if unsigned is None
                else SignedTool(make_tool(unsigned), signing.over(t))
            )
        else:
            raise TypeError(
                f"vouch sign_tools() cannot sign a {type(t).__name__}: pass a @tool function, "
                "an AgentTool or a function, and sign MCP tools with signing_middleware"
            )
    return out


def _signed_tool(tool: AgentTool, signing: CallSigner) -> AgentTool:
    """``tool`` with every call signed, once."""
    if not callable(getattr(tool, "_tool_func", None)) or not is_frameworks(
        tool, "stream", "strands"
    ):
        return SignedTool(tool, signing)
    function = tool._tool_func
    if is_signed(function) and settings_of(function).get("original") is None:
        # Signed by you: it signs its own calls, or gets the holder's credential.
        if function_is_signed(function, signing.given_settings):
            return tool
        return SignedTool(tool, signing.over(function))

    def sign(tool: Any, original: Optional[Original], options: bool) -> None:
        tool._tool_func = wrap_callable(
            tool._tool_func,
            tool.tool_name,
            signing.for_original(original),
            is_context=_is_framework_object,
        )

    held = signed_copy(tool, lambda tool: [tool._tool_func], signing.given_settings, sign)
    # The holder signs the input the model gave, and hands that credential to
    # the signed function inside.
    return SignedTool(held, signing.over(held._tool_func))


def signing_middleware(
    *,
    signer: Optional[Signer] = None,
    parent_credential: Optional[ParentCredential] = None,
    action: Optional[ActionField] = None,
    target: Optional[IntentField] = None,
    resource: Optional[IntentField] = None,
    amount: Optional[AmountField] = None,
    valid_seconds: Optional[int] = None,
    on_signed: Optional[OnSigned] = None,
    on_refused: str = "answer",
    post_quantum: Optional[bool] = None,
    guard: Optional[Guard] = None,
) -> Callable[..., Any]:
    """An ``ExecuteToolStage`` Wrap handler that signs every tool call.

    Example::

        from strands.middleware import ExecuteToolStage
        from vouch.integrations.strands import signing_middleware

        agent.add_middleware(ExecuteToolStage, signing_middleware(parent_credential=grant,
                                                                  resource="calendar:{user}"))

    It takes the options of :func:`sign_tools`. A tool that is signed already
    keeps the settings it was signed with, such as its ``guard``, where none is
    given here, and each call is signed and counted once. A call that cannot be signed
    does not run: the handler yields the refusal as the call's error result.

    Raises:
        ValueError: ``on_refused`` is not ``"answer"`` or ``"raise"``.
    """
    signing = _signing(
        signer=signer,
        parent_credential=parent_credential,
        action=action,
        target=target,
        resource=resource,
        amount=amount,
        valid_seconds=valid_seconds,
        on_signed=on_signed,
        on_refused=on_refused,
        post_quantum=post_quantum,
        guard=guard,
    )

    async def vouch_signing(context: Any, next_fn: Callable[..., Any]) -> AsyncGenerator[Any, None]:
        tool_use, tool = context.tool_use, context.tool
        inside = tool if isinstance(tool, SignedTool) else getattr(tool, "_tool_func", None)
        try:
            check = await signing.around(inside).acheck(
                str(tool_use.get("name")),
                lambda: _model_input(tool_use.get("input")),
                _takes(tool),
            )
        except SigningRefusedError as e:
            yield _refusal_event(tool_use, signing, e)
            return
        with check.counted():
            steps = next_fn(context)
            envelope = Envelope(tool_use, getattr(context, "invocation_state", None) or {})
            async for event in each_step_handed_over(
                inside, steps, check.credential, check.now(), envelope
            ):
                yield event

    return vouch_signing
