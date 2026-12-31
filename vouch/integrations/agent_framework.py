"""
Vouch Protocol for the Microsoft Agent Framework (``agent-framework``).

Every tool call an Agent Framework agent makes is signed as a Vouch
Credential before the tool runs, with the agent's identity. Two ways in:

- :func:`sign_tools` signs the tools you hand to ``Agent(tools=[...])``:
  ``FunctionTool`` objects made with ``@tool``, or plain functions.
- :func:`signing_middleware` is function middleware for the agent. It signs
  every function call the agent makes, including the tools an MCP server
  (``MCPStdioTool``, ``MCPStreamableHTTPTool``) provides.

Use one or the other for a tool, so each call is signed once.

Under a grant (``parent_credential=``) every call is signed as a link of the grant's
chain. A call outside the grant, over its ``maxSpend``, under an expired
grant, or with no identity to sign it does not run: the model gets the
refusal as the tool's answer and the run goes on. Pass
``on_refused="raise"`` to raise :class:`SigningRefusedError` instead.

A function you signed yourself with ``@signed``, passed with no settings of
its own, is left as it is: it signs, or refuses, each call itself, and the
framework reports its refusal as a tool error ("Error: Function failed.",
with the reason only under ``include_detailed_errors``).

Example::

    from agent_framework import Agent, tool
    from vouch.integrations.agent_framework import sign_tools

    @tool
    def read_day(user: str, day: str) -> str:
        '''Read one day of a calendar.'''
        ...

    agent = Agent(client=client, tools=sign_tools([read_day], target="calendar"))

This module imports ``agent_framework`` only when it needs it, so the core
package carries no extra dependency; install ``vouch-protocol[agent-framework]``.
"""

from __future__ import annotations

import functools
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Sequence

from vouch._wrapped import Original, handing_over, signed_copy
from vouch.autosign import AmountField, IntentField, OnSigned
from vouch.guard._resource import what_it_takes
from vouch.integrations._toolclass import is_frameworks, put_on_tool, watch, watch_too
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

#: What the framework calls to run a tool.
_ENTRIES = ("invoke", "__call__")

__all__ = ["sign_tools", "signing_middleware", "SigningRefusedError", "refusal_text"]

_FRAMEWORK = "agent-framework"


def _is_context(value: Any) -> bool:
    """The framework's ``FunctionInvocationContext``, which it passes to a tool
    that asks for it; it is not one of the model's arguments."""
    return any(cls.__name__ == "FunctionInvocationContext" for cls in type(value).__mro__)


def _is_function_tool(obj: Any) -> bool:
    return any(
        cls.__name__ == "FunctionTool" and (cls.__module__ or "").startswith("agent_framework")
        for cls in type(obj).__mro__
    )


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
) -> List[Any]:
    """Sign every tool in a list for ``Agent(tools=...)``.

    A ``FunctionTool`` (made with ``@tool``) is copied and its function is
    signed. The tool you passed is signed too, for the first agent; signed for
    a second agent, it refuses to run. A plain function becomes a
    ``FunctionTool`` whose calls are signed. A declaration-only tool (no
    function, the client runs it) is passed through, since nothing runs here.
    Anything else raises ``TypeError``, so a tool is never passed through
    unsigned: sign an MCP server's tools with :func:`signing_middleware`.

    Each call is signed under the tool's name with the arguments the
    framework validated, so the signed resource matches what runs. The
    options are those of :class:`vouch.integrations._toolsign.CallSigner`.

    Raises:
        TypeError: an entry is not a tool or a function, or it is a tool with no
            function whose class runs it in a way of its own.
        ValueError: ``on_refused`` is not ``"answer"`` or ``"raise"``.
    """
    signing = CallSigner(
        _FRAMEWORK,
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
    out: List[Any] = []
    for t in tools:
        if _is_function_tool(t):
            if t.func is None:
                if not all(is_frameworks(t, name, "agent_framework") for name in _ENTRIES):
                    raise TypeError(
                        f"vouch sign_tools() cannot sign {t.name}: its class "
                        f"{type(t).__name__} runs it without a function. Give it one (func=)"
                    )
                out.append(t)
                continue
            sign = functools.partial(_sign_function_tool, signing=signing)
            made = signed_copy(t, lambda tool: [tool.func], signing.given_settings, sign)
            out.append(watch_too(made, _ENTRIES, "agent_framework"))
        elif callable(t) and not isinstance(t, type):
            from agent_framework import tool as make_tool

            name = getattr(t, "__name__", None) or "tool"
            out.append(make_tool(wrap_callable(t, name, signing, is_context=_is_context)))
        else:
            raise TypeError(
                f"vouch sign_tools() cannot sign a {type(t).__name__}: pass a FunctionTool or "
                "a function, and sign MCP tools with signing_middleware"
            )
    return out


def _sign_function_tool(
    tool: Any, original: Optional[Original], options: bool, signing: CallSigner
) -> None:
    """Sign a ``FunctionTool`` where it is."""
    signing = signing.for_original(original)
    tool.func = wrap_callable(
        tool.func, tool.name, signing, is_context=_is_context, schema=_schema_of(tool)
    )
    methods = watch(tool, _ENTRIES, "agent_framework")
    if methods:
        put_on_tool(tool, methods)


def _schema_of(tool: Any) -> Any:
    """The JSON Schema of a tool's arguments."""
    parameters = getattr(tool, "parameters", None)
    return parameters() if callable(parameters) else None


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
    """Function middleware that signs every function call an agent makes.

    Pass it to ``Agent(middleware=[...])``. It takes the same options as
    :func:`sign_tools`. Each call is signed under the function's name with
    its arguments before the function runs. A function that is signed already
    keeps the settings it was signed with, such as its ``guard``, where none
    is given here, and each call is signed and counted once. A call that cannot be signed
    does not run and its result is the refusal (under ``on_refused="raise"``
    the middleware raises :class:`SigningRefusedError`, which the framework
    turns into a tool error).

    Example::

        from agent_framework import Agent, MCPStreamableHTTPTool
        from vouch.integrations.agent_framework import signing_middleware

        agent = Agent(
            client=client,
            tools=[MCPStreamableHTTPTool(name="calendar", url=url)],
            middleware=[signing_middleware(parent_credential=grant, resource="calendar:{user}")],
        )

    Raises:
        ValueError: ``on_refused`` is not ``"answer"`` or ``"raise"``.
    """
    from agent_framework import function_middleware

    signing = CallSigner(
        _FRAMEWORK,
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

    async def vouch_signing(context: Any, call_next: Callable[[], Any]) -> None:
        function = getattr(context.function, "func", None)
        try:
            check = await signing.around(function).acheck(
                context.function.name,
                lambda: _plain_arguments(context.arguments),
                what_it_takes(_schema_of(context.function)),
            )
        except SigningRefusedError as e:
            # The function does not run: its result is the refusal.
            context.result = signing.refused(e)
            return
        with check.counted(), handing_over(function, check.credential, check.now()):
            await call_next()

    return function_middleware(vouch_signing)


def _plain_arguments(arguments: Any) -> Dict[str, Any]:
    """The call's arguments as a dict: a pydantic model as its dump."""
    if arguments is None:
        return {}
    dump = getattr(arguments, "model_dump", None)
    if callable(dump):
        return dict(dump(exclude_unset=True))
    try:
        return dict(arguments)
    except (TypeError, ValueError):
        return {}
