"""
Vouch Protocol OpenAI Integration.

Sign the tool (function) calls an OpenAI agent makes with Vouch Credentials, so
every action an OpenAI-driven agent takes carries a verifiable identity. This
works with the OpenAI Python SDK function calling (Chat Completions and the
Responses API) and with the OpenAI Agents SDK, because all of them dispatch to
Python tool callables and expose a tool call as a name plus JSON arguments.

Two entry points:

- :func:`sign_tool_call` signs the model's requested tool call (a name plus its
  JSON arguments) before you dispatch it, giving you a credential to attach to
  the result or to log.
- :func:`signed_tool` and :func:`sign_tools` wrap the Python tool callables you
  dispatch to, so each execution issues its own Vouch Credential. Sync and
  ``async def`` tools are both signed, and the credential binds the call's
  arguments by parameter name, however the SDK passes them.

With the OpenAI Agents SDK, sign the function before ``function_tool`` makes
a tool of it::

    from agents import function_tool

    @function_tool
    @signed_tool
    async def get_weather(city: str) -> str: ...

``sign_tools([...])`` also signs a ``FunctionTool`` that was already made: it
signs the model's JSON arguments before the SDK runs the tool. When a call
cannot be signed under the grant, the tool does not run and the model gets
the refusal as the tool's answer.

Neither imports the OpenAI SDK, so the core package carries no extra dependency;
the standalone ``vouch-openai`` package declares ``openai`` for you.
"""

from __future__ import annotations

import functools
import json
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from vouch import Signer
from vouch.autosign import (
    NO_IDENTITY_PROBLEM,
    AmountField,
    IntentField,
    OnSigned,
    SigningRefusedError,
    _intent_field,
    _parent_intent,
    call_amount,
    call_arguments,
    has_options,
    identity_problem,
    is_async_callable,
    mark_signed,
    sign_intent,
    to_wrap,
)
from vouch.guard._tool_calls import _extract, _json_safe, _parse_args  # noqa: F401
from vouch.signer import ParentCredential

__all__ = [
    "sign_tools",
    "signed_tool",
    "sign_tool_call",
    "SigningRefusedError",
    "refusal_text",
]

_TARGET = "openai:tool"


def signed_tool(
    fn: Optional[Callable[..., Any]] = None,
    *,
    signer: Optional[Signer] = None,
    action: Optional[str] = None,
    target: Optional[IntentField] = None,
    resource: Optional[IntentField] = None,
    on_signed: Optional[OnSigned] = None,
    parent: Optional[ParentCredential] = None,
    amount: Optional[AmountField] = None,
) -> Callable[..., Any]:
    """Wrap an OpenAI tool (a Python callable) so each execution is signed.

    Use as a decorator on a function tool. The credential records the tool
    running, under the function name unless ``action`` is given, and binds the
    call arguments by parameter name (``get_weather("Paris")`` binds
    ``{"city": "Paris"}``). An Agents SDK context argument
    (``RunContextWrapper`` / ``ToolContext``) is not part of the arguments. An
    ``async def`` tool stays async. The tool runs whether or not an identity is
    resolved; when none is, signing is skipped and the call proceeds unsigned.
    With ``parent`` (a delegation grant), a call that cannot be signed under
    the grant is not run: ``SigningRefusedError`` is raised.

    ``target`` and ``resource`` take a fixed string, a template such as
    ``"calendar:{user}/{day}"`` filled from the call's arguments, or a
    function of the arguments (a dict) that returns the string. Without them
    the target is the granted target under a grant (else ``openai:tool``) and
    the resource is ``openai:tool:<action>``. A grant that narrows the
    resource by argument needs a ``resource`` template that names those
    arguments.

    ``amount`` names the argument that holds what a call spends (or is a
    function of the arguments that returns it), signed as ``intent.amount``.
    Under a grant that caps spend (``maxSpend``) it is required, and a call
    over the cap is refused.

    Example::

        from vouch.integrations.openai import signed_tool

        @signed_tool
        def get_weather(city: str) -> str: ...

        @signed_tool(action="charge_card")
        async def bill(amount: int) -> str: ...

        @signed_tool(target="calendar", resource="calendar:{user}/{day}", parent=grant)
        def read_day(user: str, day: str) -> str: ...
    """

    def decorate(func: Callable[..., Any]) -> Callable[..., Any]:
        tool_action = action or getattr(func, "__name__", "tool")

        def sign_call(args: tuple, kwargs: Dict[str, Any]) -> None:
            arguments = {
                k: v for k, v in call_arguments(func, args, kwargs).items() if not _is_context(v)
            }
            _sign(tool_action, target, resource, signer, parent, on_signed, arguments, amount)

        if is_async_callable(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                sign_call(args, kwargs)
                return await func(*args, **kwargs)

            wrapper: Callable[..., Any] = async_wrapper
        else:

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                sign_call(args, kwargs)
                return func(*args, **kwargs)

            wrapper = sync_wrapper

        mark_signed(wrapper, func)
        return wrapper

    if fn is not None:
        return decorate(fn)
    return decorate


def _sign(
    action: str,
    target: Optional[IntentField],
    resource: Optional[IntentField],
    signer: Optional[Signer],
    parent: Optional[ParentCredential],
    on_signed: Optional[OnSigned],
    arguments: Any,
    amount: Optional[AmountField] = None,
) -> None:
    """Sign one tool call; under a grant, refuse a call that cannot be signed.

    ``target`` and ``resource`` are filled from the call's arguments (a
    template or a function), else the granted target (else ``openai:tool``)
    and ``openai:tool:<action>``."""
    named = arguments if isinstance(arguments, dict) else {}
    try:
        eff_target = _intent_field(target, named) or _parent_intent(parent).get("target") or _TARGET
        eff_resource = _intent_field(resource, named) or f"{_TARGET}:{action}"
        extra: Dict[str, Any] = {"arguments": _json_safe(named) if named else arguments}
        spend = call_amount(amount, named, parent)
        if spend is not None:
            extra["amount"] = spend
        credential = sign_intent(
            action,
            target=eff_target,
            resource=eff_resource,
            signer=signer,
            parent=parent,
            extra=extra,
        )
    except ValueError as e:
        if parent is None:
            raise
        hint = (
            ""
            if resource is not None
            else ". Pass resource= (for example 'calendar:{user}/{day}') to say which "
            "resource this call acts on"
        )
        raise SigningRefusedError(
            f"{action} was not run: it cannot be signed under the grant ({e}){hint}"
        ) from e
    if credential is None and parent is not None:
        raise SigningRefusedError(
            f"{action} was not run: there is no identity to sign it under the grant "
            f"({identity_problem() or NO_IDENTITY_PROBLEM})"
        )
    if credential is not None and on_signed is not None:
        on_signed(credential)


def sign_tools(
    tools: Sequence[Any],
    *,
    signer: Optional[Signer] = None,
    **signed_kwargs: Any,
) -> List[Any]:
    """Sign-wrap a list of OpenAI tools.

    Each plain callable is wrapped with :func:`signed_tool`. An Agents SDK
    ``FunctionTool`` is signed in place: the model's JSON arguments are signed
    under the tool's name before the SDK runs it. Anything already signed is
    returned unchanged. Anything else raises ``TypeError``, so a tool is never
    passed through unsigned.

    Example::

        from vouch.integrations.openai import sign_tools

        tools = sign_tools([get_weather, send_email])
    """
    options = has_options(signer, **signed_kwargs)
    out: List[Any] = []
    for t in tools:
        if _is_function_tool(t):
            out.append(_sign_function_tool(t, options, signer=signer, **signed_kwargs))
        elif callable(t):
            target = to_wrap(t, options)
            out.append(t if target is None else signed_tool(target, signer=signer, **signed_kwargs))
        else:
            raise TypeError(
                f"vouch sign_tools() cannot sign a {type(t).__name__}: pass the tool's function, "
                "or a FunctionTool from the OpenAI Agents SDK"
            )
    return out


def _is_function_tool(obj: Any) -> bool:
    """An OpenAI Agents SDK ``FunctionTool``."""
    return (
        any(cls.__name__ == "FunctionTool" for cls in type(obj).__mro__)
        and callable(getattr(obj, "on_invoke_tool", None))
        and isinstance(getattr(obj, "name", None), str)
    )


def _sign_function_tool(
    tool: Any,
    options: bool,
    *,
    signer: Optional[Signer] = None,
    action: Optional[str] = None,
    target: Optional[IntentField] = None,
    resource: Optional[IntentField] = None,
    on_signed: Optional[OnSigned] = None,
    parent: Optional[ParentCredential] = None,
    amount: Optional[AmountField] = None,
) -> Any:
    invoke = to_wrap(tool.on_invoke_tool, options)
    if invoke is None:
        return tool
    if not options:
        try:
            if getattr(tool.__wrapped__, "__vouch_signed__", False):
                return tool  # made with function_tool(signed_tool(fn)): signed already
        except AttributeError:
            pass
    name = action or tool.name

    async def on_invoke_tool(ctx: Any, input_json: str) -> Any:
        try:
            _sign(
                name, target, resource, signer, parent, on_signed, _parse_args(input_json), amount
            )
        except (SigningRefusedError, ValueError) as e:
            # The tool does not run. The refusal goes back to the model as the
            # tool's answer, so the run carries on and the model can adjust.
            return refusal_text(e)
        return await invoke(ctx, input_json)

    mark_signed(on_invoke_tool, invoke)
    tool.on_invoke_tool = on_invoke_tool
    return tool


def refusal_text(error: BaseException) -> str:
    """What a tool the Agents SDK runs answers the model when Vouch Protocol
    refused to sign the call: the tool did not run, and why."""
    return f"Refused by Vouch Protocol, so the tool did not run: {error}"


def sign_tool_call(
    tool_call: Any,
    *,
    signer: Optional[Signer] = None,
    resource: Optional[str] = None,
    target: Optional[str] = None,
    publish: bool = True,
) -> Optional[dict]:
    """Sign the model's requested tool call and return a Vouch Credential.

    Accepts the OpenAI SDK tool-call object (``tool_call.function.name`` and
    ``tool_call.function.arguments``) or the equivalent dict shape. The
    credential names the tool as its action and, as its resource, the JCS of
    the parsed arguments (:func:`vouch.guard.call_resource`), which is what
    ``vouch.guard.openai.check_tool_call`` compares on the receiving side.

    Args:
      target: the receiving service's target (its policy's ``target``);
        default ``openai:tool``.
      resource: a resource string to sign instead of the arguments' JCS (the
        receiver must compute the same string).

    Example::

        for call in message.tool_calls:
            credential = sign_tool_call(call, target="billing-api")
            result = dispatch(call)
    """
    from vouch.guard import call_resource

    name, arguments = _extract(tool_call)
    if resource is None:
        if not isinstance(arguments, dict):
            raise ValueError("the tool call's arguments are not a JSON object")
        resource = call_resource(arguments)
    return sign_intent(
        name,
        target=target or _TARGET,
        resource=resource,
        signer=signer,
        publish=publish,
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _is_context(value: Any) -> bool:
    """An OpenAI Agents SDK run context, which the SDK passes to a tool that
    asks for it; it is not one of the model's arguments."""
    return any(cls.__name__ in ("RunContextWrapper", "ToolContext") for cls in type(value).__mro__)
