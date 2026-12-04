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
signs the model's JSON arguments before the SDK runs the tool.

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
    OnSigned,
    SigningRefusedError,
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
]

_TARGET = "openai:tool"


def signed_tool(
    fn: Optional[Callable[..., Any]] = None,
    *,
    signer: Optional[Signer] = None,
    action: Optional[str] = None,
    resource: Optional[str] = None,
    on_signed: Optional[OnSigned] = None,
    parent: Optional[ParentCredential] = None,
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

    Example::

        from vouch.integrations.openai import signed_tool

        @signed_tool
        def get_weather(city: str) -> str: ...

        @signed_tool(action="charge_card")
        async def bill(amount: int) -> str: ...
    """

    def decorate(func: Callable[..., Any]) -> Callable[..., Any]:
        tool_action = action or getattr(func, "__name__", "tool")
        res = resource or f"{_TARGET}:{tool_action}"

        def sign_call(args: tuple, kwargs: Dict[str, Any]) -> None:
            arguments = {
                k: v for k, v in call_arguments(func, args, kwargs).items() if not _is_context(v)
            }
            _sign(tool_action, res, signer, parent, on_signed, _json_safe(arguments))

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
    resource: str,
    signer: Optional[Signer],
    parent: Optional[ParentCredential],
    on_signed: Optional[OnSigned],
    arguments: Any,
) -> None:
    """Sign one tool call; under a grant, refuse a call that cannot be signed."""
    try:
        credential = sign_intent(
            action,
            target=_TARGET,
            resource=resource,
            signer=signer,
            parent=parent,
            extra={"arguments": arguments},
        )
    except ValueError as e:
        if parent is None:
            raise
        raise SigningRefusedError(
            f"{action} was not run: it cannot be signed under the grant ({e})"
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
    resource: Optional[str] = None,
    on_signed: Optional[OnSigned] = None,
    parent: Optional[ParentCredential] = None,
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
    res = resource or f"{_TARGET}:{name}"

    async def on_invoke_tool(ctx: Any, input_json: str) -> Any:
        _sign(name, res, signer, parent, on_signed, _parse_args(input_json))
        return await invoke(ctx, input_json)

    mark_signed(on_invoke_tool, invoke)
    tool.on_invoke_tool = on_invoke_tool
    return tool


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
