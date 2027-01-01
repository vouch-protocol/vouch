"""Vouch AutoGen integration - deterministic signing.

AutoGen has no global tool *decorator*, but it does register tools through a
module-level call, ``autogen.register_function(fn, caller=..., executor=...)``.
``autosign()`` patches that call so every registered tool is signed before the
executor runs it - near-zero setup::

    import vouch.integrations.autogen as va
    va.autosign()

    autogen.register_function(charge_invoice, caller=assistant, executor=user)
    # charge_invoice is now signed on every execution, transparently.

For tools you register some other way (e.g. the ``@user_proxy.register_for_
execution()`` decorator, or AutoGen 0.4's ``FunctionTool`` and
``AssistantAgent(tools=[...])``), wrap them with ``sign_tools([...])`` or
``@signed`` instead. Sync and ``async def`` tools are both signed.
"""

import functools
from typing import Any, Dict, List, Optional, Sequence

from vouch import Signer
from vouch._wrapped import Original, signed_copy
from vouch.autosign import (
    Injected,
    SigningRefusedError,
    current_credential,
    install_callable_arg_autosign,
    sign_intent,
    sign_function,
    signed,
    to_wrap,
)
from vouch.autosign import sign_tools as _protect_callables
from vouch._autogen_save import guard
from vouch.integrations._toolclass import carried, put_on_tool, watch, watch_too
from vouch.signer import ParentCredential


def _is_cancellation_token(_name: str, value: Any) -> bool:
    return any(
        cls.__name__ == "CancellationToken" and (cls.__module__ or "").startswith("autogen")
        for cls in type(value).__mro__
    )


#: What AutoGen passes to a tool's function itself.
_PASSED = Injected(("cancellation_token",), _is_cancellation_token)
#: What runs a tool.
_ENTRIES = ("run", "run_json")
#: AutoGen runs a plain function in a thread with no context: it gets the
#: context of the one call it runs for (see :func:`carried`).
_CARRIED = {"_func": carried("_func")}


def _is_function_tool(obj: Any) -> bool:
    """An AutoGen 0.4 ``FunctionTool`` (autogen_core.tools)."""
    return (
        not callable(obj)
        and hasattr(obj, "run_json")
        and callable(getattr(obj, "_func", None))
        and isinstance(getattr(obj, "name", None), str)
    )


def _sign(tool: Any, original: Optional[Original], options: bool, given: Dict[str, Any]) -> None:
    """Sign a ``FunctionTool`` where it is."""
    if to_wrap(tool._func, options) is not None:
        tool._func = sign_function(
            tool._func,
            given,
            options=options,
            default_action=tool.name,
            injected=_PASSED,
            original=original,
        )
        methods = watch(tool, _ENTRIES, "autogen_core")
        if methods:
            put_on_tool(tool, {**methods, **_CARRIED})


def _autogen_not_saved() -> None:
    """AutoGen's ``FunctionTool`` refuses to save a signed tool (see
    :mod:`vouch._autogen_save`)."""
    guard()


_autogen_not_saved()


def sign_tools(
    tools: Sequence[Any],
    *,
    signer: Optional[Signer] = None,
    parent_credential: Optional[ParentCredential] = None,
    **signed_kwargs: Any,
) -> List[Any]:
    """Sign-wrap AutoGen tools: plain functions, or AutoGen 0.4 ``FunctionTool``
    objects (a signed copy comes back, under the tool's name). Takes ``parent_credential``,
    ``target``, ``resource``, ``on_signed`` and ``valid_seconds`` like
    :func:`vouch.autosign.signed`."""
    _autogen_not_saved()  # autogen_core may be imported after this module
    action = signed_kwargs.pop("action", None)
    out: List[Any] = []
    for t in tools:
        if not _is_function_tool(t):
            if action:
                signed_kwargs["action"] = action
            out.append(
                _protect_callables(
                    [t], signer=signer, parent_credential=parent_credential, **signed_kwargs
                )[0]
            )
            signed_kwargs.pop("action", None)
            continue
        given = {
            **signed_kwargs,
            "action": action,
            "signer": signer,
            "parent_credential": parent_credential,
        }
        sign = functools.partial(_sign, given=given)
        made = signed_copy(t, lambda tool: [tool._func], given, sign)
        out.append(watch_too(made, _ENTRIES, "autogen_core", carry=_CARRIED))
    return out


def autosign(*, signer: Optional[Signer] = None) -> bool:
    """Near-zero setup: sign every tool registered via ``autogen.register_function``.

    The action signed is the ``name=`` the tool is registered under, else the
    function name. Returns ``True`` if it patched, ``False`` if already
    patched. Raises if AutoGen is not installed.
    """
    try:
        import autogen
    except ImportError as e:  # pragma: no cover - optional dep
        raise RuntimeError("autogen is not installed; cannot autosign") from e
    return install_callable_arg_autosign(
        autogen, "register_function", signer=signer, action_kwarg="name", arg_name="f"
    )


__all__ = [
    "sign_tools",
    "signed",
    "autosign",
    "sign_intent",
    "current_credential",
    "SigningRefusedError",
]
