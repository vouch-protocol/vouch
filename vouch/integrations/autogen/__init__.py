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

from typing import Any, List, Optional, Sequence

from vouch import Signer
from vouch.autosign import (
    SigningRefusedError,
    current_credential,
    install_callable_arg_autosign,
    sign_intent,
    has_options,
    sign_function,
    signed,
    to_wrap,
)
from vouch.autosign import sign_tools as _protect_callables
from vouch.signer import ParentCredential

# Arguments AutoGen passes to a tool's function itself.
_PLUMBING = ("cancellation_token",)


def _is_function_tool(obj: Any) -> bool:
    """An AutoGen 0.4 ``FunctionTool`` (autogen_core.tools)."""
    return (
        not callable(obj)
        and hasattr(obj, "run_json")
        and callable(getattr(obj, "_func", None))
        and isinstance(getattr(obj, "name", None), str)
    )


def sign_tools(
    tools: Sequence[Any],
    *,
    signer: Optional[Signer] = None,
    parent_credential: Optional[ParentCredential] = None,
    **signed_kwargs: Any,
) -> List[Any]:
    """Sign-wrap AutoGen tools: plain functions, or AutoGen 0.4 ``FunctionTool``
    objects (signed in place under the tool's name). Takes ``parent_credential``,
    ``target``, ``resource``, ``on_signed`` and ``valid_seconds`` like
    :func:`vouch.autosign.signed`."""
    action = signed_kwargs.pop("action", None)
    options = has_options(signer, parent_credential, action, **signed_kwargs)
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
        if to_wrap(t._func, options) is not None:
            t._func = sign_function(
                t._func,
                {
                    **signed_kwargs,
                    "action": action,
                    "signer": signer,
                    "parent_credential": parent_credential,
                },
                options=options,
                default_action=t.name,
                also_skip=_PLUMBING,
            )
        out.append(t)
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
