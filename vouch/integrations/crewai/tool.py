"""
Vouch Protocol CrewAI Integration - deterministic signing.

Every tool call is signed in Python before it runs. There is nothing for the
model to remember and no prompt to write. Three tiers of effort:

  * ``sign_tools([...])``  - wrap a list of tools (one line)
  * ``@signed``         - annotate a single tool (one decorator)
  * ``autosign()``      - sign every ``@tool`` framework-wide (near-zero)

Sync and async tools are both signed, under the tool's own name.

See :mod:`vouch.autosign` for the framework-agnostic core.
"""

import functools
import inspect
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from vouch import Signer
from vouch._wrapped import Original, signed_copy

# Framework-agnostic primitives, re-exported for convenience.
from vouch.autosign import (  # noqa: F401
    SigningRefusedError,
    current_credential,
    install_decorator_autosign,
    sign_intent,
    sign_function,
    signed,
    to_wrap,
)
from vouch.autosign import sign_tools as _protect_callables
from vouch.integrations._toolclass import (
    args_of,
    put_on_tool,
    sign_parts,
    signed_functions,
    watch,
    watch_too,
)
from vouch.signer import ParentCredential

#: What runs a tool.
_ENTRIES = ("run", "arun", "invoke", "ainvoke")


def _is_crewai_tool(obj: Any) -> bool:
    """A CrewAI tool object: a ``BaseTool``, or anything holding the tool's
    function as ``func`` under a ``name`` (``CrewStructuredTool`` and the like)."""
    if inspect.isroutine(obj) or inspect.isclass(obj):
        return False
    for cls in type(obj).__mro__:
        if cls.__name__ == "BaseTool" and (cls.__module__ or "").startswith("crewai"):
            return True
    return callable(getattr(obj, "func", None)) and isinstance(getattr(obj, "name", None), str)


def _base_tool_class() -> Any:
    try:
        from crewai.tools import BaseTool
    except ImportError:  # a tool that holds its function needs no class of CrewAI's
        return object
    return BaseTool


def _functions(tool: Any) -> List[Any]:
    return signed_functions(tool, _base_tool_class(), "crewai")


def _sign_tool(
    tool: Any, original: Optional[Original], options: bool, given: Dict[str, Any]
) -> None:
    """Sign every way a CrewAI tool can run, where it is."""

    def wrap(
        fn: Callable[..., Any], skip: Tuple[str, ...] = (), inside: Tuple[Any, ...] = ()
    ) -> Callable[..., Any]:
        return sign_function(
            fn,
            given,
            options=options,
            default_action=getattr(tool, "name", None),
            also_skip=skip,
            original=original,
            schema=args_of(tool),
            inside=inside,
        )

    on_object, methods = sign_parts(tool, _base_tool_class(), "crewai", wrap, options)
    if on_object or methods:
        methods.update(watch(tool, _ENTRIES, "crewai"))
    if methods:
        put_on_tool(tool, methods)


def sign_tools(
    tools: Sequence[Any],
    *,
    signer: Optional[Signer] = None,
    parent_credential: Optional[ParentCredential] = None,
    **signed_kwargs: Any,
) -> List[Any]:
    """Sign-wrap a list of CrewAI tools (or plain functions).

    Plain callables are wrapped and returned. CrewAI tool objects come back as
    signed copies: one made by the ``@tool`` decorator has its function
    wrapped, and a ``BaseTool`` subclass has its ``_run`` (and its own ``_arun``) wrapped. Every call the
    agent makes is then signed under the tool's name, sync or async, and the
    ``tools=[...]`` list keeps its shape. Takes ``parent_credential``, ``target``,
    ``resource``, ``on_signed`` and ``valid_seconds`` like
    :func:`vouch.autosign.signed`.

    Example::

        from vouch.integrations.crewai import sign_tools

        agent = Agent(role=..., goal=..., tools=sign_tools([charge_invoice]))
    """
    action = signed_kwargs.pop("action", None)
    out: List[Any] = []
    for t in tools:
        if not _is_crewai_tool(t):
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

        made = signed_copy(t, _functions, given, functools.partial(_sign_tool, given=given))
        out.append(watch_too(made, _ENTRIES, "crewai"))
    return out


def autosign(*, signer: Optional[Signer] = None) -> bool:
    """Near-zero setup: sign **every** CrewAI tool defined after this call.

    Patches the ``@tool`` decorator (``crewai.tools.tool`` and the places
    CrewAI re-exports it) so any tool it makes is signed under the tool's
    name, sync or async::

        import vouch.integrations.crewai as vc
        vc.autosign()

        from crewai.tools import tool

        @tool("Charge Invoice")          # signed transparently
        def charge_invoice(...): ...

    A module that imported ``tool`` before this call keeps the original
    decorator; autosign() names it in a warning.
    """
    try:
        import crewai.tools as crewai_tools
    except ImportError as e:  # pragma: no cover - optional dep
        raise RuntimeError("crewai is not installed; cannot autosign") from e
    return install_decorator_autosign(
        crewai_tools,
        "tool",
        signer=signer,
        wrap_tool=lambda t: sign_tools([t], signer=signer)[0],
        is_tool=_is_crewai_tool,
        family=("crewai",),
    )
