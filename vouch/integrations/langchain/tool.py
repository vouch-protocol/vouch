"""
Vouch Protocol LangChain Integration - deterministic signing.

Every tool call is signed in Python before it runs. Three tiers of effort:

  * ``sign_tools([...])``  - wrap a list of tools (one line)
  * ``@signed``         - annotate a single tool (one decorator)
  * ``autosign()``      - sign every ``@tool`` framework-wide (near-zero)

Sync and async tools are both signed: a tool's ``func`` and ``coroutine`` (or
a ``BaseTool`` subclass's ``_run`` and ``_arun``) are wrapped, and the action
signed is the tool's own name. Tools loaded from an MCP server with
langchain-mcp-adapters send their credential in the MCP request's ``_meta``
(see :mod:`vouch.integrations.langchain.mcp`).

LangChain runs each tool in a copy of the caller's context. A tool signed
here hands its credential back to the code that called ``tool.invoke(...)``,
``tool.ainvoke(...)``, ``tool.run(...)`` or ``tool.arun(...)``, so
:func:`current_credential` read right after that call is the credential
signed for it (None when the call was not signed). When an agent or a
LangGraph graph runs the tools, it calls them in contexts of its own, so pass
``on_signed=`` to receive each credential there::

    seen = []
    tools = sign_tools([search], on_signed=seen.append)

See :mod:`vouch.autosign` for the framework-agnostic core.
"""

import functools
import inspect
from contextvars import ContextVar
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from vouch import Signer
from vouch.autosign import (  # noqa: F401
    OnSigned,
    SigningRefusedError,
    _current_credential,
    current_credential,
    install_decorator_autosign,
    sign_intent,
    has_options,
    signed,
    to_wrap,
)
from vouch.autosign import sign_tools as _protect_callables
from vouch.signer import ParentCredential

# Arguments LangChain itself passes to a tool's function, which are not part
# of the call the model asked for.
_PLUMBING = ("run_manager", "callbacks", "config", "runtime")

# One protected tool run, as seen from the code that called it: [the tool's
# key, the credential signed for the run]. LangChain runs the tool in a copy of
# the caller's context; the copy holds this same list, so the credential signed
# inside reaches the caller.
_caller_slot: ContextVar[Optional[List[Any]]] = ContextVar(
    "vouch_langchain_caller_slot", default=None
)


def _is_langchain_tool(obj: Any) -> bool:
    if inspect.isroutine(obj) or inspect.isclass(obj):
        return False
    for cls in type(obj).__mro__:
        if cls.__name__ == "BaseTool" and (cls.__module__ or "").startswith("langchain"):
            return True
    return False


def _base_tool_class() -> Any:
    from langchain_core.tools import BaseTool

    return BaseTool


def _set(obj: Any, attr: str, value: Any) -> None:
    try:
        object.__setattr__(obj, attr, value)  # pydantic models block plain setattr
    except Exception:
        setattr(obj, attr, value)


def _is_mcp_adapter_tool(tool: Any) -> bool:
    co = getattr(tool, "coroutine", None)
    return (getattr(co, "__module__", "") or "").startswith("langchain_mcp_adapters") and (
        getattr(co, "__qualname__", "") or ""
    ).endswith("call_tool")


def _hand_back_to_caller(tool: Any) -> OnSigned:
    """Make the tool publish its credential to the code that runs it.

    ``tool.invoke``, ``tool.ainvoke``, ``tool.run`` and ``tool.arun`` are
    wrapped, once, so that after each call :func:`current_credential` in the
    caller's context is the credential signed for that call, or None. Returns
    the function that records a credential signed for this tool.
    """
    record = getattr(tool, "__vouch_hand_back__", None)
    if record is not None:
        return record
    key = object()

    def record(credential: Dict[str, Any]) -> None:
        slot = _caller_slot.get()
        if slot is not None and slot[0] is key and slot[1] is None:
            slot[1] = credential

    def enter() -> Any:
        slot: List[Any] = [key, None]
        return slot, _caller_slot.set(slot)

    def leave(slot: List[Any], token: Any) -> None:
        _caller_slot.reset(token)
        # ainvoke of a sync tool runs invoke in a worker thread, in a copy of
        # this context: pass what it signed on to the call that is waiting.
        outer = _caller_slot.get()
        if outer is not None and outer[0] is key and outer[1] is None:
            outer[1] = slot[1]
        _current_credential.set(slot[1])

    def sync(method: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(method)
        def handing_back(*args: Any, **kwargs: Any) -> Any:
            slot, token = enter()
            try:
                return method(*args, **kwargs)
            finally:
                leave(slot, token)

        return handing_back

    def asynchronous(method: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(method)
        async def handing_back(*args: Any, **kwargs: Any) -> Any:
            slot, token = enter()
            try:
                return await method(*args, **kwargs)
            finally:
                leave(slot, token)

        return handing_back

    for name in ("invoke", "run"):
        _set(tool, name, sync(getattr(tool, name)))
    for name in ("ainvoke", "arun"):
        _set(tool, name, asynchronous(getattr(tool, name)))
    _set(tool, "__vouch_hand_back__", record)
    return record


def _also_recording(record: OnSigned, on_signed: Optional[OnSigned]) -> OnSigned:
    def both(credential: Dict[str, Any]) -> None:
        record(credential)
        if on_signed is not None:
            on_signed(credential)

    return both


def _sign_tool(
    tool: Any,
    *,
    signer: Optional[Signer],
    parent: Optional[ParentCredential],
    action: Optional[str],
    signed_kwargs: Dict[str, Any],
) -> None:
    """Sign every way a LangChain tool can run, in place."""
    options = has_options(signer, parent, action, **signed_kwargs)
    record = _hand_back_to_caller(tool)
    signed_kwargs = dict(signed_kwargs)
    signed_kwargs["on_signed"] = _also_recording(record, signed_kwargs.get("on_signed"))
    if _is_mcp_adapter_tool(tool):
        if to_wrap(tool.coroutine, options) is None:
            return
        from vouch.integrations.langchain.mcp import sign_adapter_tool

        sign_adapter_tool(tool, signer=signer, parent=parent, action=action, **signed_kwargs)
        return

    name = action or getattr(tool, "name", None)

    def wrap(fn: Callable[..., Any]) -> Callable[..., Any]:
        return signed(
            fn,
            action=name,
            signer=signer,
            parent=parent,
            skip_arguments=_PLUMBING,
            **signed_kwargs,
        )

    fields = getattr(type(tool), "model_fields", None) or {}
    if "func" in fields or "coroutine" in fields:
        # StructuredTool and Tool: the functions the tool was made from.
        for attr in ("func", "coroutine"):
            fn = getattr(tool, attr, None)
            target = to_wrap(fn, options) if callable(fn) else None
            if target is not None:
                _set(tool, attr, wrap(target))
        return

    # A BaseTool subclass: its own _run, and _arun when it has one. The
    # default _arun runs _run, which is then signed once.
    base = _base_tool_class()
    cls = type(tool)
    for attr in ("_run", "_arun"):
        if getattr(cls, attr, None) is getattr(base, attr, None):
            continue
        fn = getattr(tool, attr, None)
        target = to_wrap(fn, options) if callable(fn) else None
        if target is not None:
            _set(tool, attr, wrap(target))


def sign_tools(
    tools: Sequence[Any],
    *,
    signer: Optional[Signer] = None,
    parent: Optional[ParentCredential] = None,
    **signed_kwargs: Any,
) -> List[Any]:
    """Sign-wrap a list of LangChain tools (or plain functions).

    Plain callables are wrapped via the core signer. LangChain tool objects
    (``BaseTool`` / ``StructuredTool``) are signed in place, sync and async
    alike, under the tool's name, and the same object is returned. Tools
    loaded from an MCP server send the credential in the request's ``_meta``.

    Takes the keywords of :func:`vouch.autosign.signed`: ``parent`` (a
    delegation grant; a call outside it raises ``SigningRefusedError``),
    ``target``, ``resource``, ``on_signed`` and ``valid_seconds``. An MCP tool
    is signed for ``target=``, else for the server name it was loaded under;
    one loaded without a server name needs ``target=``.

    ``resource=`` may also be a ``{tool_name: template_or_function}`` map; a
    tool with no entry gets its default resource. For MCP tools,
    ``use_published_resource=True`` signs the resource template the server
    publishes for the tool (see
    :class:`~vouch.integrations.langchain.mcp.SignEachCall`).

    A call that cannot be signed is never run. A plain tool raises
    ``SigningRefusedError``. An MCP tool works as ``SignEachCall`` does: a
    call outside the grant, or one whose resource cannot be filled from its
    arguments, is not sent and the model gets the reason as the tool's error
    text; a call with no identity to sign it, or for another server, raises
    ``SigningRefusedError``.

    After ``tool.invoke(...)`` or ``await tool.ainvoke(...)``,
    :func:`current_credential` is the credential signed for that call. Inside
    an agent or a graph, read the credentials with ``on_signed``.

    Example::

        from langchain.agents import create_agent
        from vouch.integrations.langchain import sign_tools

        agent = create_agent(model, tools=sign_tools([search, send_email]))
    """
    action = signed_kwargs.pop("action", None)
    use_published = bool(signed_kwargs.pop("use_published_resource", False))
    out: List[Any] = []
    for t in tools:
        if not _is_langchain_tool(t):
            kwargs = _for_tool(signed_kwargs, getattr(t, "__name__", None))
            if action:
                kwargs["action"] = action
            out.append(_protect_callables([t], signer=signer, parent=parent, **kwargs)[0])
            continue
        if _is_mcp_adapter_tool(t):
            kwargs = dict(signed_kwargs)
            if use_published:
                kwargs["use_published_resource"] = True
        else:
            kwargs = _for_tool(signed_kwargs, getattr(t, "name", None))
        _sign_tool(t, signer=signer, parent=parent, action=action, signed_kwargs=kwargs)
        out.append(t)
    return out


def _for_tool(signed_kwargs: Dict[str, Any], name: Optional[str]) -> Dict[str, Any]:
    """The keywords for one tool, with a ``{tool_name: ...}`` resource map resolved."""
    kwargs = dict(signed_kwargs)
    resource = kwargs.get("resource")
    if isinstance(resource, Mapping):
        picked = resource.get(name) if name else None
        if picked is None:
            kwargs.pop("resource")
        else:
            kwargs["resource"] = picked
    return kwargs


def autosign(*, signer: Optional[Signer] = None) -> bool:
    """Near-zero setup: sign **every** LangChain tool defined after this call.

    Patches the ``@tool`` decorator (``langchain_core.tools.tool`` and the
    places LangChain re-exports it, such as ``langchain.tools.tool``) so any
    tool it makes - bare or with arguments, sync or async - is signed under the
    tool's name::

        import vouch.integrations.langchain as vl
        vl.autosign()

        from langchain_core.tools import tool

        @tool                            # signed transparently
        def search(query: str) -> str: ...

    A module that did ``from langchain_core.tools import tool`` before this
    call keeps the original decorator; autosign() names it in a warning. Call
    autosign() first, or wrap those tools with :func:`sign_tools`.
    """
    try:
        import langchain_core.tools as module  # type: ignore
    except ImportError:
        try:
            import langchain.tools as module  # type: ignore
        except ImportError as e:  # pragma: no cover - optional dep
            raise RuntimeError("langchain is not installed; cannot autosign") from e
    try:
        import langchain.tools  # noqa: F401  (so its re-export is switched too)
    except ImportError:
        pass
    return install_decorator_autosign(
        module,
        "tool",
        signer=signer,
        wrap_tool=lambda t: sign_tools([t], signer=signer)[0],
        is_tool=_is_langchain_tool,
        family=("langchain_core", "langchain", "langgraph"),
    )
