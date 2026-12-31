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
signed for it (None when the call was refused). When an agent or a
LangGraph graph runs the tools, it calls them in contexts of its own, so pass
``on_signed=`` to receive each credential there::

    seen = []
    tools = sign_tools([search], on_signed=seen.append)

See :mod:`vouch.autosign` for the framework-agnostic core.
"""

import functools
import inspect
from contextvars import ContextVar
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    get_type_hints,
)

from vouch import Signer
from vouch._wrapped import SIGNED, Original, own_mark, settings_of, signed_copy
from vouch.autosign import (  # noqa: F401
    Injected,
    OnSigned,
    SigningRefusedError,
    _current_credential,
    current_credential,
    install_decorator_autosign,
    sign_intent,
    has_options,
    plain_on_signed,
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
    unsigned_class,
    watch,
    watch_too,
)
from vouch.signer import ParentCredential

#: Where LangChain keeps its own tool classes.
_TOOLS = "langchain_core.tools"
#: What runs a tool. ``stream`` is not among them: it answers piece by piece.
_ENTRIES = ("invoke", "ainvoke", "run", "arun", "batch", "abatch")
#: What LangChain itself passes to a tool that asks for it, by the name of the
#: class: the callbacks of the run, and LangGraph's runtime.
_PASSED_CLASSES = ("BaseCallbackManager", "BaseRunManager", "BaseCallbackHandler", "ToolRuntime")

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


def _is_run_object(value: Any) -> bool:
    if isinstance(value, list):  # callbacks: a list of handlers
        return bool(value) and all(map(_is_run_object, value))
    return any(
        cls.__name__ in _PASSED_CLASSES
        and (cls.__module__ or "").split(".")[0] in ("langchain", "langchain_core", "langgraph")
        for cls in type(value).__mro__
    )


def _config_parameter(fn: Callable[..., Any]) -> Optional[str]:
    """The one parameter LangChain fills with the run's config, as LangChain
    itself picks it: the first one annotated as exactly ``RunnableConfig``.
    The model is shown any other (``Optional[RunnableConfig]``, a second
    one), and what it gives there is an argument like the rest."""
    try:
        from langchain_core.tools.base import _get_runnable_config_param
    except ImportError:  # a release that keeps it elsewhere
        from langchain_core.runnables import RunnableConfig

        try:
            hints = get_type_hints(fn)
        except Exception:  # noqa: BLE001 - annotations that cannot be read name no config
            return None
        return next((name for name, hint in hints.items() if hint is RunnableConfig), None)
    return _get_runnable_config_param(fn) or None


def _passed_by_langchain(fn: Callable[..., Any]) -> Injected:
    """What LangChain passes to ``fn`` besides the model's arguments: the
    objects of the run, and its config. A parameter that only has the name of
    one (``runtime: str``) is the tool's own."""
    config = _config_parameter(fn)
    return Injected(
        ("run_manager", "callbacks", "config", "runtime"),
        lambda name, value: name == config or _is_run_object(value),
    )


def _is_mcp_adapter_tool(tool: Any) -> bool:
    co = getattr(tool, "coroutine", None)
    return (getattr(co, "__module__", "") or "").startswith("langchain_mcp_adapters") and (
        getattr(co, "__qualname__", "") or ""
    ).endswith("call_tool")


def _hand_back_to_caller(
    base: type, watched: Mapping[str, Callable[..., Any]]
) -> Tuple[OnSigned, Dict[str, Callable[..., Any]]]:
    """How a tool publishes its credential to the code that runs it.

    ``invoke``, ``ainvoke``, ``run`` and ``arun`` of the tool class ``base``,
    wrapped so that after each call :func:`current_credential` in the caller's
    context is the credential signed for that call, or None (``watched`` holds
    the ones to use in place of its own); and the function
    that records a credential signed for this tool.
    """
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
        def handing_back(self: Any, *args: Any, **kwargs: Any) -> Any:
            slot, token = enter()
            try:
                return method(self, *args, **kwargs)
            finally:
                leave(slot, token)

        return handing_back

    def asynchronous(method: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(method)
        async def handing_back(self: Any, *args: Any, **kwargs: Any) -> Any:
            slot, token = enter()
            try:
                return await method(self, *args, **kwargs)
            finally:
                leave(slot, token)

        return handing_back

    def of(name: str) -> Callable[..., Any]:
        return watched.get(name) or getattr(base, name)

    methods = {name: sync(of(name)) for name in ("invoke", "run")}
    methods.update({name: asynchronous(of(name)) for name in ("ainvoke", "arun")})
    return record, {**watched, **methods}


def _also_recording(record: OnSigned, on_signed: Optional[OnSigned]) -> OnSigned:
    plain_on_signed(on_signed)

    def both(credential: Dict[str, Any]) -> Any:
        result = None if on_signed is None else on_signed(credential)
        if not inspect.iscoroutine(result):  # else the call is refused, and never ran
            record(credential)  # only once on_signed took it: a call it refused never ran
        return result

    return both


def _signers(tool: Any, other_agent: bool) -> List[Any]:
    """The functions ``tool`` runs, which say how it is signed now. None for an
    MCP tool loaded with a ``SignEachCall`` of yours when the calls are now for
    an ``other_agent`` (or grant): your tool then stays as it is."""
    loaded = _is_mcp_adapter_tool(tool) and own_mark(tool.coroutine, SIGNED) is None
    if loaded and other_agent:
        from vouch.integrations.langchain.mcp import signs_already

        if signs_already(tool):
            return []
    return signed_functions(tool, _base_tool_class(), _TOOLS)


def _sign_tool(
    tool: Any,
    original: Optional[Original],
    options: bool,
    *,
    signer: Optional[Signer],
    parent_credential: Optional[ParentCredential],
    action: Optional[str],
    signed_kwargs: Dict[str, Any],
) -> None:
    """Sign every way a LangChain tool can run, where it is."""
    record, hand_back = _hand_back_to_caller(
        unsigned_class(tool), watch(tool, _ENTRIES, "langchain_core")
    )
    if _is_mcp_adapter_tool(tool):
        if to_wrap(tool.coroutine, options) is None:
            return
        from vouch.integrations.langchain.mcp import earlier_on_signed, sign_adapter_tool

        theirs = signed_kwargs.get("on_signed") or earlier_on_signed(tool)
        signed_kwargs = {**signed_kwargs, "on_signed": _also_recording(record, theirs)}
        sign_adapter_tool(
            tool,
            original=original,
            signer=signer,
            parent_credential=parent_credential,
            action=action,
            **signed_kwargs,
        )
        put_on_tool(tool, hand_back)
        return

    def wrap(
        fn: Callable[..., Any], skip: Tuple[str, ...] = (), inside: Tuple[Any, ...] = ()
    ) -> Callable[..., Any]:
        given = {
            **signed_kwargs,
            "action": action,
            "signer": signer,
            "parent_credential": parent_credential,
        }
        theirs = given.get("on_signed") or settings_of(fn).get("on_signed")
        given["on_signed"] = _also_recording(record, theirs)
        return sign_function(
            fn,
            given,
            options=options,
            default_action=getattr(tool, "name", None),
            also_skip=skip,
            injected=_passed_by_langchain(fn),
            original=original,
            schema=args_of(tool),
            inside=inside,
        )

    on_object, methods = sign_parts(tool, _base_tool_class(), _TOOLS, wrap, options)
    if on_object or methods:
        put_on_tool(tool, {**hand_back, **methods})


def sign_tools(
    tools: Sequence[Any],
    *,
    signer: Optional[Signer] = None,
    parent_credential: Optional[ParentCredential] = None,
    **signed_kwargs: Any,
) -> List[Any]:
    """Sign-wrap a list of LangChain tools (or plain functions).

    Plain callables are wrapped via the core signer. LangChain tool objects
    (``BaseTool`` / ``StructuredTool``) come back as signed copies, sync and async
    alike, under the tool's name: give each agent the list signed for it (see
    :func:`vouch.autosign.sign_tools`). Every argument the model gives is
    signed. The objects LangChain passes itself (the run's callbacks and
    config, LangGraph's runtime) are not. Tools
    loaded from an MCP server send the credential in the request's ``_meta``.

    Takes the keywords of :func:`vouch.autosign.signed`: ``parent_credential`` (a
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
            out.append(
                _protect_callables(
                    [t], signer=signer, parent_credential=parent_credential, **kwargs
                )[0]
            )
            continue
        if _is_mcp_adapter_tool(t):
            kwargs = dict(signed_kwargs)
            if use_published:
                kwargs["use_published_resource"] = True
        else:
            kwargs = _for_tool(signed_kwargs, getattr(t, "name", None))
        given = {
            "signer": signer,
            "parent_credential": parent_credential,
            "action": action,
        }
        other_agent = signer is not None or parent_credential is not None
        signers = functools.partial(_signers, other_agent=other_agent)
        sign = functools.partial(_sign_tool, signed_kwargs=kwargs, **given)
        made = signed_copy(t, signers, {**kwargs, **given}, sign)
        out.append(watch_too(made, _ENTRIES, "langchain_core"))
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
