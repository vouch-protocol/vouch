"""MCP adapter: every tool checks a credential before it runs.

``FastMCP`` is a drop-in replacement for the MCP SDK's ``FastMCP`` (``MCPServer``
on mcp 2.x) in which **every registered tool is guarded by default**, however
it is registered (``@mcp.tool()``, ``mcp.add_tool(fn)``, ``FastMCP(tools=[...])``)::

    from vouch.guard.mcp import FastMCP       # was: from mcp.server.fastmcp import FastMCP

    mcp = FastMCP("crm-tools")                 # reads vouch-policy.json

    @mcp.tool()
    def run_query(table: str, where: str) -> list[dict]:   # guarded
        ...

    @mcp.tool(unprotected=True)                            # explicit opt-out
    def health() -> str:
        ...

The credential travels in the request's ``_meta`` under
``com.vouch-protocol/credential``, out of the model's sight; a client that
cannot set ``_meta`` passes it as the optional ``credential`` argument. A
SessionVoucher travels in ``_meta`` under ``com.vouch-protocol/session-voucher``.

A call binds to the tool name and, by default, the JCS of every argument the
tool receives (defaults included). ``resource=`` on a tool loosens that to a
path-like string a grant can narrow and a rule can glob.

``guard_server(server, guard=...)`` guards a server that is already built: an
SDK low-level ``Server`` or the SDK's own ``FastMCP``, by gating the registered
``tools/call`` handler (the arguments are bound exactly as the client sent
them). The handler table is held so that a handler written into it later, a
whole replacement table, or a handler that only claims to be the gate's
cannot get past the check.

Resources and prompts are not checked. Keep anything that acts in a tool.
"""

from __future__ import annotations

import contextvars
import functools
import importlib
import inspect
import json
import logging
import typing
import weakref
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from vouch.exceptions import PolicyError
from vouch.policy import Policy, load_policy

from vouch.guard._engine import REASON_NOT_PROTECTED, Call, Decision, Guard
from vouch.guard._resource import (
    CREDENTIAL_ARG,
    CREDENTIAL_META_KEY,
    SESSION_VOUCHER_META_KEY,
    args_digest,
    call_resource,
)

logger = logging.getLogger("vouch.guard")

try:
    from mcp.server import MCPServer as _BaseServer  # mcp >= 2.0
except ImportError:
    try:
        from mcp.server.fastmcp import FastMCP as _BaseServer  # type: ignore[no-redef]  # mcp 1.x
    except ImportError as exc:  # pragma: no cover
        raise ImportError(
            'vouch.guard.mcp needs the MCP SDK: pip install "vouch-protocol[mcp]"'
            f" (import error: {exc})"
        ) from exc

__all__ = ["FastMCP", "MCPServer", "guard_server", "request_meta_credential"]


# -- the request's _meta ---------------------------------------------------------


def _meta_value(meta: Any, key: str = CREDENTIAL_META_KEY) -> Any:
    """The ``key`` entry of a request ``_meta`` (a dict or an SDK model)."""
    if meta is None:
        return None
    if isinstance(meta, dict):
        return meta.get(key)
    extra = getattr(meta, "model_extra", None)
    if isinstance(extra, dict) and key in extra:
        return extra[key]
    return None


#: The SDK ``Context`` of the tool call this server is dispatching. mcp 2.x
#: has no request context variable: the request reaches a tool only as the
#: ``context`` argument of ``call_tool``, so the guard keeps it here for the
#: length of the call. ``_OUTSIDE`` means no guarded dispatch is running.
_OUTSIDE: Any = object()
_DISPATCH_CONTEXT: "contextvars.ContextVar[Any]" = contextvars.ContextVar(
    "vouch_mcp_dispatch_context", default=_OUTSIDE
)


def _base_call_tool_takes_context() -> bool:
    try:
        parameters = inspect.signature(_BaseServer.call_tool).parameters
    except (AttributeError, TypeError, ValueError):  # pragma: no cover
        return False
    return "context" in parameters


#: True on mcp 2.x, where ``call_tool(name, arguments, context)`` carries the request.
_CONTEXT_IN_CALL_TOOL = _base_call_tool_takes_context()


def _dispatch_context(args: Sequence[Any], kwargs: Dict[str, Any]) -> Any:
    """The ``context`` a 2.x-style ``call_tool(name, arguments, context)`` got."""
    if "context" in kwargs:
        return kwargs["context"]
    return args[0] if args else None


def _sdk_request_ctx() -> Any:
    """The mcp 1.x request context variable, or None on a layout without it."""
    try:
        module = importlib.import_module("mcp.server.lowlevel.server")
    except ImportError:
        return None
    var = getattr(module, "request_ctx", None)
    return var if isinstance(var, contextvars.ContextVar) else None


def _meta_of(context: Any) -> Any:
    """``context.meta`` of a request context, or of an SDK ``Context``'s
    ``request_context``; None when it has no request behind it."""
    if context is None:
        return None
    try:
        meta = getattr(context, "meta", None)
        if meta is None:
            meta = getattr(getattr(context, "request_context", None), "meta", None)
    except Exception:  # noqa: BLE001 - a Context outside a request has no meta
        return None
    return meta


def _current_request_meta() -> Any:
    """The current request's ``_meta``, found by feature detection.

    mcp 2.x passes the request to ``call_tool`` and the guard holds it for the
    call; mcp 1.x keeps it in ``mcp.server.lowlevel.server.request_ctx``.

    Raises:
      PolicyError: the installed mcp exposes neither, so a credential in
        ``_meta`` could never be read. The call is refused rather than run
        without its credential.
    """
    held = _DISPATCH_CONTEXT.get()
    if held is not _OUTSIDE:
        return _meta_of(held)
    request_ctx = _sdk_request_ctx()
    if request_ctx is None:
        raise PolicyError(
            "Vouch Protocol cannot read the MCP request _meta: this mcp release has no "
            "mcp.server.lowlevel.server.request_ctx (mcp 1.x) and the call did not come "
            "through a guarded call_tool(name, arguments, context) (mcp 2.x). Serve tools "
            'through vouch.guard.mcp.FastMCP, or install a supported mcp: pip install "vouch-protocol[mcp]"'
        )
    try:
        context = request_ctx.get()
    except LookupError:
        return None
    return getattr(context, "meta", None)


def _request_meta(context: Any = None) -> Any:
    meta = None
    if context is not None:
        try:
            meta = getattr(getattr(context, "request_context", None), "meta", None)
        except Exception:  # noqa: BLE001 - outside a request there is no meta
            meta = None
    return meta if meta is not None else _current_request_meta()


def request_meta_credential(context: Any = None) -> Any:
    """The credential the current MCP request carries in ``_meta``, or None.

    Args:
      context: an SDK ``Context`` the tool was given, if any. Without one the
        SDK's request context variable is read.
    """
    return _meta_value(_request_meta(context))


def _pick_credential(meta: Any, argument: Any) -> Any:
    """``_meta`` first. Only an absent entry, null or "" falls through to the
    argument; any other value is the credential, even a falsy one."""
    if meta is None or (isinstance(meta, str) and meta == ""):
        return argument if argument else None
    return meta


def _tool_error(decision: Decision, name: str) -> Exception:
    """An MCP ToolError carrying the refusal as JSON, which the SDK hands to
    the client with ``isError`` set (any other exception would lose the
    reason on mcp 2.x)."""
    payload = decision.refusal_text(name)
    try:
        from mcp.server.mcpserver.exceptions import ToolError  # mcp >= 2.0
    except ImportError:
        try:
            from mcp.server.fastmcp.exceptions import ToolError  # type: ignore[no-redef]
        except ImportError:  # pragma: no cover
            return PermissionError(payload)
    return ToolError(payload)


def _not_protected(name: str) -> Decision:
    logger.warning("DENY   -  %s  -  %s", name, REASON_NOT_PROTECTED)
    return Decision(False, REASON_NOT_PROTECTED)


# -- the high-level server -------------------------------------------------------


def _build_guard(guard: Optional[Guard], policy: Optional[Policy]) -> Guard:
    if guard is not None and policy is not None:
        raise PolicyError("pass guard= or policy=, not both")
    if guard is not None:
        if not isinstance(guard, Guard):
            raise PolicyError("guard= takes a vouch.guard.Guard")
        return guard
    from vouch.policy import resolve_policy

    return Guard(resolve_policy(policy))


class FastMCP(_BaseServer):  # type: ignore[misc, valid-type]
    """An MCP server whose tools are guarded by default.

    Takes everything the SDK's server takes, plus ``policy=`` (a
    :class:`vouch.policy.Policy`) or ``guard=`` (a :class:`Guard`). With
    neither, the policy file is loaded (``VOUCH_POLICY`` or
    ``./vouch-policy.json``). ``tool()`` and ``add_tool()`` also take
    ``unprotected=True`` and ``resource=``.

    The server refuses to start while a tool reached the SDK without this
    server's guard, and refuses a call to such a tool.
    """

    def __init__(
        self,
        *args: Any,
        policy: Optional[Policy] = None,
        guard: Optional[Guard] = None,
        **kwargs: Any,
    ) -> None:
        prebuilt = kwargs.pop("tools", None)
        super().__init__(*args, **kwargs)
        self._vouch_guard = _build_guard(guard, policy)
        self._vouch_made: "weakref.WeakSet[Any]" = weakref.WeakSet()
        self._vouch_target = self._vouch_guard.policy.target or self.name
        logger.info("Vouch Protocol: guarding '%s' (%s)", self.name, self._vouch_guard.describe())
        # Only the SDK's own tools/call handler may serve this server: it
        # routes every call through call_tool() below, and so through the
        # tool wrappers. Any other handler written into the table later is
        # refused, however it is written.
        lowlevel = _lowlevel_server_of(self)
        if lowlevel is not None:
            original = _handlers(lowlevel).get(_call_tool_request_type())
            _hold_table(lowlevel, _only(original))
        for tool in prebuilt or ():
            self._vouch_register_prebuilt(tool)

    @property
    def vouch_guard(self) -> Guard:
        """The guard deciding this server's calls."""
        return self._vouch_guard

    # -- registration --

    def tool(  # type: ignore[override]
        self,
        *args: Any,
        unprotected: bool = False,
        resource: Optional[Callable[[Dict[str, Any]], str]] = None,
        **kwargs: Any,
    ) -> Callable[[Any], Any]:
        """Register a tool, guarded unless ``unprotected=True`` (logged at
        WARNING on registration and on every call). ``resource`` maps the
        arguments to the resource string."""
        if unprotected and resource is not None:
            raise ValueError("resource= has no meaning on an unprotected tool")
        base_decorator = super().tool(*args, **kwargs)

        def decorator(fn: Any) -> Any:
            tool_name = kwargs.get("name") or (args[0] if args else None) or fn.__name__
            return base_decorator(self._vouch_decide(fn, tool_name, unprotected, resource))

        return decorator

    def add_tool(  # type: ignore[override]
        self,
        fn: Any,
        *args: Any,
        unprotected: bool = False,
        resource: Optional[Callable[[Dict[str, Any]], str]] = None,
        **kwargs: Any,
    ) -> Any:
        """Register a tool function, guarded unless ``unprotected=True``. A
        function another server's guard wrapped is wrapped again from the
        original, with this server's guard."""
        if self._vouch_owns(fn):
            if unprotected or resource is not None:
                raise ValueError("this function is already registered through Vouch Protocol")
            return super().add_tool(fn, *args, **kwargs)
        fn = _unwrap(fn)
        if unprotected and resource is not None:
            raise ValueError("resource= has no meaning on an unprotected tool")
        tool_name = (
            kwargs.get("name") or (args[0] if args else None) or getattr(fn, "__name__", None)
        )
        if not tool_name:
            raise ValueError("a tool needs a name")
        return super().add_tool(
            self._vouch_decide(fn, tool_name, unprotected, resource), *args, **kwargs
        )

    def _vouch_decide(
        self,
        fn: Any,
        tool_name: str,
        unprotected: bool,
        resource: Optional[Callable[[Dict[str, Any]], str]],
    ) -> Any:
        fn = _unwrap(fn)
        if unprotected:
            logger.warning(
                "Vouch Protocol: tool '%s' is registered UNPROTECTED; calls to it are not checked",
                tool_name,
            )
            wrapper = _warn_on_call(fn, tool_name)
        else:
            wrapper = _wrap(self._vouch_guard, fn, tool_name, self._vouch_target, resource)
        self._vouch_made.add(wrapper)
        return wrapper

    def _vouch_owns(self, fn: Any) -> bool:
        """True when ``fn`` is a wrapper this server made (by identity)."""
        try:
            return fn in self._vouch_made
        except TypeError:
            return False

    def _vouch_register_prebuilt(self, tool: Any) -> None:
        fn = getattr(tool, "fn", None)
        if not callable(fn):
            raise TypeError("FastMCP(tools=[...]) takes the SDK's Tool objects")
        accepted = set(inspect.signature(super().add_tool).parameters)
        options: Dict[str, Any] = {}
        for key in ("name", "title", "description", "annotations", "icons", "meta"):
            value = getattr(tool, key, None)
            if key in accepted and value is not None:
                options[key] = value
        if "structured_output" in accepted:
            options["structured_output"] = getattr(tool, "output_schema", None) is not None
        self.add_tool(fn, **options)

    # -- dispatch --

    def _vouch_tools(self) -> List[Any]:
        manager = getattr(self, "_tool_manager", None)
        lister = getattr(manager, "list_tools", None)
        return list(lister()) if callable(lister) else []

    def vouch_unprotected_tools(self) -> List[str]:
        """Names of registered tools that reached the SDK without this
        server's guard (and without ``unprotected=True`` on this server)."""
        return sorted(
            getattr(tool, "name", "?")
            for tool in self._vouch_tools()
            if not self._vouch_owns(getattr(tool, "fn", None))
        )

    def _vouch_check_ready(self) -> None:
        missing = self.vouch_unprotected_tools()
        if missing:
            raise PolicyError(
                f"refusing to start: tool(s) {', '.join(missing)} were registered without "
                "the guard. Register tools through this server's tool() or add_tool(), or "
                "mark them unprotected=True."
            )
        counts = []
        resources = getattr(self, "_resource_manager", None)
        prompts = getattr(self, "_prompt_manager", None)
        for label, owner, method in (
            ("resource", resources, "list_resources"),
            ("resource template", resources, "list_templates"),
            ("prompt", prompts, "list_prompts"),
        ):
            lister = getattr(owner, method, None)
            count = len(list(lister())) if callable(lister) else 0
            if count:
                counts.append(f"{count} {label}(s)")
        if counts:
            logger.warning(
                "Vouch Protocol: %s on '%s' are served without credential checks; only tools are guarded",
                ", ".join(counts),
                self.name,
            )

    async def call_tool(self, name: str, arguments: Dict[str, Any], *args: Any, **kwargs: Any):  # type: ignore[override]
        """The SDK's dispatch, refusing any tool that bypassed the guard."""
        for tool in self._vouch_tools():
            if getattr(tool, "name", None) == name and not self._vouch_owns(
                getattr(tool, "fn", None)
            ):
                raise _tool_error(_not_protected(name), name)
        if not _CONTEXT_IN_CALL_TOOL:
            return await super().call_tool(name, arguments, *args, **kwargs)
        token = _DISPATCH_CONTEXT.set(_dispatch_context(args, kwargs))
        try:
            return await super().call_tool(name, arguments, *args, **kwargs)
        finally:
            _DISPATCH_CONTEXT.reset(token)


def _checked_entry_point(name: str) -> Callable[..., Any]:
    base = getattr(_BaseServer, name)
    if inspect.iscoroutinefunction(base):

        @functools.wraps(base)
        async def entry(self: Any, *args: Any, **kwargs: Any) -> Any:
            self._vouch_check_ready()
            return await base(self, *args, **kwargs)

    else:

        @functools.wraps(base)
        def entry(self: Any, *args: Any, **kwargs: Any) -> Any:
            self._vouch_check_ready()
            return base(self, *args, **kwargs)

    return entry


for _entry_name in (
    "run",
    "run_stdio_async",
    "run_sse_async",
    "run_streamable_http_async",
    "sse_app",
    "streamable_http_app",
):
    if callable(getattr(_BaseServer, _entry_name, None)):
        setattr(FastMCP, _entry_name, _checked_entry_point(_entry_name))

#: The name the 2026-07-28 SDK uses for the same class.
MCPServer = FastMCP


# -- wrapping one tool -------------------------------------------------------------


def _unwrap(fn: Any) -> Any:
    seen = 0
    while hasattr(fn, "__vouch_original__") and seen < 64:
        fn = fn.__vouch_original__
        seen += 1
    return fn


def _warn_on_call(fn: Any, tool_name: str) -> Any:
    if _is_async(fn):

        @functools.wraps(fn)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            logger.warning("Vouch Protocol: UNPROTECTED call to '%s'", tool_name)
            return await fn(*args, **kwargs)

    else:

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            logger.warning("Vouch Protocol: UNPROTECTED call to '%s'", tool_name)
            return fn(*args, **kwargs)

    wrapper.__vouch_original__ = fn  # type: ignore[attr-defined]
    return wrapper


def _wrap(
    guard: Guard,
    fn: Any,
    tool_name: str,
    target: str,
    resource_fn: Optional[Callable[[Dict[str, Any]], str]],
) -> Any:
    """A function that guards ``fn``: ``fn``'s signature plus an optional
    ``credential`` parameter, which never reaches ``fn``. The signed resource
    covers every argument ``fn`` receives once the SDK has filled in
    defaults, except the credential and an SDK ``Context`` parameter."""
    context_name = _context_parameter(fn)

    def prepare(args: Sequence[Any], kwargs: Dict[str, Any]) -> Tuple[Dict[str, Any], Any, Call]:
        bound = _bind(fn, args, kwargs)
        context = bound.get(context_name) if context_name else None
        checked = {k: v for k, v in bound.items() if k != context_name}
        meta = _request_meta(context)
        credential = _pick_credential(_meta_value(meta), checked.get(CREDENTIAL_ARG))
        voucher = _meta_value(meta, SESSION_VOUCHER_META_KEY)
        payload = {k: v for k, v in checked.items() if k != CREDENTIAL_ARG}
        try:
            value = call_resource(payload, resource_fn)
            error = None
        except Exception as exc:  # noqa: BLE001 - refused as not canonical
            value, error = "", type(exc).__name__
        shown = args_digest(payload)
        if resource_fn is not None and error is None and len(value) <= 128 and value.isprintable():
            shown = f"{value} {shown}"
        call = Call(
            tool_name,
            value,
            target=target,
            transport="mcp",
            session_voucher=voucher,
            log_resource=shown,
            resource_error=error,
        )
        return bound, credential, call

    if _is_async(fn):

        @functools.wraps(fn)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            bound, credential, call = prepare(args, kwargs)
            decision = await guard.acheck(credential, call)
            if not decision.allowed:
                raise _tool_error(decision, tool_name)
            bound.pop(CREDENTIAL_ARG, None)
            return await fn(**bound)

    else:

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            bound, credential, call = prepare(args, kwargs)
            decision = guard.check(credential, call)
            if not decision.allowed:
                raise _tool_error(decision, tool_name)
            bound.pop(CREDENTIAL_ARG, None)
            return fn(**bound)

    _attach_credential_parameter(wrapper, fn)
    wrapper.__vouch_original__ = fn  # type: ignore[attr-defined]
    return wrapper


def _is_async(fn: Any) -> bool:
    from vouch.autosign import is_async_callable

    return is_async_callable(fn)


def _signature_source(fn: Any) -> Any:
    if inspect.isroutine(fn) or inspect.isclass(fn):
        return fn
    return fn.__call__ if callable(fn) else fn


@functools.lru_cache(maxsize=1)
def _sdk_context_classes() -> Tuple[type, ...]:
    found: List[type] = []
    for module_name in ("mcp.server.fastmcp", "mcp.server.mcpserver"):
        try:
            module = importlib.import_module(module_name)
        except ImportError:
            continue
        cls = getattr(module, "Context", None)
        if inspect.isclass(cls) and cls not in found:
            found.append(cls)
    return tuple(found)


def _is_context_annotation(annotation: Any, classes: Tuple[type, ...]) -> bool:
    if inspect.isclass(annotation) and issubclass(annotation, classes):
        return True
    origin = typing.get_origin(annotation)
    if origin is None:
        return False
    if inspect.isclass(origin) and issubclass(origin, classes):
        return True
    return any(_is_context_annotation(arg, classes) for arg in typing.get_args(annotation))


def _context_parameter(fn: Callable[..., Any]) -> Optional[str]:
    """The name of ``fn``'s SDK ``Context`` parameter, if it has one."""
    classes = _sdk_context_classes()
    if not classes:
        return None
    source = _signature_source(fn)
    try:
        hints = typing.get_type_hints(source)
    except Exception:  # noqa: BLE001 - unresolvable hints: use the raw ones
        hints = dict(getattr(source, "__annotations__", {}) or {})
    try:
        parameters = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return None
    for name, param in parameters.items():
        if _is_context_annotation(hints.get(name, param.annotation), classes):
            return name
    return None


def _bind(fn: Callable[..., Any], args: Sequence[Any], kwargs: Dict[str, Any]) -> Dict[str, Any]:
    bound = dict(kwargs)
    if args:
        names = [
            name
            for name, param in inspect.signature(fn).parameters.items()
            if param.kind
            in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        for name, value in zip(names, args):
            bound[name] = value
    return bound


def _attach_credential_parameter(wrapper: Callable[..., Any], fn: Callable[..., Any]) -> None:
    """Give ``wrapper`` ``fn``'s signature plus an optional ``credential``
    (typed ``str`` so the SDK passes a JSON credential through as text)."""
    signature = inspect.signature(fn)
    try:
        hints = typing.get_type_hints(_signature_source(fn), include_extras=True)
    except Exception:  # noqa: BLE001 - unresolvable hints: keep them as written
        hints = {}

    def resolved(name: str, annotation: Any) -> Any:
        return hints.get(name, annotation) if isinstance(annotation, str) else annotation

    parameters: List[inspect.Parameter] = [
        p.replace(annotation=resolved(p.name, p.annotation))
        for p in signature.parameters.values()
        if p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    ]
    parameters.append(
        inspect.Parameter(
            CREDENTIAL_ARG, inspect.Parameter.KEYWORD_ONLY, default="", annotation=str
        )
    )
    wrapper.__signature__ = signature.replace(  # type: ignore[attr-defined]
        parameters=parameters, return_annotation=resolved("return", signature.return_annotation)
    )
    raw = dict(getattr(_signature_source(fn), "__annotations__", {}) or {})
    annotations = {name: resolved(name, value) for name, value in raw.items()}
    annotations[CREDENTIAL_ARG] = str
    wrapper.__annotations__ = annotations
    doc = inspect.getdoc(fn) or ""
    wrapper.__doc__ = (
        f"{doc}\n\nRequires a Vouch Credential authorising exactly this call, sent in the "
        f"request's _meta under {CREDENTIAL_META_KEY!r} or passed as `credential`."
    ).strip()


# -- the tools/call handler table ----------------------------------------------------


def _handlers(server: Any) -> Optional[Dict[Any, Any]]:
    handlers = getattr(server, "request_handlers", None)
    return handlers if isinstance(handlers, dict) else None


def _lowlevel_server_of(server: Any) -> Optional[Any]:
    if _handlers(server) is not None:
        return server
    for attr in ("_mcp_server", "_lowlevel_server"):
        candidate = getattr(server, attr, None)
        if candidate is not None and _handlers(candidate) is not None:
            return candidate
    return None


def _is_sdk_object(obj: Any) -> bool:
    module = getattr(type(obj), "__module__", "") or ""
    return module == "mcp" or module.startswith("mcp.")


def _call_tool_request_type() -> Any:
    import mcp.types as types

    return types.CallToolRequest


def _error_result(text: str) -> Any:
    import mcp.types as types

    return types.ServerResult(
        types.CallToolResult(content=[types.TextContent(type="text", text=text)], isError=True)
    )


#: Admits one tools/call handler: returns the handler to keep in its place.
_Admit = Callable[[Any], Any]


class _HeldHandlers(dict):  # type: ignore[type-arg]
    """A request handler table whose ``tools/call`` entry is always one the
    gate made or admitted (tracked by identity, never by an attribute a
    handler could copy). A handler written any way, or found on read, that
    the gate did not admit is replaced by what the gate gives for it."""

    def __init__(self, key: Any, admit: _Admit) -> None:
        super().__init__()
        self._vouch_key = key
        self._vouch_admit = admit
        self._vouch_admitted: "weakref.WeakSet[Any]" = weakref.WeakSet()

    def _vouch_hold(self, value: Any) -> Any:
        if value is None:
            return value
        try:
            if value in self._vouch_admitted:
                return value
        except TypeError:
            pass
        held = self._vouch_admit(value)
        self._vouch_admitted.add(held)
        return held

    def __setitem__(self, key: Any, value: Any) -> None:
        if key is self._vouch_key:
            value = self._vouch_hold(value)
        dict.__setitem__(self, key, value)

    def __getitem__(self, key: Any) -> Any:
        value = dict.__getitem__(self, key)
        if key is self._vouch_key:
            held = self._vouch_hold(value)
            if held is not value:
                dict.__setitem__(self, key, held)
            return held
        return value

    def get(self, key: Any, default: Any = None) -> Any:  # type: ignore[override]
        if key in self:
            return self[key]
        return default

    def update(self, *args: Any, **kwargs: Any) -> None:  # type: ignore[override]
        for key, value in dict(*args, **kwargs).items():
            self[key] = value

    def setdefault(self, key: Any, default: Any = None) -> Any:  # type: ignore[override]
        if key not in self:
            self[key] = default
        return self[key]

    def __ior__(self, other: Any) -> "_HeldHandlers":  # type: ignore[override]
        self.update(other)
        return self

    def copy(self) -> Dict[Any, Any]:  # type: ignore[override]
        return {k: self[k] for k in self}


def _hold_table(lowlevel: Any, admit: _Admit) -> None:
    """Make ``lowlevel``'s handler table a :class:`_HeldHandlers`, and keep
    it one when the whole table is replaced (the attribute is held by a
    per-instance class property)."""
    key = _call_tool_request_type()

    def held(table: Dict[Any, Any]) -> _HeldHandlers:
        out = _HeldHandlers(key, admit)
        for k, v in table.items():
            out[k] = v
        return out

    current = lowlevel.__dict__.get("request_handlers", None)
    if current is None:
        current = lowlevel.request_handlers
    lowlevel.__dict__["request_handlers"] = held(dict(current))

    cls = type(lowlevel)
    if not getattr(cls, "__vouch_held_table__", False):

        def get_table(self: Any) -> Any:
            return self.__dict__["request_handlers"]

        def set_table(self: Any, value: Any) -> None:
            if isinstance(value, dict):
                value = held(dict(value))
            self.__dict__["request_handlers"] = value

        lowlevel.__class__ = type(
            cls.__name__,
            (cls,),
            {
                "request_handlers": property(get_table, set_table),
                "__vouch_held_table__": True,
                "__module__": cls.__module__,
                "__qualname__": cls.__qualname__,
            },
        )


def _only(original: Any) -> _Admit:
    """Admit only ``original`` (the SDK's own handler); anything else is
    replaced by a handler that refuses every call."""

    def admit(value: Any) -> Any:
        if value is original:
            return value

        async def refuse(request: Any) -> Any:
            name = getattr(getattr(request, "params", None), "name", None)
            name = name if isinstance(name, str) else ""
            return _error_result(_not_protected(name).refusal_text(name))

        return refuse

    return admit


def _gate(check: Callable[[str, Dict[str, Any], Any], Any]) -> _Admit:
    """Admit any handler by putting ``check`` in front of it."""

    def admit(original: Any) -> Any:
        async def handler(request: Any) -> Any:
            params = getattr(request, "params", None)
            name = getattr(params, "name", None)
            raw = getattr(params, "arguments", None)
            arguments = dict(raw) if isinstance(raw, dict) else {}
            meta = getattr(params, "meta", None)
            error, passed = await check(name if isinstance(name, str) else "", arguments, meta)
            if error is not None:
                return _error_result(error)
            if passed != arguments:
                params2 = request.params.model_copy(update={"arguments": passed})
                request = request.model_copy(update={"params": params2})
            return await original(request)

        return handler

    return admit


def guard_server(
    server: Any, *, guard: Optional[Guard] = None, policy: Optional[Policy] = None
) -> Any:
    """Guard an already-built server's tool dispatch.

    Works on an MCP SDK low-level ``Server`` and on the SDK's own
    ``FastMCP``: the ``tools/call`` handler is gated, so every call to every
    tool, including tools and handlers added later, is checked before the
    SDK runs anything. The credential comes from ``_meta`` (or a
    ``credential`` argument, removed before the SDK sees the arguments), and
    the call binds to the arguments exactly as the client sent them.

    Any other object with a ``call_tool`` method is guarded through that
    method, which only protects it when every call goes through it.

    Calling it twice on the same server is a no-op, and so is calling it on
    :class:`FastMCP` (already guarded).

    Raises:
      TypeError: an SDK server whose dispatch cannot be reached, or an object
        with no ``call_tool``.
      PolicyError: the policy cannot protect anything.
    """
    if isinstance(server, FastMCP) or getattr(server, "_vouch_dispatch_guarded", False):
        return server
    lowlevel = _lowlevel_server_of(server)
    if lowlevel is not None and getattr(lowlevel, "_vouch_dispatch_guarded", False):
        return server
    original = getattr(server, "call_tool", None)
    if lowlevel is None:
        if isinstance(server, _BaseServer) or _is_sdk_object(server):
            raise TypeError(
                "guard_server() cannot reach this SDK server's tool dispatch; use FastMCP"
            )
        if not callable(original):
            raise TypeError(f"{type(server).__name__} has no call_tool to guard; use FastMCP")
    guard = _build_guard(guard, policy)
    target = guard.policy.target or getattr(server, "name", None) or "mcp"

    def call_for(name: str, arguments: Dict[str, Any], meta: Any) -> Tuple[Any, Call]:
        credential = _pick_credential(_meta_value(meta), arguments.get(CREDENTIAL_ARG))
        payload = {k: v for k, v in arguments.items() if k != CREDENTIAL_ARG}
        try:
            value, error = call_resource(payload), None
        except Exception as exc:  # noqa: BLE001 - refused as not canonical
            value, error = "", type(exc).__name__
        return credential, Call(
            name,
            value,
            target=target,
            transport="mcp",
            session_voucher=_meta_value(meta, SESSION_VOUCHER_META_KEY),
            log_resource=args_digest(payload),
            resource_error=error,
        )

    async def check(name: str, arguments: Dict[str, Any], meta: Any) -> Any:
        if meta is None:
            meta = _current_request_meta()
        credential, call = call_for(name, arguments, meta)
        decision = await guard.acheck(credential, call)
        if not decision.allowed:
            return decision.refusal_text(name), arguments
        return None, {k: v for k, v in arguments.items() if k != CREDENTIAL_ARG}

    if lowlevel is not None:
        _hold_table(lowlevel, _gate(check))
        lowlevel.vouch_guard = guard
        lowlevel._vouch_dispatch_guarded = True

    if lowlevel is not server and callable(original):

        async def guarded_call_tool(name: str, arguments: Any = None, *rest: Any, **kw: Any) -> Any:
            args = dict(arguments or {})
            meta = None
            if rest or "context" in kw:
                meta = _meta_of(_dispatch_context(rest, kw))
                if meta is None and _sdk_request_ctx() is None:
                    # a 2.x-style call whose context carries no request
                    meta = _meta_of(None)
                elif meta is None:
                    meta = _current_request_meta()
            else:
                meta = _current_request_meta()
            credential, call = call_for(name, args, meta)
            decision = await guard.acheck(credential, call)
            if not decision.allowed:
                raise _tool_error(decision, name)
            stripped = {k: v for k, v in args.items() if k != CREDENTIAL_ARG}
            result = original(name, stripped, *rest, **kw)
            if inspect.isawaitable(result):
                return await result
            return result

        server.call_tool = guarded_call_tool  # type: ignore[assignment]

    server.vouch_guard = guard  # type: ignore[attr-defined]
    server._vouch_dispatch_guarded = True  # type: ignore[attr-defined]
    return server


def _refusal_text(payload: Dict[str, Any]) -> str:  # pragma: no cover - debugging aid
    return json.dumps(payload, separators=(",", ":"))
