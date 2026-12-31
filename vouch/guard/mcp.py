"""MCP adapter: every tool checks a credential before it runs.

``FastMCP`` is a drop-in replacement for the MCP SDK's ``FastMCP`` (``MCPServer``
on mcp 2.x) in which **every registered tool is guarded by default**, however
it is registered (``@mcp.tool()``, ``mcp.add_tool(fn)``, ``FastMCP(tools=[...])``)::

    from vouch.guard.mcp import FastMCP       # was: from mcp.server import MCPServer
                                               # (from mcp.server.fastmcp import FastMCP on mcp 1.x)

    mcp = FastMCP("crm-tools")                 # reads vouch-policy.json

    @mcp.tool()
    def find_rows(table: str, column: str, value: str) -> list[dict]:   # guarded
        ...

    @mcp.tool(unprotected=True)                                         # explicit opt-out
    def health() -> str:
        ...

The credential travels in the request's ``_meta`` under
``com.vouch-protocol/credential``, out of the model's sight; a client that
cannot set ``_meta`` passes it as the optional ``credential`` argument. A
LivePass travels in ``_meta`` under ``com.vouch-protocol/live-pass``, and the
session proof of a call under a card counted at a vitals service under
``com.vouch-protocol/session-proof``.

Each call is checked before anything of the server's own runs: before the SDK
reads its arguments (and so before a validator of the tool's), before an
extension that wraps tool calls, and on mcp 2.x before any middleware.

A refused call is answered with an error result holding the refusal as JSON:
``{"error": "refused", "reason": ..., "tool": ..., "detail": ..., "code": ...,
"help": ...}``. ``code`` is one fixed word for a refused chain of grants or a
credential used again, and is left out for any other refusal. ``help`` comes
last and says what the caller can do next, in one or two plain sentences; it is
left out for a reason the help table does not know.

A call binds to the tool name and, by default, the JCS of every argument the
client sent (as sent, or with the defaults the tool lists filled in). A value
the SDK makes for a call by itself, such as a Pydantic ``default_factory``, is
not one a client sends, so it is not part of what is signed. ``resource=``
on a tool says what the call acts on instead, as a path a grant can cover and a
rule can match: ``@mcp.tool(resource="reports/{path}")``. The server tells agents
about it.

Every guarded tool's listing says what to sign, in its ``_meta`` under
``com.vouch-protocol/intent``: ``{"resource": "reports/{path}"}`` for a
template, ``{"arguments": "all"}`` for a tool that signs all its arguments, and
``"amount"`` beside either when the tool names one. A ``resource=`` function
says nothing there, as only the server can run it. ``AgentIdentity.call`` reads this
listing and signs exactly what it says.

``guard_server(server, guard=...)`` guards a server that is already built: an
SDK low-level ``Server`` or the SDK's own ``FastMCP`` / ``MCPServer``, by gating
the registered ``tools/call`` handler (the arguments are bound exactly as the
client sent them). The handler table is held so that a handler written into it
later, a whole replacement table, or a handler that only claims to be the
gate's cannot get past the check. Nor can a method or a property put on the
table or on the server by an ordinary attribute write.

Works with both lines of the MCP SDK: mcp 1.x and mcp 2.x, which speaks the
2026-07-28 revision (no ``initialize``, ``server/discover``, multi-round-trip
calls). Each ``tools/call`` is checked on its own, so a call with no handshake
is checked the same way. A tool that asks the client a question returns, and
the client sends the call again with the answers: that is a new call, and it
needs a new credential. A credential covers the call: the tool, the target and
the arguments. So let the tool itself act on the answers.
On mcp 2.x this ``FastMCP`` still takes the web settings mcp 1.x took when a
server was made (``host=``, ``port=``, ``stateless_http=``,
``transport_security=``...), and uses them where its web app is made or run.

Resources and prompts are not checked. Keep anything that acts in a tool. On
mcp 2.x a guarded tool takes its values from the call itself: do any work it
needs, such as looking something up or asking the client a question, in the
tool body, where it runs after the call is checked.
"""

from __future__ import annotations

import contextlib
import contextvars
import dataclasses
import functools
import importlib
import inspect
import json
import logging
import typing
import unicodedata
import weakref
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from vouch import _wrapped
from vouch._template import (
    FIELD,
    NAMES_NO_ARGUMENT,
    Resource,
    check_resource,
    field_names,
    fixed_resource_problem,
    names_no_argument,
    plain_number,
)
from vouch.exceptions import PolicyError
from vouch.policy import Policy, load_policy
from vouch.verifier import showable_did

from vouch.guard._engine import (
    DETAIL_OWN_CREDENTIAL,
    RepeatedLines,
    REASON_ALREADY_USED,
    REASON_NO_CREDENTIAL,
    REASON_NOT_PROTECTED,
    Call,
    Decision,
    Guard,
    short_resource,
    with_help_case,
    may_be_under_a_card,
)
from vouch.policy.rules import REASON_NO_MATCHING_RULE
from vouch.guard._peer import check_peer_reader
from vouch.guard.function import ALREADY_GUARDED
from vouch.guard._resource import (
    CREDENTIAL_ARG,
    CREDENTIAL_META_KEY,
    INTENT_META_KEY,
    LIVE_PASS_META_KEY,
    SESSION_PROOF_META_KEY,
    Amount,
    args_digest,
    call_resource,
    call_spend,
    check_amount_setting,
    json_ready,
    what_it_takes,
    resource_problem,
)

logger = logging.getLogger("vouch.guard")

try:
    from mcp.server import MCPServer as _BaseServer  # mcp >= 2.0
except ImportError:
    try:
        from mcp.server.fastmcp import FastMCP as _BaseServer  # type: ignore[no-redef]  # mcp 1.x
    except ImportError as exc:  # pragma: no cover
        from vouch._extras import missing

        raise missing("mcp", "vouch.guard.mcp", "mcp", exc)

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


#: For each guarded tool function: the check of a call to it, made on the
#: arguments as the client sent them, before the SDK reads them.
_RAW_CHECKS: "weakref.WeakKeyDictionary[Any, Callable[..., Any]]" = weakref.WeakKeyDictionary()


#: A call one step of a server has checked, handed on to the next step of the
#: same server for the same request: ``[(the step that may take it, the
#: request, what was checked)]``. The steps are the check that runs before all
#: middleware (mcp 2.x), the server's ``tools/call`` gate, the server's
#: ``call_tool`` and the guarded tool function. The next step takes the call
#: once and lets it through without a second check, which would find the
#: credential used. Anything else is checked where it arrives: a call to
#: another server (a gateway passing a call on to a backend in the same
#: process), a call for another request, and a second call alike. The step
#: that hands a call on clears it when it returns, so it cannot outlive its
#: request or reach a call made later.
_HANDED: "contextvars.ContextVar[List[Tuple[Any, Any, Any]]]" = contextvars.ContextVar(
    "vouch_mcp_handed_on"
)


def _this_request(context: Any = None) -> Any:
    """What tells the request being served from any other, or None outside one.

    On mcp 2.x the SDK makes a session object for each request, and every
    copy of its request context holds it (middleware may pass a copy on). On
    mcp 1.x the SDK sets a request context of its own for each request.

    Args:
      context: the request context, or an SDK ``Context``, a step was given;
        None for the request this step is running in.
    """
    held = _DISPATCH_CONTEXT.get() if context is None else context
    if held is _OUTSIDE or held is None:
        var = _sdk_request_ctx()
        return None if var is None else var.get(None)
    try:
        inner = getattr(held, "request_context", None)
        inner = held if inner is None else inner
        session = getattr(inner, "session", None)
    except Exception:  # noqa: BLE001 - an SDK Context outside a request
        return None
    return inner if session is None else session


@contextlib.contextmanager
def _hand_on(to: Any, request: Any, checked: Any) -> Iterator[None]:
    """Hand a checked call on to the step ``to``, for as long as the block runs."""
    held = [(to, request, checked)]
    token = _HANDED.set(held)
    try:
        yield
    finally:
        held.clear()  # for a task the step left running
        _HANDED.reset(token)


def _take(to: Any, request: Any, checked: Any) -> bool:
    """Take the call handed on to ``to``: True once, when it is this call, for
    this request, handed to this very step."""
    held = _HANDED.get(None)
    if not held:
        return False
    step, for_request, what = held[0]
    if step is to and for_request is request and what == checked:
        held.clear()
        return True
    return False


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
    if request_ctx is None and _CONTEXT_IN_CALL_TOOL:
        return None  # mcp 2.x, and no request is being dispatched here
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


def _http_scope(context: Any = None) -> Any:
    """The ASGI scope of the web request the current call came in, or None: a
    call over stdio has none. A tool that calls another server in the same
    process does so for whoever called it, so that call has the same scope.

    Args:
      context: an SDK ``Context`` the tool was given, if any.
    """
    try:
        if context is not None:
            # An SDK Context holds the request context; on mcp 2.x the gate
            # has the request context itself.
            inside = getattr(context, "request_context", None) or context
        elif _DISPATCH_CONTEXT.get() is not _OUTSIDE:
            held = _DISPATCH_CONTEXT.get()
            inside = getattr(held, "request_context", None) or held
        else:
            request_ctx = _sdk_request_ctx()
            inside = None if request_ctx is None else request_ctx.get(None)
        return getattr(getattr(inside, "request", None), "scope", None)
    except Exception:  # noqa: BLE001 - a Context outside a request has none
        return None


def _peer_of(reader: Any, context: Any = None) -> Optional[str]:
    """The SPIFFE ID of the workspace the current call came from."""
    return None if reader is None else reader.read_or_none(_http_scope(context))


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
        return None if isinstance(argument, str) and argument == "" else argument
    return meta


def _tool_error(decision: Decision, name: str) -> Exception:
    """An MCP ToolError carrying the refusal as JSON, which the SDK hands to
    the client with ``isError`` set (any other exception would lose the
    reason on mcp 2.x)."""
    return _refusal_error(decision.refusal_text(name))


def _refusal_error(payload: str) -> Exception:
    """An MCP ToolError carrying ``payload``, a refusal as JSON."""
    try:
        from mcp.server.mcpserver.exceptions import ToolError  # mcp >= 2.0
    except ImportError:
        try:
            from mcp.server.fastmcp.exceptions import ToolError  # type: ignore[no-redef]
        except ImportError:  # pragma: no cover
            return PermissionError(payload)
    return ToolError(payload)


def _field(obj: Any, *names: str) -> Any:
    """The first of ``names`` that ``obj`` has: mcp 1.x models read in
    camelCase (``inputSchema``), mcp 2.x ones in snake_case (``input_schema``)."""
    for name in names:
        value = getattr(obj, name, None)
        if value is not None:
            return value
    return None


#: What a refusal adds for a later round of a call that came without a
#: credential of its own: the round answers a question the tool asked.
DETAIL_NEW_ROUND = "each round of a call needs a new credential"


def _later_round(context: Any) -> bool:
    """True for a ``tools/call`` that answers a question the tool asked (it
    carries ``inputResponses`` or ``requestState``, mcp 2.x).

    Args:
      context: the request context a check was given, or an SDK ``Context``.
    """
    try:
        params = getattr(context, "params", None)
        if not isinstance(params, Mapping):
            params = getattr(getattr(context, "request_context", None), "params", None)
    except Exception:  # noqa: BLE001 - an SDK Context outside a request
        return False
    if not isinstance(params, Mapping):
        return False
    return any(params.get(key) is not None for key in ("inputResponses", "requestState"))


def _round_note(decision: Decision, context: Any) -> Decision:
    """``decision``, saying after its reason that each round needs a new
    credential, when a later round of a call was refused for having none of
    its own. The refusal stays what it is."""
    if decision.allowed or decision.reason not in (REASON_NO_CREDENTIAL, REASON_ALREADY_USED):
        return decision
    if not _later_round(context):
        return decision
    detail = f"{decision.detail}; {DETAIL_NEW_ROUND}" if decision.detail else DETAIL_NEW_ROUND
    return dataclasses.replace(decision, detail=detail)


def _not_protected(name: str, detail: Optional[str] = None) -> Decision:
    from vouch.telemetry import log_digest

    shown = f"{REASON_NOT_PROTECTED} ({detail})" if detail else REASON_NOT_PROTECTED
    # The caller chose the name, so the log shows its digest (as the guard's
    # own line does for every refused call).
    digest = log_digest(name)
    _NOT_PROTECTED_LINES.say((digest, shown), "DENY   -  %s  -  %s", digest, shown)
    return Decision(False, REASON_NOT_PROTECTED, detail)


#: The same "not protected" refusal again is counted, not repeated.
_NOT_PROTECTED_LINES = RepeatedLines(logger)


# -- what the server tells an agent when it connects -----------------------------


#: The most the text below may take of a server's instructions.
_MAX_INSTRUCTIONS = 512


#: The help case for a tool the caller sees in this server's tool list.
HELP_CASE_LISTED = "tool_listed"

#: The most tool names the owner is told about, once each, per guard.
_MAX_TOLD = 1000

#: The tools the owner was told about, per guard.
_TOLD: "weakref.WeakKeyDictionary[Any, Set[str]]" = weakref.WeakKeyDictionary()


#: How many pages of the server's own tool list a refusal reads, how long
#: it may take, and how long the names a caller sees are kept (seconds).
_LIST_PAGES = 5
_LIST_SECONDS = 2.0
_LIST_KEPT_SECONDS = 5.0
#: The most callers whose listed names are kept, per server.
_LIST_KEPT_CALLERS = 256

#: The tool names each caller was shown, per server: caller key -> (until,
#: names, a weak reference to the caller's session or None). A key made from
#: a session's id is only read back while that same session is alive, so a
#: new session that gets the same id never reads another caller's names.
_SEEN: "weakref.WeakKeyDictionary[Any, Dict[Any, Tuple[float, frozenset, Any]]]" = (
    weakref.WeakKeyDictionary()
)


def _caller_key(
    lowlevel: Any, context: Any, identity: Optional[str], peer: Optional[str] = None
) -> Tuple[Any, Any]:
    """Who asked, for keeping the tool names they were shown: (key, the
    session to hold weakly, or None). (None, None) when it is not known, and
    then nothing is kept: the list is asked fresh.

    Every key holds the caller's verified identity (the DID the guard checked)
    and the SPIFFE ID of its workspace when there is one, so two callers that
    sign as different identities never share, even over one connection, and
    a list that hides tools by the signed identity is kept apart by it.

    - On mcp 1.x, a caller with a session: that session (SSE and streamable
      HTTP keep one per client).
    - Over HTTP otherwise: a hash of the caller's Authorization header and
      Mcp-Session-Id. A request with neither keeps nothing, since it cannot
      be told from another caller's (cookies, an API key header, a client
      certificate, a proxy).
    - Over stdio or in memory on mcp 2.x, where one client talks to the
      server: the identity alone.
    """
    import hashlib

    if not isinstance(identity, str) or not identity:
        return None, None
    who = (identity, peer if isinstance(peer, str) else None)
    request = getattr(context, "request", None) if context is not None else None
    inside = None
    if lowlevel is not None:
        try:
            inside = lowlevel.request_context
        except (LookupError, AttributeError):
            inside = None
    if request is None and inside is not None:
        request = getattr(inside, "request", None)
    if not _by_method(lowlevel):  # mcp 1.x keeps a session per client
        session = getattr(context, "session", None) or getattr(inside, "session", None)
        if session is not None:
            return ("session", id(session), who), session
    headers = getattr(request, "headers", None)
    if headers is not None and hasattr(headers, "get"):
        try:
            said = [str(headers.get(name) or "") for name in ("authorization", "mcp-session-id")]
        except Exception:  # noqa: BLE001 - headers that cannot be read: not known
            return None, None
        if not any(said):
            return None, None
        digest = hashlib.sha256("\n".join(said).encode("utf-8", "replace")).hexdigest()
        return ("http", digest, who), None
    if request is not None:
        return None, None
    if _by_method(lowlevel):
        return ("local", who), None
    return None, None


def _request_behind(lowlevel: Any, context: Any) -> Any:
    """The request context of the client request a call came in, for asking
    the tool list as that caller. None for a call with no request behind it,
    such as ``server.call_tool(...)`` from a notebook: no client asked, so
    nothing says which tools the caller may see, and a list asked with no
    request could show tools the server hides from its callers.

    Args:
      lowlevel: the server's low-level server.
      context: the request context a check was given, an SDK ``Context``, or None.
    """
    if _by_method(lowlevel):  # mcp 2.x: the context the request was handed
        try:
            inner = getattr(context, "request_context", context)
        except Exception:  # noqa: BLE001 - an SDK Context outside a request
            return None
        return inner if getattr(inner, "session", None) is not None else None
    var = _sdk_request_ctx()  # mcp 1.x: the request the SDK is serving now
    return None if var is None else var.get(None)


async def _listed(
    lowlevel: Any,
    name: str,
    context: Any,
    identity: Optional[str] = None,
    peer: Optional[str] = None,
) -> bool:
    """True when ``name`` is in the answer this server's own ``tools/list``
    handler gives the caller of this request (asked with its context, at most
    ``_LIST_PAGES`` pages within ``_LIST_SECONDS``). The names are kept for
    that caller a few seconds, so refusals in a row ask once. A call with no
    client request behind it, any failure, a list that takes too long, or no
    handler: False."""
    import time

    context = _request_behind(lowlevel, context)
    if context is None:
        return False
    key, session = _caller_key(lowlevel, context, identity, peer)
    now = time.monotonic()
    try:
        kept = _SEEN.setdefault(lowlevel, {}) if lowlevel is not None else None
    except TypeError:  # a server that cannot be weakly referenced keeps nothing
        kept = None
    if kept is not None and key is not None:
        held = kept.get(key)
        if held is not None and held[0] > now and (session is None or held[2]() is session):
            return name in held[1]
    import anyio

    names: Optional[frozenset] = None
    with anyio.move_on_after(_LIST_SECONDS):
        names = await _listed_names(lowlevel, context)
    if names is None:
        return False
    if kept is not None and key is not None:
        ref: Any = None
        if session is not None:
            try:
                ref = weakref.ref(session)
            except TypeError:  # a session that cannot be weakly referenced is not kept
                return name in names
        if len(kept) >= _LIST_KEPT_CALLERS:
            stale = [
                k
                for k, held in kept.items()
                if held[0] <= now or (held[2] is not None and held[2]() is None)
            ]
            for old in stale or list(kept)[:1]:
                kept.pop(old, None)
        kept[key] = (now + _LIST_KEPT_SECONDS, names, ref)
    return name in names


async def _listed_names(lowlevel: Any, context: Any) -> Optional[frozenset]:
    """The tool names this server's own ``tools/list`` handler shows the
    caller of this request, from at most ``_LIST_PAGES`` pages. None when
    there is no handler or it fails."""
    tools = await _listed_tools(lowlevel, context)
    return None if tools is None else frozenset(tools)


async def _caller_sees(lowlevel: Any, name: str, context: Any) -> Tuple[bool, Any]:
    """``(True, its input schema)`` when the caller of this request sees the
    tool ``name`` in this server's own tool list. ``(False, None)`` when it
    does not, or when that cannot be known: a call with no client request
    behind it, a list that fails or takes longer than ``_LIST_SECONDS``."""
    import anyio

    asked = _request_behind(lowlevel, context)
    if asked is None:
        return False, None
    tools: Optional[Dict[str, Any]] = None
    with anyio.move_on_after(_LIST_SECONDS):
        tools = await _listed_tools(lowlevel, asked)
    if tools is None or name not in tools:
        return False, None
    return True, tools[name]


async def _listed_tools(lowlevel: Any, context: Any) -> Optional[Dict[str, Any]]:
    """The tools this server's own ``tools/list`` handler shows the caller of
    this request, from at most ``_LIST_PAGES`` pages: name -> input schema.
    None when there is no handler or it fails."""
    table = _handlers(lowlevel) if lowlevel is not None else None
    if not table:
        return None
    try:
        import mcp.types as types

        if _by_method(lowlevel):  # mcp 2.x
            entry = table.get("tools/list")
            if entry is None or context is None:
                return None

            def ask(cursor: Any) -> Any:
                return entry.handler(context, types.PaginatedRequestParams(cursor=cursor))

        else:  # mcp 1.x
            handler = table.get(types.ListToolsRequest)
            if handler is None:
                return None

            def ask(cursor: Any) -> Any:
                params = types.PaginatedRequestParams(cursor=cursor) if cursor else None
                return handler(types.ListToolsRequest(method="tools/list", params=params))

        cursor = None
        tools: Dict[str, Any] = {}
        for _ in range(_LIST_PAGES):
            result = await ask(cursor)
            answer = getattr(result, "root", result)
            for tool in getattr(answer, "tools", None) or ():
                found = getattr(tool, "name", None)
                if isinstance(found, str):
                    tools.setdefault(found, _field(tool, "input_schema", "inputSchema"))
            cursor = _field(answer, "next_cursor", "nextCursor")
            if not isinstance(cursor, str) or not cursor:
                break
    except Exception:  # noqa: BLE001 - the server's own listing failed: not known
        return None
    return tools


async def _say_listed(
    decision: Decision,
    guard: Guard,
    name: str,
    lowlevel: Any,
    context: Any,
    peer: Optional[str] = None,
) -> Decision:
    """``decision``, with help that says the tool exists, when it was refused
    for having no rule and the caller sees the tool in this server's tool
    list. A tool that is not in that list (none by that name, or one the
    server hides) keeps the general help, so the refusal says no more than
    the list does. So does a call with no client request behind it, such as
    ``server.call_tool(...)`` from a notebook. The owner's log says, once per
    tool, which policy file and action to change."""
    if decision.allowed or decision.reason != REASON_NO_MATCHING_RULE:
        return decision
    # The identity the guard verified for this call, for keeping the names.
    passport = decision.passport
    identity = getattr(passport, "issuer", None) if passport is not None else None
    if not await _listed(lowlevel, name, context, identity, peer):
        return decision
    told = _TOLD.setdefault(guard, set())
    if name not in told and len(told) < _MAX_TOLD:
        told.add(name)
        policy = guard.policy
        where = policy.file or policy.source
        logger.warning(
            "Vouch Protocol: a call to the listed tool %r was refused: no rule in the policy "
            "(%s) allows it for the caller. If it should be allowed, add the action %r to a "
            "rule for that identity there",
            name,
            "given in code" if where == "<memory>" else where,
            name,
        )
    return with_help_case(decision, HELP_CASE_LISTED)


def _quotable(name: str) -> bool:
    """True for a name that can be shown to an agent as it is: up to 100
    letters, digits, marks, symbols and plain spaces, in any script."""
    return 0 < len(name) <= 100 and all(
        c == " " or unicodedata.category(c)[0] in "LMNPS" for c in name
    )


def credential_instructions(target: str, roots: Sequence[str] = ()) -> str:
    """What a guarded server adds to its MCP ``instructions``, at most 512
    characters: what a call needs, which target to sign for, and whose grant
    to sign under when the policy trusts only named ``roots``."""
    named = f"target = {json.dumps(target, ensure_ascii=False)}"
    unnamed = "target = this server's name (ask its owner)"
    grant = " Sign under a grant from its owner." if roots else ""
    tries = [(unnamed, grant)]
    if _quotable(target):
        tries.insert(0, (named, grant))
        if roots and all(showable_did(root) for root in roots):
            tries.insert(0, (named, f" Sign under a grant from {' or '.join(roots)}."))
    for what, under in tries:
        text = (
            "Each guarded tool call needs its own Vouch Credential, signed by the calling agent "
            f"for exactly that call: action = the tool name, {what}, resource = the arguments "
            f"you send as RFC 8785 JSON, unless the tool says otherwise.{under} Send it in _meta "
            f"under {CREDENTIAL_META_KEY}, or in the `credential` argument. Never make one up. If "
            "you cannot sign, tell the user."
        )
        if len(text) <= _MAX_INSTRUCTIONS:
            break
    return text


def _tell_agents(server: Any, target: str, policy: Policy) -> None:
    """Add :func:`credential_instructions` after the developer's own text, on
    the SDK's low-level server: that is the one that sends it."""
    for attr in ("_mcp_server", "_lowlevel_server"):
        server = getattr(server, attr, None) or server
    own = getattr(server, "instructions", None)
    added = credential_instructions(target, policy.trust.roots)
    server.instructions = f"{own}\n\n{added}" if own else added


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


#: The names of this machine itself. A server goes on answering to them, for
#: a health check or a try from here: no other site can use them.
_LOCAL_NAMES = ("localhost", "127.0.0.1", "[::1]")


def _names(given: Sequence[str]) -> List[str]:
    """The Host headers of a server called by ``given``: each name on its
    default port and on any other, or on the one port it gives."""
    hosts: List[str] = []
    for name in given:
        if not isinstance(name, str) or not name or set(name) & set("/@* \t\r\n"):
            raise ValueError(
                "hostname= is one name, such as tools.example.org, with no https:// and no *"
            )
        name = name.lower()  # as clients send it
        port = name.rpartition(":")[2] if not name.endswith("]") else name
        hosts += [name] if port != name else [name, f"{name}:*"]
    return hosts


def _let_pages_call(server: Any, origins: Sequence[str]) -> None:
    """Have the web apps ``server`` makes answer a browser that asks whether a
    page from one of ``origins`` may call. Without that answer the browser
    does not send the call."""

    def answering(make: Any) -> Any:
        @functools.wraps(make)
        def made(*args: Any, **kwargs: Any) -> Any:
            from starlette.middleware.cors import CORSMiddleware

            app = make(*args, **kwargs)
            answers: Dict[str, Any] = {
                "allow_origins": list(origins),
                "allow_methods": ["GET", "POST", "DELETE"],
                "allow_headers": ["*"],
                "expose_headers": ["Mcp-Session-Id"],
            }
            if not hasattr(app, "add_middleware"):  # one that is wrapped already
                return CORSMiddleware(app, **answers)
            app.add_middleware(CORSMiddleware, **answers)
            return app

        return made

    for name in ("streamable_http_app", "sse_app"):
        if callable(getattr(server, name, None)):
            setattr(server, name, answering(getattr(server, name)))


def _name_server(server: Any, hostname: Optional[str], network: Any) -> None:
    """Have a server answer to ``hostname`` and to the names its policy lists
    (``network``), and take calls from the web pages the policy lists. What
    its own setting allows stays, and so do this machine's own names.

    Raises:
      ValueError: ``hostname`` is no name, or would not count.
    """
    given = ([] if hostname is None else [hostname]) + list(network.allowed_hosts)
    hosts = _names((*given, *_LOCAL_NAMES)) if given else []
    pages = network.allowed_origins
    if not given and not pages:
        return

    def do_not_count(why: str) -> None:
        if hostname is not None:
            raise ValueError(f"hostname= {why}")
        if given and not any_name:
            logger.warning("Vouch Protocol: the policy's network.allowedHosts %s", why)
        if pages:
            logger.warning("Vouch Protocol: the policy's network.allowedOrigins %s", why)

    if _names_given_to_apps(server):
        return _name_apps(server, hostname, bool(given), hosts, pages)
    settings = getattr(server, "settings", None)
    had = getattr(settings, "transport_security", None)
    looks = getattr(had, "enable_dns_rebinding_protection", False)
    # Its owner turned the check of names off, or it takes calls from everywhere.
    any_name = hostname is None and (had is not None or not given) and not looks
    if any_name and not pages:
        return
    if getattr(server, "_session_manager", None) is not None:
        return do_not_count(
            "comes too late: the server's web app is made already. Call guard_server() before "
            "streamable_http_app() and sse_app()"
        )
    if pages:
        _let_pages_call(server, pages)
    try:
        from mcp.server.transport_security import TransportSecuritySettings
    except ImportError:  # before mcp 1.10, which answers to every name
        return
    if not hasattr(settings, "transport_security"):
        return do_not_count(
            "does not reach this kind of server. Give the names where you make its web app "
            "(transport_security=)"
        )
    if any_name:
        return
    origins = [f"{scheme}://{host}" for host in hosts for scheme in ("https", "http")]
    settings.transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(dict.fromkeys([*getattr(had, "allowed_hosts", ()), *hosts])),
        allowed_origins=list(
            dict.fromkeys([*getattr(had, "allowed_origins", ()), *origins, *pages])
        ),
    )


#: The web app makers of a server, which take the names it answers to on mcp 2.x.
_APP_MAKERS = ("streamable_http_app", "sse_app")

#: The names mcp 2.x answers to by itself when it serves this machine only.
_SDK_LOCAL_HOSTS = ("127.0.0.1:*", "localhost:*", "[::1]:*")
_SDK_LOCAL_ORIGINS = ("http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*")
_SDK_LOCAL_BINDS = ("127.0.0.1", "localhost", "::1")


def _names_given_to_apps(server: Any) -> bool:
    """True on mcp 2.x, where the names a server answers to are given when its
    web app is made (``transport_security=``), not kept in its settings."""
    if hasattr(getattr(server, "settings", None), "transport_security"):
        return False
    make = getattr(server, "streamable_http_app", None)
    try:
        taken = inspect.signature(make).parameters if callable(make) else {}
    except (TypeError, ValueError):  # pragma: no cover
        return False
    # A subclass that passes on what it is given takes the names too.
    return "transport_security" in taken or any(
        one.kind is inspect.Parameter.VAR_KEYWORD for one in taken.values()
    )


def _made_already(server: Any) -> bool:
    """True once the server's streamable HTTP app has been made."""
    for one in (server, getattr(server, "_lowlevel_server", None)):
        if one is not None and getattr(one, "_session_manager", None) is not None:
            return True
    return False


def _name_apps(
    server: Any, hostname: Optional[str], given: bool, hosts: List[str], pages: Sequence[str]
) -> None:
    """:func:`_name_server` on mcp 2.x: each web app the server makes answers
    to these names. What the maker is given stays, and so do the names the SDK
    answers to by itself for this machine.

    Raises:
      ValueError: ``hostname`` comes after the server's web app was made.
    """
    if _made_already(server):
        why = (
            "comes too late: the server's web app is made already. Call guard_server() before "
            "streamable_http_app() and sse_app()"
        )
        if hostname is not None:
            raise ValueError(f"hostname= {why}")
        logger.warning("Vouch Protocol: the policy's network settings %s", why)
        return
    if pages:
        _let_pages_call(server, pages)
    from mcp.server.transport_security import TransportSecuritySettings

    origins = [f"{scheme}://{host}" for host in hosts for scheme in ("https", "http")]

    def naming(make: Any) -> Any:
        @functools.wraps(make)
        def made(*args: Any, **kwargs: Any) -> Any:
            had = kwargs.get("transport_security")
            local = kwargs.get("host", "127.0.0.1") in _SDK_LOCAL_BINDS
            if had is not None and not had.enable_dns_rebinding_protection and hostname is None:
                # Its owner turned the check of names off: that stays.
                if given:
                    logger.warning(
                        "Vouch Protocol: the policy's network.allowedHosts does not count: this "
                        "web app is made with the check of names turned off"
                    )
                return make(*args, **kwargs)
            checks = given or (had.enable_dns_rebinding_protection if had is not None else local)
            if not checks:
                return make(*args, **kwargs)  # it answers to every name: pages need no more
            if had is None:
                had = TransportSecuritySettings(
                    enable_dns_rebinding_protection=True,
                    allowed_hosts=list(_SDK_LOCAL_HOSTS) if local else [],
                    allowed_origins=list(_SDK_LOCAL_ORIGINS) if local else [],
                )
            kwargs["transport_security"] = had.model_copy(
                update={
                    "enable_dns_rebinding_protection": True,
                    "allowed_hosts": list(dict.fromkeys([*had.allowed_hosts, *hosts])),
                    "allowed_origins": list(
                        dict.fromkeys([*had.allowed_origins, *origins, *pages])
                    ),
                }
            )
            return make(*args, **kwargs)

        return made

    for name in _APP_MAKERS:
        if callable(getattr(server, name, None)):
            setattr(server, name, naming(getattr(server, name)))


#: Where a server's web app is made and run, on mcp 2.x.
_WEB_MAKERS = ("streamable_http_app", "sse_app", "run_streamable_http_async", "run_sse_async")


def _web_settings(kwargs: Dict[str, Any]) -> Dict[str, Any]:
    """The web settings in ``kwargs`` that the SDK's server does not take when
    it is made, taken out of ``kwargs``. On mcp 1.x the server takes them all
    (``host=``, ``port=``, ``stateless_http=``, ``transport_security=``...); on
    mcp 2.x they are given where its web app is made or run."""
    try:
        made = inspect.signature(_BaseServer.__init__).parameters
    except (TypeError, ValueError):  # pragma: no cover
        return {}
    if any(one.kind is inspect.Parameter.VAR_KEYWORD for one in made.values()):
        return {}
    known: Set[str] = set()
    for name in _WEB_MAKERS:
        with contextlib.suppress(TypeError, ValueError):
            known.update(inspect.signature(getattr(_BaseServer, name)).parameters)
    known -= {"self", *made}
    if "mount_path" in kwargs and "mount_path" not in known | set(made):
        raise ValueError(
            "mount_path= is not a setting on this MCP SDK. Mount the server's web app under "
            "its path instead, such as Mount('/tools', app=server.sse_app()). The app finds "
            "its own path there"
        )
    return {name: kwargs.pop(name) for name in list(kwargs) if name in known}


def _keep_web_settings(server: Any, web: Mapping[str, Any]) -> None:
    """Each web app the server makes or runs uses the settings it was made
    with, as on mcp 1.x. What the call itself says wins."""
    if not web:
        return
    for name in _WEB_MAKERS:
        make = getattr(server, name, None)
        if not callable(make):
            continue
        taken = inspect.signature(make).parameters
        settled = {key: value for key, value in web.items() if key in taken}

        def made(*args: Any, _make: Any = make, _settled: Any = settled, **kwargs: Any) -> Any:
            return _make(*args, **{**_settled, **kwargs})

        setattr(server, name, functools.wraps(make)(made))


class FastMCP(_BaseServer):  # type: ignore[misc, valid-type]
    """An MCP server whose tools are guarded by default.

    Takes everything the SDK's server takes, plus ``policy=`` (a
    :class:`vouch.policy.Policy`) or ``guard=`` (a :class:`Guard`). With
    neither, the policy file is loaded (``VOUCH_POLICY`` or
    ``./vouch-policy.json``). ``tool()`` and ``add_tool()`` also take
    ``unprotected=True`` and ``resource=``.

    An agent that connects is told, in the server's MCP ``instructions``
    (after your own), that each call needs a credential and what to sign.
    ``credential_hint=False`` leaves that out.

    For a guard built with ``spiffe=``, ``peer_certificate=`` (a
    :class:`vouch.identity.spiffe.PeerCertificate`) reads each caller's
    workspace from its client certificate. Serve
    ``mcp.streamable_http_app()`` over HTTPS with
    ``vouch.integrations.uvicorn_tls``.

    ``hostname=`` is the name callers reach the server by, such as
    ``"tools.example.org"``, on any port. The SDK answers to no name but
    ``localhost`` until it is told one, here or in the policy's
    ``network.allowedHosts``. (With another ``host=`` than this machine's own,
    it answers to every name until then.) ``localhost`` goes on working. The
    web pages the policy lists in ``network.allowedOrigins`` may call it from a
    browser.

    The server refuses to start while a tool reached the SDK without this
    server's guard, and refuses a call to such a tool.
    """

    def __init__(
        self,
        *args: Any,
        policy: Optional[Policy] = None,
        guard: Optional[Guard] = None,
        credential_hint: bool = True,
        peer_certificate: Optional[Any] = None,
        hostname: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        prebuilt = kwargs.pop("tools", None)
        built = _build_guard(guard, policy)
        if hostname is not None and kwargs.get("transport_security") is not None:
            raise ValueError("pass hostname= or transport_security=, not both")
        # On mcp 2.x the SDK registers an extension's tools while it is being
        # built, before this server can guard them: they wait in here.
        self._vouch_early: List[Tuple[Any, Tuple[Any, ...], Dict[str, Any]]] = []
        web = _web_settings(kwargs)
        super().__init__(*args, **kwargs)
        _name_server(self, hostname, built.policy.network)
        _keep_web_settings(self, web)
        self._vouch_guard = built
        self._vouch_settings = {"hostname": hostname}
        self._vouch_peer = check_peer_reader(self._vouch_guard, peer_certificate)
        # What this server gave the SDK to run, by identity.
        self._vouch_made: "weakref.WeakSet[Any]" = weakref.WeakSet()
        # Of those, the ones on their way through the SDK's tool() to add_tool().
        self._vouch_passing: "weakref.WeakSet[Any]" = weakref.WeakSet()
        self._vouch_target = self._vouch_guard.policy.target or self.name
        self._vouch_hint = credential_hint
        self._vouch_advised: Set[str] = set()
        logger.info("Vouch Protocol: guarding '%s' (%s)", self.name, self._vouch_guard.describe())
        # Only the SDK's own tools/call handler may serve this server, and
        # each call is checked before it: before the SDK reads the arguments,
        # before an extension sees the call, and (mcp 2.x) before any
        # middleware. A tools/call handler written into the table later is
        # refused.
        lowlevel = _lowlevel_server_of(self)
        self._vouch_lowlevel = lowlevel
        if lowlevel is not None:
            original = _handlers(lowlevel).get(_call_tool_request_type(lowlevel))
            check = self._vouch_check_call
            _hold_table(
                lowlevel,
                _gate(check, lowlevel, only=original),
                first=_check_first(check, lowlevel),
            )
            lowlevel.vouch_guard = self._vouch_guard
            lowlevel._vouch_settings = self._vouch_settings
            lowlevel._vouch_peer = self._vouch_peer
            lowlevel._vouch_dispatch_guarded = True
        if credential_hint:
            _tell_agents(self, self._vouch_target, self._vouch_guard.policy)
        early, self._vouch_early = self._vouch_early, []
        for fn, more, options in early:
            self.add_tool(fn, *more, **options)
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
        resource: Optional[Resource] = None,
        amount: Optional[Amount] = None,
        **kwargs: Any,
    ) -> Callable[[Any], Any]:
        """Register a tool, guarded unless ``unprotected=True`` (logged at
        WARNING on registration and on every call). ``resource`` says what a
        call acts on, as a template such as ``"reports/{path}"`` or a function
        of the arguments, so that a grant for ``reports`` covers it. Agents
        read a template in the tool's listing. ``amount`` names the argument
        that holds what a call spends (or is a function of the arguments), so
        that a spending cap (``maxSpend``) in the caller's grant holds for it.
        A function gets the arguments as the client sent them (JSON values),
        since it runs before the SDK reads them.

        Put other decorators on the function first, under this one. The
        function your code holds afterwards is guarded too: called directly,
        it takes the credential as ``credential=``.

        Raises:
          ValueError: the function is guarded already (by
            ``vouch.guard.require``, or with a decorator around its guard). A
            second check would find the credential used. Or it has a
            ``credential`` argument of its own: the guard reads the caller's
            credential there. Or the ``resource`` template or ``amount`` names
            something that is not one of its arguments. Or one of its
            arguments is renamed with ``alias=``.
        """
        _needs_a_guard(unprotected, resource=resource, amount=amount)
        base_decorator = super().tool(*args, **kwargs)

        def decorator(fn: Any) -> Any:
            tool_name = kwargs.get("name") or (args[0] if args else None) or fn.__name__
            served, held = self._vouch_decide(fn, tool_name, unprotected, resource, amount)
            self._vouch_passing.add(served)
            try:
                base_decorator(served)
            finally:
                self._vouch_passing.discard(served)
            self._vouch_publish(tool_name, served)
            return held

        return decorator

    def add_tool(  # type: ignore[override]
        self,
        fn: Any,
        *args: Any,
        unprotected: bool = False,
        resource: Optional[Resource] = None,
        amount: Optional[Amount] = None,
        **kwargs: Any,
    ) -> Any:
        """Register a tool function, guarded unless ``unprotected=True``. A
        function a guarded server registered before, this one or another, is
        guarded again from the original, under the name it gets here; it keeps
        its ``resource=`` and ``amount=`` unless new ones are given.

        Raises:
          ValueError: as for :meth:`tool`.
        """
        if not hasattr(self, "_vouch_guard"):  # the SDK is still building this server
            settings = dict(kwargs, unprotected=unprotected, resource=resource, amount=amount)
            self._vouch_early.append((fn, args, settings))
            return None
        if any(fn is passing for passing in self._vouch_passing):
            return super().add_tool(fn, *args, **kwargs)
        _needs_a_guard(unprotected, resource=resource, amount=amount)
        tool_name = (
            kwargs.get("name") or (args[0] if args else None) or getattr(fn, "__name__", None)
        )
        if not tool_name:
            raise ValueError("a tool needs a name")
        served, _held = self._vouch_decide(fn, tool_name, unprotected, resource, amount)
        added = super().add_tool(served, *args, **kwargs)
        self._vouch_publish(tool_name, served)
        return added

    def _vouch_publish(self, tool_name: str, served: Any) -> None:
        """Say in a guarded tool's listing what to sign: in its ``_meta`` for
        programs, and for a template also in its description, for an agent
        that reads (unless ``credential_hint=False``)."""
        mark = _wrapped.own_mark(served, _wrapped.REGISTERED)
        tool = next((t for t in self._vouch_tools() if getattr(t, "fn", None) is served), None)
        if tool is None or mark is None or not mark.facts.get("guarded"):
            return
        spec, note = _to_publish(mark.facts["resource"], mark.facts["amount"])
        if hasattr(tool, "meta"):
            tool.meta = _with_intent(tool.meta, spec)
        if note and self._vouch_hint:
            tool.description = f"{tool.description or ''}\n\n{note}".strip()

    def _vouch_decide(
        self,
        fn: Any,
        tool_name: str,
        unprotected: bool,
        resource: Optional[Resource],
        amount: Optional[Amount] = None,
    ) -> Tuple[Any, Any]:
        """``(what the SDK runs, what the developer's code holds)`` for ``fn``."""
        registered = _wrapped.own_mark(fn, _wrapped.REGISTERED)
        if registered is not None:
            fn = _wrapped.original_of(fn, registered)
            if not unprotected:
                resource = registered.facts["resource"] if resource is None else resource
                amount = registered.facts["amount"] if amount is None else amount
        if unprotected:
            logger.warning(
                "Vouch Protocol: tool '%s' is registered UNPROTECTED; calls to it are not checked",
                tool_name,
            )
            served = held = _warn_on_call(fn, tool_name)
        else:
            if _wrapped.find_inside(
                fn, (_wrapped.REQUIRED, _wrapped.REGISTERED), include_self=True
            ):
                raise ValueError(f"tool '{tool_name}': {ALREADY_GUARDED}")
            if _takes_credential(fn):
                raise ValueError(
                    f"tool '{tool_name}' has a `credential` argument of its own, and the guard "
                    "reads the caller's credential there. Rename the tool's argument, or "
                    "register the tool with unprotected=True."
                )
            served, held = _wrap(
                self._vouch_guard,
                fn,
                tool_name,
                self._vouch_target,
                resource,
                amount,
                self._vouch_peer,
            )
        self._vouch_made.add(served)
        return served, held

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
        self._vouch_advise()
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

    def _vouch_advise(self) -> None:
        """Say at start what a grant or a signature will not cover."""
        tools: List[Tuple[str, Any, Any, Any]] = []
        for tool in self._vouch_tools():
            mark = _wrapped.own_mark(getattr(tool, "fn", None), _wrapped.REGISTERED)
            if mark is not None and mark.facts["guarded"]:
                given = (mark.facts["resource"], mark.facts["amount"])
                schema = getattr(tool, "parameters", None)
                tools.append((getattr(tool, "name", "?"), schema, *given))
        roots = bool(self._vouch_guard.policy.trust.roots)
        for line in _advice(tools, roots, lambda _tool, r: f"@mcp.tool(resource={r})"):
            if line not in self._vouch_advised:  # run() checks, and so does what it calls
                self._vouch_advised.add(line)
                logger.warning("Vouch Protocol: %s", line)

    def _vouch_tool(self, name: str) -> Any:
        """The registered tool called ``name``, or None."""
        get_tool = getattr(getattr(self, "_tool_manager", None), "get_tool", None)
        return get_tool(name) if callable(get_tool) else None

    async def _vouch_check_call(
        self, name: str, arguments: Dict[str, Any], meta: Any, context: Any
    ) -> Tuple[Optional[str], Dict[str, Any]]:
        """``(refusal text or None, the arguments to pass on)`` for a call as
        the client sent it, before the SDK reads its arguments. A call to a
        tool this server does not list is checked as a call with nothing it
        acts on, so nothing before the SDK can answer it unchecked."""
        if meta is None:
            meta = _meta_of(context) if context is not None else _current_request_meta()
        tool = self._vouch_tool(name)
        fn = getattr(tool, "fn", None)
        if tool is not None and not self._vouch_owns(fn):
            return _not_protected(name).refusal_text(name), arguments
        if tool is not None and fn not in _RAW_CHECKS:
            return None, arguments  # registered with unprotected=True
        if tool is None:
            credential = _pick_credential(_meta_value(meta), arguments.get(CREDENTIAL_ARG))
            payload = {k: v for k, v in arguments.items() if k != CREDENTIAL_ARG}
            digest = args_digest(payload)
            try:
                resource, error = call_resource(payload), None
            except Exception as exc:  # noqa: BLE001 - refused as not canonical
                resource, error = "", resource_problem(exc)
            call = Call(
                name,
                resource,
                resource_error=error,
                target=self._vouch_target,
                transport="mcp",
                live_pass=_meta_value(meta, LIVE_PASS_META_KEY),
                session_proof=_meta_value(meta, SESSION_PROOF_META_KEY),
                log_args=digest,
                peer_spiffe_id=_peer_of(self._vouch_peer, context),
            )
            decision = await self._vouch_guard.acheck(credential, call)
        else:
            defaults = _schema_defaults(getattr(tool, "parameters", None))
            decision = await _RAW_CHECKS[fn](arguments, meta, context, defaults)
        if not decision.allowed:
            decision = await _say_listed(
                decision,
                self._vouch_guard,
                name,
                self._vouch_lowlevel,
                context,
                _peer_of(self._vouch_peer, context),
            )
            return _round_note(decision, context).refusal_text(name), arguments
        return None, {k: v for k, v in arguments.items() if k != CREDENTIAL_ARG}

    async def call_tool(self, name: str, arguments: Dict[str, Any], *args: Any, **kwargs: Any):  # type: ignore[override]
        """The SDK's dispatch, refusing any tool that bypassed the guard. A
        call that did not come through the server's ``tools/call`` handler,
        where it is checked, is checked here, before the SDK reads its
        arguments."""
        given = dict(arguments or {})
        tool = self._vouch_tool(name)
        fn = getattr(tool, "fn", None)
        if tool is not None and not self._vouch_owns(fn):
            raise _tool_error(_not_protected(name), name)
        context = _dispatch_context(args, kwargs) if _CONTEXT_IN_CALL_TOOL else None
        guarded = tool is not None and fn in _RAW_CHECKS
        if guarded and not _take(self._vouch_lowlevel, _this_request(context), (name, given)):
            refusal, _passed = await self._vouch_check_call(name, given, None, context)
            if refusal is not None:
                raise _refusal_error(refusal)
        dispatch = _DISPATCH_CONTEXT.set(context) if _CONTEXT_IN_CALL_TOOL else None
        try:
            # The tool function takes the call as checked, in the request it
            # will see itself.
            with _hand_on(fn if guarded else object(), _this_request(), name):
                return await super().call_tool(name, arguments, *args, **kwargs)
        finally:
            if dispatch is not None:
                _DISPATCH_CONTEXT.reset(dispatch)


def _schema_defaults(schema: Any) -> Dict[str, Any]:
    """The default of each argument a tool's listed input schema gives one."""
    properties = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(properties, dict):
        return {}
    return {
        name: field["default"]
        for name, field in properties.items()
        if isinstance(field, dict) and field.get("default") is not None
    }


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

    _wrapped.mark(wrapper, _wrapped.REGISTERED, fn, resource=None, amount=None, guarded=False)
    return wrapper


def _needs_a_guard(unprotected: bool, **settings: Any) -> None:
    for name, value in settings.items():
        if unprotected and value is not None:
            raise ValueError(f"{name}= has no meaning on an unprotected tool")


def _to_publish(
    resource: Optional[Resource], amount: Optional[Amount]
) -> Tuple[Dict[str, str], str]:
    """What a tool's listing says to sign: for programs, and for an agent
    that reads. For programs, a template is ``{"resource": "reports/{path}"}``,
    and a tool that signs all of its arguments (the default) says
    ``{"arguments": "all"}``. A tool whose resource or amount is a function
    says nothing for programs: only the server knows the function, and half
    of what to sign would make a client sign the wrong thing."""
    if callable(resource) or callable(amount):
        spec: Dict[str, str] = {}
    else:
        given = {"resource": resource, "amount": amount}
        spec = {name: value for name, value in given.items() if isinstance(value, str)}
        if resource is None:
            spec = {"arguments": "all", **spec}
    notes = [] if resource is None else [_resource_note(resource)]
    if amount is not None:
        named = isinstance(amount, str)
        of = f"its argument {json.dumps(amount, ensure_ascii=False)}" if named else "what it spends"
        notes.append(f"State amount = {of} in what you sign.")
    return spec, " ".join(notes)


def _with_intent(own: Any, spec: Dict[str, str]) -> Optional[Dict[str, Any]]:
    """A tool's own ``_meta``, with what the guard says to sign in place of
    any intent the tool's own says: the guard checks the call, so its word is
    the one a client reads. None when that leaves nothing."""
    out = {k: v for k, v in (own or {}).items() if k != INTENT_META_KEY}
    if spec:
        out[INTENT_META_KEY] = spec
    return out or None


def _resource_note(resource: Resource) -> str:
    """What a tool's listing says to sign. An argument the caller leaves out
    counts with the tool's default value."""
    if not isinstance(resource, str):
        return "The server sets the resource to sign for this tool. Ask its owner what it is."
    filled = ", defaults included" if field_names(resource) else ""
    return (
        f"Sign each call with resource = {json.dumps(resource, ensure_ascii=False)}, filled "
        f"from its arguments{filled}."
    )


#: The JSON Schema types a template can hold.
_PLAIN_TYPES = frozenset({"string", "integer", "number", "boolean"})


def _types(schema: Any, whole: Dict[str, Any], depth: int = 0) -> Set[str]:
    """The JSON types an argument's schema allows. ``whole`` is the tool's.
    A schema that is not an object (``true`` or ``false``) gives none, so it
    never fits a template."""
    if not isinstance(schema, dict) or depth > 8:
        return set()
    own = schema.get("type")
    found = {own} if isinstance(own, str) else {t for t in _list(own) if isinstance(t, str)}
    shared = str(schema.get("$ref", "")).replace("#/$defs/", "", 1)  # an Enum, say
    defs = whole.get("$defs")
    elsewhere = [defs.get(shared)] if shared and isinstance(defs, dict) else []
    for choice in (*_list(schema.get("anyOf")), *_list(schema.get("oneOf")), *elsewhere):
        found |= _types(choice, whole, depth + 1)
    return found


def _list(value: Any) -> List[Any]:
    """A schema's list, or nothing when it holds something else."""
    return list(value) if isinstance(value, (list, tuple)) else []


def _fits_a_template(name: str, schema: Any, whole: Dict[str, Any], null: bool = False) -> bool:
    """Whether every call fills ``{name}``: the argument is text, a number, or
    true or false (or ``null``, when that is fine), and is there in each call or
    has a default."""
    types = _types(schema, whole) - ({"null"} if null else set())
    default = schema.get("default") if isinstance(schema, dict) else None
    there = name in _list(whole.get("required")) or default is not None
    return bool(FIELD.fullmatch(f"{{{name}}}") and types and types <= _PLAIN_TYPES and there)


def _advice(
    tools: Sequence[Tuple[str, Any, Optional[Resource], Optional[Amount]]],
    roots: bool,
    shown: Callable[[str, str], str],
) -> List[str]:
    """What a server's owner should hear at start, for ``(name, input schema,
    resource, amount)`` of each guarded tool: the tools no grant for a path covers
    (when callers need a grant), and the arguments a template leaves out."""
    out: List[str] = []
    uncovered: List[str] = []
    example: Optional[List[str]] = None  # a tool's name, then its fields
    for name, schema, resource, amount in tools:
        schema = schema if isinstance(schema, dict) else {}
        properties = schema.get("properties")
        properties = properties if isinstance(properties, dict) else {}
        arguments = {n: value for n, value in properties.items() if n != CREDENTIAL_ARG}
        if resource is None:
            uncovered.append(name)
            fields = [n for n, value in arguments.items() if _fits_a_template(n, value, schema)]
            # Text goes last: it may hold a "/", which would end its field.
            fields.sort(key=lambda n: "string" in _types(arguments[n], schema))
            # A template must name an argument of a tool that takes some.
            if (fields or not arguments) and (example is None or (fields and len(example) == 1)):
                example = [name, *(f"{{{n}}}" for n in fields)]
        elif isinstance(resource, str):
            for n in field_names(resource):
                if n in arguments and not _fits_a_template(n, arguments[n], schema, null=True):
                    out.append(
                        f"the resource of {name} names {n}, so a call that leaves {n} out, or gives "
                        "a list or an object for it, is refused"
                    )
            signed = [*field_names(resource), amount]
            unsigned = [n for n in arguments if n not in signed]
            if unsigned:
                held = all(_fits_a_template(n, arguments[n], schema) for n in unsigned)
                # With roots a grant has to cover the resource too, so leaving
                # it out is no way to have every argument signed.
                every = (
                    "use a function of the arguments as resource"
                    if roots
                    else "leave resource out: a signature then covers every argument"
                )
                out.append(
                    f"a signature for {name} does not cover {', '.join(unsigned)}: its resource "
                    f"is {json.dumps(resource, ensure_ascii=False)}. Name an argument there to "
                    "have it signed"
                    + (
                        ""
                        if held
                        else ". For a list, an object, or one that may be left out and has no "
                        f"default, {every}"
                    )
                )
    if roots and uncovered and example is not None:
        setting = shown(example[0], json.dumps("/".join(example), ensure_ascii=False))
        out.append(
            f"a grant for a path does not cover calls to {', '.join(uncovered)}. Say what each "
            f"call acts on, for example {setting}, which a grant for {example[0]} covers"
        )
    elif roots and uncovered:
        out.append(
            f"a grant for a path does not cover calls to {', '.join(uncovered)}. Say what each "
            "call acts on: give resource a function of the arguments that returns a path, such "
            f"as one under {uncovered[0]}"
        )
    return out


def _argument_names(fn: Any) -> Optional[List[str]]:
    """The arguments a client may send ``fn``, or None when they are not known."""
    try:
        parameters = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return None
    context = _context_parameter(fn)
    kinds = (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    return [p.name for p in parameters if p.kind not in kinds and p.name != context]


# -- what the SDK makes of a tool function -------------------------------------------------------


def _tool_class() -> Any:
    """The SDK's ``Tool``, which says what a function's tool takes from a client."""
    for module_name in ("mcp.server.mcpserver.tools", "mcp.server.fastmcp.tools"):
        try:
            return importlib.import_module(module_name).Tool
        except (ImportError, AttributeError):
            continue
    return None


def _sdk_view(fn: Any, tool_name: str) -> Any:
    """The SDK's own ``Tool`` for ``fn``, or None when the SDK refuses it (it
    says why when the tool is added). This is the one time the SDK looks at
    ``fn`` itself, so any warning it has about ``fn`` shows here, once."""
    cls = _tool_class()
    if cls is None:
        return None
    try:
        return cls.from_function(fn, name=tool_name)
    except Exception:  # noqa: BLE001 - the SDK says why when the tool is added
        return None


def _refuse_renamed(fn: Any, tool_name: str) -> Set[str]:
    """Refuse a guarded tool with a parameter renamed with ``alias=``. A
    client sends it under the alias, and a guarded tool takes each argument
    under its own name. The SDK's own ``Tool`` says which those are.

    Returns the parameters the SDK fills in itself (``Resolve`` on mcp 2.x),
    which a client never sends."""
    try:
        parameters = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return set()
    tool = _sdk_view(fn, tool_name)
    if tool is None:
        return set()
    resolved = set(getattr(tool, "resolved_params", None) or ())
    model = getattr(getattr(tool, "fn_metadata", None), "arg_model", None)
    fields = getattr(model, "model_fields", None) or {}
    renamed = []
    for name in parameters:
        field = fields.get(name)
        alias = getattr(field, "alias", None) or getattr(field, "validation_alias", None)
        if name not in resolved and alias is not None and str(alias) != name:
            renamed.append(f"{name} (as {alias})")
    if renamed:
        raise ValueError(
            f"tool '{tool_name}': {', '.join(renamed)} is renamed with alias=, and a guarded tool "
            "takes each argument under its own name. Name the parameter as callers send it, and "
            "drop alias=."
        )
    return resolved


def _log_resource(value: Optional[str]) -> Optional[str]:
    """What the log shows a call acts on, when the tool says and it is short
    plain text. The digest of its arguments follows it on the line."""
    return short_resource(value) if value else None


def _wrap(
    guard: Guard,
    fn: Any,
    tool_name: str,
    target: str,
    resource_fn: Optional[Resource],
    amount: Optional[Amount] = None,
    peer_certificate: Optional[Any] = None,
) -> Tuple[Any, Any]:
    """``(what the SDK runs, what the developer's code holds)``, both guarding
    ``fn``: ``fn``'s signature plus an optional ``credential`` parameter,
    which never reaches ``fn``.

    A call the server dispatches is checked before the SDK reads its
    arguments (see :data:`_RAW_CHECKS`): on the arguments as the client sent
    them, with the tool's listed defaults for those it leaves out. A call
    made any other way, such as the developer's own code calling the
    function, is checked here, on every argument ``fn`` receives, except the
    credential and an SDK ``Context`` parameter.

    They are one function for an async tool. For a plain one the SDK gets an
    async function, so a check that waits never holds up the server's event
    loop, and the developer's code keeps a plain one, so calling it directly
    still returns a value."""
    resolved = _refuse_renamed(fn, tool_name)
    context_name = _context_parameter(fn)
    check_resource(resource_fn, _argument_names(fn), tool_name)
    check_amount_setting(amount, _argument_names(fn), tool_name)
    # What a client may send: a parameter the SDK fills in is none of it.
    names = _argument_names(fn)
    sendable = None if names is None else [name for name in names if name not in resolved]
    # The arguments it reads, unless it takes any (``**kwargs``).
    open_ended = names is None or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in inspect.signature(fn).parameters.values()
    )
    fixed = fixed_resource_problem(resource_fn, sendable, tool_name)
    if fixed:
        # The server still starts, and says why each call to this tool is
        # refused: one credential must not cover calls with any arguments.
        logger.warning("Vouch Protocol: %s. Every call to it is refused", fixed)

    def call_for(
        payload: Dict[str, Any],
        counted: Dict[str, Any],
        meta: Any,
        context: Any,
        as_sent: bool,
    ) -> Call:
        try:
            value = call_resource(counted, resource_fn)
            sent = call_resource(payload) if as_sent and resource_fn is None else None
            error = None
        except Exception as exc:  # noqa: BLE001 - refused as not canonical
            value, sent, error = "", None, resource_problem(exc)
        if fixed or names_no_argument(resource_fn, payload):
            # A tool that takes arguments, or a call that sends some, with a
            # template that names none of them.
            value, sent, error = "", None, f"TemplateError: {NAMES_NO_ARGUMENT}"
        digest = args_digest(payload)
        shown = _log_resource(value if resource_fn is not None and not error else None)
        return Call(
            tool_name,
            value,
            target=target,
            transport="mcp",
            live_pass=_meta_value(meta, LIVE_PASS_META_KEY),
            session_proof=_meta_value(meta, SESSION_PROOF_META_KEY),
            log_resource=shown,
            log_args=digest,
            resource_error=error,
            resource_as_sent=sent,
            # Under a job card the call signs the hash of its arguments: the
            # ones the tool runs with, or the ones the client sent.
            arguments=counted,
            arguments_as_sent=payload,
            takes=(sendable if as_sent else names) or [],
            takes_any=open_ended,
            amount=call_spend(counted, amount),
            peer_spiffe_id=_peer_of(peer_certificate, context),
        )

    async def check_sent(
        arguments: Dict[str, Any], meta: Any, context: Any, defaults: Mapping[str, Any]
    ) -> Decision:
        """The check of a call the server dispatches, before the SDK reads
        its arguments, so no code of the tool's (a validator, a default
        factory) runs for a call that is refused."""
        credential = _pick_credential(_meta_value(meta), arguments.get(CREDENTIAL_ARG))
        payload = {k: v for k, v in arguments.items() if k != CREDENTIAL_ARG}
        counted = {**defaults, **payload}
        return await guard.acheck(credential, call_for(payload, counted, meta, context, True))

    def prepare(
        args: Sequence[Any], kwargs: Dict[str, Any], direct: bool = False
    ) -> Tuple[Dict[str, Any], Any, Call]:
        bound = _bind(fn, args, kwargs)
        context = bound.get(context_name) if context_name else None
        checked = {k: v for k, v in bound.items() if k != context_name}
        if direct and context is None and not _in_request():
            meta = None  # called from the developer's own code: no request to read
        else:
            meta = _request_meta(context)
        credential = _pick_credential(_meta_value(meta), checked.get(CREDENTIAL_ARG))
        # As a client sends them, so a resource= or amount= function sees the
        # same values here as on a call the server dispatches.
        payload = {k: _json_value(v) for k, v in checked.items() if k != CREDENTIAL_ARG}
        return bound, credential, call_for(payload, payload, meta, context, False)

    asynchronous = _is_async(fn)

    @functools.wraps(fn)
    async def served(*args: Any, **kwargs: Any) -> Any:
        if _take(served, _this_request(), tool_name):
            bound = _bind(fn, args, kwargs)
        else:
            bound, credential, call = prepare(args, kwargs)
            decision = await guard.acheck(credential, call)
            if not decision.allowed:
                raise _tool_error(decision, tool_name)
        bound.pop(CREDENTIAL_ARG, None)
        if asynchronous:
            return await fn(**bound)
        return await _run_plain_tool(fn, bound)

    @functools.wraps(fn)
    def direct(*args: Any, **kwargs: Any) -> Any:
        bound, credential, call = prepare(args, kwargs, direct=True)
        decision = guard.check(credential, call)
        if not decision.allowed:
            raise _tool_error(decision, tool_name)
        bound.pop(CREDENTIAL_ARG, None)
        return fn(**bound)

    _RAW_CHECKS[served] = check_sent
    held: Any = served if asynchronous else direct
    for wrapper in (served,) if asynchronous else (served, direct):
        _attach_credential_parameter(wrapper, fn)
        _wrapped.mark(
            wrapper, _wrapped.REGISTERED, fn, resource=resource_fn, amount=amount, guarded=True
        )
    return served, held


def _json_value(value: Any) -> Any:
    """An argument the tool function was given, as the JSON value a client
    sends for it: a model as its JSON dump, a datetime as ISO 8601 text, a
    ``Decimal`` as the number JSON writes for it."""
    number = plain_number(value)
    return number if number is not value else json_ready(value)


async def _run_plain_tool(fn: Any, arguments: Dict[str, Any]) -> Any:
    """Run a plain tool where the installed SDK runs one: on the event loop
    (mcp 1.x), or on a worker thread with the caller's context variables
    (mcp 2.x)."""
    if not _CONTEXT_IN_CALL_TOOL:
        return fn(**arguments)
    import anyio.to_thread

    return await anyio.to_thread.run_sync(functools.partial(fn, **arguments))


def _in_request() -> bool:
    """True while an MCP request is being served in this context."""
    if _DISPATCH_CONTEXT.get() is not _OUTSIDE:
        return True
    request_ctx = _sdk_request_ctx()
    return request_ctx is not None and request_ctx.get(None) is not None


def _is_async(fn: Any) -> bool:
    from vouch.autosign import is_async_callable

    return is_async_callable(fn)


def _takes_credential(fn: Any) -> bool:
    try:
        return CREDENTIAL_ARG in inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False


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


def _credential_text(value: Any) -> str:
    """The ``credential`` argument as JSON text. A client may send the
    credential as text or as the JSON object itself; null is none sent."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value)
    except (TypeError, ValueError, RecursionError):  # not from a JSON request
        return "?"  # refused as not valid JSON


def _credential_annotation() -> Any:
    """``str`` in the tool's published schema, taking any JSON value. The text
    reaches the guard as it was sent: for a ``str`` the SDK does not parse it."""
    try:
        from pydantic import BeforeValidator
        from typing_extensions import Annotated
    except ImportError:  # pragma: no cover - the MCP SDK needs pydantic
        return str
    return Annotated[str, BeforeValidator(_credential_text)]


def _attach_credential_parameter(wrapper: Callable[..., Any], fn: Callable[..., Any]) -> None:
    """Give ``wrapper`` ``fn``'s signature plus an optional ``credential``."""
    credential_type = _credential_annotation()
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
            CREDENTIAL_ARG, inspect.Parameter.KEYWORD_ONLY, default="", annotation=credential_type
        )
    )
    wrapper.__signature__ = signature.replace(  # type: ignore[attr-defined]
        parameters=parameters, return_annotation=resolved("return", signature.return_annotation)
    )
    raw = dict(getattr(_signature_source(fn), "__annotations__", {}) or {})
    annotations = {name: resolved(name, value) for name, value in raw.items()}
    annotations[CREDENTIAL_ARG] = credential_type
    wrapper.__annotations__ = annotations
    doc = inspect.getdoc(fn) or ""
    wrapper.__doc__ = (
        f"{doc}\n\nRequires a Vouch Credential authorising exactly this call, sent in the "
        f"request's _meta under {CREDENTIAL_META_KEY!r} or passed as `credential`."
    ).strip()


# -- the tools/call handler table ----------------------------------------------------
#
# mcp 1.x keeps a low-level server's handlers in ``request_handlers``, keyed by
# the request class, each handler ``(request) -> ServerResult``. mcp 2.x keeps
# them in ``_request_handlers``, keyed by the method name, each a
# ``HandlerEntry(params_type, handler)`` whose handler is ``(ctx, params)``.

#: The handler table's attribute: mcp 1.x, then mcp 2.x.
_TABLES = ("request_handlers", "_request_handlers")


def _table_name(server: Any) -> Optional[str]:
    for name in _TABLES:
        if isinstance(getattr(server, name, None), dict):
            return name
    return None


def _handlers(server: Any) -> Optional[Dict[Any, Any]]:
    name = _table_name(server)
    return None if name is None else getattr(server, name)


def _by_method(server: Any) -> bool:
    """True for an mcp 2.x table, keyed by the method name."""
    return _table_name(server) == "_request_handlers"


def _lowlevel_server_of(server: Any) -> Optional[Any]:
    if _handlers(server) is not None:
        return server
    for attr in ("_mcp_server", "_lowlevel_server"):
        candidate = getattr(server, attr, None)
        if candidate is not None and _handlers(candidate) is not None:
            return candidate
    return None


def _is_entry(value: Any) -> bool:
    """True for an mcp 2.x ``HandlerEntry``."""
    return hasattr(value, "params_type") and hasattr(value, "handler")


def _entry(params_type: Any, handler: Any) -> Any:
    from mcp.server.lowlevel.server import HandlerEntry

    return HandlerEntry(params_type, handler)


def _call_params_type() -> Any:
    import mcp.types as types

    return types.CallToolRequestParams


async def _listed_schema(lowlevel: Any, name: str, context: Any) -> Any:
    """A tool's input schema as an mcp 2.x low-level server lists it, or None."""
    lookup = getattr(lowlevel, "get_tool_input_schema", None)
    if callable(lookup):
        return lookup(name)
    entry = (_handlers(lowlevel) or {}).get("tools/list")
    if entry is None or context is None:
        return None
    import mcp.types as types

    cursor = None
    for _ in range(100):
        listed = await entry.handler(context, types.PaginatedRequestParams(cursor=cursor))
        for tool in getattr(listed, "tools", None) or ():
            if getattr(tool, "name", None) == name:
                return _field(tool, "input_schema", "inputSchema")
        cursor = _field(listed, "next_cursor", "nextCursor")
        if not isinstance(cursor, str):
            return None
    return None


def _registered_tool(server: Any, name: str) -> Any:
    """A tool an SDK ``FastMCP`` server holds, or None."""
    get_tool = getattr(getattr(server, "_tool_manager", None), "get_tool", None)
    return get_tool(name) if callable(get_tool) else None


async def _tool_schema(server: Any, lowlevel: Any, name: str, context: Any = None) -> Any:
    """A tool's published input schema, or None when the server lists none."""
    tool = _registered_tool(server, name)
    if tool is not None:
        return getattr(tool, "parameters", None)
    try:
        if _by_method(lowlevel):
            return await _listed_schema(lowlevel, name, context)
        lookup = getattr(lowlevel, "_get_cached_tool_definition", None)
        return getattr(await lookup(name), "inputSchema", None) if callable(lookup) else None
    except Exception:  # noqa: BLE001 - the server's own listing failed
        return None


async def _tool_properties(
    server: Any, lowlevel: Any, name: str, context: Any = None
) -> Dict[str, Any]:
    """The arguments a tool's published schema lists, by name."""
    schema = await _tool_schema(server, lowlevel, name, context)
    properties = schema.get("properties") if isinstance(schema, dict) else None
    return properties if isinstance(properties, dict) else {}


def _is_sdk_object(obj: Any) -> bool:
    module = getattr(type(obj), "__module__", "") or ""
    return module == "mcp" or module.startswith("mcp.")


def _call_tool_request_type(lowlevel: Any = None) -> Any:
    """The key of ``tools/call`` in ``lowlevel``'s handler table."""
    if lowlevel is not None and _by_method(lowlevel):
        return "tools/call"
    import mcp.types as types

    return types.CallToolRequest


def _error_result(text: str, by_method: bool = False) -> Any:
    """A tool result with ``isError`` set, as a handler of the table returns it."""
    import mcp.types as types

    result = types.CallToolResult(content=[types.TextContent(type="text", text=text)], isError=True)
    return result if by_method else types.ServerResult(result)


#: Admits one tools/call handler: returns the handler to keep in its place.
_Admit = Callable[[Any], Any]


class _Sealed(type):
    """The class of a class whose methods an ordinary attribute write on the
    class cannot replace once it is made."""

    def __setattr__(cls, key: str, value: Any) -> None:
        if cls.__dict__.get("__vouch_sealed__"):
            raise AttributeError(f"{cls.__name__} cannot be changed")
        super().__setattr__(key, value)

    def __delattr__(cls, key: str) -> None:
        if cls.__dict__.get("__vouch_sealed__"):
            raise AttributeError(f"{cls.__name__} cannot be changed")
        super().__delattr__(key)


def _sealed(name: str, base: type, body: Dict[str, Any]) -> type:
    """A subclass of ``base`` with ``body``, sealed by :class:`_Sealed`."""
    meta = type(base)
    if not issubclass(meta, _Sealed):
        meta = _Sealed if meta is type else type("_Sealed", (_Sealed, meta), {})
    cls = meta(name, (base,), body)
    type.__setattr__(cls, "__vouch_sealed__", True)
    return cls


def _refuse_attribute(self: Any, key: str, value: Any = None) -> None:
    raise AttributeError(f"a guarded server's {type(self).__name__} takes no attributes")


def _held_handlers(admits: Dict[Any, _Admit]) -> type:
    """A class of request handler tables whose ``tools/call`` entry (and any
    other kind of request in ``admits``) is always one the gate made or
    admitted, tracked by identity, never by an attribute a handler could
    copy. A handler written any way, or found on read, that the gate did not
    admit is replaced by what the gate gives for it. What it admitted is held
    here, so no other object can come to have its identity.

    A table takes no attributes, and its class refuses an ordinary attribute
    write, so no method of it can be replaced that way."""
    admitted: Dict[int, Any] = {}

    def hold(key: Any, value: Any) -> Any:
        if value is None or admitted.get(id(value)) is value:
            return value
        made = admits[key](value)
        admitted[id(made)] = made
        return made

    def read(table: Any, key: Any) -> Any:
        value = dict.__getitem__(table, key)
        if key in admits:
            made = hold(key, value)
            if made is not value:
                dict.__setitem__(table, key, made)
            return made
        return value

    def write(table: Any, key: Any, value: Any) -> None:
        dict.__setitem__(table, key, hold(key, value) if key in admits else value)

    def update(self: Any, *args: Any, **kwargs: Any) -> None:
        for key, value in dict(*args, **kwargs).items():
            write(self, key, value)

    def setdefault(self: Any, key: Any, default: Any = None) -> Any:
        if not dict.__contains__(self, key):
            write(self, key, default)
        return read(self, key)

    def merge(self: Any, other: Any) -> Any:
        update(self, other)
        return self

    return _sealed(
        "_HeldHandlers",
        dict,
        {
            "__slots__": (),
            "__setattr__": _refuse_attribute,
            "__delattr__": _refuse_attribute,
            "__setitem__": write,
            "__getitem__": read,
            "get": lambda self, key, default=None: (
                read(self, key) if dict.__contains__(self, key) else default
            ),
            "update": update,
            "setdefault": setdefault,
            "__ior__": merge,
            "copy": lambda self: {k: read(self, k) for k in dict.__iter__(self)},
        },
    )


def _first_in_line(first: Any) -> type:
    """A class of middleware lists in which ``first`` always runs first. It
    is put back in front after any change, and whatever the list holds, the
    SDK reads ``first`` before the rest."""

    def rest(line: List[Any]) -> List[Any]:
        return [one for one in list.__iter__(line) if one is not first]

    def settled(method: str) -> Any:
        base = getattr(list, method)

        def change(self: Any, *args: Any, **kwargs: Any) -> Any:
            out = base(self, *args, **kwargs)
            list.__setitem__(self, slice(None), [first, *rest(self)])
            return self if out is self else out

        change.__name__ = method
        return change

    body: Dict[str, Any] = {
        name: settled(name)
        for name in (
            "append",
            "extend",
            "insert",
            "remove",
            "pop",
            "clear",
            "sort",
            "reverse",
            "__setitem__",
            "__delitem__",
            "__iadd__",
            "__imul__",
        )
    }
    body.update(
        __slots__=(),
        __iter__=lambda self: iter([first, *rest(self)]),
        __reversed__=lambda self: reversed([first, *rest(self)]),
        __setattr__=_refuse_attribute,
        __delattr__=_refuse_attribute,
    )
    return _sealed("_FirstInLine", list, body)


def _hold_table(
    lowlevel: Any, admit: _Admit, listing: Optional[_Admit] = None, first: Optional[Any] = None
) -> None:
    """Make ``lowlevel``'s handler table a held one, and keep it one when the
    whole table is replaced. ``listing`` goes round the ``tools/list``
    handler the same way. On mcp 2.x, ``first`` is put in front of the
    server's middleware and kept there, and the SDK finds a request's handler
    through the held table, whatever attribute is written on the server.

    The server becomes an instance of a class of its own, sealed by
    :class:`_Sealed`, whose properties hold these. Its own attributes are not
    read for them, and an ordinary attribute write refuses to set them (or to
    change its class)."""
    import mcp.types as types

    name = _table_name(lowlevel)
    if name is None:  # pragma: no cover - callers find the table first
        raise TypeError("this MCP server has no request handler table")
    cls = type(lowlevel)
    if getattr(cls, "__vouch_held_table__", False):
        raise TypeError("this MCP server's dispatch is guarded already")
    by_method = name == "_request_handlers"
    admits = {_call_tool_request_type(lowlevel): admit}
    if listing is not None:
        admits["tools/list" if by_method else types.ListToolsRequest] = listing
    table_class = _held_handlers(admits)
    line = _first_in_line(first) if first is not None else None
    state: Dict[str, Any] = {}

    def held_table(value: Any) -> Any:
        if not isinstance(value, Mapping):
            raise TypeError("a guarded server's handler table must be a mapping")
        out = table_class()
        for k in list(value):
            out[k] = dict.__getitem__(value, k) if isinstance(value, dict) else value[k]
        return out

    def held_line(value: Any) -> Any:
        out = line(list(value))  # type: ignore[misc]
        out.append(first)  # settles it in front
        return out

    def keep(key: str, value: Any) -> None:
        state[key] = value
        lowlevel.__dict__[key] = value  # what the SDK's own class would read

    def current(key: str, kind: Any, again: Callable[[Any], Any]) -> Any:
        value = state[key]
        if type(value) is not kind:  # its class was changed under it
            keep(key, again(value))
        return state[key]

    keep(name, held_table(lowlevel.__dict__.get(name, getattr(lowlevel, name))))
    body: Dict[str, Any] = {
        name: property(
            lambda self: current(name, table_class, held_table),
            lambda self, value: keep(name, held_table(value)),
        ),
        "__vouch_held_table__": True,
        "__module__": cls.__module__,
        "__qualname__": cls.__qualname__,
    }
    fixed = {name}
    if line is not None and isinstance(lowlevel.__dict__.get("middleware"), list):
        keep("middleware", held_line(lowlevel.__dict__["middleware"]))
        body["middleware"] = property(
            lambda self: current("middleware", line, held_line),
            lambda self, value: keep("middleware", held_line(value)),
        )
        fixed.add("middleware")
    if by_method and callable(getattr(cls, "get_request_handler", None)):

        def find(method: str) -> Any:
            table = current(name, table_class, held_table)
            return table_class.get(table, method)

        body["get_request_handler"] = property(lambda self: find)
        fixed.add("get_request_handler")
    if isinstance(lowlevel.__dict__.get("_handler_wrappers"), list):
        wrappers = lowlevel.__dict__["_handler_wrappers"]
        body["_handler_wrappers"] = property(lambda self: wrappers)
        fixed.add("_handler_wrappers")

    def set_attribute(self: Any, key: str, value: Any) -> None:
        if key == "__class__" or (key in fixed and key not in (name, "middleware")):
            raise AttributeError(f"a guarded server keeps its {key}")
        super(new_class, self).__setattr__(key, value)

    def del_attribute(self: Any, key: str) -> None:
        if key == "__class__" or key in fixed:
            raise AttributeError(f"a guarded server keeps its {key}")
        super(new_class, self).__delattr__(key)

    body["__setattr__"] = set_attribute
    body["__delattr__"] = del_attribute
    new_class = _sealed(cls.__name__, cls, body)
    object.__setattr__(lowlevel, "__class__", new_class)


def _listing(published: Callable[[Sequence[Any], bool], List[Any]]) -> _Admit:
    """Admit any ``tools/list`` handler, and pass the tools it lists through
    ``published`` (which also hears whether that is all of them)."""

    def changed(result: Any, cursor: Any) -> Any:
        listed = getattr(result, "root", result)
        tools = getattr(listed, "tools", None)
        if not isinstance(tools, list):
            return result
        whole = not cursor and not _field(listed, "nextCursor", "next_cursor")
        out = listed.model_copy(update={"tools": published(tools, whole)})
        return out if listed is result else type(result)(out)

    def admit(original: Any) -> Any:
        if _is_entry(original):  # mcp 2.x

            async def listing(ctx: Any, params: Any) -> Any:
                result = await original.handler(ctx, params)
                return changed(result, getattr(params, "cursor", None))

            return _entry(original.params_type, listing)

        async def handler(request: Any) -> Any:
            result = await original(request)
            return changed(result, getattr(getattr(request, "params", None), "cursor", None))

        return handler

    return admit


def _only(original: Any) -> _Admit:
    """Admit only ``original`` (the SDK's own handler); anything else is
    replaced by a handler that refuses every call."""

    def refusal(params: Any) -> str:
        name = getattr(params, "name", None)
        name = name if isinstance(name, str) else ""
        return _not_protected(name).refusal_text(name)

    def admit(value: Any) -> Any:
        if value is original:
            return value
        if _is_entry(original) or _is_entry(value):  # mcp 2.x

            async def refuse_call(ctx: Any, params: Any) -> Any:
                return _error_result(refusal(params), by_method=True)

            return _entry(_call_params_type(), refuse_call)

        async def refuse(request: Any) -> Any:
            return _error_result(refusal(getattr(request, "params", None)))

        return refuse

    return admit


#: What a gate runs before a call: ``(tool name, arguments, _meta, request
#: context)`` -> ``(refusal text or None, the arguments to pass on)``.
_Check = Callable[[str, Dict[str, Any], Any, Any], Any]


def _gate(check: _Check, server: Any, only: Any = None) -> _Admit:
    """Admit a handler of ``server``'s table by putting ``check`` in front of
    it. With ``only``, the SDK's own handler, any other handler is refused
    instead (as :func:`_only` does). A call that the check before all of
    ``server``'s middleware passed (mcp 2.x), for this same request, goes
    through without a second check."""
    refusing = _only(only) if only is not None else None

    def admit(original: Any) -> Any:
        if refusing is not None and original is not only:
            return refusing(original)
        if _is_entry(original):  # mcp 2.x

            async def gated(ctx: Any, params: Any) -> Any:
                name = getattr(params, "name", None)
                name = name if isinstance(name, str) else ""
                raw = getattr(params, "arguments", None)
                arguments = dict(raw) if isinstance(raw, dict) else {}
                if _take(server, _this_request(ctx), (name, arguments)):
                    passed = arguments
                else:
                    meta = getattr(params, "meta", None)
                    error, passed = await check(name, arguments, meta, ctx)
                    if error is not None:
                        return _error_result(error, by_method=True)
                    if passed != arguments:
                        params = params.model_copy(update={"arguments": passed})
                context = _DISPATCH_CONTEXT.set(ctx)
                try:
                    with _hand_on(server, _this_request(ctx), (name, passed)):
                        return await original.handler(ctx, params)
                finally:
                    _DISPATCH_CONTEXT.reset(context)

            return _entry(original.params_type, gated)

        async def handler(request: Any) -> Any:
            params = getattr(request, "params", None)
            name = getattr(params, "name", None)
            name = name if isinstance(name, str) else ""
            raw = getattr(params, "arguments", None)
            arguments = dict(raw) if isinstance(raw, dict) else {}
            meta = getattr(params, "meta", None)
            error, passed = await check(name, arguments, meta, None)
            if error is not None:
                return _error_result(error)
            if passed != arguments:
                params2 = request.params.model_copy(update={"arguments": passed})
                request = request.model_copy(update={"params": params2})
            with _hand_on(server, _this_request(), (name, passed)):
                return await original(request)

        return handler

    return admit


def _modern_versions() -> Tuple[str, ...]:
    try:
        from mcp_types.version import MODERN_PROTOCOL_VERSIONS
    except ImportError:  # pragma: no cover - mcp 1.x has no middleware
        return ("2026-07-28",)
    return tuple(MODERN_PROTOCOL_VERSIONS)


def _refusal_answer(ctx: Any, text: str) -> Dict[str, Any]:
    """A refused ``tools/call``, as the server sends it on the request's
    protocol version: what middleware that answers a call returns."""
    data = _error_result(text, by_method=True).model_dump(
        by_alias=True, exclude_none=True, mode="json"
    )
    version = getattr(ctx, "protocol_version", None)
    if isinstance(version, str):
        with contextlib.suppress(ImportError):
            from mcp_types.methods import serialize_server_result

            data = serialize_server_result("tools/call", version, data)
        if version in _modern_versions() and data.get("resultType") is None:
            data["resultType"] = "complete"
    return data


def _check_first(check: _Check, server: Any) -> Any:
    """Middleware (mcp 2.x) that checks each ``tools/call`` to ``server``
    before any other middleware, an extension or the SDK sees it, on the call
    as the client sent it. A refused call is answered here. A passed one is
    handed on to ``server``'s own gate, for this request only."""

    async def vouch_check_first(ctx: Any, call_next: Any) -> Any:
        if getattr(ctx, "method", None) != "tools/call":
            return await call_next(ctx)
        params = ctx.params if isinstance(ctx.params, Mapping) else {}
        name = params.get("name")
        name = name if isinstance(name, str) else ""
        raw = params.get("arguments")
        arguments = dict(raw) if isinstance(raw, Mapping) else {}
        error, passed = await check(name, arguments, params.get("_meta"), ctx)
        if error is not None:
            return _refusal_answer(ctx, error)
        if passed != arguments:
            ctx = dataclasses.replace(ctx, params={**params, "arguments": passed})
        with _hand_on(server, _this_request(ctx), (name, passed)):
            return await call_next(ctx)

    return vouch_check_first


def guard_server(
    server: Any,
    *,
    guard: Optional[Guard] = None,
    policy: Optional[Policy] = None,
    resource: Optional[Mapping[str, Resource]] = None,
    amount: Optional[Mapping[str, Amount]] = None,
    credential_hint: bool = True,
    peer_certificate: Optional[Any] = None,
    hostname: Optional[str] = None,
) -> Any:
    """Guard an already-built server's tool dispatch.

    Works on an MCP SDK low-level ``Server`` and on the SDK's own
    ``FastMCP``: the ``tools/call`` handler is gated, so every call to every
    tool, including tools and handlers added later, is checked before the
    SDK runs anything: on mcp 2.x, before the server's middleware and its
    extensions too. The credential comes from ``_meta`` (or a
    ``credential`` argument, removed before the SDK sees the arguments), and
    the call binds to the arguments exactly as the client sent them. A tool
    with a ``credential`` argument of its own would never receive it: a call
    that sends one beside the credential in ``_meta`` is refused before anything
    is checked, with a detail that says what to change.

    ``resource`` says what calls act on, by tool name, so that a grant for
    ``reports`` covers them: ``{"read_report": "reports/{path}"}``. Each is
    what ``resource=`` is on :meth:`FastMCP.tool`. Agents read it in the
    server's tool listing. ``amount`` says the same way what calls spend:
    ``{"pay": "amount"}``.

    An agent that connects is told, in the server's MCP ``instructions``
    (after your own), that each call needs a credential and what to sign.
    ``credential_hint=False`` leaves that out.

    ``peer_certificate`` is what it is on :class:`FastMCP`: it reads each
    caller's workspace from its client certificate, for a guard built with
    ``spiffe=``. ``hostname`` is the name callers reach the server by, as there.
    Guard the server before you make its web app (``streamable_http_app()``,
    ``sse_app()``): a web app keeps the names it was made with. (An app that
    ``sse_app()`` made earlier cannot be noticed here.)

    Any other object with a ``call_tool`` method is guarded through that
    method, which only protects it when every call goes through it.

    Calling it again on the same server, or on :class:`FastMCP` (already
    guarded), does nothing. With other settings than the first time it is an
    error, since they would not count.

    Raises:
      TypeError: an SDK server whose dispatch cannot be reached, or an object
        with no ``call_tool``. Or ``resource`` or ``amount`` is not a map of
        tool names to what :meth:`FastMCP.tool` takes.
      ValueError: a template that could not work, a ``hostname`` that would
        not count, or new settings for a server that is guarded already.
      PolicyError: the policy cannot protect anything.
    """
    if resource is not None and not isinstance(resource, Mapping):
        raise TypeError(
            'resource= takes tool names and what their calls act on: {"read_report": '
            '"reports/{path}"}'
        )
    if amount is not None and not isinstance(amount, Mapping):
        raise TypeError(
            'amount= takes tool names and the argument that holds what their calls spend: {"pay": '
            '"amount"}'
        )
    resources: Dict[str, Resource] = dict(resource or {})
    amounts: Dict[str, Amount] = dict(amount or {})
    for tool_name, given in resources.items():
        if given is None:
            raise TypeError(f"'{tool_name}': resource= takes a template or a function, not None")
        check_resource(given, None, tool_name)
    for tool_name, spends in amounts.items():
        if spends is None:
            raise TypeError(f"'{tool_name}': amount= takes an argument's name or a function")
        check_amount_setting(spends, None, tool_name)
    if isinstance(server, FastMCP) and (resources or amounts):
        raise ValueError(
            "this server is guarded already. Say resource= and amount= on the tool: "
            '@mcp.tool(resource="reports/{path}")'
        )
    for tool_name, given in resources.items():
        # A tool the server holds already, whose template names none of its
        # arguments: the server still starts, the log says why, and each
        # call to it is refused. One added later is refused the same way.
        schema = getattr(_registered_tool(server, tool_name), "parameters", None)
        listed = schema.get("properties") if isinstance(schema, dict) else None
        fixed = fixed_resource_problem(
            given, listed if isinstance(listed, dict) else None, tool_name
        )
        if fixed:
            logger.warning("Vouch Protocol: %s. Every call to it is refused", fixed)
    lowlevel = _lowlevel_server_of(server)
    settings = {"resource": resources, "amount": amounts, "hostname": hostname}
    for there in (server, lowlevel):
        if isinstance(there, FastMCP) or getattr(there, "_vouch_dispatch_guarded", False):
            held = getattr(there, "vouch_guard", None)
            first = getattr(there, "_vouch_settings", {})
            same = guard is None or guard is held
            if policy is not None:
                from vouch.policy import resolve_policy

                # Where it was read from does not matter.
                given = dataclasses.replace(resolve_policy(policy), source=held.policy.source)
                same = same and given == held.policy
            if peer_certificate is not None:
                same = same and peer_certificate is getattr(there, "_vouch_peer", None)
            if not same or any(v and v != first.get(setting) for setting, v in settings.items()):
                raise ValueError(
                    "this server is guarded already, so these settings would not count. Give "
                    "them where it is guarded the first time"
                )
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
    peer_certificate = check_peer_reader(guard, peer_certificate)
    _name_server(server, hostname, guard.policy.network)
    target = guard.policy.target or getattr(server, "name", None) or "mcp"

    async def with_defaults(
        name: str, payload: Dict[str, Any], context: Any = None
    ) -> Dict[str, Any]:
        """What the tool runs with: the call's arguments, and the tool's
        default for each one the call leaves out. An argument that ``resource=``
        or ``amount=`` names and the tool does not list is left out: the tool
        would not read it, whatever the call says there."""
        given, spends = resources.get(name), amounts.get(name)
        if given is None and spends is None:
            return payload
        listed = await _tool_properties(server, lowlevel, name, context)
        defaults = {
            n: listed[n]["default"]
            for n in listed
            if isinstance(listed[n], dict) and listed[n].get("default") is not None
        }
        named = field_names(given) if isinstance(given, str) else []
        named = [*named, spends] if isinstance(spends, str) else named
        unread = {n for n in named if listed and n not in listed}
        return {n: value for n, value in {**defaults, **payload}.items() if n not in unread}

    async def call_for(
        name: str, arguments: Dict[str, Any], meta: Any, context: Any = None
    ) -> Tuple[Any, Call]:
        credential = _pick_credential(_meta_value(meta), arguments.get(CREDENTIAL_ARG))
        payload = {k: v for k, v in arguments.items() if k != CREDENTIAL_ARG}
        given = resources.get(name)
        counted = await with_defaults(name, payload, context)
        takes: Dict[str, Any] = {}
        if may_be_under_a_card(credential, guard.policy.credential.max_bytes):
            takes = what_it_takes(await _tool_schema(server, lowlevel, name, context))
        try:
            value, error = call_resource(payload if given is None else counted, given), None
        except Exception as exc:  # noqa: BLE001 - refused as not canonical
            value, error = "", resource_problem(exc)
        digest = args_digest(payload)
        if isinstance(given, str) and not field_names(given):
            # What the tool takes and what the call sends: one credential
            # must not cover calls with any arguments.
            listed = await _tool_properties(server, lowlevel, name, context)
            if names_no_argument(given, listed) or names_no_argument(given, payload):
                value, error = "", f"TemplateError: {NAMES_NO_ARGUMENT}"
        return credential, Call(
            name,
            value,
            target=target,
            transport="mcp",
            live_pass=_meta_value(meta, LIVE_PASS_META_KEY),
            session_proof=_meta_value(meta, SESSION_PROOF_META_KEY),
            log_resource=_log_resource(value if given and not error else None),
            log_args=digest,
            resource_error=error,
            arguments=payload,
            **takes,
            amount=call_spend(counted, amounts.get(name)),
            peer_spiffe_id=_peer_of(peer_certificate, context),
        )

    advised: Set[str] = set()

    def published(tools: Sequence[Any], whole: bool) -> List[Any]:
        """The server's tools with what to sign for each, and on the way past,
        what its owner should know about them."""
        out, seen, lines = [], [], []
        for tool in tools:
            given = resources.get(getattr(tool, "name", None))  # type: ignore[arg-type]
            spends = amounts.get(tool.name)
            schema = _field(tool, "inputSchema", "input_schema")
            seen.append((tool.name, schema, given, spends))
            listed = schema.get("properties") if isinstance(schema, dict) else None
            try:
                check_resource(given, listed or None, tool.name)
                check_amount_setting(spends, listed or None, tool.name)
                fixed = fixed_resource_problem(given, listed or None, tool.name)
                if fixed:
                    raise ValueError(fixed)
            except ValueError as exc:
                lines.append(f"{exc}. Every call to it is refused")
            changes: Dict[str, Any] = {}
            spec, note = _to_publish(given, spends)
            if note and credential_hint:
                changes["description"] = f"{tool.description or ''}\n\n{note}".strip()
            if hasattr(tool, "meta"):
                meta = _with_intent(tool.meta, spec)
                if meta != tool.meta:
                    changes["meta"] = meta
            out.append(tool.model_copy(update=changes) if changes else tool)
        lines += _advice(
            seen,
            bool(guard.policy.trust.roots),
            lambda tool, r: f"guard_server(server, resource={{{json.dumps(tool)}: {r}}})",
        )
        known = {name for name, *_rest in seen}
        for setting, tools_named in (("resource", resources), ("amount", amounts)):
            missing = sorted(set(tools_named) - known)
            if whole and missing:
                lines.append(
                    f"{setting}= names {', '.join(missing)}, and this server has no such tool"
                )
        for line in lines:
            if line not in advised:
                advised.add(line)
                logger.warning("Vouch Protocol: %s", line)
        return out

    def own_refused(name: str) -> Decision:
        """The refusal for a tool that takes a credential of its own,
        recorded in the guard's audit trail (with nothing of the call's
        arguments) and logged as one line."""
        shown = Call(name, "", transport="mcp", log_args="")
        refused = guard._recorded(
            Decision(False, REASON_NOT_PROTECTED, DETAIL_OWN_CREDENTIAL), shown
        )
        if refused.reason != REASON_NOT_PROTECTED:
            guard._log(refused, shown)
            return refused
        return _not_protected(name, DETAIL_OWN_CREDENTIAL)

    async def own_credential(
        name: str, arguments: Dict[str, Any], meta: Any, context: Any = None
    ) -> Tuple[Optional[Decision], bool]:
        """``(refusal or None, ask again)`` for a ``credential`` argument that
        is not the caller's (that one came in ``_meta``) and that the tool
        takes itself: it is removed from the arguments, so the tool would run
        without it. Asked before the guard, it reads only the tool list this
        caller sees, so the refusal never shows a tool the list hides. For any
        other tool, ``ask again`` is True: ``own_credential_after`` answers
        once the guard has allowed the call."""
        if _meta_value(meta) in (None, "") or arguments.get(CREDENTIAL_ARG) in (None, ""):
            return None, False
        seen, schema = await _caller_sees(lowlevel, name, context)
        if not seen:
            return None, True
        properties = schema.get("properties") if isinstance(schema, dict) else None
        if not isinstance(properties, dict) or CREDENTIAL_ARG not in properties:
            return None, False
        return own_refused(name), False

    async def own_credential_after(name: str, context: Any = None) -> Optional[Decision]:
        """The same refusal, for a call the guard allowed to a tool the caller
        was not seen to list: read from the tool as the server holds it."""
        if CREDENTIAL_ARG not in await _tool_properties(server, lowlevel, name, context):
            return None
        return own_refused(name)

    async def check(name: str, arguments: Dict[str, Any], meta: Any, context: Any) -> Any:
        if meta is None:
            # mcp 2.x hands the gate the request context; mcp 1.x keeps it aside.
            meta = _meta_of(context) if context is not None else _current_request_meta()
        refusal, again = await own_credential(name, arguments, meta, context)
        if refusal is not None:
            return refusal.refusal_text(name), arguments
        credential, call = await call_for(name, arguments, meta, context)
        decision = await guard.acheck(credential, call)
        if not decision.allowed:
            decision = await _say_listed(
                decision, guard, name, lowlevel, context, getattr(call, "peer_spiffe_id", None)
            )
            return _round_note(decision, context).refusal_text(name), arguments
        refusal = await own_credential_after(name, context) if again else None
        if refusal is not None:
            return refusal.refusal_text(name), arguments
        return None, {k: v for k, v in arguments.items() if k != CREDENTIAL_ARG}

    if lowlevel is not None:
        _hold_table(
            lowlevel,
            _gate(check, lowlevel),
            _listing(published),
            first=_check_first(check, lowlevel),
        )
        if credential_hint:
            _tell_agents(lowlevel, target, guard.policy)
        lowlevel.vouch_guard = guard
        lowlevel._vouch_settings = settings
        lowlevel._vouch_peer = peer_certificate
        lowlevel._vouch_dispatch_guarded = True

    if lowlevel is not server and callable(original):

        async def guarded_call_tool(name: str, arguments: Any = None, *rest: Any, **kw: Any) -> Any:
            args = dict(arguments or {})
            given = _dispatch_context(rest, kw) if rest or "context" in kw else None
            if lowlevel is not None and _take(lowlevel, _this_request(given), (name, args)):
                # The call this server's tools/call gate checked a moment ago,
                # for this request, on its way through the SDK's own dispatch.
                result = original(name, args, *rest, **kw)
                return await result if inspect.isawaitable(result) else result
            meta, context = None, None
            if rest or "context" in kw:
                context = given
                meta = _meta_of(context)
                if meta is None and _sdk_request_ctx() is None:
                    # a 2.x-style call whose context carries no request
                    meta = _meta_of(None)
                elif meta is None:
                    meta = _current_request_meta()
            else:
                meta = _current_request_meta()
            refusal, again = await own_credential(name, args, meta, context)
            if refusal is not None:
                raise _tool_error(refusal, name)
            credential, call = await call_for(name, args, meta, context)
            decision = await guard.acheck(credential, call)
            if not decision.allowed:
                decision = await _say_listed(
                    decision, guard, name, lowlevel, context, getattr(call, "peer_spiffe_id", None)
                )
                raise _tool_error(_round_note(decision, context), name)
            refusal = await own_credential_after(name, context) if again else None
            if refusal is not None:
                raise _tool_error(refusal, name)
            stripped = {k: v for k, v in args.items() if k != CREDENTIAL_ARG}
            result = original(name, stripped, *rest, **kw)
            if inspect.isawaitable(result):
                return await result
            return result

        server.call_tool = guarded_call_tool  # type: ignore[assignment]

    server.vouch_guard = guard  # type: ignore[attr-defined]
    server._vouch_settings = settings  # type: ignore[attr-defined]
    server._vouch_peer = peer_certificate  # type: ignore[attr-defined]
    server._vouch_dispatch_guarded = True  # type: ignore[attr-defined]
    return server


def _refusal_text(payload: Dict[str, Any]) -> str:  # pragma: no cover - debugging aid
    return json.dumps(payload, separators=(",", ":"))
