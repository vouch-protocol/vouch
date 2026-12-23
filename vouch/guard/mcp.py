"""MCP adapter: every tool checks a credential before it runs.

``FastMCP`` is a drop-in replacement for the MCP SDK's ``FastMCP`` (``MCPServer``
on mcp 2.x) in which **every registered tool is guarded by default**, however
it is registered (``@mcp.tool()``, ``mcp.add_tool(fn)``, ``FastMCP(tools=[...])``)::

    from vouch.guard.mcp import FastMCP       # was: from mcp.server.fastmcp import FastMCP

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
SessionVoucher travels in ``_meta`` under ``com.vouch-protocol/session-voucher``.

A call binds to the tool name and, by default, the JCS of every argument the
tool receives (as the client sent them, or with defaults filled in). ``resource=``
on a tool says what the call acts on instead, as a path a grant can cover and a
rule can match: ``@mcp.tool(resource="reports/{path}")``. The server tells agents
about it.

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
import dataclasses
import functools
import importlib
import inspect
import json
import logging
import typing
import unicodedata
import weakref
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from vouch import _wrapped
from vouch._template import FIELD, Resource, check_resource, field_names
from vouch.exceptions import PolicyError
from vouch.policy import Policy, load_policy
from vouch.verifier import showable_did

from vouch.guard._engine import (
    DETAIL_OWN_CREDENTIAL,
    REASON_NOT_PROTECTED,
    Call,
    Decision,
    Guard,
)
from vouch.guard._peer import check_peer_reader
from vouch.guard.function import ALREADY_GUARDED
from vouch.guard._resource import (
    CREDENTIAL_ARG,
    CREDENTIAL_META_KEY,
    INTENT_META_KEY,
    SESSION_VOUCHER_META_KEY,
    Amount,
    args_digest,
    call_resource,
    call_spend,
    check_amount_setting,
    resource_problem,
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


#: The arguments of the tool call being dispatched, as the client sent them:
#: ``[(the guarded function it is for, arguments)]``, taken out by that
#: function's check. Empty when the tool that was called is not guarded, so
#: nothing it goes on to call can be checked against them.
_SENT: "contextvars.ContextVar[List[Tuple[Any, Dict[str, Any]]]]" = contextvars.ContextVar(
    "vouch_mcp_sent_arguments"
)


def _sent_arguments(served: Any) -> Optional[Dict[str, Any]]:
    held = _SENT.get(None)
    if held and held[0][0] is served:
        return held.pop()[1]
    return None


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


def _http_scope(context: Any = None) -> Any:
    """The ASGI scope of the web request the current call came in, or None: a
    call over stdio has none. A tool that calls another server in the same
    process does so for whoever called it, so that call has the same scope.

    Args:
      context: an SDK ``Context`` the tool was given, if any.
    """
    try:
        if context is not None:
            inside = getattr(context, "request_context", None)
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
    payload = decision.refusal_text(name)
    try:
        from mcp.server.mcpserver.exceptions import ToolError  # mcp >= 2.0
    except ImportError:
        try:
            from mcp.server.fastmcp.exceptions import ToolError  # type: ignore[no-redef]
        except ImportError:  # pragma: no cover
            return PermissionError(payload)
    return ToolError(payload)


def _not_protected(name: str, detail: Optional[str] = None) -> Decision:
    shown = f"{REASON_NOT_PROTECTED} ({detail})" if detail else REASON_NOT_PROTECTED
    logger.warning("DENY   -  %s  -  %s", name, shown)
    return Decision(False, REASON_NOT_PROTECTED, detail)


# -- what the server tells an agent when it connects -----------------------------


#: The most the text below may take of a server's instructions.
_MAX_INSTRUCTIONS = 512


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
        super().__init__(*args, **kwargs)
        _name_server(self, hostname, built.policy.network)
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
        # Only the SDK's own tools/call handler may serve this server: it
        # routes every call through call_tool() below, and so through the
        # tool wrappers. Any other handler written into the table later is
        # refused, however it is written.
        lowlevel = _lowlevel_server_of(self)
        if lowlevel is not None:
            original = _handlers(lowlevel).get(_call_tool_request_type())
            _hold_table(lowlevel, _only(original))
        if credential_hint:
            _tell_agents(self, self._vouch_target, self._vouch_guard.policy)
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

        Put other decorators on the function first, under this one. The
        function your code holds afterwards is guarded too: called directly,
        it takes the credential as ``credential=``.

        Raises:
          ValueError: the function is guarded already (by
            ``vouch.guard.require``, or with a decorator around its guard). A
            second check would find the credential used. Or it has a
            ``credential`` argument of its own: the guard reads the caller's
            credential there. Or the ``resource`` template or ``amount`` names
            something that is not one of its arguments.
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
        """Say in the tool's listing what resource to sign, when ``resource=``
        is a template: in its ``_meta`` for programs, and in its description
        for an agent that reads (unless ``credential_hint=False``)."""
        mark = _wrapped.own_mark(served, _wrapped.REGISTERED)
        tool = next((t for t in self._vouch_tools() if getattr(t, "fn", None) is served), None)
        if tool is None or mark is None:
            return
        spec, note = _to_publish(mark.facts["resource"], mark.facts["amount"])
        if spec and hasattr(tool, "meta"):
            tool.meta = {INTENT_META_KEY: spec, **(tool.meta or {})}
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

    async def call_tool(self, name: str, arguments: Dict[str, Any], *args: Any, **kwargs: Any):  # type: ignore[override]
        """The SDK's dispatch, refusing any tool that bypassed the guard."""
        held: List[Tuple[Any, Dict[str, Any]]] = []
        for tool in self._vouch_tools():
            if getattr(tool, "name", None) != name:
                continue
            fn = getattr(tool, "fn", None)
            if not self._vouch_owns(fn):
                raise _tool_error(_not_protected(name), name)
            held = [(fn, dict(arguments or {}))]
        sent = _SENT.set(held)
        try:
            if not _CONTEXT_IN_CALL_TOOL:
                return await super().call_tool(name, arguments, *args, **kwargs)
            token = _DISPATCH_CONTEXT.set(_dispatch_context(args, kwargs))
            try:
                return await super().call_tool(name, arguments, *args, **kwargs)
            finally:
                _DISPATCH_CONTEXT.reset(token)
        finally:
            held.clear()  # for a task the tool left running
            _SENT.reset(sent)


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
    that reads."""
    given = {"resource": resource, "amount": amount}
    spec = {name: value for name, value in given.items() if isinstance(value, str)}
    notes = [] if resource is None else [_resource_note(resource)]
    if amount is not None:
        named = isinstance(amount, str)
        of = f"its argument {json.dumps(amount, ensure_ascii=False)}" if named else "what it spends"
        notes.append(f"State amount = {of} in what you sign.")
    return spec, " ".join(notes)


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
    """The JSON types an argument's schema allows. ``whole`` is the tool's."""
    if not isinstance(schema, dict) or depth > 8:
        return set()
    own = schema.get("type")
    found = {own} if isinstance(own, str) else set(own or ())
    shared = str(schema.get("$ref", "")).replace("#/$defs/", "", 1)  # an Enum, say
    elsewhere = [(whole.get("$defs") or {}).get(shared)] if shared else []
    for choice in (*schema.get("anyOf", ()), *schema.get("oneOf", ()), *elsewhere):
        found |= _types(choice, whole, depth + 1)
    return found


def _fits_a_template(name: str, schema: Any, whole: Dict[str, Any], null: bool = False) -> bool:
    """Whether every call fills ``{name}``: the argument is text, a number, or
    true or false (or ``null``, when that is fine), and is there in each call or
    has a default."""
    types = _types(schema, whole) - ({"null"} if null else set())
    there = name in (whole.get("required") or ()) or schema.get("default") is not None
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
            if example is None or (fields and len(example) == 1):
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


def _log_resource(value: Optional[str], payload: Dict[str, Any]) -> str:
    """What the log shows a call for: what it acts on, when the tool says, and
    a digest of its arguments."""
    digest = args_digest(payload)
    return f"{value} {digest}" if value and len(value) <= 128 and value.isprintable() else digest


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
    which never reaches ``fn``. The signed resource covers every argument
    ``fn`` receives once the SDK has filled in defaults, except the credential
    and an SDK ``Context`` parameter.

    They are one function for an async tool. For a plain one the SDK gets an
    async function, so a check that waits never holds up the server's event
    loop, and the developer's code keeps a plain one, so calling it directly
    still returns a value."""
    context_name = _context_parameter(fn)
    check_resource(resource_fn, _argument_names(fn), tool_name)
    check_amount_setting(amount, _argument_names(fn), tool_name)

    def prepare(
        args: Sequence[Any],
        kwargs: Dict[str, Any],
        sent: Optional[Dict[str, Any]] = None,
        direct: bool = False,
    ) -> Tuple[Dict[str, Any], Any, Call]:
        bound = _bind(fn, args, kwargs)
        context = bound.get(context_name) if context_name else None
        checked = {k: v for k, v in bound.items() if k != context_name}
        if direct and context is None and not _in_request():
            meta = None  # called from the developer's own code: no request to read
        else:
            meta = _request_meta(context)
        peer = _peer_of(peer_certificate, context)
        credential = _pick_credential(_meta_value(meta), checked.get(CREDENTIAL_ARG))
        voucher = _meta_value(meta, SESSION_VOUCHER_META_KEY)
        payload = {k: v for k, v in checked.items() if k != CREDENTIAL_ARG}
        as_sent = None
        try:
            value = call_resource(payload, resource_fn)
            if sent is not None and resource_fn is None:
                as_sent = call_resource(sent)
            error = None
        except Exception as exc:  # noqa: BLE001 - refused as not canonical
            value, error = "", resource_problem(exc)
        shown = _log_resource(value if resource_fn is not None and not error else None, payload)
        call = Call(
            tool_name,
            value,
            target=target,
            transport="mcp",
            session_voucher=voucher,
            log_resource=shown,
            resource_error=error,
            resource_as_sent=as_sent,
            amount=call_spend(payload, amount),
            peer_spiffe_id=peer,
        )
        return bound, credential, call

    asynchronous = _is_async(fn)

    @functools.wraps(fn)
    async def served(*args: Any, **kwargs: Any) -> Any:
        bound, credential, call = prepare(args, kwargs, _sent_arguments(served))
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

    held: Any = served if asynchronous else direct
    for wrapper in (served,) if asynchronous else (served, direct):
        _attach_credential_parameter(wrapper, fn)
        _wrapped.mark(
            wrapper, _wrapped.REGISTERED, fn, resource=resource_fn, amount=amount, guarded=True
        )
    return served, held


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


async def _tool_properties(server: Any, lowlevel: Any, name: str) -> Dict[str, Any]:
    """The arguments a tool's published schema lists, by name."""
    get_tool = getattr(getattr(server, "_tool_manager", None), "get_tool", None)
    tool = get_tool(name) if callable(get_tool) else None
    schema = getattr(tool, "parameters", None)
    if tool is None:
        lookup = getattr(lowlevel, "_get_cached_tool_definition", None)
        if not callable(lookup):
            return {}
        try:
            schema = getattr(await lookup(name), "inputSchema", None)
        except Exception:  # noqa: BLE001 - the server's own listing failed
            return {}
    properties = schema.get("properties") if isinstance(schema, dict) else None
    return properties if isinstance(properties, dict) else {}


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
    """A request handler table whose ``tools/call`` entry (and any other kind
    of request in ``admits``) is always one the gate made or admitted (tracked by identity, never by an attribute a
    handler could copy). A handler written any way, or found on read, that
    the gate did not admit is replaced by what the gate gives for it."""

    def __init__(self, admits: Dict[Any, _Admit]) -> None:
        super().__init__()
        self._vouch_admits = admits
        self._vouch_admitted: "weakref.WeakSet[Any]" = weakref.WeakSet()

    def _vouch_hold(self, key: Any, value: Any) -> Any:
        if value is None:
            return value
        try:
            if value in self._vouch_admitted:
                return value
        except TypeError:
            pass
        held = self._vouch_admits[key](value)
        self._vouch_admitted.add(held)
        return held

    def __setitem__(self, key: Any, value: Any) -> None:
        if key in self._vouch_admits:
            value = self._vouch_hold(key, value)
        dict.__setitem__(self, key, value)

    def __getitem__(self, key: Any) -> Any:
        value = dict.__getitem__(self, key)
        if key in self._vouch_admits:
            held = self._vouch_hold(key, value)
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


def _hold_table(lowlevel: Any, admit: _Admit, listing: Optional[_Admit] = None) -> None:
    """Make ``lowlevel``'s handler table a :class:`_HeldHandlers`, and keep
    it one when the whole table is replaced (the attribute is held by a
    per-instance class property). ``listing`` goes round the ``tools/list``
    handler the same way."""
    import mcp.types as types

    admits = {_call_tool_request_type(): admit}
    if listing is not None:
        admits[types.ListToolsRequest] = listing

    def held(table: Dict[Any, Any]) -> _HeldHandlers:
        out = _HeldHandlers(admits)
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


def _listing(published: Callable[[Sequence[Any], bool], List[Any]]) -> _Admit:
    """Admit any ``tools/list`` handler, and pass the tools it lists through
    ``published`` (which also hears whether that is all of them)."""

    def admit(original: Any) -> Any:
        async def handler(request: Any) -> Any:
            result = await original(request)
            listed = getattr(result, "root", result)
            tools = getattr(listed, "tools", None)
            if not isinstance(tools, list):
                return result
            cursor = getattr(getattr(request, "params", None), "cursor", None)
            whole = not cursor and not getattr(listed, "nextCursor", None)
            changed = listed.model_copy(update={"tools": published(tools, whole)})
            return changed if listed is result else type(result)(changed)

        return handler

    return admit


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
    SDK runs anything. The credential comes from ``_meta`` (or a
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

    async def with_defaults(name: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """What the tool runs with: the call's arguments, and the tool's
        default for each one the call leaves out. An argument that ``resource=``
        or ``amount=`` names and the tool does not list is left out: the tool
        would not read it, whatever the call says there."""
        given, spends = resources.get(name), amounts.get(name)
        if given is None and spends is None:
            return payload
        listed = await _tool_properties(server, lowlevel, name)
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
        counted = await with_defaults(name, payload)
        try:
            value, error = call_resource(payload if given is None else counted, given), None
        except Exception as exc:  # noqa: BLE001 - refused as not canonical
            value, error = "", resource_problem(exc)
        return credential, Call(
            name,
            value,
            target=target,
            transport="mcp",
            session_voucher=_meta_value(meta, SESSION_VOUCHER_META_KEY),
            log_resource=_log_resource(value if given and not error else None, payload),
            resource_error=error,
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
            schema = getattr(tool, "inputSchema", None)
            seen.append((tool.name, schema, given, spends))
            listed = schema.get("properties") if isinstance(schema, dict) else None
            try:
                check_resource(given, listed or None, tool.name)
                check_amount_setting(spends, listed or None, tool.name)
            except ValueError as exc:
                lines.append(f"{exc}. Every call to it is refused")
            changes: Dict[str, Any] = {}
            spec, note = _to_publish(given, spends)
            if note and credential_hint:
                changes["description"] = f"{tool.description or ''}\n\n{note}".strip()
            if spec and hasattr(tool, "meta"):
                changes["meta"] = {INTENT_META_KEY: spec, **(tool.meta or {})}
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

    async def own_credential(name: str, arguments: Dict[str, Any], meta: Any) -> Optional[Decision]:
        """The refusal for a ``credential`` argument that is not the caller's
        (that one came in ``_meta``) and that the tool takes itself: it is
        removed from the arguments, so the tool would run without it."""
        if _meta_value(meta) in (None, "") or arguments.get(CREDENTIAL_ARG) in (None, ""):
            return None
        if CREDENTIAL_ARG not in await _tool_properties(server, lowlevel, name):
            return None
        return _not_protected(name, DETAIL_OWN_CREDENTIAL)

    async def check(name: str, arguments: Dict[str, Any], meta: Any) -> Any:
        if meta is None:
            meta = _current_request_meta()
        refusal = await own_credential(name, arguments, meta)
        if refusal is not None:
            return refusal.refusal_text(name), arguments
        credential, call = await call_for(name, arguments, meta)
        decision = await guard.acheck(credential, call)
        if not decision.allowed:
            return decision.refusal_text(name), arguments
        return None, {k: v for k, v in arguments.items() if k != CREDENTIAL_ARG}

    if lowlevel is not None:
        _hold_table(lowlevel, _gate(check), _listing(published))
        if credential_hint:
            _tell_agents(lowlevel, target, guard.policy)
        lowlevel.vouch_guard = guard
        lowlevel._vouch_settings = settings
        lowlevel._vouch_peer = peer_certificate
        lowlevel._vouch_dispatch_guarded = True

    if lowlevel is not server and callable(original):

        async def guarded_call_tool(name: str, arguments: Any = None, *rest: Any, **kw: Any) -> Any:
            args = dict(arguments or {})
            meta, context = None, None
            if rest or "context" in kw:
                context = _dispatch_context(rest, kw)
                meta = _meta_of(context)
                if meta is None and _sdk_request_ctx() is None:
                    # a 2.x-style call whose context carries no request
                    meta = _meta_of(None)
                elif meta is None:
                    meta = _current_request_meta()
            else:
                meta = _current_request_meta()
            refusal = await own_credential(name, args, meta)
            if refusal is not None:
                raise _tool_error(refusal, name)
            credential, call = await call_for(name, args, meta, context)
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
    server._vouch_settings = settings  # type: ignore[attr-defined]
    server._vouch_peer = peer_certificate  # type: ignore[attr-defined]
    server._vouch_dispatch_guarded = True  # type: ignore[attr-defined]
    return server


def _refusal_text(payload: Dict[str, Any]) -> str:  # pragma: no cover - debugging aid
    return json.dumps(payload, separators=(",", ":"))
