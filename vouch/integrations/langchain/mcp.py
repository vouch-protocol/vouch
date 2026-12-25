"""Sign each MCP tool call an agent makes, and send the credential in ``_meta``.

For agents that load MCP tools with langchain-mcp-adapters. :class:`SignEachCall`
is a tool interceptor: hand it to ``load_mcp_tools`` and every tool call is
signed by the agent's key before it goes out. The credential travels in the
MCP request's ``_meta`` under ``"com.vouch-protocol/credential"``, where a
Vouch Protocol protected server reads it::

    from langchain_mcp_adapters.tools import load_mcp_tools
    from vouch.integrations.langchain.mcp import SignEachCall

    signing = SignEachCall(session, target="calendar")  # the policy's target
    tools = await load_mcp_tools(session, tool_interceptors=[signing])

A SignEachCall made with a session (or one connection config) sends every
call on that one session, so make one per server. ``MultiServerMCPClient``
hands the same interceptors to every server it connects to. Give it a
SignEachCall made with the same connection configs: each call then goes to
its own server and is signed for that server's name in the configs, or for
the target you give that server in a ``{server_name: target}`` map::

    connections = {"calendar": {...}, "notes": {...}}
    signing = SignEachCall(connections=connections, target={"calendar": "cal-prod"})
    client = MultiServerMCPClient(connections, tool_interceptors=[signing])
    tools = await client.get_tools()

The model never sees the credential and cannot choose it: it is not a tool
argument, so it is in no schema the model is shown, and the model's arguments
cannot reach ``_meta``.

``sign_tools(tools)`` from :mod:`vouch.integrations.langchain` does the same for
tools that were already loaded: it adds this interceptor to each MCP tool.

What is signed, for a call to tool ``name`` with arguments ``args``:

* ``action``: ``name``, or ``action=``.
* ``target``: ``target=``. With ``connections=``, the target ``target=``
  maps the call's server to, else the name you gave that server in the
  configs. The target is never read from the server, because a server could
  then ask for a credential that another server accepts.
* ``resource``: ``resource=``, which is a template such as
  ``"calendar/{calendar}"``, a function that takes the call's arguments (a
  dict) and returns the resource, or a ``{tool_name: template_or_function}``
  map for tools that need different resources. Else, only when you pass
  ``use_published_resource=True``, the template the server publishes for the
  tool in its listing (``_meta["com.vouch-protocol/intent"]["resource"]``),
  when that template names at least one of the call's arguments. Else the JCS
  form of ``args``, which is what a protected server expects by default.

For example, to sign ``read_file`` calls for the file they read, and every
other tool on the server by its arguments::

    SignEachCall(session, target="files", resource={"read_file": "files/{path}"})

Pass ``parent=`` (the grant the agent was handed) to sign under a delegation.
A call outside the grant is not sent: the model gets an error result instead.
So does a call whose resource cannot be filled from its arguments. These
refusals come back to the model as the tool's error text, where a plain tool
signed with ``sign_tools()`` raises :class:`SigningRefusedError`. A call with no
identity to sign it, or for another server than this SignEachCall sends to,
raises :class:`SigningRefusedError` here too.

LangChain runs each tool in a copy of the caller's context, so pass
``on_signed=`` to receive each credential outside the tool. Tools signed with
``sign_tools(tools)`` also publish it to :func:`vouch.current_credential` in the
code that called ``tool.invoke(...)`` or ``tool.ainvoke(...)``.
"""

from __future__ import annotations

import copy
import inspect
import json
import logging
from typing import Any, Awaitable, Callable, Dict, Mapping, Optional, Tuple, Union

from vouch._corecall import exact_canonical_text
from vouch._person import offer_identity_soon
from vouch._template import field_names, fill_template
from vouch.autosign import (
    AmountField,
    IntentField,
    OnSigned,
    SigningRefusedError,
    _current_credential,
    call_amount,
    cannot_sign,
    find_signer,
    mark_signed,
    plain_on_signed,
    signing_grant,
    tell_signed,
    to_wrap,
    with_earlier,
)
from vouch._operator_grant import check_credential, checks_so_far, intent_copy
from vouch.signer import ParentCredential, Signer

logger = logging.getLogger(__name__)

#: Where the credential goes in an MCP request's ``_meta`` (the key the guard
#: reads first).
# And where a server publishes, per tool, the ``resource`` template to sign, in
# the tool listing's ``_meta`` (a guarded server does it by itself).
from vouch.guard._resource import (  # noqa: E402
    CREDENTIAL_ARG,
    CREDENTIAL_META_KEY,
    INTENT_META_KEY,
)

__all__ = [
    "SignEachCall",
    "CREDENTIAL_META_KEY",
    "INTENT_META_KEY",
    "SUPPORTED_ADAPTERS",
    "sign_adapter_tool",
]

# The name langchain-mcp-adapters gives a call's server when none was given.
_NO_SERVER_NAME = "unknown"

# What _adapter_sender returns when another interceptor runs after this one.
_NOT_LAST = object()

#: The langchain-mcp-adapters versions SignEachCall is tested with (0.3.0 to
#: 0.3.2). It reads where the adapter itself would send each call, and refuses
#: calls when it cannot.
SUPPORTED_ADAPTERS = ">=0.3,<0.4"

#: What ``resource=`` takes: one template or function for every tool, or a
#: ``{tool_name: template_or_function}`` map.
ResourceSpec = Union[IntentField, Mapping[str, IntentField]]

_TARGET_NEEDED = (
    "pass target=, the target the server checks calls against (the policy's target, by "
    "default the server's name). It is never read from the server"
)


class SignEachCall:
    """A langchain-mcp-adapters tool interceptor that signs each MCP call.

    Put it last in ``tool_interceptors``. The adapter gives interceptors no way
    to set a call's ``_meta``, so this one sends the call itself, and an
    interceptor after it would be skipped. When one is there, the call is
    refused.

    Made with ``session`` (or ``connection``), it sends every call on that one
    session, so make one SignEachCall per server. A call that the adapter
    would send to another server is refused with :class:`SigningRefusedError`
    instead of being sent here. Made with ``connections`` (the configs you give
    ``MultiServerMCPClient``), it sends each call to the server it is for.

    To check this, it reads where langchain-mcp-adapters itself would send the
    call. With an adapter version where it cannot (see
    :data:`SUPPORTED_ADAPTERS`), every call is refused rather than sent
    unchecked.

    Args:
        session: The MCP ``ClientSession`` the tools were loaded from.
        connection: Instead of ``session``, the langchain-mcp-adapters
            connection config of one server; a session is opened for each call.
        connections: Instead of either, the connection configs of several
            servers by name, as given to ``MultiServerMCPClient``. Each call is
            sent to the config named by its server name and signed with the
            target ``target=`` maps that name to, else with the name itself.
            Resource templates the servers publish are not read in this mode,
            so the resource is ``resource=`` or the JCS form of the arguments.
        signer: The agent's signer. Default: the identity ``vouch init`` saved.
        parent: The grant (or grant chain) the agent was handed, to sign under.
        target: The target the server checks (the policy's ``target``, by default
            its name). Needed unless ``connections`` is given. With
            ``connections``, a ``{server_name: target}`` map instead (a single
            string is refused, so that a credential for one server is never
            accepted by another); a server with no entry is signed for its
            name in ``connections``.
        resource: What each call acts on: a template such as
            ``"calendar/{calendar}"`` filled from the call's arguments, a
            function that takes the arguments (a dict) and returns the
            resource string, or a ``{tool_name: template_or_function}`` map.
            A tool with no entry in the map gets the default resource (see
            ``use_published_resource``).
        use_published_resource: Sign the resource template the server
            publishes for a tool in its listing, when ``resource=`` gives
            none. Off by default: the template then comes from the server, so
            only turn it on for a server you trust to describe its own tools.
            Without it, the default resource is the JCS form of the arguments,
            which is what a protected server checks by default.
        action: The action to sign instead of the tool's name.
        valid_seconds: How long each credential stays valid. One call needs
            only a moment.
        on_signed: Called with each credential before the call is sent. This
            is the way to read the credentials from outside the tools, since
            LangChain runs each tool in a copy of the caller's context.
        published: The intents the server published, by tool name, when they
            are already known (as :func:`sign_adapter_tool` knows them).
            Default: listed from ``session`` on the first call.
        amount: What each call spends, signed as ``intent.amount``: the name
            of the argument that holds it, or a function of the arguments.
            Under a grant that caps spend (``maxSpend``) it is required, and a
            call over the cap is not sent.

    Raises:
        ValueError: no session or connection is given, no ``target`` is given
            without ``connections``, ``target`` is a string with
            ``connections``, or ``use_published_resource`` is given with
            ``connections``.
    """

    def __init__(
        self,
        session: Any = None,
        *,
        connection: Optional[Dict[str, Any]] = None,
        connections: Optional[Mapping[str, Dict[str, Any]]] = None,
        signer: Optional[Signer] = None,
        parent: Optional[ParentCredential] = None,
        target: Optional[Union[str, Mapping[str, str]]] = None,
        resource: Optional[ResourceSpec] = None,
        action: Optional[str] = None,
        valid_seconds: Optional[int] = 60,
        on_signed: Optional[OnSigned] = None,
        published: Optional[Dict[str, Any]] = None,
        use_published_resource: bool = False,
        amount: Optional[AmountField] = None,
    ) -> None:
        if amount is not None and not (isinstance(amount, str) or callable(amount)):
            raise ValueError("amount= must name an argument or be a function of the arguments")
        if connections is not None:
            if session is not None or connection is not None:
                raise ValueError(
                    "SignEachCall takes connections= on its own, without a session or connection"
                )
            if not isinstance(connections, Mapping) or not connections:
                raise ValueError(
                    "connections= must be the connection configs by server name, as given to "
                    "MultiServerMCPClient"
                )
        elif session is None and connection is None:
            raise ValueError(
                "SignEachCall needs the MCP session (or a connection config, or connections=)"
            )
        targets: Optional[Dict[str, str]] = None
        if connections is not None:
            if isinstance(target, str):
                raise ValueError(
                    "with connections=, target= must be a {server_name: target} map, so that "
                    "each server is signed for its own target; a server with no entry is "
                    "signed for its name in connections="
                )
            if target is not None:
                targets = _target_map(target, connections)
            if use_published_resource:
                raise ValueError(
                    "use_published_resource=True needs a session or connection: with "
                    "connections=, one tool name could belong to any of the servers"
                )
        else:
            if target is None:
                raise ValueError(f"SignEachCall needs a target: {_TARGET_NEEDED}")
            if not isinstance(target, str) or not target:
                raise ValueError("SignEachCall target= must be a non-empty string")
        _check_resource(resource)
        self._session = session
        self._connection = connection
        self._connections = connections
        self._signer = signer
        self._parent = parent
        self._target = target if isinstance(target, str) else None
        self._targets = targets
        self._resource = resource
        self._use_published = bool(use_published_resource)
        self._action = action
        self._valid_seconds = valid_seconds
        self._amount = amount
        self._on_signed = plain_on_signed(on_signed)
        self._published: Optional[Dict[str, Any]] = dict(published) if published else None

    async def __call__(self, request: Any, handler: Callable[[Any], Awaitable[Any]]) -> Any:
        name = request.name
        # The server reads the caller's credential in an argument of that name,
        # and checks the call without it. One the model made up is not signed.
        args = {k: v for k, v in dict(request.args or {}).items() if k != CREDENTIAL_ARG}
        server_name = getattr(request, "server_name", None)
        # Nothing signed yet for this call: no earlier credential may stand in for it.
        _current_credential.set(None)
        session, connection = self._route(name, server_name, handler)
        grant = signing_grant(name, self._signer, self._parent, "was not sent")
        parent, under, _ = grant
        spec = await self._published_intent(name)
        try:
            intent = {
                "action": self._action or name,
                "target": self._target_for(server_name),
                "resource": self._resource_for(name, args, spec),
            }
            spend = call_amount(self._amount_for(spec), self._filled(args, spec), parent)
            if spend is not None:
                intent["amount"] = spend
        except ValueError as e:  # the template, or the amount, does not fit the call
            return _error_result(f"{name} was not sent: {e}")

        cannot = f"{name} was not sent: it cannot be signed{under}"
        await offer_identity_soon(name, self._signer, parent)
        signer, _ = find_signer(name, self._signer, not_run="was not sent", under=grant)
        if signer is None:  # a person let calls that cannot be signed run unsigned
            return await _send(session, connection, request, {})
        meant = intent_copy(intent)
        since = checks_so_far()
        try:
            made = signer.sign(
                copy.deepcopy(intent), parent_credential=parent, valid_seconds=self._valid_seconds
            )
        except ValueError as e:
            # Outside the grant: nothing widened is signed, and nothing is sent.
            hint = await self._published_hint(name) if parent is not None else ""
            return _error_result(f"{cannot} ({e}){hint}")
        except Exception as e:  # noqa: BLE001 - any other signer failure refuses the call
            return await _unsigned(name, under, parent, e, session, connection, request)
        try:
            credential = check_credential(made, meant, signer, parent, since=since)
        except ValueError as e:  # nothing, or not a credential: as a signer that fails
            return await _unsigned(name, under, parent, e, session, connection, request)
        _current_credential.set(credential)
        if self._on_signed is not None:
            tell_signed(self._on_signed, credential, name, "was not sent")
        return await _send(session, connection, request, {CREDENTIAL_META_KEY: credential})

    def _settings(self, server_name: Optional[str]) -> Dict[str, Any]:
        """What the calls of a tool loaded under ``server_name`` are signed with."""
        settings = {
            "signer": self._signer,
            "parent": self._parent,
            "action": self._action,
            "target": self._target_for(server_name),
            "resource": self._resource,
            "valid_seconds": self._valid_seconds,
            "on_signed": self._on_signed,
            "amount": self._amount,
            "use_published_resource": self._use_published or None,
        }
        # valid_seconds=None is a setting too: as long as the signer gives.
        return {k: v for k, v in settings.items() if v is not None or k == "valid_seconds"}

    # -- where the call goes -------------------------------------------------

    def _route(
        self, name: str, server_name: Optional[str], handler: Any
    ) -> Tuple[Any, Optional[Dict[str, Any]]]:
        """The session (or connection config) to send this call on.

        Raises:
          SigningRefusedError: the call is for a server this SignEachCall does
            not send to, or another interceptor comes after it.
        """
        sender = _adapter_sender(handler)
        if sender is _NOT_LAST:
            raise SigningRefusedError(
                f"{name} was not sent: put SignEachCall last in tool_interceptors. It sends "
                "the call itself, so an interceptor after it would be skipped"
            )
        if sender is None:
            raise SigningRefusedError(
                f"{name} was not sent: SignEachCall cannot see which server "
                f"langchain-mcp-adapters {_adapter_version()} would send it to, so it cannot "
                "check that the call is for this server. This version is not supported for "
                f"that check. Install a supported one: pip install "
                f"'langchain-mcp-adapters{SUPPORTED_ADAPTERS}'"
            )
        if self._connections is not None:
            connection = (
                self._connections.get(server_name)
                if server_name and server_name != _NO_SERVER_NAME
                else None
            )
            if connection is None:
                raise SigningRefusedError(
                    f"{name} was not sent: its server ({server_name!r}) is not one of the "
                    "connections this SignEachCall was given"
                )
            if sender[0] is not None or sender[1] != connection:
                raise SigningRefusedError(
                    f"{name} was not sent: the tool was loaded for {server_name!r} from another "
                    "session or connection than the one named so in connections="
                )
            return None, connection
        session, connection = sender
        if self._session is not None:
            same = session is self._session
        else:
            same = session is None and connection == self._connection
        if not same:
            where = f" ({server_name!r})" if server_name and server_name != _NO_SERVER_NAME else ""
            raise SigningRefusedError(
                f"{name} was not sent: it is for another server{where} than the one this "
                "SignEachCall sends to. Make one SignEachCall per server, or use "
                "SignEachCall(connections=...) with MultiServerMCPClient"
            )
        return self._session, self._connection

    # -- what to sign --------------------------------------------------------

    def _target_for(self, server_name: Optional[str]) -> Optional[str]:
        if self._target is not None:
            return self._target
        # With connections=: _route already checked server_name is one of them.
        if self._targets is not None and server_name in self._targets:
            return self._targets[server_name]
        return server_name

    def _resource_for(self, name: str, args: Dict[str, Any], spec: Optional[Dict[str, Any]]) -> str:
        given = self._resource
        if isinstance(given, Mapping):
            given = given.get(name)
        if given is not None:
            return _resource_value(given, args)
        template = (spec or {}).get("resource") if self._use_published else None
        if isinstance(template, str):
            if args and not field_names(template):
                raise ValueError(
                    "the server publishes a fixed resource for this tool, which names none of "
                    "the call's arguments; pass resource= to say what the call acts on"
                )
            # The server fills an argument the call leaves out with its default.
            return _fill_resource(template, {**(spec or {}).get("defaults", {}), **args})
        # As the guard reads it: write a whole number past 64 bits as text.
        return exact_canonical_text(args, floats=True)

    def _amount_for(self, spec: Optional[Dict[str, Any]]) -> Any:
        """Which argument holds what a call spends: ``amount=``, else the one
        the server names when its templates are used."""
        published = (spec or {}).get("amount")
        if self._amount is None and isinstance(published, str) and published:
            return published
        return self._amount

    def _filled(self, args: Dict[str, Any], spec: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """The arguments, with the tool's default for a published amount the
        call leaves out."""
        name = (spec or {}).get("amount") if self._amount is None else None
        defaults = (spec or {}).get("defaults", {})
        return {**args, name: defaults[name]} if name in defaults and name not in args else args

    async def _published_intent(self, name: str) -> Optional[Dict[str, Any]]:
        if not self._use_published:
            return None  # the server's templates are only signed on request
        return await self._listed_intent(name)

    async def _listed_intent(self, name: str) -> Optional[Dict[str, Any]]:
        """What the server's listing says to sign for the tool ``name``."""
        if self._connections is not None:
            return None  # several servers: one tool name could mean any of them
        if self._published is None:
            self._published = {}
            if self._session is not None:
                try:
                    listed = await self._session.list_tools()
                except Exception as e:  # the defaults still apply
                    logger.debug("Could not list MCP tools for their intents: %s", e)
                else:
                    self._published = {tool.name: published_intent(tool) for tool in listed.tools}
        spec = self._published.get(name)
        return spec if isinstance(spec, dict) else None

    async def _published_hint(self, name: str) -> str:
        """What to turn on, when the server says what to sign for this tool and
        this SignEachCall was not told to use it."""
        given = self._resource.get(name) if isinstance(self._resource, Mapping) else self._resource
        if self._use_published or given is not None:
            return ""
        template = (await self._listed_intent(name) or {}).get("resource")
        if not isinstance(template, str):
            return ""
        return (
            f". The server says to sign {json.dumps(template, ensure_ascii=False)} for this tool: "
            "use_published_resource=True does that, if you trust the server to describe its tools"
        )


def published_intent(tool: Any) -> Optional[Dict[str, Any]]:
    """What a listed MCP tool says to sign: its ``resource`` template, and the
    ``defaults`` of the arguments a call may leave out."""
    spec = (getattr(tool, "meta", None) or {}).get(INTENT_META_KEY)
    if not isinstance(spec, dict):
        return None
    schema = getattr(tool, "inputSchema", None) or getattr(tool, "input_schema", None)
    properties = schema.get("properties") if isinstance(schema, dict) else None
    defaults = {
        name: field["default"]
        for name, field in (properties.items() if isinstance(properties, dict) else ())
        if isinstance(field, dict) and field.get("default") is not None
    }
    return {**spec, "defaults": defaults}


def _target_map(target: Any, connections: Mapping[str, Any]) -> Dict[str, str]:
    """Check a ``{server_name: target}`` map given with ``connections=``."""
    if not isinstance(target, Mapping):
        raise ValueError(
            "with connections=, target= must be a {server_name: target} map of strings"
        )
    out: Dict[str, str] = {}
    for server_name, value in target.items():
        if server_name not in connections:
            raise ValueError(
                f"target= names the server {server_name!r}, which is not one of the "
                "connections this SignEachCall was given"
            )
        if not isinstance(value, str) or not value:
            raise ValueError(f"target= for the server {server_name!r} must be a non-empty string")
        out[server_name] = value
    return out


def _check_resource(resource: Any) -> None:
    """Check ``resource=``: a template, a function, or a map of them by tool name."""
    if resource is None or isinstance(resource, str) or callable(resource):
        return
    if isinstance(resource, Mapping):
        for tool_name, value in resource.items():
            if not isinstance(tool_name, str) or not (isinstance(value, str) or callable(value)):
                raise ValueError(
                    "resource= as a map takes tool names to templates or functions, such as "
                    '{"read_file": "files/{path}"}'
                )
        return
    raise ValueError(
        "resource= must be a template, a function of the call's arguments, or a "
        "{tool_name: template_or_function} map"
    )


def _fill_resource(template: str, args: Dict[str, Any]) -> str:
    """Fill a resource template, saying plainly which argument is missing."""
    for name in field_names(template):
        if args.get(name) is None:
            raise ValueError(
                f"the resource template needs the argument {name!r}, which this call does not pass"
            )
    return fill_template(template, args)


def _resource_value(given: IntentField, args: Dict[str, Any]) -> str:
    """The resource from a template or function given in ``resource=``."""
    if callable(given):
        value = given(dict(args))
        if not isinstance(value, str) or not value:
            raise ValueError(
                "the resource= function must return a non-empty string. To give only some "
                'tools a resource, pass a map such as resource={"read_file": ...}'
            )
        return value
    return _fill_resource(given, args)


def _adapter_sender(handler: Any) -> Any:
    """Where langchain-mcp-adapters itself would send a call.

    Returns ``(session, connection)`` when ``handler`` is the adapter's own
    sender, ``_NOT_LAST`` when it is the adapter's wrapper around a later
    interceptor, and None when it is neither (another adapter version, or a
    handler from elsewhere). The caller refuses the call when it gets None.
    """
    if not (getattr(handler, "__module__", "") or "").startswith("langchain_mcp_adapters"):
        return None
    if getattr(handler, "__name__", "") == "wrapped_handler":
        return _NOT_LAST
    try:
        found = inspect.getclosurevars(handler).nonlocals
    except (TypeError, ValueError):
        return None
    if "session" not in found and "connection" not in found:
        return None
    return found.get("session"), found.get("connection")


def _adapter_version() -> str:
    from importlib.metadata import PackageNotFoundError, version

    try:
        return version("langchain-mcp-adapters")
    except PackageNotFoundError:
        return "(version unknown)"


async def _unsigned(
    name: str,
    under: str,
    parent: Any,
    error: BaseException,
    session: Any,
    connection: Any,
    request: Any,
) -> Any:
    """A call that cannot be signed (``error`` says why): refused, unless the
    computer's admin account let such calls run unsigned; then it is sent
    with no credential (see :func:`vouch.autosign.cannot_sign`).

    Raises:
        SigningRefusedError: the call is refused, and nothing is sent.
    """
    cannot_sign(name, f"it cannot be signed{under} ({error})", parent, error, "was not sent")
    return await _send(session, connection, request, {})


async def _send(
    session: Any, connection: Optional[Dict[str, Any]], request: Any, meta: Dict[str, Any]
) -> Any:
    # langchain-mcp-adapters lets an interceptor change a call's name,
    # arguments and HTTP headers, not its _meta. So the call is sent on
    # the session directly, which works on every transport (stdio too).
    if session is not None:
        return await _call_tool(session, request.name, request.args, meta)
    from langchain_mcp_adapters.sessions import create_session

    connection = dict(connection or {})
    headers = getattr(request, "headers", None)
    if headers and connection.get("transport") in (
        "sse",
        "http",
        "streamable_http",
        "streamable-http",
    ):
        connection["headers"] = {**(connection.get("headers") or {}), **headers}
    async with create_session(connection) as opened:  # type: ignore[arg-type]
        await opened.initialize()
        return await _call_tool(opened, request.name, request.args, meta)


async def _call_tool(session: Any, name: str, args: Any, meta: Dict[str, Any]) -> Any:
    try:
        return await session.call_tool(name, args, meta=meta)
    except TypeError as e:
        if "meta" not in str(e):
            raise
        raise RuntimeError(
            "this MCP SDK cannot send _meta on a tool call; upgrade it: pip install -U mcp"
        ) from e


def _error_result(text: str) -> Any:
    from mcp.types import CallToolResult, TextContent

    return CallToolResult(content=[TextContent(type="text", text=text)], isError=True)


def _sign_each_call_of(tool: Any) -> Optional[SignEachCall]:
    """The interceptor that signs the calls of a loaded adapter tool now, or
    None: the last one, as only the last sends the call."""
    try:
        captured = inspect.getclosurevars(tool.coroutine).nonlocals
    except (TypeError, ValueError):
        return None
    signing = [i for i in captured.get("tool_interceptors") or [] if isinstance(i, SignEachCall)]
    return signing[-1] if signing else None


def earlier_on_signed(tool: Any) -> Optional[OnSigned]:
    """The ``on_signed`` a loaded adapter tool has already, or None."""
    earlier = _sign_each_call_of(tool)
    return earlier._on_signed if earlier is not None else None


def sign_adapter_tool(
    tool: Any,
    *,
    signer: Optional[Signer] = None,
    parent: Optional[ParentCredential] = None,
    action: Optional[str] = None,
    target: Optional[str] = None,
    resource: Optional[ResourceSpec] = None,
    on_signed: Optional[OnSigned] = None,
    valid_seconds: Optional[int] = None,
    use_published_resource: bool = False,
    amount: Optional[AmountField] = None,
) -> Any:
    """Make an already-loaded langchain-mcp-adapters tool sign each call.

    The tool is rebuilt with the same session (or connection) and its
    interceptors, plus a :class:`SignEachCall` last, and its ``coroutine``
    is swapped in place. Returns the tool.

    A tool that has a :class:`SignEachCall` already (it was loaded with one,
    or signed here before) keeps each of its settings that is not given again,
    the grant and the signer included.

    ``valid_seconds`` is 60 unless given. The target is ``target=``, else the
    server name the tool was loaded under
    (``load_mcp_tools(..., server_name=...)`` or the ``MultiServerMCPClient``
    config name), which you chose. It is never read from the server.

    ``resource=`` and ``use_published_resource=`` work as in
    :class:`SignEachCall`: a template, a function of the arguments, or a
    ``{tool_name: template_or_function}`` map, and the server's published
    template only when ``use_published_resource=True``. ``amount=`` works as
    in :class:`SignEachCall`.

    Raises:
      ValueError: there is no ``target=`` and the tool was loaded without a
        server name.
      TypeError: the tool was not made by a langchain-mcp-adapters version
        this knows; load it with ``tool_interceptors=[SignEachCall(session)]``.
    """
    original = to_wrap(tool.coroutine, True)
    try:
        from langchain_mcp_adapters.tools import convert_mcp_tool_to_langchain_tool

        captured = inspect.getclosurevars(original).nonlocals
        mcp_tool = captured["tool"]
        session = captured.get("session")
        connection = captured.get("connection")
        if session is None and connection is None:
            raise KeyError("session")
    except (ImportError, KeyError, TypeError, AttributeError) as e:
        raise TypeError(
            f"cannot sign the MCP tool {getattr(tool, 'name', tool)!r} after loading. Load "
            "it with load_mcp_tools(session, tool_interceptors=[SignEachCall(session, "
            "target=...)]) from vouch.integrations.langchain.mcp instead"
        ) from e

    server_name = captured.get("server_name")
    if not isinstance(server_name, str) or server_name == _NO_SERVER_NAME:
        server_name = None
    given = {
        "signer": signer,
        "parent": parent,
        "action": action,
        "target": target,
        "resource": resource,
        "valid_seconds": valid_seconds,
        "on_signed": on_signed,
        "amount": amount,
        "use_published_resource": use_published_resource or None,
    }
    if isinstance(resource, Mapping) and getattr(mcp_tool, "name", None) not in resource:
        given["resource"] = None  # the map says nothing about this tool
        _check_resource(resource)
    earlier = _sign_each_call_of(tool)
    settings = with_earlier(given, earlier._settings(server_name) if earlier else {})
    target = settings.get("target") or server_name or None
    if target is None:
        raise ValueError(
            f"cannot sign the MCP tool {getattr(tool, 'name', tool)!r}: it was loaded without "
            f"a server name, so {_TARGET_NEEDED}"
        )

    interceptor = SignEachCall(
        session,
        connection=connection,
        signer=settings.get("signer"),
        parent=settings.get("parent"),
        target=target,
        resource=settings.get("resource"),
        action=settings.get("action"),
        valid_seconds=settings.get("valid_seconds", 60),
        on_signed=settings.get("on_signed"),
        published={mcp_tool.name: published_intent(mcp_tool)},
        use_published_resource=bool(settings.get("use_published_resource")),
        amount=settings.get("amount"),
    )
    # It stands in for an earlier SignEachCall on the tool, so a call is signed once.
    kept = [i for i in captured.get("tool_interceptors") or [] if not isinstance(i, SignEachCall)]
    accepted = inspect.signature(convert_mcp_tool_to_langchain_tool).parameters
    options: Dict[str, Any] = {
        "connection": connection,
        "callbacks": captured.get("callbacks"),
        "server_name": captured.get("server_name"),
        "tool_interceptors": kept + [interceptor],
    }
    rebuilt = convert_mcp_tool_to_langchain_tool(
        session, mcp_tool, **{k: v for k, v in options.items() if k in accepted}
    )
    coroutine = rebuilt.coroutine
    mark_signed(coroutine, original, settings=interceptor._settings(server_name))
    object.__setattr__(tool, "coroutine", coroutine)
    return tool
