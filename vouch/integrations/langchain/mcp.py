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

Pass ``parent_credential=`` (the grant the agent was handed) to sign under a delegation.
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

import inspect
import logging
from typing import Any, Awaitable, Callable, Dict, Mapping, Optional, Tuple, Union

from vouch.autosign import (
    AmountField,
    OnSigned,
    SigningRefusedError,
    _current_credential,
    mark_signed,
    plain_on_signed,
    to_wrap,
    with_earlier,
)
from vouch._mcp_sign import (
    CallSigning,
    NotSent,
    ResourceSpec,
    call_tool as _call_tool,
    check_resource_option as _check_resource,
    published_intent,
)
from vouch._operator_grant import held_grant
from vouch._wrapped import Original, post_quantum_setting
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
    args_text,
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
            Pass a helper made with :meth:`vouch.AgentIdentity.helper` itself,
            and each call is signed under the job card it holds.
        parent_credential: The grant (or grant chain) the agent was handed, to sign under.
            Default: the grant ``signer`` holds, else the one ``VOUCH_GRANT`` names.
        target: The target the server checks (the policy's ``target``, by default
            its name). Without it, a call to the one ``session`` or
            ``connection`` is signed for the target its grant is for, so it
            is needed there unless you give a grant or a signer that holds
            one. With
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
        post_quantum: True signs each call with both proofs, Ed25519 and
            ML-DSA. False signs with the Ed25519 key alone, for a server that
            takes it. Default: both proofs, or Ed25519 alone for a
            helper under its job card.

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
        parent_credential: Optional[ParentCredential] = None,
        target: Optional[Union[str, Mapping[str, str]]] = None,
        resource: Optional[ResourceSpec] = None,
        action: Optional[str] = None,
        valid_seconds: Optional[int] = 60,
        on_signed: Optional[OnSigned] = None,
        published: Optional[Dict[str, Any]] = None,
        use_published_resource: bool = False,
        amount: Optional[AmountField] = None,
        post_quantum: Optional[bool] = None,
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
                if parent_credential is None and held_grant(signer, lambda _: True) is None:
                    raise ValueError(f"SignEachCall needs a target: {_TARGET_NEEDED}")
            elif not isinstance(target, str) or not target:
                raise ValueError("SignEachCall target= must be a non-empty string")
        _check_resource(resource)
        self._session = session
        self._connection = connection
        self._connections = connections
        self._signer = signer
        self._parent = parent_credential
        self._target = target if isinstance(target, str) else None
        self._targets = targets
        self._resource = resource
        self._use_published = bool(use_published_resource)
        self._action = action
        self._valid_seconds = valid_seconds
        self._amount = amount
        self._on_signed = plain_on_signed(on_signed)
        self._original: Optional[Original] = None  # set by sign_adapter_tool
        # How each call is signed: the one signing path AgentIdentity.call shares.
        self._signing = CallSigning(
            signer=signer,
            parent=parent_credential,
            action=action,
            resource=resource,
            use_published_resource=self._use_published,
            amount=amount,
            valid_seconds=valid_seconds,
            on_signed=self._on_signed,
            # With connections=, several servers: one tool name could mean any of them,
            # so no listing is read.
            published=published if connections is None else None,
            session=session if connections is None else None,
            post_quantum=post_quantum,
        )

    async def __call__(self, request: Any, handler: Callable[[Any], Awaitable[Any]]) -> Any:
        name = request.name
        # The server reads the caller's credential in an argument of that name,
        # and checks the call without it. One the model made up is not signed.
        args = {k: v for k, v in dict(request.args or {}).items() if k != CREDENTIAL_ARG}
        server_name = getattr(request, "server_name", None)
        # Nothing signed yet for this call: no earlier credential may stand in for it.
        _current_credential.set(None)
        if self._original is not None:
            self._original.check(name)
        session, connection = self._route(name, server_name, handler)
        try:
            meta = await self._signing.meta_for(name, args, self._target_for(server_name))
        except NotSent as e:  # the model gets the reason as the tool's error text
            return _error_result(str(e))
        return await _send(session, connection, request, meta)

    def _settings(self, server_name: Optional[str]) -> Dict[str, Any]:
        """What the calls of a tool loaded under ``server_name`` are signed with."""
        settings = {
            "signer": self._signer,
            "parent_credential": self._parent,
            "action": self._action,
            "target": self._target_for(server_name),
            "resource": self._resource,
            "valid_seconds": self._valid_seconds,
            "on_signed": self._on_signed,
            "amount": self._amount,
            "use_published_resource": self._use_published or None,
            "post_quantum": self._signing.post_quantum,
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
        if self._connections is None:
            return self._target  # None: the one the grant is for
        # With connections=: _route already checked server_name is one of them.
        if self._targets is not None and server_name in self._targets:
            return self._targets[server_name]
        return server_name

    # What to sign is worked out by the shared core (vouch._mcp_sign); these
    # name its steps for this interceptor.

    def _resource_for(self, name: str, args: Dict[str, Any], spec: Optional[Dict[str, Any]]) -> str:
        return self._signing.resource_for(name, args, spec)

    def _amount_for(self, spec: Optional[Dict[str, Any]]) -> Any:
        return self._signing.amount_for(spec)

    def _filled(self, args: Dict[str, Any], spec: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        return self._signing.filled(args, spec)

    async def _published_intent(self, name: str) -> Optional[Dict[str, Any]]:
        """What the server publishes for ``name``, when its templates are used."""
        return await self._signing.published_intent(name)

    async def _listed_intent(self, name: str) -> Optional[Dict[str, Any]]:
        return await self._signing.listed_intent(name)

    async def _published_hint(self, name: str) -> str:
        return await self._signing.published_hint(name)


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


def signs_already(tool: Any) -> bool:
    """Whether an adapter tool was loaded with a :class:`SignEachCall`."""
    return _sign_each_call_of(tool) is not None


def earlier_on_signed(tool: Any) -> Optional[OnSigned]:
    """The ``on_signed`` a loaded adapter tool has already, or None."""
    earlier = _sign_each_call_of(tool)
    return earlier._on_signed if earlier is not None else None


def sign_adapter_tool(
    tool: Any,
    *,
    original: Optional[Original] = None,
    signer: Optional[Signer] = None,
    parent_credential: Optional[ParentCredential] = None,
    action: Optional[str] = None,
    target: Optional[str] = None,
    resource: Optional[ResourceSpec] = None,
    on_signed: Optional[OnSigned] = None,
    valid_seconds: Optional[int] = None,
    use_published_resource: bool = False,
    amount: Optional[AmountField] = None,
    post_quantum: Optional[bool] = None,
) -> Any:
    """Make an already-loaded langchain-mcp-adapters tool sign each call.

    The tool is rebuilt with the same session (or connection) and its
    interceptors, plus a :class:`SignEachCall` last, and its ``coroutine``
    is swapped in place. Returns the tool. ``sign_tools()`` calls this on a
    copy; ``original`` is its mark for the tool you gave it (see
    :func:`vouch._wrapped.signed_copy`).

    A tool that has a :class:`SignEachCall` already (it was loaded with one,
    or signed here before) keeps each of its settings that is not given again,
    the grant and the signer included.

    ``valid_seconds`` is 60 unless given. The target is ``target=``, else the
    server name the tool was loaded under
    (``load_mcp_tools(..., server_name=...)`` or the ``MultiServerMCPClient``
    config name), which you chose, else the target of the grant the calls are
    signed under. It is never read from the server.

    ``resource=`` and ``use_published_resource=`` work as in
    :class:`SignEachCall`: a template, a function of the arguments, or a
    ``{tool_name: template_or_function}`` map, and the server's published
    template only when ``use_published_resource=True``. ``amount=`` works as
    in :class:`SignEachCall`, and so does ``post_quantum=False``, which signs
    with the Ed25519 key alone.

    Raises:
      ValueError: there is no ``target=`` and no grant, and the tool was
        loaded without a server name.
      TypeError: the tool was not made by a langchain-mcp-adapters version
        this knows; load it with ``tool_interceptors=[SignEachCall(session)]``.
    """
    unsigned = to_wrap(tool.coroutine, True)
    try:
        from langchain_mcp_adapters.tools import convert_mcp_tool_to_langchain_tool

        captured = inspect.getclosurevars(unsigned).nonlocals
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
        "parent_credential": parent_credential,
        "action": action,
        "target": target,
        "resource": resource,
        "valid_seconds": valid_seconds,
        "on_signed": on_signed,
        "amount": amount,
        "use_published_resource": use_published_resource or None,
        "post_quantum": post_quantum_setting(post_quantum),
    }
    if isinstance(resource, Mapping) and getattr(mcp_tool, "name", None) not in resource:
        given["resource"] = None  # the map says nothing about this tool
        _check_resource(resource)
    earlier = _sign_each_call_of(tool)
    settings = with_earlier(given, earlier._settings(server_name) if earlier else {})
    target = settings.get("target") or server_name or None
    grant = settings.get("parent_credential") or held_grant(settings.get("signer"), lambda _: True)
    if target is None and grant is None:
        raise ValueError(
            f"cannot sign the MCP tool {getattr(tool, 'name', tool)!r}: it was loaded without "
            f"a server name, so {_TARGET_NEEDED}"
        )

    interceptor = SignEachCall(
        session,
        connection=connection,
        signer=settings.get("signer"),
        parent_credential=settings.get("parent_credential"),
        target=target,
        resource=settings.get("resource"),
        action=settings.get("action"),
        valid_seconds=settings.get("valid_seconds", 60),
        on_signed=settings.get("on_signed"),
        published={mcp_tool.name: published_intent(mcp_tool)},
        use_published_resource=bool(settings.get("use_published_resource")),
        amount=settings.get("amount"),
        post_quantum=settings.get("post_quantum"),
    )
    interceptor._original = original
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
    settings = {**interceptor._settings(server_name), "original": original}
    mark_signed(coroutine, unsigned, settings=settings)
    object.__setattr__(tool, "coroutine", coroutine)
    return tool
