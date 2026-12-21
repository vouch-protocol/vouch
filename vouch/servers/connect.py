"""Sign an assistant's calls to a protected MCP server: ``vouch connect``.

The assistant (Codex, Claude Code, any MCP client) starts this in place of the
real server, over stdio. Every message goes through as it is. Three kinds are
touched on the way:

* ``tools/call``: signed with the agent's key, under the grant ``VOUCH_GRANT``
  names, and sent with the credential in ``_meta``. A call that cannot be
  signed is not sent, and the model gets the reason as the tool's error.
* the answer to ``tools/list``: without the ``credential`` argument and without
  the sentences about signing, because there is nothing left for the model to do.
* the answer to ``initialize``: the same for the server's instructions.

What is signed is the owner's choice, never the server's: the target, and for
each tool the ``resource`` template that was accepted when the connection was
set up (:mod:`vouch.servers._connection`). A tool without one is signed for the
arguments of the call.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import sys
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Callable, Dict, List, Mapping, NamedTuple, Optional, Tuple

from vouch._operator_grant import signer_grant
from vouch._readfile import read_regular_file
from vouch._template import field_names, fill_template
from vouch.autosign import (
    NO_IDENTITY_PROBLEM,
    _parent_intent,
    call_amount,
    granted_max_spend,
    identity_problem,
    resolve_signer,
)
from vouch.crypto import jcs
from vouch.guard._resource import CREDENTIAL_ARG, CREDENTIAL_META_KEY, INTENT_META_KEY
from vouch.servers._connection import ConnectError

logger = logging.getLogger("vouch.connect")

#: One call needs only a moment.
VALID_SECONDS = 60

#: The settings of the agent itself. A server this starts does not get them.
OWN_SETTINGS = ("VOUCH_KEY", "VOUCH_KEY_PASSPHRASE", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_POLICY")

#: The most tools and pages of tools read from one server.
MAX_TOOLS = 10_000
MAX_PAGES = 200

_TEXT = r'"(?:[^"\\]|\\.)*"'
#: What a guarded server says about signing: in a tool's description, and in
#: its instructions (vouch/guard/mcp.py and packages/vouch-mcp-ts).
_TOOL_HINTS = re.compile(
    r"(?<!\s)\s*(?:Requires a Vouch Credential authorising exactly this call, sent in the request's "
    r"_meta under '[^']*' or passed as `credential`\."
    rf"|Sign each call with resource = {_TEXT}, filled from its arguments"
    r"(?:, defaults included)?\."
    r"|The server sets the resource to sign for this tool\. Ask its owner what it is\."
    rf"|State amount = (?:its argument {_TEXT}|what it spends) in what you sign\.)"
)
_TARGET_HINT = re.compile(rf"for exactly that call: action = the tool name, target = ({_TEXT}),")
_SERVER_HINT = re.compile(
    r"(?<!\s)\s*Each guarded tool call needs its own Vouch Credential, signed by the calling agent "
    r"for exactly that call: [^\n]{0,600}?If you cannot sign, tell the user\."
)


class NotSentError(ValueError):
    """The call was not signed, so it was not sent. The text is for the model."""


# -- what the server says about itself -------------------------------------------


def _is_ours(schema: Any) -> bool:
    """Whether the ``credential`` argument in a tool's schema is the caller's
    credential: a guard adds it as text that may be left out."""
    if not isinstance(schema, dict) or not isinstance(schema.get("properties"), dict):
        return False
    given = schema["properties"].get(CREDENTIAL_ARG)
    required = schema.get("required")
    return (
        isinstance(given, dict)
        and given.get("type") == "string"
        and not (isinstance(required, list) and CREDENTIAL_ARG in required)
    )


def published(tool: Mapping[str, Any]) -> Dict[str, Any]:
    """What the server says to sign for a listed tool: ``resource`` and
    ``amount`` where it names them, and the ``defaults`` those need."""
    meta = tool.get("_meta")
    spec = meta.get(INTENT_META_KEY) if isinstance(meta, dict) else None
    if not isinstance(spec, dict):
        return {}
    out = {n: spec[n] for n in ("resource", "amount") if isinstance(spec.get(n), str) and spec[n]}
    schema = tool.get("inputSchema")
    properties = schema.get("properties") if isinstance(schema, dict) else None
    used = {*field_names(out.get("resource", "")), out.get("amount")}
    defaults = {
        name: field["default"]
        for name, field in (properties.items() if isinstance(properties, dict) else ())
        if name in used and isinstance(field, dict) and field.get("default") is not None
    }
    return {**out, "defaults": defaults} if defaults else out


def keeps_to_itself(tool: Mapping[str, Any]) -> bool:
    """Whether the server says that only its owner can tell what to sign."""
    text = tool.get("description")
    return isinstance(text, str) and "The server sets the resource to sign for this tool." in text


def without_hints(tool: Dict[str, Any]) -> Dict[str, Any]:
    """A listed tool as the model should see it."""
    out = dict(tool)
    if isinstance(out.get("description"), str):
        out["description"] = _TOOL_HINTS.sub("", out["description"]).strip()
    if isinstance(out.get("_meta"), dict) and INTENT_META_KEY in out["_meta"]:
        out["_meta"] = {k: v for k, v in out["_meta"].items() if k != INTENT_META_KEY}
        if not out["_meta"]:
            del out["_meta"]
    if _is_ours(out.get("inputSchema")):
        schema = dict(out["inputSchema"])
        schema["properties"] = {
            k: v for k, v in schema["properties"].items() if k != CREDENTIAL_ARG
        }
        out["inputSchema"] = schema
    return out


def instructions_without_hint(text: str) -> str:
    """A server's instructions without the part about signing."""
    return _SERVER_HINT.sub("", text).strip()


def advertised_target(instructions: Optional[str]) -> Optional[str]:
    """The target a guarded server says to sign for, or None."""
    found = _TARGET_HINT.search(instructions or "")
    try:
        return None if found is None else json.loads(found[1])
    except ValueError:
        return None


# -- signing one call --------------------------------------------------------------


class CallSigner:
    """Signs the calls to one server.

    Args:
      target: the target of every credential, chosen by the owner.
      tools: what the owner accepted for each tool: ``resource`` (a template),
        ``amount`` (the argument that holds what a call spends),
        ``defaults`` (for an argument those name and a call leaves out), and
        ``yours`` (the owner chose the template, not the server).
      policy: rules the calls must also be inside, or None.
      set_up: the command that sets the connection up again, for the refusals
        it would solve.
    """

    def __init__(
        self,
        target: str,
        tools: Optional[Mapping[str, Mapping[str, Any]]] = None,
        *,
        policy: Any = None,
        set_up: str = "",
    ) -> None:
        self.target = target
        self.tools = dict(tools or {})
        self.policy = policy
        self.set_up = set_up

    def intent(self, name: str, arguments: Mapping[str, Any]) -> Dict[str, Any]:
        """What a call is signed for, without its amount.

        Raises:
          ValueError: the arguments do not fit what was accepted for the tool.
        """
        given = {k: v for k, v in arguments.items() if k != CREDENTIAL_ARG}
        spec = self.tools.get(name, {})
        template = spec.get("resource")
        if template is None:
            resource = jcs.canonicalize_str(given)
        else:
            filled = {**spec.get("defaults", {}), **given}
            for needed in field_names(template):
                if filled.get(needed) is None:
                    raise ValueError(f"it needs the argument {needed!r}")
            resource = fill_template(template, filled)
        return {"action": name, "target": self.target, "resource": resource}

    def sign(
        self, name: str, arguments: Mapping[str, Any], listed: Optional[Mapping[str, Any]] = None
    ) -> Dict[str, Any]:
        """The credential for one call.

        ``listed`` is what the server says to sign for the tool, only to name it
        when the call is refused for want of it.

        Raises:
          NotSentError: nothing was signed.
        """
        signer = resolve_signer()
        if signer is None:
            raise NotSentError(
                f"{name} was not sent: there is no identity to sign it "
                f"({identity_problem() or NO_IDENTITY_PROBLEM})"
            )
        words = ""
        try:
            under = signer_grant(None)
            words = under.words
            intent = self.intent(name, arguments)
            spec = self.tools.get(name, {})
            spends = {**spec.get("defaults", {}), **arguments}
            amount = call_amount(spec.get("amount"), spends, under.parent)
            if amount is not None:
                intent["amount"] = amount
            self._inside_the_rules(signer, intent, under.parent)
            return signer.sign(
                intent,
                parent_credential=under.parent,
                valid_seconds=VALID_SECONDS,
                key_resolver=None if self.policy is None else self.policy.trust.keys.get,
            )
        except ValueError as e:
            raise NotSentError(
                f"{name} was not sent: it cannot be signed{words} ({e}){self.advice(name, listed)}"
            ) from e

    def outside(self, name: str) -> str:
        """For the owner, when the connection is set up: whether calls to a tool
        can be signed at all. ``""``, or what is in the way."""
        spec = self.tools.get(name, {})
        template = spec.get("resource", "")
        sample: Dict[str, Any] = {field: "x" for field in field_names(template)}
        if spec.get("amount"):
            sample[spec["amount"]] = 0
        try:
            self.sign(name, sample)
            return ""
        except NotSentError:
            parent = signer_grant(None).parent
        if parent is None and self.policy is None:
            return "cannot be signed"
        if self.policy is not None:
            if not CallSigner(self.target, self.tools).outside(name):
                return "not allowed by your policy"
        meant = _parent_intent(parent).get("target")
        if isinstance(meant, str) and "*" not in meant and meant != self.target:
            return f"your grant is for {json.dumps(meant, ensure_ascii=False)}"
        if granted_max_spend(parent) is not None and not spec.get("amount"):
            return "your grant caps spending, and the server does not say which argument that is"
        granted = _parent_intent(parent).get("resource")
        fixed = template.partition("{")[0]
        for held in granted if isinstance(granted, list) else [granted]:
            if template and isinstance(held, str) and (held.startswith(fixed) or not fixed):
                return "only what your grant covers"
        return "not in your grant"

    def _inside_the_rules(self, signer: Any, intent: Dict[str, Any], parent: Any) -> None:
        if self.policy is None:
            return
        from vouch.servers._signing_rules import signing_problem

        problem = signing_problem(self.policy, signer.get_did(), intent, parent)
        if problem is not None:
            raise ValueError(problem)

    def advice(self, name: str, listed: Optional[Mapping[str, Any]]) -> str:
        """What to do, when the server says to sign something that was not
        accepted, or something else than what was. ``""`` when it does not."""
        held = self.tools.get(name, {})
        if not listed or not self.set_up or held.get("yours"):
            return ""
        if all(listed.get(n) == held.get(n) for n in ("resource", "amount")):
            return ""
        what = json.dumps(listed.get("resource", listed.get("amount")), ensure_ascii=False)
        return (
            f". The server now says to sign {what} for this tool. To see that and accept it, the "
            f"user runs this in a terminal: {self.set_up}"
        )


# -- the relay ---------------------------------------------------------------------


def _key(request_id: Any) -> str:
    """A JSON-RPC id as a dict key: 1 and "1" are two ids."""
    return json.dumps(request_id)


Send = Callable[[Dict[str, Any]], Any]


class Relay:
    """Carries messages between one client and one server (dicts, as JSON-RPC
    writes them), and signs the tool calls on the way."""

    def __init__(self, signer: CallSigner, to_server: Send, to_client: Send) -> None:
        import anyio

        self._signer = signer
        self._to_server = to_server
        self._to_client = to_client
        self._asked: Dict[str, str] = {}  # the client's requests we look at the answer of
        self._ours: Dict[str, Any] = {}  # our own requests: id -> [event, answer]
        self._advice: Dict[str, str] = {}  # a call sent on -> what to do if it is refused
        self._cancelled: set = set()
        self._calls: set = set()  # tool calls not yet sent on
        self._tools: Dict[str, Dict[str, Any]] = {}  # listed name -> what it says to sign
        self._keeps_argument: set = set()  # tools with a `credential` of their own
        self._listing = anyio.Lock()

    async def from_client(self, message: Dict[str, Any], start: Callable[..., Any]) -> None:
        """One message of the client. ``start`` runs a coroutine function
        beside this one, so a call never holds up the next message."""
        method = message.get("method")
        if method == "tools/call":
            if "id" not in message:
                logger.warning("Left out a tools/call that asks for no answer")
                return
            self._calls.add(_key(message["id"]))
            start(self._call, message)
            return
        if method in ("initialize", "tools/list") and "id" in message:
            self._asked[_key(message["id"])] = method
        elif method == "notifications/cancelled":
            asked = _key((message.get("params") or {}).get("requestId"))
            self._asked.pop(asked, None)
            if asked in self._calls:
                self._cancelled.add(asked)
                return  # the server never heard of it
        await self._to_server(message)

    async def from_server(self, message: Dict[str, Any]) -> None:
        """One message of the server."""
        if "method" not in message and "id" in message:
            key = _key(message["id"])
            waiting = self._ours.pop(key, None)
            if waiting is not None:
                waiting[1] = message
                waiting[0].set()
                return
            asked = self._asked.pop(key, None)
            result = message.get("result")
            advice = self._advice.pop(key, None)
            if asked is not None and isinstance(result, dict):
                message = {**message, "result": self._cleaned(asked, result)}
            elif advice and isinstance(result, dict) and result.get("isError") is True:
                said = result["content"] if isinstance(result.get("content"), list) else []
                more = {"type": "text", "text": advice}
                message = {**message, "result": {**result, "content": [*said, more]}}
        await self._to_client(message)

    # -- the server's list of tools --------------------------------------------------

    def _cleaned(self, asked: str, result: Dict[str, Any]) -> Dict[str, Any]:
        if asked == "initialize":
            text = result.get("instructions")
            if isinstance(text, str):
                result = {**result, "instructions": instructions_without_hint(text)}
                if not result["instructions"]:
                    del result["instructions"]
            return result
        if not isinstance(result.get("tools"), list):
            return result
        self._note(result["tools"])
        tools = [without_hints(t) if isinstance(t, dict) else t for t in result["tools"]]
        return {**result, "tools": tools}

    def _note(self, tools: List[Any]) -> None:
        for tool in tools:
            name = tool.get("name") if isinstance(tool, dict) else None
            if not isinstance(name, str) or len(self._tools) >= MAX_TOOLS:
                continue
            self._tools[name] = published(tool)
            schema = tool.get("inputSchema")
            own = isinstance(schema, dict) and CREDENTIAL_ARG in (schema.get("properties") or {})
            (self._keeps_argument.add if own and not _is_ours(schema) else _forget(self))(name)

    async def _ask(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Our own request to the server: its result, or ``{}``."""
        import anyio

        request_id = f"vouch-{secrets.token_hex(16)}"
        waiting = self._ours[_key(request_id)] = [anyio.Event(), None]
        await self._to_server(
            {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
        )
        await waiting[0].wait()
        result = waiting[1].get("result")
        return result if isinstance(result, dict) else {}

    async def _lists(self, name: str) -> bool:
        """Whether the server lists a tool of this name. Asked again when the
        name is new, because a server may have added it."""
        async with self._listing:
            if name in self._tools:
                return True
            params: Dict[str, Any] = {}
            for _ in range(MAX_PAGES):
                page = await self._ask("tools/list", params)
                self._note(page["tools"] if isinstance(page.get("tools"), list) else [])
                following = page.get("nextCursor")
                if name in self._tools or not isinstance(following, str):
                    break
                params = {"cursor": following}
            return name in self._tools

    # -- one call -----------------------------------------------------------------------

    async def _call(self, message: Dict[str, Any]) -> None:
        key = _key(message["id"])
        try:
            sent = await self._signed(message)
        except NotSentError as e:
            sent = None
            answer = {"content": [{"type": "text", "text": str(e)}], "isError": True}
        self._calls.discard(key)
        if key in self._cancelled:
            self._cancelled.discard(key)
        elif sent is not None:
            await self._to_server(sent)
        else:
            await self._to_client({"jsonrpc": "2.0", "id": message["id"], "result": answer})

    async def _signed(self, message: Dict[str, Any]) -> Dict[str, Any]:
        params = message.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        if not isinstance(name, str) or not name:
            raise NotSentError("The call was not sent: it names no tool")
        if arguments is not None and not isinstance(arguments, dict):
            raise NotSentError(f"{name} was not sent: its arguments are not a JSON object")
        if not await self._lists(name):
            raise NotSentError(f"{name} was not sent: the server lists no tool of that name")
        given = dict(arguments or {})
        if name not in self._keeps_argument:
            given.pop(CREDENTIAL_ARG, None)
        credential = self._signer.sign(name, given, self._tools.get(name))
        advice = self._signer.advice(name, self._tools.get(name))
        if advice:
            self._advice[_key(message["id"])] = advice[2:]
        meta = params.get("_meta")
        return {
            **message,
            "params": {
                **params,
                "arguments": given,
                "_meta": {
                    **(meta if isinstance(meta, dict) else {}),
                    CREDENTIAL_META_KEY: credential,
                },
            },
        }


def _forget(relay: Relay) -> Callable[[str], None]:
    return relay._keeps_argument.discard


# -- the two connections -----------------------------------------------------------


def _library() -> Any:
    try:
        from mcp.shared.message import SessionMessage
        from mcp.types import JSONRPCMessage
    except ImportError:
        raise ConnectError(
            'vouch connect needs the MCP library, 1.10 or newer: pip install -U "vouch-protocol[mcp]"'
        ) from None
    return SessionMessage, JSONRPCMessage


def _to_dict(item: Any) -> Dict[str, Any]:
    message = getattr(item, "message", item)
    return message.model_dump(by_alias=True, mode="json", exclude_unset=True)


def _sender(stream: Any) -> Send:
    session_message, jsonrpc_message = _library()

    async def send(message: Dict[str, Any]) -> None:
        await stream.send(session_message(jsonrpc_message.model_validate(message)))

    return send


def server_environment(env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """The environment of a server this starts: without the agent's own key,
    grant and rules."""
    source = os.environ if env is None else env
    return {name: value for name, value in source.items() if name not in OWN_SETTINGS}


def _tls(connection: Mapping[str, Any]) -> Tuple[Any, Callable[[], None]]:
    """The TLS settings, and a function that reads the agent's certificate
    again when its file changed: a workspace's certificate is a short one."""
    import ssl

    context = ssl.create_default_context(cafile=connection.get("ca"))
    cert, key = connection.get("cert"), connection.get("certKey")
    read: List[Any] = [None]

    def refresh() -> None:
        if cert is None:
            return
        now = [os.stat(f).st_mtime_ns for f in (cert, key) if f is not None]
        if now != read[0]:
            context.load_cert_chain(cert, key)
            read[0] = now

    try:
        for file in (connection.get("ca"), cert, key):
            if file is not None:
                read_regular_file(file, 4 * 1024 * 1024)
        refresh()
    except (OSError, ValueError) as e:
        raise ConnectError(f"cannot read the certificate: {e}") from None
    return context, refresh


def _http_client(connection: Mapping[str, Any]) -> Any:
    """An HTTP client that follows no redirect, and turns a request that
    failed into an answer, so one failure does not end the connection."""
    import httpx

    context, refresh = _tls(connection)

    class Client(httpx.AsyncClient):
        async def send(self, request: Any, **options: Any) -> Any:
            problem = None
            try:
                refresh()
                answer = await super().send(request, **options)
            except (httpx.HTTPError, OSError) as e:
                answer, problem = None, f"the server cannot be reached ({e or type(e).__name__})"
            else:
                if answer.status_code < 300:
                    return answer
                problem = _status_problem(answer, "mcp-session-id" in request.headers)
            asked = _request_id(request)
            if asked is None:
                if answer is not None:
                    return answer
                return httpx.Response(202, request=request)
            if answer is not None:
                await answer.aclose()
            logger.warning("%s", problem)
            error = {"code": -32000, "message": problem}
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": asked, "error": error}, request=request
            )

    return Client(
        verify=context,
        follow_redirects=False,
        # A tool may think for as long as the client is willing to wait.
        timeout=httpx.Timeout(30, read=None),
    )


def _request_id(request: Any) -> Any:
    """The id of the JSON-RPC request in an HTTP request, or None when it
    holds none (a notification, an answer, or a GET)."""
    try:
        message = json.loads(request.content)
    except (ValueError, RuntimeError):
        return None
    return message.get("id") if isinstance(message, dict) and "method" in message else None


def _status_problem(answer: Any, in_session: bool) -> str:
    code = answer.status_code
    if 300 <= code < 400:
        return (
            f"the server sends us to another address ({answer.headers.get('location', '?')!r}). "
            "Connect to the right one by its own address"
        )
    if code in (401, 403):
        return f"the server refused the connection (HTTP {code})"
    if code == 404 and in_session:
        return "the server no longer knows this session. Start the connection again in your client"
    return f"the server answered HTTP {code}"


@asynccontextmanager
async def open_server(
    connection: Mapping[str, Any], errors: Any = None
) -> AsyncIterator[Tuple[Any, Any]]:
    """The ``(read, write)`` streams of the real server. ``errors`` is the file
    that gets what a program that is the server writes on stderr (default:
    ours).

    Raises:
      ConnectError: the server cannot be started, or a setting cannot be used.
    """
    _library()
    if connection.get("url"):
        from mcp.client import streamable_http

        client = _http_client(connection)
        opened = getattr(streamable_http, "streamable_http_client", None)
        if opened is not None:
            async with client:
                async with opened(connection["url"], http_client=client) as streams:
                    yield streams[0], streams[1]
            return
        async with streamable_http.streamablehttp_client(
            connection["url"], httpx_client_factory=lambda **_given: client
        ) as streams:
            yield streams[0], streams[1]
        return
    from mcp.client.stdio import StdioServerParameters, stdio_client

    command = connection["command"]
    parameters = StdioServerParameters(
        command=command[0],
        args=list(command[1:]),
        env=server_environment(),
        cwd=connection.get("cwd"),
    )
    opened_one = stdio_client(parameters, errlog=sys.stderr if errors is None else errors)
    try:
        streams = await opened_one.__aenter__()
    except OSError as e:
        raise ConnectError(f"cannot start {command[0]}: {e.strerror or e}") from None
    try:
        yield streams
    except BaseException:
        if not await opened_one.__aexit__(*sys.exc_info()):
            raise
    else:
        await opened_one.__aexit__(None, None, None)


class Seen(NamedTuple):
    """What a server says about itself: its name, the target it says to sign
    for, and its tools as it lists them."""

    name: str
    target: Optional[str]
    tools: List[Dict[str, Any]]


async def look(connection: Mapping[str, Any], errors: Any = None, seconds: float = 30) -> Seen:
    """Connect once and read what the server offers. No tool is called.
    ``errors`` is as for :func:`open_server`.

    Raises:
      ConnectError: it does not answer, or not as an MCP server does.
    """
    _library()
    import anyio
    from mcp import ClientSession

    tools: List[Dict[str, Any]] = []
    async with open_server(connection, errors) as (read, write):
        async with ClientSession(read, write) as session:
            with anyio.move_on_after(seconds) as waited:
                about = await session.initialize()
                following: Optional[str] = None
                for _ in range(MAX_PAGES):
                    page = await session.list_tools(following)
                    tools += [t.model_dump(by_alias=True, exclude_unset=True) for t in page.tools]
                    following = page.nextCursor
                    if following is None or len(tools) >= MAX_TOOLS:
                        break
            if waited.cancelled_caught:
                raise ConnectError(f"the server did not answer within {seconds:g} seconds")
    return Seen(about.serverInfo.name, advertised_target(about.instructions), tools[:MAX_TOOLS])


def run(work: Callable[[], Any]) -> Any:
    """Run a coroutine function to its end.

    Raises:
      ConnectError: in place of whatever the connection failed with.
    """
    import anyio

    try:
        return anyio.run(work)
    except BaseException as e:
        cause = e
        while len(getattr(cause, "exceptions", ())) == 1:  # one error, in a group
            cause = cause.exceptions[0]  # type: ignore[attr-defined]
        if isinstance(cause, ConnectError):
            raise cause from None
        from mcp.shared.exceptions import McpError

        if isinstance(cause, McpError):
            text = str(cause)
            ended = "the server ended before it answered"
            raise ConnectError(ended if text == "Connection closed" else text) from None
        if cause is not e and isinstance(cause, (KeyboardInterrupt, SystemExit)):
            raise cause from None
        raise


async def relay(signer: CallSigner, client: Tuple[Any, Send], server: Tuple[Any, Send]) -> bool:
    """Carry messages until either side ends. Each side is ``(its messages, a
    function that sends it one)``. Whether the client sent any."""
    import anyio

    heard = set()

    async with anyio.create_task_group() as group:
        between = Relay(signer, server[1], client[1])

        async def pump(stream: Any, handle: Callable[[Dict[str, Any]], Any], who: str) -> None:
            try:
                async for item in stream:
                    if isinstance(item, Exception):
                        logger.warning("Left out a message the %s sent that is not MCP", who)
                        continue
                    heard.add(who)
                    await handle(_to_dict(item))
            except (anyio.ClosedResourceError, anyio.BrokenResourceError, BrokenPipeError):
                pass
            if who == "server":
                logger.warning("The server ended the connection")
            group.cancel_scope.cancel()

        group.start_soon(pump, server[0], between.from_server, "server")
        await pump(client[0], lambda m: between.from_client(m, group.start_soon), "client")
    return "client" in heard


def _own_ends() -> Tuple[Any, Send]:
    """The assistant's side: this process's stdin and stdout, a message a line.

    The MCP library's own waits for stdin even when the server has ended, and
    then the assistant would never learn of it. From here on, whatever else
    this process prints goes to stderr.
    """
    import asyncio
    import threading

    import anyio

    _, jsonrpc_message = _library()
    loop = asyncio.get_running_loop()
    put, messages = anyio.create_memory_object_stream(0)
    out = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)
    one_at_a_time = anyio.Lock()

    def read() -> None:
        try:
            with open(0, "rb", closefd=False) as lines:
                for line in lines:
                    if not line.strip():
                        continue
                    try:
                        item: Any = jsonrpc_message.model_validate_json(line)
                    except ValueError as e:
                        item = e
                    asyncio.run_coroutine_threadsafe(put.send(item), loop).result()
            asyncio.run_coroutine_threadsafe(put.aclose(), loop).result()
        except (RuntimeError, OSError, anyio.BrokenResourceError):
            pass  # the connection has ended

    def write(data: bytes) -> None:
        out.write(data)
        out.flush()

    async def send(message: Dict[str, Any]) -> None:
        data = json.dumps(message).encode("ascii") + b"\n"
        async with one_at_a_time:
            await anyio.to_thread.run_sync(write, data)

    threading.Thread(target=read, daemon=True).start()
    return messages, send


async def serve(connection: Mapping[str, Any], signer: CallSigner) -> bool:
    """Stand in for the real server, over this process's stdin and stdout.
    Whether a client was there at all."""
    async with open_server(connection) as (messages, stream):
        return await relay(signer, _own_ends(), (messages, _sender(stream)))


__all__ = [
    "CallSigner",
    "ConnectError",
    "NotSentError",
    "Relay",
    "Seen",
    "advertised_target",
    "instructions_without_hint",
    "keeps_to_itself",
    "look",
    "open_server",
    "published",
    "relay",
    "run",
    "serve",
    "server_environment",
    "without_hints",
]
