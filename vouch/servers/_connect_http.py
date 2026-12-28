"""What ``vouch connect`` reads from a server, and its HTTP client.

The MCP library leaves a call without an answer when a connection breaks, when
an answer cannot be read, or when the server has started again. Here each of
these ends in an answer: the real one where it can still be had, else an error.
"""

from __future__ import annotations

import contextlib
import functools
import json
import logging
import os
import re
import shlex
import socket
import time
from http.cookiejar import DefaultCookiePolicy
from typing import (
    Any,
    AsyncIterator,
    Awaitable,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Set,
    Tuple,
)
from urllib.parse import urlsplit

import anyio

from vouch._readfile import read_regular_file
from vouch.servers._connection import ConnectError

logger = logging.getLogger("vouch.connect")


def _http_library() -> Any:
    """The HTTP client library the installed MCP library's transport takes a
    client of: httpx2 on mcp 2.x, httpx on mcp 1.x. The two have one API."""
    import importlib

    try:
        from mcp.client import streamable_http
    except Exception:  # noqa: BLE001 - no MCP library: library() says what to install
        return importlib.import_module("httpx")
    return getattr(streamable_http, "httpx2", None) or importlib.import_module("httpx")


httpx = _http_library()

SESSION = "mcp-session-id"

#: How long a message that has no answer, and a goodbye, may take.
SENDING_SECONDS = 10
GOODBYE_SECONDS = 5

#: How long the start of a new session may take, and its first stream.
STARTING_SECONDS = 30
STREAM_SECONDS = 5

#: A stream that ends sooner than this was not held open: it ended at once.
AT_ONCE = 1

#: How long the server's own stream has to stay open before a call goes out.
OPEN_SECONDS = 0.1

#: How long a call waits for it once a call before it waited in vain, and once
#: two did.
ONE_TRY_SECONDS = 2
A_MOMENT = 0.5

#: How often it is asked for while a call is open, which may ask the user.
AGAIN_SECONDS = 1

#: When a connection counts as gone: nothing came for so long, and then none
#: of so many questions, so far apart, whether the other end is there.
_SILENCE = {"TCP_KEEPIDLE": 30, "TCP_KEEPALIVE": 30, "TCP_KEEPINTVL": 15, "TCP_KEEPCNT": 6}
_SILENCE["TCP_USER_TIMEOUT"] = 120_000  # and what was sent was not received, in ms

#: How often a stream that broke is asked for again while the server is away,
#: or gives nothing, and how often the user's answer is sent again. And for how
#: long the first of these goes on, when each try takes long.
TRIES = 10
TRYING_SECONDS = 60
#: How long each of those tries waits for the first word, in seconds. Many
#: servers say something every 15 seconds. The last try waits longer.
FIRST_BYTE_SECONDS = 20
LAST_TRY_SECONDS = 60

#: What a server says that will take the request later: the connection it had
#: is not gone for it yet, or it has too much to do.
_LATER = (409, 429)

#: The largest answer, or event, that is read.
MOST_MB = 64

#: What a call ends with when the server may have got it.
MAY_HAVE_RUN = ". The call may have run: check that before you send it again"
_BROKEN = "the connection broke before the answer came"
_CANNOT_BE_READ = "the server's answer cannot be read"
_TOO_LARGE = f"the server's answer is larger than {MOST_MB} MB"
_CANCELLED_CALL = "cancelled"
_NEW_REVISION_ONLY = "the server speaks only the 2026-07-28 revision of MCP"

#: What a server answers ``initialize`` with when it speaks only the
#: 2026-07-28 revision: "unsupported protocol version", or "no such method".
NEW_REVISION_ONLY_CODES = (-32022, -32601)

_INITIALIZED = b'{"jsonrpc":"2.0","method":"notifications/initialized"}'
_OTHER_TOOLS = b'{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}'
_TAKEN_BACK = {"jsonrpc": "2.0", "method": "notifications/cancelled"}


# -- messages ----------------------------------------------------------------------


class _Messages:
    """How mcp 2.x reads a JSON-RPC message, under the two names the 1.x
    ``JSONRPCMessage`` model has for it."""

    def __init__(self, adapter: Any) -> None:
        self._adapter = adapter

    def model_validate(self, value: Any) -> Any:
        return self._adapter.validate_python(value, by_name=False)

    def model_validate_json(self, text: Any) -> Any:
        return self._adapter.validate_json(text, by_name=False)


def library() -> Any:
    """``(SessionMessage, a reader of JSON-RPC messages)`` of the installed
    MCP library, 1.x or 2.x.

    Raises:
      ConnectError: there is none.
    """
    try:
        from mcp.shared.message import SessionMessage
        from mcp.types import JSONRPCMessage
    except ImportError:
        raise ConnectError(
            'vouch connect needs the MCP library, 1.10 or newer: pip install -U "vouch-protocol[mcp]"'
        ) from None
    if callable(getattr(JSONRPCMessage, "model_validate", None)):
        return SessionMessage, JSONRPCMessage  # mcp 1.x: a model
    from mcp.types import jsonrpc_message_adapter  # mcp 2.x: a union of models

    return SessionMessage, _Messages(jsonrpc_message_adapter)


def to_dict(item: Any) -> Dict[str, Any]:
    message = getattr(item, "message", item)
    return message.model_dump(by_alias=True, mode="json", exclude_unset=True)


def key_of(request_id: Any) -> str:
    """A JSON-RPC id as a dict key: 1 and "1" are two ids."""
    return json.dumps(request_id)


# A text that never closes goes on to the end, so that no part is read twice.
_TOKENS = re.compile(r'"(?:[^"\\]|\\.)*(?:"|\\?\Z)|[{}\[\]]|[^\s"{}\[\],:]+', re.DOTALL)


def id_in(text: str) -> Any:
    """The id of a message whose text cannot be read as a whole, or None."""
    depth, wanted = 0, False
    for found in _TOKENS.finditer(text):
        token = found[0]
        if wanted:
            try:
                value = json.loads(token)
            except ValueError:
                return None
            return value if isinstance(value, (int, str)) else None
        depth += (token in "{[") - (token in "}]")
        wanted = depth == 1 and token == '"id"'
    return None


def lost(request_id: Any, problem: str) -> Dict[str, Any]:
    error = {"code": -32000, "message": problem}
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def mended(text: str) -> Dict[str, Any]:
    """A message the MCP library cannot read, with half characters (a server
    that shortens text can cut one in two) replaced by a mark.

    Raises:
      ValueError: it cannot be read then either.
    """
    try:
        whole = json.dumps(json.loads(text), ensure_ascii=False)
    except RecursionError:
        raise ValueError("it is too deep") from None
    whole = whole.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    return to_dict(library()[1].model_validate_json(whole))


def _readable(text: bytes) -> Tuple[bytes, Any]:
    """``(a message as the MCP library can read it, the id it answers or None)``.

    Raises:
      ValueError: it cannot be read.
    """
    try:
        message = library()[1].model_validate_json(text)
        message = getattr(message, "root", message)  # mcp 1.x wraps it once more
        return text, None if hasattr(message, "method") else message.id
    except ValueError:
        held = mended(text.decode("utf-8", "replace"))
        return json.dumps(held).encode("ascii"), None if "method" in held else held.get("id")


def read_after_all(problem: Exception) -> Optional[Dict[str, Any]]:
    """The message of the server behind an error of the MCP library, else an
    error for the request it answers, else None."""
    errors = getattr(problem, "errors", None)
    try:
        text = errors()[0]["input"] if callable(errors) else None
    except (ValueError, LookupError, TypeError):
        text = None
    if isinstance(text, dict):  # JSON, and not a message
        asked = None if "method" in text else text.get("id")
        asked = asked if isinstance(asked, (int, str)) else None
    else:
        if isinstance(text, (bytes, bytearray)):
            text = bytes(text).decode("utf-8", "replace")
        if not isinstance(text, str):
            return None
        try:
            return mended(text)
        except ValueError:
            asked = id_in(text)
    return None if asked is None else lost(asked, _CANNOT_BE_READ)


# -- event streams -----------------------------------------------------------------

_BLANK_LINE = re.compile(rb"(?:\r\n|\n|\r(?!\n))(?:\r\n|\n|\r)")
_LINE_END = re.compile(rb"\r\n|\n|\r")


class _TooLarge(ValueError):
    pass


class _Cancelled(Exception):
    """The client cancelled the request."""


async def _events(parts: AsyncIterator[bytes]) -> AsyncIterator[Dict[bytes, bytes]]:
    """The whole events in ``parts``, as their fields. One that was cut off is
    left out: the server sends it again to whoever asks for it."""
    held = bytearray()
    async for part in parts:
        looked = max(len(held) - 3, 0)
        held += part
        start = 0
        for end in [found.end() for found in _BLANK_LINE.finditer(held, looked)]:
            fields: Dict[bytes, bytes] = {}
            data: List[bytes] = []
            for line in _LINE_END.split(bytes(held[start:end])):
                name, _, value = line.partition(b":")
                value = value[1:] if value.startswith(b" ") else value
                if name == b"data":
                    data.append(value)
                else:
                    fields[name] = value
            if data:
                fields[b"data"] = b"\n".join(data)
            start = end
            yield fields
        del held[:start]
        if len(held) > MOST_MB * 1024 * 1024:
            raise _TooLarge(_TOO_LARGE)


def _as_event(text: bytes) -> bytes:
    """A message as an event without a number: the MCP library would ask for
    the rest of a stream with numbers by itself, a few times."""
    for held, plain in ((b"\xe2\x80\xa8", b"\\u2028"), (b"\xe2\x80\xa9", b"\\u2029")):
        text = text.replace(held, plain)  # which some readers take for the end of a line
    text = _LINE_END.sub(b" ", text.replace(b"\xc2\x85", b"\\u0085"))
    return b"event: message\ndata: %b\n\n" % text


def _as_events(messages: List[bytes]) -> bytes:
    return b"".join(map(_as_event, messages))


class _Stream:
    """The messages of one event stream of the server, over one connection or
    more: ``last`` is the last event it gave a number, and ``wait`` how many
    seconds it wants us to wait before we ask for more, 0 when it does not say.
    ``empty`` counts the connections in a row that ended at once with nothing.
    ``asked`` is the id of the request it answers, None for the server's own
    stream, ``opened`` is when its last connection was made, and ``gave`` says
    whether that one brought a message. ``before`` is an event that was given
    up because nothing came after it, and ``known`` says that the server knew
    it all the same."""

    def __init__(self, client: "Client", asked: Any = None) -> None:
        self._client, self.asked = client, asked
        self.last, self.wait, self.empty = b"", 0.0, 0
        self.opened: Optional[float] = None
        self.gave, self.before, self.known = False, b"", False

    def lasted(self, seconds: float) -> bool:
        """Whether the server held the last connection open for so long."""
        return self.opened is not None and time.monotonic() - self.opened > seconds

    async def messages(self, answer: Any) -> AsyncIterator[Tuple[bytes, Any]]:
        """Each message as :func:`_readable` gives it.

        Raises:
          ValueError: an answer to a request cannot be read.
        """
        session, self.opened = answer.request.headers.get(SESSION), time.monotonic()
        self.empty += 1
        try:
            async for event in _events(answer.aiter_bytes()):
                if event.get(b"id") or event.get(b"data"):  # a comment is nothing
                    self.empty = 0
                self.last = event.get(b"id", self.last)
                if re.fullmatch(rb"[0-9]{1,9}", event.get(b"retry", b"")):
                    self.wait = min(max(int(event[b"retry"]) / 1000, 0.5), 30)
                if not event.get(b"data") or event.get(b"event", b"message") != b"message":
                    continue
                self.gave = True
                try:
                    text, answers = _readable(event[b"data"])
                except ValueError:
                    words = event[b"data"].decode("utf-8", "replace")
                    if self.asked is not None and (
                        '"method"' not in words or id_in(words) is not None
                    ):
                        raise
                    logger.warning("Left out a message the server sent that is not MCP")
                    continue
                if answers is not None:
                    yield text, answers
                    continue
                for one in self._client.numbered(text, session, self):
                    yield one, None
        finally:
            if self.lasted(AT_ONCE):
                self.empty = 0


async def _next(messages: AsyncIterator[Any]) -> Any:
    """The next one, or None at the end."""
    async for one in messages:
        return one
    return None


class _Question:
    """Something the server asks the user. ``calls`` are the requests that were
    open when it did, and ``lost`` says that one of them got no answer: when
    none of them is open any more, nobody waits for what the user says.
    ``sending`` is the scope in which that goes to the server, and ``accepted``
    says that it is a yes."""

    def __init__(self, session: Optional[str], theirs: Any, stream: _Stream, calls: Set[str]):
        self.session, self.theirs, self.stream, self.calls = session, theirs, stream, calls
        self.sending, self.lost, self.accepted = anyio.CancelScope(), False, False


class _Answer(httpx.AsyncByteStream):
    """The event stream that answers one request, with the answer in it for
    certain. When the connection breaks before that, it goes on from the last
    event the server gave a number, on a new one."""

    def __init__(self, client: "Client", request: Any, answer: Any, first: bytes) -> None:
        self._client, self._request, self._answer = client, request, answer
        self._first = first

    async def __aiter__(self) -> AsyncIterator[bytes]:
        asked, problem = _asked(self._request), _BROKEN
        stream, until = _Stream(self._client, asked), self._client.until_cancelled
        if self._first:
            yield self._first
        while self._answer is not None and problem == _BROKEN:
            messages = stream.messages(self._answer)
            try:
                while True:
                    found = await until(asked, functools.partial(_next, messages))
                    if found is None:
                        break
                    text, answers = found
                    if answers is not None and str(answers) != str(asked):
                        # The MCP library would take it for the end.
                        logger.warning("Left out an answer to another request")
                        continue
                    if answers is not None:
                        yield _as_events([*self._client.answered(asked), text])
                        return
                    yield _as_event(text)
            except _Cancelled:
                problem = _CANCELLED_CALL
            except ValueError as e:
                problem = str(e) if isinstance(e, _TooLarge) else _CANNOT_BE_READ
            except Exception as e:  # noqa: BLE001 - however it broke, it ends in an answer
                logger.info("The server's answer was cut off (%s)", _words(e))
            await self._answer.aclose()
            self._answer = None
            if problem == _BROKEN and stream.last and stream.empty < TRIES:
                try:
                    rest = await until(asked, lambda: self._client.rest_of(self._request, stream))
                    self._answer = rest
                except _Cancelled:
                    problem = _CANCELLED_CALL
        yield _as_events(self._client.last_words(asked))
        if problem != _CANCELLED_CALL:
            logger.warning("%s", problem)
            problem += _may_have_run(self._request)
        yield _as_event(json.dumps(lost(asked, problem)).encode())

    async def aclose(self) -> None:
        if self._answer is not None:
            await self._answer.aclose()


class _Heard(httpx.AsyncByteStream):
    """What the server says of its own accord, for as long as the MCP library
    listens."""

    def __init__(self, messages: Any) -> None:
        self._messages = messages

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for text in self._messages:
            yield _as_event(text)

    async def aclose(self) -> None:
        self._messages.close()


# -- the client --------------------------------------------------------------------


def _message(request: Any) -> Dict[str, Any]:
    """The JSON-RPC message in an HTTP request, or ``{}``."""
    try:
        message = json.loads(request.content)
    except (ValueError, RuntimeError):
        return {}
    return message if isinstance(message, dict) else {}


def _asked(request: Any) -> Any:
    """The id of the JSON-RPC request in an HTTP request, or None when it
    holds none (a notification, an answer, or a GET)."""
    message = _message(request)
    return message.get("id") if "method" in message else None


def _may_have_run(request: Any) -> str:
    return MAY_HAVE_RUN if _message(request).get("method") == "tools/call" else ""


def _copy(request: Any, content: bytes, session: Optional[str], **more: Any) -> Any:
    """``request`` with this content (a GET when there is none), in a session."""
    left_out = {SESSION, "content-length", "transfer-encoding", *more}
    left_out |= set() if content else {"content-type"}
    headers = {n: value for n, value in request.headers.items() if n not in left_out}
    headers.update({**more, **({} if session is None else {SESSION: session})})
    method = "POST" if content else "GET"
    return httpx.Request(method, request.url, headers=headers, content=content or None)


def _limit(request: Any, seconds: Optional[float], connect: float = 30) -> Any:
    request.extensions["timeout"] = httpx.Timeout(connect, read=seconds).as_dict()
    return request


async def _ask_if_there(event: str, info: Mapping[str, Any]) -> None:
    """Have the computer notice a connection that is gone. A router can forget
    one in silence, and a laptop that slept does not hear of its end. This runs
    for each step of a request, and a new connection is one."""
    if event != "connection.connect_tcp.complete":
        return
    held = info["return_value"].get_extra_info("socket")
    if held is None:
        return
    with contextlib.suppress(OSError):
        held.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for name, value in _SILENCE.items():  # no system has all of them
        with contextlib.suppress(OSError, AttributeError):
            held.setsockopt(socket.IPPROTO_TCP, getattr(socket, name), value)


def _is_event_stream(answer: Any) -> bool:
    return answer.headers.get("content-type", "").lower().startswith("text/event-stream")


class _Cookies(DefaultCookiePolicy):
    """Takes no cookie that no header can hold: the next request, which may go
    out at any moment, would end the connection."""

    def set_ok(self, cookie: Any, request: Any) -> bool:
        return f"{cookie.name}{cookie.value}".isascii() and super().set_ok(cookie, request)


class Client(httpx.AsyncClient):
    """An HTTP client for the MCP library. It follows no redirect. A request
    that failed gets an answer that says so, so one failure does not end the
    connection. When the server no longer knows the session (it was started
    again), the session is started again too, and the request goes out in it."""

    #: Runs a coroutine function until the connection ends.
    start: Callable[..., Any]

    def __init__(
        self, connection: Mapping[str, Any], context: Any, refresh: Callable[[], None]
    ) -> None:
        from vouch.servers.common import is_loopback_host

        super().__init__(
            verify=context,
            follow_redirects=False,
            # A proxy would carry what is meant for this computer over the network.
            trust_env=not is_loopback_host(urlsplit(connection["url"]).hostname or ""),
            # A tool may think for as long as the client is willing to wait.
            timeout=httpx.Timeout(30, read=None),
            limits=httpx.Limits(max_connections=None, max_keepalive_connections=20),
        )
        self.cookies.jar.set_policy(_Cookies())
        self._refresh = refresh
        self._shows_itself = connection["url"][:5] == "http:" or "cert" in connection
        self._hello: Any = None  # the request that started the session
        self._session: Optional[str] = None  # the one there is now
        self._starting = anyio.Lock()
        self._cancelled: set = set()  # requests that nobody waits for any more
        self._waiting: Dict[str, Any] = {}  # the scope in which each request waits
        self._calls: Set[str] = set()  # requests that have no answer yet
        # What the server asks and the user has not answered yet, by our number
        # for it, and what is answered and the server may not know yet.
        self._questions: Dict[str, _Question] = {}
        self._answers: Set[_Question] = set()
        self._numbers = 0
        self._news: List[bytes] = []  # what the client has to learn with the next answer
        self._listening: Any = None  # the scope in which the server's own stream is read
        self._heard = anyio.Event()  # it is open, or it cannot be had
        self._hurry = anyio.Event()  # a call is about to go out: open it now
        self._has_one = False  # the server opened one before
        self._patience = 0.0  # how long a call waits for it, in seconds
        self._away = False  # the last try to open it reached no server
        self._held_up = 0  # calls that wait for it
        self._trying: Any = None  # the scope of a GET without an answer, and since when
        self._there: Optional[float] = None  # since when the server answers calls again

    async def _send(self, request: Any, **options: Any) -> Any:
        try:
            self._refresh()
        except OSError as e:
            raise httpx.ConnectError(f"this agent's certificate: {e}") from None
        request.extensions["trace"] = _ask_if_there
        try:
            return await super().send(request, **options)
        except httpx.InvalidURL as e:  # it reads the address a server sends us to all the same
            raise httpx.RemoteProtocolError(str(e)) from e

    async def until_cancelled(self, asked: Any, wait: Callable[[], Awaitable[Any]]) -> Any:
        """What ``wait()`` gives, for the request with the id ``asked``.

        Raises:
          _Cancelled: the client cancelled that request before it came.
        """
        key = key_of(asked)
        if key not in self._cancelled:
            try:
                with anyio.CancelScope() as self._waiting[key]:
                    return await wait()
            finally:
                self._waiting.pop(key, None)
        raise _Cancelled

    async def send(self, request: Any, **options: Any) -> Any:
        message = _message(request)
        method, asked = message.get("method"), _asked(request)
        if request.method == "GET":
            return self._listen(request)
        if method is None and "id" in message:
            question = self._questions.pop(str(message["id"]), None)
            if question is None:
                logger.warning("Left out an answer to nothing the server still asks")
            else:
                self._answer(question, message, request)
            return httpx.Response(202, request=request)
        if method == "notifications/cancelled":
            stopped = (message.get("params") or {}).get("requestId")
            self._cancelled.add(key_of(stopped))
            # At once: the server may hear of this later than of a yes.
            if key_of(stopped) in self._calls:
                self._news += self.lose(stopped)
                self._say_no(key_of(stopped), request)
        if asked is not None:
            self._calls.add(key_of(asked))
            await self._own_stream()
        if SESSION in request.headers:
            request.headers.pop(SESSION)
            if self._session is not None:
                request.headers[SESSION] = self._session
        if request.method == "DELETE":  # goodbye, which need not be heard
            _limit(request, GOODBYE_SECONDS, GOODBYE_SECONDS)
        elif asked is None:
            _limit(request, SENDING_SECONDS)
        answer = None
        try:
            if asked is None:
                answer = await self._send(request, **options)
            else:
                answer = await self.until_cancelled(asked, lambda: self._send(request, **options))
            if asked is not None and await self._unknown(request, answer):
                again = await self._start_again(request)
                if again is not None:
                    await answer.aclose()
                    request, answer = again, None
                    answer = await self.until_cancelled(asked, lambda: self._send(again, **options))
            if method == "initialize" and answer.status_code < 300:
                self._hello, self._session = request, answer.headers.get(SESSION)
            if answer.status_code < 300:
                self._there = self._there or time.monotonic()
                if request.method == "DELETE":  # the library knows no other word for it
                    answer.status_code = 204
                return answer if asked is None else await self._whole(request, answer)
            if method == "initialize":
                code = await _new_revision_only(answer)
                if code is not None:  # the client asks with server/discover then
                    await answer.aclose()
                    return self._no_answer(request, _NEW_REVISION_ONLY, code)
            problem = _status_problem(answer, SESSION in request.headers)
            if answer.status_code >= 500:
                problem += _may_have_run(request)
        except _Cancelled:
            return self._no_answer(request, _CANCELLED_CALL)
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as e:
            problem = f"the server cannot be reached ({_words(e)})"
        except (httpx.HTTPError, OSError, ValueError, RuntimeError) as e:
            problem = f"{_BROKEN} ({_words(e)}){_may_have_run(request)}"
            if method == "initialize" and not self._shows_itself:
                problem += ". It may want this agent's certificate: --cert FILE --cert-key FILE"
        finally:
            if method == "notifications/cancelled":
                # Now that the server knows. Some never end the answer to a
                # request that was cancelled, and too many would stay open.
                key = key_of((message.get("params") or {}).get("requestId"))
                if key in self._waiting:
                    self._waiting[key].cancel()
        self._there = None
        if answer is not None:
            await answer.aclose()
        if request.method == "DELETE":  # a goodbye, and a server need not take one
            return httpx.Response(204, request=request)
        logger.warning("%s", problem)
        if asked is None:
            return httpx.Response(202, request=request)
        return self._no_answer(request, problem)

    def _no_answer(self, request: Any, problem: str, code: int = -32000) -> Any:
        """The answer to a request that gets none from the server."""
        asked = _asked(request)
        said = lost(asked, problem)
        said["error"]["code"] = code
        text = _as_events(self.last_words(asked) + [json.dumps(said).encode()])
        headers = {"content-type": "text/event-stream"}
        return httpx.Response(200, headers=headers, content=text, request=request)

    def _answer(self, question: _Question, message: Dict[str, Any], request: Any) -> None:
        """Send the server this message as the answer to what it asked."""
        content = json.dumps({**message, "id": question.theirs}).encode("ascii")
        said = message.get("result")
        question.accepted = isinstance(said, dict) and said.get("action") == "accept"
        self._answers.add(question)
        self.start(self._deliver, _copy(request, content, question.session), question)

    def _say_no(self, stopped: str, request: Any) -> None:
        """The user stopped a call, and a yes is still on its way to a question
        of that call, or of another one that is still open. Nobody can tell
        which, so the server gets a no."""
        error = {"code": -32000, "message": "the user stopped the call"}
        for one in [q for q in self._answers if q.accepted and stopped in q.calls]:
            if not one.sending.cancel_called:
                one.sending.cancel()
                no = _Question(one.session, one.theirs, one.stream, one.calls)
                self._answer(no, {"jsonrpc": "2.0", "error": error}, request)

    async def _deliver(self, request: Any, question: _Question) -> None:
        try:
            with question.sending:
                await self._send_until_there(request, question)
        finally:
            self._answers.discard(question)

    async def _send_until_there(self, request: Any, question: _Question) -> None:
        """Send the user's answer until the server has it: its tool waits for
        it. The server takes one, so a second copy does no harm. It is sent
        again only while a call is open that may have asked: a server can use
        the number of a question again. Without a session that has to be known
        for certain, because the server may have started again."""
        problem, session = "", question.session
        for attempt in range(TRIES):
            await anyio.sleep(min(attempt, 5))
            if session != self._session:
                return  # nobody waits for it any more
            if attempt and question.calls and not question.calls & self._calls:
                logger.warning("The server may not have got the user's answer: %s", problem)
                return
            asked = question.stream.asked
            if attempt and session is None and (asked is None or key_of(asked) not in self._calls):
                break
            try:
                asks = _limit(self._with_cookies(request), SENDING_SECONDS)
                answer = await self._send(asks, stream=True)
                await answer.aclose()
            except Exception as e:  # noqa: BLE001 - it is sent again
                problem = _words(e)
                continue
            if answer.status_code < 300:
                return
            problem = _status_problem(answer, session is not None)
            if answer.status_code < 500 and answer.status_code not in _LATER:
                break
        logger.warning("The server did not get the user's answer: %s", problem)

    # -- the session -------------------------------------------------------------------

    async def _unknown(self, request: Any, answer: Any) -> bool:
        """Whether the server refused a request because it does not know the
        session. MCP says 404 for that, and some servers say 400."""
        if SESSION not in request.headers or answer.status_code not in (400, 404):
            return False
        if answer.status_code == 404:
            return True
        said = b""
        with anyio.move_on_after(SENDING_SECONDS), contextlib.suppress(_TooLarge):
            said = await _all_of(answer)
        return bool(re.search(rb"(?i)session|not initialized", said))

    async def _start_again(self, request: Any) -> Optional[Any]:
        """``request`` for a new session, or None when the server gives none.

        Raises:
          httpx.ConnectError: it cannot be reached, or does not answer.
        """
        content, used = request.content, request.headers[SESSION]
        try:
            with anyio.fail_after(STARTING_SECONDS):
                async with self._starting:
                    # Else another request did it already.
                    if self._session == used and not await self._say_hello(request):
                        return None
        except (httpx.HTTPError, OSError, ValueError) as e:  # a TimeoutError is an OSError
            raise httpx.ConnectError(_words(e) if str(e) else "it does not answer") from None
        return _limit(self._with_cookies(_copy(request, content, self._session)), None)

    async def _say_hello(self, request: Any) -> bool:
        if self._hello is None:
            return False
        hello = _limit(self._with_cookies(_copy(self._hello, self._hello.content, None)), None)
        answer = await self._send(hello, stream=True)
        try:
            if answer.status_code >= 300 or not await _agreed(answer):
                return False
        finally:
            await answer.aclose()
        session = answer.headers.get(SESSION)
        ready = _limit(self._with_cookies(_copy(request, _INITIALIZED, session)), SENDING_SECONDS)
        await (await self._send(ready, stream=True)).aclose()
        logger.warning("The server was started again, and so was the connection to it")
        # It no longer waits for an answer to what it asked before.
        self._news += [*self._over(lambda question: True), _OTHER_TOOLS]
        self._session = session
        if self._listening is not None:  # or a question of the next call may go unheard
            self._heard = anyio.Event()
            self._listening.cancel()
            with anyio.move_on_after(STREAM_SECONDS):
                await self._heard.wait()
        return True

    def _with_cookies(self, request: Any) -> Any:
        """With the cookies there are now: a load balancer sends a request to
        the server that its cookie names."""
        request.headers.pop("cookie", None)
        self.cookies.set_cookie_header(request)
        return request

    def numbered(self, text: bytes, session: Optional[str], stream: _Stream) -> List[bytes]:
        """What to pass on for a message the server sends of its own accord: a
        question gets a number of ours in place of its id. The ids of a server
        start anew when it does, and a yes to one question must never count
        for another."""
        message = json.loads(text)
        asks = message.get("id") is not None
        if not asks and message["method"] != "notifications/cancelled":
            return [text]
        theirs = message["id"] if asks else (message.get("params") or {}).get("requestId")
        # One with the same id is over: it is taken back, or asked anew.
        same = key_of(theirs)
        over = self._over(lambda q: q.session == session and key_of(q.theirs) == same)
        if asks:
            self._numbers += 1
            calls = set(self._calls) if stream.asked is None else {key_of(stream.asked)}
            self._questions[str(self._numbers)] = _Question(session, theirs, stream, calls)
            over.append(json.dumps({**message, "id": self._numbers}).encode("ascii"))
        return over

    def _over(self, which: Callable[[_Question], bool]) -> List[bytes]:
        """Nobody waits for the answer to these questions any more. One that is
        on its way is not sent again: it would come too late, and might count
        for another question. The messages that tell the client to ask the user
        no longer."""
        for question in [q for q in self._answers if which(q)]:
            question.sending.cancel()
        over = [ours for ours, question in self._questions.items() if which(question)]
        for ours in over:
            del self._questions[ours]
        ends = [{**_TAKEN_BACK, "params": {"requestId": int(ours)}} for ours in over]
        return [json.dumps(end).encode("ascii") for end in ends]

    def answered(self, asked: Any) -> List[bytes]:
        """This request has its answer. The client may have to hear that a
        question is over, as :meth:`_over` says it: the other calls it can have
        come from were lost before."""
        key = key_of(asked)
        self._calls.discard(key)
        return self._over(lambda q: q.lost and key in q.calls and not q.calls & self._calls)

    def lose(self, asked: Any) -> List[bytes]:
        """This request gets no answer from the server any more. What the
        client has to hear of that is what :meth:`_over` gives."""
        key = key_of(asked)
        if key not in self._calls:
            return []
        self._calls.discard(key)

        def nobody_waits(question: _Question) -> bool:
            if key not in question.calls:
                return False
            question.lost = True
            return not question.calls & self._calls

        return self._over(nobody_waits)

    def last_words(self, asked: Any) -> List[bytes]:
        """What the client has to learn before it hears that this request
        gets no answer."""
        news, self._news = self._news + self.lose(asked), []
        return news

    # -- the server's streams ----------------------------------------------------------

    def _listen(self, request: Any) -> Any:
        """The answer to the MCP library's GET: a stream that does not end."""
        put, messages = anyio.create_memory_object_stream(0)
        self.start(self._hear, request, put)
        headers = {"content-type": "text/event-stream"}
        return httpx.Response(200, headers=headers, stream=_Heard(messages), request=request)

    async def _hear(self, request: Any, put: Any) -> None:
        """Pass on what the server says of its own accord. The library gives up
        after a second break, and then a tool that asks the user something
        would wait for ever."""
        while True:
            session, stream, wait = self._session, _Stream(self), 0.0
            with anyio.CancelScope() as self._listening:  # cancelled when a new session starts
                while True:
                    stream.opened, stream.gave, self._there = None, False, None
                    try:
                        if not await self._hear_once(request, session, stream, put):
                            self._heard.set()
                            await anyio.sleep_forever()
                    except (anyio.BrokenResourceError, anyio.ClosedResourceError):
                        self._listening = None
                        return  # nobody listens any more
                    except Exception as e:  # noqa: BLE001 - it is opened again
                        logger.info("The server's own stream broke (%s)", _words(e))
                        if isinstance(e, _TooLarge):
                            stream.last = b""  # or it would come again
                        self._away = True
                        self._heard.set()  # no call waits for a server that is away
                    if stream.lasted(OPEN_SECONDS) or (stream.gave and not self._patience):
                        self._patience = STREAM_SECONDS
                    elif stream.opened is None and self._patience < STREAM_SECONDS:
                        self._away = True
                        self._heard.set()  # that was the one try
                    if stream.lasted(AT_ONCE):
                        wait = 0.1
                    else:
                        if stream.empty > 2 and stream.last and not (stream.known and self._calls):
                            # As some do for an event they have forgotten.
                            stream.before, stream.last = stream.last, b""
                        wait = min(max(wait * 2, 1), 30)
                        if self._has_one and self._calls:
                            wait = AGAIN_SECONDS
                    # What the server asks before it is open again is lost.
                    if self._heard.is_set():
                        self._heard = anyio.Event()
                    self._hurry = anyio.Event()
                    pause = min(wait, 0.5) if self._held_up else max(wait, stream.wait)
                    with anyio.move_on_after(pause):
                        await self._hurry.wait()
                        wait = 0.0

    async def _own_stream(self) -> None:
        """Before a call goes out: have the server's own stream open. What a
        tool asks while it is not is lost, and the call would wait for ever.
        When it does not open in time, the next call waits for one try, and the
        ones after that only a moment if even this takes too long."""
        patience = self._patience
        if self._listening is None or self._heard.is_set():
            return
        if not patience:
            if self._trying is not None:
                return  # the first: some servers answer it with their first message
            patience = A_MOMENT
        self._held_up += 1
        try:
            with anyio.move_on_after(patience):
                while True:
                    heard = self._heard
                    self._hurry.set()
                    await self._until(heard)
                    if self._away or patience < STREAM_SECONDS:
                        return
                    await anyio.sleep(OPEN_SECONDS)  # some servers end it at once
                    if self._heard is heard:
                        return
        finally:
            self._held_up -= 1
        after = ONE_TRY_SECONDS if patience == STREAM_SECONDS else A_MOMENT
        self._patience = min(self._patience, after) if self._has_one else 0.0

    async def _until(self, heard: Any) -> None:
        """Wait for the server's own stream. A GET that has had no answer for
        long may wait for a server that is gone, so it is sent again. One that
        was sent while the server answered calls is with the server, and some
        answer it with their first message only."""
        trying = self._trying
        if trying is not None:
            left = trying[1] + ONE_TRY_SECONDS - time.monotonic()
            with anyio.move_on_after(max(left, 0)):
                await heard.wait()
            with_it = self._there is not None and self._there < trying[1]
            if trying is self._trying and not heard.is_set() and not with_it:
                trying[0].cancel()
        await heard.wait()

    async def _hear_once(self, request: Any, session: Any, stream: _Stream, put: Any) -> bool:
        """Read the stream until it ends. False when the server has none."""
        more = {"last-event-id": stream.last} if stream.last else {}
        answer = None
        while answer is None:  # or a call that goes out has it sent again
            asks = _limit(self._with_cookies(_copy(request, b"", session, **more)), None)
            try:
                with anyio.CancelScope() as scope:
                    self._trying = scope, time.monotonic()
                    answer = await self._send(asks, stream=True)
            finally:
                self._trying = None
        try:
            if answer.status_code != 200 or not _is_event_stream(answer):
                if answer.status_code >= 500 or answer.status_code in _LATER:
                    if answer.status_code == 409 and stream.before:
                        # It still holds the old stream, so it has not forgotten
                        # the event, and gives what comes after it when asked.
                        stream.last, stream.before = stream.before, b""
                        stream.empty, stream.known = 0, True
                    return True
                # It may only have forgotten that event.
                stream.last = b""
                if more or not self._has_one or answer.status_code == 405:
                    return bool(more)
                # It has one, so this is no server that says no: it does not
                # know the session any more, or something in front of it answers.
                self._away = True
                self._heard.set()  # no call waits for it
                return True
            self._has_one, self._away = True, False
            if not more:
                stream.before = b""  # the server holds no old stream any more
            self._heard.set()
            async for text, _ in stream.messages(answer):
                await put.send(text)
            return True
        finally:
            with anyio.move_on_after(GOODBYE_SECONDS, shield=True):
                await answer.aclose()

    async def rest_of(self, request: Any, stream: _Stream) -> Optional[Any]:
        """What comes after the last event of the ``stream`` that answers
        ``request``, or None when that cannot be had. It is asked for in the
        session of the request: in another one the number means another event."""
        until = time.monotonic() + TRYING_SECONDS
        for attempt in range(TRIES):
            # A server may give nothing for as long as it holds the old
            # connection for a good one, and a network may be away for a while.
            pause = min(1 + stream.empty + attempt, 5)
            await anyio.sleep(max(stream.wait, pause) if attempt else stream.wait or pause)
            last_one = attempt == TRIES - 1 or time.monotonic() > until
            session, last = request.headers.get(SESSION), {"last-event-id": stream.last}
            asks = _limit(_copy(request, b"", session, **last), None)
            if session == self._session:  # another session is on another server
                self._with_cookies(asks)
            try:
                # What stands in front of a server that is gone may hold this.
                # A server may do so too, until it has something to say.
                with anyio.fail_after(LAST_TRY_SECONDS if last_one else FIRST_BYTE_SECONDS):
                    answer = await self._send(asks, stream=True)
            except (httpx.HTTPError, OSError):  # a TimeoutError is an OSError
                if last_one:
                    break
                continue
            if answer.status_code == 200 and _is_event_stream(answer):
                return answer
            await answer.aclose()
            if last_one or (answer.status_code < 500 and answer.status_code not in _LATER):
                break
        return None

    async def _whole(self, request: Any, answer: Any) -> Any:
        """``answer`` to a request, so that it always holds one."""
        news, self._news = self._news, []
        first = _as_events(news)
        kind = answer.headers.get("content-type", "").lower()
        headers = {"content-type": "text/event-stream"}  # and the other one the library reads
        if answer.headers.get(SESSION, "\x80").isascii():
            headers[SESSION] = answer.headers[SESSION]
        if _is_event_stream(answer):
            body = _Answer(self, request, answer, first)
            return httpx.Response(200, headers=headers, stream=body, request=request)
        problem = f"the server's answer is not MCP ({kind or 'it is empty'})"
        text = None
        if answer.status_code != 202 and kind.startswith("application/json"):
            problem = _CANNOT_BE_READ
            try:
                text, answers = _readable(await _all_of(answer))
                text = text if str(answers) == str(_asked(request)) else None
            except _TooLarge as e:
                problem = str(e)
            except ValueError:
                pass
            except (httpx.HTTPError, OSError):
                problem = _BROKEN
        await answer.aclose()
        if text is None:
            logger.warning("%s", problem)
            self._news[:0] = news
            return self._no_answer(request, problem + _may_have_run(request))
        content = first + _as_events([*self.answered(_asked(request)), text])
        return httpx.Response(200, headers=headers, content=content, request=request)


async def _all_of(answer: Any) -> bytes:
    held = bytearray()
    async for part in answer.aiter_bytes():
        held += part
        if len(held) > MOST_MB * 1024 * 1024:
            raise _TooLarge(_TOO_LARGE)
    return bytes(held)


async def _new_revision_only(answer: Any) -> Optional[int]:
    """The code of a server's refusal of ``initialize`` that says it speaks
    only the 2026-07-28 revision ("unsupported protocol version", or "no such
    method"), or None. Such a server may send it with an HTTP error status."""
    kind = answer.headers.get("content-type", "").lower()
    if not 400 <= answer.status_code < 500 or not kind.startswith("application/json"):
        return None
    try:
        said = json.loads(await _all_of(answer))
        code = said["error"]["code"]
    except Exception:  # noqa: BLE001 - any other answer is an HTTP error as before
        return None
    return code if type(code) is int and code in NEW_REVISION_ONLY_CODES else None


async def _agreed(answer: Any) -> bool:
    """Whether the answer to ``initialize`` is a yes."""
    if not _is_event_stream(answer):
        texts = [await _all_of(answer)]
    else:
        texts = []
        async for event in _events(answer.aiter_bytes()):
            texts.append(event.get(b"data", b""))
            if b'"result"' in texts[-1] or b'"error"' in texts[-1]:
                break
    try:
        return bool(texts) and "result" in json.loads(texts[-1])
    except (ValueError, TypeError, RecursionError):
        return False


def _status_problem(answer: Any, in_session: bool) -> str:
    code = answer.status_code
    if 300 <= code < 400:
        if "location" not in answer.headers:
            return f"the server sends us to another address, and does not say which (HTTP {code})"
        url = _web_address(answer, answer.headers["location"])
        if url is None:
            return "the server sends us to another address, which is not a web address"
        host = f"[{url.host}]" if ":" in url.host else url.host
        port = "" if url.port is None else f":{url.port}"
        return (
            f"the server sends us to another address, on {url.scheme}://{host}{port}. Connect "
            "to the right one by its own address"
        )
    if code in (401, 403):
        return f"the server refused the connection (HTTP {code})"
    if code == 404 and in_session:
        return "the server no longer knows this session. Start the connection again in your client"
    if code in (404, 405):
        return (
            f"the server answered HTTP {code}. Is that the whole address of the MCP server? Many "
            "end in /mcp"
        )
    return f"the server answered HTTP {code}"


def _web_address(answer: Any, location: str) -> Optional[httpx.URL]:
    """The address a server sends us to, if it is a web address at all. Only
    its scheme, host and port are ever shown: a key can stand anywhere else
    in it."""
    try:
        try:
            url = answer.request.url.join(location)
        except RuntimeError:  # an answer with no request: the address alone
            url = httpx.URL(location)
    except (httpx.InvalidURL, ValueError, TypeError):
        return None
    return url if url.scheme in ("http", "https") and url.host else None


def _words(e: BaseException) -> str:
    """What broke, for the owner. An address a server sends us to can hold a
    key, and httpx quotes the part of it that it cannot read."""
    if isinstance(e.__context__, httpx.InvalidURL):
        return "it sends us to another address, which is not a web address"
    return str(e) or type(e).__name__


# -- TLS ---------------------------------------------------------------------------


def _tls(connection: Mapping[str, Any]) -> Tuple[Any, Callable[[], None]]:
    """The TLS settings, and a function that reads the agent's certificate
    again when its file changed: a workspace's certificate is a short one."""
    import ssl

    cert, key = connection.get("cert"), connection.get("certKey")
    read: List[Any] = [None]

    def locked() -> str:  # else OpenSSL asks for it where the client's messages come in
        file = key or cert
        raise OSError(
            f"{file} is locked with a passphrase, and nobody can type one when an AI assistant "
            f"starts this. Use a copy without one: openssl pkey -in {shlex.quote(file)} -out "
            "agent.key"
        )

    def refresh() -> None:
        if cert is None:
            return
        now = [os.stat(f).st_mtime_ns for f in (cert, key) if f is not None]
        if now != read[0]:
            context.load_cert_chain(cert, key, password=locked)
            read[0] = now

    try:
        for file in (connection.get("ca"), cert, key):
            if file is not None:
                read_regular_file(file, 4 * 1024 * 1024)
        context = ssl.create_default_context(cafile=connection.get("ca"))
        refresh()
    except (OSError, ValueError) as e:
        raise ConnectError(f"cannot read the certificate: {e}") from None
    return context, refresh


def http_client(connection: Mapping[str, Any]) -> Client:
    context, refresh = _tls(connection)
    try:
        return Client(connection, context, refresh)
    except (httpx.InvalidURL, ValueError):  # its words can hold the password
        raise ConnectError(
            "the proxy settings here cannot be used: one is not an address, such as "
            "http://proxy.example.org:8080 (HTTPS_PROXY, ALL_PROXY, NO_PROXY). In a password, "
            "write / as %2F, # as %23 and ? as %3F"
        ) from None
    except ImportError as e:
        raise ConnectError(
            f"the proxy settings here cannot be used: {e} (HTTPS_PROXY, ALL_PROXY, NO_PROXY)"
        ) from None
