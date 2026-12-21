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
import time
from typing import (
    Any,
    AsyncIterator,
    Awaitable,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Tuple,
)
from urllib.parse import urlsplit

import anyio
import httpx

from vouch._readfile import read_regular_file
from vouch.servers._connection import ConnectError

logger = logging.getLogger("vouch.connect")

SESSION = "mcp-session-id"

#: How long a message that has no answer, and a goodbye, may take.
SENDING_SECONDS = 10
GOODBYE_SECONDS = 5

#: How long the start of a new session may take, and its first stream.
STARTING_SECONDS = 30
STREAM_SECONDS = 5

#: How often a stream that broke is asked for again while the server is away,
#: or gives nothing, and how often the user's answer is sent again.
TRIES = 10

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

_INITIALIZED = b'{"jsonrpc":"2.0","method":"notifications/initialized"}'
_OTHER_TOOLS = b'{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}'
_TAKEN_BACK = {"jsonrpc": "2.0", "method": "notifications/cancelled"}


# -- messages ----------------------------------------------------------------------


def library() -> Any:
    try:
        from mcp.shared.message import SessionMessage
        from mcp.types import JSONRPCMessage
    except ImportError:
        raise ConnectError(
            'vouch connect needs the MCP library, 1.10 or newer: pip install -U "vouch-protocol[mcp]"'
        ) from None
    return SessionMessage, JSONRPCMessage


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
        message = library()[1].model_validate_json(text).root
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


class _Stream:
    """The messages of one event stream of the server, over one connection or
    more: ``last`` is the last event it gave a number, and ``wait`` how many
    seconds it wants us to wait before we ask for more, 0 when it does not say.
    ``empty`` counts the connections in a row that ended at once with nothing.
    ``ends`` says whether it is there to give one answer."""

    def __init__(self, client: "Client", ends: bool) -> None:
        self._client, self._ends = client, ends
        self.last, self.wait, self.empty = b"", 0.0, 0

    async def messages(self, answer: Any) -> AsyncIterator[Tuple[bytes, Any]]:
        """Each message as :func:`_readable` gives it.

        Raises:
          ValueError: an answer to a request cannot be read.
        """
        session, since = answer.request.headers.get(SESSION), time.monotonic()
        self.empty += 1
        try:
            async for event in _events(answer.aiter_bytes()):
                self.empty = 0
                self.last = event.get(b"id", self.last)
                if re.fullmatch(rb"[0-9]{1,9}", event.get(b"retry", b"")):
                    self.wait = min(max(int(event[b"retry"]) / 1000, 0.5), 30)
                if not event.get(b"data") or event.get(b"event", b"message") != b"message":
                    continue
                try:
                    text, answers = _readable(event[b"data"])
                except ValueError:
                    words = event[b"data"].decode("utf-8", "replace")
                    if self._ends and ('"method"' not in words or id_in(words) is not None):
                        raise
                    logger.warning("Left out a message the server sent that is not MCP")
                    continue
                if answers is not None:
                    yield text, answers
                    continue
                for one in self._client.numbered(text, session, self):
                    yield one, None
        finally:
            if time.monotonic() - since > STREAM_SECONDS:
                self.empty = 0  # the server held it open


async def _next(messages: AsyncIterator[Any]) -> Any:
    """The next one, or None at the end."""
    async for one in messages:
        return one
    return None


class _Answer(httpx.AsyncByteStream):
    """The event stream that answers one request, with the answer in it for
    certain. When the connection breaks before that, it goes on from the last
    event the server gave a number, on a new one."""

    def __init__(self, client: "Client", request: Any, answer: Any, first: bytes) -> None:
        self._client, self._request, self._answer = client, request, answer
        self._first = first

    async def __aiter__(self) -> AsyncIterator[bytes]:
        asked, stream, problem = _asked(self._request), _Stream(self._client, True), _BROKEN
        until = self._client.until_cancelled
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
                    yield _as_event(text)
                    if answers is not None:
                        return
            except _Cancelled:
                problem = _CANCELLED_CALL
            except ValueError as e:
                problem = str(e) if isinstance(e, _TooLarge) else _CANNOT_BE_READ
            except Exception as e:  # noqa: BLE001 - however it broke, it ends in an answer
                logger.info("The server's answer was cut off (%s)", str(e) or type(e).__name__)
            await self._answer.aclose()
            self._answer = None
            if problem == _BROKEN and stream.last and stream.empty < TRIES:
                try:
                    rest = await until(asked, lambda: self._client.rest_of(self._request, stream))
                    self._answer = rest
                except _Cancelled:
                    problem = _CANCELLED_CALL
        # A yes to what this call asked would come too late, and might even
        # count for a question of the next one.
        yield self._client.closed(stream)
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


def _is_event_stream(answer: Any) -> bool:
    return answer.headers.get("content-type", "").lower().startswith("text/event-stream")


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
        self._refresh = refresh
        self._shows_itself = connection["url"][:5] == "http:" or "cert" in connection
        self._hello: Any = None  # the request that started the session
        self._session: Optional[str] = None  # the one there is now
        self._starting = anyio.Lock()
        self._cancelled: set = set()  # requests that nobody waits for any more
        self._waiting: Dict[str, Any] = {}  # the scope in which each request waits
        # The server's own requests that are not answered yet: our number for
        # each -> (its session, its id, the stream it came on).
        self._questions: Dict[str, Tuple[Optional[str], Any, _Stream]] = {}
        self._numbers = 0
        self._news = b""  # what the client has to learn of a new session
        self._listening: Any = None  # the scope in which the server's own stream is read
        self._heard = anyio.Event()  # it is open, or it cannot be had
        self._hurry = anyio.Event()  # a call is about to go out: open it now
        self._was_open = False  # and is worth waiting for
        self._away = False  # the last try to open it reached no server
        self._held_up = 0  # calls that wait for it

    async def _send(self, request: Any, **options: Any) -> Any:
        try:
            self._refresh()
        except OSError as e:
            raise httpx.ConnectError(f"this agent's certificate: {e}") from None
        return await super().send(request, **options)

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
                session, theirs, _ = question
                answers = json.dumps({**message, "id": theirs}).encode("ascii")
                self.start(self._deliver, _copy(request, answers, session), session)
            return httpx.Response(202, request=request)
        if method == "notifications/cancelled":
            self._cancelled.add(key_of((message.get("params") or {}).get("requestId")))
        if asked is not None:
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
                return answer if asked is None else await self._whole(request, answer)
            problem = _status_problem(answer, SESSION in request.headers)
            if answer.status_code >= 500:
                problem += _may_have_run(request)
        except _Cancelled:
            return httpx.Response(200, json=lost(asked, _CANCELLED_CALL), request=request)
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as e:
            problem = f"the server cannot be reached ({str(e) or type(e).__name__})"
        except (httpx.HTTPError, OSError, ValueError, RuntimeError) as e:
            problem = f"{_BROKEN} ({str(e) or type(e).__name__}){_may_have_run(request)}"
            if method == "initialize" and not self._shows_itself:
                problem += ". It may want this agent's certificate: --cert FILE --cert-key FILE"
        finally:
            if method == "notifications/cancelled":
                # Now that the server knows. Some never end the answer to a
                # request that was cancelled, and too many would stay open.
                key = key_of((message.get("params") or {}).get("requestId"))
                if key in self._waiting:
                    self._waiting[key].cancel()
        if answer is not None:
            await answer.aclose()
        logger.warning("%s", problem)
        if asked is None:
            return httpx.Response(202, request=request)
        return httpx.Response(200, json=lost(asked, problem), request=request)

    async def _deliver(self, request: Any, session: Optional[str]) -> None:
        """Send the user's answer until the server has it: its tool waits for
        it. The server takes one, so a second copy does no harm. Without a
        session it is sent once: the server may have started again, and its
        questions have the same numbers then."""
        problem = ""
        for attempt in range(1 if session is None else TRIES):
            await anyio.sleep(min(attempt, 5))
            if session != self._session:
                return  # nobody waits for it any more
            try:
                asks = _limit(self._with_cookies(request), SENDING_SECONDS)
                answer = await self._send(asks, stream=True)
                await answer.aclose()
            except Exception as e:  # noqa: BLE001 - it is sent again
                problem = str(e) or type(e).__name__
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
            raise httpx.ConnectError(str(e) or "it does not answer") from None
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
        self._news += self.closed() + _as_event(_OTHER_TOOLS)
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
        over = [
            ours
            for ours, (its_session, its_id, _) in self._questions.items()
            if its_session == session and key_of(its_id) == key_of(theirs)
        ]
        out = [self._close(ours) for ours in over]
        if asks:
            self._numbers += 1
            self._questions[str(self._numbers)] = (session, theirs, stream)
            out.append(json.dumps({**message, "id": self._numbers}).encode("ascii"))
        return out

    def _close(self, ours: str) -> bytes:
        """Tell the client that nobody waits for its answer to a question."""
        del self._questions[ours]
        return json.dumps({**_TAKEN_BACK, "params": {"requestId": int(ours)}}).encode("ascii")

    def closed(self, stream: Optional[_Stream] = None) -> bytes:
        """Close the open questions that came on ``stream``, or all of them.
        The events that say so to the client."""
        over = [n for n, (_, _, on) in self._questions.items() if stream in (None, on)]
        return b"".join(_as_event(self._close(ours)) for ours in over)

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
            session, stream, wait = self._session, _Stream(self, False), 0.0
            with anyio.CancelScope() as self._listening:  # cancelled when a new session starts
                while True:
                    since = anyio.current_time()
                    try:
                        if not await self._hear_once(request, session, stream, put):
                            self._heard.set()
                            await anyio.sleep_forever()
                    except (anyio.BrokenResourceError, anyio.ClosedResourceError):
                        self._listening = None
                        return  # nobody listens any more
                    except Exception as e:  # noqa: BLE001 - it is opened again
                        logger.info(
                            "The server's own stream broke (%s)", str(e) or type(e).__name__
                        )
                        if isinstance(e, _TooLarge):
                            stream.last = b""  # or it would come again
                        self._away = True
                        self._heard.set()  # no call waits for a server that is away
                    if stream.empty > 2:  # as some do for an event they have forgotten
                        stream.last = b""
                    # What the server asks before it is open again is lost.
                    lasted = anyio.current_time() - since > 1
                    wait = 0.1 if lasted else min(max(wait * 2, 1), 30)
                    if self._heard.is_set():
                        self._heard = anyio.Event()
                    self._hurry = anyio.Event()
                    with anyio.move_on_after(wait if self._held_up else max(wait, stream.wait)):
                        await self._hurry.wait()
                        wait = 0.0

    async def _own_stream(self) -> None:
        """Before a call goes out: have the server's own stream open. What a
        tool asks while it is not is lost, and the call would wait for ever.
        When it does not open in time, the calls after this one do not wait."""
        if self._listening is None or self._heard.is_set() or not self._was_open:
            return
        self._held_up += 1
        try:
            with anyio.move_on_after(STREAM_SECONDS):
                while True:
                    heard = self._heard
                    self._hurry.set()
                    await heard.wait()
                    if self._away:
                        return
                    await anyio.sleep(0.1)  # some servers end it at once
                    if self._heard is heard:
                        return
        finally:
            self._held_up -= 1
        self._was_open = False

    async def _hear_once(self, request: Any, session: Any, stream: _Stream, put: Any) -> bool:
        """Read the stream until it ends. False when the server has none."""
        more = {"last-event-id": stream.last} if stream.last else {}
        asks = _copy(request, b"", session, **more)
        answer = await self._send(_limit(self._with_cookies(asks), None), stream=True)
        try:
            if answer.status_code != 200 or not _is_event_stream(answer):
                if answer.status_code >= 500 or answer.status_code in _LATER:
                    return True
                # It may only have forgotten that event.
                stream.last = b""
                return bool(more)
            self._was_open, self._away = True, False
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
        for _ in range(TRIES):
            # A server may give nothing for as long as it holds the old
            # connection for a good one.
            await anyio.sleep(stream.wait or min(1 + stream.empty, 5))
            session, last = request.headers.get(SESSION), {"last-event-id": stream.last}
            try:
                answer = await self._send(
                    _limit(_copy(request, b"", session, **last), None), stream=True
                )
            except (httpx.HTTPError, OSError):
                continue
            if answer.status_code == 200 and _is_event_stream(answer):
                return answer
            await answer.aclose()
            if answer.status_code < 500 and answer.status_code not in _LATER:
                return None
        return None

    async def _whole(self, request: Any, answer: Any) -> Any:
        """``answer`` to a request, so that it always holds one."""
        first, self._news = self._news, b""
        kind = answer.headers.get("content-type", "").lower()
        left_out = ("content-encoding", "content-length", "transfer-encoding", "content-type")
        headers = {n: value for n, value in answer.headers.items() if n not in left_out}
        headers["content-type"] = "text/event-stream"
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
            text = json.dumps(lost(_asked(request), problem + _may_have_run(request))).encode()
        text = first + _as_event(text)
        return httpx.Response(200, headers=headers, content=text, request=request)


async def _all_of(answer: Any) -> bytes:
    held = bytearray()
    async for part in answer.aiter_bytes():
        held += part
        if len(held) > MOST_MB * 1024 * 1024:
            raise _TooLarge(_TOO_LARGE)
    return bytes(held)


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
        return (
            f"the server sends us to another address ({answer.headers.get('location', '?')!r}). "
            "Connect to the right one by its own address"
        )
    if code in (401, 403):
        return f"the server refused the connection (HTTP {code})"
    if code == 404 and in_session:
        return "the server no longer knows this session. Start the connection again in your client"
    return f"the server answered HTTP {code}"


# -- TLS ---------------------------------------------------------------------------


def _tls(connection: Mapping[str, Any]) -> Tuple[Any, Callable[[], None]]:
    """The TLS settings, and a function that reads the agent's certificate
    again when its file changed: a workspace's certificate is a short one."""
    import ssl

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
        context = ssl.create_default_context(cafile=connection.get("ca"))
        refresh()
    except (OSError, ValueError) as e:
        raise ConnectError(f"cannot read the certificate: {e}") from None
    return context, refresh


def http_client(connection: Mapping[str, Any]) -> Client:
    return Client(connection, *_tls(connection))
