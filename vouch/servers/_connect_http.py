"""What ``vouch connect`` reads from a server, and its HTTP client.

The MCP library leaves a call without an answer when a connection breaks, when
an answer cannot be read, or when the server has started again. Here each of
these ends in an answer: the real one where it can still be had, else an error.
"""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Any, AsyncIterator, Callable, Dict, List, Mapping, Optional, Tuple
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

#: How often a stream that broke is asked for again while the server is away.
TRIES = 10

#: What a call ends with when the server may have got it.
MAY_HAVE_RUN = ". The call may have run: check that before you send it again"
_BROKEN = "the connection broke before the answer came"
_CANNOT_BE_READ = "the server's answer cannot be read"

_INITIALIZED = b'{"jsonrpc":"2.0","method":"notifications/initialized"}'
_OTHER_TOOLS = b'{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}'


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


def _readable(text: bytes) -> Tuple[bytes, bool]:
    """``(a message as the MCP library can read it, whether it is an answer)``.

    Raises:
      ValueError: it cannot be read.
    """
    try:
        message = library()[1].model_validate_json(text).root
        return text, not hasattr(message, "method")
    except ValueError:
        held = mended(text.decode("utf-8", "replace"))
        return json.dumps(held).encode("ascii"), "method" not in held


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
            for line in _LINE_END.split(bytes(held[start:end])):
                name, _, value = line.partition(b":")
                value = value[1:] if value.startswith(b" ") else value
                more = name == b"data" and name in fields
                fields[name] = fields[name] + b"\n" + value if more else value
            start = end
            yield fields
        del held[:start]


def _as_event(text: bytes) -> bytes:
    """A message as an event without a number: the MCP library would ask for
    the rest of a stream with numbers by itself, a few times."""
    for held, plain in ((b"\xe2\x80\xa8", b"\\u2028"), (b"\xe2\x80\xa9", b"\\u2029")):
        text = text.replace(held, plain)  # which some readers take for the end of a line
    text = text.replace(b"\xc2\x85", b"\\u0085")
    return b"event: message\n" + b"".join(b"data: %b\n" % n for n in _LINE_END.split(text)) + b"\n"


class _Answer(httpx.AsyncByteStream):
    """The event stream that answers one request, with the answer in it for
    certain. When the connection breaks before that, it goes on from the last
    event the server gave a number, on a new one."""

    def __init__(self, client: "Client", request: Any, answer: Any, first: bytes) -> None:
        self._client, self._request, self._answer = client, request, answer
        self._first = first

    async def __aiter__(self) -> AsyncIterator[bytes]:
        asked = _asked(self._request)
        problem, last, wait = _BROKEN, b"", 1.0
        if self._first:
            yield self._first
        while self._answer is not None:
            try:
                async for event in _events(self._answer.aiter_bytes()):
                    last = event.get(b"id", last)
                    if event.get(b"retry", b"").isdigit():
                        wait = min(max(int(event[b"retry"]) / 1000, 0.5), 30)
                    if not event.get(b"data") or event.get(b"event", b"message") != b"message":
                        continue
                    try:
                        text, whole = _readable(event[b"data"])
                    except ValueError:
                        words = event[b"data"].decode("utf-8", "replace")
                        if '"method"' in words and id_in(words) is None:
                            logger.warning("Left out a message the server sent that is not MCP")
                            continue
                        problem = _CANNOT_BE_READ
                        break
                    yield _as_event(text)
                    if whole:
                        return
            except httpx.HTTPError as e:
                logger.info("The server's answer was cut off (%s)", str(e) or type(e).__name__)
            if problem != _BROKEN:
                break
            await self._answer.aclose()
            self._answer = await self._client.rest_of(self._request, last, wait) if last else None
        logger.warning("%s", problem)
        yield _as_event(json.dumps(lost(asked, problem + _may_have_run(self._request))).encode())

    async def aclose(self) -> None:
        if self._answer is not None:
            await self._answer.aclose()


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


def _limit(request: Any, seconds: Optional[float]) -> Any:
    request.extensions["timeout"] = httpx.Timeout(30, read=seconds).as_dict()
    return request


class Client(httpx.AsyncClient):
    """An HTTP client for the MCP library. It follows no redirect. A request
    that failed gets an answer that says so, so one failure does not end the
    connection. When the server no longer knows the session (it was started
    again), the session is started again too, and the request goes out in it."""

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
        )
        self._refresh = refresh
        self._shows_itself = connection["url"][:5] == "http:" or "cert" in connection
        self._hello: Any = None  # the request that started the session
        self._session: Optional[str] = None  # the one there is now
        self._starting = anyio.Lock()
        self._cancelled: set = set()  # requests that nobody waits for any more

    async def send(self, request: Any, **options: Any) -> Any:
        message = _message(request)
        method, asked = message.get("method"), _asked(request)
        if method == "notifications/cancelled":
            self._cancelled.add(key_of((message.get("params") or {}).get("requestId")))
        if SESSION in request.headers:
            request.headers.pop(SESSION)
            if self._session is not None:
                request.headers[SESSION] = self._session
        if request.method == "DELETE":  # goodbye, which need not be heard
            _limit(request, GOODBYE_SECONDS)
        elif request.method == "POST" and asked is None:
            _limit(request, SENDING_SECONDS)
        answer, first = None, b""
        try:
            self._refresh()
            answer = await super().send(request, **options)
            if asked is not None and await self._unknown(request, answer):
                again = await self._start_again(request)
                if again is not None:
                    await answer.aclose()
                    request, first = again, _as_event(_OTHER_TOOLS)
                    answer = await super().send(again, **options)
            if method == "initialize" and answer.status_code < 300:
                self._hello, self._session = request, answer.headers.get(SESSION)
            if answer.status_code < 300:
                return answer if asked is None else await self._whole(request, answer, first)
            problem = _status_problem(answer, SESSION in request.headers)
            if answer.status_code >= 500:
                problem += _may_have_run(request)
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, OSError) as e:
            problem = f"the server cannot be reached ({str(e) or type(e).__name__})"
        except httpx.HTTPError as e:
            problem = f"{_BROKEN} ({str(e) or type(e).__name__}){_may_have_run(request)}"
            if method == "initialize" and not self._shows_itself:
                problem += ". It may want this agent's certificate: --cert FILE --cert-key FILE"
        if request.method == "GET":
            # The server may have no stream of its own.
            return httpx.Response(405, request=request) if answer is None else answer
        if answer is not None:
            await answer.aclose()
        logger.warning("%s", problem)
        if asked is None:
            return httpx.Response(202, request=request)
        return httpx.Response(200, json=lost(asked, problem), request=request)

    async def _unknown(self, request: Any, answer: Any) -> bool:
        """Whether the server refused a request because it does not know the
        session. MCP says 404 for that, and some servers say 400."""
        if SESSION not in request.headers or answer.status_code not in (400, 404):
            return False
        said = await answer.aread()
        return answer.status_code == 404 or bool(re.search(rb"(?i)session|not initialized", said))

    async def _start_again(self, request: Any) -> Optional[Any]:
        """``request`` for a new session, or None when there is none to be had."""
        content, used = request.content, request.headers[SESSION]
        async with self._starting:
            if self._session == used:  # else another request did it already
                if self._hello is None:
                    return None
                hello = _limit(_copy(self._hello, self._hello.content, None), 30)
                answer = await super().send(hello, stream=True)
                try:
                    if answer.status_code >= 300 or not await _agreed(answer):
                        return None
                finally:
                    await answer.aclose()
                self._session = answer.headers.get(SESSION)
                ready = _limit(_copy(request, _INITIALIZED, self._session), SENDING_SECONDS)
                await (await super().send(ready, stream=True)).aclose()
                logger.warning("The server was started again, and so was the connection to it")
        return _limit(_copy(request, content, self._session), None)

    async def rest_of(self, request: Any, last: bytes, wait: float) -> Optional[Any]:
        """What comes after the event ``last`` of the stream that answers
        ``request``, or None when that cannot be had."""
        for _ in range(TRIES):
            await anyio.sleep(wait)
            if key_of(_asked(request)) in self._cancelled:
                return None
            asks = _copy(request, b"", self._session, **{"last-event-id": last})
            try:
                answer = await super().send(_limit(asks, None), stream=True)
            except (httpx.HTTPError, OSError):
                continue
            kind = answer.headers.get("content-type", "").lower()
            if answer.status_code == 200 and kind.startswith("text/event-stream"):
                return answer
            await answer.aclose()
            if answer.status_code < 500:
                return None
        return None

    async def _whole(self, request: Any, answer: Any, first: bytes) -> Any:
        """``answer`` to a request, so that it always holds one."""
        kind = answer.headers.get("content-type", "").lower()
        left_out = ("content-encoding", "content-length", "transfer-encoding", "content-type")
        headers = {n: value for n, value in answer.headers.items() if n not in left_out}
        headers["content-type"] = "text/event-stream"
        if kind.startswith("text/event-stream"):
            body = _Answer(self, request, answer, first)
            return httpx.Response(200, headers=headers, stream=body, request=request)
        problem = f"the server's answer is not MCP ({kind or 'it is empty'})"
        text = None
        if answer.status_code == 202 or not kind.startswith("application/json"):
            await answer.aclose()
        else:
            try:
                text, whole = _readable(await answer.aread())
                text = text if whole else None
            except httpx.HTTPError:
                problem = _BROKEN
            except ValueError:
                problem = _CANNOT_BE_READ
        if text is None:
            logger.warning("%s", problem)
            text = json.dumps(lost(_asked(request), problem + _may_have_run(request))).encode()
        text = first + _as_event(text)
        return httpx.Response(200, headers=headers, content=text, request=request)


async def _agreed(answer: Any) -> bool:
    """Whether the answer to ``initialize`` is a yes."""
    if not answer.headers.get("content-type", "").lower().startswith("text/event-stream"):
        texts = [await answer.aread()]
    else:
        texts = []
        async for event in _events(answer.aiter_bytes()):
            texts.append(event.get(b"data", b""))
            if b'"result"' in texts[-1] or b'"error"' in texts[-1]:
                break
    try:
        return bool(texts) and "result" in json.loads(texts[-1])
    except (ValueError, TypeError):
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
