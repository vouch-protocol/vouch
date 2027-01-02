"""
SSRF protection for outbound fetches (did:web resolution, revocation lists,
status lists).

A verifier fetches URLs derived from attacker-controlled input (an issuer DID,
a credentialStatus entry). Without a guard, an attacker can point those at
internal services or the cloud metadata endpoint (169.254.169.254). This module
validates that a URL is https and resolves only to public, routable addresses.
Callers that use their own HTTP client disable redirects so a public host cannot
302 to an internal one; `fetch_bytes` and `fetch_json` follow redirects
themselves, validate every hop, pin the connection to the validated address, and
bound the response size and the total time. The same fetch serves did:web
resolution and the heartbeat vitals service's key lookups.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Tuple


class SSRFError(Exception):
    """Raised when a URL is not safe to fetch (non-https or non-public host)."""


def _ip_is_public(ip_str: str) -> bool:
    """True only for globally routable unicast addresses."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local  # blocks 169.254.0.0/16 incl. cloud metadata
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    # IPv4-mapped / 6to4 / Teredo can smuggle private targets through IPv6.
    if isinstance(addr, ipaddress.IPv6Address):
        # Site-local fec0::/10 (deprecated by RFC 3879) is still an internal
        # range on some networks; Python does not count it as private.
        if addr.is_site_local:
            return False
        if addr.ipv4_mapped is not None:
            return _ip_is_public(str(addr.ipv4_mapped))
        if addr.sixtofour is not None:
            return _ip_is_public(str(addr.sixtofour))
    return addr.is_global


def _resolved_ips(host: str, port: int) -> List[str]:
    """Resolve a host to its IP literals, or return [host] if already an IP."""
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise SSRFError(f"cannot resolve host: {host}") from e
    return [info[4][0] for info in infos]


def _checked_ips(url: str, *, allow_http: bool = False) -> List[str]:
    """Check `url` and return the addresses its host resolves to.

    The host is looked up once, and every address in that one answer is
    checked. A caller that connects only to an address from this list can
    never be handed an address that was not checked by a second lookup
    (DNS rebinding).
    """
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme != "https" and not (allow_http and scheme == "http"):
        raise SSRFError(f"scheme not allowed: {scheme!r}")
    if "@" in parsed.netloc:
        raise SSRFError("a URL with a user name or password is not fetched")
    host = parsed.hostname
    if not host:
        raise SSRFError("URL has no host")
    port = parsed.port or (443 if scheme == "https" else 80)
    ips = _resolved_ips(host, port)
    if not ips:
        raise SSRFError(f"host did not resolve: {host}")
    for ip in ips:
        if not _ip_is_public(ip):
            raise SSRFError(f"host {host} resolves to non-public address {ip}")
    return ips


def validate_url(url: str, *, allow_http: bool = False) -> None:
    """
    Validate that `url` is safe to fetch. Raises SSRFError otherwise.

    - Scheme must be https (http only if allow_http is explicitly set).
    - The URL carries no user name or password.
    - The host must resolve exclusively to public, routable IP addresses.
      Every resolved address is checked to defend against a hostname that
      resolves to a mix of public and private addresses.
    """
    _checked_ips(url, allow_http=allow_http)


# ---------------------------------------------------------------------------
# Guarded fetch
# ---------------------------------------------------------------------------

DEFAULT_FETCH_TIMEOUT = 5.0
DEFAULT_MAX_BYTES = 1024 * 1024
DEFAULT_MAX_REDIRECTS = 3
USER_AGENT = "vouch-protocol/fetch (+https://vouch-protocol.org)"
_REDIRECT_STATUSES = (301, 302, 303, 307, 308)
# The status line and headers of an answer, and its trailers, may each be at
# most this long. All of an answer together (headers, chunk framing and
# trailers too) may be at most the document cap plus this allowance.
_MAX_HEAD_BYTES = 16 * 1024
_ANSWER_ALLOWANCE_BYTES = 32 * 1024
# How deeply a fetched JSON document may nest objects and lists. Real DID
# documents, agent cards and status lists stay far below this; the identity
# file limit in vouch.keys (64) is tighter because those files are tiny.
MAX_JSON_DEPTH = 512
# How many values a fetched status list may hold. It is one long text and some
# twenty short values; millions of tiny ones take seconds, and gigabytes, to
# read and check.
MAX_LIST_VALUES = 10_000
# The same for a DID document, which may list many keys.
MAX_DOCUMENT_VALUES = 100_000


def _too_many_values(body: bytes, most: int = MAX_LIST_VALUES) -> bool:
    """Whether JSON text holds more than ``most`` values, counted before it is
    parsed, by the commas and brackets in it."""
    return sum(body.count(mark) for mark in (b",", b"[", b"{")) > most


class FetchError(Exception):
    """Raised when a guarded fetch fails: bad status, too large, too slow, or
    a body that is not the expected format."""


class TooLargeError(FetchError):
    """Raised when the answer is larger than the fetch reads."""


def _public_ips(url: str) -> List[str]:
    """Validate `url` (https, public host) and return the addresses that were
    checked, all from one lookup. Connect only to one of these."""
    return _checked_ips(url)


def _start(thread: threading.Thread, what: str) -> None:
    try:
        thread.start()
    except RuntimeError as e:  # the process is at its thread limit
        raise FetchError(f"cannot start {what}: {e}") from None


def _lookup_within(url: str, timeout: float) -> List[str]:
    """`_public_ips(url)`, given at most `timeout` seconds. The lookup runs on
    its own thread, because a DNS lookup cannot be interrupted; one that takes
    longer is left to finish there."""
    box: Dict[str, Any] = {}

    def look() -> None:
        try:
            box["ips"] = _public_ips(url)
        except Exception as e:  # noqa: BLE001 - handed back to the caller
            box["error"] = e

    worker = threading.Thread(target=look, name="vouch-dns-lookup", daemon=True)
    _start(worker, "the DNS lookup")
    worker.join(max(0.0, timeout))
    if worker.is_alive():
        raise FetchError(f"the DNS lookup for {url} took longer than {timeout:.1f} s")
    if "error" in box:
        raise box["error"]
    return box["ips"]


def _shut(sock: Any) -> None:
    """Shut a socket down so any read, write or handshake blocked on it returns."""
    try:
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except (OSError, TypeError):
        pass


class _Watchdog:
    """One deadline for a whole fetch, redirects included. When it passes,
    every socket handed to `watch` is shut down, so no blocking read, write or
    TLS handshake can outlast it. It keeps its own reference to each socket,
    so it still works after http.client lets go of one."""

    def __init__(self, deadline: float) -> None:
        self.deadline = deadline
        self.end = time.monotonic() + deadline
        self.expired = threading.Event()
        self._lock = threading.Lock()
        self._socks: List[Any] = []
        self._done = False
        self._timer = threading.Timer(deadline, self._fire)
        self._timer.daemon = True
        _start(self._timer, "the fetch")

    def too_slow(self, url: str) -> FetchError:
        return FetchError(f"took longer than {self.deadline:g} s fetching {url}")

    def out_of_time(self) -> bool:
        """True once the deadline has passed (or all but passed: a socket
        timeout set to the time left can fire a moment before the timer)."""
        return self.expired.is_set() or time.monotonic() >= self.end - 0.05

    def remaining(self) -> float:
        """Seconds left. Raises FetchError when none are."""
        left = self.end - time.monotonic()
        if left <= 0 or self.expired.is_set():
            raise FetchError(f"took longer than {self.deadline:g} s")
        return left

    def watch(self, sock: Any) -> None:
        with self._lock:
            self._socks.append(sock)
            late = self.expired.is_set() and not self._done
        if late:
            _shut(sock)

    def _fire(self) -> None:
        with self._lock:
            if self._done:
                return
            self.expired.set()
            for sock in self._socks:
                _shut(sock)

    def finish(self) -> None:
        with self._lock:
            self._done = True
        self._timer.cancel()


class _AnswerReader:
    """Reads an HTTP answer from a socket. Every byte received counts toward
    one budget, and no read waits longer than the time left."""

    def __init__(self, sock: Any, watchdog: Optional[_Watchdog], budget: int) -> None:
        self._sock = sock
        self._watchdog = watchdog
        self._budget = budget
        self._left = budget
        self._buffer = bytearray()
        self._eof = False

    def _fill(self) -> bool:
        if self._eof:
            return False
        if self._watchdog is not None:
            self._sock.settimeout(self._watchdog.remaining())
        chunk = self._sock.recv(min(65536, self._left + 1))
        if not chunk:
            self._eof = True
            return False
        self._left -= len(chunk)
        if self._left < 0:
            raise TooLargeError(f"the answer is larger than {self._budget} bytes")
        self._buffer += chunk
        return True

    def line(self, limit: int) -> bytes:
        """The bytes up to the next CRLF, which may be at most `limit` long."""
        while True:
            end = self._buffer.find(b"\r\n")
            if end > limit or (end < 0 and len(self._buffer) > limit):
                raise FetchError("the answer has a line that is too long")
            if end >= 0:
                line = bytes(self._buffer[:end])
                del self._buffer[: end + 2]
                return line
            if not self._fill():
                raise FetchError("the answer ended early")

    def exactly(self, size: int) -> bytes:
        while len(self._buffer) < size:
            if not self._fill():
                raise FetchError("the answer ended early")
        out = bytes(self._buffer[:size])
        del self._buffer[:size]
        return out

    def rest(self, limit: int) -> bytes:
        """Everything up to the end of the connection, at most `limit` bytes."""
        while len(self._buffer) <= limit and self._fill():
            pass
        if len(self._buffer) > limit:
            raise TooLargeError(f"the document is larger than {limit} bytes")
        out = bytes(self._buffer)
        self._buffer.clear()
        return out


def _read_head(reader: _AnswerReader) -> Tuple[int, Dict[str, str]]:
    """The status code and headers of an HTTP/1.x answer, read strictly."""
    status = reader.line(_MAX_HEAD_BYTES)
    match = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})( .*)?", status)
    if match is None:
        raise FetchError("the answer is not HTTP/1.x")
    head = len(status)
    headers: Dict[str, str] = {}
    while True:
        line = reader.line(_MAX_HEAD_BYTES)
        head += len(line) + 2
        if head > _MAX_HEAD_BYTES:
            raise FetchError("the answer's headers are too long")
        if not line:
            return int(match.group(1)), headers
        name, colon, value = line.partition(b":")
        if not colon or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise FetchError("the answer has a malformed header")
        key = name.decode("ascii").lower()
        if key in headers and key in ("content-length", "transfer-encoding", "location"):
            raise FetchError(f"the answer repeats {key}")
        headers[key] = value.strip().decode("latin-1")


#: Why an answer that must say where it ends, and does not, is refused.
_UNFRAMED = "the answer has no Content-Length and is not chunked"


def _read_body(
    reader: _AnswerReader, headers: Dict[str, str], max_bytes: int, framed: bool = False
) -> bytes:
    """The body: by Content-Length, chunked, or up to the end of the
    connection. Any other transfer encoding is refused. When ``framed`` is
    set (a did:webvh log, a status list), the end of the connection is not
    taken as the end of the body: an answer cut short by a dropped connection
    then cannot pass as a whole one."""
    encoding = headers.get("transfer-encoding")
    length = headers.get("content-length")
    if encoding is not None:
        if encoding.lower() != "chunked" or length is not None:
            raise FetchError("the answer uses a transfer encoding that is not supported")
        return _read_chunked(reader, max_bytes)
    if length is not None:
        if not re.fullmatch(r"[0-9]{1,12}", length):
            raise FetchError("the answer has a malformed Content-Length")
        if int(length) > max_bytes:
            raise TooLargeError(f"the document is larger than {max_bytes} bytes")
        return reader.exactly(int(length))
    if framed:
        raise FetchError(_UNFRAMED)
    return reader.rest(max_bytes)


def _read_chunked(reader: _AnswerReader, max_bytes: int) -> bytes:
    body = bytearray()
    while True:
        size_line = reader.line(1024).split(b";", 1)[0].strip()
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", size_line):
            raise FetchError("the answer has a malformed chunk")
        size = int(size_line, 16)
        if size == 0:
            break
        if len(body) + size > max_bytes:
            raise TooLargeError(f"the document is larger than {max_bytes} bytes")
        body += reader.exactly(size)
        if reader.exactly(2) != b"\r\n":
            raise FetchError("the answer has a malformed chunk")
    trailers = 0
    while True:
        line = reader.line(_MAX_HEAD_BYTES)
        trailers += len(line) + 2
        if trailers > _MAX_HEAD_BYTES:
            raise FetchError("the answer's trailers are too long")
        if not line:
            return bytes(body)


class _Answer:
    """A strictly read answer: its status and headers at once, its body on
    the first `read`. Offers what the fetch loop uses of http.client's
    HTTPResponse."""

    def __init__(self, reader: _AnswerReader, max_bytes: int, framed: bool = False) -> None:
        self._reader = reader
        self._max_bytes = max_bytes
        self._framed = framed
        self.status, self._headers = _read_head(reader)
        self._body: Optional[bytes] = None

    def getheader(self, name: str, default: Optional[str] = None) -> Optional[str]:
        return self._headers.get(name.lower(), default)

    def read(self, amt: Optional[int] = None) -> bytes:
        if self._body is None:
            self._body = _read_body(self._reader, self._headers, self._max_bytes, self._framed)
        size = len(self._body) if amt is None or amt < 0 else amt
        out, self._body = self._body[:size], self._body[size:]
        return out

    def close(self) -> None:
        pass


class _StrictAnswers:
    """For an http.client connection: hand its socket to the fetch's watchdog
    and read its answers with the strict, byte-capped reader. The fetch sets
    `watchdog` and `max_bytes` (and `verify`) after making the connection."""

    watchdog: Optional[_Watchdog] = None
    max_bytes: int = DEFAULT_MAX_BYTES
    verify: bool = True
    framed: bool = False

    def _watch(self, sock: Any) -> None:
        if self.watchdog is not None:
            self.watchdog.watch(sock)
            sock.settimeout(self.watchdog.remaining())

    def getresponse(self) -> _Answer:  # type: ignore[override]
        sock = getattr(self, "sock", None)
        if sock is None:
            raise FetchError("the connection is not open")
        return _Answer(
            _AnswerReader(sock, self.watchdog, self.max_bytes + _ANSWER_ALLOWANCE_BYTES),
            self.max_bytes,
            self.framed,
        )


class _PinnedHTTPSConnection(_StrictAnswers, http.client.HTTPSConnection):
    """An HTTPS connection to an address that was already checked.

    The TLS handshake still uses the URL's hostname (SNI and certificate
    verification), but the TCP connection goes to the validated address, so a
    second DNS answer cannot swap in a private address between the check and
    the connect. The handshake runs as its own step after the socket is handed
    to the watchdog, so a slow handshake is cut short too.
    """

    def __init__(self, host: str, port: int, ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._pinned_ip = ip

    def connect(self) -> None:
        context = self._context
        if not self.verify:
            context = ssl._create_unverified_context()
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            tls = context.wrap_socket(
                sock, server_hostname=self.host, do_handshake_on_connect=False
            )
        except BaseException:
            sock.close()
            raise
        self.sock = tls
        self._watch(tls)
        tls.do_handshake()


def _get_once(
    url: str,
    watchdog: _Watchdog,
    max_bytes: int,
    accept: str,
    lookup: Optional[Callable[[str, float], List[str]]],
    connection: Optional[Callable[[str, int, str, float], Any]],
    verify: bool,
    framed: bool = False,
) -> Tuple[int, Optional[str], bytes]:
    """One GET: look the host up (one lookup, every address checked), then try
    each checked address in turn within the time left. Returns the status,
    the Location of a redirect, and the body of a 200 answer."""
    ips = (lookup or _lookup_within)(url, watchdog.remaining())
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    make = connection or _PinnedHTTPSConnection
    failure: Optional[BaseException] = None
    for index, ip in enumerate(ips):
        # Share the time left between the addresses still to try, so one dead
        # address cannot use it all.
        conn = make(host, port, ip, watchdog.remaining() / (len(ips) - index))
        try:
            conn.watchdog = watchdog
            conn.max_bytes = max_bytes
            conn.verify = verify
            conn.framed = framed
            opener = getattr(conn, "connect", None)
            if opener is not None:
                try:
                    opener()
                except ssl.SSLError:
                    raise  # the host answered: its TLS is the problem, not the address
                except OSError as e:
                    if watchdog.out_of_time():
                        raise  # the deadline, not this address
                    failure = e
                    continue
            conn.request(
                "GET",
                path,
                headers={"Accept": accept, "User-Agent": USER_AGENT, "Connection": "close"},
            )
            resp = conn.getresponse()
            if resp.status in _REDIRECT_STATUSES:
                return resp.status, resp.getheader("Location"), b""
            if resp.status != 200:
                return resp.status, None, b""
            declared = resp.getheader("Content-Length")
            if declared and re.fullmatch(r"[0-9]{1,12}", declared) and int(declared) > max_bytes:
                raise TooLargeError(f"response from {url} is larger than {max_bytes} bytes")
            body = bytearray()
            while True:
                chunk = resp.read(min(65536, max_bytes + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > max_bytes:
                    raise TooLargeError(f"response from {url} is larger than {max_bytes} bytes")
            return 200, None, bytes(body)
        finally:
            conn.close()
    raise FetchError(f"cannot connect to {host}: {failure}")


def _fetch(
    url: str,
    *,
    deadline: float,
    max_bytes: int,
    max_redirects: int,
    accept: str,
    lookup: Optional[Callable[[str, float], List[str]]] = None,
    connection: Optional[Callable[[str, int, str, float], Any]] = None,
    verify: bool = True,
    framed: bool = False,
) -> bytes:
    """GET `url` with the SSRF guard on every hop, and return the body of the
    200 answer. The one implementation behind `fetch_bytes`, the heartbeat
    vitals service's key fetch and did:web resolution.

    - One deadline covers all of it, redirects included: each DNS lookup,
      connecting, the TLS handshake, and reading every answer. A watchdog
      shuts the socket when the time is up, so a server that sends one byte
      at a time cannot hold the fetch.
    - Each host is looked up once and every address is checked; the
      connection is pinned to a checked address, trying each in turn.
    - Every byte received counts toward one cap per answer (`max_bytes` plus
      a small allowance for headers, chunk framing and trailers), and the
      document may be at most `max_bytes`.
    - Redirects are followed up to `max_redirects`, and each target is
      checked and pinned again. `max_redirects=0` refuses them.

    `framed` refuses an answer that gives no Content-Length and is not
    chunked, so one cut short by a dropped connection cannot pass as whole.

    `lookup(url, timeout)` and `connection(host, port, ip, timeout)` replace
    the DNS lookup and the connection, for tests.

    Raises:
      SSRFError: a URL (the first, or a redirect target) is not safe to fetch.
      FetchError: any other failure.
    """
    watchdog = _Watchdog(deadline)
    current = url
    try:
        for _hop in range(max_redirects + 1):
            status, location, body = _get_once(
                current, watchdog, max_bytes, accept, lookup, connection, verify, framed
            )
            if status == 200:
                if watchdog.expired.is_set():
                    # The socket was shut at the deadline, which reads like a clean end.
                    raise watchdog.too_slow(current)
                return body
            if status not in _REDIRECT_STATUSES:
                raise FetchError(f"HTTP {status} from {current}")
            if max_redirects == 0:
                raise FetchError(f"HTTP {status} from {current}: redirects are not followed")
            if not location:
                raise FetchError(f"redirect without a Location from {current}")
            current = urllib.parse.urljoin(current, location)
        raise FetchError(f"too many redirects fetching {url}")
    except SSRFError:
        raise
    except (FetchError, OSError, ValueError, http.client.HTTPException) as e:
        # Every read waits at most the time left, so a timeout is the deadline.
        if watchdog.out_of_time() or isinstance(e, (socket.timeout, TimeoutError)):
            raise watchdog.too_slow(current) from None
        if isinstance(e, FetchError):
            raise
        raise FetchError(f"cannot fetch {current}: {type(e).__name__}: {e}") from e
    finally:
        watchdog.finish()


def fetch_bytes(
    url: str,
    *,
    timeout: float = DEFAULT_FETCH_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    accept: str = "application/json",
    framed: bool = False,
) -> bytes:
    """GET `url` with the SSRF guard applied to every hop.

    - https only, and every address the host resolves to must be public.
    - The connection is pinned to a validated address.
    - Redirects are followed manually, up to `max_redirects`, and each target
      is validated again before it is fetched. `max_redirects=0` refuses them.
    - The whole fetch (every lookup, connection, handshake, hop and body)
      must finish within three times `timeout`, and no single wait is longer
      than the time left.
    - The body is read up to `max_bytes`; anything larger is refused.
    - With `framed`, the answer must give a Content-Length or come in chunks.

    Raises SSRFError for an unsafe URL and FetchError for any other failure.
    """
    return _fetch(
        url,
        deadline=3 * timeout,
        max_bytes=max_bytes,
        max_redirects=max_redirects,
        accept=accept,
        framed=framed,
    )


def fetch_json(
    url: str,
    *,
    timeout: float = DEFAULT_FETCH_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
) -> Any:
    """`fetch_bytes` plus a UTF-8 JSON parse. Raises FetchError on a bad body,
    including one nested more than `MAX_JSON_DEPTH` levels deep."""
    from vouch.keys import _json_too_deep

    body = fetch_bytes(
        url,
        timeout=timeout,
        max_bytes=max_bytes,
        max_redirects=max_redirects,
        accept="application/json, application/did+json, application/ld+json",
    )
    # Checked on the raw text first, so a deeply nested document is refused
    # before the parser, or anything that walks the result, can recurse on it.
    if _json_too_deep(body, MAX_JSON_DEPTH):
        raise FetchError(f"{url} returned JSON nested more than {MAX_JSON_DEPTH} levels deep")
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FetchError(f"{url} did not return JSON") from exc
