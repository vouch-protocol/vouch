"""
A small client for a running signing sidecar.

The agent keeps no key: it asks the sidecar to sign what it is about to do,
and sends the credential with the call. To act under a grant, pass the grant
(or the grant chain, root first) as ``parent_credential``; the sidecar checks
the intent against it and builds the delegation links itself::

    from vouch.servers.sidecar import SidecarClient

    sidecar = SidecarClient()                       # http://127.0.0.1:8877
    credential = sidecar.sign(
        {"action": "read", "target": "reports", "resource": "https://api.example.com/reports/1"},
        parent_credential=grant,
    )

The token comes from ``VOUCH_SIDECAR_TOKEN``, else from ``~/.vouch/sidecar-token``
when that file exists (the sidecar saves it there when it lets the browser
extension in).

The client talks to the sidecar's own address and follows no redirect. It
uses a connection of its own, so a proxy named in the environment is not
used. Over plain http it sends the token only to a nearby sidecar: one on
this machine (127.0.0.1, ::1 or localhost), one at a private address (such as
10.0.0.5, 172.18.0.2 or 192.168.1.20), or one named by a single word with no
dot, such as ``vouch-sidecar`` in Docker Compose or Kubernetes. It reaches
localhost at 127.0.0.1 or ::1, with no name lookup. To send a token to any
other host, give that sidecar an https address. The saved token file is for
the sidecar on this machine, so it is sent to this machine only.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import math
import os
import re
import socket
import threading
import time
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import SplitResult, urlsplit

from vouch.delegation.grants import ParentCredential
from vouch.delegation.grants import delegation_links as delegation_links
from vouch._renamed import renamed

DEFAULT_URL = "http://127.0.0.1:8877"
TOKEN_ENV = "VOUCH_SIDECAR_TOKEN"
URL_ENV = "VOUCH_SIDECAR_URL"

#: The most bytes read of one answer. A verifier takes a delegation chain of at
#: most 1 MiB, so every credential a verifier takes fits.
MAX_ANSWER_BYTES = 4 * 1024 * 1024

#: How long a client waits for the sidecar when no time is given, in seconds.
_DEFAULT_TIMEOUT = 10.0

#: How many characters of the sidecar's own words an error repeats.
SAID_CHARS = 300

#: How long the command to run at the end of the sidecar's words may be, to
#: be repeated whole (``...: vouch policy init ...``).
COMMAND_CHARS = 2000

#: The characters a command kept whole may hold: no ``;``, ``|``, ``&``,
#: ``$``, backquote, ``<``, ``>``, brackets, quotes or ``#``, so it cannot be
#: a second command to the shell, or change how the shell reads the rest.
_COMMAND = re.compile(r"vouch [A-Za-z0-9 _./:=@,%+-]*")

logger = logging.getLogger(__name__)


def _said(text: str) -> str:
    """The sidecar's words as an error repeats them: each character that is
    not plain printable ASCII becomes ``?``, and the text is cut to
    :data:`SAID_CHARS` characters, with ``...`` where something was cut. So
    the words cannot move the cursor, turn text around, or fill a log.

    When the words end with the command to run (``...: vouch ...``), that
    command is kept whole, up to :data:`COMMAND_CHARS` characters, and the
    words before it are cut instead: half a command is of no use. Only a
    command of plain characters (see ``_COMMAND``), with no run of spaces,
    is kept whole; any other is cut with the rest."""
    plain = "".join(c if " " <= c <= "~" else "?" for c in text)
    if len(plain) <= SAID_CHARS:
        return plain
    at = plain.rfind(": vouch ")
    command = plain[at + 2 :] if at >= 0 else ""
    if len(command) <= COMMAND_CHARS and _COMMAND.fullmatch(command) and "  " not in command:
        head = plain[:at]
        if len(head) > SAID_CHARS:
            head = head[: SAID_CHARS - 3] + "..."
        return head + plain[at:]
    return plain[: SAID_CHARS - 3] + "..."


class SidecarError(RuntimeError):
    """The sidecar refused a request, or could not be reached.

    Attributes:
      status: the HTTP status (0 when the sidecar could not be reached).
      reason: the sidecar's reason, in its own words.
      help: what to do next, in one or two plain sentences from the help
        table for the reason (None when the table has nothing for it).
      code: one fixed word when a grant is the reason, for example
        ``scope_exceeds_parent`` (None otherwise). It is spelled the same in
        every language.
    """

    def __init__(self, status: int, reason: str) -> None:
        super().__init__(f"sidecar answered {status}: {reason}" if status else reason)
        self.status = status
        self.reason = reason

    @property
    def help(self) -> Optional[str]:
        """What to do next, or None. Fixed text, found from the reason."""
        from vouch._help import help_for

        return help_for(self.reason)

    @property
    def code(self) -> Optional[str]:
        """The fixed code when a grant is the reason, or None. Fixed text,
        found from the reason."""
        from vouch._help import code_for

        return code_for(self.reason)


def _saved_token() -> Optional[str]:
    """The token the sidecar saved, or None when there is none.

    The file is a secret: it is read only when it is the user's own and no
    other user can read or change it (checked on the opened file).

    Raises:
      KeyFileError: the token file breaks that rule.
    """
    from vouch.keys.keyfile import KeyFileError, read_private_file

    home = os.path.expanduser("~")
    if not os.path.isabs(home):
        return None  # no home folder: the current one is never taken for it
    path = os.path.join(home, ".vouch", "sidecar-token")
    try:
        raw = read_private_file(path, 4096)
    except FileNotFoundError:
        return None
    except KeyFileError as e:
        raise KeyFileError(f"~/.vouch/sidecar-token is not used: {e}") from None
    except PermissionError:
        if os.path.lexists(path):  # not when the folder is somebody else's
            # A sidecar that needs a token says so when it is asked.
            logger.warning(
                "~/.vouch/sidecar-token cannot be opened, so no token is sent: give it to your "
                "user (chown), or set VOUCH_SIDECAR_TOKEN"
            )
        return None
    except OSError:
        return None
    try:
        return raw[:4096].decode("utf-8").strip() or None
    except UnicodeDecodeError:
        return None


def _is_this_machine(host: str) -> bool:
    """True for localhost, 127.x.x.x written as four plain numbers, and ::1.

    Any other spelling of these addresses counts as another host. The
    TypeScript client keeps the same rule.
    """
    if host == "localhost":  # urlsplit gives the host in lower case
        return True
    if "%" in host:  # an IPv6 zone names an interface
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if address.version == 4:
        return address.is_loopback and str(address) == host
    return address == ipaddress.IPv6Address("::1")


#: The private networks a token may reach over plain http, besides this machine.
_NEARBY_NETWORKS = [
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    )
]

#: One word with no dot, as Docker Compose and Kubernetes name a service. It
#: starts with a letter, so the system never reads it as a number such as
#: 167772165 (10.0.0.5) or 0x8080808 (8.8.8.8). A name that starts with
#: ``xn--`` is the ASCII form of another name, so it does not count.
_SERVICE_NAME = re.compile(r"(?!xn--)[a-z][a-z0-9_-]{0,62}")


def _is_nearby(host: str) -> bool:
    """True for a host a token may reach over plain http.

    That is this machine, a private address (10/8, 172.16/12, 192.168/16,
    169.254/16, fc00::/7, fe80::/10) or one word with no dot, such as
    ``vouch-sidecar``. An IPv4 address counts only when written as four plain
    numbers, and an IPv4 address inside an IPv6 one (``::ffff:10.0.0.5``)
    counts as another host. An IPv6 zone (``%eth0``) counts as another host
    too. The TypeScript client keeps the same rule.
    """
    if _is_this_machine(host):
        return True
    if _SERVICE_NAME.fullmatch(host):
        return True
    if "%" in host:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if address.version == 4 and str(address) != host:
        return False
    return any(address in network for network in _NEARBY_NETWORKS)


class SidecarClient:
    """Talks to one sidecar.

    Args:
      url: the sidecar's address (default ``VOUCH_SIDECAR_URL``, else
        http://127.0.0.1:8877).
      token: the bearer token (default ``VOUCH_SIDECAR_TOKEN``, else the saved
        token file, else none; "" for none). It is sent over https, or over
        plain http to a nearby sidecar: this machine (127.0.0.1, ::1 or
        localhost), a private address such as 10.0.0.5, or one word with no
        dot such as ``vouch-sidecar``. A call that would send it over plain
        http to any other host is refused. The saved
        token file is for the sidecar on this machine: it is sent to this
        machine only, and calls to another host are made without it.
      timeout_seconds: seconds the whole call may take, from finding the
        sidecar's address to the end of the answer (default 10). A sidecar
        started with ``--consent`` waits for a person, so give it longer.
        ``math.inf`` or None means no time limit.
    """

    @renamed(timeout="timeout_seconds")
    def __init__(
        self,
        url: Optional[str] = None,
        token: Optional[str] = None,
        timeout_seconds: Optional[float] = _DEFAULT_TIMEOUT,
    ) -> None:
        self.url = (url or os.environ.get(URL_ENV) or DEFAULT_URL).rstrip("/")
        #: The token came from the saved file, so it is for this machine only.
        self._from_file = False
        if token is None:
            token = os.environ.get(TOKEN_ENV, "").strip() or None
        if token is None:
            token = _saved_token()
            self._from_file = token is not None
        self.token = token.strip() if token is not None else None
        self.timeout_seconds = timeout_seconds
        _seconds(timeout_seconds)  # a wait that is no number of seconds is refused here

    @renamed(hybrid="post_quantum")
    def sign(
        self,
        intent: Dict[str, Any],
        *,
        valid_seconds: Optional[int] = None,
        parent_credential: Optional[ParentCredential] = None,
        reputation_score: Optional[int] = None,
        credential_status: Optional[Dict[str, Any]] = None,
        post_quantum: bool = True,
    ) -> Union[Dict[str, Any], List[Dict[str, Any]]]:
        """Ask the sidecar to sign ``intent``; returns the credential.

        A sidecar whose operator set ``VOUCH_GRANT`` signs under that grant, so
        leave ``parent_credential`` out. When ``intent`` names a ``delegatee``
        it then returns the whole grant chain (a list), ready to hand on.

        By default it asks for post-quantum signatures too (``/sign/hybrid``):
        a proof set, which is Ed25519 with ML-DSA, and SLH-DSA too when the
        sidecar's identity holds that key. ``post_quantum=False`` asks for one
        signature (Ed25519, ``/sign``).

        Raises:
          SidecarError: the sidecar refused (for example 403 with the reason
            an intent falls outside the grant), or could not be reached.
        """
        body: Dict[str, Any] = {"intent": intent}
        if valid_seconds is not None:
            body["validSeconds"] = valid_seconds
        if parent_credential is not None:
            body["parentCredential"] = (
                list(parent_credential)
                if isinstance(parent_credential, (list, tuple))
                else parent_credential
            )
        if reputation_score is not None:
            body["reputationScore"] = reputation_score
        if credential_status is not None:
            body["credentialStatus"] = credential_status
        return self._call("POST", "/sign/hybrid" if post_quantum else "/sign", body)

    def sign_content(self, content: str) -> Dict[str, Any]:
        """Ask the sidecar to sign a piece of text (a sidecar started with
        ``--consent`` asks the person first). Returns the signature, the
        public key, the DID, the origin, the time and the content's hash."""
        return self._call("POST", "/sign/content", {"content": content})

    def health(self) -> Dict[str, Any]:
        """Readiness, the DID and the last signature time."""
        return self._call("GET", "/health")

    def did(self) -> Dict[str, Any]:
        """The DID and its verification method."""
        return self._call("GET", "/did")

    def public_keys(self) -> Dict[str, Any]:
        """The public keys in Multikey form."""
        return self._call("GET", "/pubkey")

    def _address(self, path: str) -> SplitResult:
        """The address of one call: http or https, with a host.

        Raises:
          SidecarError: the sidecar's address is not one.
        """
        try:
            at = urlsplit(self.url + path)
            usable = at.scheme in ("http", "https") and bool(at.hostname) and at.port != 0
        except ValueError:  # a broken port or IPv6 address
            usable = False
        if "@" in (at.netloc if usable else self.url):  # not shown: it can hold a password
            raise SidecarError(
                0,
                "the sidecar's address holds a user name or a password, so it is not used: "
                "leave them out, and pass the token as token or VOUCH_SIDECAR_TOKEN",
            )
        if not usable:
            raise SidecarError(
                0,
                f"{self.url!r} is not the address of a sidecar: it is http:// or https:// with "
                f"a host, such as {DEFAULT_URL}",
            )
        return at

    def _token_for(self, at: SplitResult) -> Optional[str]:
        """The token to send to ``at``, or None when there is none for it.

        Raises:
          SidecarError: the token would go over plain http to a host that is
            not nearby, or no header can hold it.
        """
        if not self.token:
            return None
        host = at.hostname or ""
        if self._from_file and not _is_this_machine(host):
            return None
        written = at.netloc.rpartition("@")[2]
        # The host as written: plain ASCII, and in brackets only for an IPv6
        # address (older Python reads [vouch-sidecar] as vouch-sidecar).
        plain = written.isascii() and (not written.startswith("[") or ":" in host)
        if at.scheme != "https" and not (plain and _is_nearby(host)):
            raise SidecarError(
                0,
                f"the token is not sent to {host} over plain http: that is for a sidecar on "
                "this machine, at a private address such as 10.0.0.5, or named by one word "
                "with no dot such as vouch-sidecar. Give the sidecar an https address, or "
                "leave the token out when it needs none",
            )
        if not (self.token.isascii() and self.token.isprintable()):
            raise SidecarError(
                0, "the sidecar token holds a character that cannot be sent, such as a line break"
            )
        return self.token

    def _call(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Any:
        at = self._address(path)
        token = self._token_for(at)
        headers = {"Accept": "application/json", "Connection": "close"}
        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            status, said, answer = self._exchange(at, method, data, headers)
        except (http.client.HTTPException, OSError, UnicodeError) as e:
            why = str(e) or type(e).__name__
            raise SidecarError(0, f"cannot reach the sidecar at {self.url}: {why}") from None
        if 200 <= status < 300:
            try:
                return json.loads(answer.decode("utf-8"))
            except (ValueError, RecursionError):  # also text that is not UTF-8
                raise SidecarError(
                    0, f"cannot reach the sidecar at {self.url}: the answer cannot be read as JSON"
                ) from None
        if 300 <= status < 400:
            raise SidecarError(
                0,
                f"cannot reach the sidecar at {self.url}: it sent a redirect, and redirects are "
                "not followed: check the sidecar's address",
            )
        reason = _said(answer.decode("utf-8", "replace").strip() or said.strip()) or (
            "no reason given"
        )
        if status == 401 and self.token and not token:
            reason += (
                " (the token in ~/.vouch/sidecar-token is sent only to a sidecar on this machine: "
                "pass the token as token or VOUCH_SIDECAR_TOKEN)"
            )
        raise SidecarError(status, reason)

    def _exchange(
        self, at: SplitResult, method: str, data: Optional[bytes], headers: Dict[str, str]
    ) -> Tuple[int, str, bytes]:
        """One request and its answer, straight to the host ``at`` names.
        ``http.client`` knows no proxy and follows no redirect. ``timeout``
        covers the whole call: the name lookup, each connection tried, the
        request and the whole answer.

        Raises:
          SidecarError: the answer is larger than ``MAX_ANSWER_BYTES``, or did
            not come in time.
          http.client.HTTPException, OSError, UnicodeError: there was no answer.
        """
        secure = at.scheme == "https"
        make = http.client.HTTPSConnection if secure else http.client.HTTPConnection
        port = at.port if at.port is not None else (443 if secure else 80)
        limit = _seconds(self.timeout_seconds)
        deadline = None if limit is None else time.monotonic() + limit
        host = at.hostname or ""
        # A token over plain http to a one-word name goes only to the private
        # addresses the name stands for: a search domain or a name server can
        # send such a name to the internet.
        nearby_only = (
            "Authorization" in headers
            and not secure
            and not _is_this_machine(host)
            and bool(_SERVICE_NAME.fullmatch(host))
        )
        connection = make(host, port, timeout=limit)
        # The lookup and each connection tried get only the time that is left.
        connection._create_connection = lambda address, *_: _connect(  # type: ignore[attr-defined]
            address, deadline, nearby_only
        )
        expired = threading.Event()
        timer: Optional[threading.Timer] = None
        try:
            connection.connect()
            if deadline is not None:
                # When the time is up, the connection is shut, wherever the call is.
                timer = threading.Timer(
                    max(deadline - time.monotonic(), 0.0), _shut, (connection.sock, expired)
                )
                timer.daemon = True
                timer.start()
            target = (at.path or "/") + (f"?{at.query}" if at.query else "")
            connection.request(method, target, body=data, headers=headers)
            response = connection.getresponse()
            answer = bytearray()
            while len(answer) <= MAX_ANSWER_BYTES and not expired.is_set():
                piece = response.read1(min(65536, MAX_ANSWER_BYTES + 1 - len(answer)))
                if not piece:
                    break
                answer += piece
            if expired.is_set():
                raise self._too_slow(limit)
            if len(answer) > MAX_ANSWER_BYTES:
                raise SidecarError(
                    0,
                    f"the answer from {self.url} is larger than {MAX_ANSWER_BYTES} bytes, so it "
                    "is not used",
                )
            if response.length:  # fewer bytes came than the answer said
                raise self._cut_short()
            return response.status, response.reason, bytes(answer)
        except (http.client.HTTPException, OSError, ValueError) as e:
            if expired.is_set() or (deadline is not None and time.monotonic() >= deadline):
                raise self._too_slow(limit) from None
            if isinstance(e, http.client.IncompleteRead):  # a chunked answer cut short
                raise self._cut_short() from None
            raise
        finally:
            if timer is not None:
                timer.cancel()
            connection.close()

    def _too_slow(self, limit: Optional[float]) -> SidecarError:
        return SidecarError(
            0, f"cannot reach the sidecar at {self.url}: it did not answer within {limit:g} seconds"
        )

    def _cut_short(self) -> SidecarError:
        return SidecarError(
            0, f"cannot reach the sidecar at {self.url}: the answer stopped before its end"
        )


def _seconds(timeout: Optional[float]) -> Optional[float]:
    """The time limit in seconds, or None for none (``None`` or ``math.inf``).

    Raises:
      ValueError: ``timeout`` is below 0, or is not an int or a float (text
        and True are refused).
    """
    if not (timeout is None or isinstance(timeout, (int, float))) or isinstance(timeout, bool):
        raise ValueError(f"timeout is a number of seconds, or None for no limit, not {timeout!r}")
    if timeout is None or timeout == math.inf:
        return None
    limit = float(timeout)
    if not 0 <= limit < math.inf:
        raise ValueError(f"timeout is a number of seconds, or None for no limit, not {timeout!r}")
    return limit


#: The addresses "localhost" stands for. They are used without a name lookup,
#: as the core does, so a token sent to localhost stays on this machine.
_LOCALHOST: List[Tuple[int, str]] = [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]

#: The most name lookups that may wait at once. A lookup that runs out of time
#: keeps its thread until the system gives up on it, so they are capped.
MAX_WAITING_LOOKUPS = 16


class _Lookup:
    """One name lookup on a thread of its own, shared by every call that asks
    for the same host and port while it runs."""

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.done = threading.Event()
        self.result: Any = None

    def run(self) -> None:
        try:
            self.result = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_STREAM)
        except Exception as e:  # raised again in each caller's thread
            self.result = e
        finally:
            with _lookups_lock:
                _lookups.pop((self.host, self.port), None)
            self.done.set()


_lookups: Dict[Tuple[str, int], _Lookup] = {}
_lookups_lock = threading.Lock()


def _addresses(host: str, port: int, deadline: Optional[float]) -> List[Any]:
    """The addresses for ``host`` and ``port``, found by ``deadline``.

    Raises:
      OSError: the lookup failed, or did not end in time (``socket.timeout``),
        or too many lookups are still waiting.
    """
    if host == "localhost":
        return [
            (family, socket.SOCK_STREAM, 0, "", (address, port))
            for family, address in _LOCALHOST
            if family == socket.AF_INET or socket.has_ipv6
        ]
    if deadline is None:  # no time limit, so no thread is needed
        return socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    with _lookups_lock:
        lookup = _lookups.get((host, port))
        if lookup is None:
            if len(_lookups) >= MAX_WAITING_LOOKUPS:
                raise OSError(
                    f"{MAX_WAITING_LOOKUPS} earlier name lookups have not ended yet, so no new "
                    "one is started: check the system's name server"
                )
            lookup = _lookups[(host, port)] = _Lookup(host, port)
            # The lookup has no time limit of its own, so it runs on a thread of its own.
            threading.Thread(target=lookup.run, daemon=True).start()
    if not lookup.done.wait(max(deadline - time.monotonic(), 0.0)):
        raise socket.timeout("timed out")
    if isinstance(lookup.result, Exception):
        raise lookup.result
    return lookup.result


def _is_private_address(address: str) -> bool:
    """True for an address a name lookup gave that is this machine or on a
    private network (127/8, ::1 and the networks in ``_NEARBY_NETWORKS``)."""
    try:
        found = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    return found.is_loopback or any(found in network for network in _NEARBY_NETWORKS)


def _connect(
    address: Tuple[str, int], deadline: Optional[float], nearby_only: bool = False
) -> socket.socket:
    """Connect to ``address`` by the time ``deadline`` (``time.monotonic()``),
    or with no limit when it is None. The name lookup and each address tried
    get only the time that is left. "localhost" is 127.0.0.1, then ::1. With
    ``nearby_only``, only the addresses on this machine or a private network
    are tried.

    Raises:
      SidecarError: ``nearby_only`` is set and the name stands for no such
        address.
      OSError: no address could be reached in time (``socket.timeout`` when
        the time ran out).
    """
    host, port = address
    last: Optional[OSError] = None
    found = _addresses(host, port, deadline)
    if nearby_only:
        found = [one for one in found if _is_private_address(str(one[4][0]))]
        if not found:
            raise SidecarError(
                0,
                f"the token is not sent to {host} over plain http: the name stands for no "
                "address on this machine or a private network. Give the sidecar an https "
                "address, or leave the token out when it needs none",
            )
    for family, kind, proto, _, at in found:
        left = None if deadline is None else deadline - time.monotonic()
        if left is not None and left <= 0:
            raise socket.timeout("timed out")
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(left)
            sock.connect(at)
            if deadline is not None:
                # What comes next (the TLS handshake) gets the time that is left.
                left = deadline - time.monotonic()
                if left <= 0:
                    raise socket.timeout("timed out")
                sock.settimeout(left)
            return sock
        except OSError as e:
            sock.close()
            last = e
    raise last or OSError(f"no address found for {host}")


def _shut(sock: Any, expired: threading.Event) -> None:
    """Shut ``sock`` for reading and writing, so a call waiting on it ends."""
    expired.set()
    try:
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except (OSError, TypeError):
        pass  # already closed


__all__: List[str] = ["DEFAULT_URL", "SidecarClient", "SidecarError", "delegation_links"]
