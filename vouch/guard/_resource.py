"""The resource string a call binds to.

A credential's ``intent.resource`` must equal the call's resource exactly.
The adapters compute that string; the helpers here are the shared ways to do
it, so the sending side can compute the same string before it signs.
"""

from __future__ import annotations

import hashlib
import inspect
import ipaddress
import math
import re
import unicodedata
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple, Union
from urllib.parse import unquote_to_bytes

from vouch._template import WIDE_FIELD, Resource, TemplateError, fill_template, plain_number
from vouch._corecall import WholeNumberError, exact_canonical_text
from vouch.crypto import jcs
from vouch.policy.rules import url_text

__all__ = [
    "CREDENTIAL_ARG",
    "CREDENTIAL_META_KEY",
    "INTENT_META_KEY",
    "LIVE_PASS_META_KEY",
    "SESSION_PROOF_META_KEY",
    "SESSION_PROOF_HEADER",
    "BODY_BOUND_METHODS",
    "BODY_MEMBER",
    "call_resource",
    "args_text",
    "call_spend",
    "check_amount_setting",
    "http_resource",
    "json_ready",
    "resource_problem",
    "WHOLE_NUMBER_KIND",
    "url_text",
]

#: The kind :func:`resource_problem` gives for an argument that holds a whole
#: number outside the 64-bit range. The guard reads it to say what to fix.
WHOLE_NUMBER_KIND = "WholeNumber"

#: The argument (or keyword) that carries the credential when the transport
#: has no better place for it. It is never part of the signed resource.
CREDENTIAL_ARG = "credential"

#: The key in an MCP request's ``_meta`` that carries the credential, out of
#: the model's sight. Read before the argument.
CREDENTIAL_META_KEY = "com.vouch-protocol/credential"

#: The key in a tool's ``_meta``, in an MCP tool listing, that says what to
#: sign for a call to it: ``{"resource": "reports/{path}"}``.
INTENT_META_KEY = "com.vouch-protocol/intent"

#: The key in an MCP request's ``_meta`` that carries a LivePass.
LIVE_PASS_META_KEY = "com.vouch-protocol/live-pass"

#: The key in an MCP request's ``_meta`` that carries the session proof: the
#: call credential signed again by the session key its job pass names.
SESSION_PROOF_META_KEY = "com.vouch-protocol/session-proof"

#: The HTTP header that carries the session proof, as JSON.
SESSION_PROOF_HEADER = "Vouch-Session-Proof"

#: The member of a JSON request body that carries the credential, the live pass
#: and the session proof in place of the headers: ``{"vouchProtocol":
#: {"credential": {...}}, ...}``.
BODY_MEMBER = "vouchProtocol"

#: HTTP methods whose request body is part of the resource by default.
#: POST, PUT and PATCH are always bound (an empty body binds the digest of
#: zero bytes); DELETE is bound when it carries a body.
BODY_BOUND_METHODS = ("POST", "PUT", "PATCH", "DELETE")

#: Methods bound only when their body is non-empty.
_BODY_BOUND_WHEN_PRESENT = ("DELETE",)


#: Why a call is refused when a ``resource=`` function gives text with ``*``.
STAR_FROM_FUNCTION = (
    "the resource holds '*', which a rule reads as a pattern for many names: "
    "a resource function gives one name"
)


def call_resource(args: Dict[str, Any], resource: Optional[Resource] = None) -> str:
    """The resource string a call with ``args`` binds to.

    By default, the JCS canonicalisation of the whole argument dict (the
    ``credential`` key left out), so a credential authorises exactly one call
    with exactly these arguments. Each value is taken in the JSON form a
    client sends: a pydantic model as its JSON dump, a datetime as ISO 8601
    text, a set as a sorted list.

    ``resource`` says what the call acts on instead, as a path a delegation
    grant can cover and a rule can match: a template such as
    ``"reports/{path}"``, filled from the arguments, or a function of them.
    Either way the result names one thing, so it never holds ``*``.

    Raises:
      TemplateError: the arguments do not fit the template, or the function
        gives text that holds ``*`` (a ValueError).
      ValueError: the result is not a non-empty string, or an argument holds
        a whole number outside the 64-bit range (JSON keeps only the nearest
        double of it: write such an amount as text).
      Exception: the arguments have no JSON form (JCS refuses them).
    """
    payload = {k: v for k, v in args.items() if k != CREDENTIAL_ARG}
    if resource is not None:
        is_template = isinstance(resource, str)
        value = fill_template(resource, payload) if is_template else resource(payload)  # type: ignore[arg-type, operator]
        if is_template and not value:
            raise TemplateError("the template gives no text for these arguments")
        if not isinstance(value, str) or not value:
            raise ValueError("resource= must give a non-empty string")
        if not is_template and "*" in value:
            # A function's result is one name too, as a filled template is.
            raise TemplateError(STAR_FROM_FUNCTION)
        return value
    return args_text(json_ready(payload))


def args_text(args: Any) -> str:
    """The JCS text of a call's arguments, the resource of a call signed for
    all of them. The signer and the guard both make it here.

    Raises:
      ValueError: an argument holds a whole number outside the 64-bit range,
        which JSON readers in most languages hold as the nearest double, so two
        calls could share one text.
      Exception: the arguments have no JSON form (JCS refuses them).
    """
    # floats: a float whose JSON text reads back as another whole number is
    # refused too, as the TypeScript guard refuses it.
    return exact_canonical_text(args, floats=True)


def resource_problem(exc: BaseException) -> str:
    """``Call.resource_error`` for a resource that could not be computed: why,
    when the arguments do not fit a template or hold a whole number outside
    the 64-bit range, else the error's name. The text never holds a value
    from the arguments: it goes into the guard's log."""
    if isinstance(exc, TemplateError):
        return f"TemplateError: {exc}"
    if isinstance(exc, WholeNumberError):
        return f"{WHOLE_NUMBER_KIND}: an argument {WIDE_FIELD}"
    return type(exc).__name__


#: What ``amount=`` takes on a guarded function or tool: the argument that
#: holds what a call spends, or a function of the arguments.
Amount = Union[str, Callable[[Dict[str, Any]], Any]]


def check_amount_setting(amount: Any, names: Optional[Iterable[str]], tool: str) -> None:
    """Refuse an ``amount=`` that could not work, when it is given.

    Args:
      amount: the argument's name, or a function of the arguments.
      names: the arguments the tool takes, or None when they are not known.
      tool: the tool's name, for the message.

    Raises:
      TypeError: neither a name nor a function.
      ValueError: the tool has no argument of that name.
    """
    if amount is None or callable(amount):
        return
    if not isinstance(amount, str) or not amount:
        raise TypeError(
            f"'{tool}': amount= takes the name of the argument that holds what a call spends, "
            "or a function of the arguments"
        )
    if names is not None and amount not in set(names):
        raise ValueError(f"'{tool}': amount= names '{amount}', which is not one of its arguments")


def call_spend(args: Dict[str, Any], amount: Optional[Amount]) -> Optional[Union[int, float]]:
    """What a call with ``args`` spends, for ``Call.amount``: None when
    ``amount=`` is not set, and NaN, which the guard refuses, when the
    arguments do not say it as a number."""
    if amount is None:
        return None
    payload = {k: v for k, v in args.items() if k != CREDENTIAL_ARG}
    try:
        value = plain_number(amount(payload) if callable(amount) else payload.get(amount))
    except Exception:  # noqa: BLE001 - the arguments do not fit: refused
        return math.nan
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else math.nan


#: The start of a web address and its path, query and fragment.
_URL_PIECES = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://[^/?#]*)([^?#]*)(?:\?([^#]*))?")


def http_resource(method: str, url: str, body: Union[None, bytes, Mapping[str, Any]] = None) -> str:
    """The default resource of an HTTP request.

    The upper-case method, a space, and the request URL
    (``scheme://host/path``, plus ``?query`` when there is one), so a
    credential for one method never authorises another on the same URL.
    The path and query are written in the one form the guards sign
    (:func:`url_text`), an empty path is ``/``, and a fragment, which a
    client never sends, is left out.
    For ``POST``, ``PUT`` and ``PATCH``, and for ``DELETE`` when it carries
    a body, the body is bound too: ``#sha256:<hex digest of the body bytes>``
    follows the URL. So ``"POST https://api.example/charge#sha256:<hex>"``
    and ``"GET https://api.example/items?page=2"``. A signer computes the
    same string with this function before it sends the request.

    To send the credential in the body instead of a header, give ``body`` as a
    dict, and send that dict with the credential in it::

        url, body = "https://api.example/charge", {"amount": 5}
        credential = agent.sign(action="charge", target="shop",
                                resource=http_resource("POST", url, body))
        requests.post(url, json={**body, "vouchProtocol": {"credential": credential}})

    The hash is then that of the dict in its one canonical form (RFC 8785),
    without ``vouchProtocol``.

    Raises:
      ValueError: the dict holds something with no exact JSON form.
    """
    if isinstance(body, Mapping):
        rest = {name: value for name, value in body.items() if name != BODY_MEMBER}
        body = args_text(json_ready(rest)).encode("utf-8")
    verb = method.upper()
    pieces = _URL_PIECES.match(url)
    if pieces is not None:
        start, path, query = pieces.groups()
        url = (
            start + (url_text(path) or "/") + ("" if query is None else "?" + url_text(query, True))
        )
    if verb in BODY_BOUND_METHODS and (verb not in _BODY_BOUND_WHEN_PRESENT or body):
        digest = hashlib.sha256(body or b"").hexdigest()
        return f"{verb} {url}#sha256:{digest}"
    return f"{verb} {url}"


#: Why a request is refused when the guard cannot read its address. Fixed
#: texts, sent as the refusal's ``detail`` with the reason ``invalid resource``.
DETAIL_HOST = "the request's Host header is not a plain host and port"
DETAIL_HOST_CASE = "the request's Host header must be in lower case"
DETAIL_PORT_ZEROS = "the request's Host header must write its port without leading zeros"
DETAIL_DEFAULT_PORT = (
    "the request's Host header must leave out the default port, 80 for http and 443 for https"
)
DETAIL_TARGET = "the request target is not a plain path and query"
DETAIL_SCHEME = "the request's scheme is not http or https"
DETAIL_UNSIGNED_BODY = "a request with this method must be sent without a body"
DETAIL_BODY_MISSING = "the request's body did not reach the guard"
DETAIL_TOO_MANY = "the request's query or form has more than 500 parts"
DETAIL_BODY_TYPE = "the guard cannot look for the amount in a body of this type"
DETAIL_METHOD_HEADER = "a header of the request names another method than its own"

#: Headers that some servers take the method from, in place of the request's own.
_METHOD_HEADERS = ("x-http-method-override", "x-http-method", "x-method-override")
#: A ``%`` that starts no escape of two hex digits. Readers differ about one,
#: such as ``%u0074``.
BROKEN_ESCAPE = re.compile(rb"%(?![0-9A-Fa-f]{2})")

DETAIL_TWO_PLACES = (
    "the request carries vouchProtocol in its body and a Vouch Protocol header too: "
    "send one of them"
)
DETAIL_BODY_NOT_JSON = (
    "this route also takes a credential from the body, so the body must be plain JSON in UTF-8"
)
DETAIL_BODY_NOT_READ = "the guard does not look for a credential in the body on this route"

#: A host name: labels of lower-case letters, digits, "-" and "_", split by
#: single dots, with an optional dot at the end. An IPv4 address is one too.
_HOST_NAME = re.compile(r"[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*\.?")
#: A last label that a URL parser reads as a number: digits, or ``0x`` and
#: hex digits. A host name that ends in one is read as an IPv4 address.
_NUMBER_LABEL = re.compile(r"[0-9]+|0[xX][0-9A-Fa-f]*")
#: An IPv4 address the one way every reader writes it: four decimal numbers
#: from 0 to 255, with no leading zeros.
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_DOTTED_QUAD = re.compile(rf"{_OCTET}(?:\.{_OCTET}){{3}}")
#: What may stand between the brackets of an IPv6 address.
_IPV6_TEXT = re.compile(r"[0-9a-f:.]{2,45}")
#: Kinds of character that never stand in an international host name:
#: controls, format characters, surrogates, private use, unassigned code
#: points and spaces.
_NOT_IN_A_NAME = frozenset(("Cc", "Cf", "Cs", "Co", "Cn", "Zs", "Zl", "Zp"))
_PORT = re.compile(r"[0-9]{1,5}")
_DEFAULT_PORTS = {"http": 80, "https": 443}


def plain_host(text: Any) -> bool:
    """Whether ``text`` is a host and an optional port, and nothing more.

    The host is a host name, an IPv4 address, or an IPv6 address in square
    brackets. The port, when there is one, is a ``:`` and 1 to 5 digits, a
    number from 1 to 65535. So ``api.example.com``, ``127.0.0.1:8080`` and ``[::1]:8080``
    pass, and a value that holds a ``/``, ``?``, ``#``, ``@``, ``\\``, ``%``,
    a space, or a port that is not a number does not. An empty value does
    not either.

    The host must already be written the one way a URL parser writes it,
    because a router that picks an app by its Host header compares the text
    as sent. So it is in lower case (``API.example.com`` is refused), and an
    IPv6 address is in its short form (``[::1]``, not ``[0:0::1]``). A name
    whose last label is a number (``1``, ``0x7f``) is read by URL parsers as
    an IPv4 address, so it must be one written as four decimal numbers from
    0 to 255, such as ``127.0.0.1``. ``127.1``, ``0x7f.0.0.1``,
    ``0177.0.0.1`` and ``2130706433`` are not. A label that starts with
    ``xn--`` must be the encoded form of an international label
    (:func:`_encoded_label`), as ``xn--caf-dma`` is for ``café``.
    """
    if not isinstance(text, str) or not text or len(text) > 260:
        return False
    if text.startswith("["):
        literal, closed, rest = text[1:].partition("]")
        if not closed or not _IPV6_TEXT.fullmatch(literal):
            return False
        try:
            if _ipv6_text(literal) != literal:
                return False
        except ValueError:
            return False
    else:
        name, colon, port = text.partition(":")
        rest = colon + port
        if len(name) > 254 or not _HOST_NAME.fullmatch(name):
            return False
        last = name[:-1].rpartition(".")[2] if name.endswith(".") else name.rpartition(".")[2]
        if _NUMBER_LABEL.fullmatch(last) and not _DOTTED_QUAD.fullmatch(name):
            return False
        labels = name[:-1].split(".") if name.endswith(".") else name.split(".")
        if any(label.startswith("xn--") and not _encoded_label(label) for label in labels):
            return False
    if not rest:
        return True
    port = rest[1:]
    return rest[0] == ":" and _PORT.fullmatch(port) is not None and 1 <= int(port) <= 65535


def _encoded_label(label: str) -> bool:
    """Whether an ``xn--`` label is the encoded form of an international
    label, as a URL parser keeps it unchanged.

    What follows ``xn--`` must decode as Punycode (RFC 3492) and encode back
    to the same text. The label it gives must hold a character outside
    ASCII, no control, format, private, unassigned or space character, not
    start with a combining mark, and be in lower case and NFKC form already.
    So ``xn--caf-dma`` (``café``) passes, and ``xn--a``, ``xn--abc-`` (plain
    ``abc``) and ``xn--dca`` (``É``) do not. The TypeScript guard also asks
    its URL parser, which applies the full rules for international names, so
    it refuses a few rare labels that pass here, such as some that mix
    right-to-left and left-to-right text.
    """
    encoded = label[4:]
    try:
        text = encoded.encode("ascii").decode("punycode")
        if text.encode("punycode").decode("ascii") != encoded:
            return False
    except (UnicodeError, ValueError):
        return False
    return (
        not text.isascii()
        and not unicodedata.category(text[0]).startswith("M")
        and not any(unicodedata.category(ch) in _NOT_IN_A_NAME for ch in text)
        and unicodedata.normalize("NFKC", text).lower() == text
    )


def has_dot_piece(text: str, query: bool = False) -> bool:
    """Whether ``text``, a path or with ``query`` a query, as the app reads
    it (decoded once), holds a ``.`` or ``..`` piece as the rules read one.

    The rules decode its escapes once more, as some apps do, and read a
    backslash and the look-alike slashes as ``/`` and the look-alike dots as
    dots; an escape that is not UTF-8 text counts too. In a path, a piece
    lies between ``/``. In a query, it lies between ``/``, ``&``, ``=``,
    ``;``, ``#`` or ``?``. A piece counts with the spaces and control
    characters around its dots dropped. So ``a/../b``, ``a%2f..%2fb``,
    ``%252e%252e/b``, ``..\n`` and, in a query, ``next=/..&a=1`` and
    ``dir=..`` hold one, and ``a..b``, ``.well-known``, ``...`` and the
    query ``range=1..5`` do not.
    """
    from vouch.policy.rules import _has_a_dot_part, _tail_has_a_dot_part

    return _tail_has_a_dot_part("?" + text) if query else _has_a_dot_part(text)


def plain_path(path: Any) -> bool:
    """Whether ``path`` is a path that every reader splits the same way.

    It starts with ``/``, has no ``.`` or ``..`` piece (:func:`has_dot_piece`),
    has no empty piece (``//``), except one at the end for a trailing slash,
    and no piece that starts with ``;``: some servers drop a ``;`` and what
    follows it, which leaves nothing of that piece. A router reads the path as text, while the rules and many file
    and URL readers resolve those pieces, so a path that holds them would be
    read as two different places.
    """
    if not isinstance(path, str) or not path.startswith("/"):
        return False
    pieces = path[1:].split("/")
    if "" in pieces[:-1] or any(piece.startswith(";") for piece in pieces):
        return False
    return not has_dot_piece(path)


def _ipv6_text(literal: str) -> str:
    """An IPv6 address in its short form, as URL parsers write it.

    Eight groups of lower-case hex with no leading zeros, and the first
    longest run of two or more zero groups written as ``::``. So
    ``0:0::1`` is ``::1`` and ``::ffff:127.0.0.1`` is ``::ffff:7f00:1``.
    This is what ``ipaddress`` gives on Python 3.12, written out here
    because newer Pythons write an IPv4-mapped address another way.
    """
    packed = ipaddress.IPv6Address(literal).packed
    groups = [packed[i] << 8 | packed[i + 1] for i in range(0, 16, 2)]
    start, length = -1, 0
    at = 0
    while at < 8:
        end = at
        while end < 8 and groups[end] == 0:
            end += 1
        if end - at > length:
            start, length = at, end - at
        at = max(end, at + 1)
    text = [format(group, "x") for group in groups]
    if length < 2:
        return ":".join(text)
    return ":".join(text[:start]) + "::" + ":".join(text[start + length :])


def host_problem(host: str, scheme: str) -> Optional[str]:
    """Why the guard cannot sign the Host header ``host`` as it was sent, or
    None when it can. ``why`` is one of the fixed ``DETAIL_*`` texts.

    The header must be a plain host (:func:`plain_host`), and its port must
    be written the way a URL parser writes it: without leading zeros, and
    left out when it is the scheme's own default port (80 for http, 443 for
    https). A router that reads the Host header compares the text as sent,
    so the guard signs it as sent too, and refuses what a URL would write
    another way. An upper-case host gets its own detail, so that the client
    knows to send it in lower case.
    """
    if not plain_host(host):
        lower = host.lower()
        return DETAIL_HOST_CASE if lower != host and plain_host(lower) else DETAIL_HOST
    port = host[host.index("]") + 2 :] if host.startswith("[") else host.partition(":")[2]
    if len(port) > 1 and port.startswith("0"):
        return DETAIL_PORT_ZEROS
    if port and int(port) == _DEFAULT_PORTS[scheme]:
        return DETAIL_DEFAULT_PORT
    return None


def _server_host(name: str) -> str:
    """The server's own address, from the ASGI scope, as a URL writes it.
    The server reports it, not the client, so it is put in its one form
    here: lower case, and an IPv6 address short and in brackets."""
    if ":" in name:
        return f"[{_ipv6_text(name)}]"
    return name.lower()


def _decoded_once(text: Union[str, bytes]) -> Optional[str]:
    """``text`` with its escapes decoded once, as UTF-8, or None when it is
    not UTF-8 text then."""
    try:
        return unquote_to_bytes(text).decode("utf-8")
    except UnicodeDecodeError:
        return None


def request_url(scope: Mapping[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """The URL an ASGI request names, as the app's router reads it.

    Returns ``(url, None)``, or ``(None, why)`` when the request names no
    URL the guard can read. ``why`` is one of the fixed ``DETAIL_*`` texts.

    The path is ``scope["raw_path"]``, the path as the client sent it, and
    the query is ``scope["query_string"]``, both in the one form both HTTP
    guards sign (:func:`url_text`), the form a signer computes with
    :func:`http_resource`. ``scope["path"]``, the path the router matches,
    must be what that path decodes to, or the end of it when something before
    the guard took a prefix off. The whole path the client asked for is signed
    either way, so a credential for ``/public/x`` is none for ``/admin/x``. A
    path that something wrote again in any other way names no URL. When the
    server gives no ``raw_path``, the guard signs ``scope["path"]`` in that
    form, with a ``%`` in it written ``%25``.

    The host is the one ``Host`` header, as it was sent. It must be a plain
    host and port (:func:`plain_host`), already in the one form a URL parser
    writes: lower case, an IPv6 address in its short form (``[::1]``), and a
    port without leading zeros that is not the scheme's own default port
    (:func:`host_problem`). With no Host header it is the server's own
    address, as Starlette reads it, without the scheme's default port.

    These name no URL: two Host headers, a Host header that holds anything
    more, a scheme other than ``http`` or ``https``, a path or query whose
    escapes are not UTF-8 text or that holds a ``%`` with no two hex digits
    after it, a path that is not a plain path (:func:`plain_path`: it must
    start with ``/`` and hold no ``.``, ``..`` or empty piece, and none that
    starts with ``;``), and a query with a ``.`` or ``..`` piece next to a
    ``/`` (:func:`has_dot_piece`). The rules resolve such pieces, while the
    router reads the path as text, so they would read the request as
    another one.
    """
    scheme = scope.get("scheme", "http")
    if scheme not in _DEFAULT_PORTS:
        return None, DETAIL_SCHEME
    named = [value for key, value in scope.get("headers") or () if bytes(key).lower() == b"host"]
    if len(named) > 1:
        return None, DETAIL_HOST
    if named:
        host = bytes(named[0]).decode("latin-1")
    else:
        server = scope.get("server")
        if not server or server[1] is None:
            return None, DETAIL_HOST
        try:
            name, port = _server_host(str(server[0])), server[1]
        except ValueError:
            return None, DETAIL_HOST
        host = name if port == _DEFAULT_PORTS[scheme] else f"{name}:{port}"
    problem = host_problem(host, scheme)
    if problem is not None:
        return None, problem
    path = scope.get("path")
    if not plain_path(path):
        return None, DETAIL_TARGET
    raw_path = scope.get("raw_path")
    sent = None
    if isinstance(raw_path, (bytes, bytearray)):
        asked = _decoded_once(bytes(raw_path))
        if asked is None or BROKEN_ESCAPE.search(raw_path):
            return None, DETAIL_TARGET
        if path != str(scope.get("root_path") or "") + asked:
            # Else the server put its own prefix in front, and the path has it.
            # Some servers leave a slash in an escape as it is.
            kept = _decoded_once(re.sub(rb"%(?=2[Ff])", b"%25", bytes(raw_path))) or ""
            if not (asked.endswith(path) or kept.endswith(path)) or not plain_path(asked):
                return None, DETAIL_TARGET
            path = asked
        if asked == path:
            sent = url_text(raw_path)
    if sent is None or _decoded_once(sent) != path:
        sent = url_text(path.replace("%", "%25"))
    raw_query = bytes(scope.get("query_string") or b"")
    query = _decoded_once(raw_query)
    if query is None or has_dot_piece(query, query=True):
        return None, DETAIL_TARGET
    url = f"{scheme}://{host}{sent}"
    return (url + "?" + url_text(raw_query, query=True) if raw_query else url), None


def names_another_method(scope: Mapping[str, Any]) -> bool:
    """Whether a header, such as ``X-HTTP-Method-Override``, names another
    method than the request's own. Some servers run that one, while the
    credential is for the request's own. It may say its own more than once."""
    own = str(scope.get("method", "")).upper()
    return any(
        bytes(key).lower().decode("latin-1") in _METHOD_HEADERS
        and any(
            said.strip(" \t").upper() != own for said in bytes(value).decode("latin-1").split(",")
        )
        for key, value in scope.get("headers") or ()
    )


def json_ready(value: Any) -> Any:
    """``value`` in the JSON form a client would have sent for it.

    Plain JSON values pass through unchanged. Anything else goes through
    pydantic's own JSON conversion when pydantic is installed; a value with
    no JSON form is returned as it is, for JCS to refuse.
    """
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, dict):
        if all(isinstance(key, str) for key in value):
            return {key: json_ready(item) for key, item in value.items()}
    elif isinstance(value, (list, tuple)):
        return [json_ready(item) for item in value]
    elif isinstance(value, (set, frozenset)):
        items = [json_ready(item) for item in value]
        try:
            return sorted(items, key=jcs.canonicalize_str)
        except Exception:  # noqa: BLE001 - left for JCS to refuse
            return value
    dump = getattr(value, "model_dump", None)
    if callable(dump) and not inspect.isclass(value):
        try:
            return json_ready(dump(mode="json", by_alias=True))
        except Exception:  # noqa: BLE001 - left for JCS to refuse
            return value
    try:
        from pydantic_core import to_jsonable_python
    except ImportError:  # pragma: no cover - pydantic absent
        return value
    try:
        converted = to_jsonable_python(value, by_alias=True)
    except Exception:  # noqa: BLE001 - left for JCS to refuse
        return value
    if converted is value:
        return value
    return json_ready(converted)


def args_digest(args: Dict[str, Any]) -> str:
    """What a decision line shows for a call's arguments: a digest, never
    the values."""
    payload = {k: v for k, v in args.items() if k != CREDENTIAL_ARG}
    try:
        canonical = jcs.canonicalize_str(json_ready(payload))
    except Exception:  # noqa: BLE001 - an argument JCS cannot express
        return "args=-"
    return "args=sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def what_it_takes(schema: Any) -> Dict[str, Any]:
    """``takes`` and ``takes_any`` of a :class:`~vouch.guard.Call`, from a
    tool's published JSON Schema. A schema that names no arguments takes none.
    One that says it takes others too, or that is not known, takes any."""
    if not isinstance(schema, Mapping):
        return {"takes": [], "takes_any": True}
    listed = schema.get("properties")
    more = ("additionalProperties", "patternProperties", "$ref", "allOf", "anyOf", "oneOf")
    return {
        "takes": list(listed) if isinstance(listed, Mapping) else [],
        # {} as additionalProperties takes anything, as true does.
        "takes_any": any(schema.get(key) not in (None, False) for key in more),
    }
