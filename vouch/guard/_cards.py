"""
A2A Agent Card helpers shared by the signing side (:mod:`vouch.integrations.a2a`)
and the checking side (:mod:`vouch.guard.a2a`): the card field, the card digest,
the addresses a card gives, and whether they belong to the agent that signs it.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Sequence, Tuple
from urllib.parse import unquote, urlsplit

# The additive field carrying the Vouch Credential on an Agent Card.
VOUCH_CARD_FIELD = "vouchCredential"


def card_digest(card: Dict[str, Any]) -> str:
    """``sha256:<hex>`` of the card's JCS form, without its vouchCredential.

    Raises:
      ValueError / TypeError: the card is not plain JSON.
    """
    import hashlib

    from vouch.crypto import jcs

    body = {k: v for k, v in card.items() if k != VOUCH_CARD_FIELD}
    return "sha256:" + hashlib.sha256(jcs.canonicalize(body)).hexdigest()


#: Where an a2a-sdk 1.x card (A2A 1.0) lists its endpoints, the first one
#: preferred: the card has no top-level ``url``.
_INTERFACE_FIELDS = ("supportedInterfaces", "supported_interfaces")


def card_url(card: Dict[str, Any]) -> Optional[str]:
    """The url an Agent Card speaks for: its ``url`` (A2A 0.x), else the url
    of the first entry of ``supportedInterfaces`` (A2A 1.0, as a2a-sdk 1.x
    writes it). None when the card names no url."""
    url = card.get("url")
    if isinstance(url, str) and url:
        return url
    for field in _INTERFACE_FIELDS:
        interfaces = card.get(field)
        if isinstance(interfaces, list) and interfaces:
            first = interfaces[0]
            if isinstance(first, dict):
                url = first.get("url")
                if isinstance(url, str) and url:
                    return url
            return None
    return None


def card_identity(card: Dict[str, Any]) -> str:
    """What a card's credential binds to (its ``intent.target``): the card's
    url (:func:`card_url`), else its name."""
    name = card.get("name")
    return card_url(card) or (name if isinstance(name, str) and name else "a2a:agent")


# ---------------------------------------------------------------------------
# The addresses a card gives
# ---------------------------------------------------------------------------


class CardAddress(NamedTuple):
    """One address in a card."""

    #: Where the card says it, as the steps down from the card: a pair of the
    #: steps before and the last one, a member's name or a list's index. The
    #: addresses under one member share its steps, so a long name is kept once.
    path: Any
    #: What it says there: text, in a card that follows A2A.
    value: Any
    #: Whether A2A has callers read it: the card's ``url`` and its interfaces.
    called: bool
    #: ``"address"``, or what else stands where callers read: ``"list"`` for a
    #: member that must be a list of interfaces and is not one, ``"tenant"``
    #: for an interface's tenant that is not one plain name.
    kind: str = "address"

    @property
    def place(self) -> str:
        """Where the card says it, such as ``supportedInterfaces[0].url``."""
        steps = []
        path = self.path
        while path is not None:
            path, step = path
            steps.append(step)
        text = ""
        for step in reversed(steps):
            text += f"[{step}]" if isinstance(step, int) else f".{step}" if text else step
        return text


#: The members of a card that list where the agent is called, next to ``url``
#: (names as :func:`_folded` writes them): A2A 1.0, then 0.x.
_INTERFACE_LISTS = ("supportedinterfaces", "additionalinterfaces")

# The members A2A defines whose addresses are not where the agent is called,
# so they may be anybody's: who runs the agent, its documents, where a caller
# logs in, which extensions it uses, and text for people. A member is set aside
# only under the name A2A gives it (camelCase, or snake_case as some SDKs write
# it), in the place A2A defines it, and only when it holds what A2A puts there:
# one text (_TEXT), a list of texts (_TEXTS), or anything (_ANY) for the few
# members A2A leaves free. Anything else in it is read as a member of the
# card's own.
_TEXT, _TEXTS, _ANY = "text", "texts", "any"


class _Objects(NamedTuple):
    """A list of objects, each one with these members."""

    shapes: Dict[str, Any]


def _spellings(shapes: Dict[str, Any]) -> Dict[str, Any]:
    """The shapes under each name as A2A writes it, and in snake_case too."""
    both = dict(shapes)
    for name, shape in shapes.items():
        both.setdefault(re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", name).lower(), shape)
    return both


#: A skill: text and lists of text for people, and who may use it.
_SKILL = _spellings(
    {
        "description": _TEXT,
        "examples": _TEXTS,
        "id": _TEXT,
        "inputModes": _TEXTS,
        "name": _TEXT,
        "outputModes": _TEXTS,
        "security": _ANY,
        "securityRequirements": _ANY,
        "tags": _TEXTS,
    }
)
#: An extension the agent uses: its URI names it, and it is anybody's.
_EXTENSION = {"description": _TEXT, "params": _ANY, "uri": _TEXT}
#: How an interface is spoken to. A binding may be named by a URI.
_INTERFACE = _spellings({"protocolBinding": _TEXT, "protocolVersion": _TEXT, "transport": _TEXT})
#: The card itself, next to its url and its interfaces.
_CARD = _spellings(
    {
        "$schema": _TEXT,
        "@context": _ANY,
        "authentication": _ANY,
        "capabilities": {"extensions": _Objects(_EXTENSION)},
        "defaultInputModes": _TEXTS,
        "defaultOutputModes": _TEXTS,
        "description": _TEXT,
        "documentationUrl": _TEXT,
        "iconUrl": _TEXT,
        "name": _TEXT,
        "preferredTransport": _TEXT,
        "protocolVersion": _TEXT,
        # Who runs the agent: its name and its website.
        "provider": {"organization": _TEXT, "url": _TEXT},
        "security": _ANY,
        "securityRequirements": _ANY,
        "securitySchemes": _ANY,
        "signatures": _ANY,
        "skills": _Objects(_SKILL),
        "version": _TEXT,
    }
)
# The credential itself, under the one name the card digest leaves out.
_CARD[VOUCH_CARD_FIELD] = _ANY

#: Text that starts as an address does, whatever its member is called: a web,
#: WebSocket or gRPC scheme, a gRPC name, any scheme with "//", or "//" alone.
_STARTS_AS_ADDRESS = re.compile(
    r"(?:https?|wss?|grpcs?|dns|ipv4|ipv6):\S|[a-z][a-z0-9+.-]*:[/\\]{2}|[/\\]{2}", re.IGNORECASE
)
#: A host and a port, as gRPC takes them, whatever the member is called: maybe
#: a scheme or a user name in front, maybe a path behind. The host is a name
#: that ends in a word (``agents.acme.com``), ``localhost``, an IPv6 address in
#: brackets, or an IPv4 address in any form a reader takes: ``192.0.2.7``, one
#: whole number (``16843009``) or hex (``0x01010101``).
_HOST_AND_PORT = re.compile(
    r"(?:[a-z][a-z0-9+.-]*:)?(?:[^\s/\\?#@]*@)?"
    r"(?P<host>\[[^\s\]]+\]|localhost|(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}"
    r"|(?:[^\s/\\?#@:\[\].\u3002]+[.\u3002])+(?:[^\W\d_]{2,}|xn--[a-z0-9-]+)[.\u3002]?)"
    r":[0-9]{1,5}(?:[/\\?#]\S*)?",
    re.IGNORECASE,
)
#: An IPv4 host written as numbers.
_NUMBERS = re.compile(r"(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}", re.IGNORECASE)
#: A member's name that ends in the word url, uri or endpoint (``url``,
#: ``healthUrl``, ``callback_uri``, ``ENDPOINTS``): any text there is an address.
_NAMES_AN_ADDRESS = re.compile(
    r"(?:^|[^A-Za-z]|(?<=[a-z0-9])(?=[A-Z])|(?=[A-Z][a-z]))(?i:ur[il]|endpoint)[sS]?$"
)
#: An interface's tenant that every client writes into the path as one piece.
_TENANT = re.compile(r"[A-Za-z0-9._~!$&'()*+,=-]+")


def _folded(name: str) -> str:
    """A member's name as the loosest reader takes it: some do not look at
    case, and A2A readers take ``supported_interfaces`` too."""
    return name.casefold().replace("_", "").replace("-", "")


def card_addresses(card: Dict[str, Any]) -> List[CardAddress]:
    """Every address in the card where the agent may be called.

    Those are its ``url``, the ``url`` of each entry of ``supportedInterfaces``
    and ``additionalInterfaces`` (in either spelling), and the addresses in
    members A2A does not define: text that starts as an address does (a scheme
    such as ``https://``, or ``//``), a host and a port, and any text in a
    member whose name ends in url, uri or endpoint. An interface that names no
    url counts with the value None, and an interface's ``tenant`` counts when
    it is not one plain name. The addresses of others are left out: the
    provider's website, the documents, the icon, the login service and the
    extensions, when they stand where A2A puts them and hold what A2A puts
    there.
    """
    found: List[CardAddress] = []
    for name, value in card.items():
        member = _folded(name) if isinstance(name, str) else ""
        place = (None, str(name))
        if member == "url":
            if value is not None and value != "":
                found.append(CardAddress(place, value, True))
        elif member in _INTERFACE_LISTS:
            if isinstance(value, (list, tuple)):
                for index, entry in enumerate(value):
                    _add_interface(found, (place, index), entry)
            elif value is not None:
                found.append(CardAddress(place, value, True, "list"))
        else:
            _add_member(found, None, name, value, _CARD)
    return found


def _add_interface(found: List[CardAddress], place: Any, entry: Any) -> None:
    named = False
    for name, value in entry.items() if isinstance(entry, dict) else ():
        member = _folded(name) if isinstance(name, str) else ""
        if member == "url":
            named = True
            found.append(CardAddress((place, str(name)), value, True))
        elif member == "tenant":
            # A client writes it into the path of the address it calls.
            if not _is_plain_tenant(value):
                found.append(CardAddress((place, str(name)), value, True, "tenant"))
        else:
            _add_member(found, place, name, value, _INTERFACE)
    if not named:
        found.append(CardAddress((place, "url"), None, True))


def _is_plain_tenant(value: Any) -> bool:
    """Whether a tenant adds one piece to the path, and no more: a name with
    no slash, backslash, ``%``, ``;``, ``:``, ``@``, ``?``, ``#`` or blank, and
    not ``..``. With no ``:``, no reader takes its start for a scheme.
    None and the empty text say there is no tenant."""
    if value is None or value == "":
        return True
    return isinstance(value, str) and bool(_TENANT.fullmatch(value)) and value.strip(".") != ""


def _add_member(
    found: List[CardAddress], within: Any, name: Any, value: Any, shapes: Dict[str, Any]
) -> None:
    """The addresses in the member ``name`` of an object A2A defines, whose
    members A2A gives the ``shapes``. A member A2A names there is set aside
    when it holds what A2A puts there. Anything else is read at any depth."""
    shape = shapes.get(name) if isinstance(name, str) else None
    place = (within, str(name))
    if isinstance(shape, dict):
        if isinstance(value, dict):
            for inner_name, inner in value.items():
                _add_member(found, place, inner_name, inner, shape)
            return
    elif isinstance(shape, _Objects):
        if isinstance(value, (list, tuple)):
            for index, entry in enumerate(value):
                if isinstance(entry, dict):
                    for inner_name, inner in entry.items():
                        _add_member(found, (place, index), inner_name, inner, shape.shapes)
                else:
                    _add_others(found, (place, index), name, entry)
            return
    elif _holds(shape, value):
        return
    _add_others(found, place, name, value)


def _holds(shape: Any, value: Any) -> bool:
    """Whether ``value`` is what A2A puts in a member of this shape."""
    if shape == _ANY:
        return True
    if shape == _TEXT:
        return isinstance(value, str)
    if shape == _TEXTS:
        return isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value)
    return False


def _add_others(found: List[CardAddress], place: Any, name: Any, value: Any) -> None:
    """The addresses under a member A2A does not define, at any depth."""
    if isinstance(value, dict):
        for inner_name, inner in value.items():
            _add_others(found, (place, str(inner_name)), inner_name, inner)
    elif isinstance(value, (list, tuple)):
        for index, inner in enumerate(value):
            _add_others(found, (place, index), name, inner)
    elif isinstance(value, str) and _is_address(name, value):
        found.append(CardAddress(place, value, False))


def _is_address(name: Any, value: str) -> bool:
    """Whether text in a member A2A does not define is an address: it starts
    as one, whatever follows (a reader escapes a blank and calls the host
    anyway), its first word is a named host and a port, it is a host and a
    port with nothing after it, or it has no blank and its member's name says
    it is one. Unseen marks, such as a soft hyphen, are dropped first, as
    readers of host names drop them."""
    text = _trimmed(_unmarked(unicodedata.normalize("NFKC", value)))
    if not text:
        return False
    if _STARTS_AS_ADDRESS.match(text):
        return True
    alone = re.search(r"\s", text) is None
    found = _HOST_AND_PORT.fullmatch(text.split()[0])
    if found is not None:
        host = found.group("host")
        if not _NUMBERS.fullmatch(host):
            return True
        # Numbers in prose (``1.5:1 is the ratio``) or a time (``12:30``)
        # are no address: a reader takes them only alone, and as an address
        # outside 0.0.0.0/8, which calls no other computer.
        if alone and _ipv4_number(host) is not None:
            return True
    if not alone:
        return False
    return isinstance(name, str) and _NAMES_AN_ADDRESS.search(name) is not None


def _unmarked(text: str) -> str:
    return "".join(char for char in text if unicodedata.category(char) != "Cf")


def _ipv4_number(host: str) -> Optional[int]:
    """The IPv4 address that numbers such as ``1.5``, ``16843009`` or
    ``0x7f.1`` stand for, as ``inet_aton`` reads them, or None when they stand
    for none or for one in 0.0.0.0/8."""
    parts = host.split(".")
    numbers = []
    for part in parts:
        if part[:2].lower() == "0x":
            digits, base = part[2:] or "0", 16
        elif len(part) > 1 and part.startswith("0"):
            digits, base = part[1:], 8
        else:
            digits, base = part, 10
        if len(digits) > 12:
            return None
        try:
            numbers.append(int(digits, base))
        except ValueError:
            return None
    last_room = 256 ** (5 - len(parts))
    if any(n > 255 for n in numbers[:-1]) or numbers[-1] >= last_room:
        return None
    value = numbers[-1]
    for index, number in enumerate(numbers[:-1]):
        value += number << (24 - 8 * index)
    return value if value >= 1 << 24 else None


def _trimmed(value: str) -> str:
    """The text without what the loosest URL reader drops: tabs and line
    breaks anywhere, and blanks, control characters and unseen marks at
    either end."""
    text = re.sub(r"[\t\r\n]", "", value)
    start, end = 0, len(text)
    while start < end and _is_blank(text[start]):
        start += 1
    while end > start and _is_blank(text[end - 1]):
        end -= 1
    return text[start:end]


def _is_blank(char: str) -> bool:
    return char.isspace() or unicodedata.category(char) in ("Cc", "Cf", "Zs", "Zl", "Zp")


#: An address every URL reader takes apart the same way: a scheme, a host, a
#: port, and then a path and a query of visible ASCII characters, without the
#: backslash and the "#". The reader of status list addresses
#: (``vouch.net.hosts.check_plain_https``) is a check of its own. This one
#: asks more of the host, because a card's address is read by other people's
#: code.
_PLAIN = re.compile(
    r"(?:([Hh][Tt][Tt][Pp][Ss]?)://)?"
    r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]+)"
    r"(?::([1-9][0-9]{0,4}))?"
    r"(/[!\"$-\[\]-~]*)?"
)


def is_plain_address(value: Any) -> bool:
    """Whether every reader takes ``value`` for the same https address.

    It is ``https://``, a host, maybe a port, and maybe a path with a query:
    with no user name, ``#``, backslash, space or control character, and a host
    that is written in ASCII and is a name, an IPv4 address in its usual form
    or an IPv6 address. On this computer (``localhost``, ``127.0.0.1``, ``[::1]``)
    ``http://`` will do, and so will a host and port alone, as gRPC takes them.
    """
    parts = _PLAIN.fullmatch(value) if isinstance(value, str) else None
    if parts is None:
        return False
    scheme, host, port, rest = parts.groups()
    if (port and int(port) > 65535) or not _is_plain_host(host):
        return False
    if scheme is None:
        return _is_loopback(host) and port is not None and rest is None
    return scheme.lower() == "https" or _is_loopback(host)


def _is_plain_host(host: str) -> bool:
    if host.startswith("["):
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            return False
        return True
    labels = host.split(".")
    if len(host) > 253 or not all(0 < len(label) < 64 for label in labels):
        return False
    if re.fullmatch(r"[0-9]+|0[xX][0-9A-Fa-f]*", labels[-1]) is None:
        return True
    try:  # numbers: some readers take 127.1 or 0x7f.1 for 127.0.0.1
        return str(ipaddress.IPv4Address(host)) == host
    except ValueError:
        return False


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return str(address) == "::1" or (address.version == 4 and address.is_loopback)


def is_https_address(value: Any) -> bool:
    """Whether ``value`` is a plain address (:func:`is_plain_address`) that
    starts with ``https://``: the only kind a did:web speaks for."""
    return is_plain_address(value) and value[:8].lower() == "https://"


def unreadable_address(addresses: Iterable[CardAddress]) -> Optional[CardAddress]:
    """The first thing callers read that is not a plain address, or None: an
    address that is not plain, a tenant that is not one plain name, or a
    member that should list the interfaces and does not."""
    for address in addresses:
        if address.called and (address.kind != "address" or not is_plain_address(address.value)):
            return address
    return None


def foreign_address(
    addresses: Iterable[CardAddress], signer: Any, grants: Optional[Sequence[Any]] = None
) -> Optional[CardAddress]:
    """The first address that does not belong to ``signer``, or None.

    An address belongs to a did:web that speaks for it
    (:func:`_issuer_owns_url`). ``grants`` holds the intent of each grant the
    card is signed under, when they come from somebody the reader trusts: then
    an address they all cover belongs to the signer too.
    """
    for address in addresses:
        if _issuer_owns_url(signer, address.value):
            continue
        if grants and all(_grant_covers(intent, address.value) for intent in grants):
            continue
        return address
    return None


def _grant_covers(intent: Any, url: Any) -> bool:
    """Whether a grant's target takes in ``url``, by the rule for a card's
    ``url``: the one address it names, or one of a list. A grant that names no
    target covers what the grant before it does."""
    if not isinstance(intent, dict) or not isinstance(url, str):
        return False
    if "target" not in intent:
        return True
    target = intent["target"]
    return url in target if isinstance(target, (list, tuple)) else url == target


# ---------------------------------------------------------------------------
# What a did:web speaks for
# ---------------------------------------------------------------------------


def _did_web_parts(did: Any) -> Optional[Tuple[str, List[str]]]:
    """The encoded host and the decoded path segments of a did:web.

    ``did:web:agents.acme.com:users:alice`` gives ``("agents.acme.com",
    ["users", "alice"])``. The host is returned as written (with a port as
    ``%3A`` followed by the port), so the caller can compare it exactly.
    """
    if not isinstance(did, str) or not did.startswith("did:web:"):
        return None
    host, *path = did[len("did:web:") :].split(":")
    if not host:
        return None
    segments = [unquote(segment) for segment in path]
    if not all(map(_is_plain_name, segments)):
        return None
    return host, segments


def _is_plain_name(segment: str) -> bool:
    """Whether this decoded piece of a path is a plain name: ASCII letters,
    digits, ``.``, ``_``, ``~`` and ``-``, and not dots alone. Every server
    takes such a piece as it is written, so a path made of them stays under
    the pieces before it."""
    return re.fullmatch(r"[A-Za-z0-9._~-]+", segment) is not None and segment.strip(".") != ""


def _url_did_parts(url: Any) -> Optional[Tuple[str, List[str]]]:
    """The did:web host (as did:web encodes it) and path segments of an https url.

    ``https://agents.acme.com:8443/users/alice`` gives
    ``("agents.acme.com%3A8443", ["users", "alice"])``. The default port 443
    is left out, as did:web leaves it out.
    """
    if not is_plain_address(url):
        return None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname:
        return None
    host = parts.hostname.lower()
    if port and port != 443:
        host = f"{host}%3A{port}"
    segments = [unquote(segment) for segment in parts.path.split("/")[1:]]
    if segments and segments[-1] == "":
        segments.pop()  # a trailing slash
    return host, segments


def _issuer_owns_url(issuer: Any, url: Any) -> bool:
    """True when the did:web ``issuer`` speaks for the https ``url``.

    The issuer must be ``did:web:<host of the url>`` exactly, or a did:web on
    that host whose path the url's path sits under
    (``did:web:agents.acme.com:billing`` for
    ``https://agents.acme.com/billing/v1``). A did:web with no path speaks
    for the whole host, whatever the path. Under a did:web with a path, every
    piece of the url's path is a plain name (:func:`_is_plain_name`).
    """
    did = _did_web_parts(issuer)
    where = _url_did_parts(url)
    if did is None or where is None or did[0] != where[0]:
        return False
    did_path, url_path = did[1], where[1]
    if not did_path:
        return True
    return url_path[: len(did_path)] == did_path and all(map(_is_plain_name, url_path))
