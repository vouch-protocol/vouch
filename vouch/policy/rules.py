"""Policy rules: action / target / resource, with globs on resource.

The rules match the same three fields a Vouch Credential binds in
``credentialSubject.intent``, so the policy asks the same question the
evidence answers.

Default deny. A malformed document, an unknown key, an unusable resource, or
simply no matching rule all refuse.

Glob semantics on ``resource`` are segment-based:

- a **segment** is the text between ``/`` separators, so ``reports/2026/q3.txt``
  has three;
- ``*`` matches exactly one segment and never crosses a ``/``;
- ``**`` matches zero or more segments and does cross ``/``;
- everything else is literal, including ``.``;
- matching is case-sensitive;
- a resource or rule longer than 16384 characters is unusable.

A web address has one form: an optional method word and one space, then a
scheme of two or more characters, ``://`` and a host, then an optional path,
query and fragment (``GET https://api.example/items?page=2``, as an HTTP
guard writes a request). A method word is a letter, then letters, digits,
``_`` and ``-``, such as ``GET`` or ``M-SEARCH``; a rule may write ``*`` or
``**`` there for any method. Its host is a name of ASCII letters and digits,
``.``, ``-``, ``_``, ``~`` and the letters and marks of other scripts that
Unicode 15.0 has (see ``scripts/gen_host_letters.py``), or an IPv6 address in
brackets, then an optional ``:`` and port number. A rule may also write ``*``
in the host and port. For the schemes a URL client fetches (http, https, ws,
wss, ftp and file) that is all, and only ``file:`` may leave the host empty.
Any other scheme may leave the host empty, as in ``sqlite:///data/app.db``,
or put one plain user name before it, as in ``ssh://git@github.com/org``.
Its path holds no ``//``, and it does not end with a space. It is read as
one:

- the host is a segment of its own, also when it is empty. A ``*`` there
  never stands for an empty host and never reaches across a user name, which
  is compared exactly. A rule's ``**`` in the host spot is a ``*`` for the
  host, then a ``**``, so a host is never read as a path segment;
- a ``/`` at the end of its path counts: ``/api`` and ``/api/`` are two
  addresses. ``/api/**`` covers both, and a ``*`` alone never matches the
  empty part after a last ``/``. ``https://h`` and ``https://h/`` are one;
- its path and its query or fragment, everything from the first ``?`` or
  ``#``, are matched apart, so nothing in the path reaches into the query. A
  rule with a query or fragment matches it piece by piece: there ``*`` covers
  one value and stops at ``/``, ``\\``, ``&``, ``;``, ``#`` and their encoded
  forms, an empty piece matches only an empty piece, and a ``**`` that ends it
  stands for the rest. A key the rule's query names, with no ``*`` in it,
  must come in the call's query as many times as in the rule's, so
  ``?user=alice&**`` does not cover ``?user=alice&user=bob``. A rule without
  one allows any query and fragment when its last part is ``*`` or ``**``,
  and none otherwise; ``?**`` at its end allows any query;
- in its path a ``*`` stops at ``;`` and ``%3b``, as in a query, so
  ``docs/*.pdf`` does not cover ``docs/a.txt;.pdf``. A host name written in
  labels never covers an IPv6 address in brackets; one in brackets covers
  only itself, and a host of ``*`` alone covers any one host;
- it is read in one form, a rule and a call alike: the method word in upper
  case, the scheme in lower case and the port without leading zeros, and for
  http, https, ws, wss, ftp and
  file also the host's ASCII letters in lower case, no port when it is the
  scheme's own (80, 443 or 21), and the path, query and fragment as the web
  guards write them (see :func:`url_text`). So ``https://API.example:443/my
  file`` and ``https://api.example/my%20file`` are one address. A port of 0 or
  above 65535, and a host for those schemes with an upper-case letter outside
  ASCII, make it unusable. So does a host for those schemes that ends in a
  number, as a URL reader then reads it as an IPv4 address, unless it is
  four numbers from 0 to 255 with no leading zeros (a rule may write ``*``
  for whole numbers): ``127.1`` and ``0x7f.0.0.1`` are unusable, as both
  are read as ``127.0.0.1``;
- a ``.`` or ``..`` part in its host name, user name or path, or as any
  piece of its query or fragment, also when written ``%2e``, ``%2f`` or
  ``%5c``, makes it unusable, and so does a control character written as an
  escape, or ``%252e``, ``%252f`` or ``%255c``. So does a backslash anywhere, or ``%2f``, ``%5c``, ``%3f`` or
  ``%23`` in its path. Senders and servers clean a path before a request is
  made, so a real request has none of these.

Text that starts like a web address but is not in that form, such as
``https:/host``, ``https:///x``, ``https:\\\\host``, or a scheme after two
spaces or a ``/``, is unusable. A single letter before ``:/`` is a drive, as
in ``C:/reports`` or ``C://reports``, and stays a name. So is text with any
other word before the space, such as ``G.T https://h``: it gets a name's
checks.

Anything else, such as ``slack/#general``, is read as it always was: a ``?``
or ``#`` is an ordinary character there. Such a name is unusable when it has a
``.`` or ``..`` part after its first ``?`` or ``#`` (plain or written ``%3f``
or ``%23``), when it hides one anywhere behind percent-encoding or a
backslash, or when it holds a ``scheme:/`` anywhere and a ``.`` or ``..`` part
anywhere. It is unusable too when a ``scheme:/`` in it is followed by a host
that holds a ``?``, ``#`` or ``@``, a backslash, one of those or a ``/``
written ``%3f``, ``%23``, ``%40``, ``%5c`` or ``%2f``, or a look-alike slash
or ``@``, before the next ``/``, as in ``proxy/https://a?b/x``. A rule written
that way does not load, as no name could match it. A scheme there is two or
more ASCII letters, digits, ``+``, ``.`` and ``-``, starting with a letter.

Everywhere, a part counts as ``.`` or ``..`` when it is one up to its first
``;``, ``?`` or ``#`` (plain or written ``%3b``) once what some tools drop at
both of its ends is gone: a tab, a space, ``+``, U+00A0, U+1680, U+2000 to
U+200B, U+2028, U+2029, U+202F, U+205F, U+3000, U+FEFF and the control
characters, as in ``..;``, ``.. ``, `` ..`` or ``..%20``. It counts too when
it is one once its escapes are decoded again, as in ``..%2500``. The
look-alikes U+FF0E, U+2024 and U+FE52 count as ``.``, U+2025 and U+FE30 as
``..``, U+FF1B and U+FF1F as ``;`` and ``?``, and U+FF0F, U+FF3C, U+2215,
U+2044, U+29F8, U+2216, U+FE68, U+00A5 and U+20A9 as ``/``, because some
tools turn them into those characters.

A rule block's ``did`` may be ``"*"``: it then applies to any issuer the
policy's ``trust`` section accepted. A rule's ``action`` or ``target`` may be
``"*"``, meaning any. Each rule may carry a consequence ``tier``.

Two document shapes load here: the ``rules`` section of a policy (a list of
blocks, see :func:`load_policy_rules`) and a stand-alone rules file
(``{"version": 2, "deny_default": true, "rules": [...]}``, see
:func:`load_rules` and :func:`load_rules_file`), which the MCP signer server
still reads.
"""

from __future__ import annotations

import bisect
import json
import logging
import re
import string
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from vouch.policy import _host_letters

logger = logging.getLogger(__name__)

__all__ = [
    "RuleDecision",
    "url_text",
    "Rule",
    "RuleSet",
    "RuleError",
    "ANY",
    "normalize_resource",
    "normalize_pattern",
    "resource_matches",
    "segment_matches",
    "load_rules",
    "load_rules_file",
    "load_policy_rules",
    "ALLOWED",
    "REASON_UNKNOWN_DID",
    "REASON_NO_MATCHING_RULE",
    "REASON_RESOURCE_OUTSIDE_SCOPE",
    "REASON_INVALID_RESOURCE",
    "REASON_MALFORMED_RULES",
    "TIERS",
]

# Stable reason strings: callers branch on them, so they are part of the API.
ALLOWED = "allowed"
REASON_UNKNOWN_DID = "unknown did"
REASON_NO_MATCHING_RULE = "no matching rule"
REASON_RESOURCE_OUTSIDE_SCOPE = "resource outside scope"
REASON_INVALID_RESOURCE = "invalid resource"
REASON_MALFORMED_RULES = "malformed rules"

#: The wildcard a rule block's ``did`` and a rule's ``action`` or ``target``
#: may take.
ANY = "*"

#: The consequence tiers a rule may name.
TIERS = ("routine", "sensitive", "critical")

# A pattern deeper than this is far past anything legible.
_MAX_PATTERN_SEGMENTS = 64

#: The longest resource or rule that is read, in characters (code points).
#: A longer one is unusable, so no input takes long to read.
_MAX_LENGTH = 16384

_RULE_KEYS = {"id", "action", "target", "resource", "tier", "except"}

#: An allow entry's ``except`` list: at most this many patterns, each at most
#: ``_MAX_EXCEPT_LENGTH`` characters (code points).
_MAX_EXCEPTS = 64
_MAX_EXCEPT_LENGTH = 4096


class RuleError(ValueError):
    """Raised when a rules document cannot be loaded. ``reason``, set when a
    resource pattern does not load, says why in a few plain words."""

    def __init__(self, message: str, reason: Optional[str] = None) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class RuleDecision:
    """The rules' answer for one call. ``allow`` is the whole answer."""

    allow: bool
    reason: str
    rule_id: Optional[str] = None
    tier: Optional[str] = None
    #: The id of the entry whose ``except`` refused the call, for the
    #: server's own log only. A refusal never shows it to the caller.
    fence: Optional[str] = None
    #: With ``fence``: True when the call was refused because its resource is
    #: not in a strict form (see :func:`strict_problem`), which that
    #: ``except`` needs, and False when the ``except`` covers it.
    not_plain: bool = False
    #: With ``not_plain``: which forms are allowed (:data:`STRICT_FORM`), for
    #: the server's own log and the owner only.
    plain_problem: Optional[str] = None

    def __bool__(self) -> bool:
        return self.allow


@dataclass(frozen=True)
class Rule:
    """One allow entry. ``action`` and ``target`` match exactly (or ``*``);
    ``resource`` globs. ``excepts`` are the entry's ``except`` patterns,
    normalised: what they cover is refused whatever any rule allows (see
    :meth:`RuleSet.check`)."""

    action: str
    target: str
    resource: str
    id: str = ""
    tier: Optional[str] = None
    excepts: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        # A Rule made by hand gets the same checks as one read from a file:
        # an except that never matched would leave its names open.
        if self.excepts:
            try:
                resource: Optional[str] = normalize_pattern(self.resource)
            except RuleError:
                resource = None
            normalised = []
            for pattern in self.excepts:
                try:
                    normalised.append(normalize_except(pattern, resource))
                except RuleError as exc:
                    raise RuleError(f"except {pattern!r} {exc}") from exc
            object.__setattr__(self, "excepts", tuple(normalised))

    def matches_act(self, action: str, target: str) -> bool:
        return (self.action == ANY or self.action == action) and (
            self.target == ANY or self.target == target
        )


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------


def _has_control_chars(value: str) -> bool:
    return any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in value)


#: The dots that some tools turn into plain ones: fullwidth, one dot leader,
#: small full stop, two dot leader and its vertical form. And the fullwidth
#: ";" and "?", which end a part for some servers once mapped.
_LOOK_ALIKE_DOTS_AS = {
    "\uff0e": ".",
    "\u2024": ".",
    "\ufe52": ".",
    "\u2025": "..",
    "\ufe30": "..",
    "\uff1b": ";",
    "\uff1f": "?",
}

#: The slashes and backslashes that some tools turn into plain ones:
#: fullwidth slash and backslash, division slash, fraction slash, big
#: solidus, set minus, small reverse solidus, yen sign and won sign.
_LOOK_ALIKE_SLASHES = "\uff0f\uff3c\u2215\u2044\u29f8\u2216\ufe68\u00a5\u20a9"

#: What a server may read as a ``/`` or a ``.`` once it has decoded the
#: resource: a backslash and the look-alikes.
_DISGUISED_AS = str.maketrans(
    {"\\": "/", **_LOOK_ALIKE_DOTS_AS, **dict.fromkeys(_LOOK_ALIKE_SLASHES, "/")}
)

#: A run of percent escapes, decoded together as UTF-8.
_ESCAPES = re.compile(r"(?:%[0-9A-Fa-f]{2})+")

#: The characters read as a space: the space, and the Unicode spaces that
#: look like one.
_SPACES = " \u00a0\u1680\u2000-\u200b\u2028\u2029\u202f\u205f\u3000\ufeff"

#: One of those spaces.
_A_SPACE = re.compile(f"[{_SPACES}]")

#: What the dot check drops at both ends of a piece before it decides
#: whether the piece is "." or "..": a tab, a space, "+" (a space in a
#: query), the Unicode spaces, the zero-width space and the byte-order mark,
#: as some tools drop them, and the control characters, which a name may hold
#: written as escapes. Written out the same in every language; never a
#: library's own idea of white space.
_DROPPED_AT_ENDS = frozenset(
    "\t +\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u200b\u2028\u2029\u202f\u205f\u3000\ufeff"
    + "".join(map(chr, range(0x20)))
    + "".join(map(chr, range(0x7F, 0xA0)))
)

#: An escaped "%" before the escape of a ".", "/" or "\\", which a server
#: that decodes twice reads as that character.
_TWICE_ESCAPED = re.compile(r"%25(?:2e|2f|5c)", re.IGNORECASE)

#: A host name's last label that a URL reader takes for a number: digits, or
#: "0x" and hex digits. A host that ends in one is read as an IPv4 address.
_NUMBER_LABEL = re.compile(r"[0-9]+|0[xX][0-9A-Fa-f]*")
#: An IPv4 address the one way every reader writes it: four numbers from 0
#: to 255, with no leading zeros.
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_DOTTED_QUAD = re.compile(rf"{_OCTET}(?:\.{_OCTET}){{3}}")
_AN_OCTET = re.compile(_OCTET)

#: In a web address's path, where a part splits for a "*": at ";" and its
#: escape.
_IN_A_PART = re.compile(r"(;|%3b)", re.IGNORECASE)

#: A method word: a letter, then letters, digits, "_" and "-", as in ``GET``
#: or ``M-SEARCH``. A rule may write ``*`` or ``**`` for any method.
_METHOD = r"(?:[A-Za-z][A-Za-z0-9_-]*|\*\*?)"

#: The start of a web address: an optional method word and one space, then a
#: scheme of two or more characters and "://", as an HTTP guard writes the
#: resource of a request. One letter is a drive. Anything else before the
#: space makes the whole text a name.
_URL_START = re.compile(rf"(?:{_METHOD} )?[A-Za-z][A-Za-z0-9+.-]+://")

#: What a URL reader may take for the start of a web address: after any
#: slashes or spaces, an optional method word and spaces, then a scheme of two
#: or more characters, ":" and a "/" or "\". One letter is a drive.
_URL_LIKE = re.compile(rf"[/\\{_SPACES}]*(?:{_METHOD}[{_SPACES}]+)?[A-Za-z][A-Za-z0-9+.-]+:[/\\]")

#: The pieces of a start that is not in the one form, to say what is wrong.
_START_PIECES = re.compile(
    rf"([/\\{_SPACES}]*)(?:({_METHOD})([{_SPACES}]+))?([A-Za-z][A-Za-z0-9+.-]+):([/\\]*)"
)

#: Where a scheme in a name ends: a ":" and then a "/" or "\".
_SCHEME_END = re.compile(r":[/\\]")

#: What a scheme holds: ASCII letters first, then also digits, "+", "." and
#: "-".
_LETTERS = frozenset(string.ascii_letters)
_SCHEME_CHARACTERS = _LETTERS | frozenset(string.digits + "+.-")

#: After a scheme in a name, its slashes and then a host that holds a "?",
#: "#", "@" or "\", one written encoded or as a look-alike, or an encoded
#: "/", before the next "/": a URL reader may read less of it as the host.
_ODD_AFTER_SCHEME = re.compile(
    r"(:[/\\]+)[^/]*?([?#@\\" + _LOOK_ALIKE_SLASHES + "\uff20\ufe6b]|%3f|%23|%40|%5c|%2f)",
    re.IGNORECASE,
)

#: The schemes a URL client fetches. Their addresses have a host and no user
#: name; only ``file:`` may leave the host empty.
_FETCHED = frozenset({"http", "https", "ws", "wss", "ftp", "file"})

#: What a web address's host name holds besides letters of other scripts.
_HOST_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_~")

#: The port each scheme uses when an address names none. Its one form leaves
#: it out, as a web guard does.
_OWN_PORTS = {"http": 80, "ws": 80, "https": 443, "wss": 443, "ftp": 21}

#: ASCII upper-case letters as lower-case ones, and nothing else.
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)

#: Half of a UTF-16 pair on its own, which is not text.
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")

#: What the user name before a host may hold, with at most one ":".
_USER_CHARACTERS = _HOST_CHARACTERS | {":"}

#: Where a ``*`` stops inside a query or fragment: "/", "\", "&", ";", "#"
#: and their percent-encoded forms.
_IN_A_QUERY = re.compile(r"(/|\\|&|;|#|%2f|%5c|%26|%3b|%23)", re.IGNORECASE)

#: What a web address's path may not hold: "/", "\", "?" and "#", encoded.
_ENCODED_IN_PATH = re.compile(r"%(?:2f|5c|3f|23)", re.IGNORECASE)

#: Where a name's query-like part starts: the first "?" or "#", plain or
#: encoded.
_MARK = re.compile(r"[?#]|%3f|%23", re.IGNORECASE)

#: The patterns already warned about, so each warning shows once.
_WARNED: Set[str] = set()


def _url_start(value: str) -> int:
    """How long the ``METHOD scheme://`` start of a web address is, or 0 when
    ``value`` is not a web address."""
    match = _URL_START.match(value)
    return match.end() if match else 0


def _looks_like_url(value: str) -> bool:
    """Whether ``value`` starts as a web address, in its one form or not."""
    return bool(_url_start(value) or _URL_LIKE.match(value))


def _split_tail(value: str) -> Tuple[str, str]:
    """``(path part, tail)``: the tail is everything from the first ``?`` or
    ``#``, the query or fragment, and is empty when there is none."""
    match = re.search(r"[?#]", value)
    if match is None:
        return value, ""
    return value[: match.start()], value[match.start() :]


def _decoded(text: str) -> Optional[str]:
    """``text`` with every percent escape decoded, a run of them at a time as
    UTF-8, or None when one does not spell UTF-8 text. A ``%`` that starts no
    escape stays as it is."""
    pieces: List[str] = []
    at = 0
    for run in _ESCAPES.finditer(text):
        try:
            pieces += [
                text[at : run.start()],
                bytes.fromhex(run.group(0).replace("%", "")).decode(),
            ]
        except UnicodeDecodeError:
            return None
        at = run.end()
    return "".join(pieces) + text[at:]


#: What a URL's path keeps as it is: letters, digits, "-", ".", "_", "~"
#: and ``!$&()*+,;=:@/``. Its query and fragment keep ``?`` too.
_KEPT_IN_PATH = frozenset((string.ascii_letters + string.digits + "-._~!$&()*+,;=:@/").encode())
_KEPT_IN_QUERY = _KEPT_IN_PATH | {ord("?")}
#: What an escape stands for that is written plain: letters, digits, "-",
#: ".", "_" and "~".
_UNESCAPED = frozenset((string.ascii_letters + string.digits + "-._~").encode())
_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")


def url_text(text: Union[str, bytes], query: bool = False) -> str:
    """A URL's path, or its query or fragment with ``query``, in the one form
    both HTTP guards sign and the rules read a web address in.

    Each percent escape is written in upper case, and one that stands for a
    letter, digit, ``-``, ``.``, ``_`` or ``~`` is written plain. A ``%``
    that starts no escape becomes ``%25``. Any other character than a
    letter, digit, ``-``, ``.``, ``_``, ``~`` or one of ``!$&()*+,;=:@/``
    (and ``?`` in a query) is written as the escapes of its UTF-8 bytes. So
    ``/files/café``, ``/files/caf%c3%a9`` and ``/%66iles/caf%C3%A9`` are all
    ``/files/caf%C3%A9``, and ``q='x y'`` is ``q=%27x%20y%27``. An escaped
    ``/``, ``?``, ``#`` or ``;`` stays escaped, so it never reads as a
    break.
    """
    raw = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    kept = _KEPT_IN_QUERY if query else _KEPT_IN_PATH
    out: List[str] = []
    at = 0
    while at < len(raw):
        byte = raw[at]
        if (
            byte == 0x25
            and at + 2 < len(raw)
            and raw[at + 1] in _HEX_DIGITS
            and raw[at + 2] in _HEX_DIGITS
        ):
            value = int(raw[at + 1 : at + 3], 16)
            out.append(chr(value) if value in _UNESCAPED else "%%%02X" % value)
            at += 3
            continue
        out.append(chr(byte) if byte in kept else "%%%02X" % byte)
        at += 1
    return "".join(out)


def _shown(text: str) -> Optional[str]:
    """``text`` as a server may read it once it decodes it: every percent
    escape decoded (see :func:`_decoded`), then a backslash and the
    look-alike slashes read as ``/`` and the look-alike dots as dots. None
    when an escape does not spell UTF-8 text."""
    decoded = _decoded(text)
    return None if decoded is None else decoded.translate(_DISGUISED_AS)


#: The look-alike dots, as plain ones.
_LOOK_ALIKE_DOTS = str.maketrans(_LOOK_ALIKE_DOTS_AS)

#: Where a part ends for the dot check: its first ";", "?" or "#".
_PART_END = re.compile(r"[;?#]")

#: Where a query or fragment splits into pieces for the dot check, once it is
#: decoded: "/", "&", "=", ";", "#" and "?".
_TAIL_BREAK = re.compile(r"([/&=;#?])")


def _bare(text: str) -> str:
    """``text`` without what the dot check drops at both of its ends (see
    ``_DROPPED_AT_ENDS``)."""
    start, end = 0, len(text)
    while start < end and text[start] in _DROPPED_AT_ENDS:
        start += 1
    while end > start and text[end - 1] in _DROPPED_AT_ENDS:
        end -= 1
    return text[start:end]


def _reads_as_dots(piece: str) -> bool:
    """Whether a piece is ``.`` or ``..`` up to its first ``;``, ``?`` or
    ``#``, once what some tools drop at both ends is gone (see
    ``_DROPPED_AT_ENDS``). A look-alike dot counts as a dot, and a fullwidth
    ``;`` or ``?`` as the plain one."""
    cut = _PART_END.split(piece.translate(_LOOK_ALIKE_DOTS), 1)[0]
    return _bare(cut) in (".", "..")


def _is_dot(piece: str) -> bool:
    """Whether a part reads as ``.`` or ``..``, as some servers read ``..;``,
    ``.. ``, `` ..``, ``..%20`` and ``..%00``, and a reader that takes a
    ``?`` or ``#`` for the end of a path reads ``..?x``. So it does when its
    escapes are decoded once more, as a server that decodes twice reads it."""
    if _reads_as_dots(piece):
        return True
    again = _shown(piece) if "%" in piece else None
    return again is not None and again != piece and any(map(_reads_as_dots, again.split("/")))


def _schemes_in(value: str) -> List[Tuple[int, int]]:
    """Where a ``scheme:/`` or ``scheme:\\`` stands in a name, left to right,
    as ``(start, colon)``. The scheme is two or more ASCII letters, digits,
    ``+``, ``.`` and ``-`` that start with a letter, taken from as far left
    as it goes. Found in one pass: a regular expression search for it takes
    very long on a long name."""
    found = []
    for end in _SCHEME_END.finditer(value):
        colon = start = end.start()
        while start and value[start - 1] in _SCHEME_CHARACTERS:
            start -= 1
        first = next((at for at in range(start, colon - 1) if value[at] in _LETTERS), None)
        if first is not None:
            found.append((first, colon))
    return found


def _odd_host_in_name(value: str) -> Optional[Tuple[str, str]]:
    """``(the scheme and its slashes, the odd character)`` for the first
    ``scheme:/`` in a name whose host holds a character a URL reader may end
    the host at (see ``_ODD_AFTER_SCHEME``), else None."""
    for start, colon in _schemes_in(value):
        odd = _ODD_AFTER_SCHEME.match(value, colon)
        if odd is not None:
            return value[start:colon] + odd.group(1), odd.group(2)
    return None


def _has_a_dot_part(text: str) -> bool:
    """True when ``text`` holds a ``.`` or ``..`` part between ``/`` or
    ``\\``, plain, encoded or written with look-alikes, or an escape that
    does not spell UTF-8 text. ``?v=1.2`` holds none."""
    shown = _shown(text)
    return shown is None or any(_is_dot(piece) for piece in shown.split("/"))


def _tail_has_a_dot_part(tail: str) -> bool:
    """True when a web address's query or fragment holds a ``.`` or ``..``
    piece, plain, encoded or written with look-alikes, or an escape that does
    not spell UTF-8 text. Pieces split at ``/``, ``&``, ``=``, ``;``, ``#``
    and ``?``. So ``?file=../b``, ``?dir=..``, ``?x=..&y=.`` and
    ``?next=..%2F..`` hold one, and ``?v=1.2`` and ``?range=1..5`` do not."""
    shown = _shown(tail)
    return shown is None or any(map(_is_dot, _TAIL_BREAK.split(shown)[::2]))


def _url_tail(value: str) -> str:
    """The query or fragment of a web address, from its first ``?`` or
    ``#``. Empty when there is none or ``value`` is not a web address."""
    return _split_tail(value)[1] if _url_start(value) else ""


def _url_parts(value: str) -> Tuple[str, str, str, List[str], str]:
    """A web address as ``(start, host, path, path segments, tail)``. The
    path starts at the first ``/`` after the host and ends before the tail.
    A ``/`` at its end leaves an empty last segment; a path of ``/`` alone
    has none."""
    start = _url_start(value)
    rest, tail = _split_tail(value[start:])
    cut = rest.find("/")
    host, path = (rest, "") if cut < 0 else (rest[:cut], rest[cut:])
    return value[:start], host, path, path.split("/")[1:] if path.strip("/") else [], tail


def _authority_names(authority: str) -> List[str]:
    """The names in the text between a web address's ``//`` and its path that
    a tool may read as a folder: the user name and password, and the host
    name without its port. An IPv6 address in brackets is none."""
    user, at, host = authority.partition("@")
    names = user.split(":") if at else []
    if not at:
        host = authority
    if not host.startswith("["):
        names.append(host.partition(":")[0])
    return names


def _in_host_name(character: str, pattern: bool) -> bool:
    """Whether a host name may hold ``character``: an ASCII letter or digit,
    ``.``, ``-``, ``_`` or ``~``, a letter or mark of another script from the
    shared list (see ``scripts/gen_host_letters.py``), and in a rule a
    ``*``."""
    if character in _HOST_CHARACTERS or (pattern and character == "*"):
        return True
    return bisect.bisect_right(_host_letters.BOUNDS, ord(character)) % 2 == 1


def _host_problem(authority: str, scheme: str, pattern: bool) -> Optional[str]:
    """What is wrong with the text between a web address's ``//`` and its
    path, in a few words, or None. It is a host: a name or an IPv6 address in
    brackets, then an optional ``:`` and port number. A rule may write ``*``
    in the name and the port. For a scheme a URL client fetches (http, https,
    ws, wss, ftp, file) that is all, and only ``file:`` may leave the host
    empty. Any other scheme may leave it empty, or put one plain user name
    before it, as in ``git@`` or ``name:secret@``."""
    fetched = scheme in _FETCHED
    user, at, host = authority.partition("@")
    if not at:
        user, host = "", authority
    if at and fetched:
        return f'"{scheme}:" takes no user name before the host; write {scheme}://host/path'
    if "%" in user:
        return (
            'its user name or password holds "%"; leave the password out of the rule, and '
            "write the user name as plain text"
        )
    if "%" in host:
        return (
            'its host holds "%"; write the host as plain text, with no zone id, or name a '
            "local socket with a plain name rule, such as unix/var/run/docker.sock"
        )
    if any(_A_SPACE.match(character) for character in authority):
        return "its host holds a space; take it out"
    if "@" in host:
        return 'it holds a second "@" before its path, so no rule can allow it'
    if at:
        bad = next((c for c in user if c not in _USER_CHARACTERS), None)
        if bad is None and user.count(":") > 1:
            bad = ":"
        if not user or bad is not None:
            said = f'holds "{bad}"' if bad is not None else "is empty"
            return (
                f"its user name before the host {said}; write it exactly, with letters, "
                'digits, ".", "-", "_", "~" and at most one ":"'
            )
        if not host:
            return "it has a user name and no host; write the host after the @"
    if "," in host:
        return "it names more than one host; a rule names one host, so write one rule for each"
    if not host:
        if fetched and scheme != "file":
            return f'"{scheme}:" needs a host; write {scheme}://host/path'
        return None
    if scheme == "file" and len(host) == 2 and host[0] in _LETTERS and host[1] == ":":
        return (
            "it has a drive where the host goes; write three slashes before the drive, as in "
            "file:///C:/data"
        )
    if host[0] == "[":
        end = host.find("]")
        if end < 0:
            return 'its IPv6 address needs its closing "]"'
        bad = next((c for c in host[1:end] if c not in "0123456789abcdefABCDEF:."), None)
        if end == 1 or bad is not None:
            return 'its IPv6 address in brackets holds only hex digits, ":" and "."'
        port = host[end + 1 :]
    else:
        name, colon, after = host.partition(":")
        if not name:
            return "it has a port and no host name; write the host before the port"
        bad = next((c for c in name if not _in_host_name(c, pattern)), None)
        if bad is not None:
            return (
                f'its host holds "{bad}"; write a host of letters and marks from Unicode 15.0, '
                'digits, ".", "-", "_" and "~", or its xn-- form'
            )
        port = colon + after
    if port and port[0] != ":":
        return f'its host holds "{port[0]}" after "]"; write a port as :8443'
    if port and not (
        port[1:] and all(c in "0123456789" or (pattern and c == "*") for c in port[1:])
    ):
        return "its port is not a number; write it as digits, as in :8443"
    number = port[1:].lstrip("0")
    if port and "*" not in port and (not number or len(number) > 5 or int(number) > 65535):
        return "its port is not between 1 and 65535; write a port in that range, as in :8443"
    if fetched:
        bad = next((c for c in host[: len(host) - len(port)] if _is_upper_letter(c)), None)
        if bad is not None:
            return f'its host holds the upper-case letter "{bad}"; write the host in lower case'
        if host[:1] != "[":
            return _number_host_problem(host[: len(host) - len(port)], pattern)
    return None


def _number_host_problem(name: str, pattern: bool) -> Optional[str]:
    """What is wrong with a host name that a URL reader takes for an IPv4
    address, as its last label is a number, or None. It must be one written
    as four numbers from 0 to 255 with no leading zeros, as the web guards
    sign it; a rule may write ``*`` for whole numbers, as in ``10.0.0.*``.
    ``127.1``, ``0x7f.0.0.1`` and ``010.0.0.1`` are read as ``127.0.0.1``
    and ``8.0.0.1``, so the reason names that form."""
    labels = name.split(".")
    last = labels[-2] if len(labels) > 1 and not labels[-1] else labels[-1]
    if not _NUMBER_LABEL.fullmatch(last) or _DOTTED_QUAD.fullmatch(name):
        return None
    if pattern and "*" in name:
        if len(labels) == 4 and all("*" in label or _AN_OCTET.fullmatch(label) for label in labels):
            return None
        address = None
    else:
        address = _ipv4(labels)
    if address is not None:
        return f"its host {name} is read as the IP address {address}; write {address}"
    return (
        "its host ends in a number, so it is read as an IP address, but it is not four numbers "
        "from 0 to 255; write the address that way, as in 127.0.0.1"
    )


def _ipv4(labels: List[str]) -> Optional[str]:
    """The IPv4 address a URL reader takes a host's labels for, as four
    numbers, or None when it takes none (the WHATWG URL rules: a label is a
    decimal number, an octal one after a "0", or a hex one after "0x"; the
    last stands for the bytes the others leave). A label may have any number
    of zeros in front, as ``00000000000251`` is 169."""
    if len(labels) > 1 and not labels[-1]:
        labels = labels[:-1]
    if len(labels) > 4:
        return None
    numbers = []
    for label in labels:
        if label[:2] in ("0x", "0X"):
            digits, base = label[2:], 16
        elif len(label) > 1 and label[0] == "0":
            digits, base = label[1:], 8
        else:
            digits, base = label, 10
        allowed = "0123456789abcdefABCDEF"[: base if base < 16 else 22]
        if (not digits and base != 16) or any(c not in allowed for c in digits):
            return None
        digits = digits.lstrip("0")
        if len(digits) > 12:
            return None
        numbers.append(int(digits, base) if digits else 0)
    if any(number > 255 for number in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    value = numbers[-1] + sum(n << (8 * (3 - at)) for at, n in enumerate(numbers[:-1]))
    return ".".join(str(value >> shift & 255) for shift in (24, 16, 8, 0))


def _is_upper_letter(character: str) -> bool:
    """Whether ``character`` is an upper-case letter outside ASCII that a
    host may otherwise hold (see ``scripts/gen_host_letters.py``)."""
    code = ord(character)
    return code > 0x7F and bisect.bisect_right(_host_letters.UPPER_BOUNDS, code) % 2 == 1


def _method_and_scheme(start: str) -> Tuple[str, str]:
    """The method word (or "") and the scheme, in lower case, of a web
    address's start."""
    words = start[:-3].split(" ")
    return (words[0] if len(words) == 2 else ""), words[-1].lower()


def _url_problem(value: str, pattern: bool = False) -> Optional[str]:
    """What breaks a web address's one form, in a few words, or None: a
    ``*`` for its method in a call, a control character written as an escape,
    an escaped escape of a ``.``, ``/`` or ``\\``, a backslash anywhere, a
    space at its end or before a last ``/``, a host out of its form (see
    :func:`_host_problem`), or a ``//`` or an encoded ``/``, ``\\``, ``?`` or
    ``#`` in its path."""
    start, host, path, _parts, tail = _url_parts(value)
    method, scheme = _method_and_scheme(start)
    if not pattern and method.startswith("*"):
        return "a call names its method"
    if _LONE_SURROGATE.search(value):
        return "it holds half of a UTF-16 pair on its own, which is not text"
    shown = _decoded(value)
    if shown is not None and _has_control_chars(shown):
        return "its escapes spell a control character, such as %0A or %00; take it out"
    if _TWICE_ESCAPED.search(value):
        return (
            'it holds %252e, %252f or %255c, which a server that decodes twice reads as ".", "/" '
            'or "\\"; no rule can allow that'
        )
    if "\\" in value:
        return 'it holds a backslash; write "/" instead'
    end = value if tail else value.rstrip("/")
    if end and _A_SPACE.match(end[-1]):
        return "it ends with a space; take it out"
    problem = _host_problem(host, scheme, pattern)
    if problem is not None:
        return problem
    if "//" in path:
        return 'its path holds "//"; write one "/", as no rule can allow a path with "//"'
    if _ENCODED_IN_PATH.search(path):
        return (
            'its path holds an encoded "/", "\\", "?" or "#"; no rule can allow that, so ask '
            "for the address with its path decoded"
        )
    return None


def _start_problem(value: str) -> str:
    """What is wrong with the start of text that looks like a web address but
    is not in its one form, in a few words."""
    lead, method, gap, scheme, slashes = _START_PIECES.match(value).groups()
    if lead:
        return 'it has a "/", "\\" or space before its start; begin with the method word or scheme'
    if method and gap != " ":
        return "it has more than one space, or another kind of space, after the method word; write one plain space"
    if "\\" in slashes:
        return f'it has a backslash after "{scheme}:"; write "//"'
    return f'it has one "/" after "{scheme}:"; write two'


def _join_url(start: str, host: str, path: str, parts: List[str], tail: str) -> str:
    """The normalised form of a web address: its start, its host, its path
    segments, then the tail as it was written, after the ``/`` of a path that
    is ``/`` alone."""
    joined = start + host + "".join("/" + part for part in parts)
    if tail and path == "/":
        joined += "/"
    return joined + tail


def _one_form(start: str, host: str, path: str, parts: List[str], tail: str) -> str:
    """A web address in its one form, as a rule and a call are read: the
    method word in upper case, the scheme in lower case and the port without
    leading zeros. For http,
    https, ws, wss, ftp and file also the host's ASCII letters in lower case,
    no port when it is the scheme's own, and the path, query and fragment as
    :func:`url_text` writes them. Another scheme keeps its host, path and
    tail as written, as its reader may not decode them."""
    method, scheme = _method_and_scheme(start)
    user, at, name = host.rpartition("@")
    if name.startswith("["):
        end = name.find("]") + 1
        name, port = name[:end], name[end:]
    else:
        name, colon, number = name.partition(":")
        port = colon + number
    if port[1:] and "*" not in port:
        port = ":" + port[1:].lstrip("0")
    if scheme in _FETCHED:
        name = name.translate(_ASCII_LOWER)
        if port[1:] and "*" not in port and int(port[1:]) == _OWN_PORTS.get(scheme):
            port = ""
        parts = [url_text(part) for part in parts]
        if tail[:1] == "?":
            query, mark, fragment = tail[1:].partition("#")
            tail = "?" + url_text(query, True) + (mark + url_text(fragment, True) if mark else "")
        elif tail:
            tail = "#" + url_text(tail[1:], True)
    start = (method.upper() + " " if method else "") + scheme + "://"
    return _join_url(start, user + at + name + port, path, parts, tail)


def _view(value: str, url: bool) -> Tuple[List[str], str]:
    """How a normalised resource or pattern is matched: its segments, and the
    query or fragment that is matched apart from them. Only a web address has
    one, from its first ``?`` or ``#``, and a pattern matched against one is
    cut there too, also one written as a name. In a web address the host is a
    segment, also when empty, and a ``/`` at the end of the path leaves an
    empty last segment. A rule's ``**`` host is a ``*`` and a ``**``, so it
    takes a host first. Anything else splits at every ``/``."""
    if not url:
        return value.split("/"), ""
    if _url_start(value):
        start, host, _path, parts, tail = _url_parts(value)
        return [start[:-2], *(["*:*", "**"] if host == "**" else [host]), *parts], tail
    head, tail = _split_tail(value)
    return [segment for segment in head.split("/") if segment], tail


def _hides_a_climb(value: str) -> bool:
    """True when a name holds a ``.`` or ``..`` segment that only shows once a
    server decodes it, such as ``%2e%2e/``, ``..%2f``, ``..\\`` or the
    look-alikes ``\uff0e\uff0e\uff0f``. The name
    counts whole, split at every ``/``, ``?`` and ``#``, plain or encoded, so
    a hidden one is found wherever it sits."""
    for segment in re.split(r"[/?#]|%3f|%23", value, flags=re.IGNORECASE):
        shown = _shown(segment)
        if shown is None or (shown != segment and any(_is_dot(p) for p in shown.split("/"))):
            return True
    return False


def _name_out_of_form(value: str) -> bool:
    """Whether a name that is not a web address is unusable: it starts like a
    web address, hides a ``.`` or ``..`` part, has one written another way
    (see :func:`_is_dot`) or after its first ``?`` or ``#``, holds a
    ``scheme:/`` and a ``.`` or ``..`` part anywhere, or holds a ``scheme:/``
    and then a host with a character a URL reader may end the host at."""
    if _URL_LIKE.match(value) or _hides_a_climb(value) or _odd_host_in_name(value):
        return True
    shown = _shown(value) or ""
    if any(_is_dot(part) and part not in (".", "..") for part in shown.split("/")):
        return True
    mark = _MARK.search(value)
    if mark is not None and _has_a_dot_part(value[mark.start() :]):
        return True
    return bool(_schemes_in(value)) and any(_is_dot(piece) for piece in re.split(r"[/\\?#]", value))


def normalize_resource(value: Any) -> Optional[str]:
    """Normalise a resource string for matching, or return None if unusable.

    Lexical only: no filesystem access and no symlink resolution, because this
    is a policy string rather than a path on disk. A server that maps a resource
    onto a real path MUST additionally confine that path to its own root;
    symlinks are outside what this can see.

    A web address keeps its query or fragment, from the first ``?`` or ``#``,
    as it was written, and the ``/`` at the end of its path. Its path has no
    ``.`` or ``..`` part to resolve.

    Returns None (meaning "invalid, deny") for a non-string, an empty string,
    control characters, a path that climbs above its root, text that starts
    like a web address but is not in its one form, a web address with a ``.``
    or ``..`` part, or a name that is unusable as the module docstring says.
    """
    if not isinstance(value, str) or not value or len(value) > _MAX_LENGTH:
        return None
    if _has_control_chars(value):
        return None
    if _url_start(value):
        if _url_problem(value) is not None:
            return None
        start, host, path, parts, tail = _url_parts(value)
        if any(_has_a_dot_part(part) for part in [*_authority_names(host), *parts]):
            return None
        if _tail_has_a_dot_part(tail):
            return None
        return _one_form(start, host, path, parts, tail)
    if _name_out_of_form(value):
        return None

    parts: List[str] = []
    for segment in value.split("/"):
        # Empty segments come from a leading '/', a trailing '/', or '//'.
        if segment == "" or segment == ".":
            continue
        if segment == "..":
            if parts:
                parts.pop()
            else:
                # Climbed above the root. Refuse rather than clamping to it,
                # so 'reports/../..' can never be read as 'reports'.
                return None
            continue
        parts.append(segment)

    if not parts:
        return None
    return "/".join(parts)


#: How a web address is written, as the reason a rule does not load says.
_URL_FORM_SAID = "a web address is written scheme://host/path or METHOD scheme://host/path"
_A_DOT_PART = 'it has a "." or ".." part; write the path it leads to instead'
_READS_AS_A_DOT = (
    'it has a part that reads as "." or "..", such as "..;", ".. " or "..%20"; no request '
    "with such a part is allowed, so leave it out"
)
_A_DOT_NAME = 'its host or user name reads as "." or "..", so no call can match it'
_NOT_A_WHOLE_PART = 'it has a "**" inside a part; write "*" there, or "**" alone between "/"'
_STAR_BEFORE_TAIL = (
    'it has a "**" right before its query or fragment; write "*" there, or end the rule with '
    '"**", which covers any query'
)
_STAR_IN_TAIL = 'it has a "**" inside its query or fragment; "**" may only end it'
_NOT_UTF8 = "its percent escapes do not spell UTF-8 text, so no call can match it"


def _refused(value: str, reason: str) -> RuleError:
    """The error for a resource pattern that does not load, with its reason."""
    return RuleError(f"resource pattern {value!r} does not load: {reason}", reason)


def normalize_pattern(value: Any) -> str:
    """Normalise a rule's resource pattern. Raises RuleError if unusable.

    Deliberately stricter than :func:`normalize_resource`: a pattern containing
    ``.`` or ``..`` segments is a mistake in the rules file, not something to
    silently resolve, because the author's intent is ambiguous. In a web
    address the query or fragment is matched apart from the path, as in a
    resource, so a ``**`` may only end it. One that ends in ``/**``, as ``vouch policy init``
    once wrote it, loads without that ``/**``, which allows less, and a
    warning says so once.
    """
    if not isinstance(value, str) or not value:
        raise RuleError("resource pattern must be a non-empty string")
    if len(value) > _MAX_LENGTH:
        raise _refused(
            value[:40] + "...",
            f"it is longer than {_MAX_LENGTH} characters; write a shorter rule, with * or ** for "
            "the long parts",
        )
    if _has_control_chars(value):
        raise _refused(value, "it holds a control character")
    if _decoded(value) is None:
        raise _refused(value, _NOT_UTF8)

    dropped = False
    if _url_start(value):
        problem = _url_problem(value, pattern=True)
        if problem is not None:
            raise _refused(value, f"{_URL_FORM_SAID}, but {problem}")
        start, host, path, parts, tail = _url_parts(value)
        if tail.endswith("/**") and "**" not in tail[:-3]:
            tail, dropped = tail[:-3], True
            if _A_SPACE.match(tail[-1]):
                raise _refused(value, f"{_URL_FORM_SAID}, but it ends with a space; take it out")
        normalised = _join_url(start, host, path, parts, tail)
        one_form = _one_form(start, host, path, parts, tail)
        segments, names = [host, *parts], _authority_names(host)
    elif _URL_LIKE.match(value):
        raise _refused(value, f"{_URL_FORM_SAID}, but {_start_problem(value)}")
    else:
        odd = _odd_host_in_name(value)
        if odd is not None:
            raise _refused(
                value,
                f'the host after "{odd[0]}" holds "{odd[1]}" before the next "/", '
                "so no call can match it",
            )
        if _hides_a_climb(value):
            # As a call's name is read: once more decoded, no call can match.
            raise _refused(value, _READS_AS_A_DOT)
        segments, tail, names, parts = [s for s in value.split("/") if s != ""], "", [], []
        normalised = one_form = "/".join(segments)
    if not normalised:
        raise _refused(value, "it has nothing but slashes")
    # Counted at every '/', a query's too, as it always was.
    if len([s for s in normalised.split("/") if s]) > _MAX_PATTERN_SEGMENTS:
        raise RuleError(f"resource pattern has too many segments: {value!r}")

    if any(_is_dot(name) for name in names):
        raise _refused(value, _A_DOT_NAME)
    for segment in segments:
        if segment in (".", ".."):
            raise _refused(value, _A_DOT_PART)
        if _is_dot(segment):
            raise _refused(value, _READS_AS_A_DOT)
        if "**" in segment and segment != "**":
            raise _refused(value, _NOT_A_WHOLE_PART)
    if any(_has_a_dot_part(part) for part in parts):
        # A web address's path, read once its escapes are decoded, as a call's
        # is: no call with such a part is allowed.
        raise _refused(value, _READS_AS_A_DOT)
    if _tail_has_a_dot_part(tail):
        raise _refused(value, _A_DOT_PART)
    before = normalised[: len(normalised) - len(tail)].rsplit("/", 1)[-1]
    if tail and before == "**" and tail[1:] in ("*", "**"):
        raise _refused(value, f'"**" already covers any query and fragment, so drop "{tail}"')
    if tail and "**" in before:
        raise _refused(value, _STAR_BEFORE_TAIL)
    rest = tail.endswith("**") and not tail.endswith("***")
    if "**" in (tail[:-2] if rest else tail):
        # A "**" may end a query or fragment, where it stands for the rest.
        raise _refused(value, _STAR_IN_TAIL)
    if dropped and value not in _WARNED:
        _WARNED.add(value)
        logger.warning(
            "Vouch Protocol rules: %r ends in /** after a ? or #. A query has nothing under "
            "it, so this rule now allows only %r. Write it that way to stop this warning.",
            value,
            one_form,
        )
    return one_form


# ---------------------------------------------------------------------------
# Glob matching
# ---------------------------------------------------------------------------


def segment_matches(pattern: str, text: str) -> bool:
    """Whether one part of a pattern, where ``*`` stands for any text, covers
    one part of a name. Not a regular expression: some patterns would take
    one very long."""
    return _piece_matches(pattern, text)


def _query_pieces(tail: str) -> List[str]:
    """A web address's query or fragment, from its ``?`` or ``#``, as pieces
    and the marks between them: it splits at ``/``, ``\\``, ``&``, ``;``,
    ``#`` and their percent-encoded forms, and empty pieces stay. No query is
    one empty piece."""
    if not tail:
        return [""]
    pieces = _IN_A_QUERY.split(tail[1:])
    pieces[0] = tail[0] + pieces[0]
    return pieces


def _query_fits(pattern: str, tail: str) -> bool:
    """Whether a rule's query or fragment covers a web address's. A ``*``
    stops where :func:`_query_pieces` splits, an empty piece matches only an
    empty piece, and a ``**`` that ends the rule's stands for the rest of it,
    empty or not."""
    rest = pattern.endswith("**")
    mine = _query_pieces(pattern[:-2] if rest else pattern)
    theirs = _query_pieces(tail)
    if rest:
        mine[-1] += "*"
        theirs = theirs[: len(mine)]
    if len(mine) != len(theirs):
        return False
    for at, (mark, piece) in enumerate(zip(mine, theirs)):
        if at % 2:
            fits = mark == piece
        elif rest and at == len(mine) - 1:
            fits = _piece_matches(mark, piece)
        else:
            fits = (mark == "") == (piece == "") and _piece_matches(mark, piece)
        if not fits:
            return False
    return True


def _query_keys(tail: str) -> List[str]:
    """The keys of a web address's query, from its ``?`` to its ``#``: the
    text before the first ``=`` of each piece between ``&`` and ``;``."""
    if tail[:1] != "?":
        return []
    query = tail[1:].split("#", 1)[0]
    return [piece.split("=", 1)[0] for piece in re.split("[&;]", query)]


def _keys_fit(pattern: str, tail: str) -> bool:
    """Whether each key a rule's query names (one with no ``*``) comes as
    many times in the address's query as in the rule's, keys compared in the
    one form. A server that reads one value per key may read the other one,
    so ``?user=alice&**`` does not cover ``?user=alice&user=bob``."""
    named = Counter(key for key in _query_keys(pattern) if key and "*" not in key)
    if not named:
        return True
    theirs = Counter(_query_keys(tail))
    return all(theirs[key] == count for key, count in named.items())


def _host_fits(pattern: str, host: str) -> bool:
    """Whether a pattern's host covers a web address's host. A ``*`` never
    stands for an empty host and never reaches across an ``@``, and the user
    name before an ``@`` is compared exactly. The name and the port are
    matched apart (see :func:`_name_and_port_fit`)."""
    if not host or "@" in pattern or "@" in host:
        mine, at, name = pattern.partition("@")
        theirs, there, other = host.partition("@")
        return pattern == host or (
            bool(at and there and other) and mine == theirs and _name_and_port_fit(name, other)
        )
    return _name_and_port_fit(pattern, host)


def _host_and_port(host: str) -> Tuple[str, Optional[str]]:
    """A host as ``(name, port)``; the port is None when there is none."""
    if host.startswith("["):
        end = host.find("]") + 1
        return host[:end], host[end + 1 :] if host[end:] else None
    name, colon, port = host.partition(":")
    return name, port if colon else None


def _name_and_port_fit(pattern: str, host: str) -> bool:
    """Whether a pattern's host name and port cover a web address's. A name
    of ``*`` alone covers any one host name, dots and all. Otherwise the names
    are compared label by label, between the dots, and a ``*`` in a label
    stands for one or more characters of that label. A port of ``*`` covers
    any port and no port; no port covers only no port; any other port is
    compared the same way as a label."""
    name, port = _host_and_port(pattern)
    their_name, their_port = _host_and_port(host)
    if port is None and their_port is not None:
        return False
    if port not in (None, "*") and (their_port is None or not _label_fits(port, their_port)):
        return False
    if name == "*":
        return bool(their_name)
    if name[:1] == "[" or their_name[:1] == "[":
        # An IPv6 address is one whole, never labels.
        return name == their_name
    mine, theirs = name.split("."), their_name.split(".")
    return len(mine) == len(theirs) and all(map(_label_fits, mine, theirs))


def _label_fits(pattern: str, text: str) -> bool:
    """Whether one label of a pattern's host covers one label of a host,
    where each ``*`` stands for one or more characters."""
    start, *middle = pattern.split("*")
    if not middle:
        return text == pattern
    end = middle.pop()
    at, stop = len(start), len(text) - len(end)
    if not (text.startswith(start) and text.endswith(end)):
        return False
    for piece in middle:
        at = text.find(piece, at + 1, stop)
        if at < 0:
            return False
        at += len(piece)
    return at < stop


def _piece_matches(pattern: str, text: str) -> bool:
    start, *middle = pattern.split("*")
    if not middle:
        return text == pattern
    end = middle.pop()
    at, stop = len(start), len(text) - len(end)
    if at > stop or not (text.startswith(start) and text.endswith(end)):
        return False
    for piece in middle:
        at = text.find(piece, at, stop)
        if at < 0:
            return False
        at += len(piece)
    return True


def _fits(pattern: str, segment: str, url: bool, place: int) -> bool:
    """Whether one pattern segment matches one resource segment, the one at
    ``place``. In a web address the host is segment 1 (see
    :func:`_host_fits`), and the empty segment after a ``/`` at the end of
    the path matches only an empty one: a ``*`` alone never stands for it."""
    if url and place == 1:
        return _host_fits(pattern, segment)
    if url and not segment:
        return not pattern
    if url and place > 1 and (";" in segment or "%" in segment):
        # A "*" in a path part stops at ";" and its escape, as in a query.
        mine, theirs = _IN_A_PART.split(pattern), _IN_A_PART.split(segment)
        return len(mine) == len(theirs) and all(
            m == t if at % 2 else _piece_matches(m, t)
            for at, (m, t) in enumerate(zip(mine, theirs))
        )
    return _piece_matches(pattern, segment)


def _match_segments(
    pattern: Sequence[str],
    resource: Sequence[str],
    url: bool = False,
    fits: Callable[[str, str, bool, int], bool] = _fits,
) -> bool:
    # A "**" takes as few segments as it can. When what follows it does not
    # fit, only the last "**" takes one more: an earlier one would gain nothing.
    at = place = 0
    last = took = -1  # the last "**", and where what follows it was tried
    while place < len(resource):
        if at < len(pattern) and pattern[at] == "**":
            last, took = at, place
            at += 1
        elif at < len(pattern) and fits(pattern[at], resource[place], url, place):
            at, place = at + 1, place + 1
        elif last >= 0:
            took += 1
            at, place = last + 1, took
        else:
            return False
    return all(segment == "**" for segment in pattern[at:])


def resource_matches(pattern: str, resource: str) -> bool:
    """Does a normalised resource match a normalised pattern?

    Both arguments are expected to have been through the relevant normaliser.
    A pattern written as a web address matches only web addresses. In a web
    address the path and the query or fragment are matched apart: a pattern
    with a query or fragment matches it by :func:`_query_fits`, and one
    without allows any when its last segment is ``*`` or ``**``, and none
    otherwise.
    """
    url = bool(_url_start(resource))
    if not url and _url_start(pattern):
        return False
    segments, tail = _view(pattern, url)
    theirs, their_tail = _view(resource, url)
    if not _match_segments(segments, theirs, url):
        return False
    if tail == "?**" and their_tail[:1] != "?":
        return True
    if tail:
        return _query_fits(tail, their_tail) and _keys_fit(tail, their_tail)
    return not their_tail or segments[-1:] in (["*"], ["**"])


# ---------------------------------------------------------------------------
# Except lists
# ---------------------------------------------------------------------------

#: Why a call is refused where an ``except`` holds when its resource is not in
#: one of the two strict forms (see :func:`strict_problem`). The same words in
#: every language: the shared vectors pin them (``strict_form`` in
#: ``test-vectors/policy-rules/cases.json``).
STRICT_FORM = (
    "where an except holds, a resource must be a path such as reports/q3.txt or /etc/hosts, "
    'its parts made only of letters, digits, ".", "_" and "-", or an https address with a '
    "host name, such as https://api.example/items?page=2 or GET https://api.example/items"
)

#: Why an ``except`` does not load when it is not in a strict form.
_EXCEPT_FORM = (
    'must be a path whose parts hold only letters, digits, ".", "_", "-" and "*", or a web '
    "address scheme://host/path with such parts and a host that is a name, an IPv4 address "
    'or "*", as the calls it covers must be written strictly'
)

#: A part of a path in a strict form, and the same in an ``except``, which
#: may also hold ``*``.
_STRICT_PART = re.compile(r"[A-Za-z0-9._-]+")
_EXCEPT_PART = re.compile(r"[A-Za-z0-9._*-]+")

#: A label of a host name in the https form.
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")

#: The query of a web address in the https form.
_STRICT_QUERY = re.compile(r"(?:[A-Za-z0-9._~=&-]|%[0-9A-Fa-f]{2})*")

#: A web address in pieces: method word, scheme, host, path, query, the rest.
_STRICT_URL = re.compile(r"(?:([A-Z]+) )?(https?)://([^/?#]*)(/[^?#]*)?(?:\?([^#]*))?(#.*)?")

#: The digest of a request's body that a web guard writes after the address.
_BODY_DIGEST = re.compile(r"#sha256:[0-9a-f]{64}")

#: A host a web guard read from the Host header, with ``any_host``.
_GUARD_HOST = re.compile(r"[a-z0-9.:\[\]-]+")

#: The start of an address that names no scheme (see :func:`_readings`).
_NO_SCHEME = " ://"

#: A host label written as decimal digits.
_DIGITS = re.compile(r"[0-9]+")

#: An ``except`` written as a web address, in pieces: method word, scheme,
#: host, port.
_EXCEPT_START = re.compile(r"(?:(?:[A-Z]+|\*\*?) )?([a-z][a-z0-9]*)://")
_EXCEPT_HOST = re.compile(r"(\*\*|[A-Za-z0-9*-]+(?:\.[A-Za-z0-9*-]+)*)(?::([0-9]+|\*))?")


def _strict_parts(parts: List[str], pattern: bool = False) -> bool:
    """Whether the parts of a path are in a strict form: each made only of
    letters, digits, ``.``, ``_`` and ``-`` (and ``*`` in an ``except``),
    none ``.`` or ``..``, and none that ends in a ``.``, which Windows
    drops, so ``private.`` there is ``private``."""
    form = _EXCEPT_PART if pattern else _STRICT_PART
    return all(
        form.fullmatch(part) is not None and part not in (".", "..") and not part.endswith(".")
        for part in parts
    )


def _strict_path(value: str, pattern: bool = False) -> bool:
    """The first strict form: an optional ``/``, then one or more parts (see
    :func:`_strict_parts`) joined by single ``/``, with no ``/`` at the end
    and no ``-`` at the start, which a tool reads as an option."""
    body = value[1:] if value.startswith("/") else value
    return bool(body) and not value.startswith("-") and _strict_parts(body.split("/"), pattern)


def _strict_host(host: str) -> bool:
    """A host in the https form: two or more labels of ``a-z``, ``0-9`` and
    ``-``, none that starts or ends with ``-``, the last not all digits, so
    no IP address, no port and no user name."""
    labels = host.split(".")
    return (
        len(labels) > 1
        and all(_DNS_LABEL.fullmatch(label) for label in labels)
        and not _DIGITS.fullmatch(labels[-1])
    )


def _strict_url(value: str, any_host: bool) -> bool:
    """The second strict form: an optional method word in upper case and one
    space, ``https://``, a host (see :func:`_strict_host`), then an optional
    path of parts as in :func:`_strict_parts` or ``/`` alone, an optional
    ``?`` and query of letters, digits, ``. _ ~ = & -`` and ``%`` with two
    hex digits, and, after a method word, an optional ``#sha256:`` and 64
    hex digits, as a web guard writes a request's body. With ``any_host``
    (a web guard read the host from the Host header, so it counts for
    nothing) the scheme may also be ``http`` and the host any host and port."""
    match = _STRICT_URL.fullmatch(value)
    if match is None:
        return False
    method, scheme, host, path, query, end = match.groups()
    if scheme == "http" and not any_host:
        return False
    if not (_GUARD_HOST.fullmatch(host) if any_host else _strict_host(host)):
        return False
    if path not in (None, "/") and not _strict_parts(path[1:].split("/")):
        return False
    if query is not None and not _STRICT_QUERY.fullmatch(query):
        return False
    return end is None or (method is not None and _BODY_DIGEST.fullmatch(end) is not None)


def strict_problem(resource: Any, any_host: bool = False) -> Optional[str]:
    """None when a call's resource is in one of the two strict forms an
    ``except`` needs (a path, :func:`_strict_path`, or an https address,
    :func:`_strict_url`), else :data:`STRICT_FORM`. Anything else, however a
    tool would read it, is refused where an ``except`` holds."""
    if isinstance(resource, str) and (_strict_path(resource) or _strict_url(resource, any_host)):
        return None
    return STRICT_FORM


def _fence_parts(normalised: str, pattern: bool) -> List[str]:
    """A normalised resource (or, with ``pattern``, an ``except``) as a fence
    compares them: its parts, with ASCII letters in lower case. A web address
    is ``method scheme://``, its host and its path parts, with nothing that
    leaves the server or the path the same: no user name, query, fragment or
    ``/`` at the end, and no host for file. A call with no port gets its
    scheme's own."""
    folded = normalised.translate(_ASCII_LOWER)
    if not _url_start(folded):
        return folded.split("/")
    start, host, _path, parts, _tail = _url_parts(folded)
    method, scheme = _method_and_scheme(start)
    host = "" if scheme == "file" else host.rpartition("@")[2]
    if host and not pattern and _host_and_port(host)[1] is None and scheme in _OWN_PORTS:
        host += f":{_OWN_PORTS[scheme]}"
    if parts and not parts[-1]:
        parts = parts[:-1]
    return [f"{method} {scheme}://", *(["*", "**"] if host == "**" else [host]), *parts]


def _decimal_ipv4(labels: List[str]) -> Optional[str]:
    """The IPv4 address a reader that takes every number as decimal, with
    any zeros in front, takes a host's labels for, or None. Older readers do
    this, so ``0127.0.0.1`` is ``127.0.0.1`` to them and ``87.0.0.1`` to a
    URL reader (see :func:`_ipv4`)."""
    if not labels or any(not _DIGITS.fullmatch(label) for label in labels):
        return None
    return _ipv4([label.lstrip("0") or "0" for label in labels])


def _hosts_of(first: str) -> List[str]:
    """The hosts a tool reads the first part of a path as when it takes the
    path for an address with no scheme, as curl reads ``api.example/x``: the
    part itself, or, for a number, the IPv4 address a URL reader takes it for
    (``0251.0376.0251.0376`` is ``169.254.169.254``) and the one a reader
    that takes every number as decimal does."""
    labels = first.split(".")
    numbers = [host for host in (_ipv4(labels), _decimal_ipv4(labels)) if host is not None]
    return list(dict.fromkeys(numbers)) or [first]


def _readings(call: List[str]) -> List[List[str]]:
    """A call in a strict form (from :func:`_fence_parts`), and what else a
    tool may read it as. A web address is read only as itself. A path is
    also a ``file:`` address, as ``/etc/x`` is ``file:///etc/x``, and an
    address with no scheme whose host is its first part (see
    :func:`_hosts_of`), as curl reads ``api.example/x``."""
    if call[0].endswith("://"):
        return [call]
    addresses = [[_NO_SCHEME, host, *call[1:]] for host in _hosts_of(call[0])]
    return [call, [" file://", "", *call], *addresses]


def _schemes_fit(scheme: str, theirs: str) -> bool:
    """Whether a fence's scheme (``scheme://``) fits a call's: every scheme
    fits every other, but ``file`` fits only itself."""
    return scheme == theirs or "file://" not in (scheme, theirs)


def _runs_as(method: str, theirs: str) -> bool:
    """Whether a server may run a call with method ``theirs`` as ``method``:
    many answer ``HEAD`` with their ``GET`` handler, and many run a ``POST``
    as the method it names in a ``_method`` field or an override header."""
    return theirs == "post" or (method, theirs) == ("get", "head")


def _fence_fits(pattern: str, segment: str, url: bool, place: int) -> bool:
    """Whether one part of a fence covers one part of a call (both from
    :func:`_fence_parts`). Where the two leave something open, it does:

    - a method word that only one of them has does not count, and a method
      also covers what a server may run as it (see :func:`_runs_as`);
    - a scheme fits every scheme but ``file``, which fits only itself, as
      many clients answer one server and path on several schemes (``http``
      and ``https``, ``postgres`` and ``postgresql``, ``ssh`` and ``sftp``);
      a fence or a call with no scheme (see :func:`_readings`) fits every
      scheme;
    - an ``except`` with no port covers every port, and one with a port also
      a call with none, when the scheme's own port is not known;
    - a ``*`` that is a host name's first label covers one label or more."""
    if url and place == 0 and pattern.endswith("://"):
        method, scheme = pattern.split(" ")
        theirs, their_scheme = segment.split(" ")
        same = _schemes_fit(scheme, their_scheme) or _NO_SCHEME in (pattern, segment)
        return same and (
            method in ("", "*", "**", theirs) or not theirs or _runs_as(method, theirs)
        )
    if url and place == 1:
        name, port = _host_and_port(pattern)
        host, their_port = _host_and_port(segment)
        if None not in (port, their_port) and port != "*" and not _label_fits(port, their_port):
            return False
        mine, labels = name.split("."), host.split(".")
        if name == "*":
            return True
        if mine[0] == "*":
            labels = labels[max(0, len(labels) - len(mine)) :]
        return len(mine) == len(labels) and all(map(_label_fits, mine, labels))
    return _piece_matches(pattern, segment)


def _fence_fits_any_host(pattern: str, segment: str, url: bool, place: int) -> bool:
    """:func:`_fence_fits` for a call whose host the caller picked, as a web
    guard reads it from the Host header: every host and port fit."""
    return (url and place == 1) or _fence_fits(pattern, segment, url, place)


def _host_like(first: str) -> bool:
    """Whether the first part of a path looks like a host: two or more
    labels between dots, none empty, as in ``admin.corp.example``,
    ``localhost``, or a number a URL reader takes for an IPv4 address, as in
    ``2852039166``."""
    labels = first.split(".")
    return first == "localhost" or _ipv4(labels) is not None or (len(labels) > 1 and all(labels))


def _names_host(fence_host: str, call_host: str) -> bool:
    """Whether a fence's host (with its port) can cover the host of a path
    read as an address with no scheme. A fence with no host (a ``file:``
    address) cannot. A fence whose host is ``*`` alone covers one that looks
    like a host (see :func:`_host_like`), as in ``x.example/admin`` or
    ``169.254.169.254/admin``, but a plain name such as ``reports/admin`` is
    no host."""
    name = _host_and_port(fence_host)[0]
    if name == "":
        return False
    return name != "*" or _host_like(call_host)


def _fence_covers(
    fence: Sequence[str], call: Sequence[str], under: bool, any_host: bool = False
) -> bool:
    """Whether an ``except`` covers a call: a name the ``except`` matches, or
    anything under one. With ``under``, also whether it covers something under
    the call's resource: some first parts of the ``except`` match the resource
    whole, and what is left can match what lies below. ``fence`` is from
    :func:`_fences` and ``call`` from :func:`_readings`. With ``any_host`` a
    web address's host counts for nothing (see :func:`_fence_fits_any_host`)."""
    url = call[0].endswith("://")
    if call[0] == _NO_SCHEME and not _names_host(fence[1], call[1]):
        return False
    fits = _fence_fits_any_host if any_host else _fence_fits
    if _match_segments([*fence, "**"], call, url, fits):
        return True
    return under and any(
        _match_segments(fence[:end], call, url, fits) for end in range(1, len(fence))
    )


def _fences(pattern: str) -> List[List[str]]:
    """An ``except`` as a fence compares it (see :func:`_fence_parts`). One
    written as a path whose first part looks like a host (see
    :func:`_host_like`) is also read as an address with no scheme on that
    host (see :func:`_hosts_of`), so ``169.254.169.254`` covers
    ``http://169.254.169.254/x`` on every scheme and port, as a path is read
    that way too."""
    fence = _fence_parts(pattern, True)
    if fence[0].endswith("://") or not _host_like(fence[0]):
        return [fence]
    return [fence, *([_NO_SCHEME, host, *fence[1:]] for host in _hosts_of(fence[0]))]


def _entry_fits(pattern: str, segment: str, url: bool, place: int) -> bool:
    """:func:`_fence_fits` for an entry's own pattern read as a name, where a
    ``*`` stands for any text: a part of the ``except`` covers it only when
    it covers every name it stands for. A ``**`` inside the entry is covered
    only by a ``**``, and a method the entry leaves open only by one the
    ``except`` leaves open."""
    if segment == "**":
        return False
    if url and place == 0:
        method, scheme = pattern.split(" ")
        theirs, their_scheme = segment.split(" ")
        return (_schemes_fit(scheme, their_scheme) or pattern == _NO_SCHEME) and (
            method in ("", "*", "**")
            or (method == theirs and theirs not in ("", "*", "**"))
            or _runs_as(method, theirs)
        )
    return _fence_fits(pattern, segment, url, place)


def _covers_entry(pattern: str, resource: str) -> bool:
    """Whether an ``except`` (normalised) covers every name its entry's
    resource pattern (normalised) allows, so the entry would allow nothing.
    The entry's ``**`` at its end may stand for nothing, and a ``**`` alone
    for any one name or more."""
    entry = _fence_parts(resource, False)
    url = entry[0].endswith("://")
    while len(entry) > (2 if url else 1) and entry[-1] == "**":
        entry.pop()
    if entry == ["**"]:
        entry = ["*"]
    return any(
        fence[0].endswith("://") == url and _match_segments([*fence, "**"], entry, url, _entry_fits)
        for fence in _fences(pattern)
    )


def pattern_problem(exc: RuleError) -> str:
    """The words for a resource pattern that does not load, as the policy
    loader names them."""
    if exc.reason:
        return f"pattern is not a valid resource pattern, because {exc.reason}"
    if str(exc).startswith("resource pattern has too many segments"):
        return "pattern has more than 64 segments"
    return "pattern is not a valid resource pattern"


def except_list_problem(value: Any) -> Optional[str]:
    """What is wrong with an entry's ``except`` value as a whole, or None."""
    if not isinstance(value, list) or not 1 <= len(value) <= _MAX_EXCEPTS:
        return f"must be a list of 1 to {_MAX_EXCEPTS} resource patterns"
    return None


def _except_in_form(normalised: str) -> bool:
    """Whether an ``except``, normalised, is in a strict form: a path as
    :func:`_strict_path` says, with ``*`` allowed in its parts, or a web
    address with an optional method word, a scheme of lower-case letters and
    digits, a host of labels of letters, digits, ``-`` and ``*`` (or
    ``**``), a number only as four decimal numbers, with an optional port,
    or none for ``file:``, and a path of such parts. No user name, query or
    fragment."""
    start = _EXCEPT_START.match(normalised)
    if start is None:
        return _strict_path(normalised, True)
    host, _, path = normalised[start.end() :].partition("/")
    name = _EXCEPT_HOST.fullmatch(host)
    if name is None:
        named = not host and start.group(1) == "file"
    else:
        # A number host only as four decimal numbers, the form a path's
        # first part is read in (see _hosts_of).
        named = _ipv4(name.group(1).split(".")) in (None, name.group(1))
    return named and (not path or _strict_parts(path.split("/"), True))


def normalize_except(value: Any, resource: Optional[str]) -> str:
    """One ``except`` pattern, normalised. It covers every name it matches and
    everything under each of them.

    ``resource`` is the entry's own pattern, normalised, or None when it
    does not load (the except is then checked on its own).

    Raises:
      RuleError: in a few plain words, what is wrong with it.
    """
    if not isinstance(value, str) or not value:
        raise RuleError("must be a non-empty string")
    if len(value) > _MAX_EXCEPT_LENGTH:
        raise RuleError(f"must be at most {_MAX_EXCEPT_LENGTH} characters")
    try:
        normalised = normalize_pattern(value)
    except RuleError as exc:
        raise RuleError(pattern_problem(exc)) from exc
    if _url_start(normalised) and _url_parts(normalised)[4]:
        raise RuleError(
            "must have no query or fragment, as an except covers a path whatever query a call adds"
        )
    if not _except_in_form(normalised):
        raise RuleError(_EXCEPT_FORM)
    if resource is not None:
        if _covers_entry(normalised, resource):
            raise RuleError("covers all of the entry's resource, so the entry would allow nothing")
        if not resource_matches(resource, normalised):
            raise RuleError("must lie inside the entry's resource")
    return normalised


#: A DID as a block with an ``except`` must write it: ``did:``, a method in
#: lower case, ``:`` and printable ASCII with no space.
_BLOCK_DID = re.compile(r"did:[a-z0-9]+:[!-~]+")

#: In a ``did:web`` or ``did:webvh`` DID: a port and an SCID.
_WEB_PORT = re.compile(r"[1-9][0-9]{0,4}")
_WEB_SCID = re.compile(r"[1-9A-HJ-NP-Za-km-z]{46}")


def _label_problem(label: str) -> Optional[str]:
    """What is wrong with one label of a ``did:web`` domain, or None."""
    if not label:
        return "its domain has an empty part"
    if "%" in label:
        return "its domain holds an escape such as %2E"
    odd = re.search(r"[^a-z0-9-]", label)
    if odd:
        return f'its domain holds "{odd.group()}"'
    if label[0] == "-" or label[-1] == "-":
        return 'a part of its domain starts or ends with "-"'
    if len(label) > 63:
        return "a part of its domain is longer than 63 characters"
    return None


def _web_did_problem(parts: List[str], at: int) -> Optional[str]:
    """What keeps a ``did:web`` or ``did:webvh`` DID, split at its ``:`` with
    its domain at ``at``, from the form a caller can present, in a few words,
    or None. That form is: a domain of lower-case letter, digit and hyphen
    labels that is not an IP address, then an optional ``%3A`` and a port
    from 1 to 65535, then path segments of letters, digits, ``.``, ``_`` and
    ``-`` that are not ``.`` or ``..``. A ``did:webvh`` also has its
    46-character SCID, and a domain of two labels or more that does not end
    in ``localhost``."""
    domain, _, port = re.sub(r"%3[Aa]", "%3a", parts[at]).partition("%3a")
    if port and (not _WEB_PORT.fullmatch(port) or int(port) > 65535):
        return "its port is not a number from 1 to 65535 with no 0 in front"
    if len(domain) > 253:
        return "its domain is longer than 253 characters"
    labels = domain.split(".")
    for label in labels:
        problem = _label_problem(label)
        if problem:
            return problem
    if labels[-1].isdigit() or _ipv4(labels) is not None:
        return "its domain is an IP address or ends in a number"
    if at == 3 and not _WEB_SCID.fullmatch(parts[2]):
        return "it has no 46-character SCID before its domain"
    if at == 3 and len(labels) < 2:
        return "its domain has one part only"
    if at == 3 and labels[-1] == "localhost":
        return "its domain ends in localhost"
    for part in parts[at + 1 :]:
        odd = re.search(r"[^A-Za-z0-9._-]", part)
        if not part:
            return 'it has an empty part between two ":"'
        if odd:
            return f'a part of its path holds "{odd.group()}"'
        if part in (".", ".."):
            return 'a part of its path is "." or ".."'
    return None


def _with_hint(problem: str, shown: str) -> str:
    """``problem``, and the DID to write instead when that one would load."""
    if block_did_problem(shown) is None:
        return f"{problem}; write {shown}"
    return problem


def block_did_problem(did: Any) -> Optional[str]:
    """What is wrong with the DID of a block that has an ``except``, when no
    caller's DID can match it, or None. Its excepts would then hold for
    nobody. A caller's DID is ``did:``, a method in lower case, ``:`` and
    printable ASCII with no space, holds no ``#`` or ``?`` (those make a DID
    URL) and does not end in ``:``. A ``did:web`` or ``did:webvh`` names its
    domain in lower case, with no dot at its end, and is in the form
    :func:`_web_did_problem` reads. An escape such as ``%3A`` stays as it
    is. The words name the DID to write instead only when that one loads.
    ``"*"``, the block for every caller, is no DID and is fine."""
    if not isinstance(did, str) or did == ANY:
        return None
    if not _BLOCK_DID.fullmatch(did):
        return (
            "is not written as a DID: did:, a method in lower case, :, and then no space, "
            "so no caller's DID matches it"
        )
    cut = min((at for at in (did.find("#"), did.find("?")) if at >= 0), default=-1)
    if cut >= 0:
        problem = f'is a DID URL, as it holds "{did[cut]}", so no caller\'s DID matches it'
        return _with_hint(problem, did[:cut].rstrip(":"))
    if did.endswith(":"):
        return _with_hint('ends in ":", so no caller\'s DID matches it', did.rstrip(":"))
    parts = did.split(":")
    at = {"web": 2, "webvh": 3}.get(parts[1]) if len(parts) > 1 else None
    if at is None:
        return None
    if len(parts) <= at:
        return (
            f"is not a did:{parts[1]} DID a caller can present, as it needs both a "
            "46-character SCID and a domain, "
            "so no caller's DID matches it"
        )
    pieces = re.split(r"(%[0-9A-Fa-f]{2})", parts[at])
    lower = "".join(p if i % 2 else p.translate(_ASCII_LOWER) for i, p in enumerate(pieces))
    domain = re.sub(r"\.+((?:%3[Aa][0-9]*)?)$", r"\1", lower)
    if domain == parts[at]:
        cause = _web_did_problem(parts, at)
        if cause is None:
            return None
        return (
            f"is not a did:{parts[1]} DID a caller can present, as {cause}, "
            "so no caller's DID matches it"
        )
    shown = ":".join([*parts[:at], domain, *parts[at + 1 :]])
    if domain != lower:
        return _with_hint(
            "has a dot at the end of its domain, so no caller's DID matches it", shown
        )
    return _with_hint(
        "has an upper-case letter in its domain, so no caller's DID matches it", shown
    )


# ---------------------------------------------------------------------------
# Rule sets
# ---------------------------------------------------------------------------


@dataclass
class RuleSet:
    """Parsed rules. A RuleSet that failed to load denies everything."""

    by_did: Dict[str, List[Rule]] = field(default_factory=dict)
    malformed_reason: Optional[str] = None
    #: True when the policy has a ``rules`` section, even an empty one. A
    #: policy with one allows only what its rules allow; one without has no
    #: rules to apply (see ``vouch.verify``).
    written: bool = field(default=False, compare=False)
    #: Entries with an ``except`` list kept from the set this one was made
    #: from (``Policy.rules_naming``), by DID, so a fence holds wherever a
    #: check names its block. The entries in ``by_did`` count as well, also
    #: ones added after the set was made (see :meth:`fence_map`).
    fences: Dict[str, List[Rule]] = field(default_factory=dict)

    def fence_map(self) -> Dict[str, List[Rule]]:
        """Every entry with an ``except`` list, by DID: those kept in
        ``fences`` and those in ``by_did``, each once."""
        out: Dict[str, List[Rule]] = {}
        seen: Set[Tuple[str, int]] = set()
        for source in (self.fences, self.by_did):
            for did, rules in source.items():
                kept = out.setdefault(did, [])
                for rule in rules:
                    if rule.excepts and (did, id(rule)) not in seen:
                        seen.add((did, id(rule)))
                        kept.append(rule)
        return {did: rules for did, rules in out.items() if rules}

    @property
    def ok(self) -> bool:
        return self.malformed_reason is None

    @property
    def present(self) -> bool:
        """True when there are rules to apply: a ``rules`` section was
        written, rules were added in code, or they failed to load (and so
        allow nothing). Only an empty ``RuleSet()`` means "no rules"."""
        return self.written or bool(self.by_did) or not self.ok

    @property
    def has_excepts(self) -> bool:
        """Whether any entry has an ``except`` list."""
        return bool(self.fence_map())

    def check(
        self,
        did: str,
        action: str,
        target: str,
        resource: str,
        chain: Optional[Sequence[str]] = None,
        *,
        any_host: bool = False,
    ) -> RuleDecision:
        """Decide one call. The caller's own block and the ``"*"`` block are
        both consulted; any allow wins, unless an ``except`` covers the call.

        An entry's ``except`` patterns refuse what they cover, whatever any
        entry allows (see :meth:`fence_hit`). ``chain`` is the DIDs of the
        caller's delegation chain, root first, or ``()`` for a caller that has
        none: their blocks add their excepts and nothing else. Left out, the
        chain is not known, and the excepts of every block hold. A fenced call
        gets ``resource outside scope``, as any call outside what is allowed
        does; only ``fence`` on the decision names the entry. ``any_host``:
        the caller picked the web address's host, as a web guard reads it
        from the Host header, so an ``except`` covers its path on every host.

        Raises:
          TypeError: ``chain`` is one string, not a list of DIDs.
        """
        _check_chain(chain)
        if self.malformed_reason is not None:
            return RuleDecision(False, REASON_MALFORMED_RULES)

        normalised = normalize_resource(resource)
        if normalised is None:
            return RuleDecision(False, REASON_INVALID_RESOURCE)

        rules = list(self.by_did.get(did, ())) if did != ANY else []
        rules += self.by_did.get(ANY, [])
        if not rules:
            return RuleDecision(False, REASON_UNKNOWN_DID)

        # Track whether anything matched action+target, so the caller can be
        # told the difference between "you may not do this" and "you may do
        # this, but not there".
        act_matched = False
        for rule in rules:
            if not rule.matches_act(action, target):
                continue
            act_matched = True
            if resource_matches(rule.resource, normalised):
                hit = self._fence_hit(did, action, target, resource, chain, False, any_host)
                if hit is not None:
                    return RuleDecision(
                        False,
                        REASON_RESOURCE_OUTSIDE_SCOPE,
                        fence=hit[0],
                        not_plain=hit[1] is not None,
                        plain_problem=hit[1],
                    )
                return RuleDecision(True, ALLOWED, rule.id, rule.tier)

        if act_matched:
            return RuleDecision(False, REASON_RESOURCE_OUTSIDE_SCOPE)
        return RuleDecision(False, REASON_NO_MATCHING_RULE)

    def strictest_tier(
        self,
        own: Optional[str],
        action: str,
        target: str,
        resource: str,
        chain: Sequence[str],
        default: str,
    ) -> str:
        """The tier of an allowed call: ``own``, the caller's, or a stricter
        one that the policy asks of an agent in its ``chain``. An agent whose
        own block names a tier for this call keeps it when it hands the call
        on. ``*`` blocks are left out: they say nothing of an agent of the
        chain that they do not say of the caller. None stands for
        ``default``. New in 5.1.0."""
        _check_chain(chain)
        blocks = [
            {
                "did": did,
                "allow": [
                    {"action": r.action, "target": r.target, "resource": r.resource, "tier": r.tier}
                    for r in self.by_did[did]
                ],
            }
            for did in dict.fromkeys(chain)
            if did != ANY and did in self.by_did
        ]
        if not blocks:
            return own or default
        from vouch import _corecall

        request = {
            "fn": "strictestTier",
            "blocks": blocks,
            "own": own or None,
            "action": action,
            "target": target,
            "resource": resource,
            "chain": [block["did"] for block in blocks],
            "default": default,
        }
        return str(_corecall.call("policy_rules", request)["tier"])

    def fence_hit(
        self,
        did: str,
        action: str,
        target: str,
        resource: str,
        chain: Optional[Sequence[str]] = None,
        *,
        under: bool = False,
        any_host: bool = False,
    ) -> Optional[Tuple[str, bool]]:
        """``(entry id, not plain)`` for an entry whose ``except`` covers
        ``resource``, else None. With ``under``, also one that covers
        anything under it, for a grant that would cover all of it. ``not
        plain`` is True when the resource is refused because it is not in
        a strict form (see :func:`strict_problem`), which that entry's
        ``except`` needs, and False when the ``except`` covers it.

        An ``except`` holds in the caller's block, the ``"*"`` block and the
        block of every DID in ``chain`` (see :meth:`check`), for a call the
        entry's own action and target cover. Left out, the chain is not known
        and every block's hold, the caller's and ``"*"`` first and then the
        rest by DID, so the same entry is named in every language. Where one
        holds, the resource as sent must be in a strict form (see
        :func:`strict_problem`); one that is not counts as fenced.
        ``any_host`` is as in :meth:`check`.

        Raises:
          TypeError: ``chain`` is one string, not a list of DIDs.
        """
        hit = self._fence_hit(did, action, target, resource, chain, under, any_host)
        return None if hit is None else (hit[0], hit[1] is not None)

    def _fence_hit(
        self,
        did: str,
        action: str,
        target: str,
        resource: str,
        chain: Optional[Sequence[str]],
        under: bool,
        any_host: bool,
    ) -> Optional[Tuple[str, Optional[str]]]:
        """:meth:`fence_hit` as ``(entry id, why not plain)``, the second None
        when the ``except`` covers the call."""
        _check_chain(chain)
        fences = self.fence_map()
        names = dict.fromkeys((did, ANY, *(sorted(fences) if chain is None else chain)))
        entries = [
            rule
            for name in names
            for rule in fences.get(name, ())
            if rule.matches_act(action, target)
        ]
        if not entries:
            return None
        normalised = None if strict_problem(resource, any_host) else normalize_resource(resource)
        if normalised is None:
            return entries[0].id, STRICT_FORM
        call, *others = _readings(_fence_parts(normalised, False))
        for rule in entries:
            for pattern in rule.excepts:
                for fence in _fences(pattern):
                    # A path's other readings are addresses: an address fence
                    # is held against those. A web guard picks the host of
                    # the call itself only, so any_host holds for it alone.
                    address = fence[0].endswith("://")
                    read = [r for r in others if r[0].endswith("://") == address]
                    if _fence_covers(fence, call, under, any_host) or any(
                        _fence_covers(fence, reading, under) for reading in read
                    ):
                        return rule.id, None
        return None


def _check_chain(chain: Any) -> None:
    """Refuse a chain given as one string: its letters would be read as the
    DIDs, and no block would be named.

    Raises:
      TypeError: ``chain`` is a string or bytes.
    """
    if isinstance(chain, (str, bytes, bytearray)):
        raise TypeError("chain must be a list of DIDs, not one string")


def _deny_all(reason: str) -> RuleSet:
    logger.error("Vouch Protocol rules: denying all calls - %s", reason)
    return RuleSet(malformed_reason=reason, written=True)


def load_policy_rules(blocks: Any, *, default_target: Optional[str] = None) -> RuleSet:
    """The ``rules`` section of a policy: a list of ``{"did", "allow"}``
    blocks. An entry without ``target`` takes ``default_target``.

    Raises:
      RuleError: the section is malformed. A policy that does not load stops
        the component, so nothing here degrades to deny-all silently.
    """
    if not isinstance(blocks, list):
        raise RuleError("rules must be a list")
    rules = _parse_blocks(
        blocks, default_target=default_target, where_prefix="rules", strict_did=True
    )
    rules.written = True
    return rules


def load_rules(document: Any, *, source: str = "<memory>") -> RuleSet:
    """Build a RuleSet from a stand-alone rules document
    (``{"version": 2, "deny_default": true, "rules": [...]}``).

    Any structural problem yields a deny-all RuleSet rather than raising.
    """
    try:
        return _load_rules_strict(document, source=source)
    except RuleError as exc:
        return _deny_all(f"{source}: {exc}")
    except Exception as exc:  # unknown shape - still deny
        return _deny_all(f"{source}: unexpected error reading rules: {exc}")


def _load_rules_strict(document: Any, *, source: str) -> RuleSet:
    if not isinstance(document, dict):
        raise RuleError("rules document must be a mapping")
    version = document.get("version")
    if version != 2:
        raise RuleError(f"unsupported rules version {version!r}; this loader reads version 2")
    if document.get("deny_default", True) is not True:
        raise RuleError("deny_default must be true; there is no allow-by-default mode")
    raw_rules = document.get("rules")
    if raw_rules is None:
        raw_rules = []
    if not isinstance(raw_rules, list):
        raise RuleError("rules must be a list")
    rules = _parse_blocks(raw_rules, default_target=None, where_prefix="rules", strict_did=False)
    # A rules document is rules, even with none in it: it allows nothing.
    rules.written = True
    return rules


def _parse_blocks(
    raw_rules: List[Any], *, default_target: Optional[str], where_prefix: str, strict_did: bool
) -> RuleSet:
    by_did: Dict[str, List[Rule]] = {}
    for block_index, block in enumerate(raw_rules):
        at = f"{where_prefix}[{block_index}]"
        if not isinstance(block, dict):
            raise RuleError(f"{at} must be a mapping")
        unknown = set(block) - {"did", "allow"}
        if unknown:
            raise RuleError(f"{at} has unknown keys: {sorted(unknown)}")
        did = block.get("did")
        if not isinstance(did, str) or not did:
            raise RuleError(f"{at}.did must be a non-empty string")
        if strict_did and did != ANY and not did.startswith("did:"):
            raise RuleError(f'{at}.did must be a DID or "*"')
        allow = block.get("allow")
        if not isinstance(allow, list):
            raise RuleError(f"{at}.allow must be a list")
        if any(isinstance(entry, dict) and "except" in entry for entry in allow):
            problem = block_did_problem(did)
            if problem is not None:
                raise RuleError(f"{at}.did {problem}")

        parsed: List[Rule] = []
        for entry_index, entry in enumerate(allow):
            where = f"{at}.allow[{entry_index}]"
            if not isinstance(entry, dict):
                raise RuleError(f"{where} must be a mapping")
            unknown = set(entry) - _RULE_KEYS
            if unknown:
                # A typo like 'resourse' must not become an allow-anything
                # rule by having its constraint silently ignored.
                raise RuleError(f"{where} has unknown keys: {sorted(unknown)}")
            values = dict(entry)
            if "target" not in values and default_target is not None:
                values["target"] = default_target
            elif "target" not in values:
                raise RuleError(f"{where} has no target and the policy has no top-level target")
            for required in ("action", "target", "resource"):
                value = values.get(required)
                if not isinstance(value, str) or not value:
                    raise RuleError(f"{where}.{required} must be a non-empty string")
            rule_id = values.get("id", "")
            if not isinstance(rule_id, str):
                raise RuleError(f"{where}.id must be a string")
            tier = values.get("tier")
            if tier is not None and tier not in TIERS:
                raise RuleError(f"{where}.tier must be one of {', '.join(TIERS)}")
            resource = normalize_pattern(values["resource"])
            excepts: Tuple[str, ...] = ()
            if "except" in values:
                problem = except_list_problem(values["except"])
                if problem is not None:
                    raise RuleError(f"{where}.except {problem}")
                patterns = []
                for except_index, pattern in enumerate(values["except"]):
                    try:
                        patterns.append(normalize_except(pattern, resource))
                    except RuleError as exc:
                        raise RuleError(f"{where}.except[{except_index}] {exc}") from exc
                excepts = tuple(patterns)
            parsed.append(
                Rule(
                    action=values["action"],
                    target=values["target"],
                    resource=resource,
                    id=rule_id or f"{did}#{entry_index}",
                    tier=tier,
                    excepts=excepts,
                )
            )
        by_did.setdefault(did, []).extend(parsed)
    return RuleSet(by_did=by_did)


def load_rules_file(path: Union[str, Path]) -> RuleSet:
    """Load a stand-alone v2 rules file. JSON and YAML are both accepted.

    A missing, unreadable or unparseable file denies everything, loudly. This
    never raises, whatever the file holds.
    """
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except FileNotFoundError:
        return _deny_all(f"rules file not found: {p}")
    except OSError as exc:
        return _deny_all(f"rules file could not be read: {p}: {exc}")
    except ValueError:
        return _deny_all(f"{p}: the rules file is not UTF-8 text")

    document, error = _parse_document(text, p)
    if error is not None:
        return _deny_all(error)
    return load_rules(document, source=str(p))


def _refuse_json_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _parse_json(text: str) -> Any:
    """``json.loads`` without NaN or Infinity, which JSON does not have."""
    return json.loads(text, parse_constant=_refuse_json_constant)


_YAML_LOADER: Optional[type] = None


def _yaml_loader() -> type:
    """A safe YAML loader for the rules dialect every loader shares.

    The YAML 1.2 core schema: only true/false (any case form) are booleans,
    so ``yes`` and ``on`` are strings; integers are decimal, 0o octal or 0x
    hex, so ``1:30`` is a string; nothing is a timestamp, so a date is a
    string. Anchors, aliases and merge keys are refused, and so is a key
    that appears twice in one mapping.

    Raises:
      ImportError: PyYAML is not installed.
    """
    global _YAML_LOADER
    if _YAML_LOADER is not None:
        return _YAML_LOADER

    import yaml
    from yaml.composer import ComposerError
    from yaml.constructor import ConstructorError

    class _CoreLoader(yaml.SafeLoader):
        def compose_node(self, parent: Any, index: Any) -> Any:
            event = self.peek_event()
            if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None:
                raise ComposerError(
                    None, None, "anchors and aliases are not allowed", event.start_mark
                )
            return super().compose_node(parent, index)

        def construct_mapping(self, node: Any, deep: bool = False) -> Any:
            if isinstance(node, yaml.MappingNode):
                seen: List[Any] = []
                for key_node, _value_node in node.value:
                    key = self.construct_object(key_node, deep=True)
                    if key in seen:
                        raise ConstructorError(
                            None, None, "a key appears twice in one mapping", key_node.start_mark
                        )
                    seen.append(key)
            return super().construct_mapping(node, deep=deep)

        def construct_core_int(self, node: Any) -> int:
            value = str(self.construct_scalar(node))
            sign = -1 if value.startswith("-") else 1
            body = value[1:] if value[:1] in ("-", "+") else value
            if body.startswith("0o"):
                return sign * int(body[2:], 8)
            if body.startswith("0x"):
                return sign * int(body[2:], 16)
            return sign * int(body, 10)

    _CoreLoader.yaml_implicit_resolvers = {}
    _CoreLoader.add_implicit_resolver(
        "tag:yaml.org,2002:bool",
        re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
        list("tTfF"),
    )
    _CoreLoader.add_implicit_resolver(
        "tag:yaml.org,2002:int",
        re.compile(r"^(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$"),
        list("-+0123456789"),
    )
    _CoreLoader.add_implicit_resolver(
        "tag:yaml.org,2002:float",
        re.compile(
            r"^(?:[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?"
            r"|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$"
        ),
        list("-+0123456789."),
    )
    _CoreLoader.add_implicit_resolver(
        "tag:yaml.org,2002:null",
        re.compile(r"^(?:~|null|Null|NULL|)$"),
        ["~", "n", "N", ""],
    )
    _CoreLoader.add_constructor("tag:yaml.org,2002:int", _CoreLoader.construct_core_int)
    _YAML_LOADER = _CoreLoader
    return _CoreLoader


def _parse_yaml(text: str) -> Any:
    import yaml

    return yaml.load(text, Loader=_yaml_loader())  # noqa: S506 - a SafeLoader subclass


def _parse_document(text: str, path: Path) -> Tuple[Any, Optional[str]]:
    """Parse JSON or YAML. Returns (document, error_message).

    Never raises: a document nested too deeply to parse (RecursionError), one
    too large to hold (MemoryError) or anything else unparseable is an error
    message, which denies every call.
    """
    suffix = path.suffix.lower()
    try:
        if suffix in (".yaml", ".yml"):
            try:
                import yaml  # noqa: F401
            except ImportError:
                return None, (
                    f'{path}: YAML rules need PyYAML: pip install "vouch-protocol[yaml]" '
                    "(or write the rules as JSON)"
                )
            try:
                return _parse_yaml(text), None
            except (RecursionError, MemoryError):
                raise
            except Exception as exc:  # noqa: BLE001 - any YAML problem denies all
                return None, f"{path}: invalid YAML: {exc}"

        try:
            return _parse_json(text), None
        except (RecursionError, MemoryError):
            raise
        except ValueError as json_exc:
            # A .json suffix is a clear declaration of intent; anything else
            # might be YAML with an unusual name, so try that before giving up.
            if suffix == ".json":
                return None, f"{path}: invalid JSON: {json_exc}"
            try:
                return _parse_yaml(text), None
            except ImportError:
                return None, f"{path}: invalid JSON: {json_exc}"
            except (RecursionError, MemoryError):
                raise
            except Exception as yaml_exc:  # noqa: BLE001 - any YAML problem denies all
                return None, f"{path}: parsed as neither JSON ({json_exc}) nor YAML ({yaml_exc})"
    except RecursionError:
        return None, f"{path}: the rules document is nested too deeply"
    except MemoryError:
        return None, f"{path}: the rules document is too large"
