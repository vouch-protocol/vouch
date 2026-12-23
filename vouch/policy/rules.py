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
- matching is case-sensitive.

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
- its query or fragment, everything from the first ``?`` or ``#``, stays on
  the path segment before it, or is a segment of its own after a ``/`` or
  right after the host, so ``**`` never reaches into it and its text never
  stands in for a segment. Inside it ``*`` covers one value: it stops at
  ``/``, ``\\``, ``&``, ``#`` and their encoded forms, and an empty piece
  matches only an empty piece. A ``**`` that ends a rule's query or fragment
  stands for the rest of it. A segment that is only a query or fragment
  matches ``**``, or a rule segment that starts with the same ``?`` or ``#``;
- a ``.`` or ``..`` part in its host or path, or between slashes in its query
  or fragment, also when written ``%2e``, ``%2f`` or ``%5c``, makes it
  unusable. So does a backslash anywhere, or ``%2f``, ``%5c``, ``%3f`` or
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
that holds a ``?``, ``#`` (plain or encoded), ``@`` or backslash before the
next ``/``, as in ``proxy/https://a?b/x``. A rule written that way does not
load, as no name could match it.

Everywhere, a part counts as ``.`` or ``..`` when it is one up to its first
``;`` (plain or written ``%3b``) and without the spaces and tabs at its end,
as in ``..;`` or ``.. ``. The look-alikes U+FF0E, U+2024 and U+FE52 count as
``.``, U+2025 as ``..``, and U+FF0F, U+FF3C, U+2215, U+2044 and U+29F8 as
``/``, because some tools turn them into those characters.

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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from vouch.policy import _host_letters

logger = logging.getLogger(__name__)

__all__ = [
    "RuleDecision",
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

_RULE_KEYS = {"id", "action", "target", "resource", "tier"}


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

    def __bool__(self) -> bool:
        return self.allow


@dataclass(frozen=True)
class Rule:
    """One allow entry. ``action`` and ``target`` match exactly (or ``*``);
    ``resource`` globs."""

    action: str
    target: str
    resource: str
    id: str = ""
    tier: Optional[str] = None

    def matches_act(self, action: str, target: str) -> bool:
        return (self.action == ANY or self.action == action) and (
            self.target == ANY or self.target == target
        )


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------


def _has_control_chars(value: str) -> bool:
    return any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in value)


#: What a server may read as a ``/``, a ``.`` or a ``;`` once it has the
#: resource: a backslash, the percent-encoded forms, and the dots and slashes
#: that some tools turn into plain ones (fullwidth, one dot leader, two dot
#: leader, small full stop, division slash, fraction slash, big solidus,
#: fullwidth backslash).
_DISGUISED = re.compile(
    "\\\\|%2[ef]|%5c|%3b|[\uff0e\u2024\ufe52\u2025\uff0f\uff3c\u2215\u2044\u29f8]", re.IGNORECASE
)
_DISGUISED_AS = {"%2e": ".", "%2f": "/", "%5c": "/", "%3b": ";", "\\": "/", "\u2025": ".."}
_DISGUISED_AS.update(dict.fromkeys("\uff0e\u2024\ufe52", "."))
_DISGUISED_AS.update(dict.fromkeys("\uff0f\uff3c\u2215\u2044\u29f8", "/"))

#: The characters read as a space: the space, and the Unicode spaces that
#: look like one.
_SPACES = " \u00a0\u1680\u2000-\u200b\u2028\u2029\u202f\u205f\u3000\ufeff"

#: One of those spaces.
_A_SPACE = re.compile(f"[{_SPACES}]")

#: Spaces and tabs at the end of a part, which some tools drop.
_TRAILING_SPACE = re.compile(f"[\t{_SPACES}]+$")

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

#: A scheme anywhere in a name, as in "proxy/https://...".
_SCHEME_IN_NAME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]+:[/\\]")

#: A scheme in a name followed by a host that holds a "?", "#", "@" or "\"
#: before the next "/": a URL reader would read less of it as the host.
_ODD_HOST_IN_NAME = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]+:[/\\]+)[^/]*?([?#@\\]|%3f|%23)", re.IGNORECASE
)

#: The schemes a URL client fetches. Their addresses have a host and no user
#: name; only ``file:`` may leave the host empty.
_FETCHED = frozenset({"http", "https", "ws", "wss", "ftp", "file"})

#: What a web address's host name holds besides letters of other scripts.
_HOST_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_~")

#: What the user name before a host may hold, with at most one ":".
_USER_CHARACTERS = _HOST_CHARACTERS | {":"}

#: Where a ``*`` stops inside a query or fragment: "/", "\", "&", "#" and
#: their percent-encoded forms.
_IN_A_QUERY = re.compile(r"(/|\\|&|#|%2f|%5c|%26|%23)", re.IGNORECASE)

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


def _shown(text: str) -> str:
    """``text`` as a server may read it once it decodes ``%2e``, ``%2f``,
    ``%5c``, ``%3b``, a backslash and the look-alike dots and slashes."""
    return _DISGUISED.sub(lambda m: _DISGUISED_AS[m.group(0).lower()], text)


#: The look-alike dots, as plain ones.
_LOOK_ALIKE_DOTS = str.maketrans({"\uff0e": ".", "\u2024": ".", "\ufe52": ".", "\u2025": ".."})


def _is_dot(piece: str) -> bool:
    """Whether a part is ``.`` or ``..`` up to its first ``;`` and without
    the spaces or tabs at its end, as some servers read ``..;`` and ``.. ``.
    A look-alike dot counts as a dot."""
    cut = _TRAILING_SPACE.sub("", piece.split(";", 1)[0])
    return cut.translate(_LOOK_ALIKE_DOTS) in (".", "..")


def _has_a_dot_part(text: str) -> bool:
    """True when ``text`` holds a ``.`` or ``..`` part between ``/`` or
    ``\\``, plain, encoded or written with look-alikes. ``?v=1.2`` holds
    none."""
    return any(_is_dot(piece) for piece in _shown(text).split("/"))


def _url_tail(value: str) -> str:
    """The query or fragment of a web address, from its first ``?`` or
    ``#``. Empty when there is none or ``value`` is not a web address."""
    return _split_tail(value)[1] if _url_start(value) else ""


def _url_parts(value: str) -> Tuple[str, str, str, List[str], str]:
    """A web address as ``(start, host, path, path segments, tail)``. The
    path starts at the first ``/`` after the host and ends before the tail."""
    start = _url_start(value)
    rest, tail = _split_tail(value[start:])
    cut = rest.find("/")
    host, path = (rest, "") if cut < 0 else (rest[:cut], rest[cut:])
    return value[:start], host, path, [s for s in path.split("/") if s], tail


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
    for character in authority:
        if character == "%":
            return (
                'it holds "%" before its path; write the host and any user name as plain '
                "text, with no zone id, or name a local socket with a plain name rule, such "
                "as unix/var/run/docker.sock"
            )
        if _A_SPACE.match(character):
            return "its host holds a space; take it out"
    fetched = scheme in _FETCHED
    host = authority
    if "@" in authority:
        if fetched:
            return f'"{scheme}:" takes no user name before the host; write {scheme}://host/path'
        user, _, host = authority.partition("@")
        if "@" in host:
            return 'it holds a second "@" before its path, so no rule can allow it'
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
    if not host:
        if fetched and scheme != "file":
            return f'"{scheme}:" needs a host; write {scheme}://host/path'
        return None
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
    return None


def _method_and_scheme(start: str) -> Tuple[str, str]:
    """The method word (or "") and the scheme, in lower case, of a web
    address's start."""
    words = start[:-3].split(" ")
    return (words[0] if len(words) == 2 else ""), words[-1].lower()


def _url_problem(value: str, pattern: bool = False) -> Optional[str]:
    """What breaks a web address's one form, in a few words, or None: a
    ``*`` for its method in a call, a backslash anywhere, a space at its end
    or before a last ``/``, a host out of its form (see :func:`_host_problem`),
    or a ``//`` or an encoded ``/``, ``\\``, ``?`` or ``#`` in its path."""
    start, host, path, _parts, tail = _url_parts(value)
    method, scheme = _method_and_scheme(start)
    if not pattern and method.startswith("*"):
        return "a call names its method"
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
    segments, then the tail as it was written, after a ``/`` when one stood
    before it."""
    joined = start + host + "".join("/" + part for part in parts)
    if tail and path.endswith("/"):
        joined += "/"
    return joined + tail


def _segments(value: str) -> List[str]:
    """The segments of a normalised resource or pattern. In a web address the
    host is a segment, also when empty, and the tail is never split: it stays
    on the path segment before it, or is a segment of its own after a ``/`` or
    right after the host. A rule's ``**`` host is a ``*`` and a ``**``, so it
    takes a host first. Anything else splits at every ``/``."""
    if not _url_start(value):
        return value.split("/")
    start, host, path, parts, tail = _url_parts(value)
    segments = [start[:-2], *(["*", "**"] if host == "**" else [host]), *parts]
    if tail:
        if parts and not path.endswith("/"):
            segments[-1] += tail
        else:
            segments.append(tail)
    return segments


def _hides_a_climb(value: str) -> bool:
    """True when a name holds a ``.`` or ``..`` segment that only shows once a
    server decodes it, such as ``%2e%2e/``, ``..%2f``, ``..\\`` or the
    look-alikes ``\uff0e\uff0e\uff0f``. The name
    counts whole, split at every ``/``, ``?`` and ``#``, plain or encoded, so
    a hidden one is found wherever it sits."""
    for segment in re.split(r"[/?#]|%3f|%23", value, flags=re.IGNORECASE):
        shown = _shown(segment)
        if shown != segment and any(_is_dot(piece) for piece in shown.split("/")):
            return True
    return False


def _name_out_of_form(value: str) -> bool:
    """Whether a name that is not a web address is unusable: it starts like a
    web address, hides a ``.`` or ``..`` part, has one written another way
    (see :func:`_is_dot`) or after its first ``?`` or ``#``, holds a
    ``scheme:/`` and a ``.`` or ``..`` part anywhere, or holds a ``scheme:/``
    and then a host with a ``?``, ``#``, ``@`` or backslash in it."""
    if _URL_LIKE.match(value) or _hides_a_climb(value) or _ODD_HOST_IN_NAME.search(value):
        return True
    if any(_is_dot(part) and part not in (".", "..") for part in value.split("/")):
        return True
    mark = _MARK.search(value)
    if mark is not None and _has_a_dot_part(value[mark.start() :]):
        return True
    return bool(_SCHEME_IN_NAME.search(value)) and any(
        _is_dot(piece) for piece in re.split(r"[/\\?#]", value)
    )


def normalize_resource(value: Any) -> Optional[str]:
    """Normalise a resource string for matching, or return None if unusable.

    Lexical only: no filesystem access and no symlink resolution, because this
    is a policy string rather than a path on disk. A server that maps a resource
    onto a real path MUST additionally confine that path to its own root;
    symlinks are outside what this can see.

    A web address keeps its query or fragment, from the first ``?`` or ``#``,
    as it was written, and its path has no ``.`` or ``..`` part to resolve.

    Returns None (meaning "invalid, deny") for a non-string, an empty string,
    control characters, a path that climbs above its root, text that starts
    like a web address but is not in its one form, a web address with a ``.``
    or ``..`` part, or a name that is unusable as the module docstring says.
    """
    if not isinstance(value, str) or not value:
        return None
    if _has_control_chars(value):
        return None
    if _url_start(value):
        if _url_problem(value) is not None:
            return None
        start, host, path, parts, tail = _url_parts(value)
        if any(_has_a_dot_part(part) for part in [host, *parts, tail]):
            return None
        return _join_url(start, host, path, parts, tail)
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
    'it has a part that reads as "." or "..", such as "..;" or ".. "; no request with '
    "such a part is allowed, so leave it out"
)
_NOT_A_WHOLE_PART = 'it has a "**" inside a part; write "*" there, or "**" alone between "/"'
_STAR_BEFORE_TAIL = 'it has a "**" right before its query or fragment; write "*" there'
_STAR_IN_TAIL = 'it has a "**" inside its query or fragment; "**" may only end it'


def _refused(value: str, reason: str) -> RuleError:
    """The error for a resource pattern that does not load, with its reason."""
    return RuleError(f"resource pattern {value!r} does not load: {reason}", reason)


def normalize_pattern(value: Any) -> str:
    """Normalise a rule's resource pattern. Raises RuleError if unusable.

    Deliberately stricter than :func:`normalize_resource`: a pattern containing
    ``.`` or ``..`` segments is a mistake in the rules file, not something to
    silently resolve, because the author's intent is ambiguous. In a web
    address the query or fragment is one piece, as in a resource, so ``**``
    cannot stand in one. One that ends in ``/**``, as ``vouch policy init``
    once wrote it, loads without that ``/**``, which allows less, and a
    warning says so once.
    """
    if not isinstance(value, str) or not value:
        raise RuleError("resource pattern must be a non-empty string")
    if _has_control_chars(value):
        raise _refused(value, "it holds a control character")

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
        segments = [host, *parts]
    elif _URL_LIKE.match(value):
        raise _refused(value, f"{_URL_FORM_SAID}, but {_start_problem(value)}")
    else:
        odd = _ODD_HOST_IN_NAME.search(value)
        if odd is not None:
            raise _refused(
                value,
                f'the host after "{odd.group(1)}" holds "{odd.group(2)}" before the next "/", '
                "so no call can match it",
            )
        segments, tail = [s for s in value.split("/") if s != ""], ""
        normalised = "/".join(segments)
    if not normalised:
        raise _refused(value, "it has nothing but slashes")
    # Counted at every '/', a query's too, as it always was.
    if len([s for s in normalised.split("/") if s]) > _MAX_PATTERN_SEGMENTS:
        raise RuleError(f"resource pattern has too many segments: {value!r}")

    for segment in segments:
        if segment in (".", ".."):
            raise _refused(value, _A_DOT_PART)
        if _is_dot(segment):
            raise _refused(value, _READS_AS_A_DOT)
        if "**" in segment and segment != "**":
            raise _refused(value, _NOT_A_WHOLE_PART)
    if _has_a_dot_part(tail):
        raise _refused(value, _A_DOT_PART)
    if tail and "**" in normalised[: len(normalised) - len(tail)].rsplit("/", 1)[-1]:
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
            normalised,
        )
    return normalised


# ---------------------------------------------------------------------------
# Glob matching
# ---------------------------------------------------------------------------


def segment_matches(pattern: str, text: str) -> bool:
    """Whether one part of a pattern, where ``*`` stands for any text, covers
    one part of a name. Not a regular expression: some patterns would take
    one very long."""
    return _piece_matches(pattern, text)


def _query_pieces(segment: str) -> List[str]:
    """A web address's segment as pieces and the marks between them. From its
    first ``?`` or ``#`` on, its query or fragment, it splits at ``/``,
    ``\\``, ``&``, ``#`` and their percent-encoded forms, and empty pieces
    stay."""
    head, tail = _split_tail(segment)
    if not tail:
        return [segment]
    pieces = _IN_A_QUERY.split(tail[1:])
    pieces[0] = head + tail[0] + pieces[0]
    return pieces


def _query_fits(pattern: str, text: str) -> bool:
    """Whether a web address's pattern segment covers a segment of a web
    address. Inside a query or fragment a ``*`` stops where
    :func:`_query_pieces` splits, an empty piece matches only an empty piece,
    and a ``**`` that ends the pattern's query or fragment stands for the
    rest of it, empty or not."""
    rest = bool(_split_tail(pattern)[1]) and pattern.endswith("**")
    mine = _query_pieces(pattern[:-2] if rest else pattern)
    theirs = _query_pieces(text)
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


def _host_fits(pattern: str, host: str) -> bool:
    """Whether a pattern's host covers a web address's host. A ``*`` never
    stands for an empty host and never reaches across an ``@``, and the user
    name before an ``@`` is compared exactly."""
    if not host or "@" in pattern or "@" in host:
        mine, at, name = pattern.partition("@")
        theirs, there, other = host.partition("@")
        return pattern == host or (
            bool(at and there and other) and mine == theirs and _piece_matches(name, other)
        )
    return _piece_matches(pattern, host)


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
    :func:`_host_fits`), and a segment that is only a query or fragment
    matches a pattern segment that starts with the same ``?`` or ``#``,
    never a bare ``*``."""
    if not url:
        return _piece_matches(pattern, segment)
    if place == 1:
        return _host_fits(pattern, segment)
    if segment[:1] in ("?", "#") and pattern[:1] != segment[:1]:
        return False
    return _query_fits(pattern, segment)


def _match_segments(pattern: Sequence[str], resource: Sequence[str], url: bool = False) -> bool:
    # A "**" takes as few segments as it can. When what follows it does not
    # fit, only the last "**" takes one more: an earlier one would gain nothing.
    at = place = 0
    last = took = -1  # the last "**", and where what follows it was tried
    while place < len(resource):
        if at < len(pattern) and pattern[at] == "**":
            last, took = at, place
            at += 1
        elif at < len(pattern) and _fits(pattern[at], resource[place], url, place):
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
    A pattern written as a web address matches only web addresses.
    """
    url = bool(_url_start(resource))
    if not url and _url_start(pattern):
        return False
    return _match_segments(_segments(pattern), _segments(resource), url)


# ---------------------------------------------------------------------------
# Rule sets
# ---------------------------------------------------------------------------


@dataclass
class RuleSet:
    """Parsed rules. A RuleSet that failed to load denies everything."""

    by_did: Dict[str, List[Rule]] = field(default_factory=dict)
    malformed_reason: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.malformed_reason is None

    def check(self, did: str, action: str, target: str, resource: str) -> RuleDecision:
        """Decide one call. The caller's own block and the ``"*"`` block are
        both consulted; any allow wins."""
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
                return RuleDecision(True, ALLOWED, rule.id, rule.tier)

        if act_matched:
            return RuleDecision(False, REASON_RESOURCE_OUTSIDE_SCOPE)
        return RuleDecision(False, REASON_NO_MATCHING_RULE)


def _deny_all(reason: str) -> RuleSet:
    logger.error("Vouch Protocol rules: denying all calls - %s", reason)
    return RuleSet(malformed_reason=reason)


def load_policy_rules(blocks: Any, *, default_target: Optional[str] = None) -> RuleSet:
    """The ``rules`` section of a policy: a list of ``{"did", "allow"}``
    blocks. An entry without ``target`` takes ``default_target``.

    Raises:
      RuleError: the section is malformed. A policy that does not load stops
        the component, so nothing here degrades to deny-all silently.
    """
    if not isinstance(blocks, list):
        raise RuleError("rules must be a list")
    return _parse_blocks(
        blocks, default_target=default_target, where_prefix="rules", strict_did=True
    )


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
    return _parse_blocks(raw_rules, default_target=None, where_prefix="rules", strict_did=False)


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
            parsed.append(
                Rule(
                    action=values["action"],
                    target=values["target"],
                    resource=normalize_pattern(values["resource"]),
                    id=rule_id or f"{did}#{entry_index}",
                    tier=tier,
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
