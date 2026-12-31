"""Finders: where key material sits in a text.

A finder reads a text and yields one :class:`Found` per key. It says where the
key is, and it carries fixed words to show in its place. A finder never hands
on a letter of the key, so nothing built from a ``Found`` can print one.

The forms are the ones this SDK writes and reads: a private JWK in any member
order, an identity file, a key file with its ``secretKeyMultibase`` members, a
private Multikey on its own, the PEM file ``vouch git init`` makes, and the
recovery shares of an identity.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
import logging
import re
import sys
import traceback
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Set, TextIO, Tuple

#: What is shown in place of a key.
HIDDEN = "[hidden]"


@dataclass(frozen=True)
class Found:
    """One key in a text.

    Attributes:
      start: where the match begins.
      end: where the match ends.
      label: what to show for it. Fixed words, never text from the file.
      secret: the start and end of the key itself.
      hash_ok: True when a hash of the match may be shown. It is True only
        for a full-size key that looks random, so nobody can find the key by
        hashing guesses.
    """

    start: int
    end: int
    label: str
    secret: Optional[Tuple[int, int]] = None
    hash_ok: bool = False


def looks_random(raw: Optional[bytes], written: str = "") -> bool:
    """True for a key of 32 bytes or more that no one could guess by its look.

    ``raw`` is the key in bytes and ``written`` is the same key in the letters
    it has in the file (base64url, base58 or base64). Both must look random. A
    key of repeated, counted or typed characters answers False, whether a
    person chose its bytes or typed its letters. A random key passes, but for
    about one in 500, which then shows no hash.
    """
    if raw is None or len(raw) < 32:
        return False
    head = raw[:64]
    steps = {(b - a) % 256 for a, b in zip(head, head[1:])}
    typed = sum(1 for byte in head if 0x20 <= byte < 0x7F)
    if len(set(head)) < 20 or len(steps) < 16 or typed * 4 >= len(head) * 3:
        return False
    return not written or _written_at_random(written)


#: The letters most words are made of.
_WORD_LETTERS = frozenset("etaoinshrETAOINSHR")


def _written_at_random(written: str) -> bool:
    """True when the letters of an encoded key are mixed the way chance mixes
    them: many different letters, in no run or pattern, with small and capital
    letters both there and neither far ahead, few marks between them, and no
    more of the letters words are made of than chance gives."""
    head = written[:64]
    size = len(head)
    steps = {ord(b) - ord(a) for a, b in zip(head, head[1:])}
    small = sum(1 for letter in head if "a" <= letter <= "z")
    capital = sum(1 for letter in head if "A" <= letter <= "Z")
    digits = sum(1 for letter in head if "0" <= letter <= "9")
    marks = size - small - capital - digits
    in_words = sum(1 for letter in head if letter in _WORD_LETTERS)
    return (
        size >= 40
        and len(set(head)) >= 20
        and len(steps) >= 20
        and size <= small * 10 <= size * 20 / 3
        and size <= capital * 10 <= size * 20 / 3
        and marks * 6 <= size
        and in_words * 2 <= size
    )


# --------------------------------------------------------------------
# Quoting. A key is found in JSON, in JSON held in a string (at any depth),
# in YAML, TOML, a settings line, Python and JavaScript, in a CSV cell (where
# each quote is written twice) and in a web address (where a quote is "%22").
# --------------------------------------------------------------------

_Q = r"(?:\"\"|\\{0,15}[\"'`]|&quot;|&\#(?:34|39|x22|x27);|\\{1,15}u002[27])"
_WS = r"(?:\s|\\{1,15}[nrt]){0,200}"
_SEP = _WS + r"(?::=|=>|[:=])" + _WS
_B58 = r"[1-9A-HJ-NP-Za-km-z]"
_B64U = r"[A-Za-z0-9_-]"

# Where a bare key may begin: not inside a longer word. In JSON held in a
# string, a line break before the key is written "\n".
_FREE = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))"
# Where the name of a member may begin: not inside a longer name. In JSON
# held in a string, a line break before the name is written "\n".
_MEMBER_START = r"(?:(?<![\w$])|(?<=\\[nrt]))"


def _b58_bytes(text: str) -> Optional[bytes]:
    from vouch.crypto.multikey import _b58decode

    try:
        return _b58decode(text)
    except ValueError:
        return None


def _b64u_bytes(text: str) -> Optional[bytes]:
    text = text.rstrip("=")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return None


# --------------------------------------------------------------------
# Private JWK
# --------------------------------------------------------------------

# A member is tried first. Then a quoted string on one line, with no escape
# and no other quote in it, is passed over whole, so a bracket inside it, as in
# "kid": "a}b", does not close the JWK around it. A string that holds quotes
# may hold a JWK, so it is read. So is a string that names the curve or holds
# quotes written for HTML, as in data-jwk="{&quot;crv&quot;: ...}".
_READ_IN_STRING = r"(?:ed25519|&quot;|&\#34;)"
_JWK_TOKEN_RE = re.compile(
    r"(?P<open>[(\[{])|(?P<close>[)\]}])"
    rf"|{_MEMBER_START}{_Q}?(?:"
    rf"(?P<crv>crv{_Q}?{_SEP}{_Q}?Ed25519(?!\w){_Q}?)"
    rf"|(?P<kty>kty{_Q}?{_SEP}{_Q}?OKP(?!\w){_Q}?)"
    rf"|(?P<d>d{_Q}?{_SEP}{_Q}?(?P<value>{_B64U}{{43,44}}=?)(?![A-Za-z0-9_=-]){_Q}?)"
    r")"
    rf"|(?P<string>\"(?![^\"\n]*{_READ_IN_STRING})[^\"'\\\n]*\""
    rf"|'(?![^'\n]*{_READ_IN_STRING})[^\"'\\\n]*')",
    re.IGNORECASE,
)
_HAS_D_RE = re.compile(rf"d{_Q}?{_SEP}{_Q}?{_B64U}{{43}}", re.IGNORECASE)
_PAIRS = {")": "(", "]": "[", "}": "{"}

#: How far apart the members of one JWK may be inside its brackets, and how
#: many lines apart where nothing encloses them (YAML, TOML).
_JWK_SPAN = 8192
_JWK_LINES = 10
#: The most letters before a member on its line where nothing encloses it.
_LINE_HEAD = 256
#: The line that opens a part of a diff.
_DIFF_RE = re.compile(r"^@@[ \n]", re.MULTILINE)


class _Frame:
    """The members seen directly inside one pair of brackets."""

    __slots__ = ("bracket", "crv", "kty", "d")

    def __init__(self, bracket: str) -> None:
        self.bracket = bracket
        self.crv: List[Tuple[int, int]] = []
        self.kty: List[Tuple[int, int]] = []
        self.d: List[Tuple[int, int, int, int]] = []


def _nearest(spans: List[Tuple[int, int]], at: int) -> Optional[Tuple[int, int]]:
    """The span that starts nearest to ``at``. ``spans`` is in order."""
    index = bisect_left(spans, (at, 0))
    near = spans[max(0, index - 1) : index + 1]
    return min(near, key=lambda span: abs(span[0] - at)) if near else None


def _same_block(text: str, low: int, high: int, diff: bool) -> bool:
    """True when the lines of one block hold both places, where no bracket
    does: YAML, TOML, settings, or a part of a diff. No line between them may
    step out of the block or start a new list item. ``diff`` is True when the
    text is a diff: each line then opens with a mark of one letter."""
    breaks = text.count("\n", low, high)
    if not breaks:
        return True
    if breaks > _JWK_LINES:
        return False
    # Only the start of the first line is read, so a long line costs little.
    # A line of YAML, TOML or settings is short.
    begin = text.rfind("\n", max(0, low - _LINE_HEAD - 1), low) + 1
    if not begin and low > _LINE_HEAD:
        return False
    lines = text[begin:high].split("\n")
    if diff and all(line[:1] in ("", "+", "-", " ") for line in lines):
        # The mark of an added, removed or unchanged line stands for a space.
        lines = [" " + line[1:] for line in lines]
    else:
        # The mark of an added line stands for a space, and so does the mark
        # of a removed one where the lines are JSON (each but the last ends
        # in a comma).
        json_lines = all(line.rstrip().endswith(",") for line in lines[:-1])
        lines = [re.sub(r"^[+>-]" if json_lines else r"^[+>]", " ", line) for line in lines]
    before = lines[0][: low - begin]
    column = len(before) if not before.strip(" \t-") else _indent(before)
    return all(_indent(line) >= column for line in lines[1:] if line.strip())


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _frame_keys(frame: _Frame, text: str, diff: bool) -> Iterator[Found]:
    for start, end, value_start, value_end in frame.d:
        spans = [(start, end)]
        for members in (frame.crv, frame.kty):
            near = _nearest(members, start)
            if near is None:
                continue
            low, high = min(near[0], start), max(near[1], end)
            if high - low > _JWK_SPAN:
                continue
            if not frame.bracket and not _same_block(text, low, high, diff):
                continue
            if members is frame.crv or len(spans) > 1:
                spans.append(near)
        if len(spans) == 1:
            continue  # no Ed25519 curve beside it: some other key, or a digest
        yield Found(
            start=min(span[0] for span in spans),
            end=max(span[1] for span in spans),
            label=f'"d": {HIDDEN}',
            secret=(value_start, value_end),
            hash_ok=looks_random(
                _b64u_bytes(text[value_start:value_end]), text[value_start:value_end]
            ),
        )


def find_private_jwks(text: str) -> Iterator[Found]:
    """Every Ed25519 private JWK, its members in any order. A JWK written in
    a web address, with "%22" for each quote, is found as well."""
    seen: Set[Tuple[int, int]] = set()
    for found in _find_private_jwks(text):
        if found.secret is not None:
            seen.add(found.secret)
        yield found
    decoded = _percent_decoded(text)
    if decoded is None:
        return
    plain, places = decoded
    for found in _find_private_jwks(plain):
        secret = None
        if found.secret is not None:
            # The "=" of padding is left out, as it may be written "%3D".
            low, high = found.secret
            while high > low and plain[high - 1] == "=":
                high -= 1
            found = Found(found.start, found.end, found.label, (low, high), found.hash_ok)
            secret = (places[low], places[high])
            if secret in seen:
                continue
            seen.add(secret)
        start, end = places[found.start], places[found.end]
        yield Found(
            start=start,
            end=end,
            label=found.label,
            secret=secret,
            # The hash is of the letters as the file has them, so it is shown
            # only where they are the same as the key's own.
            hash_ok=found.hash_ok
            and secret is not None
            and text[secret[0] : secret[1]] == plain[found.secret[0] : found.secret[1]],  # type: ignore[index]
        )


#: A letter written as "%" and two hex digits, as in a web address.
_PERCENT_RE = re.compile(r"%[0-9A-Fa-f]{2}|\+")


def _percent_decoded(text: str) -> Optional[Tuple[str, List[int]]]:
    """The text with each "%" and two hex digits read as the letter it
    stands for, and "+" as a space, and where each letter of it starts in
    ``text`` (with one more place for the end). None when the text holds no
    quote written that way."""
    if "%22" not in text and "%27" not in text:
        return None
    parts: List[str] = []
    places: List[int] = []
    at = 0
    for match in _PERCENT_RE.finditer(text):
        parts.append(text[at : match.start()])
        places.extend(range(at, match.start()))
        token = match.group()
        parts.append(" " if token == "+" else chr(int(token[1:], 16)))
        places.append(match.start())
        at = match.end()
    parts.append(text[at:])
    places.extend(range(at, len(text) + 1))
    return "".join(parts), places


def _find_private_jwks(text: str) -> Iterator[Found]:
    if "ed25519" not in text.lower():
        return
    # JSON can write any letter as an escape, such as "\\u0064" for "d".
    if not _HAS_D_RE.search(text) and "\\u00" not in text:
        return
    seen: List[Tuple[int, int]] = []
    for found in _jwks_by_brackets(text):
        if found.secret is not None:
            seen.append(found.secret)
        yield found
    yield from _jwks_by_json(text, seen)


def _jwks_by_brackets(text: str) -> Iterator[Found]:
    # An opening bracket is kept as its own letter until a member is seen in
    # it, so a file of brackets costs little.
    stack: List[Any] = [_Frame("")]
    done: List[_Frame] = []

    def close(item: Any) -> None:
        if isinstance(item, _Frame) and item.d and item.crv:
            done.append(item)

    for token in _JWK_TOKEN_RE.finditer(text):
        kind = token.lastgroup
        if kind == "string":
            continue
        if kind == "open":
            stack.append(token.group())
            continue
        if kind == "close":
            top = stack[-1]
            bracket = top.bracket if isinstance(top, _Frame) else top
            # A closing bracket with no partner on top is prose or a string.
            if len(stack) > 1 and bracket == _PAIRS[token.group()]:
                close(stack.pop())
            continue
        frame = stack[-1]
        if not isinstance(frame, _Frame):
            frame = stack[-1] = _Frame(frame)
        if token.group("crv"):
            frame.crv.append(token.span())
        elif token.group("kty"):
            frame.kty.append(token.span())
        else:
            frame.d.append(token.span() + token.span("value"))
    for item in stack:
        close(item)
    diff = any(not frame.bracket for frame in done) and _DIFF_RE.search(text) is not None
    for frame in done:
        yield from _frame_keys(frame, text, diff)


def _jwks_by_json(text: str, seen: List[Tuple[int, int]]) -> Iterator[Found]:
    """The keys of a JSON text that the brackets do not show, such as one
    whose ``kid`` holds a bracket."""
    known = {text[start:end] for start, end in seen}
    for value in _json_private_values(text):
        if value in known:
            continue
        known.add(value)
        start = text.find(value)
        if start >= 0:
            yield Found(
                start=start,
                end=start + len(value),
                label=f'"d": {HIDDEN}',
                secret=(start, start + len(value)),
                hash_ok=looks_random(_b64u_bytes(value), value),
            )
            continue
        # The key is written with escapes, so its letters are not in the
        # text as they are: the finding covers the whole JSON text, and has
        # no hash.
        begin = len(text) - len(text.lstrip("\ufeff \t\r\n"))
        yield Found(start=begin, end=len(text.rstrip()), label=f'"d": {HIDDEN}')


def _json_private_values(text: str) -> Iterator[str]:
    waiting: List[Tuple[Any, int]] = [(text, 0)]
    while waiting:
        item, depth = waiting.pop()
        if isinstance(item, str):
            if depth > 3 or not item.lstrip("\ufeff \t\r\n").startswith(("{", "[")):
                continue
            try:
                waiting.append((json.loads(item.lstrip("\ufeff")), depth + 1))
            except (ValueError, RecursionError):
                continue
        elif isinstance(item, dict):
            value = item.get("d")
            if (
                str(item.get("crv")).lower() == "ed25519"
                and isinstance(value, str)
                and re.fullmatch(_B64U + r"{43,44}=?", value)
            ):
                yield value
            waiting.extend((child, depth) for child in item.values())
        elif isinstance(item, list):
            waiting.extend((child, depth) for child in item)


# --------------------------------------------------------------------
# Private keys in multibase
# --------------------------------------------------------------------

_NAMED_MULTIBASE_RE = re.compile(
    rf"(?P<name>private|secret)KeyMultibase{_Q}?{_SEP}{_Q}?"
    rf"(?P<value>z{_B58}{{40,8000}}|u{_B64U}{{40,8000}})(?![A-Za-z0-9_-]){_Q}?"
)
# The fixed first letters of a private Multikey (ed25519-priv, mldsa-44-priv,
# mldsa-65-priv, mldsa-87-priv, slhdsa-sha2-128s-priv) and its full length.
# Its codec is read as well. An ML-DSA key is written in base64url ("u") now,
# and older files hold an ML-DSA-44 key in base58btc ("z").
_BARE_MULTIKEY_RE = re.compile(
    _FREE
    + rf"(?P<value>(?:z3u2{_B58}{{44}}|zHF[TU]{_B58}{{3496}})(?![A-Za-z0-9])"
    + rf"|(?:unS[YZab]{_B64U}{{85}}|uly[YZab]{_B64U}{{3413}}|umC[YZab]{_B64U}{{5376}}"
    + rf"|umS[YZab]{_B64U}{{6528}})(?!{_B64U}))"
)

_ED25519 = "Ed25519"
_POST_QUANTUM = "post-quantum"


def _multikey(value: str) -> Tuple[Optional[str], Optional[bytes]]:
    """What a multibase key is: (kind, key bytes). The kind is None when the
    codec is not one this SDK knows, and "public" for a public key."""
    from vouch.crypto import multikey

    raw = _b58_bytes(value[1:]) if value[0] == "z" else _b64u_bytes(value[1:])
    if raw is None or len(raw) < 3:
        return None, None
    prefix, key = raw[:2], raw[2:]
    if prefix == multikey.ED25519_PRIV_PREFIX:
        return _ED25519, key
    if prefix in (
        multikey.MLDSA44_PRIV_PREFIX,
        multikey.MLDSA65_PRIV_PREFIX,
        multikey.MLDSA87_PRIV_PREFIX,
        multikey.SLHDSA128_PRIV_PREFIX,
    ):
        return _POST_QUANTUM, key
    if prefix in (
        multikey.ED25519_PUB_PREFIX,
        multikey.MLDSA44_PUB_PREFIX,
        multikey.MLDSA65_PUB_PREFIX,
        multikey.MLDSA87_PUB_PREFIX,
        multikey.SLHDSA128_PUB_PREFIX,
    ):
        return "public", key
    return None, raw


def _find_multikeys(text: str, wanted: str) -> Iterator[Found]:
    named: List[Tuple[int, int]] = []
    if "KeyMultibase" in text:
        for match in _NAMED_MULTIBASE_RE.finditer(text):
            start, end = match.span("value")
            named.append((start, end))
            kind, raw = _multikey(match.group("value"))
            if kind == "public":
                continue
            # Only the "z" form was ever used for a key of an unknown type.
            if kind is None and (match.group("value")[0] == "u" or end - start > 120):
                continue
            if (kind or _ED25519) != wanted:
                continue
            opening = text[match.start() - 1 : match.start()]
            yield Found(
                start=match.start() - (1 if opening in ('"', "'") else 0),
                end=match.end(),
                label=f'"{match.group("name")}KeyMultibase": {HIDDEN}',
                secret=(start, end),
                hash_ok=looks_random(raw, match.group("value")),
            )
    starts = [span[0] for span in named]
    for match in _BARE_MULTIKEY_RE.finditer(text):
        start, end = match.span("value")
        at = bisect_right(starts, start)
        if at and named[at - 1][1] > start:
            continue
        kind, raw = _multikey(match.group("value"))
        if kind != wanted:
            continue
        yield Found(
            start=start,
            end=end,
            label=f"private Multikey: {HIDDEN}",
            secret=(start, end),
            hash_ok=looks_random(raw, match.group("value")),
        )


def find_ed25519_multikeys(text: str) -> Iterator[Found]:
    """Every Ed25519 private key in multibase, named or on its own."""
    return _find_multikeys(text, _ED25519)


# The further keys of an identity file, in standard base64: an ML-DSA-44 key
# (2560 bytes) or an SLH-DSA-SHA2-128s key (64 bytes).
_PRIVATE_ROW_RE = re.compile(
    rf"private_key{_Q}?{_SEP}{_Q}(?P<value>[A-Za-z0-9+/]{{3414,3415}}={{1,2}}|[A-Za-z0-9+/]{{86}}==)"
    rf"(?![A-Za-z0-9+/=])"
)


def find_post_quantum_keys(text: str) -> Iterator[Found]:
    """Every post-quantum private key of a key file or an identity file."""
    yield from _find_multikeys(text, _POST_QUANTUM)
    if "private_key" not in text:
        return
    for match in _PRIVATE_ROW_RE.finditer(text):
        yield Found(
            start=match.start(),
            end=match.end(),
            label=f'"private_key": {HIDDEN}',
            secret=match.span("value"),
            hash_ok=looks_random(_b64_bytes(match.group("value")), match.group("value")),
        )


def _b64_bytes(text: str) -> Optional[bytes]:
    """The bytes of standard base64, or None when it is cut or mistyped."""
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None


# --------------------------------------------------------------------
# PEM, as `vouch git init` writes the commit signing key
# --------------------------------------------------------------------

_PEM_RE = re.compile(
    r"-----BEGIN (?P<form>OPENSSH )?PRIVATE KEY-----"
    r"(?P<body>[A-Za-z0-9+/=\s\\]{40,4000})"
    r"-----END (?:OPENSSH )?PRIVATE KEY-----"
)
_PKCS8_ED25519 = bytes.fromhex("302e020100300506032b657004220420")
_PKCS8_ED25519_V2 = bytes.fromhex("020101300506032b657004220420")
_OPENSSH_OPEN = b"openssh-key-v1\0\0\0\0\x04none\0\0\0\x04none"
_OPENSSH_ED25519 = b"\0\0\0\x0bssh-ed25519\0\0\0 "


def _pem_seed(body: str) -> Optional[bytes]:
    """The Ed25519 seed of an unlocked PEM key, or None."""
    text = re.sub(r"\\{1,15}[nrt]|\s", "", body)
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    if raw.startswith(_PKCS8_ED25519) and len(raw) >= 48:
        return raw[16:48]
    if raw[2:16] == _PKCS8_ED25519_V2 and len(raw) >= 48:
        return raw[16:48]
    if raw.startswith(_OPENSSH_OPEN):
        # The private part names the key type again, then holds the public
        # key (32 bytes) and the seed with the public key behind it.
        at = raw.rfind(_OPENSSH_ED25519)
        seed = raw[at + len(_OPENSSH_ED25519) + 36 :][:32]
        if at > 0 and len(seed) == 32:
            return seed
    return None


def find_ed25519_pem_keys(text: str) -> Iterator[Found]:
    """Every unlocked Ed25519 private key in PEM or OpenSSH form."""
    if "PRIVATE KEY-----" not in text:
        return
    for match in _PEM_RE.finditer(text):
        seed = _pem_seed(match.group("body"))
        if seed is None:
            continue
        yield Found(
            start=match.start(),
            end=match.end(),
            label=f"-----BEGIN {match.group('form') or ''}PRIVATE KEY----- {HIDDEN}",
            secret=match.span("body"),
            hash_ok=looks_random(seed),
        )


# --------------------------------------------------------------------
# Recovery shares
# --------------------------------------------------------------------

# A share is this text and the base64 of: the id of its backup (8 bytes), how
# many shares rebuild the keys (1 byte), its own number (1 byte), its body. It
# may be wrapped over lines, each a run of base64 letters.
_SHARE_RE = re.compile(
    r"vouch-recovery-2:(?P<value>[A-Za-z0-9+/]{40,}={0,2}"
    r"(?:(?:[^\S\n]*(?:\r?\n|\\{1,15}n)[^\S\n]*)[A-Za-z0-9+/]{4,}={0,2}(?![^\s\\])){0,400})"
    r"(?![A-Za-z0-9+/=])"
)
_SHARE_LINE_BREAK_RE = re.compile(r"[^\S\n]*(?:\r?\n|\\{1,15}n)[^\S\n]*")


_NOT_A_SHARE = b""
#: The widest lines a share is wrapped to.
_SHARE_WRAP_WIDTH = 128


def _share_bytes(value: str) -> Tuple[Optional[bytes], int]:
    """The bytes of a share, and how many letters of ``value`` it took.

    A wrapped share takes as many of its lines as decode as one share. The
    bytes are None for a damaged share: not even its first line is base64,
    as when it was cut short. They are ``_NOT_A_SHARE`` for base64 with no
    share in it, such as a made-up example of zeros."""
    lines = _SHARE_LINE_BREAK_RE.split(value)
    breaks = [match.end() for match in _SHARE_LINE_BREAK_RE.finditer(value)]
    # A wrapped share has short lines of one width, and a last line no longer
    # than them. Any line after that is other text.
    width = len(lines[0])
    most = 1
    if width <= _SHARE_WRAP_WIDTH:
        while most < len(lines) and len(lines[most]) <= width:
            most += 1
            if len(lines[most - 1]) < width:
                break
    decoded = False
    for count in range(most, 0, -1):
        try:
            raw = base64.b64decode("".join(lines[:count]), validate=True)
        except (binascii.Error, ValueError):
            continue
        decoded = True
        if len(raw) >= 11 and raw[8] >= 2 and raw[9] != 0:
            used = breaks[count - 2] + len(lines[count - 1]) if count > 1 else len(lines[0])
            return raw, used
    return (_NOT_A_SHARE if decoded else None), len(lines[0])


def _recovery_shares(
    text: str, numbers: Optional[Dict[bytes, Set[int]]] = None
) -> List[Tuple[Found, bool]]:
    """Every recovery share in a text, and whether the text holds enough
    shares of its backup to rebuild the keys. A share that is cut short or
    mistyped is listed as one share, with no hash. ``numbers`` holds the
    share numbers of each backup seen so far, in the earlier parts of a
    large file, and gets this text's too."""
    if "vouch-recovery-2:" not in text:
        return []
    shares: List[Tuple[Found, Optional[bytes]]] = []
    if numbers is None:
        numbers = {}
    for match in _SHARE_RE.finditer(text):
        raw, used = _share_bytes(match.group("value"))
        start = match.start("value")
        if raw == _NOT_A_SHARE:
            continue
        if raw is None:
            # Part of a share is part of the keys, so it is listed too.
            found = Found(
                start=match.start(),
                end=start + used,
                label=f"recovery share: {HIDDEN}",
                secret=(start, start + used),
            )
            shares.append((found, None))
            continue
        backup = raw[:9]
        numbers.setdefault(backup, set()).add(raw[9])
        written = _SHARE_LINE_BREAK_RE.sub("", text[start : start + used])
        # A share by itself is random, whatever the keys are, so its hash tells
        # nothing of them. A share someone typed as an example gets no hash.
        found = Found(
            start=match.start(),
            end=start + used,
            label=f"recovery share: {HIDDEN}",
            secret=(start, start + used),
            hash_ok=looks_random(raw[10:], written),
        )
        shares.append((found, backup))
    return [
        (found, backup is not None and len(numbers[backup]) >= backup[8])
        for found, backup in shares
    ]


def find_recovery_shares(text: str) -> Iterator[Found]:
    """Every recovery share that cannot rebuild the keys with the other
    shares in the text."""
    return (found for found, enough in _recovery_shares(text) if not enough)


def find_recovery_share_sets(text: str) -> Iterator[Found]:
    """Every recovery share of a backup the text holds enough shares of to
    rebuild the keys."""
    return (found for found, enough in _recovery_shares(text) if enough)


# --------------------------------------------------------------------
# Settings, identity files that are locked, DID documents
# --------------------------------------------------------------------

_SEED_RE = re.compile(
    r"\b(?P<name>VOUCH_ED25519_SEED|ED25519_SEED|ED25519_PRIVATE_KEY(?:_HEX)?|VOUCH_PRIVATE_SEED)"
    rf"(?:(?:{_Q}\]?)?{_SEP}|\s+is\s+){_Q}?(?P<value>[0-9a-fA-F]{{64}}){_Q}?"
)


def find_seed_settings(text: str) -> Iterator[Found]:
    """Every Ed25519 seed (64 hex letters) given to a setting.

    A seed in a setting is often made by hand, from a password say, so its
    hash is never shown.
    """
    for match in _SEED_RE.finditer(text):
        yield Found(
            start=match.start(),
            end=match.end(),
            label=f"{match.group('name')}={HIDDEN}",
            secret=match.span("value"),
        )


_HYBRID_RE = re.compile(
    rf"privateKeyHybridMultibase{_Q}?{_SEP}{_Q}?(?P<value>u{_B64U}{{3300,3500}}){_Q}?"
)


def find_hybrid_keys(text: str) -> Iterator[Found]:
    """Every Ed25519 and ML-DSA-44 key pair written as one multibase value."""
    for match in _HYBRID_RE.finditer(text):
        start, end = match.span("value")
        quoted = text[match.start() - 1 : match.start()] in ('"', "'")
        yield Found(
            start=match.start() - (1 if quoted else 0),
            end=match.end(),
            label=f'"privateKeyHybridMultibase": {HIDDEN}',
            secret=(start, end),
            hash_ok=looks_random(_b64u_bytes(text[start + 1 : end]), text[start + 1 : end]),
        )


# 12 to 24 short lowercase words and nothing else: all on one line, or one
# word on each line.
_PHRASE_RE = re.compile(
    r"^[^\S\n]*(?=[a-z])(?:(?:[a-z]{3,8}[^\S\n]+){11,23}[a-z]{3,8}"
    r"|(?:[a-z]{3,8}[^\S\n]*\r?\n[^\S\n]*){11,23}[a-z]{3,8})[^\S\n]*$",
    re.MULTILINE,
)


def find_word_phrases(text: str) -> Iterator[Found]:
    """Every run of words shaped like a 12 to 24 word recovery phrase.

    A run in which one word makes up more than a quarter of the words is
    passed over: that is code or a list, not a phrase. A phrase can be a
    sentence someone made up, so its hash is never shown.
    """
    for match in _PHRASE_RE.finditer(text):
        words = match.group().split()
        if max(words.count(word) for word in set(words)) * 4 > len(words):
            continue
        yield Found(match.start(), match.end(), f"word phrase: {HIDDEN}", secret=match.span())


_LOCKED_RE = re.compile(
    rf"algo{_Q}?{_SEP}{_Q}?chacha20-poly1305{_Q}?.{{0,200}}?ciphertext{_Q}?{_SEP}{_Q}"
    r"[A-Za-z0-9+/=]{40}",
    re.DOTALL,
)


def find_locked_identity(text: str) -> Iterator[Found]:
    """The first locked key of an identity file saved with a passphrase."""
    if "kdf" not in text or "public_key" not in text or "chacha20-poly1305" not in text:
        return
    match = _LOCKED_RE.search(text)
    if match is not None:
        yield Found(
            start=match.start(),
            end=match.end(),
            label=f'"ciphertext": {HIDDEN}',
            hash_ok=True,
        )


_METHODS_RE = re.compile(r'"verificationMethod"\s{0,200}:\s{0,200}\[')
_PRIVATE_NAME_RE = re.compile(r'"private(?:KeyJwk|KeyMultibase|KeyHybridMultibase|KeyHex)"')


def find_did_document_keys(text: str) -> Iterator[Found]:
    """A DID document whose ``verificationMethod`` list has a private key
    member. The match ends at that member's name, before its value."""
    names = [match.span() for match in _PRIVATE_NAME_RE.finditer(text)]
    if not names:
        return
    behind = 0
    bracket = -1
    for methods in _METHODS_RE.finditer(text):
        if methods.start() < behind:
            continue
        if 0 <= bracket < methods.end() or bracket == -1:
            bracket = text.find("]", methods.end())
            bracket = len(text) if bracket < 0 else bracket
        index = bisect_left(names, (methods.end(), 0))
        if index == len(names):
            return
        start, end = names[index]
        if start < bracket:
            behind = end
            yield Found(
                start=methods.start(),
                end=end,
                label=f"{text[start:end]}: {HIDDEN}",
                hash_ok=hide_secrets(text[methods.start() : end]) == text[methods.start() : end],
            )


# --------------------------------------------------------------------
# Hiding keys in a line of text
# --------------------------------------------------------------------


# Key forms cut short or mistyped, which the finders above pass over. Hiding a
# little too much in an error message does no harm.
_BROKEN_RE = re.compile(
    rf"(?<![A-Za-z0-9])(?P<multikey>(?:z3u2[A-Za-z0-9]{{12,}}|zHF[TU][A-Za-z0-9]{{60,}}"
    rf"|(?:unS|uly|umC|umS)[YZab]{_B64U}{{40,}}))"
    rf"|{_MEMBER_START}{_Q}d{_Q}{_SEP}[\[\s]{{0,20}}{_Q}?"
    r"(?P<d>(?:[A-Za-z0-9_+/-]|\\{1,15}u[0-9a-fA-F]{4}){16,}=*)"
    rf"|private_key{_Q}{_SEP}{_Q}(?P<row>[A-Za-z0-9+/]{{40,}}=*)"
    r"|PRIVATE KEY-----(?P<pem>[A-Za-z0-9+/=\s\\]{20,})"
    # A share, with any mark typed into it, and the lines it is wrapped over.
    r"|vouch-recovery-2:(?P<share>[^\s\"'`]{8,}(?:\s+[A-Za-z0-9+/=]{16,}(?![^\s\"'`]))*)"
)


# The value of a signature, which a cut Multikey must not be read in.
_PROOF_VALUE_RE = re.compile(rf"proofValue{_Q}?{_SEP}{_Q}?(?=[zu])")


def hide_secrets(text: str) -> str:
    """The text with every private key in it replaced by ``[hidden]``.

    For a line that is about to be printed or logged and that may repeat what
    a person typed, such as a path or a setting. A key that is cut short or
    mistyped is hidden too. A bare hex or base64url value is left as it is:
    it looks the same as a hash. A signature's ``proofValue`` is left as it
    is. Should a finder fail on the text, all of it is hidden.
    """
    try:
        return _hide_secrets(text)
    except Exception:  # noqa: BLE001 - a text that cannot be read is not shown
        return HIDDEN


def _hide_secrets(text: str) -> str:
    finders = (
        find_private_jwks,
        find_ed25519_multikeys,
        find_post_quantum_keys,
        find_hybrid_keys,
        find_ed25519_pem_keys,
        find_seed_settings,
    )
    spans: List[Tuple[int, int]] = []
    found_all = [found for finder in finders for found in finder(text)]
    found_all.extend(found for found, _ in _recovery_shares(text))
    for found in found_all:
        # A key written with escapes has no place of its own: all its match
        # is hidden.
        spans.append(found.secret if found.secret is not None else (found.start, found.end))
    proofs = (
        {match.end() for match in _PROOF_VALUE_RE.finditer(text)} if "proofValue" in text else set()
    )
    for match in _BROKEN_RE.finditer(text):
        if match.lastgroup is None:
            continue
        if match.lastgroup == "multikey" and match.start() in proofs:
            continue
        spans.append(match.span(match.lastgroup))
    parts: List[str] = []
    at = 0
    for start, end in sorted(spans):
        if end <= at:
            continue
        if start >= at:
            parts.extend((text[at:start], HIDDEN))
        at = end
    parts.append(text[at:])
    return "".join(parts)


#: A key on its own, with no name around it: a key of 32 or 64 bytes in
#: base64url or standard base64 (small and capital letters mixed, as in any
#: random key, with or without "=" at the end), or in hex, with or without
#: "0x". It looks the same as a hash, so it is hidden only where a person
#: typed it in: in an argument of the command or of an MCP tool. A hex value
#: marked as a hash, as in "sha256:...", is left.
_BARE_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?P<key>(?=[A-Za-z0-9_-]{0,87}[A-Z])(?=[A-Za-z0-9_-]{0,87}[a-z])"
    r"(?:[A-Za-z0-9_-]{86,87}|[A-Za-z0-9_-]{43,44})={0,2}(?![A-Za-z0-9_=-])"
    r"|(?<!sha256:)(?<!sha-256:)(?<!sha512:)(?<!sha384:)"
    r"(?:[0-9a-fA-F]{128}|[0-9a-fA-F]{64})(?![A-Za-z0-9_-]))"
    r"|(?<![A-Za-z0-9_-])0x(?P<hex>[0-9a-fA-F]{128}|[0-9a-fA-F]{64})(?![A-Za-z0-9_-])"
    r"|(?<![A-Za-z0-9+])(?P<std>(?=[A-Za-z0-9+/]{0,87}[A-Z])(?=[A-Za-z0-9+/]{0,87}[a-z])"
    r"(?=[A-Za-z0-9]{0,87}[+/])(?:[A-Za-z0-9+/]{86,88}|[A-Za-z0-9+/]{43,44})={0,2})"
    r"(?![A-Za-z0-9+/=])"
)
_SPACE_RE = re.compile(r"\s+")
#: The shortest piece of a key split by spaces that is hidden on its own.
_SHORTEST_PIECE = 8


def bare_keys_in(values: Iterable[Any]) -> List[str]:
    """Every run of letters shaped like a bare key in the strings among
    ``values``, longest first: a whole value, or a run inside one, such as
    a path or a web address. A value that is a key split by a few spaces
    gives its pieces."""
    keys: Set[str] = set()
    for value in values:
        if not isinstance(value, str) or len(value) < 43:
            continue
        for match in _BARE_KEY_RE.finditer(value):
            keys.add(match.group("key") or match.group("hex") or match.group("std"))
        pieces = _SPACE_RE.split(value.strip())
        if 1 < len(pieces) <= 4 and _BARE_KEY_RE.fullmatch("".join(pieces)):
            keys.update(piece for piece in pieces if len(piece) >= _SHORTEST_PIECE)
        # A key in base64 may hold "/". A path is often printed after it is
        # tidied, with "//" made one "/" or the last "/" taken off, so each
        # piece between slashes is hidden on its own too.
        for match in _BARE_KEY_RE.finditer(value):
            std = match.group("std")
            if std and "/" in std:
                keys.update(
                    piece for piece in std.rstrip("=").split("/") if len(piece) >= _SHORTEST_PIECE
                )
    return sorted(keys, key=len, reverse=True)


#: A run of letters in a name that may be a key on its own: the letters of
#: base64url, base64 (but "/" and "="), base58 and hex.
_NAME_RUN_RE = re.compile(r"[A-Za-z0-9+_-]{40,}")
#: 64 or more hex letters, also glued to other letters. A 40-letter git
#: commit name is left.
_NAME_HEX_RE = re.compile(r"[0-9a-fA-F]{64,}")


#: Eight digits or more in a row, as in a date. A random key seldom has them.
_DIGIT_RUN_RE = re.compile(r"[0-9]{8,}")


def _letters_mixed(written: str) -> bool:
    """True when 40 to 64 letters are mixed as a random key's are: many
    different letters, in no run or pattern, small and capital letters both
    between a tenth and four fifths of them, and few marks. Looser than
    :func:`_written_at_random`, so a key in a name is hidden whatever it is."""
    size = len(written)
    steps = {ord(b) - ord(a) for a, b in zip(written, written[1:])}
    small = sum(1 for letter in written if "a" <= letter <= "z")
    capital = sum(1 for letter in written if "A" <= letter <= "Z")
    digits = sum(1 for letter in written if "0" <= letter <= "9")
    marks = size - small - capital - digits
    return (
        size >= 40
        and len(set(written)) >= 20
        and len(steps) >= 20
        and size <= small * 10 <= size * 8
        and size <= capital * 10 <= size * 8
        and marks * 6 <= size
    )


def _may_be_key(run: str) -> bool:
    """True for a run of 40 or more key letters whose letters are mixed the
    way chance mixes them, as in a random key, alone or glued to words or to
    a date."""
    for piece in _DIGIT_RUN_RE.split(run):
        for at in range(0, len(piece) - 39, 8):
            if _letters_mixed(piece[at : at + 64]):
                return True
    return False


def hide_name_keys(name: str) -> str:
    """``name``, a file or folder name or a path, as a report shows it.

    A file can be named after a key, in any spelling. Every key
    :func:`hide_secrets` knows is hidden, and so is every run of 64 or more
    hex letters and every run of 40 or more key letters mixed the way a
    random key is, glued to other letters or not. A name made of words, a
    date or a commit name keeps its letters.
    """
    shown = _NAME_HEX_RE.sub(HIDDEN, hide_secrets(name))
    return _NAME_RUN_RE.sub(lambda run: HIDDEN if _may_be_key(run.group()) else run.group(), shown)


#: Something in a setting that names a file, such as ``VOUCH_GRANT``, that
#: may be a key pasted in by mistake: the start of a private Multikey, the
#: word "seed" or "private", 64 hex letters, 43 base64url letters in a row,
#: JSON, or 43 base64 letters and "=". The Go and TypeScript SDKs use the
#: same rule.
_SETTING_KEY_RE = re.compile(
    r"(z3u2|zHF[TU]|(?:unS|uly|umC|umS)[YZab])|(?i:seed|private)|[0-9a-fA-F]{64}"
    r"|[A-Za-z0-9_-]{43}"
    r"|[{\[]|[A-Za-z0-9+/]{43}="
)
#: A run of base64 letters with a "+" in it, which a path seldom has.
_SETTING_STD_RUN_RE = re.compile(r"[A-Za-z0-9+/]{43,}")
#: A whole value the length of a key in base64 or base64url.
_SETTING_WHOLE_RE = re.compile(r"[A-Za-z0-9+/_=-]{86,88}|[A-Za-z0-9+/_=-]{43,44}")
#: What a log line shows for such a setting.
SETTING_NOT_SHOWN = "the value given (it may hold a key, so it is not shown)"


def setting_may_hold_key(value: str) -> bool:
    """True when ``value``, the value of a setting that names a file, may be
    a key pasted in by mistake (see ``_SETTING_KEY_RE``)."""
    return bool(
        _SETTING_KEY_RE.search(value)
        or any("+" in run for run in _SETTING_STD_RUN_RE.findall(value))
        or _SETTING_WHOLE_RE.fullmatch(value.strip())
    )


def hide_setting(text: str, value: Optional[str]) -> str:
    """``text``, a log line that may repeat ``value``, the value of a setting
    that names a file. When the value may hold a key, it is not repeated, and
    every key in the line is hidden either way."""
    if value and setting_may_hold_key(value):
        text = text.replace(value, SETTING_NOT_SHOWN)
        stripped = value.strip()
        if stripped:
            text = text.replace(stripped, SETTING_NOT_SHOWN)
    return hide_keys(text, bare_keys_in([value, text]))


#: A run of the letters a typed key or a piece of one is made of.
_TYPED_RUN_RE = re.compile(r"[A-Za-z0-9+/=_-]{8,}")


def _longest_first(keys: List[str]) -> str:
    """A pattern that matches the longest of ``keys`` that starts where it is
    tried. The keys are laid out as a tree of shared first letters, so a try
    costs the length of a key and not the number of keys."""
    tree: Dict[str, Any] = {}
    for key in keys:
        node = tree
        for letter in key:
            node = node.setdefault(letter, {})
        node[""] = {}

    def pattern(node: Dict[str, Any]) -> str:
        branches = []
        for letter in sorted(node):
            if letter:
                # A run of single letters is written out without going deeper.
                run, child = [letter], node[letter]
                while len(child) == 1 and "" not in child:
                    (step,) = child
                    run.append(step)
                    child = child[step]
                branches.append(re.escape("".join(run)) + pattern(child))
        if not branches:
            return ""
        body = branches[0] if len(branches) == 1 else "(?:" + "|".join(branches) + ")"
        return "(?:" + body + ")?" if "" in node else body

    return pattern(tree)


class _TypedKeys:
    """The ``bare`` keys, ready to be found in a text. Keys of 8 or more
    letters that a typed key is made of are found by their first 8 letters;
    any other key is found by one pattern over the whole text."""

    def __init__(self, bare: Iterable[str]) -> None:
        keys = {key for key in bare if key}
        self._by_start: Dict[str, List[str]] = {}
        other: List[str] = []
        for key in keys:
            if len(key) >= _SHORTEST_PIECE and _TYPED_RUN_RE.fullmatch(key):
                self._by_start.setdefault(key[:_SHORTEST_PIECE], []).append(key)
            else:
                other.append(key)
        self._other = re.compile("(?=(" + _longest_first(other) + "))") if other else None
        self._found: Dict[str, "re.Pattern[str]"] = {}

    def __bool__(self) -> bool:
        return bool(self._by_start or self._other)

    def _longest_at(self, text: str, at: int) -> int:
        """How long the longest key that starts at ``at`` is, or 0."""
        start = text[at : at + _SHORTEST_PIECE]
        keys = self._by_start.get(start)
        if not keys:
            return 0
        if len(keys) == 1:
            return len(keys[0]) if text.startswith(keys[0], at) else 0
        found = self._found.get(start)
        if found is None:
            found = self._found[start] = re.compile(_longest_first(keys))
        match = found.match(text, at)
        return match.end() - at if match else 0

    def spans(self, text: str) -> List[Tuple[int, int]]:
        """Where the keys are in ``text``: every place any key is found,
        overlaps joined, in order."""
        found: List[Tuple[int, int]] = []
        if self._by_start:
            for run in _TYPED_RUN_RE.finditer(text):
                for at in range(run.start(), run.end() - _SHORTEST_PIECE + 1):
                    size = self._longest_at(text, at)
                    if size:
                        found.append((at, at + size))
        if self._other is not None:
            for match in self._other.finditer(text):
                if match.group(1):
                    found.append((match.start(), match.end(1)))
            found.sort()
        spans: List[Tuple[int, int]] = []
        for at, end in found:
            if spans and at < spans[-1][1]:
                if end > spans[-1][1]:
                    spans[-1] = (spans[-1][0], end)
            else:
                spans.append((at, end))
        return spans

    def hide(self, text: str) -> str:
        """``text`` with every place a key is found shown as ``[hidden]``."""
        parts: List[str] = []
        done = 0
        for at, end in self.spans(text):
            parts.extend((text[done:at], HIDDEN))
            done = end
        parts.append(text[done:])
        return "".join(parts)


def hide_keys(text: str, bare: Iterable[str] = ()) -> str:
    """:func:`hide_secrets`, and each of the ``bare`` keys (from
    :func:`bare_keys_in`) shown as ``[hidden]`` as well, wherever it is in
    the text, even where two keys overlap. The time grows with the text and
    the length of a key, not with the number of keys."""
    return _hide_typed(text, _TypedKeys(bare))


def _hide_typed(text: str, typed: "_TypedKeys") -> str:
    text = hide_secrets(text)
    return typed.hide(text) if typed else text


class KeysHidden:
    """An error stream with every private key in a message shown as
    ``[hidden]``. A message can repeat what was typed, and a key pasted in the
    wrong place would then sit in a log. ``bare`` are the bare keys that were
    typed in (see :func:`bare_keys_in`)."""

    def __init__(self, stream: TextIO, bare: Iterable[str] = ()) -> None:
        self._stream = stream
        self._typed = _TypedKeys(bare)

    def write(self, text: str) -> int:
        self._stream.write(_hide_typed(text, self._typed))
        return len(text)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def _hiding_records(bare: List[str]) -> Callable[..., logging.LogRecord]:
    """A maker of log records that shows every key in a message, and in the
    traceback it carries, as ``[hidden]``. It works before a handler wraps
    the message over lines, and whatever stream the handler writes to."""
    make = logging.getLogRecordFactory()

    def hiding(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = make(*args, **kwargs)
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001 - a message that cannot be made is not shown
            record.msg, record.args = "(a log message that could not be shown)", ()
            return record
        shown = hide_keys(message, bare)
        if shown != message:
            record.msg, record.args = shown, ()
        if record.exc_info and record.exc_info[0] is not None:
            text = "".join(traceback.format_exception(*record.exc_info)).rstrip("\n")
            shown = hide_keys(text, bare)
            if shown != text:
                record.exc_info, record.exc_text = None, shown
        return record

    hiding._hides_keys = True  # type: ignore[attr-defined]
    return hiding


def _hiding_excepthook(bare: List[str]) -> Callable[..., None]:
    """A hook for an error no code caught: its traceback is printed with
    every key in it shown as ``[hidden]``."""

    def hook(kind: Any, value: Any, trace: Any) -> None:
        text = "".join(traceback.format_exception(kind, value, trace))
        stream = sys.stderr if sys.stderr is not None else sys.__stderr__
        if stream is not None:
            stream.write(hide_keys(text, bare))
            stream.flush()

    hook._hides_keys = True  # type: ignore[attr-defined]
    return hook


@contextlib.contextmanager
def keys_hidden_on_stderr(typed: Iterable[Any] = ()) -> Iterator[None]:
    """Show every private key written to ``sys.stderr`` or logged as
    ``[hidden]`` while the block runs. ``typed`` are the values a person
    typed in, such as the command's arguments: a bare key among them is
    hidden too. Within a block that already does, it changes nothing.

    An error that leaves the block uncaught keeps a hook that hides keys in
    the traceback Python prints for it at the end."""
    stream = sys.stderr
    if stream is None or isinstance(stream, KeysHidden):  # no console, or a block within a block
        yield
        return
    bare = bare_keys_in(typed)
    hidden = sys.stderr = KeysHidden(stream, bare)
    make = logging.getLogRecordFactory()
    factory = _hiding_records(bare)
    logging.setLogRecordFactory(factory)
    hook = sys.excepthook
    # A hook of the program's own is left as it is.
    ours = hook is sys.__excepthook__ or getattr(hook, "_hides_keys", False)
    if ours:
        sys.excepthook = _hiding_excepthook(bare)
    failed = False
    try:
        yield
    except BaseException:
        # The hook stays: Python prints an uncaught error after the block.
        failed = True
        raise
    finally:
        if sys.stderr is hidden:
            sys.stderr = stream
        if logging.getLogRecordFactory() is factory:
            logging.setLogRecordFactory(make)
        if ours and not failed:
            sys.excepthook = hook
