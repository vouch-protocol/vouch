"""Policy rules: action / target / resource rules with globs on resource.

The property under test throughout is that nothing is permitted unless a rule
says so, and that a rule says only what it appears to say.
"""

from __future__ import annotations

import json
import re

import pytest

from vouch.policy.rules import (
    RuleDecision as Decision,
    RuleError,
    RuleSet,
    load_policy_rules,
    load_rules,
    load_rules_file,
    normalize_pattern,
    normalize_resource,
    resource_matches,
)

DID = "did:web:agent.example.com"
OTHER = "did:web:someone-else.example.com"


def doc(*allow, did=DID):
    return {"version": 2, "rules": [{"did": did, "allow": list(allow)}], "deny_default": True}


def rule(action="read_file", target="filesystem", resource="reports/**", **kw):
    return {"action": action, "target": target, "resource": resource, **kw}


@pytest.fixture
def rules():
    return load_rules(doc(rule(id="reports-read")))


# ---------------------------------------------------------------------------
# The three fields
# ---------------------------------------------------------------------------


def test_allows_when_all_three_fields_match(rules):
    decision = rules.check(DID, "read_file", "filesystem", "reports/q3.txt")
    assert decision.allow
    assert decision.reason == "allowed"
    assert decision.rule_id == "reports-read"


def test_denies_on_action_mismatch(rules):
    decision = rules.check(DID, "write_file", "filesystem", "reports/q3.txt")
    assert not decision.allow
    assert decision.reason == "no matching rule"


def test_denies_on_target_mismatch(rules):
    decision = rules.check(DID, "read_file", "network", "reports/q3.txt")
    assert not decision.allow
    assert decision.reason == "no matching rule"


def test_denies_on_resource_mismatch_with_a_distinct_reason(rules):
    """'you may not do this' and 'not there' are different things to say."""
    decision = rules.check(DID, "read_file", "filesystem", "secrets/keys.txt")
    assert not decision.allow
    assert decision.reason == "resource outside scope"


def test_unknown_did_is_denied(rules):
    decision = rules.check(OTHER, "read_file", "filesystem", "reports/q3.txt")
    assert not decision.allow
    assert decision.reason == "unknown did"


def test_action_and_target_are_case_sensitive(rules):
    assert not rules.check(DID, "READ_FILE", "filesystem", "reports/q3.txt").allow
    assert not rules.check(DID, "read_file", "Filesystem", "reports/q3.txt").allow


def test_decision_is_falsy_when_denied(rules):
    assert not rules.check(DID, "read_file", "filesystem", "secrets/x")
    assert rules.check(DID, "read_file", "filesystem", "reports/x")


# ---------------------------------------------------------------------------
# Glob depth semantics
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pattern,resource,expected",
    [
        # '**' is any depth, including the bare prefix.
        ("reports/**", "reports", True),
        ("reports/**", "reports/q3.txt", True),
        ("reports/**", "reports/2026/q3.txt", True),
        ("reports/**", "reports/a/b/c/d", True),
        ("reports/**", "secrets/keys.txt", False),
        # A prefix must match a whole segment, not a substring.
        ("reports/**", "reportsX/a", False),
        # '*' is exactly one segment.
        ("reports/*", "reports/q3.txt", True),
        ("reports/*", "reports/2026/q3.txt", False),
        ("reports/*", "reports", False),
        # '**' in the middle.
        ("a/**/b", "a/b", True),
        ("a/**/b", "a/x/b", True),
        ("a/**/b", "a/x/y/b", True),
        ("a/**/b", "a/x/c", False),
        # Everything.
        ("**", "anything/at/all", True),
        ("**", "single", True),
        # A resource with no '/' is one segment, which is what makes a
        # non-path resource such as a table name work.
        ("public.*", "public.customers", True),
        ("public.*", "internal.salaries", False),
        # '.' is literal, not a regex wildcard.
        ("a.b", "axb", False),
        ("a.b", "a.b", True),
    ],
)
def test_glob_depth_semantics(pattern, resource, expected):
    assert resource_matches(normalize_pattern(pattern), normalize_resource(resource)) is expected


# ---------------------------------------------------------------------------
# Normalisation and traversal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("reports/q3.txt", "reports/q3.txt"),
        ("/reports/q3.txt", "reports/q3.txt"),
        ("reports//q3.txt", "reports/q3.txt"),
        ("reports/./q3.txt", "reports/q3.txt"),
        ("reports/", "reports"),
        ("a/b/../c", "a/c"),
        # Escapes the root: refused rather than clamped.
        ("../x", None),
        ("..", None),
        ("reports/../..", None),
        ("", None),
        ("a\x00b", None),
        ("a\x1fb", None),
        # A web address keeps its query or fragment as it was written, on the
        # part before it, or as a part of its own after a '/'.
        ("GET https://a/b?x=/y//z", "GET https://a/b?x=/y//z"),
        ("POST https://a/b#sha256:00ff", "POST https://a/b#sha256:00ff"),
        ("GET https://a/b/?x", "GET https://a/b/?x"),
        ("https://a?x", "https://a?x"),
        # A '/' at the end of its path stays, except for the path '/' alone.
        ("GET https://a/b/", "GET https://a/b/"),
        ("GET https://a/", "GET https://a"),
        ("GET https://a/?x", "GET https://a/?x"),
        # A '.' or '..' part in its path, plain or encoded, or between slashes
        # after its '?' or '#', is refused rather than resolved.
        ("GET https://a/b/../c", None),
        ("GET https://a/b/./c", None),
        ("GET https://a/%2E/c", None),
        ("GET https://a/b%3F/../c", None),
        ("GET https://a/b?x=/../c", None),
        ("GET https://a/b#/./c", None),
        ("GET https://a/b?x=\\..\\c", None),
        ("GET https://a/b/..?x", None),
        # Dots that are not a whole piece are text; a whole one is refused.
        ("GET https://a/b?v=1.2", "GET https://a/b?v=1.2"),
        ("GET https://a/b?range=1..5", "GET https://a/b?range=1..5"),
        ("GET https://a/b?x=..&y=.", None),
        ("GET https://a/b?next=%2e%2e%2fc", None),
        # Anything else reads as it always did: '?' and '#' are text.
        ("slack//#general/msg1", "slack/#general/msg1"),
        ("a/b/../?x", "a/?x"),
        # A '.' or '..' part after the first '?' or '#' makes it unusable.
        ("a/b?x=/../c", None),
        ("reports/a#b/./c", None),
        ("?a/../b", None),
        ("reports/a#v1.2/..x", "reports/a#v1.2/..x"),
        # A web address has one form; text that starts like one but breaks it
        # is unusable.
        ("GET https:/a/../b", None),
        ("https:/a/b", None),
        ("/https://a/b", None),
        ("GET  https://a/b", None),
        ("https:///a", None),
        ("https://a\\b/c", None),
        ("https://a/b%2fc", None),
        ("https://a@b/c", None),
        ("https://a?q", "https://a?q"),
        ("https://a/?q", "https://a/?q"),
        ("https://a//?q", None),
        ("GET https://a//b?x", None),
        ("file:///etc/x", "file:///etc/x"),
        ("file:///", "file://"),
        ("file:////etc/x", None),
        ("proxy/https://a/../b", None),
        ("proxy/https://a/b", "proxy/https:/a/b"),
        ("C:/a/../b", "C:/b"),
        ("a%3F/../x", None),
        # A method word is a letter, then letters, digits, '_' and '-'; one
        # letter is a drive. Anything else before the space makes a name.
        ("M-SEARCH https://a/b", "M-SEARCH https://a/b"),
        ("GET_2 https://a/b", "GET_2 https://a/b"),
        ("* https://a/b?x", None),
        ("C://a?/b", "C:/a?/b"),
        ("G.T https://a/b", "G.T https:/a/b"),
        ("..%2F..%2Fx# https://a/b", None),
        ("..%3b https://a/b", None),
        # No space at the end of a web address, and a part with a space or a
        # tab after its dots is a dot part.
        ("https://a/b ", None),
        ("https://a/b/.. ", None),
        ("https://a/.. /b", None),
        ("reports/.. /x", None),
        ("reports/a b", "reports/a b"),
        # Look-alike dots and slashes count in the dot check.
        ("reports/\uff0e\uff0e\uff0f\uff0e\uff0e\uff0fetc", None),
        ("reports/\u2025/x", None),
        ("reports/a\u2215../x", None),
        ("https://a/\uff0e\uff0e/b", None),
        ("reports/a\uff0eb", "reports/a\uff0eb"),
        ("reports/..\u2216..\u2216x", None),
        ("reports/a\u00a5x", "reports/a\u00a5x"),
        ("reports/\ufe30/x", None),
        ("https://a/\ufe30/b", None),
        # So does what a tool drops after the dots, written encoded.
        ("reports/..%20/x", None),
        ("reports/.%09/x", None),
        ("reports/..%e3%80%80/x", None),
        ("reports/..+/x", None),
        ("reports/..%2b/x", None),
        ("https://a/..%20/b", None),
        ("https://a/b?x=/..+/c", None),
        # Outside http, https, ws, wss, ftp and file, a host may be empty or
        # have a plain user name before it.
        ("sqlite:///data/x", "sqlite:///data/x"),
        ("ssh://git@github.com/x", "ssh://git@github.com/x"),
        ("redis://:pw@cache:6379/0", "redis://:pw@cache:6379/0"),
        ("ssh://a@b@c/x", None),
        ("ssh://git@/x", None),
        ("ssh://g%40t@h/x", None),
        ("http:///x", None),
        ("ftp://u@h/x", None),
        # Host letters are those Unicode 15.0 has, unchanged since.
        ("https://\u1c8a.example/x", None),
        ("https://\U0002ebf0.example/x", None),
        # A host is a name or an IPv6 address, then an optional port.
        ("https://b\u00fccher.example:8443/x", "https://b\u00fccher.example:8443/x"),
        ("https://[::1]:8080/x", "https://[::1]:8080/x"),
        ("https://a;b/x", None),
        ("https://a:80.b/x", None),
        ("https://a:/x", None),
        ("https://:80/x", None),
        ("https://*.a/x", None),
        ("https://a\uff0fb/x", None),
        ("https://[::1]x/x", None),
        # A part is a dot part up to its first ';', plain or encoded.
        ("https://a/b/..;/c", None),
        ("https://a/b/.;x/c", None),
        ("reports/..;/x", None),
        ("reports/..%3B/x", None),
        ("reports/a;b/x", "reports/a;b/x"),
        # A scheme in a name, then a host with '?', '#', '@' or '\\' in it.
        ("proxy/https://a?b/x", None),
        ("jdbc:pg://a#b/x", None),
        ("git/ssh://me@host/x", None),
        ("proxy/https:/a%3fb/x", None),
        ("proxy/https://a/b?c", "proxy/https:/a/b?c"),
        ("proxy/https://a%2fb/x", None),
        ("proxy/https://a%40b/x", None),
        ("proxy/https://a\uff20b/x", None),
        ("proxy/https://a\u2216b/x", None),
        ("proxy/http\u017f://a?b/x", "proxy/http\u017f:/a?b/x"),
        # The host name and user name are checked alone.
        ("ssh://git@../x", None),
        ("https://..:443/x", None),
        ("https://a..:443/x", "https://a../x"),
    ],
)
def test_normalisation(raw, expected):
    assert normalize_resource(raw) == expected


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("GET https://api.example/items*", "GET https://api.example/items*"),
        ("GET https://api.example/search?q=*", "GET https://api.example/search?q=*"),
        ("GET https://a/b/?x", "GET https://a/b/?x"),
        ("GET https://a#x", "GET https://a#x"),
        ("* https://*.example:*/**", "* https://*.example:*/**"),
        ("** https://a/**", "** https://a/**"),
        ("GET https://**/a/**", "GET https://**/a/**"),
        ("GET https://a#**", "GET https://a#**"),
        ("GET https://a/s?q=**", "GET https://a/s?q=**"),
        ("ssh://git@*.example/**", "ssh://git@*.example/**"),
        ("sqlite:///data/**", "sqlite:///data/**"),
        ("G*T https://a/x", "G*T https:/a/x"),
        ("GET https://a/b/", "GET https://a/b/"),
        ("GET https://a/**/?x", "GET https://a/**/?x"),
        # As older tools wrote it: the /** goes, which allows less.
        ("GET https://api.example/items?page=2/**", "GET https://api.example/items?page=2"),
        # Anything else reads as it always did.
        ("slack/#general/**", "slack/#general/**"),
        ("a?x/**", "a?x/**"),
    ],
)
def test_pattern_normalisation_keeps_a_query_whole(raw, expected):
    assert normalize_pattern(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "GET https://a?x/**/y",
        "GET https://a?x/../b",
        "GET https://a?x\\..",
        "GET https://a/.?x",
        "GET https://a/..#x",
        "GET https://a?x=**&y",
        "GET https://a/**?x",
        "GET https://a//b/?x",
        "https://a;b/**",
        "https://a:8x/**",
        "https://u@a/**",
        "reports/..;/x",
        "reports/.. /x",
        "reports/\uff0e\uff0e/x",
        "G**T https://a/x",
        "https://a/x ",
        "ssh://*@a/**",
        "https://u@a/**",
        "http:///**",
        "jdbc:pg://a?b/x",
        "proxy/https://a@b/x",
        "https://\u1c8a.example/**",
        "https://..:8443/**",
        "ssh://git@./x",
        "GET https://a/**?*",
        "GET https://a/**#**",
        "file://C:/a/**",
        "mongodb://a,b/x",
        "mysql://u:p%40@a/x",
        "proxy/https://a%2fb/**",
        "reports/..%20/x",
    ],
)
def test_a_pattern_with_a_dot_part_or_double_star_in_its_query_is_refused(raw):
    with pytest.raises(RuleError):
        normalize_pattern(raw)


def test_a_rule_ending_in_a_query_and_double_star_warns_once(caplog):
    raw = "GET https://warn.example/x?once=1/**"
    with caplog.at_level("WARNING", logger="vouch.policy.rules"):
        assert normalize_pattern(raw) == "GET https://warn.example/x?once=1"
        assert normalize_pattern(raw) == "GET https://warn.example/x?once=1"
    said = [r.getMessage() for r in caplog.records if "ends in /**" in r.getMessage()]
    assert len(said) == 1 and "allows only 'GET https://warn.example/x?once=1'" in said[0]


# What a web address's query may never do, checked over many made-up names.
# Before, every "/" counted everywhere: _flat_normalize and _flat_matches are
# that reading, kept here only to compare with.


def _flat_normalize(value):
    from vouch.policy.rules import _has_control_chars

    if not value or _has_control_chars(value) or _flat_hides_a_climb(value):
        return None
    parts = []
    for segment in value.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if not parts:
                return None
            parts.pop()
            continue
        parts.append(segment)
    return "/".join(parts) or None


_SPACE = " \u00a0\u1680\u2000-\u200b\u2028\u2029\u202f\u205f\u3000\ufeff"
_LOOK_ALIKE = {"\uff0e": ".", "\u2024": ".", "\ufe52": ".", "\u2025": "..", "\ufe30": ".."}
# The fullwidth ";" and "?", which some tools map to the plain ones.
_LOOK_ALIKE.update({"\uff1b": ";", "\uff1f": "?"})
_SLASH_LIKE = "\uff0f\uff3c\u2215\u2044\u29f8\u2216\ufe68\u00a5\u20a9"
_LOOK_ALIKE.update(dict.fromkeys(_SLASH_LIKE, "/"))
# What the dot check drops at both ends of a piece: a tab, the spaces, '+',
# the zero-width space, the byte-order mark and the control characters.
_ENDS = "\t +\u00a0\u1680" + "".join(map(chr, range(0x2000, 0x200C)))
_ENDS += "\u2028\u2029\u202f\u205f\u3000\ufeff"
_ENDS += "".join(map(chr, range(0x20))) + "".join(map(chr, range(0x7F, 0xA0)))


def _dotty(piece):
    """A '.' or '..' part: cut at its first ';', '?' or '#' (a fullwidth
    one too), without what tools drop at both of its ends, with look-alike
    dots read as dots; or one once its escapes are decoded once more."""

    def plain(text):
        text = "".join(_LOOK_ALIKE.get(c, c) for c in text)
        return re.split(r"[;?#]", text, maxsplit=1)[0].strip(_ENDS) in (".", "..")

    if plain(piece):
        return True
    seen = _seen(piece) if "%" in piece else None
    return seen is not None and seen != piece and any(plain(p) for p in seen.split("/"))


def _seen(text):
    """``text`` with every percent escape decoded as UTF-8, then a backslash
    and the look-alike slashes as '/' and the look-alike dots as dots. None
    when the escapes are not UTF-8 text."""
    from urllib.parse import unquote_to_bytes

    try:
        decoded = unquote_to_bytes(text).decode("utf-8")
    except UnicodeDecodeError:
        return None
    return "".join(_LOOK_ALIKE.get(c, "/" if c == "\\" else c) for c in decoded)


def _flat_hides_a_climb(value, anywhere=False):
    """The older check looked only before the first '?' or '#'. ``anywhere``
    looks at the whole name, split at every '/', '?' and '#', plain or
    encoded, and counts a part cut at its first ';' (plain or '%3b'), as
    names that are not web addresses are checked now."""
    if anywhere:
        segments = re.split(r"[/?#]|%3f|%23", value, flags=re.IGNORECASE)
    else:
        segments = re.split(r"[?#]", value, maxsplit=1)[0].split("/")
    for segment in segments:
        if anywhere:
            shown = _seen(segment)
            if shown is None:
                return True
        else:
            shown = re.sub(
                r"\\|%2[ef]|%5c",
                lambda m: "." if m.group(0).lower() == "%2e" else "/",
                segment,
                flags=re.IGNORECASE,
            )
        dot = _dotty if anywhere else (lambda piece: piece in (".", ".."))
        if shown != segment and any(dot(piece) for piece in shown.split("/")):
            return True
    return False


def _dot_after_mark(value):
    """True when a '.' or '..' part, plain or encoded, also before a ';',
    comes after the first '?' or '#', plain or encoded."""
    mark = re.search(r"[?#]|%3f|%23", value, re.IGNORECASE)
    if mark is None:
        return False
    tail = _seen(value[mark.start() :])
    return tail is None or any(_dotty(p) for p in tail.split("/"))


_TOKEN = r"(?:[A-Za-z][A-Za-z0-9_-]*|\*\*?)"

# A scheme of ASCII letters in a name, then a host with a character a URL
# reader may end it at, before the next '/'.
_ODD_HOST = r"[A-Za-z][A-Za-z0-9+.-]+:[/\\]+[^/]*?(?:[?#@\\" + _SLASH_LIKE + "\uff20\ufe6b]"
_ODD_HOST += r"|%3[fF]|%23|%40|%5[cC]|%2[fF])"


def _starts_like_a_url(value):
    """Text a URL reader may take for a web address: after slashes or spaces,
    a method word (a letter, then letters, digits, '_' and '-', or a '*' or
    '**') and spaces maybe, then a scheme of two or more characters, ':' and a
    '/' or a backslash."""
    return bool(
        re.match(rf"[/\\{_SPACE}]*(?:{_TOKEN}[{_SPACE}]+)?[A-Za-z][A-Za-z0-9+.-]+:[/\\]", value)
    )


def _now_refused_name(value):
    """What the rules now refuse in a name that is not a web address."""
    return (
        _starts_like_a_url(value)
        or _flat_hides_a_climb(value, anywhere=True)
        or _dot_after_mark(value)
        or any(_dotty(p) and p not in (".", "..") for p in (_seen(value) or "").split("/"))
        or bool(re.search(r"[A-Za-z][A-Za-z0-9+.-]+:[/\\]", value))
        and any(_dotty(p) for p in re.split(r"[/\\?#]", value))
        or bool(re.search(_ODD_HOST, value))
    )


def _now_refused_name_pattern(value):
    """What the rules now refuse in a rule for a name: one that starts like a
    web address, one no name can match because of the host after a scheme,
    or a part that reads as a dot part only when cut, stripped or read with
    look-alikes, or escapes that are not UTF-8 text."""
    return (
        _starts_like_a_url(value)
        or _seen(value) is None
        or bool(re.search(_ODD_HOST, value))
        or any(_dotty(p) and p not in (".", "..") for p in value.split("/") if p)
        or _flat_hides_a_climb(value, anywhere=True)
    )


def _older_patterns(raw, pattern):
    """The rules the older reading had for what ``pattern`` allows now: as
    written and in its one form (``pattern`` itself), each read as
    :func:`_older_readings` says."""
    older = _older_readings(raw, pattern)
    return older + (_older_readings(pattern, pattern) if pattern != raw else [])


def _older_readings(raw, pattern):
    """The rules the older reading had for what ``pattern`` allows now: as
    written; with '*' for a '**' method word; and for a query or fragment
    that ends in '**', the same with a '*' for each part of the rest. A rule
    that ends in '?**' also allows no query, or a fragment alone, and a host
    with ':*' also no port."""
    from vouch.policy.rules import _url_start

    if not _url_start(pattern):
        return [raw]
    written = re.sub(r"^\*\* ", "* ", pattern)
    found = re.match(r"((?:\S+ )?[^:]+://[^/?#]*?)(:\*)?([/?#].*|$)", written)
    no_port = []
    if found and found.group(2):
        bare = found.group(1) + found.group(3)
        no_port = _older_readings(bare, bare)
    tail = re.search(r"[?#].*", written)
    if tail is None or not written.endswith("**"):
        return [re.sub(r"^\*\* ", "* ", raw)] + no_port
    flat = re.sub(r"\*+$", "*", written[:-2] + "*")
    older = [raw, written] + [flat + "/*" * k for k in range(12)]
    if tail.group(0) == "?**":
        older += [written[:-3]] + [written[:-3] + "#*" + "/*" * k for k in range(12)]
    return older + no_port


def _spellings(value, pattern=None):
    """The ways the older reading could be handed one web address: as
    written and in its one form, each with or without a '/' before a query
    right after the host. When ``pattern`` has no query or fragment and its
    last part is '*' or '**', also without its query or fragment: such a rule
    allows any."""
    from vouch.policy.rules import normalize_resource

    one = normalize_resource(value)
    spelled = _spelled(value, pattern)
    return spelled + (_spelled(one, pattern) if one and one != value else [])


def _spelled(value, pattern):
    found = re.match(rf"((?:{_TOKEN} )?[A-Za-z][A-Za-z0-9+.-]+://)([^/?#]*)([^?#]*)(.*)", value)
    if found is None:
        return [value]
    start, host, path, tail = found.groups()
    paths = [path] + (["/", ""] if tail and not path.strip("/") else [])
    spelled = [start + host + p + tail for p in paths]
    if tail and pattern and not re.search(r"[?#]", pattern) and re.search(r"(^|/)\*\*?$", pattern):
        spelled += [start + host + p for p in paths]
    return spelled


def _flat_pattern(value):
    segments = [s for s in value.split("/") if s]
    if not segments or any(s in (".", "..") or ("**" in s and s != "**") for s in segments):
        return None
    return "/".join(segments)


def _flat_matches(pattern, resource):
    from vouch.policy.rules import _match_segments

    return _match_segments(pattern.split("/"), resource.split("/"))


_STARTS = ["", "", "GET https://", "https://", "POST http://h/", "GET https:/", "file://"]
_STARTS += ["/https://", "GET  https://", "proxy/https://", "C:/", "https://h"]
_STARTS += ["M-SEARCH https://", "* https://h:1", "C://", "jdbc:pg://"]
_STARTS += ["..%2f https://h/", "a%3b https://", "G# https://h", ".. https://", "** https://"]
_STARTS += ["ssh://git@", "sqlite:///", "x+y://u:p@h", "https://h/a?q=", "GET_1 https://h/"]
_STARTS += ["file://*/", "sqlite://*/", "ssh://*/", "ssh://git@*/"]
_STARTS += ["https://h:*/", "GET https://*.h/", "https://*:*/", "GET https://h/r?**"]


def _made_up(rng, pieces, most, starts=_STARTS):
    return rng.choice(starts) + "".join(rng.choice(pieces) for _ in range(rng.randint(1, most)))


_PATTERN_PIECES = ["a", "b", "pub", "*", "**", "/", "/", "?", "#", "x=", "&"]
_RESOURCE_PIECES = ["a", "b", "pub", "/", "/", "/", ".", "..", "?", "#", "\\", "x=", "%2e", "%3F"]
_RESOURCE_PIECES += [";", "@", "%3b", " ", "&", "%26", "%2f", "\uff0e", "\uff0f", "\u2025"]
_RESOURCE_PIECES += ["%20", "+", "\u2216", "\ufe30"]


def _built_from(rng, pattern):
    """A name shaped like ``pattern``: each ``**`` becomes a few parts and each
    ``*`` one part, some of them dots. Some get a query or fragment at the end,
    which a rule with none may or may not allow."""
    parts = ["a", "b", "..", ".", "%2e", "x=1", ""]
    deep = "/".join(rng.choice(parts) for _ in range(rng.randint(0, 3)))
    built = "".join(
        rng.choice(parts) if piece == "*" else piece
        for piece in re.split(r"(\*)", pattern.replace("**", "\0"))
    ).replace("\0", deep)
    return built + rng.choice(["?x=1", "#f", "?a&b", "/?x=1"] if rng.random() < 0.2 else [""])


def test_nothing_is_allowed_that_the_older_reading_refused():
    """Over many made-up rules and names: whatever the rules allow now, the
    older reading allowed too, and a name that is not a web address reads
    exactly as it did, unless _now_refused_name says it is refused now. Two
    spellings of one address count as one: with and without a '/' before a
    query right after the host, and as written and in its one form. A '**' method word reads as '*', and a query
    that ends in '**' as one with a '*' for each part of the rest. A rule
    with no query or fragment whose last part is '*' or '**' allows any."""
    import random

    from vouch.policy.rules import _url_start

    rng = random.Random(20261223)
    checked = same = hidden = 0
    for turn in range(60000):
        raw_pattern = _made_up(rng, _PATTERN_PIECES, 7)
        # Half are built from the pattern, so that they match often.
        raw_resource = (
            _made_up(rng, _RESOURCE_PIECES, 9) if turn % 2 else _built_from(rng, raw_pattern)
        )
        try:
            pattern = normalize_pattern(raw_pattern)
        except RuleError:
            pattern = None
        resource = normalize_resource(raw_resource)
        flat_pattern, flat = _flat_pattern(raw_pattern), _flat_normalize(raw_resource)
        if not _url_start(raw_resource):
            refused = _now_refused_name(raw_resource)
            hidden += refused and flat is not None
            assert resource == (None if refused else flat), raw_resource
        if not _url_start(raw_pattern):
            if _now_refused_name_pattern(raw_pattern):
                assert pattern is None, raw_pattern
            else:
                assert pattern == flat_pattern, raw_pattern
        if pattern is None or resource is None:
            continue
        allowed = resource_matches(pattern, resource)
        if not (_url_start(raw_pattern) or _url_start(raw_resource)):
            same += 1
            assert allowed == _flat_matches(flat_pattern, flat), (raw_pattern, raw_resource)
        if allowed:
            checked += 1
            rules = [_flat_pattern(p) for p in _older_patterns(raw_pattern, pattern)]
            older = [_flat_normalize(spelling) for spelling in _spellings(raw_resource, pattern)]
            assert any(r and f and _flat_matches(r, f) for r in rules for f in older), (
                raw_pattern,
                raw_resource,
            )
    assert checked > 6000 and same > 4000 and hidden > 100, (checked, same, hidden)


def test_a_slash_in_a_query_never_helps_a_rule_match():
    """A query's own '/' cannot line its text up with a rule's segments: the
    same address with those '/' left out is covered whenever it is."""
    import random

    rng = random.Random(1223)
    checked = 0
    for _ in range(80000):
        raw_pattern = _made_up(
            rng, [p for p in _PATTERN_PIECES if p not in "?#"], 7, ["GET hh://h/"]
        )
        raw_resource = _made_up(rng, _RESOURCE_PIECES, 9, ["GET hh://h/"])
        try:
            pattern = normalize_pattern(raw_pattern)
        except RuleError:
            continue
        resource = normalize_resource(raw_resource)
        if resource is None or not resource_matches(pattern, resource):
            continue
        at = min((resource.find(c) for c in "?#" if c in resource), default=-1)
        if at < 0:
            continue
        flat = resource[:at] + resource[at:].replace("/", "")
        if flat[-1].isspace():
            continue  # without its last '/' the address ends with a space
        checked += 1
        flattened = normalize_resource(flat)
        assert flattened is not None and resource_matches(pattern, flattened), (
            raw_pattern,
            raw_resource,
        )
    assert checked > 200


def test_a_long_name_is_read_at_once():
    """A long name, plain or in the shapes that slow a regular expression
    search, is refused at once: a resource or rule longer than 16384
    characters is unusable."""
    import time

    for value in (
        "a" * 200000,
        "a1" * 100000,
        "x/" + "a" * 200000 + "!:/x?",
        "reports/" + " " * 200000 + "x",
        "GET https://h/" + "a" * 200000 + "?q=" + "&" * 1000,
        "GET https://h/" + "a/" * 100000,
        "GET https://h/" + "/" * 200000 + "x",
    ):
        began = time.monotonic()
        assert normalize_resource(value) is None, value[:20]
        with pytest.raises(RuleError, match="longer than 16384 characters"):
            normalize_pattern(value)
        assert time.monotonic() - began < 2, value[:20]


def test_the_longest_resource_is_matched_at_once():
    """A resource of up to 16384 characters, the longest that is read,
    against a rule with a ** and 60 * parts, takes no longer than one an
    eighth as long, eight times over."""
    from functools import partial

    from _growth import TIMES, assert_grows_in_step

    heavy = normalize_pattern("GET https://api.example/**/" + "*/" * 60 + "z")
    # Little to match, so nearly all the work is the length of the resource.
    light = normalize_pattern("GET https://api.example/**/z")
    start = "GET https://api.example/"
    for part, count, end, fits in (
        ("a/", 8168, "z", True),
        ("a/", 8176, "", False),
        ("a", 16296, "", False),
    ):
        assert len(start + part * count + end) <= 16384
        small = normalize_resource(start + part * (count // TIMES) + end)
        large = normalize_resource(start + part * count + end)
        assert small is not None and large is not None
        for pattern in (heavy, light):
            assert resource_matches(pattern, small) is resource_matches(pattern, large) is fits
            assert_grows_in_step(
                partial(resource_matches, pattern, small),
                partial(resource_matches, pattern, large),
                f"{count} times {part}",
                limit=2,
            )


def test_the_advice_for_a_long_address_is_written_at_once():
    """The advice for a grant on a long web address with a query takes no
    longer to write than for a short one many times over."""
    import time

    from vouch.servers._signing_rules import _url_folder, allow_it

    for value in (
        "GET https://h/" + "a/" * 100000 + "a?q=1",
        "https://h/" + "a/" * 100000 + "?q=1",
    ):
        began = time.monotonic()
        allow_it(None, DID, "read_file", "filesystem", value, subtree=True)
        folder = _url_folder(value)
        assert time.monotonic() - began < 2, value[:20]
        assert folder == value.split("?")[0].rstrip("/") + "/**"


def test_normalising_twice_changes_nothing():
    import random

    rng = random.Random(42)
    for _ in range(40000):
        raw = _made_up(rng, _RESOURCE_PIECES, 9)
        once = normalize_resource(raw)
        if once is not None:
            assert normalize_resource(once) == once, raw


def test_a_dot_part_in_a_query_makes_a_url_invalid():
    rules = load_rules(
        doc(rule(action="GET", target="api", resource="GET https://api.example/public/**"))
    )
    for resource in (
        "GET https://api.example/private/y?q=/../../public/z",
        "GET https://api.example/private/y#/../../public/z",
        "GET https://api.example/private%3F/../public/z",
        "GET https://api.example/private/../public/z",
    ):
        assert rules.check(DID, "GET", "api", resource).reason == "invalid resource", resource
    assert rules.check(DID, "GET", "api", "GET https://api.example/public/z?page=2").allow
    assert rules.check(DID, "GET", "api", "GET https://api.example/public/app.js?v=1.2").allow


def test_traversal_cannot_reach_outside_the_glob():
    """The case the whole normalisation step exists for."""
    rules = load_rules(doc(rule(resource="reports/**")))
    decision = rules.check(DID, "read_file", "filesystem", "reports/../etc/passwd")
    assert not decision.allow
    assert decision.reason == "resource outside scope"


def test_leading_slash_and_double_slash_do_not_change_the_verdict():
    rules = load_rules(doc(rule(resource="reports/**")))
    for variant in ("reports/q3.txt", "/reports/q3.txt", "reports//q3.txt", "reports/./q3.txt"):
        assert rules.check(DID, "read_file", "filesystem", variant).allow, variant


def test_control_characters_are_refused_with_their_own_reason():
    rules = load_rules(doc(rule()))
    decision = rules.check(DID, "read_file", "filesystem", "reports/\x00etc")
    assert not decision.allow
    assert decision.reason == "invalid resource"


def test_a_rule_pattern_is_normalised_too():
    """'/reports/**' and 'reports/**' mean the same thing."""
    rules = load_rules(doc(rule(resource="/reports/**")))
    assert rules.check(DID, "read_file", "filesystem", "reports/q3.txt").allow


# ---------------------------------------------------------------------------
# Fail closed
# ---------------------------------------------------------------------------


def test_empty_rules_denies_everything():
    rules = load_rules({"version": 2, "rules": [], "deny_default": True})
    assert rules.ok
    assert not rules.check(DID, "read_file", "filesystem", "reports/q3.txt").allow


def test_no_rules_key_denies_everything():
    rules = load_rules({"version": 2, "deny_default": True})
    assert not rules.check(DID, "read_file", "filesystem", "reports/q3.txt").allow


@pytest.mark.parametrize(
    "document",
    [
        {"rules": []},  # no version
        {"version": 1, "rules": []},  # v1
        {"version": 2, "rules": {}},  # rules not a list
        {"version": 2, "rules": [{"did": DID}]},  # no allow
        {"version": 2, "rules": [{"did": "", "allow": []}]},
        {"version": 2, "rules": [{"allow": []}]},  # no did
        {"version": 2, "rules": [{"did": DID, "allow": [{"action": "a", "target": "b"}]}]},
        {"version": 2, "rules": [{"did": DID, "allow": [{}]}]},
        {"version": 2, "rules": [], "deny_default": False},
        "not a mapping",
        None,
    ],
)
def test_malformed_rules_deny_everything(document, caplog):
    rules = load_rules(document)
    assert not rules.ok
    decision = rules.check(DID, "read_file", "filesystem", "reports/q3.txt")
    assert not decision.allow
    assert decision.reason == "malformed rules"


def test_malformed_rules_are_logged(caplog):
    with caplog.at_level("ERROR"):
        load_rules({"version": 1, "rules": []})
    assert any("denying all calls" in r.getMessage() for r in caplog.records)


def test_a_typo_in_a_rule_key_is_rejected_not_ignored():
    """'resourse' must not become an allow-anything rule."""
    document = {
        "version": 2,
        "rules": [{"did": DID, "allow": [{"action": "a", "target": "b", "resourse": "x"}]}],
        "deny_default": True,
    }
    rules = load_rules(document)
    assert not rules.ok
    assert not rules.check(DID, "a", "b", "anything").allow


def test_unknown_block_key_is_rejected():
    document = {
        "version": 2,
        "rules": [{"did": DID, "allow": [], "deny": [rule()]}],
        "deny_default": True,
    }
    assert not load_rules(document).ok


@pytest.mark.parametrize("bad", ["a/**b", "a/../b", "a/./b", "", "**b"])
def test_malformed_resource_patterns_are_rejected(bad):
    assert not load_rules(doc(rule(resource=bad))).ok


def test_missing_rules_file_denies_everything(tmp_path):
    rules = load_rules_file(tmp_path / "nope.yaml")
    assert not rules.ok
    assert rules.check(DID, "read_file", "filesystem", "x").reason == "malformed rules"


# ---------------------------------------------------------------------------
# File loading
# ---------------------------------------------------------------------------


def test_loads_json_rules(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(doc(rule())))
    assert load_rules_file(path).check(DID, "read_file", "filesystem", "reports/x").allow


def test_loads_yaml_rules(tmp_path):
    pytest.importorskip("yaml")
    path = tmp_path / "rules.yaml"
    path.write_text(
        "version: 2\n"
        "rules:\n"
        f"  - did: {DID}\n"
        "    allow:\n"
        '      - {action: read_file, target: filesystem, resource: "reports/**"}\n'
        "deny_default: true\n"
    )
    rules = load_rules_file(path)
    assert rules.ok
    assert rules.check(DID, "read_file", "filesystem", "reports/q3.txt").allow
    assert not rules.check(DID, "read_file", "filesystem", "secrets/x").allow


def test_invalid_json_file_denies_everything(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text("{not json")
    assert not load_rules_file(path).ok


def test_rule_ids_are_assigned_when_absent():
    rules = load_rules(doc(rule(), rule(action="list_dir")))
    decision = rules.check(DID, "list_dir", "filesystem", "reports/x")
    assert decision.allow
    assert decision.rule_id == f"{DID}#1"


def test_several_rules_for_one_did_are_all_considered():
    rules = load_rules(doc(rule(), rule(action="list_dir", resource="logs/**")))
    assert rules.check(DID, "read_file", "filesystem", "reports/x").allow
    assert rules.check(DID, "list_dir", "filesystem", "logs/a/b").allow
    assert not rules.check(DID, "list_dir", "filesystem", "reports/x").allow


# ---------------------------------------------------------------------------
# The rules section of a policy: "*" blocks, "*" actions and targets, tiers
# ---------------------------------------------------------------------------


def test_empty_rules_deny_everything():
    assert not RuleSet().check(DID, "read_file", "filesystem", "reports/q3.txt").allow


def test_rules_file_check(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(doc(rule())))
    rules = load_rules_file(path)

    assert rules.check(DID, "read_file", "filesystem", "reports/q3.txt").allow
    assert not rules.check(DID, "read_file", "filesystem", "secrets/k").allow


def test_star_block_applies_to_any_issuer_and_star_fields_match_any():
    rules = load_policy_rules(
        [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "public/**"}]}]
    )
    assert rules.check(DID, "anything", "any-target", "public/a").allow
    assert rules.check(OTHER, "read_file", "filesystem", "public/a/b").allow
    assert (
        rules.check(OTHER, "read_file", "filesystem", "private/a").reason
        == "resource outside scope"
    )


def test_own_block_and_star_block_are_both_consulted():
    rules = load_policy_rules(
        [
            {"did": DID, "allow": [{"action": "write", "target": "t", "resource": "mine/**"}]},
            {"did": "*", "allow": [{"action": "read", "target": "t", "resource": "**"}]},
        ]
    )
    assert rules.check(DID, "write", "t", "mine/x").allow
    assert rules.check(DID, "read", "t", "anything").allow
    assert not rules.check(OTHER, "write", "t", "mine/x").allow
    assert rules.check(OTHER, "write", "t", "mine/x").reason == "no matching rule"


def test_a_did_with_no_block_and_no_star_block_is_unknown():
    rules = load_policy_rules([{"did": DID, "allow": [rule()]}])
    assert rules.check(OTHER, "read_file", "filesystem", "reports/a").reason == "unknown did"


def test_policy_rules_take_the_top_level_target_and_carry_a_tier():
    rules = load_policy_rules(
        [
            {
                "did": DID,
                "allow": [{"action": "pay", "resource": "**", "tier": "critical", "id": "pay"}],
            }
        ],
        default_target="billing",
    )
    decision = rules.check(DID, "pay", "billing", "x")
    assert decision.allow and decision.tier == "critical" and decision.rule_id == "pay"
    assert not rules.check(DID, "pay", "other", "x").allow


@pytest.mark.parametrize(
    "blocks",
    [
        [{"did": DID, "allow": [{"action": "pay", "resource": "**"}]}],  # no target anywhere
        [{"did": "not-a-did", "allow": [rule()]}],
        [{"did": DID, "allow": [rule(tier="urgent")]}],
        [{"did": DID, "allow": [rule(resourse="x")]}],
        {"did": DID},
    ],
)
def test_malformed_policy_rules_raise(blocks):
    with pytest.raises(RuleError):
        load_policy_rules(blocks)


def test_decision_is_immutable():
    """A decision is a verdict, not a mutable flag someone can flip later."""
    import dataclasses

    decision = Decision(True, "allowed", "r1")
    with pytest.raises(dataclasses.FrozenInstanceError):
        decision.allow = False  # type: ignore[misc]


def test_the_signers_subtree_check_keeps_a_query_whole():
    """A signer that hands authority on checks that a rule covers everything
    under the resource. A query's text cannot line up with that rule either."""
    from vouch.servers._signing_rules import _rules_cover_subtree

    rules = load_rules(
        doc(rule(action="GET", target="api", resource="GET https://api.example/**/public/**"))
    )
    for resource in (
        "GET https://api.example/private/y?x=/public/z",
        "GET https://api.example/private/y#/public/z",
    ):
        assert not _rules_cover_subtree(rules, DID, "GET", "api", resource), resource
    assert _rules_cover_subtree(rules, DID, "GET", "api", "GET https://api.example/v1/public/a?p=2")


def test_a_rule_written_for_a_resource_loads_and_allows_it():
    """`vouch policy init --resource` writes plain text as itself and what is
    under it. A web address's query has nothing under it, so that resource
    stays as it is."""
    from vouch.cli import _rule_resource

    for resource, written in (
        ("reports", "reports/**"),
        ("slack/#general", "slack/#general/**"),
        ("GET https://api.example/items?page=2", "GET https://api.example/items?page=2"),
        (
            "POST https://api.example/charge#sha256:00ff",
            "POST https://api.example/charge#sha256:00ff",
        ),
    ):
        assert _rule_resource(resource) == written
        assert resource_matches(normalize_pattern(written), normalize_resource(resource)), resource


@pytest.mark.parametrize(
    "patterns,resource,deep,covers",
    [
        (["files/*/**"], "files/#general", "files/#general/x/y", True),
        (["files/#general/*", "files/*/**"], "files/#general", "files/#general/x/y", True),
        # The path and the query are matched apart, so a ** at the end
        # covers the query and what is written under it.
        (
            ["GET https://api.example/*/**"],
            "GET https://api.example/items?page=2",
            "GET https://api.example/items?page=2/x",
            True,
        ),
        (
            ["GET https://api.example/items?page=2/*", "GET https://api.example/*/**"],
            "GET https://api.example/items?page=2",
            "GET https://api.example/items?page=2/x/y",
            True,
        ),
        # A rule with a query, or a * at its end, covers one level.
        (
            ["GET https://api.example/items?page=*"],
            "GET https://api.example/items?page=2",
            "GET https://api.example/items?page=2/x",
            False,
        ),
        (
            ["GET https://api.example/items/*"],
            "GET https://api.example/items",
            "GET https://api.example/items/x/y",
            False,
        ),
        (
            ["GET https://api.example/**"],
            "GET https://api.example/items?page=2",
            "GET https://api.example/items?page=2/x/y",
            True,
        ),
    ],
)
def test_covering_everything_under_takes_one_rule(patterns, resource, deep, covers):
    """The same cases run in the Go sidecar
    (TestCoveringEverythingUnderTakesOneRule), so the two agree. A grant is
    handed on only when what it covers, at every depth, is allowed."""
    from vouch.servers._signing_rules import _rules_cover_subtree, rules_problem

    rules = load_rules(doc(*(rule(resource=p, id=f"r{i}") for i, p in enumerate(patterns))))
    assert _rules_cover_subtree(rules, DID, "read_file", "filesystem", resource) is covers
    assert (
        rules_problem(rules, DID, "read_file", "filesystem", resource, subtree=True) is None
    ) is covers
    assert rules.check(DID, "read_file", "filesystem", deep).allow is covers


@pytest.mark.parametrize(
    "resource,wide",
    [
        ("GET https://a.example/v1/items?page=2", "GET https://a.example/v1/items?**"),
        ("https://a.example/x#top", "https://a.example/x#**"),
        ("https://a.example/?y=1", "https://a.example/?**"),
    ],
)
def test_the_advice_for_a_url_with_a_query_says_how_to_allow_any_query(resource, wide):
    """A rule for a web address with a query allows that query alone, and the
    advice says how to allow any query there instead."""
    from vouch.servers._signing_rules import allow_it

    word = "query" if "?" in resource else "fragment"
    for source in ("/srv/p.json", None):  # a command, then the rule to add
        advice = allow_it(source, DID, "read_file", "filesystem", resource)
        assert advice.endswith(f". To allow any {word} there, write {wide} instead"), advice
    rules = load_rules(doc(rule(resource=wide)))
    assert rules.check(DID, "read_file", "filesystem", resource).allow
    assert rules.check(DID, "read_file", "filesystem", wide[:-2] + "x=9").allow
    assert "To allow any" not in allow_it(
        "/srv/p.json", DID, "read_file", "filesystem", "reports/a?b"
    )


@pytest.mark.parametrize(
    "resource,folder,says",
    [
        (
            "https://a.example/x?y=1",
            "https://a.example/x/**",
            "for the address without its query and everything under it",
        ),
        (
            "GET https://api.example/v1/items?page=2",
            "GET https://api.example/v1/items/**",
            "under it",
        ),
        ("https://a.example/x/?y=1", "https://a.example/x/**", "without its query"),
        ("https://a.example?y=1", "https://a.example/**", "without its query"),
        ("https://a.example/?y=1", "https://a.example/**", "without its query"),
        ("slack/#general", None, "for that resource and everything under it"),
    ],
)
def test_the_advice_for_a_grant_on_a_url_with_a_query_names_it_without_the_query(
    resource, folder, says
):
    """A grant covers everything under its resource. Under a web address with
    a query, a rule for the address without its query and everything under it
    covers that, and the advice names that rule."""
    import shlex

    from vouch.servers._signing_rules import allow_it, rules_problem

    advice = allow_it("/srv/p.json", DID, "read_file", "filesystem", resource, subtree=True)
    assert says in advice, advice
    if folder is not None:
        bare = re.split(r"[?#]", resource)[0]
        assert advice.startswith(f"Ask for the grant on {bare}, without its query"), advice
        named = (f"--resource {shlex.quote(folder)}", f'"resource":"{folder}"')
        assert any(n in advice for n in named), advice
        rules = load_rules(doc(rule(resource=folder)))
        assert rules_problem(rules, DID, "read_file", "filesystem", resource, subtree=True) is None


def test_the_advice_for_a_url_with_a_dot_part_says_why():
    from vouch.servers._signing_rules import URL_FORM, allow_it

    for resource in (
        "https://a.example/x/../y",
        "GET https://a.example/f?path=a/../b",
        "https:/a.example/x",
        "https://a.example/x%2Fy",
    ):
        advice = allow_it("/srv/p.json", DID, "read_file", "filesystem", resource)
        assert advice == URL_FORM, advice
    assert "plain path" in allow_it("/srv/p.json", DID, "read_file", "filesystem", "x/./y")


def test_a_rule_for_a_web_address_is_written_in_its_one_form():
    """`vouch policy init --resource` writes a web address in the one form
    the rules read it in, so the file shows what matches."""
    from vouch.cli import _rule_resource

    for resource, written in (
        ("https://API.example/x", "https://api.example/x/**"),
        ("GET HTTPS://API.example:0443/my file?q=a b", "GET https://api.example/my%20file?q=a%20b"),
        ("https://h/caf%c3%a9/", "https://h/caf%C3%A9/**"),
        ("ssh://git@GitHub.com/org", "ssh://git@GitHub.com/org/**"),
    ):
        assert _rule_resource(resource) == written
        assert resource_matches(normalize_pattern(written), normalize_resource(resource)), resource


def test_the_advice_names_a_web_address_in_its_one_form():
    """The advice shows a web address the way the rules read it, so what the
    owner writes is what matches."""
    from vouch.servers._signing_rules import allow_it

    advice = allow_it(
        "/srv/p.json",
        DID,
        "read_file",
        "filesystem",
        "GET HTTPS://API.example:0443/v1/my items?page=2",
        subtree=True,
    )
    assert advice.startswith(
        "Ask for the grant on GET https://api.example/v1/my%20items, without its query"
    ), advice
    assert '"resource":"GET https://api.example/v1/my%20items/**"' in advice, advice
    advice = allow_it(
        "/srv/p.json", DID, "read_file", "filesystem", "https://API.example/caf%c3%a9"
    )
    assert advice.endswith("--resource https://api.example/caf%C3%A9"), advice
    advice = allow_it("/srv/p.json", DID, "read_file", "filesystem", "https://API.example/x?q=a b")
    assert advice.endswith("write https://api.example/x?** instead"), advice
    assert "https://api.example/x?q=a%20b" in advice, advice


def test_the_warning_for_a_dropped_ending_shows_the_one_form(caplog):
    with caplog.at_level("WARNING", logger="vouch.policy.rules"):
        assert normalize_pattern("https://H.example/a?q=é/**") == "https://h.example/a?q=%C3%A9"
    said = [r.getMessage() for r in caplog.records if "ends in /**" in r.getMessage()]
    assert len(said) == 1 and "allows only 'https://h.example/a?q=%C3%A9'" in said[0], said


def test_a_web_address_with_a_lone_surrogate_is_refused():
    """A lone surrogate is not text, so no web address holds one."""
    assert normalize_resource("https://h/a\ud800b") is None
    with pytest.raises(RuleError):
        normalize_pattern("https://h/a\ud800b")
    assert normalize_resource("https://h/a\U0001f600b") == "https://h/a%F0%9F%98%80b"


def test_the_upper_case_host_letters_are_the_letters_unicode_calls_upper_case():
    """The shared table lists the host letters whose Unicode category is Lu
    or Lt, the same in Unicode 15.0, 15.1 and 16.0, as the host letters
    are."""
    import unicodedata
    from pathlib import Path

    table = json.loads(
        (
            Path(__file__).resolve().parents[1]
            / "test-vectors"
            / "policy-rules"
            / "host-letters.json"
        ).read_text(encoding="utf-8")
    )
    upper = {c for a, b in table["upper"] for c in range(a, b + 1)}
    letters = {c for a, b in table["ranges"] for c in range(a, b + 1)}
    assert upper <= letters and 0xC4 in upper and 0x1C5 in upper and 0xE4 not in upper
    if unicodedata.unidata_version not in ("15.0.0", "15.1.0", "16.0.0"):
        pytest.skip(f"this Python has Unicode {unicodedata.unidata_version}")
    assert upper == {c for c in letters if unicodedata.category(chr(c)) in ("Lu", "Lt")}
