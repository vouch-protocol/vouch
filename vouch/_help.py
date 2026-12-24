"""Help for refusals and errors: one or two plain sentences on what to do next.

The wording lives in one table, ``scripts/reference/help.json``. The generator
``scripts/reference/gen_help.py`` copies it into ``vouch/_help_data.py`` and into
the TypeScript, Go and Rust tables. The shared cases in
``test-vectors/refusal-help/cases.json`` check that every language finds the
same help for the same text.

Help is fixed text. It never repeats what the caller sent, and it is never part
of anything that is signed or canonicalized.

How a text finds its help, in this order:

1. The exact reason. A detail with its own row wins over the reason's row.
2. A reason written as a template, such as ``credential <index> failed
   verification``. Each ``<...>`` part matches any text that is not empty.
3. A wrapper around another text, such as ``REJECTED: <inner>``. The first
   wrapper that fits decides, and the text inside is looked up.
4. A code with a ``root_``, ``recognized_issuer_`` or ``identity_`` prefix uses
   the code after the prefix.
5. A core error uses its kind, the text before the first colon.

Steps 2 to 5 run only on texts of at most ``MAX_LOOKUP_BYTES`` bytes of UTF-8,
so the lookup stays fast whatever the text is.
"""

from __future__ import annotations

from typing import List, Optional, Sequence

from vouch import _help_data as _d

__all__ = ["help_for", "help_for_message", "help_for_group", "is_table_text"]


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8", "surrogatepass"))


def _fit(parts: Sequence[str], text: str) -> Optional[List[str]]:
    """The text in each ``<...>`` gap when ``text`` fits the template, else None.

    ``parts`` are the template's fixed pieces, one more than its gaps. Every gap
    holds at least one character, and each middle piece is placed at its first
    possible spot, so all languages read the gaps the same way.
    """
    first = parts[0]
    if not text.startswith(first):
        return None
    pos = len(first)
    gaps: List[str] = []
    for piece in parts[1:-1]:
        at = text.find(piece, pos + 1)
        if at < 0:
            return None
        gaps.append(text[pos:at])
        pos = at + len(piece)
    last = parts[-1]
    end = len(text) - len(last)
    if end < pos + 1 or not text.endswith(last):
        return None
    gaps.append(text[pos:end])
    return gaps


def _reason_key(reason: str, small: bool) -> Optional[str]:
    if reason in _d.REASONS:
        return reason
    if not small:
        return None
    for parts, key in _d.TEMPLATES:
        if _fit(parts, reason) is not None:
            return key
    return None


def _detail_help(key: str, detail: str) -> Optional[str]:
    rows = _d.DETAILS.get(key)
    if rows is None:
        return None
    exact, templates = rows
    if detail in exact:
        return exact[detail]
    if _utf8_len(detail) > _d.MAX_LOOKUP_BYTES:
        return None
    for parts, text in templates:
        if _fit(parts, detail) is not None:
            return text
    return None


def _lookup(reason: str, detail: Optional[str], depth: int) -> Optional[str]:
    small = _utf8_len(reason) <= _d.MAX_LOOKUP_BYTES
    key = _reason_key(reason, small)
    if key is not None:
        if detail is not None:
            found = _detail_help(key, detail)
            if found is not None:
                return found
        return _d.REASONS[key]
    if not small or depth >= _d.MAX_DEPTH:
        return None
    for parts, inner in _d.WRAPPERS:
        gaps = _fit(parts, reason)
        if gaps is not None:
            return _lookup(gaps[inner], None, depth + 1)
    for prefix in _d.PREFIXES:
        if reason.startswith(prefix) and len(reason) > len(prefix):
            return _lookup(reason[len(prefix) :], None, depth + 1)
    head, colon, _ = reason.partition(":")
    if colon:
        head = head.strip()
        head = _d.KIND_ALIASES.get(head, head)
        if head in _d.KINDS:
            return _d.REASONS[head]
    return None


def help_for(reason: object, detail: object = None) -> Optional[str]:
    """The help for a refusal reason, and its detail when there is one.

    Returns None when the table has no help for the text. A refusal is never
    held back for want of help.
    """
    if not isinstance(reason, str) or not reason:
        return None
    return _lookup(reason, detail if isinstance(detail, str) and detail else None, 0)


def _message(text: str, exit_code: Optional[int], depth: int) -> Optional[str]:
    found = help_for(text)
    if found is not None:
        return found
    if _utf8_len(text) <= _d.MAX_LOOKUP_BYTES:
        if depth == 0:
            for prefix in _d.TOOL_PREFIXES:
                if text.startswith(prefix):
                    inner = _message(text[len(prefix) :], None, 1)
                    return inner if inner is not None else _d.GROUP_HELP[_d.TOOL_GROUP]
        for _name, text_help, prefixes, contains, _exits in _d.GROUPS:
            if any(text.startswith(p) for p in prefixes) or any(c in text for c in contains):
                return text_help
        fields = text.split(": ", 2)
        if len(fields) == 3 and (fields[1] == "" or fields[1].startswith("/")):
            return _d.GROUP_HELP[_d.SHAPE_GROUP]
    if exit_code is not None:
        for _name, text_help, _prefixes, _contains, exits in _d.GROUPS:
            if exit_code in exits:
                return text_help
    return None


def help_for_message(text: object, exit_code: Optional[int] = None) -> str:
    """The help for an error a command or a server prints, by its text.

    Known reasons get their own help, then the message groups (missing
    identity, policy problems, and so on) are tried, then the exit code. Text
    that matches nothing gets the general help for an unexpected error.
    """
    if not isinstance(text, str):
        text = ""
    code = exit_code if isinstance(exit_code, int) and not isinstance(exit_code, bool) else None
    found = _message(text.strip(), code, 0)
    return found if found is not None else _d.GROUP_HELP[_d.FALLBACK_GROUP]


def help_for_group(name: str) -> Optional[str]:
    """The help for a message group, for code that knows its group already
    (for example from the type of the error it caught)."""
    return _d.GROUP_HELP.get(name)


_TEXTS: Optional[frozenset] = None


def is_table_text(text: object) -> bool:
    """True when ``text`` is, word for word, one of the help table's texts.

    Code that passes on a ``help`` it was handed (an error's attribute, a
    header) checks it here first, so only the table's fixed text is ever
    repeated, never words from somewhere else.
    """
    global _TEXTS
    if _TEXTS is None:
        texts = set(_d.REASONS.values()) | set(_d.GROUP_HELP.values())
        for exact, templates in _d.DETAILS.values():
            texts.update(exact.values())
            texts.update(found for _parts, found in templates)
        _TEXTS = frozenset(texts)
    return isinstance(text, str) and text in _TEXTS
