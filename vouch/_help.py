"""Help and codes for refusals and errors.

Help is one or two plain sentences on what to do next. A code is one fixed word
for a refused chain of grants or a credential used again, spelled the same in
every language, so a program can match on it.

The wording lives in one table, ``scripts/reference/help.json``. The generator
``scripts/reference/gen_help.py`` copies it into ``vouch/_help_data.py`` and into
the TypeScript, Go and Rust tables. The shared cases in
``test-vectors/refusal-help/cases.json`` check that every language finds the
same help for the same text.

Help and codes are fixed text. They never repeat what the caller sent, they are
never part of anything that is signed or canonicalized, and nothing reads a code
to decide whether a call may run.

How a text finds its row, in this order. The help and the code are both read
from that one row:

1. The exact reason. A detail with its own row wins over the reason's row.
2. A reason written as a template, such as ``credential <index> failed
   verification``. Each ``<...>`` part matches any text that is not empty.
3. A wrapper around another text, such as ``REJECTED: <inner>``. The first
   wrapper that fits decides, and the text inside is looked up.
4. A code with a ``root_``, ``recognized_issuer_`` or ``identity_`` prefix uses
   the code after the prefix.
5. A core error, such as ``json error: <text>``, uses the row of the text
   after its kind (one space after the colon is skipped) when that text has
   one, and else the row of its kind, the text before the first colon.

A detail with a row of its own gives that row's help. The detail row is the
exact detail, or else the detail template it fits. A code comes from an exact
detail only.

Steps 2 to 5 run only on texts of at most ``MAX_LOOKUP_BYTES`` bytes of UTF-8,
so the lookup stays fast whatever the text is.

A reason or detail that holds a zero byte has no row, so it has no help and no
code. The C ABI reads a text only up to a zero byte, so this keeps every
language on the same answer.

A few reasons also have help for one case, such as which check failed. Code that
knows the case passes it (``help_for(reason, detail, case)``), and the case's
help is used when the exact reason has that case and the case is for this
detail. The reason, detail and code stay as they are. ``verifier_help_case``
gives the case that fits a verifier's refusal text and cause.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from vouch import _help_data as _d

__all__ = [
    "REFUSAL_CODES",
    "code_for",
    "grant_code_for",
    "help_for",
    "help_for_group",
    "help_for_message",
    "is_table_text",
    "verifier_help_case",
]

#: The fixed codes a refusal can carry, spelled the same in every language.
REFUSAL_CODES: Tuple[str, ...] = _d.REFUSAL_CODES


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


def _find(reason: str, detail: Optional[str], depth: int) -> Optional[Tuple[str, Optional[str]]]:
    """The table row a text belongs to: its key, and the detail that still counts."""
    small = _utf8_len(reason) <= _d.MAX_LOOKUP_BYTES
    key = _reason_key(reason, small)
    if key is not None:
        return key, detail
    if not small or depth >= _d.MAX_DEPTH:
        return None
    for parts, inner in _d.WRAPPERS:
        gaps = _fit(parts, reason)
        if gaps is not None:
            return _find(gaps[inner], None, depth + 1)
    for prefix in _d.PREFIXES:
        if reason.startswith(prefix) and len(reason) > len(prefix):
            return _find(reason[len(prefix) :], None, depth + 1)
    head, colon, rest = reason.partition(":")
    if colon:
        head = head.strip()
        head = _d.KIND_ALIASES.get(head, head)
        if head in _d.KINDS:
            if rest.startswith(" "):
                rest = rest[1:]
            inner = _find(rest, None, depth + 1) if rest else None
            return inner if inner is not None else (head, None)
    return None


def _row(reason: object, detail: object) -> Optional[Tuple[str, Optional[str]]]:
    if not isinstance(reason, str) or not reason or "\x00" in reason:
        return None
    if isinstance(detail, str) and "\x00" in detail:
        return None
    return _find(reason, detail if isinstance(detail, str) and detail else None, 0)


def _case_help(reason: object, detail: object, case: object) -> Optional[str]:
    """The help for ``case`` of the exact ``reason``, when it is for ``detail``."""
    if not isinstance(case, str) or not isinstance(reason, str) or "\x00" in reason:
        return None
    found = _d.CASES.get((reason, case))
    if found is None:
        return None
    wanted, text = found
    given = detail if isinstance(detail, str) and detail else None
    return text if wanted is None or wanted == given else None


_TIME = re.compile(_d.TIME_PATTERN)


def _timed(reason: object, case: object, text: str, time: object) -> str:
    """``text`` with the case's time sentence, when the case has one and
    ``time`` is written exactly as UTC ISO 8601 with Z; else ``text``."""
    if not isinstance(time, str) or _TIME.fullmatch(time) is None:
        return text
    parts = _d.CASE_TIMES.get((reason, case)) if isinstance(reason, str) else None
    if parts is None:
        return text
    return f"{text} {parts[0]}{time}{parts[1]}"


def help_for(
    reason: object, detail: object = None, case: object = None, time: object = None
) -> Optional[str]:
    """The help for a refusal reason, and its detail when there is one.

    ``case`` names one case of the reason, such as which check failed, when
    the caller knows it (``verifier_help_case``). Its help is used when the
    table has it for this exact reason and detail; otherwise the case changes
    nothing. ``time`` is a time the case's help may name, such as when a
    request stopped being valid. It is added, in the table's sentence, only
    after the case's own help and only when it is written exactly as UTC ISO
    8601 with Z. A caller hands over only a time it has checked: one from a
    signature that holds.

    Returns None when the table has no help for the text. A refusal is never
    held back for want of help.

    Example::

        from vouch._help import help_for

        print(help_for("no matching rule"))
    """
    found_case = _case_help(reason, detail, case)
    if found_case is not None:
        return _timed(reason, case, found_case, time)
    row = _row(reason, detail)
    if row is None:
        return None
    key, found_detail = row
    if found_detail is not None:
        found = _detail_help(key, found_detail)
        if found is not None:
            return found
    return _d.REASONS[key]


def verifier_help_case(reason: object, cause: object = None) -> Optional[str]:
    """The case of ``credential did not verify`` that fits what the verifier
    found: its refusal text, and its cause (for the log) when it gave one.

    None when no case fits, so the general help stays. A refusal for the
    validity window has a case only when the verifier also checked the
    signature, because only then are the times the signer's.

    Example:
      ```python
      from vouch._help import verifier_help_case

      print(verifier_help_case("the signature does not verify"))  # signature
      print(verifier_help_case("the credential expired", "the signature holds"))  # expired
      print(verifier_help_case("the credential expired"))  # None
      ```
    """
    if not isinstance(reason, str):
        return None
    return _d.VERIFIER_CASES.get((reason, cause if isinstance(cause, str) and cause else None))


def code_for(reason: object, detail: object = None) -> Optional[str]:
    """The fixed code for a refusal reason, and its detail when there is one.

    One of ``REFUSAL_CODES``, or None when the refusal has no code. For showing,
    logging and testing only: never decide on it whether a call may run.

    Example:
      ```python
      from vouch.refusals import code_for

      print(code_for("credential already used"))  # nonce_replay
      print(code_for("scope_exceeds_parent:resource"))  # scope_exceeds_parent
      print(code_for("no credential"))  # None
      ```
    """
    row = _row(reason, detail)
    if row is None:
        return None
    key, found_detail = row
    if found_detail is not None:
        found = _d.DETAIL_CODES.get((key, found_detail))
        if found is not None:
            return found
    return _d.CODES.get(key)


def grant_code_for(reason: object) -> Optional[str]:
    """The fixed code when ``reason`` refuses a grant inside a chain.

    A text that says nothing about chains on its own, such as "the signature
    does not verify", has a code here because the credential it refuses is a
    grant. The table says which texts no code fits. Any other text, listed
    or not, is about the grant's shape.
    """
    if not isinstance(reason, str) or not reason:
        return None
    code = code_for(reason)
    if code is not None:
        return code
    row = _row(reason, None)
    if row is not None and row[0] in _d.GRANT_CODES:
        return _d.GRANT_CODES[row[0]]
    return "malformed_delegation"


class _KeepsCode:
    """Keeps a code given where a refusal is made with the words it is for.

    ``Decision`` and ``FleetResult`` both use this, so they follow one rule.
    The code sits in a slot, outside the dataclass fields and outside
    ``vars()``, so how a result prints, what it equals and what ``vars()``
    holds stay as they were. It is read back only while the reason and detail
    are the words it was given for, and else the code comes from the words.
    ``copy`` and ``pickle`` keep it. A new object made from the fields, such as
    ``dataclasses.replace(x)`` or ``X(**vars(x))``, reads its code from its
    own words.
    """

    __slots__ = ("_given", "_case")

    def _keep_code(self, code: Optional[str], reason: Optional[str], detail: Optional[str]) -> None:
        given = (code, (reason, detail)) if code in REFUSAL_CODES else None
        object.__setattr__(self, "_given", given)

    def _code_of(self, reason: Optional[str], detail: Optional[str]) -> Optional[str]:
        given = getattr(self, "_given", None)
        if given is not None and given[1] == (reason, detail) and given[0] in REFUSAL_CODES:
            return given[0]
        return code_for(reason, detail)

    def _keep_case(
        self,
        case: Optional[str],
        reason: Optional[str],
        detail: Optional[str],
        time: Optional[str] = None,
    ) -> None:
        """Keep the help case (``help_for``), and the time it may name, for
        these words, the same way."""
        if not isinstance(case, str):
            kept: Any = None
        elif isinstance(time, str):
            kept = (case, (reason, detail), time)
        else:
            kept = (case, (reason, detail))
        object.__setattr__(self, "_case", kept)

    def _case_of(self, reason: Optional[str], detail: Optional[str]) -> Optional[str]:
        kept = getattr(self, "_case", None)
        if kept is not None and kept[1] == (reason, detail):
            return kept[0]
        return None

    def _case_time_of(self, reason: Optional[str], detail: Optional[str]) -> Optional[str]:
        """The time kept with the help case for these words, or None."""
        kept = getattr(self, "_case", None)
        if kept is not None and len(kept) == 3 and kept[1] == (reason, detail):
            return kept[2]
        return None

    def __getstate__(self) -> Tuple[Any, ...]:
        state: Tuple[Any, ...] = (dict(self.__dict__), getattr(self, "_given", None))
        case = getattr(self, "_case", None)
        return state + (case,) if case is not None else state

    def __setstate__(self, state: Any) -> None:
        case = None
        if isinstance(state, tuple) and len(state) == 3:
            state, case = state[:2], state[2]
        own, given = state if isinstance(state, tuple) and len(state) == 2 else (state, None)
        if isinstance(own, dict):
            self.__dict__.update(own)
        if not (isinstance(given, tuple) and len(given) == 2 and isinstance(given[1], tuple)):
            given = None
        if not (
            isinstance(case, tuple)
            and len(case) in (2, 3)
            and isinstance(case[0], str)
            and isinstance(case[1], tuple)
            and (len(case) == 2 or isinstance(case[2], str))
        ):
            case = None
        object.__setattr__(self, "_given", given)
        object.__setattr__(self, "_case", case)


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
        texts.update(found for _detail, found in _d.CASES.values())
        for exact, templates in _d.DETAILS.values():
            texts.update(exact.values())
            texts.update(found for _parts, found in templates)
        _TEXTS = frozenset(texts)
    if not isinstance(text, str):
        return False
    if text in _TEXTS:
        return True
    # A case's help with its time sentence, the time written as UTC with Z.
    for (reason, case), (before, after) in _d.CASE_TIMES.items():
        found = _d.CASES.get((reason, case))
        if found is None:
            continue
        lead = f"{found[1]} {before}"
        if text.startswith(lead) and text.endswith(after):
            middle = text[len(lead) : len(text) - len(after)]
            if _TIME.fullmatch(middle) is not None:
                return True
    return False
