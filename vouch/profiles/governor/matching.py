"""Whether a pinned argument value was written in a span's text.

An ``owner`` argument must be a value the owner wrote, and a ``vouched``
argument one a signed peer wrote. :func:`value_appears_in` is the rule:

- case-fold and collapse whitespace in the value and the text;
- strip surrounding quotes and trailing ``. ! ? ; : ,`` from the value;
- find the value as a substring, with a word boundary on each side whose
  edge character is a letter, digit or underscore;
- a number is compared in its plain decimal form, so 100 matches "100"
  and not "1000".

Booleans, null, objects, lists and non-finite numbers never match, and
date and time forms get no special treatment, so the task is refused and
the owner is asked.
"""

from __future__ import annotations

import math
import re
from decimal import Decimal
from typing import Any, Optional

_QUOTES = "\"'`“”‘’"
_TRAILING = ".!?;:,"


def fold(text: str) -> str:
    """Case-folded, with each run of whitespace one space and none at the ends."""
    return " ".join(text.casefold().split())


def value_text(value: Any) -> Optional[str]:
    """The form of ``value`` that is looked for, or None when it has none."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        text = format(Decimal(repr(value)), "f")
        text = text.rstrip("0").rstrip(".") if "." in text else text
        return "0" if text in ("-0", "") else text
    if isinstance(value, int):
        try:
            return str(value)
        except ValueError:  # beyond the interpreter's digit limit
            return None
    text, previous = fold(value), None
    while text != previous:
        previous = text
        text = text.strip(_QUOTES).rstrip(_TRAILING).strip()
    return text or None


def _word(char: str) -> bool:
    return char.isalnum() or char == "_"


def value_appears_in(value: Any, text: str) -> bool:
    """True when ``value`` is written in ``text`` by the rule above."""
    needle = value_text(value)
    if not needle or not isinstance(text, str):
        return False
    left = r"(?<!\w)" if _word(needle[0]) else ""
    right = r"(?!\w)" if _word(needle[-1]) else ""
    return re.search(left + re.escape(needle) + right, fold(text)) is not None
