#!/usr/bin/env python3
"""Write the Unicode tables of the Rust core's text form check.

A signed MCP call refuses a template value that Unicode can write in two ways,
because the guard and the signer could then read two different texts as one.
Python asks ``unicodedata.normalize("NFC", text) == text`` and the same for
NFKC. The Rust core has no Unicode library, so it asks the same question with
these tables, all taken from Python's own ``unicodedata``:

* ``COMBINING``: the combining class of each character that has one, as
  ``(first, last, class)`` ranges.
* ``DECOMPOSE``: each character that Unicode splits into others (one level),
  as ``(character, first, second)``; ``second`` is 0 when it is one character.
  Hangul syllables are left out, as they are split by a formula.
* ``COMPOSE``: each pair that NFC joins into one character, as
  ``(first, second, joined)``, sorted by the pair.
* ``COMPATIBLE``: the characters NFKC changes and NFC keeps, or whose parts
  NFKC changes, as ``(first, last)`` ranges.

The tables use one Unicode version, ``UNICODE``: the same one as the core's
printable table (``py_printable.rs``). Run it with a Python whose
``unicodedata`` has that version (Python 3.12 has 15.0.0), from the top of
the repository::

    python3.12 scripts/gen_text_form.py

Any other version is refused, so the tables never change by accident.

It writes ``core/vouch-core/src/text_form_data.rs``. With ``--check`` it only
says whether that file is up to date.
"""

from __future__ import annotations

import argparse
import sys
import unicodedata
from pathlib import Path
from typing import Iterable, List, Tuple

#: The Unicode version of every table in the core.
UNICODE = "15.0.0"

OUT = Path(__file__).resolve().parent.parent / "core" / "vouch-core" / "src" / "text_form_data.rs"

#: Hangul syllables, split and joined by a formula (Unicode 3.12).
HANGUL_FIRST = 0xAC00
HANGUL_LAST = 0xD7A3

#: Code points that are not characters on their own.
SURROGATES = range(0xD800, 0xE000)


def characters() -> Iterable[Tuple[int, str]]:
    for cp in range(0x110000):
        if cp not in SURROGATES:
            yield cp, chr(cp)


def ranges(points: List[int]) -> List[Tuple[int, int]]:
    """Sorted code points as ``(first, last)`` runs."""
    out: List[Tuple[int, int]] = []
    for cp in points:
        if out and out[-1][1] + 1 == cp:
            out[-1] = (out[-1][0], cp)
        else:
            out.append((cp, cp))
    return out


def combining() -> List[Tuple[int, int, int]]:
    out: List[Tuple[int, int, int]] = []
    for cp, ch in characters():
        cls = unicodedata.combining(ch)
        if not cls:
            continue
        if out and out[-1][1] + 1 == cp and out[-1][2] == cls:
            out[-1] = (out[-1][0], cp, cls)
        else:
            out.append((cp, cp, cls))
    return out


def decompose() -> List[Tuple[int, int, int]]:
    out: List[Tuple[int, int, int]] = []
    for cp, ch in characters():
        if HANGUL_FIRST <= cp <= HANGUL_LAST:
            continue
        mapping = unicodedata.decomposition(ch)
        if not mapping or mapping.startswith("<"):
            continue
        parts = [int(p, 16) for p in mapping.split()]
        if len(parts) not in (1, 2):
            raise SystemExit(f"U+{cp:04X} splits into {len(parts)} characters at one level")
        out.append((cp, parts[0], parts[1] if len(parts) == 2 else 0))
    return out


def compose(split: List[Tuple[int, int, int]]) -> List[Tuple[int, int, int]]:
    """The pairs NFC joins: a two-part split that NFC itself gives back."""
    out = []
    for cp, first, second in split:
        if second and unicodedata.normalize("NFC", chr(first) + chr(second)) == chr(cp):
            out.append((first, second, cp))
    return sorted(out)


def compatible() -> List[Tuple[int, int]]:
    points = [
        cp
        for cp, ch in characters()
        if unicodedata.normalize("NFKD", ch) != unicodedata.normalize("NFD", ch)
    ]
    return ranges(points)


def rows(items: List[str], width: int = 100) -> List[str]:
    lines, line = [], "   "
    for item in items:
        if len(line) + 1 + len(item) > width:
            lines.append(line)
            line = "   "
        line += " " + item
    if line.strip():
        lines.append(line)
    return lines


def table(name: str, kind: str, doc: str, items: List[str]) -> List[str]:
    return [
        *(f"/// {line}" for line in doc.splitlines()),
        "#[rustfmt::skip]",
        f"pub(crate) const {name}: &[{kind}] = &[",
        *rows(items),
        "];",
        "",
    ]


def render() -> str:
    split = decompose()
    joined = compose(split)
    hexed = lambda n: f"0x{n:04X}"  # noqa: E731
    lines = [
        "//! The tables of `text_form.rs`, made by `scripts/gen_text_form.py` from",
        f"//! Python's `unicodedata` (Unicode {UNICODE}). Do not edit them by hand:",
        "//! run the script again.",
        "",
        "#[allow(unused_imports)]",
        "use crate::prelude::*;",
        "",
        "/// The Unicode version these tables come from. The tests read it.",
        "#[cfg(test)]",
        f'pub(crate) const UNICODE_VERSION: &str = "{UNICODE}";',
        "",
    ]
    lines += table(
        "COMBINING",
        "(u32, u32, u8)",
        "`(first, last, class)`: the combining class of every character that has\n"
        "one. Every other character has class 0.",
        [f"({hexed(a)}, {hexed(b)}, {c})," for a, b, c in combining()],
    )
    lines += table(
        "DECOMPOSE",
        "(u32, u32, u32)",
        "`(character, first, second)`: what Unicode splits a character into, one\n"
        "level at a time. `second` is 0 for one character. Sorted.",
        [f"({hexed(a)}, {hexed(b)}, {hexed(c)})," for a, b, c in split],
    )
    lines += table(
        "COMPOSE",
        "(u32, u32, u32)",
        "`(first, second, joined)`: the pairs NFC joins into one character, sorted\nby the pair.",
        [f"({hexed(a)}, {hexed(b)}, {hexed(c)})," for a, b, c in joined],
    )
    lines += table(
        "COMPATIBLE",
        "(u32, u32)",
        "`(first, last)`: characters that NFKC writes otherwise than NFC does.",
        [f"({hexed(a)}, {hexed(b)})," for a, b in compatible()],
    )
    return "\n".join(lines).rstrip("\n") + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="only say whether the file is current")
    args = parser.parse_args()
    if unicodedata.unidata_version != UNICODE:
        print(
            f"this Python has Unicode {unicodedata.unidata_version}; the tables use "
            f"Unicode {UNICODE}: run it with python3.12",
            file=sys.stderr,
        )
        return 2
    text = render()
    if args.check:
        same = OUT.exists() and OUT.read_text(encoding="utf-8") == text
        print("text_form_data.rs is current" if same else "text_form_data.rs is out of date")
        return 0 if same else 1
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
