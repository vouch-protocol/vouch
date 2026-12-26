#!/usr/bin/env python3
"""Make core/vouch-core/src/payee_letters.rs from Python's own Unicode data.

Vouch Protocol gives each payee one key, however its name is spelled. The rule
is `_norm_cp` in vouch/profiles/budgets. It uses the Unicode tables of the
Python that runs it: NFKC, case folding, the IDNA 2003 tables (`stringprep`,
`encodings.idna`) and the letter classes. The Rust core needs the very same
tables, so this script writes them out from that Python.

Run it from the top of the repository, with the Python whose answers the core
must match:

    PYTHONPATH=. python scripts/gen_payee_letters.py

`--check` makes nothing. It fails when the file differs from what this Python
would write.

`--cases N --out FILE` writes N random payee names (`--every` writes every
code point three ways instead), one JSON line each, with
what Python makes of them: `{"name": ..., "payee": ... or null, "key": ...}`.
The Rust test `core/vouch-core/tests/interop_payee.rs` reads such a file when
`VOUCH_PAYEE_CASES` names it, and checks that the core gives the same answer
for every name.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import random
import stringprep
import sys
import unicodedata
from pathlib import Path
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Tuple

from vouch.profiles.budgets import _MARK_REFUSED_BASES, _norm_cp, _refused_char

OUT = Path("core/vouch-core/src/payee_letters.rs")

OLD = unicodedata.ucd_3_2_0
LAST = 0x110000
HANGUL_FIRST, HANGUL_END = 0xAC00, 0xAC00 + 11172


def code_points() -> range:
    return range(LAST)


def is_surrogate(c: int) -> bool:
    return 0xD800 <= c <= 0xDFFF


def bounds(test: Callable[[int], bool]) -> List[int]:
    """The set as a list of bounds: the first code point of each run, then the one after its last."""
    out: List[int] = []
    inside = False
    for c in code_points():
        hit = test(c)
        if hit != inside:
            out.append(c)
            inside = hit
    if inside:
        out.append(LAST)
    return out


def mapping(convert: Callable[[str], str]) -> List[Tuple[int, str]]:
    """Every code point whose text changes, with the text it becomes."""
    out = []
    for c in code_points():
        if is_surrogate(c):
            continue
        text = convert(chr(c))
        if text != chr(c):
            out.append((c, text))
    return out


def fold(ch: str) -> str:
    """Case folding, then the IDNA 2003 case map (stringprep table B.2), as `_norm_cp` does."""
    return "".join(stringprep.map_table_b2(x) for x in ch.casefold())


def fold_differences() -> List[Tuple[int, str]]:
    """Where `fold` gives other text than the case map alone. payee.rs looks
    here first, then in the case map."""
    out = []
    for c in code_points():
        if is_surrogate(c):
            continue
        text = fold(chr(c))
        if text != stringprep.map_table_b2(chr(c)):
            out.append((c, text))
    return out


def name_map(ch: str) -> str:
    """What nameprep maps one character to (stringprep tables B.1 and B.2)."""
    return "" if stringprep.in_table_b1(ch) else stringprep.map_table_b2(ch)


def prohibited_32(ch: str) -> bool:
    """What nameprep refuses (stringprep tables C.1.2 to C.9)."""
    return (
        stringprep.in_table_c12(ch)
        or stringprep.in_table_c22(ch)
        or stringprep.in_table_c3(ch)
        or stringprep.in_table_c4(ch)
        or stringprep.in_table_c5(ch)
        or stringprep.in_table_c6(ch)
        or stringprep.in_table_c7(ch)
        or stringprep.in_table_c8(ch)
        or stringprep.in_table_c9(ch)
    )


def compositions() -> List[Tuple[int, int, int]]:
    """The pairs NFC joins: each canonical pair whose two parts NFC joins back."""
    out = []
    for c in code_points():
        if is_surrogate(c):
            continue
        parts = unicodedata.decomposition(chr(c)).split()
        if len(parts) != 2 or parts[0].startswith("<"):
            continue
        first, second = int(parts[0], 16), int(parts[1], 16)
        if unicodedata.normalize("NFC", chr(first) + chr(second)) == chr(c):
            out.append((first, second, c))
    out.sort()
    return out


def combining_runs() -> List[Tuple[int, int, int]]:
    """Runs of code points with one nonzero canonical combining class: first, last, class."""
    out: List[Tuple[int, int, int]] = []
    for c in code_points():
        if is_surrogate(c):
            continue
        value = unicodedata.combining(chr(c))
        if not value:
            continue
        if out and out[-1][1] == c - 1 and out[-1][2] == value:
            out[-1] = (out[-1][0], c, value)
        else:
            out.append((c, c, value))
    return out


def check_assumptions(name_maps: Dict[int, str]) -> None:
    """Stop when this Python breaks an assumption that payee.rs is built on."""
    problems = []
    # 1. `urlsplit(...).hostname` lowercases the host. payee.rs leaves that out,
    #    which is the same only while nameprep maps a letter and its lowercase
    #    form to one text (Final_Sigma included: both sigmas map alike).
    for c in code_points():
        if is_surrogate(c):
            continue
        ch = chr(c)
        lowered = "".join(name_maps.get(ord(x), x) for x in ch.lower())
        if lowered != name_maps.get(c, ch):
            problems.append(f"lowercase changes nameprep of U+{c:04X}")
    if name_map("\u03c2") != name_map("\u03c3"):
        problems.append("the two small sigmas map apart")
    # 2. Hangul syllables decompose the same way in both versions.
    for c in range(HANGUL_FIRST, HANGUL_END, 97):
        ch = chr(c)
        if OLD.normalize("NFKD", ch) != unicodedata.normalize("NFKD", ch):
            problems.append(f"Hangul U+{c:04X} decomposes apart in 3.2")
    # 3. NFC in the 3.2 tables joins with today's pairs and sorts by today's
    #    classes (unicodedata.c reads both from the current tables).
    if OLD.normalize("NFC", "\u1b05\u1b35") != "\u1b06":
        problems.append("3.2 NFC does not use today's pairs")
    if OLD.normalize("NFD", "a\u1dc0\u0316") != "a\u0316\u1dc0":
        problems.append("3.2 NFD does not sort by today's classes")
    # 4. Mapped text never holds a surrogate, and the maps give short text.
    for table in (name_maps,):
        for c, text in table.items():
            if any(is_surrogate(ord(x)) for x in text):
                problems.append(f"U+{c:04X} maps to a surrogate")
    if problems:
        sys.exit("cannot make the tables:\n" + "\n".join(problems[:20]))


def emit_bounds(name: str, doc: str, values: List[int]) -> str:
    lines = [f"/// {doc}", "#[rustfmt::skip]", f"pub(crate) const {name}: &[u32] = &["]
    for i in range(0, len(values), 8):
        lines.append("    " + " ".join(f"0x{v:05x}," for v in values[i : i + 8]))
    lines.append("];")
    return "\n".join(lines)


def emit_map(name: str, doc: str, entries: List[Tuple[int, str]]) -> str:
    """A map as three lists: the code points, where each one's text ends in
    `<NAME>_TEXT` (in bytes), and the text of all of them, one after another."""
    keys = [c for c, _ in entries]
    ends: List[int] = []
    pieces: List[str] = []
    size = 0
    for _, text in entries:
        size += len(text.encode("utf-8"))
        ends.append(size)
        pieces.append("".join(f"\\u{{{ord(ch):x}}}" for ch in text))
    if size >= 1 << 16:
        sys.exit(f"{name}: the text is too long for 16-bit offsets")
    lines = [f"/// {doc}", "#[rustfmt::skip]", f"pub(crate) const {name}_KEYS: &[u32] = &["]
    for i in range(0, len(keys), 8):
        lines.append("    " + " ".join(f"0x{v:05x}," for v in keys[i : i + 8]))
    lines += [
        "];",
        "",
        f"/// Where the text of each of `{name}_KEYS` ends in `{name}_TEXT`.",
        "#[rustfmt::skip]",
    ]
    lines.append(f"pub(crate) const {name}_ENDS: &[u16] = &[")
    for i in range(0, len(ends), 12):
        lines.append("    " + " ".join(f"{v}," for v in ends[i : i + 12]))
    lines += [
        "];",
        "",
        f"/// The text of each of `{name}_KEYS`, one after another.",
        "#[rustfmt::skip]",
    ]
    lines.append(f'pub(crate) const {name}_TEXT: &str = "\\')
    row = ""
    for piece in pieces:
        if row and len(row) + len(piece) > 96:
            lines.append(row + "\\")
            row = ""
        row += piece
    lines.append(row + '";')
    return "\n".join(lines)


def emit_triples(name: str, doc: str, kind: str, entries: List[Tuple[int, int, int]]) -> str:
    lines = [f"/// {doc}", "#[rustfmt::skip]", f"pub(crate) const {name}: &[{kind}] = &["]
    for i in range(0, len(entries), 4):
        lines.append(
            "    " + " ".join(f"(0x{a:05x}, 0x{b:05x}, {c:#x})," for a, b, c in entries[i : i + 4])
        )
    lines.append("];")
    return "\n".join(lines)


def build() -> str:
    category = unicodedata.category
    name_maps = dict(mapping(name_map))
    check_assumptions(name_maps)

    decompositions = [
        (c, t)
        for c, t in mapping(lambda ch: unicodedata.normalize("NFKD", ch))
        if not HANGUL_FIRST <= c < HANGUL_END
    ]
    current = dict(decompositions)
    old_decompositions = []
    for c in code_points():
        if is_surrogate(c) or HANGUL_FIRST <= c < HANGUL_END:
            continue
        ch = chr(c)
        old = OLD.normalize("NFKD", ch)
        if old != current.get(c, ch):
            old_decompositions.append((c, old))

    mark_bases: List[int] = []
    for low, high in _MARK_REFUSED_BASES:
        mark_bases += [low, high + 1]

    header = "\n".join(
        [
            "// Generated by scripts/gen_payee_letters.py. Do not edit.",
            "",
            "//! The letter tables of `payee.rs`, made by `scripts/gen_payee_letters.py`",
            f"//! from the Unicode {unicodedata.unidata_version} data of the Python that runs the payee",
            "//! rules. A set is a list of bounds: the first code point of each run, then",
            "//! the one after its last. A map lists only the code points whose text",
            "//! changes.",
        ]
    )
    parts = [
        header,
        emit_bounds(
            "REFUSED",
            "What a payee name may not hold: controls, format and invisible characters, blank lookalikes and what nameprep prohibits.",
            bounds(lambda c: _refused_char(chr(c))),
        ),
        emit_bounds(
            "LETTERS", "Letters (Unicode category L).", bounds(lambda c: category(chr(c))[0] == "L")
        ),
        emit_bounds(
            "MARKS",
            "Combining marks (Unicode category M).",
            bounds(lambda c: category(chr(c))[0] == "M"),
        ),
        emit_bounds(
            "SPACES",
            "Whitespace, as Python's `str.isspace` reads it.",
            bounds(lambda c: chr(c).isspace()),
        ),
        emit_bounds(
            "DIGITS",
            "Digits, as Python's `str.isdigit` reads them.",
            bounds(lambda c: chr(c).isdigit()),
        ),
        emit_bounds(
            "MARK_REFUSED_BASES",
            "Latin, Greek and Cyrillic blocks: a combining mark after one of these is refused.",
            mark_bases,
        ),
        emit_map(
            "FOLD",
            "Where case folding, then the IDNA 2003 case map, differs from that case map alone.",
            fold_differences(),
        ),
        emit_bounds(
            "MAPPED_OUT_32",
            "What nameprep maps to nothing (stringprep table B.1).",
            bounds(lambda c: stringprep.in_table_b1(chr(c))),
        ),
        emit_map(
            "CASE_MAP_32",
            "The nameprep case map (stringprep table B.2).",
            mapping(stringprep.map_table_b2),
        ),
        emit_bounds(
            "PROHIBITED_32",
            "What nameprep prohibits (stringprep tables C.1.2 to C.9).",
            bounds(lambda c: prohibited_32(chr(c))),
        ),
        emit_bounds(
            "RIGHT_TO_LEFT_32",
            "Right-to-left letters in Unicode 3.2 (stringprep table D.1).",
            bounds(lambda c: stringprep.in_table_d1(chr(c))),
        ),
        emit_bounds(
            "LEFT_TO_RIGHT_32",
            "Left-to-right letters in Unicode 3.2 (stringprep table D.2).",
            bounds(lambda c: stringprep.in_table_d2(chr(c))),
        ),
        emit_map(
            "DECOMPOSE",
            "The full compatibility decomposition (NFKD) of each character, Hangul syllables left out.",
            decompositions,
        ),
        emit_map(
            "DECOMPOSE_32",
            "Where Unicode 3.2 decomposes a character another way: not at all, for one it did not have yet.",
            old_decompositions,
        ),
        emit_triples(
            "COMBINING",
            "Canonical combining classes: first, last, class. Every other code point has class 0.",
            "(u32, u32, u8)",
            combining_runs(),
        ),
        emit_triples(
            "COMPOSE",
            "The pairs NFC joins, sorted: first, second, the two joined.",
            "(u32, u32, u32)",
            compositions(),
        ),
    ]
    return "\n\n".join(parts) + "\n"


def record_key(payee: str) -> str:
    """The payee's name in a limit record, as `_payee_key` in budgets writes it."""
    digest = hashlib.sha256(payee.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class NameMaker:
    """Random payee names, built to reach every step of `_norm_cp`."""

    WORDS = ["acme", "Acme", "ACME", "pay", "shop", "xn--", "com", "org", "example", "a", "b1"]
    PUNCTUATION = list(".:/@?#%-_[]\\ ") + ["\u3002", "\uff0e", "\uff61", ".."]
    PIECES = [
        "https://",
        "http://",
        "HTTPS://",
        "ftp://",
        "//",
        "did:",
        "did:web:",
        "did:key:z6Mk",
        "DID:WEB:",
        "user@",
        ":443",
        ":0",
        ":65536",
        ":08",
        ":",
        "/x",
        "?q",
        "#f",
        "%2e",
        "%2E",
        "%3a",
        "%41",
        "%e2%80%8b",
        "%c3%bc",
        "%C3%BC",
        "%ff",
        "%",
        "%g1",
        "%c2%b2",
        "xn--",
        "xn--bcher-kva",
        "xn--zz",
        "xn--a-",
        "xn--",
        ".com",
        ".org",
        "@acme.com",
        "\u3002com",
    ]

    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)
        marks, letters, odd, rtl, decomposed, mapped_32, new_since_32 = [], [], [], [], [], [], []
        for c in code_points():
            if is_surrogate(c):
                continue
            ch = chr(c)
            cat = unicodedata.category(ch)
            if cat[0] == "M":
                marks.append(ch)
            elif cat[0] == "L":
                letters.append(ch)
            if _refused_char(ch) or ch.isspace() or ch.isdigit():
                odd.append(ch)
            if stringprep.in_table_d1(ch):
                rtl.append(ch)
            if unicodedata.decomposition(ch):
                decomposed.append(ch)
            if stringprep.map_table_b2(ch) != ch or ch.casefold() != ch:
                mapped_32.append(ch)
            if OLD.category(ch) == "Cn" and cat != "Cn":
                new_since_32.append(ch)
        self.pools = [marks, letters, odd, rtl, decomposed, mapped_32, new_since_32]
        self.pools.append(
            [chr(c) for c in range(0x1100, 0x11FF)] + [chr(c) for c in range(0xAC00, 0xAC40)]
        )
        self.pools.append(
            [chr(c) for c in range(0x0900, 0x0980)] + [chr(c) for c in range(0x0E00, 0x0E60)]
        )
        self.pools.append(list("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"))

    def char(self) -> str:
        rng = self.rng
        if rng.random() < 0.1:
            c = rng.randrange(LAST)
            return chr(c) if not is_surrogate(c) else "x"
        return rng.choice(rng.choice(self.pools))

    def unicode_word(self) -> str:
        return "".join(self.char() for _ in range(self.rng.randint(1, 6)))

    def puny_label(self) -> str:
        rng = self.rng
        word = self.unicode_word()
        try:
            label = "xn--" + word.encode("punycode").decode("ascii")
        except UnicodeError:
            return "xn--" + word
        if rng.random() < 0.3 and len(label) > 5:
            i = rng.randrange(4, len(label))
            label = label[:i] + rng.choice("abz09-") + label[i + 1 :]
        if rng.random() < 0.2:
            label = label.upper()
        return label

    def piece(self) -> str:
        rng = self.rng
        roll = rng.random()
        if roll < 0.25:
            return rng.choice(self.WORDS)
        if roll < 0.4:
            return rng.choice(self.PUNCTUATION)
        if roll < 0.55:
            return rng.choice(self.PIECES)
        if roll < 0.65:
            return self.puny_label()
        return self.unicode_word()

    def clean_word(self) -> str:
        """Letters of one kind, so that more names get through and their keys are compared."""
        rng = self.rng
        pool = rng.choice(
            [self.pools[1], self.pools[4], self.pools[5], self.pools[-1], self.pools[-1]]
        )
        return "".join(rng.choice(pool) for _ in range(rng.randint(1, 8)))

    def name(self) -> str:
        rng = self.rng
        roll = rng.random()
        if roll < 0.02:
            return self.piece() * rng.randint(200, 1100)
        make = self.clean_word if rng.random() < 0.5 else self.piece
        body = "".join(make() for _ in range(rng.randint(1, 4)))
        if roll < 0.3:
            return body
        shapes = [
            "{}.com",
            "{}.{}",
            "https://{}/pay",
            "http://{}:8080",
            "did:web:{}",
            "did:web:{}:u:{}",
            "{}@{}.org",
            "{}.com:443",
            "{}.example.",
            " {} ",
            "{}。{}",
            "xn--{}.com",
            "did:key:{}",
        ]
        shape = rng.choice(shapes)
        while "{}" in shape:
            shape = shape.replace("{}", "".join(make() for _ in range(rng.randint(1, 3))), 1)
        return shape


def every_letter() -> Iterator[str]:
    """Each code point three ways: alone, inside a domain name, and as the
    Punycode label of a domain name, so every table is read for every letter."""
    for c in code_points():
        if is_surrogate(c):
            continue
        ch = chr(c)
        yield ch
        yield f"a{ch}.com"
        yield "xn--" + ch.encode("punycode").decode("ascii") + ".com"


def write_cases(names: Iterable[str], out: Path) -> None:
    count = taken = 0
    with out.open("w", encoding="utf-8") as f:
        for name in names:
            payee: Optional[str] = _norm_cp(name)
            count += 1
            taken += payee is not None
            line = {
                "name": name,
                "payee": payee,
                "key": record_key(payee) if payee is not None else None,
            }
            f.write(json.dumps(line, ensure_ascii=True) + "\n")
    print(f"wrote {count} names to {out}: {taken} taken, {count - taken} refused")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail when the file is out of date")
    parser.add_argument("--cases", type=int, help="write this many random names instead")
    parser.add_argument("--seed", type=int, default=1, help="seed for --cases")
    parser.add_argument(
        "--every", action="store_true", help="write every code point three ways instead"
    )
    parser.add_argument("--out", type=Path, help="file for --cases and --every")
    args = parser.parse_args()
    if args.cases is not None or args.every:
        if args.out is None:
            parser.error("--cases and --every need --out")
        if args.every:
            write_cases(every_letter(), args.out)
        else:
            maker = NameMaker(args.seed)
            write_cases((maker.name() for _ in range(args.cases)), args.out)
        return 0
    text = build()
    if args.check:
        if OUT.read_text(encoding="utf-8") != text:
            print(f"out of date: {OUT}. Run python scripts/gen_payee_letters.py")
            return 1
        print(f"{OUT} is up to date (Unicode {unicodedata.unidata_version})")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT} (Unicode {unicodedata.unidata_version})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
