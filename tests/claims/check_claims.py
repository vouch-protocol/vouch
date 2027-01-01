#!/usr/bin/env python3
"""
Check that every security claim has a test.

A security claim is a sentence that promises a refusal or a rule:

* in CHANGELOG.md, the Unreleased section and every release from 4.0.0 on:
  every sentence under "Security-relevant behaviour", and every sentence of
  the other sections (not "Removed" or "Upgrading to 4.0") that says what is
  refused, rejected, denied or never done;
* in the changelog.d/*.md entry files, which the release folds into
  CHANGELOG.md, the same sentences, read under the section the file names.
  Their source is "CHANGELOG.md" too, so folding them in changes nothing in
  claims.json;
* in the specification (docs/specs/w3c-cg-report.md): every sentence with a
  MUST or MUST NOT, every REQUIRED field (a table row or a sentence), every
  sentence that says something "is refused", "are refused", "stays refused"
  or "refuses", or that refused requests are rate limited, and every
  sentence that says something "is rejected with" or "are rejected with" a
  reason. The BCP 14 key-word paragraph is left out: it names the key words
  and makes no claim.

A paragraph or list item wrapped over several lines is joined before it is
split into sentences, so a rule is never cut at a line break, and a table row
is one claim with all its cells. Fenced code is left out.

Each test is named by its declaration: ``path.py::test_name`` or
``path.py::Class::test_name`` (the class it sits in), ``path.test.ts::title``
(the title of an ``it(`` or ``test(``, comments left out),
``path.rs::fn_name`` (a ``#[test]`` function), ``go/dir::TestName``,
``path.java::method`` (a JUnit ``@Test`` method), ``path.cs::Method`` (an
xUnit ``[Fact]`` or ``[Theory]`` method) or ``path.cpp::title`` (the title of
a ``check(`` in a C++ test program).

tests/claims/claims.json lists each claim with the tests that check it. This
script fails when a claim has no entry, when an entry names a claim that is
no longer in the documents (it was reworded: update the entry), or when an
entry's test does not exist.

An entry holds no line number: the script finds each claim by its text and
prints the line when it reports a problem. Entries are kept in order of their
text (source first), so two changes that each add a claim almost always add it
at different places and do not clash, even when they pick similar ids.
``--write`` puts the entries in that order.

    python tests/claims/check_claims.py           # check
    python tests/claims/check_claims.py --list    # print every claim found
    python tests/claims/check_claims.py --write   # put the entries in order
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
INDEX = Path(__file__).resolve().parent / "claims.json"
CHANGELOG = "CHANGELOG.md"


def _load_gather():
    """scripts/changelog/gather.py, which reads the changelog.d entry files."""
    path = ROOT / "scripts" / "changelog" / "gather.py"
    spec = importlib.util.spec_from_file_location("changelog_gather", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gather = _load_gather()
SPEC = "docs/specs/w3c-cg-report.md"

CHANGELOG_WORDS = re.compile(r"\b(refus\w*|reject\w*|never|fails? closed|deleted|denies)\b", re.I)
SPEC_NORMATIVE = re.compile(r"\bMUST\b|\bREQUIRED\b")
SPEC_REFUSED = re.compile(
    r"\b(is|are|stays?|remains?) refused\b|\brefuses?\b|\b(is|are) rejected with\b"
    r"|\brefused (pushes|requests|calls)\b|\b(is|are) rate limited\b"
)
# The BCP 14 paragraph names the key words; it makes no claim.
SPEC_KEY_WORDS = re.compile(r'"MUST", "MUST NOT", "REQUIRED"')
SKIPPED_SECTIONS = ("Removed", "Upgrading to 4.0")
FIRST_RELEASE = (4, 0, 0)


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z`(])")


def sentences(text: str) -> List[str]:
    text = normalize(text)
    parts = _SENTENCE_END.split(text)
    return [p.strip() for p in parts if p.strip()]


_LIST_ITEM = re.compile(r"^(\s*)(?:[-*+]|\d+\.)\s+")
_FENCE = re.compile(r"^\s*(```|~~~)")


def blocks(lines: List[str]) -> List[Tuple[str, List[Tuple[int, str]]]]:
    """The markdown blocks of ``lines``, each with the numbered lines it
    joins: a paragraph or a list item, wrapped over several lines, is one
    block (a list marker is left off its first line), and each table row is
    one block. Headings, blank lines and fenced code end a block; code is
    left out."""
    out: List[Tuple[str, List[Tuple[int, str]]]] = []
    current: List[Tuple[int, str]] = []

    def close() -> None:
        nonlocal current
        if current:
            out.append(("text", current))
        current = []

    fenced = False
    for n, line in enumerate(lines, 1):
        if _FENCE.match(line):
            close()
            fenced = not fenced
            continue
        if fenced:
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            close()
            continue
        if stripped.startswith("|"):
            close()
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if all(re.fullmatch(r":?-{3,}:?", c) for c in cells if c):
                continue  # the separator under a table's header
            out.append(("row", [(n, " | ".join(c for c in cells if c))]))
            continue
        item = _LIST_ITEM.match(line)
        if item:
            close()
            current = [(n, line[item.end() :].strip())]
            continue
        current.append((n, stripped))
    close()
    return out


def block_sentences(block: List[Tuple[int, str]]) -> List[Tuple[int, str]]:
    """The sentences of a joined block, each with the line it starts on."""
    text = ""
    starts: List[Tuple[int, int]] = []
    for n, part in block:
        if text:
            text += " "
        starts.append((len(text), n))
        text += normalize(part)
    out: List[Tuple[int, str]] = []
    pos = 0
    for piece in _SENTENCE_END.split(text):
        at = text.index(piece, pos)
        pos = at + len(piece)
        if not piece.strip():
            continue
        line = max(n for offset, n in starts if offset <= at)
        out.append((line, piece.strip()))
    return out


def _release(heading: str) -> Optional[Tuple[int, ...]]:
    if "[Unreleased]" in heading:
        return (999,)
    m = re.search(r"\[(\d+)\.(\d+)\.(\d+)\]", heading)
    return tuple(int(x) for x in m.groups()) if m else None


def _changelog_item_claims(
    lines: List[Tuple[int, str]], where: str, scoped: bool
) -> List[Dict[str, object]]:
    """Every claim of the list items in ``lines`` (numbered), each item joined
    over the lines it wraps onto. With ``scoped``, only releases from
    FIRST_RELEASE on count; otherwise every item counts. A claim's source is
    CHANGELOG.md; ``file`` and ``line`` say where it was read."""
    out: List[Dict[str, object]] = []
    in_scope = not scoped
    section = ""
    item: List[Tuple[int, str]] = []

    def flush() -> None:
        nonlocal item
        if item and in_scope and section not in SKIPPED_SECTIONS:
            for n, s in block_sentences(item):
                if section == "Security-relevant behaviour" or CHANGELOG_WORDS.search(s):
                    out.append({"source": CHANGELOG, "file": where, "line": n, "text": s})
        item = []

    for n, line in lines:
        if line.startswith("#"):
            flush()
            if line.startswith("## "):
                version = _release(line)
                in_scope = version is not None and version >= FIRST_RELEASE
                section = ""
            elif line.startswith("### "):
                section = line[4:].strip()
            continue
        marker = _LIST_ITEM.match(line)
        if marker:
            flush()
            item = [(n, line[marker.end() :].strip())]
        elif item and line.strip():
            item.append((n, line.strip()))
        else:
            flush()
    flush()
    return out


def changelog_claims(root: Path = ROOT) -> List[Dict[str, object]]:
    """Every claim of CHANGELOG.md, then of each changelog.d entry file read
    under the section it names. A file that is not well formed is left out
    here; check() reports it."""
    text = (root / CHANGELOG).read_text(encoding="utf-8")
    out = _changelog_item_claims(list(enumerate(text.splitlines(), 1)), CHANGELOG, True)
    for path in gather.fragment_paths(root):
        try:
            section, body = gather.read_fragment(path)
        except gather.FragmentError:
            continue
        where = f"{gather.FOLDER}/{path.name}"
        out += _changelog_item_claims([(1, f"### {section}")] + body, where, False)
    return out


def spec_claims(root: Path = ROOT) -> List[Dict[str, object]]:
    """Every claim of the specification. A paragraph or list item is joined
    over the lines it wraps onto before it is split into sentences, so a rule
    stays whole; a table row is one claim, all its cells together."""
    out: List[Dict[str, object]] = []
    lines = (root / SPEC).read_text(encoding="utf-8").splitlines()
    for kind, block in blocks(lines):
        if kind == "row":
            n, text = block[0]
            found = [(n, text)]
        else:
            found = block_sentences(block)
        for n, s in found:
            if SPEC_KEY_WORDS.search(s):
                continue
            if SPEC_NORMATIVE.search(s) or SPEC_REFUSED.search(s):
                out.append({"source": SPEC, "line": n, "text": s})
    return out


def all_claims(root: Path = ROOT) -> List[Dict[str, object]]:
    return changelog_claims(root) + spec_claims(root)


# ---------------------------------------------------------------------------
# Test references
# ---------------------------------------------------------------------------


# A string literal: '...', "..." or `...` (no ${} inside), with escapes.
_TS_STRING = r"""(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\$]|\\.)*`)"""
# A test declaration: it(...), test(...), it.fails(...), test.skip(...), and
# the conditional form (cond ? it : it.skip)(...), with its title first.
_TS_TEST = re.compile(r"(?:\b(?:it|test)(?:\.\w+)*|\))\s*\(\s*(" + _TS_STRING + r")")


def _ts_string_value(literal: str) -> str:
    body = literal[1:-1]
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), body)


def _ts_without_comments(text: str) -> str:
    """``text`` with its // and /* */ comments blanked out, string literals
    kept as they are (a URL in a string is not a comment)."""
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "'\"`":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            out.append(text[i : j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _ts_test_titles(text: str) -> List[str]:
    """The titles of the tests a .ts file declares (comments left out)."""
    return [_ts_string_value(m.group(1)) for m in _TS_TEST.finditer(_ts_without_comments(text))]


def _py_test_exists(text: str, name: str) -> bool:
    """``name`` is ``function`` or ``Class::method`` (any depth of classes),
    defined at that place in the module."""
    import ast

    try:
        tree = ast.parse(text)
    except SyntaxError:
        return False
    parts = name.split("[")[0].split("::")
    scope: List[ast.stmt] = list(tree.body)
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        kinds: Tuple[type, ...] = (
            (ast.FunctionDef, ast.AsyncFunctionDef) if last else (ast.ClassDef,)
        )
        node = next((n for n in scope if isinstance(n, kinds) and n.name == part), None)
        if node is None:
            return False
        scope = list(node.body)
    return True


def _rust_test_exists(text: str, name: str) -> bool:
    """A ``#[test]`` (or ``#[tokio::test]``) function named ``name``; any
    other attributes may sit between the attribute and the function."""
    fn = name.split("::")[-1]
    pattern = (
        r"#\[(?:\w+::)?test\]\s*(?:#\[[^\]]*\]\s*|//[^\n]*\n\s*)*"
        r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+" + re.escape(fn) + r"\s*\("
    )
    return re.search(pattern, text) is not None


def _java_test_exists(text: str, name: str) -> bool:
    """A JUnit ``@Test`` (or ``@ParameterizedTest``) method named ``name``;
    other annotations and modifiers may sit between the two."""
    code = _ts_without_comments(text)
    pattern = (
        r"@(?:Test|ParameterizedTest|RepeatedTest)\b(?:\([^)]*\))?\s*"
        r"(?:@[\w.]+(?:\([^)]*\))?\s*)*"
        r"(?:(?:public|protected|private|static|final|synchronized)\s+)*"
        r"[\w<>\[\],.? ]+?\s+" + re.escape(name) + r"\s*\("
    )
    return re.search(pattern, code) is not None


def _cs_test_exists(text: str, name: str) -> bool:
    """An xUnit ``[Fact]`` or ``[Theory]`` (or NUnit ``[Test]``) method named
    ``name``."""
    code = _ts_without_comments(text)
    pattern = (
        r"\[(?:Fact|Theory|Test)\b[^\]]*\]\s*(?:\[[^\]]*\]\s*)*"
        r"(?:(?:public|protected|private|internal|static|async)\s+)*"
        r"[\w<>\[\],.? ]+?\s+" + re.escape(name) + r"\s*\("
    )
    return re.search(pattern, code) is not None


_CPP_STRING = r'"(?:[^"\\\n]|\\.)*"'
_CPP_LITERAL = re.compile(_CPP_STRING + r"|'(?:[^'\\\n]|\\.)*'")


def _cpp_check_titles(text: str) -> List[str]:
    """The titles of the ``check(condition, "title")`` calls of a C++ test
    program: the string that ends each call (comments left out)."""
    code = _ts_without_comments(text)
    titles: List[str] = []
    for m in re.finditer(r"\bcheck\s*\(", code):
        i, depth = m.end(), 1
        while i < len(code) and depth:
            c = code[i]
            if c in "'\"":
                literal = _CPP_LITERAL.match(code, i)
                i = literal.end() if literal else i + 1
                continue
            depth += {"(": 1, ")": -1}.get(c, 0)
            i += 1
        last = re.search("(" + _CPP_STRING + r")\s*\)$", code[m.end() : i])
        if depth == 0 and last:
            titles.append(_ts_string_value(last.group(1)))
    return titles


def _swift_test_exists(text: str, name: str) -> bool:
    """An XCTest ``func test...`` method named ``name``."""
    if not name.startswith("test"):
        return False
    return (
        re.search(r"\bfunc\s+" + re.escape(name) + r"\s*\(", _ts_without_comments(text)) is not None
    )


def test_exists(ref: str, root: Path = ROOT) -> bool:
    """``path.py::name`` or ``path.py::Class::method``, ``go/dir::TestName``,
    ``path.test.ts::title`` (the title of an ``it(`` or ``test(``),
    ``path.rs::fn_name`` (a ``#[test]`` function), ``path.java::method`` (a
    JUnit ``@Test`` method), ``path.cs::Method`` (an xUnit ``[Fact]`` or
    ``[Theory]`` method), ``path.swift::testName`` (an XCTest method) or
    ``path.cpp::title`` (the title of a C++ ``check(``)."""
    if "::" not in ref:
        return False
    path, name = ref.split("::", 1)
    target = root / path
    if path.endswith((".py", ".ts", ".rs", ".cs", ".java", ".swift", ".cpp")):
        if not target.is_file():
            return False
        text = target.read_text(encoding="utf-8")
        if path.endswith(".py"):
            return _py_test_exists(text, name)
        if path.endswith(".ts"):
            return name in _ts_test_titles(text)
        if path.endswith(".java"):
            return _java_test_exists(text, name)
        if path.endswith(".cs"):
            return _cs_test_exists(text, name)
        if path.endswith(".cpp"):
            return name in _cpp_check_titles(text)
        if path.endswith(".swift"):
            return _swift_test_exists(text, name)
        return _rust_test_exists(text, name)
    if target.is_dir():
        for f in target.glob("*_test.go"):
            if re.search(rf"^func {re.escape(name)}\(", f.read_text(encoding="utf-8"), re.M):
                return True
    return False


def _order(entry: Dict[str, object]) -> Tuple[str, str]:
    """Where an entry sits in claims.json: by source, then by its text."""
    return (str(entry["source"]), normalize(str(entry["text"])))


def check(write: bool = False, index_path: Path = INDEX, root: Path = ROOT) -> List[str]:
    problems: List[str] = gather.check_fragments(root)
    found = all_claims(root)
    index = json.loads(index_path.read_text(encoding="utf-8"))
    entries = index["claims"]
    if write:
        # Older entries stored a line number; it is found from the text now.
        for e in entries:
            e.pop("line", None)
        entries.sort(key=_order)
    by_text = {(e["source"], normalize(e["text"])): e for e in entries}
    seen = set()
    for c in found:
        key = (c["source"], normalize(str(c["text"])))
        seen.add(key)
        where = f"{c.get('file', c['source'])}:{c['line']}"
        e = by_text.get(key)
        if e is None:
            problems.append(f"{where}: claim has no entry in claims.json: {c['text']}")
            continue
        if not e.get("tests"):
            problems.append(f"{e['id']} ({where}): names no test")
        for ref in e.get("tests", []):
            if not test_exists(ref, root):
                problems.append(f"{e['id']} ({where}): test not found: {ref}")
    for key, e in by_text.items():
        if key not in seen:
            problems.append(
                f"{e['id']}: the claim is no longer in {e['source']} (reworded?): {e['text']}"
            )
    for e in entries:
        if "line" in e:
            problems.append(
                f"{e['id']}: holds a line number; run check_claims.py --write to take it out"
            )
    ids = [e["id"] for e in entries]
    for dup in sorted({i for i in ids if ids.count(i) > 1}):
        problems.append(f"{dup}: id used twice")
    if entries != sorted(entries, key=_order):
        problems.append("claims.json is not in order of text; run check_claims.py --write")
    if write:
        index_path.write_text(
            json.dumps(index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    return problems


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--list", action="store_true", help="print every claim found")
    ap.add_argument("--write", action="store_true", help="put the entries of claims.json in order")
    args = ap.parse_args(argv)
    if args.list:
        for c in all_claims():
            print(f"{c.get('file', c['source'])}:{c['line']}: {c['text']}")
        return 0
    problems = check(write=args.write)
    for p in problems:
        print(p)
    total = len(all_claims())
    if problems:
        print(f"{len(problems)} problem(s) across {total} claims")
        return 1
    print(f"every one of {total} security claims has a test")
    return 0


if __name__ == "__main__":
    sys.exit(main())
