#!/usr/bin/env python3
"""
Check that every security claim has a test.

A security claim is a sentence that promises a refusal or a rule:

* in CHANGELOG.md, the Unreleased section and every release from 4.0.0 on:
  every sentence under "Security-relevant behaviour", and every sentence of
  the other sections (not "Removed" or "Upgrading to 4.0") that says what is
  refused, rejected, denied or never done;
* in the specification (docs/specs/w3c-cg-report.md): every sentence with a
  MUST or MUST NOT, every REQUIRED field (a table row or a sentence), every
  sentence that says something "is refused", "are refused" or "refuses", and
  every sentence that says something "is rejected with" or "are rejected
  with" a reason. The BCP 14 key-word paragraph is left out: it names the
  key words and makes no claim.

tests/claims/claims.json lists each claim with the tests that check it. This
script fails when a claim has no entry, when an entry names a claim that is
no longer in the documents (it was reworded: update the entry), or when an
entry's test does not exist. ``--write`` refreshes the line numbers.

    python tests/claims/check_claims.py           # check
    python tests/claims/check_claims.py --list    # print every claim found
    python tests/claims/check_claims.py --write   # refresh line numbers
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
INDEX = Path(__file__).resolve().parent / "claims.json"
CHANGELOG = "CHANGELOG.md"
SPEC = "docs/specs/w3c-cg-report.md"

CHANGELOG_WORDS = re.compile(r"\b(refus\w*|reject\w*|never|fails? closed|deleted|denies)\b", re.I)
SPEC_NORMATIVE = re.compile(r"\bMUST\b|\bREQUIRED\b")
SPEC_REFUSED = re.compile(r"\b(is|are) refused\b|\brefuses\b|\b(is|are) rejected with\b")
# The BCP 14 paragraph names the key words; it makes no claim.
SPEC_KEY_WORDS = re.compile(r'"MUST", "MUST NOT", "REQUIRED"')
SKIPPED_SECTIONS = ("Removed", "Upgrading to 4.0")
FIRST_RELEASE = (4, 0, 0)


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def sentences(text: str) -> List[str]:
    text = normalize(text)
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z`(])", text)
    return [p.strip() for p in parts if p.strip()]


def _release(heading: str) -> Optional[Tuple[int, ...]]:
    if "[Unreleased]" in heading:
        return (999,)
    m = re.search(r"\[(\d+)\.(\d+)\.(\d+)\]", heading)
    return tuple(int(x) for x in m.groups()) if m else None


def changelog_claims(root: Path = ROOT) -> List[Dict[str, object]]:
    out: List[Dict[str, object]] = []
    lines = (root / CHANGELOG).read_text(encoding="utf-8").splitlines()
    in_scope = False
    section = ""
    for n, line in enumerate(lines, 1):
        if line.startswith("## "):
            version = _release(line)
            in_scope = version is not None and version >= FIRST_RELEASE
            section = ""
            continue
        if not in_scope:
            continue
        if line.startswith("### "):
            section = line[4:].strip()
            continue
        if line.startswith("#### "):
            continue
        if section in SKIPPED_SECTIONS or not line.startswith("- "):
            continue
        for s in sentences(line[2:]):
            if section == "Security-relevant behaviour" or CHANGELOG_WORDS.search(s):
                out.append({"source": CHANGELOG, "line": n, "text": s})
    return out


def spec_claims(root: Path = ROOT) -> List[Dict[str, object]]:
    out: List[Dict[str, object]] = []
    for n, line in enumerate((root / SPEC).read_text(encoding="utf-8").splitlines(), 1):
        for s in sentences(line.lstrip("-|0123456789. ")):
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


def test_exists(ref: str, root: Path = ROOT) -> bool:
    """``path.py::name``, ``go/dir::TestName`` or ``path.test.ts::title``."""
    if "::" not in ref:
        return False
    path, name = ref.split("::", 1)
    target = root / path
    if path.endswith(".py"):
        if not target.is_file():
            return False
        text = target.read_text(encoding="utf-8")
        name = name.split("::")[-1].split("[")[0]
        return re.search(rf"^\s*(async\s+)?def {re.escape(name)}\(", text, re.M) is not None
    if path.endswith(".ts"):
        return target.is_file() and name in target.read_text(encoding="utf-8")
    if target.is_dir():
        for f in target.glob("*_test.go"):
            if re.search(rf"^func {re.escape(name)}\(", f.read_text(encoding="utf-8"), re.M):
                return True
    return False


def check(write: bool = False) -> List[str]:
    problems: List[str] = []
    found = all_claims()
    index = json.loads(INDEX.read_text(encoding="utf-8"))
    entries = index["claims"]
    by_text = {(e["source"], normalize(e["text"])): e for e in entries}
    seen = set()
    for c in found:
        key = (c["source"], normalize(str(c["text"])))
        seen.add(key)
        e = by_text.get(key)
        if e is None:
            problems.append(
                f"{c['source']}:{c['line']}: claim has no entry in claims.json: {c['text']}"
            )
            continue
        if e.get("line") != c["line"]:
            if write:
                e["line"] = c["line"]
        if not e.get("tests"):
            problems.append(f"{e['id']}: names no test")
        for ref in e.get("tests", []):
            if not test_exists(ref):
                problems.append(f"{e['id']}: test not found: {ref}")
    for key, e in by_text.items():
        if key not in seen:
            problems.append(
                f"{e['id']}: the claim is no longer in {e['source']} (reworded?): {e['text']}"
            )
    ids = [e["id"] for e in entries]
    for dup in sorted({i for i in ids if ids.count(i) > 1}):
        problems.append(f"{dup}: id used twice")
    if write:
        INDEX.write_text(json.dumps(index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return problems


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--list", action="store_true", help="print every claim found")
    ap.add_argument("--write", action="store_true", help="refresh line numbers in claims.json")
    args = ap.parse_args(argv)
    if args.list:
        for c in all_claims():
            print(f"{c['source']}:{c['line']}: {c['text']}")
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
