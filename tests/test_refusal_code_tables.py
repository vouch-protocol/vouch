"""The list of refusal codes, with one line each on what it means, lives in
``scripts/reference/help.json`` (``refusalCodes``). The website reference
page is made from it. The help guide and the troubleshooting notes (and their
copies for the assistants) are written out by hand: every copy holds the same
codes, in the same order, with the same line for each."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List, Tuple

import pytest

REPO = Path(__file__).resolve().parent.parent
TABLE = json.loads((REPO / "scripts" / "reference" / "help.json").read_text("utf-8"))
MEANINGS: List[Tuple[str, str]] = list(TABLE["refusalCodes"].items())
CODES = [code for code, _ in MEANINGS]

#: The Markdown copies of the table.
MARKDOWN = [
    "claude-skill/skills/vouch-protocol/reference/troubleshooting.md",
    "website-agent/backend/knowledge/troubleshooting.md",
    "openai-gpt/knowledge/vouch-knowledge.md",
    "gemini-gem/knowledge/vouch-knowledge.md",
]


def _table(lines: List[str], row: "re.Pattern[str]") -> List[Tuple[str, str]]:
    """The rows of the first table whose first row names the first code."""
    rows: List[Tuple[str, str]] = []
    for line in lines:
        found = row.match(line)
        if found and (rows or found.group(1) == CODES[0]):
            rows.append((found.group(1), found.group(2)))
        elif rows:
            break
    return rows


def _reference_page() -> List[Tuple[str, str]]:
    path = REPO / "website" / "src" / "app" / "reference" / "_data" / "refusals.json"
    if not path.exists():
        pytest.skip("website sources are not part of this checkout")
    codes = json.loads(path.read_text("utf-8"))["codes"]
    return [(row["code"], row["meaning"]) for row in codes]


def _help_guide() -> List[Tuple[str, str]]:
    path = REPO / "website" / "src" / "app" / "help" / "help-data.ts"
    if not path.exists():
        pytest.skip("website sources are not part of this checkout")
    rows = _table(
        path.read_text("utf-8").splitlines(), re.compile(r"^\| \\`([a-z_]+)\\` \| (.*) \|$")
    )
    return [(code, meaning.replace("\\`", "`")) for code, meaning in rows]


def _markdown(name: str) -> List[Tuple[str, str]]:
    path = REPO / name
    if not path.exists():
        pytest.skip(f"{name} is not part of this checkout")
    return _table(path.read_text("utf-8").splitlines(), re.compile(r"^\| `([a-z_]+)` \| (.*) \|$"))


def test_the_table_gives_every_code_one_meaning_in_order():
    assert [code for code, _ in MEANINGS] == CODES


def test_the_reference_page_says_what_the_table_says():
    assert _reference_page() == MEANINGS


def test_the_help_guide_says_what_the_table_says():
    assert _help_guide() == MEANINGS


@pytest.mark.parametrize("name", MARKDOWN)
def test_every_markdown_copy_says_what_the_table_says(name):
    table = [(code, meaning.replace("`", "")) for code, meaning in MEANINGS]
    copy = [(code, meaning.replace("`", "")) for code, meaning in _markdown(name)]
    assert copy == table


#: Pages that say how many codes there are, and the words that say it.
COUNTED = [
    ("website/src/app/concepts/concepts-data.ts", r"There are (\d+), spelled the same"),
    ("website/src/app/capabilities/features.ts", r"one of (\d+) fixed codes"),
    ("claude-skill/skills/vouch-protocol/SKILL.md", r"The (\d+) codes are in"),
    ("vouch/refusals.py", r"print\(len\(REFUSAL_CODES\)\)  # (\d+)"),
]


@pytest.mark.parametrize("name,words", COUNTED)
def test_every_page_that_counts_the_codes_counts_them_all(name, words):
    from vouch.refusals import REFUSAL_CODES

    path = REPO / name
    if not path.exists():
        pytest.skip(f"{name} is not part of this checkout")
    found = re.findall(words, path.read_text("utf-8"))
    assert found, f"{name} no longer says how many codes there are: update COUNTED"
    assert {int(n) for n in found} == {len(REFUSAL_CODES)} == {len(CODES)}
