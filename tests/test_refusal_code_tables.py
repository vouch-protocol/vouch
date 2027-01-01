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


#: Words that say how many refusal codes there are.
COUNT_WORDS = re.compile(
    r"There are (\d+), spelled the same"
    r"|\b(\d+) (?:fixed |refusal )?codes\b"
    r"|REFUSAL_CODES\)\)\s*#\s*(\d+)"
)

#: Where a count never needs to move: the release history, and the website
#: as built (it is made from website/src on each deploy).
NOT_COUNTED = re.compile(r"^(CHANGELOG|docs/reference/|docs/.*index\.(html|txt)$|.*/node_modules/)")


def _pages_that_count_the_codes() -> List[Tuple[str, int]]:
    import subprocess

    try:
        listed = (
            subprocess.run(["git", "ls-files", "-z"], cwd=REPO, capture_output=True, check=True)
            .stdout.decode("utf-8")
            .split("\0")
        )
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("not a git checkout")
    found: List[Tuple[str, int]] = []
    for name in listed:
        if not name or NOT_COUNTED.match(name):
            continue
        if not name.endswith((".md", ".ts", ".tsx", ".py", ".txt", ".go", ".rs", ".mdx")):
            continue
        try:
            text = (REPO / name).read_text("utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for match in COUNT_WORDS.finditer(text):
            found.append((name, int(next(g for g in match.groups() if g))))
    return found


def test_every_page_that_counts_the_codes_counts_them_all():
    from vouch.refusals import REFUSAL_CODES

    found = _pages_that_count_the_codes()
    # The search finds the pages known to say the count, so it is working.
    names = {name for name, _ in found}
    assert {
        "website/src/app/concepts/concepts-data.ts",
        "website/src/app/capabilities/features.ts",
        "claude-skill/skills/vouch-protocol/SKILL.md",
        "vouch/refusals.py",
    } <= names
    wrong = [(name, n) for name, n in found if n != len(REFUSAL_CODES)]
    assert wrong == [], f"these say a count other than {len(REFUSAL_CODES)} (== {len(CODES)})"
    assert len(REFUSAL_CODES) == len(CODES)
