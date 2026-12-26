"""Help for refusals: the Python lookup gives every shared case its help.

``test-vectors/refusal-help/cases.json`` is made from the one help table by
``scripts/reference/gen_help.py``. Every language must give exactly the help
each case names (null means no help), so this file runs every reason, detail
and message case through ``vouch._help``. It also checks the rules every help
text keeps, whatever the table says later.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from vouch import _help_data
from vouch._help import help_for, help_for_group, help_for_message

CASES_FILE = Path(__file__).resolve().parents[1] / "test-vectors" / "refusal-help" / "cases.json"


def _cases() -> Dict[str, Any]:
    return json.loads(CASES_FILE.read_text(encoding="utf-8"))


CASES = _cases()


def _label(case: Dict[str, Any], key: str) -> str:
    text = case[key]
    if isinstance(text, str) and len(text) > 60:
        text = f"{text[:40]}... ({len(text)} chars)"
    return f"{text!r} {case.get('why', '')}".strip()


def every_help_text() -> List[str]:
    """Every help text the table holds, in any of its rows."""
    texts = list(_help_data.REASONS.values())
    for exact, templates in _help_data.DETAILS.values():
        texts.extend(exact.values())
        texts.extend(text for _parts, text in templates)
    texts.extend(_help_data.GROUP_HELP.values())
    texts.extend(text for _detail, text in _help_data.CASES.values())
    return texts


# ---------------------------------------------------------------------------
# The shared cases
# ---------------------------------------------------------------------------


def test_the_cases_file_is_the_one_the_lookup_reads():
    assert CASES["maxLookupBytes"] == _help_data.MAX_LOOKUP_BYTES
    assert len(CASES["reasons"]) > 500
    assert len(CASES["messages"]) > 50


@pytest.mark.parametrize(
    "case", CASES["reasons"], ids=[_label(c, "reason") for c in CASES["reasons"]]
)
def test_every_reason_case_gets_its_help(case):
    if "detail" in case:
        assert help_for(case["reason"], case["detail"]) == case["help"]
    else:
        assert help_for(case["reason"]) == case["help"]


@pytest.mark.parametrize(
    "case", CASES["messages"], ids=[_label(c, "message") for c in CASES["messages"]]
)
def test_every_message_case_gets_its_help(case):
    assert help_for_message(case["message"], case.get("exit")) == case["help"]


def test_every_group_has_its_help_by_name():
    for name, text, _prefixes, _contains, _exits in _help_data.GROUPS:
        assert help_for_group(name) == text
    assert help_for_group("no such group") is None


# ---------------------------------------------------------------------------
# What any lookup gives back
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("reason", [None, "", 0, 1.5, b"no credential", ["no credential"], {}])
def test_a_reason_that_is_not_text_has_no_help(reason):
    assert help_for(reason) is None


def test_an_unknown_reason_has_no_help():
    assert help_for("a reason nobody wrote") is None
    assert help_for("a reason nobody wrote", "not valid JSON") is None


def test_a_detail_that_is_not_text_falls_back_to_the_reason():
    reason_help = help_for("credential not readable")
    for detail in (None, "", 7, b"not valid JSON", ["not valid JSON"]):
        assert help_for("credential not readable", detail) == reason_help


def test_an_unknown_message_gets_the_general_help():
    general = help_for_group(_help_data.FALLBACK_GROUP)
    assert general
    for text in (None, 7, "", "   ", "nothing anyone says", "x" * 100_000):
        assert help_for_message(text) == general


def test_an_exit_code_that_is_a_bool_is_not_an_exit_code():
    # True == 1 in Python; it must not pick the group for exit code 1.
    general = help_for_group(_help_data.FALLBACK_GROUP)
    assert help_for_message("nothing anyone says", True) == general


@pytest.mark.parametrize("size", [8193, 100_000, 1_000_000])
def test_a_very_long_text_is_looked_up_only_exactly(size):
    # Past the byte limit no template, wrapper or prefix is tried.
    long_reason = "credential " + "7" * size + " failed verification"
    assert help_for(long_reason) is None
    assert help_for("REJECTED: " + "x" * size) is None


def test_wrappers_inside_wrappers_stop_at_the_depth_limit():
    inner = "no credential"
    assert help_for("REJECTED: " + inner) == help_for(inner)
    deep = inner
    for _ in range(_help_data.MAX_DEPTH + 1):
        deep = "REJECTED: " + deep
    assert help_for(deep) is None


# ---------------------------------------------------------------------------
# Rules every help text keeps
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("text", sorted(set(every_help_text())))
def test_every_help_text_is_short_plain_one_line_ascii(text):
    assert text == text.strip() and text
    assert text.isascii() and text.isprintable(), text
    assert "\n" not in text and "\r" not in text
    assert len(text) <= 300, len(text)
    # One or two sentences, each ending with a full stop.
    assert text.endswith((".", "?")), text
    assert "\u2014" not in text and "\u2013" not in text


@pytest.mark.parametrize("text", sorted(set(every_help_text())))
def test_no_help_text_says_to_turn_a_check_off(text):
    lowered = text.lower()
    for phrase in (
        "turn off",
        "switch off",
        "disable",
        "skip the check",
        "--no-verify",
        "trust everyone",
        '"*"',
        "allow all",
    ):
        assert phrase not in lowered, (phrase, text)


def test_every_help_text_in_the_cases_is_a_table_text():
    texts = set(every_help_text())
    for case in CASES["reasons"] + CASES["messages"]:
        assert case["help"] is None or case["help"] in texts
