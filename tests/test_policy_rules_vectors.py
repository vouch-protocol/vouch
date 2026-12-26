"""Policy rules decisions against the shared cross-language vectors.

`test-vectors/policy-rules/` is the contract every implementation must meet: the same
rules file, the same calls, the same verdicts, and the same reason strings
character for character. Python is the reference, so it has to pass them first.

The expectations in `cases.json` were written from the documented semantics
rather than generated from this implementation, so a disagreement means one of
the two is wrong and both are worth looking at.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vouch.policy.rules import STRICT_FORM, load_rules, load_rules_file

VECTORS = Path(__file__).resolve().parents[1] / "test-vectors" / "policy-rules"
CASES_PATH = VECTORS / "cases.json"

_doc = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CASES = _doc["cases"]
DEFAULT_DID = _doc["did"]


def test_the_strict_form_words_are_the_shared_ones():
    """Every language gives the same words when a call is not in a strict form."""
    assert STRICT_FORM == _doc["strict_form"]


def _ids():
    return [c["name"] for c in CASES]


@pytest.fixture(scope="module")
def default_rules():
    return load_rules_file(VECTORS / _doc["default_rules"])


@pytest.mark.parametrize("case", CASES, ids=_ids())
def test_shield_vector(case, default_rules):
    rules = (
        load_rules(case["rules"], source=f"<case:{case['name']}>")
        if "rules" in case
        else default_rules
    )

    # A case about a delegation chain names the DIDs in it, root first: the
    # except lists of their blocks hold for the call too. Any other case is
    # about a caller with no chain.
    decision = rules.check(
        case.get("did", DEFAULT_DID),
        action=case["action"],
        target=case["target"],
        resource=case["resource"],
        chain=case.get("chain", []),
    )

    expected = case["expect"]
    assert decision.allow is expected["allow"], (
        f"{case['name']}: expected allow={expected['allow']}, "
        f"got {decision.allow} with reason {decision.reason!r}"
    )
    assert decision.reason == expected["reason"], (
        f"{case['name']}: expected reason {expected['reason']!r}, got {decision.reason!r}"
    )
    if "under_fence" in expected:
        # For a grant: the entry whose except reaches anywhere under the resource.
        hit = rules.fence_hit(
            case.get("did", DEFAULT_DID),
            case["action"],
            case["target"],
            case["resource"],
            case.get("chain", []),
            under=True,
        )
        fence = None if hit is None else hit[0]
        assert fence == expected["under_fence"], (
            f"{case['name']}: expected under_fence {expected['under_fence']!r}, got {fence!r}"
        )
    if "not_plain" in expected:
        # Whether an except refused it as not in a strict form, and then the
        # words the server's log gets.
        assert decision.not_plain is expected["not_plain"], (
            f"{case['name']}: expected not_plain {expected['not_plain']!r}, "
            f"got {decision.not_plain!r}"
        )
        assert decision.plain_problem == (_doc["strict_form"] if expected["not_plain"] else None)
    if "rule_id" in expected:
        assert decision.rule_id == expected["rule_id"], (
            f"{case['name']}: expected rule_id {expected['rule_id']!r}, got {decision.rule_id!r}"
        )


def test_vector_file_is_substantial():
    """A thin vector set would pass everywhere and prove nothing."""
    assert len(CASES) >= 60


def test_every_reason_string_is_exercised():
    """All six verdict reasons appear, so no implementation can stub one out."""
    reasons = {c["expect"]["reason"] for c in CASES}
    assert reasons == {
        "allowed",
        "unknown did",
        "no matching rule",
        "resource outside scope",
        "invalid resource",
        "malformed rules",
    }


def test_allow_and_deny_are_both_well_represented():
    allowed = sum(1 for c in CASES if c["expect"]["allow"])
    denied = len(CASES) - allowed
    assert allowed >= 15, "too few allow cases to catch an over-strict port"
    assert denied >= 30, "too few deny cases to catch an over-permissive port"


_ONE_FORM = json.loads((VECTORS / "one-form.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", _ONE_FORM, ids=[c["value"] for c in _ONE_FORM])
def test_one_form_vector(case):
    """A web address is read in one form, in a call and in a rule alike, so
    every spelling of one address names the same thing."""
    from vouch.policy.rules import RuleError, normalize_pattern, normalize_resource

    assert normalize_resource(case["value"]) == case["resource"]
    try:
        pattern = normalize_pattern(case["value"])
    except RuleError:
        pattern = None
    assert pattern == case["pattern"]
    for written in (case["resource"], case["pattern"]):
        if written is not None:
            assert normalize_resource(written) in (written, None)
            if case["pattern"] is not None:
                assert normalize_pattern(written) == written
