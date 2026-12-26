"""The shared agent-verify vector holds the reference's answers.

The C++, .NET, Java and Swift SDKs run the same file against their agent class
(test-vectors/agent-verify/vector.json).
"""

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent / "test-vectors" / "agent-verify"
VECTOR = json.loads((ROOT / "vector.json").read_text(encoding="utf-8"))

_spec = importlib.util.spec_from_file_location("agent_verify_generate", ROOT / "generate.py")
_generate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_generate)


@pytest.mark.parametrize("case", VECTOR["load"], ids=lambda c: c["name"])
def test_load(case):
    assert _generate.expect_load(case) is case["loads"]


@pytest.mark.parametrize("case", VECTOR["status"], ids=lambda c: c["name"])
def test_status(case):
    assert _generate.expect_status(VECTOR["trusted"], case) == case["expect"]


def test_the_stored_file_is_current():
    assert _generate.build() == VECTOR


def test_every_kind_of_answer_is_in_the_file():
    assert {c["loads"] for c in VECTOR["load"]} == {True, False}
    assert {c["valid"] for c in VECTOR["answers"]} == {True, False}
    assert {c["check"] for c in VECTOR["status"]} == {"none", "lists", "byCaller"}
    reasons = {c["expect"]["reason"] for c in VECTOR["status"]}
    assert {None, "status_unavailable", "revoked", "suspended"} <= reasons
    assert {"delegation_status_unavailable", "delegation_revoked"} <= reasons
