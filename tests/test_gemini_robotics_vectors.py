"""The Gemini Robotics guard plays the shared vectors (test-vectors/gemini-robotics).

The TypeScript guard plays the same file, so both answer every call with the
same decision, reason codes and words.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent.parent / "test-vectors" / "gemini-robotics"
VECTOR = json.loads((HERE / "vector.json").read_text(encoding="utf-8"))
RATE = json.loads((HERE.parent / "call-rate" / "vector.json").read_text(encoding="utf-8"))


def _generator():
    spec = importlib.util.spec_from_file_location("gemini_robotics_vectors", HERE / "generate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PLAY = _generator().play
PLAY_SETUP = _generator().play_setup
PLAY_ORDER = _generator().play_order

# The vector's credentials carry both proofs and the guard checks both: the
# cases play with the real post-quantum defaults.
pytestmark = pytest.mark.post_quantum_default


@pytest.mark.parametrize("case", VECTOR["cases"], ids=[c["name"] for c in VECTOR["cases"]])
def test_the_guard_plays_the_shared_vector(case):
    got = PLAY(VECTOR, case)
    assert got == [s["expect"] for s in case["steps"]]
    for answer in got:
        assert answer["hardwareCalled"] == (answer["decision"] in ("allowed", "approved"))


@pytest.mark.parametrize("setup", VECTOR["setups"], ids=[s["name"] for s in VECTOR["setups"]])
def test_the_guard_builds_or_refuses_each_shared_setup(setup):
    assert PLAY_SETUP(VECTOR, setup) == setup["expect"]


@pytest.mark.parametrize("played", VECTOR["orders"], ids=[o["name"] for o in VECTOR["orders"]])
def test_the_controller_checks_each_shared_order(played):
    assert PLAY_ORDER(VECTOR, played) == played["expect"]


def test_the_vector_covers_every_refusal_code():
    codes = {
        s["expect"]["reasons"][0]
        for c in VECTOR["cases"]
        for s in c["steps"]
        if s["expect"]["reasons"]
    }
    assert codes >= {
        "unknown_tool",
        "tool_not_granted",
        "grant_not_verified",
        "area_not_verified",
        "bad_arguments",
        "outside_area",
        "over_limits",
        "no_approval",
        "approval_not_valid",
        "stopped",
        "stale_heartbeat",
        "revoked",
        "status_unknown",
        "no_resolver",
        "bad_resolution",
        "rate_limited",
        "superseded",
    }
    decisions = {s["expect"]["decision"] for c in VECTOR["cases"] for s in c["steps"]}
    assert decisions == {"allowed", "approved", "refused", "already_done"}


@pytest.mark.parametrize("case", RATE["cases"], ids=[c["name"] for c in RATE["cases"]])
def test_the_core_counts_the_call_rate(case):
    from vouch import _corecall

    request = {"fn": "rate.take", **case["request"]}
    assert _corecall.call_secret("limits_rules", request) == case["answer"]


@pytest.mark.parametrize("case", RATE["errors"], ids=[c["name"] for c in RATE["errors"]])
def test_a_rate_request_the_core_cannot_read_is_refused(case):
    from vouch import _corecall

    with pytest.raises(ValueError):
        _corecall.call_secret("limits_rules", {"fn": "rate.take", **case["request"]})


def test_the_declarations_file_is_what_python_gives():
    pytest.importorskip("google.genai")
    want = json.loads((HERE / "declarations.json").read_text(encoding="utf-8"))
    assert _generator().declarations() == want
