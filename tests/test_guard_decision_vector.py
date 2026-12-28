"""The guard against the shared vectors at test-vectors/guard-decision, which it
made itself: the stored files say what it still does, and they leave nothing out."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from vouch.guard import _engine

# The vector states every post-quantum setting itself, and one case takes the
# real default: the whole file runs with the real defaults.
pytestmark = pytest.mark.post_quantum_default

VECTORS = Path(__file__).resolve().parents[1] / "test-vectors"


def _load(folder: str, script: str = "generate.py"):
    path = VECTORS / folder / script
    name = f"vectors_{folder}_{path.stem}".replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read(*parts: str):
    return json.loads(VECTORS.joinpath(*parts).read_text(encoding="utf-8"))


made = _load("guard-decision")
VECTOR = _read("guard-decision", "vector.json")
STEPS = _read("guard-decision", "steps.json")
CASES = {case["name"]: case for case in VECTOR["cases"]}


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Everything a case needs is in it."""
    import socket

    def refuse(*given, **named):
        raise AssertionError("a case asked the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def _for_python(case):
    if "languages" in case and "python" not in case["languages"]:
        pytest.skip(case["why"])


@pytest.mark.parametrize("name", CASES)
def test_the_guard_decides_as_the_vector_says(name):
    case = CASES[name]
    _for_python(case)
    got = json.loads(json.dumps(made.decide(case)))
    assert got == {key: case[key] for key in ("expect", "replay", "seen", "asked")}


MARKED = [name for name, case in CASES.items() if case["replay"] is not None]


@pytest.mark.parametrize("name", MARKED)
def test_a_used_credential_is_remembered_long_enough_for_every_guard(name):
    case = CASES[name]
    _for_python(case)
    waiting = VECTOR["waiting"].get("replay.expiresAt", {"languages": []})
    if "python" in waiting["languages"]:
        pytest.skip(waiting["why"])
    assert made.keeps_long_enough(case)


def test_a_used_credential_is_kept_the_same_time_whatever_the_skew():
    ends = {
        json.loads(case["policy"])["credential"]["clockSkew"]: case["replay"]["expiresAt"]
        for name, case in CASES.items()
        if name.startswith("a guard with ")
    }
    assert set(ends) == {"0s", "120s"}
    assert set(ends.values()) == {CASES["a good credential"]["replay"]["expiresAt"]}


@pytest.mark.parametrize("case", VECTOR["start"], ids=lambda case: case["name"])
def test_a_guard_is_made_or_not(case):
    _for_python(case)
    assert made.start(case["policy"], case["can"]) == case["error"]


@pytest.mark.parametrize("case", STEPS["cases"], ids=lambda case: case["case"])
def test_each_round_says_what_is_needed_next(case):
    whole = CASES[case["case"]]
    _for_python(whole)
    for number, one in enumerate(case["rounds"]):
        assert json.loads(json.dumps(made.step(whole, one["answers"]))) == one["reply"], number


def test_the_files_come_out_the_same_again():
    built = {name: json.loads(json.dumps(content)) for name, content in made.build().items()}
    assert built == {"vector.json": VECTOR, "steps.json": STEPS}


def test_every_reason_and_detail_has_a_case():
    given = [case["expect"] for case in VECTOR["cases"]]
    assert VECTOR["reasons"] == list(_engine.REASONS)
    assert VECTOR["details"] == made.fixed_details()
    reasons = {one["reason"] for one in given} | set(VECTOR["reasonsElsewhere"])
    details = {one["detail"] for one in given} | set(VECTOR["detailsElsewhere"])
    assert set(VECTOR["reasons"]) <= reasons
    assert set(VECTOR["details"]) <= details


def test_each_step_has_a_case_that_wins_over_a_later_one():
    """Step 9 has only a yes after it, and nothing ends at step 7."""
    wins = {case["step"] for case in VECTOR["cases"] if "beats" in case}
    assert wins == {1, 2, 3, 4, 5, 6, 8}


def test_the_replay_store_is_asked_last():
    """Only a credential that passed every other check is marked as used."""
    for case in VECTOR["cases"]:
        asked = case["replay"] is not None
        assert asked == (case["step"] >= 9 and case["call"].get("consume", True)), case["name"]


def test_a_case_that_is_left_out_somewhere_says_why():
    for case in [*VECTOR["cases"], *VECTOR["start"]]:
        assert ("languages" in case) == ("why" in case), case["name"]
        assert set(case.get("languages", made.ALL)) <= set(made.ALL), case["name"]


# -- a policy with its defaults filled in ----------------------------------------

filled_in = _load("policy-rules", "effective_generate.py")
EFFECTIVE = _read("policy-rules", "effective.json")


@pytest.mark.parametrize("case", EFFECTIVE["cases"], ids=lambda case: case["name"])
def test_a_policy_has_the_defaults_the_vector_says(case):
    got = filled_in.effective_of(case["policy"], case["replayStoreEnv"])
    assert json.loads(json.dumps(got)) == case["effective"]
    if case["effective"]["network"]["replayStore"] == "memory":
        again = filled_in.effective_of(json.dumps(got), None)
        assert again == got, "the whole policy is a policy too"


def test_the_filled_in_policies_come_out_the_same_again():
    assert json.loads(json.dumps(filled_in.build())) == EFFECTIVE


# -- the replay store ----------------------------------------------------------------

store = _load("replay-store")
STORE = _read("replay-store", "cases.json")


@pytest.mark.parametrize("case", STORE["cases"], ids=lambda case: case["name"])
def test_the_replay_store_says_what_the_vector_says(case):
    _for_python(case)
    assert store.answers(case) == [step["says"] for step in case["steps"]]


@pytest.mark.parametrize("case", STORE["together"], ids=lambda case: case["name"])
def test_the_replay_store_from_many_threads(case):
    assert store.answers_together(case) == case["says"]


def test_the_store_cases_come_out_the_same_again():
    assert json.loads(json.dumps(store.build())) == STORE


# -- an MCP tools/call -------------------------------------------------------------------

tool_calls = _load("resource-template", "tool_call_generate.py")
TOOL_CALLS = _read("resource-template", "tool-call.json")


@pytest.mark.parametrize("case", TOOL_CALLS["cases"], ids=lambda case: case["name"])
def test_a_tool_call_becomes_the_call_the_vector_says(case):
    pytest.importorskip("mcp", reason="the guarded MCP server needs the MCP SDK")
    _for_python(case)
    assert json.loads(json.dumps(tool_calls.read_call(case))) == case["expect"]


def test_the_tool_calls_come_out_the_same_again():
    pytest.importorskip("mcp", reason="the guarded MCP server needs the MCP SDK")
    assert json.loads(json.dumps(tool_calls.build())) == TOOL_CALLS
