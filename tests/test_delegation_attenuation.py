"""The Python delegation validator MUST produce the same verdicts as the Rust
core on the shared interop vectors."""

import copy
import importlib.util
import json
from pathlib import Path

import pytest

from vouch.delegation.attenuation import validate_chain_json

ROOT = Path(__file__).resolve().parent.parent
VECTOR = ROOT / "test-vectors" / "delegation-attenuation" / "vector.json"
VECTORS = json.loads(VECTOR.read_text(encoding="utf-8"))


def _request_text(case):
    """`requestJson` as is, else `request` with any `inflate` applied."""
    if "requestJson" in case:
        return case["requestJson"]
    request = copy.deepcopy(case["request"])
    inflate = case.get("inflate")
    if inflate:
        *path, last = inflate["path"]
        node = request
        for key in path:
            node = node[key]
        node[last] = inflate["char"] * inflate["count"]
    return json.dumps(request)


@pytest.mark.parametrize("case", VECTORS["cases"], ids=[c["name"] for c in VECTORS["cases"]])
def test_python_matches_delegation_vector(case):
    verdict = json.loads(validate_chain_json(_request_text(case)))
    expect = case["expect"]
    assert verdict["valid"] == expect["valid"], f"{case['name']}: {verdict}"
    if not expect["valid"]:
        assert verdict["code"] == expect["code"], f"{case['name']}: {verdict}"
        for field in ("dimension", "limit", "linkIndex", "reason"):
            if field in expect:
                assert verdict.get(field) == expect[field], f"{case['name']}: {verdict}"


def test_vector_file_matches_generator():
    spec = importlib.util.spec_from_file_location(
        "gen_attenuation_vectors", ROOT / "scripts" / "gen_attenuation_vectors.py"
    )
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    assert gen.render() == VECTOR.read_text(encoding="utf-8")


def _two_links(parent_policy, child_intent, child_policy=None):
    """The verdict for a root grant with `parent_policy` and one child link."""
    child = {"issuer": "did:web:a", "subject": "did:web:b", "intent": child_intent}
    if child_policy is not None:
        child["policy"] = child_policy
    request = {
        "chain": [
            {
                "issuer": "did:web:root",
                "subject": "did:web:a",
                "intent": {"action": "pay"},
                "policy": parent_policy,
            },
            child,
        ],
        "nowIso": "2026-04-26T10:00:00Z",
    }
    return json.loads(validate_chain_json(json.dumps(request)))


@pytest.mark.parametrize(
    "key,parent,child,valid",
    [
        ("minutesPerDay", 60, 600, False),
        ("mintLimit", 1, 1000, False),
        ("minorUnitsCap", 100, 1000000, False),
        ("maximumSpend", 50, 10, False),
        ("MAXspend", 50, 10, False),
        ("minutesPerDay", 60, 60, True),
        ("maxSpend", 50, 100, False),
        ("maxSpend", 50, 10, True),
        ("max_calls", 5, 6, False),
        ("max", 5, 6, False),
        ("max", 5, 4, True),
        ("minScore", 80, 50, False),
        ("minScore", 80, 90, True),
        ("min", 3, 2, False),
        ("min", 3, 4, True),
    ],
)
def test_a_limit_name_sets_its_direction_only_as_a_whole_word(key, parent, child, valid):
    verdict = _two_links({key: parent}, {"action": "pay"}, {key: child})
    assert verdict["valid"] is valid, verdict
    if not valid:
        assert verdict["dimension"] == "policy"


@pytest.mark.parametrize(
    "currency",
    [{"currency": "USD"}, {}, {"currency": "inr"}, {"currency": None}, {"currency": 356}],
)
def test_money_limits_hold_the_policy_currency(currency):
    cap = {"maxSpend": 5000, "currency": "INR"}
    verdict = _two_links(cap, {"action": "pay", "amount": 5000, **currency})
    assert verdict["code"] == "scope_exceeds_parent" and verdict["dimension"] == "policy"
    assert verdict["reason"] == "currency_mismatch" and "INR" in verdict["help"]
    same = _two_links(cap, {"action": "pay", "amount": 5000, "currency": "INR"})
    assert same == {"valid": True}
    for policy in ({"maxSpend": 5000, "currency": "USD"}, {"maxSpend": 5000}):
        assert _two_links(cap, {"action": "pay"}, policy)["dimension"] == "policy"
