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
        for field in ("dimension", "limit", "linkIndex"):
            if field in expect:
                assert verdict.get(field) == expect[field], f"{case['name']}: {verdict}"


def test_vector_file_matches_generator():
    spec = importlib.util.spec_from_file_location(
        "gen_attenuation_vectors", ROOT / "scripts" / "gen_attenuation_vectors.py"
    )
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    assert gen.render() == VECTOR.read_text(encoding="utf-8")
