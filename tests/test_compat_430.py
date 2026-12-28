"""What the published 4.3.0 packages issued, checked by this version.

``test-vectors/compat-4.3.0`` holds credentials, grants, sub-grants and status
lists made by the Python, TypeScript and Go packages of 4.3.0. Each is accepted
or refused as the "Upgrading to 4.4" section of the changelog says. The same
file is run by the Rust, TypeScript, Go and WASM tests.
"""

import importlib.util
import json
from pathlib import Path

import pytest

VECTORS = Path(__file__).resolve().parent.parent / "test-vectors"
ROOT = VECTORS / "compat-4.3.0"
VECTOR = json.loads((ROOT / "vector.json").read_text(encoding="utf-8"))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_reference = _load("verify_decision_generate_430", VECTORS / "verify-decision" / "generate.py")


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_case(case):
    got = _reference.decide(case["request"])
    expect = case["expect"]
    assert (got["valid"], got["reason"], got.get("cause")) == (
        expect["valid"],
        expect["reason"],
        expect.get("cause"),
    )


def test_the_three_producers_are_all_there():
    producers = {c["producer"] for c in VECTOR["cases"]}
    assert len(producers) == 3 and len(VECTOR["cases"]) == 48


def test_the_vector_is_what_the_artifacts_give():
    assert _load("compat_430_generate", ROOT / "generate.py").vector() == VECTOR
