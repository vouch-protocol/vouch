"""Replay test-vectors/pq-default/vector.json through the Python verifier:
every case must get its verdict under the defaults and with the opt-out.
The Rust core replays the same file (core/vouch-core/tests/pq_default_vector.rs)."""

import importlib.util
import json
from pathlib import Path

import pytest

pytestmark = pytest.mark.post_quantum_default

HERE = Path(__file__).resolve().parents[1] / "test-vectors" / "pq-default"
CASES = json.loads((HERE / "vector.json").read_text(encoding="utf-8"))["cases"]


def _generator():
    spec = importlib.util.spec_from_file_location("pq_default_generate", HERE / "generate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GENERATE = _generator()


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
@pytest.mark.parametrize("name, opt_out", [("default", False), ("optOut", True)])
def test_the_case_gets_its_verdict(case, name, opt_out):
    assert GENERATE.replay(case, opt_out) == case["expect"][name]


def test_only_good_sets_pass_and_the_opt_out_takes_ed25519_alone():
    for case in CASES:
        good = case["name"].startswith("good-")
        assert (case["expect"]["default"].get("valid") is True) is good, case["name"]
        opt_out = good or case["name"] == "ed25519-only-no-ml-dsa-key"
        assert (case["expect"]["optOut"].get("valid") is True) is opt_out, case["name"]
