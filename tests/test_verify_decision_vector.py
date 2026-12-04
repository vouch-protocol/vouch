"""Python runs the shared verify-decision vector (the Rust core runs the same file).

Each case's request is answered by the reference verifier, with every DID
document, did:webvh log and status list served from the request, and the
answer must still be the stored verdict.
"""

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent / "test-vectors" / "verify-decision"
VECTOR = json.loads((ROOT / "vector.json").read_text(encoding="utf-8"))

_spec = importlib.util.spec_from_file_location("verify_decision_generate", ROOT / "generate.py")
_generate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_generate)


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_case(case):
    assert _generate.decide(case["request"]) == case["expect"]
