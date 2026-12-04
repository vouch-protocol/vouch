"""Python runs the shared http-resource vector (every language binds a request
to the same resource string)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vouch.guard import http_resource

VECTOR = json.loads(
    (
        Path(__file__).resolve().parent.parent / "test-vectors" / "http-resource" / "vector.json"
    ).read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_http_resource_matches_the_vector(case):
    body = None if case["bodyHex"] is None else bytes.fromhex(case["bodyHex"])
    assert http_resource(case["method"], case["url"], body) == case["resource"]
