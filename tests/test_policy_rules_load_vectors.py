"""Shield rules-file load vectors shared with the TypeScript loader.

`test-vectors/policy-rules/rules-load.json` pins which rules files load and which are
refused (deny-all). Python and TypeScript read the same cases. The dialect is
YAML 1.2 core, duplicate keys refused, no anchors, aliases or merge keys,
dates are strings, `id` is a string, and a .json file must be JSON.

`_PENDING_LOADER` lists the cases the Python loader (vouch/policy/rules.py) does
not meet yet. Each is a strict xfail, so the test turns red the moment the
loader is fixed, as a reminder to delete the name from the set.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from vouch.policy.rules import load_rules_file

pytest.importorskip("yaml", reason="the load vectors include YAML files")

VECTORS = Path(__file__).resolve().parents[1] / "test-vectors" / "policy-rules" / "rules-load.json"
CASES = json.loads(VECTORS.read_text(encoding="utf-8"))["cases"]

_PENDING_LOADER: set = set()


def _text(case: dict) -> str:
    if "text" in case:
        return case["text"]
    return "".join(unit * count for unit, count in case["text_parts"])


def _params():
    for case in CASES:
        marks = []
        if case["name"] in _PENDING_LOADER:
            marks.append(pytest.mark.xfail(strict=True, reason="Python loader not yet aligned"))
        yield pytest.param(case, id=case["name"], marks=marks)


@pytest.mark.parametrize("case", _params())
def test_rules_load_vector(case, tmp_path):
    path = tmp_path / f"rules.{case['ext']}"
    path.write_bytes(_text(case).encode("utf-8", "surrogatepass"))
    logging.disable(logging.CRITICAL)
    try:
        rules = load_rules_file(path)
    finally:
        logging.disable(logging.NOTSET)
    assert ("ok" if rules.ok else "deny_all") == case["expect"]
