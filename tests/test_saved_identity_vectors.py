"""test-vectors/saved-identity is what AgentIdentity.load() does in Python."""

import json
import runpy
import sys
from pathlib import Path

import pytest

FOLDER = Path(__file__).resolve().parents[1] / "test-vectors" / "saved-identity"
GENERATOR = runpy.run_path(str(FOLDER / "generate.py"), run_name="saved_identity")
VECTOR = json.loads((FOLDER / "vector.json").read_text(encoding="utf-8"))

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="file modes and links")


@pytest.mark.parametrize("scenario", VECTOR["scenarios"], ids=lambda s: s.get("name", ""))
def test_scenario(scenario):
    given = {name: value for name, value in scenario.items() if name != "expect"}
    assert GENERATOR["run"](given) == scenario["expect"]
