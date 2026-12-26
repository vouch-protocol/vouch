"""test-vectors/sign-tools says what Python's ``sign_tools`` signs, and stays so."""

import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent / "test-vectors" / "sign-tools"


def test_the_sign_tools_vector_is_up_to_date(monkeypatch):
    monkeypatch.delenv("VOUCH_GRANT", raising=False)
    spec = importlib.util.spec_from_file_location("sign_tools_vector", HERE / "generate.py")
    made = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(made)
    saved = json.loads((HERE / "vector.json").read_text(encoding="utf-8"))
    assert made.CASES == saved["cases"]
