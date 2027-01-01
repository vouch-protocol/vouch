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


def test_every_key_in_a_key_files_text_comes_along(monkeypatch, tmp_path):
    from vouch import AgentIdentity, generate_identity
    from vouch.keys import new_slhdsa128_key
    from vouch.keys.keyfile import dumps, from_key_pair

    keys = generate_identity(post_quantum=True)
    keys.additional_keys.append(new_slhdsa128_key())
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("VOUCH_DID", raising=False)
    monkeypatch.setenv("VOUCH_KEY", dumps(from_key_pair(keys)))
    agent = AgentIdentity.load()
    assert agent.agent_line == AgentIdentity.from_keypair(keys).agent_line
    assert agent.agent_line.count(",") == 1
    signed = agent.sign(action="read", target="t", resource="r", post_quantum=True)
    suites = {proof["cryptosuite"] for proof in signed["proof"]}
    assert {"eddsa-jcs-2022", "mldsa44-jcs-2024"} <= suites
