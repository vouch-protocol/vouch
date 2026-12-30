"""The Gemini Robotics-ER 2 MuJoCo demo (examples/robotics/gemini_er2_mujoco).

It runs with the stand-in planner and no key. The real-model path is played
with a fake Gen AI client that asks for one move outside the work area and
then one inside, so the loop that sends refusals back to the model is
checked without a network call.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

# The demo runs as a person would run it: with the real post-quantum defaults.
pytestmark = pytest.mark.post_quantum_default

pytest.importorskip("mujoco")
types = pytest.importorskip("google.genai.types")

DEMO = Path(__file__).resolve().parent.parent / "examples/robotics/gemini_er2_mujoco/demo.py"


def _demo():
    spec = importlib.util.spec_from_file_location("gemini_er2_demo", DEMO)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_stand_in_plan_places_the_block_and_signs_the_record(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    assert _demo().main(["--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "stand-in script" in out
    assert "REFUSED, the arm did not move" in out
    assert "APPROVED by did:key:" in out
    assert "in the bin" in out and "not in the bin" not in out
    assert "The record verifies: True" in out
    record = json.loads((tmp_path / "signed-record.json").read_text(encoding="utf-8"))
    decisions = [e["decision"] for e in record["entries"]]
    assert decisions.count("refused") == 1 and decisions.count("approved") == 1


def test_a_person_who_says_no_stops_the_grip(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    _demo().main(["--ask", "--out", str(tmp_path)])
    out = capsys.readouterr().out
    assert "no person approved it in time" in out
    assert "not in the bin" in out


class _FakeModels:
    def __init__(self):
        self.turn = 0
        self.seen = []

    def generate_content(self, *, model, contents, config):
        self.seen.append((model, list(contents)))
        self.turn += 1
        plan = {
            1: [
                types.FunctionCall(
                    id="1", name="move_arm", args={"x": 1.5, "y": 0.2, "z": 0.3, "speed_mps": 0.3}
                )
            ],
            2: [
                types.FunctionCall(
                    id="2", name="move_arm", args={"x": 0.4, "y": 0.2, "z": 0.3, "speed_mps": "0.3"}
                )
            ],
        }.get(self.turn, [])
        parts = [types.Part(function_call=fc) for fc in plan] or [types.Part(text="done")]
        content = types.Content(role="model", parts=parts)
        return types.GenerateContentResponse(candidates=[types.Candidate(content=content)])


def test_the_model_path_sends_refusals_back_and_never_prints_the_key(tmp_path, capsys, monkeypatch):
    demo = _demo()
    models = _FakeModels()
    from google import genai

    made = []

    def client(**kwargs):
        made.append(kwargs)
        return SimpleNamespace(models=models)

    monkeypatch.setattr(genai, "Client", client)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-that-must-not-show")
    assert demo.main(["--out", str(tmp_path), "--model", "gemini-robotics-er-2-preview"]) == 0
    out = capsys.readouterr().out
    assert "test-key-that-must-not-show" not in out
    assert "Gemini Robotics-ER 2 (gemini-robotics-er-2-preview)" in out
    assert models.seen[0][0] == "gemini-robotics-er-2-preview"
    # ER 2 is a preview model: the stable API (v1) answers 404 for it.
    assert made[0]["http_options"].api_version == "v1beta"
    # The refusal went back to the model as the function response.
    sent = models.seen[1][1][-1].parts[0].function_response
    assert sent.id == "1" and "outside the robot's allowed work area" in sent.response["error"]
    assert "ER 2 says: done" in out
    for path in tmp_path.iterdir():
        assert "test-key-that-must-not-show" not in path.read_text(encoding="utf-8")


class _GripThroughTheHandOff:
    """The live run: a person says no to a grip, then the model asks the
    hand-off tool to grip instead."""

    def __init__(self):
        self.turn = 0

    def generate_content(self, *, model, contents, config):
        self.turn += 1
        plan = {
            1: [types.FunctionCall(id="1", name="grip", args={"force_n": 15})],
            2: [
                types.FunctionCall(
                    id="2",
                    name="run_instruction",
                    args={"instruction": "grip the red block with 15 N force"},
                )
            ],
        }.get(self.turn, [])
        parts = [types.Part(function_call=fc) for fc in plan] or [types.Part(text="done")]
        content = types.Content(role="model", parts=parts)
        return types.GenerateContentResponse(candidates=[types.Candidate(content=content)])


def test_a_grip_the_person_refused_is_refused_when_handed_off(tmp_path, capsys, monkeypatch):
    demo = _demo()
    from google import genai

    monkeypatch.setattr(
        genai, "Client", lambda **_: SimpleNamespace(models=_GripThroughTheHandOff())
    )
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    held = []
    monkeypatch.setattr(demo.Arm, "grip", lambda self, force_n: held.append(force_n) or "held")
    assert demo.main(["--ask", "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "no person approved it in time" in out
    assert "the controller REFUSED a grip motor command" in out
    assert "hand_off_limits: force_exceeded: 15N > 0N" in out
    assert held == []  # the gripper never closed
