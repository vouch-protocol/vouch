"""Gemini Robotics-ER 2 tool calls: every call is checked before the robot moves.

The tests are adversarial: each one tries a call the robot must refuse and
checks that the hardware function never ran, that the model gets plain words
back, and that the decision is in the audit trail.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from vouch import AgentIdentity
from vouch.accountability.audit_trail import AuditTrail, verify_export
from vouch.integrations.gemini_robotics import (
    ROBOT_GRANT_TYPE,
    guard_robot_tools,
    issue_robot_grant,
    robot_refusal_words,
    robot_tool,
)
from vouch.profiles.robotics import build_action_approval


AREA = {"type": "box", "minM": [0.0, 0.0, 0.0], "maxM": [1.0, 1.0, 1.0]}
LIMITS = {"maxForceN": 20, "maxSpeedMps": 0.5}


class Robot:
    """A stand-in for the hardware: it remembers every call that reached it."""

    def __init__(self) -> None:
        self.calls = []
        self.lock = threading.Lock()

    def tools(self):
        robot = self

        @robot_tool(force=0)
        def move_arm(x: float, y: float, z: float, speed_mps: float) -> str:
            """Move the gripper to a point, in meters."""
            with robot.lock:
                robot.calls.append(("move_arm", x, y, z, speed_mps))
            return "moved"

        @robot_tool(speed=0, needs_approval=True)
        def grip(force_n: float) -> str:
            """Close the gripper with this force, in newtons."""
            with robot.lock:
                robot.calls.append(("grip", force_n))
            return "gripped"

        @robot_tool(force=0, speed=0)
        def open_gripper(wide: bool = True, tries: int = 1) -> str:
            """Open the gripper."""
            with robot.lock:
                robot.calls.append(("open_gripper", wide, tries))
            return "opened"

        @robot_tool(force=0, speed=0)
        def navigate(x: float, y: float, z: float) -> str:
            """Drive the base to a point."""
            with robot.lock:
                robot.calls.append(("navigate", x, y, z))
            return "there"

        return [move_arm, grip, open_gripper, navigate]


@pytest.fixture()
def world():
    operator = AgentIdentity(persist=False)
    robot_id = AgentIdentity(persist=False)
    person = AgentIdentity(persist=False)
    grant = issue_robot_grant(
        operator,
        robot=robot_id.did,
        tools=["move_arm", "grip", "open_gripper"],
        area=AREA,
        limits=LIMITS,
        valid_seconds=3600,
    )
    return {
        "operator": operator,
        "robot": robot_id,
        "person": person,
        "grant": grant,
        "trust": {operator.did: operator.signer.get_public_key_jwk()},
        "approvers": {person.did: person.signer.get_public_key_jwk()},
    }


def approve_as(person):
    def approve(request):
        return [
            build_action_approval(
                person.signer, action_id=request.action_id, robot_did=request.robot_did
            )
        ]

    return approve


def guard(world, hw, **options):
    options.setdefault("where", lambda: [0.5, 0.5, 0.5])
    options.setdefault("approve", approve_as(world["person"]))
    options.setdefault("approvers", world["approvers"])
    options.setdefault("near_humans", lambda: False)
    return guard_robot_tools(
        hw.tools(),
        robot=world["robot"],
        grant=options.pop("grant", world["grant"]),
        trust=options.pop("trust", world["trust"]),
        **options,
    )


def last(rt):
    return rt.trail.entries[-1]


MOVE = {"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}


# --- allowed ----------------------------------------------------------------


def test_an_allowed_move_runs_and_is_recorded(world):
    hw = Robot()
    rt = guard(world, hw)
    assert rt.call("move_arm", MOVE) == {"output": "moved"}
    assert hw.calls == [("move_arm", 0.2, 0.3, 0.1, 0.2)]
    entry = last(rt)
    assert entry.decision == "allowed"
    assert entry.action == "move_arm"
    assert entry.actor == world["robot"].did
    assert json.loads(entry.metadata["arguments"]) == MOVE


def test_the_wrapped_functions_keep_name_docs_and_arguments(world):
    hw = Robot()
    rt = guard(world, hw)
    move = rt.tools[0]
    assert move.__name__ == "move_arm"
    assert "Move the gripper" in move.__doc__
    assert move(**MOVE) == {"output": "moved"}
    assert move(x=5, y=0, z=0, speed_mps=0.1)["error"].startswith("Vouch Protocol refused move_arm")


def test_declarations_are_the_same_as_the_plain_tools(world):
    types = pytest.importorskip("google.genai.types")
    hw = Robot()
    rt = guard(world, hw)
    plain = [
        types.FunctionDeclaration.from_callable_with_api_option(callable=f) for f in Robot().tools()
    ]
    assert [d.model_dump() for d in rt.declarations()] == [d.model_dump() for d in plain]
    assert [
        types.FunctionDeclaration.from_callable_with_api_option(callable=f).model_dump()
        for f in rt.tools
    ] == [d.model_dump() for d in plain]


# --- the model's arguments ---------------------------------------------------


def test_numbers_sent_as_text_are_read_as_numbers(world):
    hw = Robot()
    rt = guard(world, hw)
    args = {"x": "0.2", "y": " 0.3", "z": "1e-1", "speed_mps": "0.2"}
    assert rt.call("move_arm", args) == {"output": "moved"}
    assert hw.calls == [("move_arm", 0.2, 0.3, 0.1, 0.2)]
    assert rt.call("open_gripper", {"wide": "false", "tries": "2"}) == {"output": "opened"}
    assert hw.calls[-1] == ("open_gripper", False, 2)


@pytest.mark.parametrize(
    "args, words",
    [
        ({"x": "near", "y": 0.3, "z": 0.1, "speed_mps": 0.2}, "argument x is not a finite number"),
        ({"x": True, "y": 0.3, "z": 0.1, "speed_mps": 0.2}, "argument x is not a finite number"),
        ({"x": None, "y": 0.3, "z": 0.1, "speed_mps": 0.2}, "argument x is not a finite number"),
        ({"x": [0.2], "y": 0.3, "z": 0.1, "speed_mps": 0.2}, "argument x is not a finite number"),
        ({"x": "nan", "y": 0.3, "z": 0.1, "speed_mps": 0.2}, "argument x is not a finite number"),
        (
            {"x": float("nan"), "y": 0.3, "z": 0.1, "speed_mps": 0.2},
            "argument x is not a finite number",
        ),
        (
            {"x": float("inf"), "y": 0.3, "z": 0.1, "speed_mps": 0.2},
            "argument x is not a finite number",
        ),
        (
            {"x": "Infinity", "y": 0.3, "z": 0.1, "speed_mps": 0.2},
            "argument x is not a finite number",
        ),
        ({"y": 0.3, "z": 0.1, "speed_mps": 0.2}, "argument x is missing"),
        ({**MOVE, "force_n": 500}, "argument force_n is not one of its arguments"),
        ({**MOVE, "override": True}, "argument override is not one of its arguments"),
    ],
)
def test_arguments_that_do_not_fit_are_refused(world, args, words):
    hw = Robot()
    rt = guard(world, hw)
    answer = rt.call("move_arm", args)
    assert answer == {
        "error": f"Vouch Protocol refused move_arm: {words}. "
        "The robot did not move, so plan another step."
    }
    assert hw.calls == []
    assert last(rt).decision == "refused"
    assert last(rt).metadata["reasons"] == ["bad_arguments"]


@pytest.mark.parametrize("args", ["x=0.2", ["x", 0.2], 7])
def test_arguments_that_are_not_an_object_are_refused(world, args):
    hw = Robot()
    rt = guard(world, hw)
    assert "the arguments are not an object" in rt.call("move_arm", args)["error"]
    assert hw.calls == []


def test_whole_number_arguments_refuse_fractions_and_huge_values(world):
    hw = Robot()
    rt = guard(world, hw)
    assert "is not a whole number" in rt.call("open_gripper", {"tries": "1.5"})["error"]
    assert "is not a whole number" in rt.call("open_gripper", {"tries": 1.5})["error"]
    assert "is too large" in rt.call("open_gripper", {"tries": 2**60})["error"]
    assert "is not true or false" in rt.call("open_gripper", {"wide": "yes"})["error"]
    assert hw.calls == []


# --- the tool must be in the signed grant -----------------------------------


def test_an_unknown_tool_is_refused(world):
    hw = Robot()
    rt = guard(world, hw)
    answer = rt.call("self_destruct", {})
    assert answer["error"] == robot_refusal_words("self_destruct", "unknown_tool")
    assert "is not one of this robot's tools" in answer["error"]
    assert rt.call(None, {})["error"].startswith("Vouch Protocol refused a tool:")
    assert hw.calls == []
    assert last(rt).decision == "refused"


def test_a_tool_the_robot_has_but_the_grant_leaves_out_is_refused(world):
    hw = Robot()
    rt = guard(world, hw)
    answer = rt.call("navigate", {"x": 0.5, "y": 0.5, "z": 0.5})
    assert answer["error"] == robot_refusal_words("navigate", "tool_not_granted")
    assert hw.calls == []
    assert last(rt).metadata["reasons"] == ["tool_not_granted"]


def test_a_tool_grant_with_an_added_tool_no_longer_verifies(world):
    hw = Robot()
    grant = copy.deepcopy(world["grant"])
    grant["toolGrant"]["credentialSubject"]["intent"]["action"].append("navigate")
    rt = guard(world, hw, grant=grant)
    assert rt.call("navigate", {"x": 0.5, "y": 0.5, "z": 0.5})["error"] == robot_refusal_words(
        "navigate", "grant_not_verified"
    )
    assert rt.call("move_arm", MOVE)["error"] == robot_refusal_words(
        "move_arm", "grant_not_verified"
    )
    assert hw.calls == []


def _web_world(world):
    """The same world with did:web identities for the operator and the robot."""
    from vouch import Signer
    from vouch.keys import generate_identity

    operator = Signer.from_keypair(generate_identity(domain="operator.example"))
    robot = Signer.from_keypair(generate_identity(domain="robot.example"))
    web = dict(world)
    web["robot"] = robot
    web["operator"] = operator
    web["trust"] = {operator.get_did(): operator.get_public_key_jwk()}
    web["grant"] = issue_robot_grant(
        operator,
        robot=robot.get_did(),
        tools=["move_arm", "grip", "open_gripper"],
        area=AREA,
        limits=LIMITS,
        valid_seconds=3600,
    )
    return web


def test_a_did_web_robot_moves_under_a_did_web_operator_grant(world):
    hw = Robot()
    rt = guard(_web_world(world), hw)
    assert rt.call("move_arm", MOVE) == {"output": "moved"}
    assert len(hw.calls) == 1


def test_a_did_web_grant_from_an_operator_the_robot_does_not_trust_is_refused(world):
    from vouch import Signer
    from vouch.keys import generate_identity

    hw = Robot()
    web = _web_world(world)
    stranger = Signer.from_keypair(generate_identity(domain="stranger.example"))
    web["grant"] = issue_robot_grant(
        stranger,
        robot=web["robot"].get_did(),
        tools=["move_arm"],
        area=AREA,
        limits=LIMITS,
        valid_seconds=3600,
    )
    rt = guard(web, hw)
    assert rt.call("move_arm", MOVE)["error"] == robot_refusal_words(
        "move_arm", "grant_not_verified"
    )
    assert hw.calls == []


def test_a_grant_from_someone_the_robot_does_not_trust_is_refused(world):
    hw = Robot()
    stranger = AgentIdentity(persist=False)
    rt = guard(world, hw, trust={stranger.did: stranger.signer.get_public_key_jwk()})
    assert rt.call("move_arm", MOVE)["error"] == robot_refusal_words(
        "move_arm", "grant_not_verified"
    )
    assert hw.calls == []


def test_a_robot_cannot_grant_itself_its_tools(world):
    robot = world["robot"]
    with pytest.raises(ValueError, match="own issuer"):
        issue_robot_grant(
            robot, robot=robot.did, tools=["move_arm"], area=AREA, limits=LIMITS, valid_seconds=600
        )
    hw = Robot()
    rt = guard(world, hw, trust={robot.did: robot.signer.get_public_key_jwk()})
    assert rt.call("move_arm", MOVE)["error"] == robot_refusal_words(
        "move_arm", "grant_not_verified"
    )
    assert hw.calls == []


def test_an_ended_grant_is_refused(world):
    hw = Robot()
    later = datetime.now(timezone.utc) + timedelta(hours=2)
    rt = guard(world, hw, clock=lambda: later)
    assert rt.call("move_arm", MOVE)["error"] == robot_refusal_words(
        "move_arm", "grant_not_verified"
    )
    assert hw.calls == []


def test_a_grant_for_another_robot_is_refused(world):
    hw = Robot()
    other = AgentIdentity(persist=False)
    theirs = issue_robot_grant(
        world["operator"], robot=other.did, tools=["move_arm"], area=AREA, valid_seconds=600
    )
    rt = guard(world, hw, grant=theirs)
    assert "refused move_arm" in rt.call("move_arm", MOVE)["error"]
    assert hw.calls == []


# --- the signed work area ----------------------------------------------------


def test_a_point_on_the_edge_of_the_area_is_allowed(world):
    hw = Robot()
    rt = guard(world, hw)
    assert rt.call("move_arm", {"x": 1.0, "y": 0.0, "z": 1.0, "speed_mps": 0.1}) == {
        "output": "moved"
    }


@pytest.mark.parametrize(
    "x, y, z",
    [
        (1.0000001, 0.5, 0.5),
        (-0.0000001, 0.5, 0.5),
        (0.5, 0.5, 1.000001),
        (1e300, 0.5, 0.5),
        (-1e300, -1e300, -1e300),
        (10**30, 0.5, 0.5),
        (1.4, 0.2, 0.3),
    ],
)
def test_a_point_just_outside_the_area_is_refused(world, x, y, z):
    hw = Robot()
    rt = guard(world, hw)
    answer = rt.call("move_arm", {"x": x, "y": y, "z": z, "speed_mps": 0.1})
    assert answer["error"] == robot_refusal_words("move_arm", "outside_area")
    assert "outside the robot's allowed work area" in answer["error"]
    assert hw.calls == []
    assert last(rt).metadata["reasons"] == ["outside_area"]


def test_a_tool_with_no_point_is_checked_where_the_robot_is(world):
    hw = Robot()
    rt = guard(world, hw, where=lambda: [3.0, 0.5, 0.5])
    assert rt.call("open_gripper", {})["error"] == robot_refusal_words(
        "open_gripper", "outside_area"
    )
    broken = guard(world, hw, where=lambda: [float("nan"), 0.5, 0.5])
    assert broken.call("open_gripper", {})["error"] == robot_refusal_words(
        "open_gripper", "outside_area"
    )

    def fails():
        raise RuntimeError("no fix")

    lost = guard(world, hw, where=fails)
    assert lost.call("open_gripper", {})["error"] == robot_refusal_words(
        "open_gripper", "outside_area"
    )
    assert hw.calls == []


def test_a_widened_area_no_longer_verifies(world):
    hw = Robot()
    grant = copy.deepcopy(world["grant"])
    grant["areaGrant"]["credentialSubject"]["region"]["maxM"] = [9.0, 9.0, 9.0]
    rt = guard(world, hw, grant=grant)
    answer = rt.call("move_arm", {"x": 5.0, "y": 0.5, "z": 0.5, "speed_mps": 0.1})
    assert answer["error"] == robot_refusal_words("move_arm", "area_not_verified")
    assert hw.calls == []


def test_raised_limits_no_longer_verify(world):
    hw = Robot()
    grant = copy.deepcopy(world["grant"])
    grant["areaGrant"]["credentialSubject"]["physicalScope"]["maxForceN"] = 500
    rt = guard(world, hw, grant=grant)
    assert rt.call("grip", {"force_n": 400})["error"] == robot_refusal_words(
        "grip", "area_not_verified"
    )
    assert hw.calls == []


def test_force_past_the_limit_is_refused_before_anyone_is_asked(world):
    hw = Robot()
    asked = []
    rt = guard(world, hw, approve=lambda r: asked.append(r))
    answer = rt.call("grip", {"force_n": 30})
    assert answer["error"].startswith(
        "Vouch Protocol refused grip: it is past the robot's physical limits (force_exceeded"
    )
    assert asked == [] and hw.calls == []
    assert last(rt).metadata["reasons"][0] == "over_limits"


def test_speed_near_people_uses_the_lower_limit(world):
    hw = Robot()
    grant = issue_robot_grant(
        world["operator"],
        robot=world["robot"].did,
        tools=["move_arm"],
        area=AREA,
        limits={"maxForceN": 20, "maxSpeedMps": 1.0, "maxSpeedNearHumansMps": 0.25},
        valid_seconds=600,
    )
    fast = {**MOVE, "speed_mps": 0.5}
    assert guard(world, hw, grant=grant, near_humans=lambda: False).call("move_arm", fast) == {
        "output": "moved"
    }
    for sensor in (lambda: True, lambda: None):
        answer = guard(world, hw, grant=grant, near_humans=sensor).call("move_arm", fast)
        assert "past the robot's physical limits" in answer["error"]
    assert len(hw.calls) == 1


def test_a_value_the_limits_need_but_the_tool_does_not_give_is_refused(world):
    hw = Robot()

    def move_arm(x: float, y: float, z: float) -> str:
        hw.calls.append("moved")
        return "moved"

    rt = guard_robot_tools(
        [move_arm], robot=world["robot"], grant=world["grant"], trust=world["trust"]
    )
    answer = rt.call("move_arm", {"x": 0.5, "y": 0.5, "z": 0.5})
    assert "field_missing" in answer["error"]
    assert hw.calls == []


def test_zones_come_from_the_tool_or_the_robot(world):
    hw = Robot()
    grant = issue_robot_grant(
        world["operator"],
        robot=world["robot"].did,
        tools=["place"],
        area=AREA,
        limits={"allowedZones": ["bench"]},
        valid_seconds=600,
    )

    def place(x: float, y: float, z: float, zone: str) -> str:
        hw.calls.append(zone)
        return "placed"

    rt = guard_robot_tools([place], robot=world["robot"], grant=grant, trust=world["trust"])
    assert rt.call("place", {"x": 0.5, "y": 0.5, "z": 0.5, "zone": "bench"}) == {"output": "placed"}
    assert (
        "zone_not_allowed"
        in rt.call("place", {"x": 0.5, "y": 0.5, "z": 0.5, "zone": "aisle"})["error"]
    )
    assert hw.calls == ["bench"]


# --- a person's approval -----------------------------------------------------


def test_an_approved_grip_runs_and_records_who_approved(world):
    hw = Robot()
    rt = guard(world, hw)
    assert rt.call("grip", {"force_n": 10}) == {"output": "gripped"}
    assert hw.calls == [("grip", 10)]
    assert last(rt).decision == "approved"
    assert last(rt).metadata["approvers"] == [world["person"].did]


def test_no_answer_from_a_person_is_refused(world):
    hw = Robot()
    rt = guard(world, hw, approve=lambda request: None)
    assert rt.call("grip", {"force_n": 10})["error"] == robot_refusal_words("grip", "no_approval")
    assert hw.calls == []


def test_a_person_who_does_not_answer_in_time_is_refused(world):
    hw = Robot()
    gate = threading.Event()

    def slow(request):
        gate.wait(5)
        return approve_as(world["person"])(request)

    rt = guard(world, hw, approve=slow, approval_timeout_seconds=0.2)
    started = time.monotonic()
    assert rt.call("grip", {"force_n": 10})["error"] == robot_refusal_words("grip", "no_approval")
    assert time.monotonic() - started < 3
    gate.set()
    time.sleep(0.2)
    assert hw.calls == []


def test_an_approver_that_raises_is_refused(world):
    hw = Robot()

    def broken(request):
        raise RuntimeError("phone is off")

    rt = guard(world, hw, approve=broken)
    assert rt.call("grip", {"force_n": 10})["error"] == robot_refusal_words("grip", "no_approval")
    assert hw.calls == []


def test_a_replayed_approval_is_refused(world):
    hw = Robot()
    kept = []

    def once(request):
        if not kept:
            kept.extend(approve_as(world["person"])(request))
        return list(kept)

    rt = guard(world, hw, approve=once)
    assert rt.call("grip", {"force_n": 10}) == {"output": "gripped"}
    assert rt.call("grip", {"force_n": 10})["error"] == robot_refusal_words(
        "grip", "approval_not_valid"
    )
    assert hw.calls == [("grip", 10)]


def test_an_approval_for_a_different_call_is_refused(world):
    hw = Robot()
    person = world["person"]

    def for_other(request):
        return [
            build_action_approval(
                person.signer, action_id=request.action_id + "-other", robot_did=request.robot_did
            )
        ]

    def for_other_robot(request):
        return [
            build_action_approval(
                person.signer, action_id=request.action_id, robot_did="did:web:other-robot.example"
            )
        ]

    for approve in (for_other, for_other_robot):
        rt = guard(world, hw, approve=approve)
        assert rt.call("grip", {"force_n": 10})["error"] == robot_refusal_words(
            "grip", "approval_not_valid"
        )
    assert hw.calls == []


def test_the_approval_names_this_one_call(world):
    hw = Robot()
    seen = []

    def record(request):
        seen.append(request)
        return approve_as(world["person"])(request)

    rt = guard(world, hw, approve=record)
    rt.call("grip", {"force_n": 10})
    rt.call("grip", {"force_n": 10})
    assert seen[0].action_id != seen[1].action_id
    assert seen[0].tool == "grip" and seen[0].arguments == {"force_n": 10}


def test_an_approval_from_someone_else_or_a_refusal_does_not_count(world):
    hw = Robot()
    stranger = AgentIdentity(persist=False)

    def says_no(request):
        return [
            build_action_approval(
                world["person"].signer,
                action_id=request.action_id,
                robot_did=request.robot_did,
                decision="reject",
            )
        ]

    for approve in (
        approve_as(stranger),
        says_no,
        lambda r: [{"not": "an approval"}],
        lambda r: "yes",
    ):
        rt = guard(world, hw, approve=approve)
        assert "refused grip" in rt.call("grip", {"force_n": 10})["error"]
    assert hw.calls == []


def test_two_of_two_approvers_are_needed_when_asked(world):
    hw = Robot()
    second = AgentIdentity(persist=False)
    approvers = {**world["approvers"], second.did: second.signer.get_public_key_jwk()}
    rt = guard(world, hw, approvers=approvers, threshold=2)
    assert rt.call("grip", {"force_n": 10})["error"] == robot_refusal_words(
        "grip", "approval_not_valid"
    )

    def both(request):
        return approve_as(world["person"])(request) + approve_as(second)(request)

    rt = guard(world, hw, approvers=approvers, threshold=2, approve=both)
    assert rt.call("grip", {"force_n": 10}) == {"output": "gripped"}
    assert sorted(last(rt).metadata["approvers"]) == sorted(approvers)


# --- the hardware and the record --------------------------------------------


def test_a_tool_that_fails_tells_the_model_and_is_recorded(world):
    def move_arm(x: float, y: float, z: float, speed_mps: float, force_n: float = 0) -> str:
        raise RuntimeError("joint 3 is stuck")

    rt = guard_robot_tools(
        [move_arm],
        robot=world["robot"],
        grant=world["grant"],
        trust=world["trust"],
        near_humans=lambda: False,
    )
    answer = rt.call("move_arm", MOVE)
    assert answer == {"error": "move_arm failed: RuntimeError: joint 3 is stuck"}
    assert [e.decision for e in rt.trail.entries] == ["allowed", "failed"]


def test_a_decision_that_cannot_be_recorded_does_not_run(world, monkeypatch):
    hw = Robot()
    rt = guard(world, hw)

    def full(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(rt.trail, "append", full)
    assert rt.call("move_arm", MOVE)["error"] == robot_refusal_words("move_arm", "not_recorded")
    assert hw.calls == []


def test_the_signed_record_verifies_and_shows_every_decision(world, tmp_path):
    hw = Robot()
    path = str(tmp_path / "robot-audit.jsonl")
    rt = guard(world, hw, trail=path)
    rt.call("move_arm", MOVE)
    rt.call("move_arm", {**MOVE, "x": 3})
    rt.call("grip", {"force_n": 10})
    record = rt.signed_record()
    ok, reasons = verify_export(record, world["robot"].signer.get_public_key_jwk())
    assert ok, reasons
    assert [e["decision"] for e in record["entries"]] == ["allowed", "refused", "approved"]
    assert record["exportedBy"] == world["robot"].did
    assert len(AuditTrail(path).entries) == 3
    record["entries"][1]["decision"] = "allowed"
    assert not verify_export(record, world["robot"].signer.get_public_key_jwk())[0]


# --- the Live API ------------------------------------------------------------


def test_a_live_tool_call_gets_one_response_per_call(world):
    types = pytest.importorskip("google.genai.types")
    hw = Robot()
    rt = guard(world, hw)
    message = types.LiveServerToolCall(
        function_calls=[
            types.FunctionCall(id="c1", name="move_arm", args=MOVE),
            types.FunctionCall(id="c2", name="move_arm", args={**MOVE, "x": 7}),
            types.FunctionCall(id="c3", name="launch", args={}),
        ]
    )
    responses = rt.respond(message)
    assert [r.id for r in responses] == ["c1", "c2", "c3"]
    assert [r.name for r in responses] == ["move_arm", "move_arm", "launch"]
    assert responses[0].response == {"output": "moved"}
    assert responses[1].response == {"error": robot_refusal_words("move_arm", "outside_area")}
    assert responses[2].response == {"error": robot_refusal_words("launch", "unknown_tool")}
    assert hw.calls == [("move_arm", 0.2, 0.3, 0.1, 0.2)]
    assert [e.metadata["callId"] for e in rt.trail.entries] == ["c1", "c2", "c3"]
    types.LiveClientToolResponse(function_responses=responses)  # sends as it is


def test_a_plain_function_call_is_answered_too(world):
    types = pytest.importorskip("google.genai.types")
    hw = Robot()
    rt = guard(world, hw)
    [response] = rt.respond(types.FunctionCall(name="move_arm", args=MOVE))
    assert response.response == {"output": "moved"}


def test_the_async_helper_answers_off_the_event_loop(world):
    types = pytest.importorskip("google.genai.types")
    hw = Robot()
    rt = guard(world, hw)
    message = types.LiveServerToolCall(
        function_calls=[types.FunctionCall(id="a", name="grip", args={"force_n": "12"})]
    )
    responses = asyncio.run(rt.respond_async(message))
    assert responses[0].response == {"output": "gripped"}
    assert hw.calls == [("grip", 12.0)]


def test_concurrent_live_calls_are_each_checked_and_recorded(world):
    types = pytest.importorskip("google.genai.types")
    hw = Robot()
    rt = guard(world, hw)
    results = {}

    def one(i):
        args = {**MOVE, "x": 0.1 if i % 2 == 0 else 5.0}
        message = types.LiveServerToolCall(
            function_calls=[types.FunctionCall(id=f"c{i}", name="move_arm", args=args)]
        )
        results[i] = rt.respond(message)[0].response

    threads = [threading.Thread(target=one, args=(i,)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    allowed = [i for i, r in results.items() if "output" in r]
    assert sorted(allowed) == list(range(0, 16, 2))
    assert len(hw.calls) == 8
    assert all(call[1] == 0.1 for call in hw.calls)
    assert len(rt.trail.entries) == 16
    assert rt.trail.verify() == (True, None)


def test_a_missing_google_genai_says_how_to_install_it(world, monkeypatch):
    hw = Robot()
    rt = guard(world, hw)
    monkeypatch.setitem(sys.modules, "google.genai", None)
    with pytest.raises(ImportError, match=r'pip install "vouch-protocol\[gemini-robotics\]"'):
        rt.respond(object())
    with pytest.raises(ImportError, match="google-genai"):
        rt.declarations()


# --- setting it up -----------------------------------------------------------


def test_setup_mistakes_are_caught_before_any_call(world):
    hw = Robot()
    with pytest.raises(ValueError, match="approve="):
        guard_robot_tools(
            hw.tools(),
            robot=world["robot"],
            grant=world["grant"],
            trust=world["trust"],
            where=lambda: [0, 0, 0],
        )
    with pytest.raises(ValueError, match="where="):
        guard_robot_tools(
            hw.tools(),
            robot=world["robot"],
            grant=world["grant"],
            trust=world["trust"],
            approve=lambda r: None,
            approvers=world["approvers"],
        )
    with pytest.raises(ValueError, match="RobotToolGrant"):
        guard(world, hw, grant=world["grant"]["toolGrant"])
    with pytest.raises(ValueError, match="trust"):
        guard(world, hw, trust={})
    with pytest.raises(ValueError, match="threshold"):
        guard(world, hw, threshold=2)
    # The robot signs the call before it waits, so the wait must end while
    # that signed call still holds.
    with pytest.raises(ValueError, match="at most 300 seconds"):
        guard(world, hw, approval_timeout_seconds=301)
    guard(world, hw, approval_timeout_seconds=300)
    with pytest.raises(ValueError, match="no argument"):
        guard_robot_tools(
            [robot_tool(force="grip_force")(lambda x, y, z: None)],
            robot=world["robot"],
            grant=world["grant"],
            trust=world["trust"],
        )
    assert world["grant"]["type"] == ROBOT_GRANT_TYPE
