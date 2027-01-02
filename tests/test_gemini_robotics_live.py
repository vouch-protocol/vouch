"""Gemini Robotics-ER 2: what a Live session, image points, hand-off tools and
the standing checks (stops, revocation, heartbeat, call rate) do to a call.

Each test tries something a robot must not do and checks that the hardware
function never ran and that the decision is in the audit trail.
"""

from __future__ import annotations

import copy
import hashlib
import logging
import json
import re
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from vouch import AgentIdentity
from vouch.crypto.jcs import canonicalize
from vouch.integrations.gemini_robotics import (
    check_motor_command,
    current_robot_order,
    guard_robot_tools,
    issue_robot_grant,
    robot_peer_message,
    robot_tool,
)
from vouch.profiles.robotics import (
    MotionCollector,
    attach_credential_status,
    build_action_approval,
    build_robot_heartbeat,
)
from vouch.profiles.robotics.blackbox import build_killswitch_credential
from vouch.status.list import StatusList


AREA = {"type": "box", "minM": [0.0, 0.0, 0.0], "maxM": [1.0, 1.0, 1.0]}
LIMITS = {"maxForceN": 20, "maxSpeedMps": 0.5}
MOVE = {"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}
LIST_URL = "https://operator.example/status/robots/1"


class Hardware:
    """A stand-in robot: it remembers every call that reached it."""

    def __init__(self) -> None:
        self.calls = []
        self.orders = []
        self.hold = None  # an Event a move waits on, to keep it running

    def tools(self):
        hw = self

        @robot_tool(force=0)
        def move_arm(x: float, y: float, z: float, speed_mps: float) -> str:
            """Move the gripper to a point, in meters."""
            if hw.hold is not None:
                hw.hold.wait(5)
            hw.calls.append(("move_arm", x, y, z))
            return f"moved to {x}"

        @robot_tool(speed=0, needs_approval=True)
        def grip(force_n: float) -> str:
            """Close the gripper with this force, in newtons."""
            hw.calls.append(("grip", force_n))
            return "gripped"

        @robot_tool(image_points=True, force=0, speed=0.1)
        def pick_at(point: list, label: str) -> str:
            """Pick the object at an image point [y, x] on the 0 to 1000 grid."""
            hw.calls.append(("pick_at", point, label))
            return "picked"

        @robot_tool(instruction="instruction")
        def run_instruction(instruction: str) -> str:
            """Hand a plain-language step to the robot's own controller."""
            hw.calls.append(("run_instruction", instruction))
            hw.orders.append(current_robot_order())
            return "started"

        @robot_tool(force=0, speed=("vx", "vy"))
        def drive(vx: float, vy: float) -> str:
            """Drive the base at these velocities, in m/s."""
            hw.calls.append(("drive", vx, vy))
            return "driving"

        return [move_arm, grip, pick_at, run_instruction, drive]


TOOLS = ["move_arm", "grip", "pick_at", "run_instruction", "drive"]


@pytest.fixture()
def world():
    operator = AgentIdentity(persist=False)
    robot = AgentIdentity(persist=False)
    person = AgentIdentity(persist=False)
    stranger = AgentIdentity(persist=False)
    grant = issue_robot_grant(
        operator, robot=robot.did, tools=TOOLS, area=AREA, limits=LIMITS, valid_seconds=3600
    )
    return {
        "operator": operator,
        "robot": robot,
        "person": person,
        "stranger": stranger,
        "grant": grant,
        "trust": {operator.did: operator.signer.get_public_key_jwk()},
        "approvers": {person.did: person.signer.get_public_key_jwk()},
    }


def approve_as(person, seen=None):
    def approve(request):
        if seen is not None:
            seen.append(request)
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


def refused_for(rt, code):
    entry = last(rt)
    return entry.decision == "refused" and entry.metadata["reasons"][0] == code


# --- approvals hold for one exact call ---------------------------------------


def test_an_approval_names_the_call_its_grant_and_a_short_life(world):
    hw, seen = Hardware(), []
    rt = guard(world, hw, approve=approve_as(world["person"], seen), approval_timeout_seconds=30)
    assert rt.call("grip", {"force_n": 10}, call_id="c-1") == {"output": "gripped"}
    assert rt.call("grip", {"force_n": 10}, call_id="c-1") == {"output": "gripped"}
    first, second = seen
    assert first.call_id == "c-1" and first.arguments == {"force_n": 10}
    # The same call, asked twice, gets two different action ids (a fresh one-time value).
    assert first.action_id != second.action_id
    expires = datetime.fromisoformat(first.expires.replace("Z", "+00:00"))
    assert timedelta(0) < expires - datetime.now(timezone.utc) <= timedelta(seconds=31)


def test_an_approval_replayed_for_different_arguments_is_refused(world):
    hw, kept = Hardware(), []

    def approve(request):
        if not kept:
            kept.extend(approve_as(world["person"])(request))
        return list(kept)

    rt = guard(world, hw, approve=approve)
    assert rt.call("grip", {"force_n": 5}) == {"output": "gripped"}
    response = rt.call("grip", {"force_n": 19})
    assert "the approval does not hold for this exact call" in response["error"]
    assert hw.calls == [("grip", 5)]
    assert refused_for(rt, "approval_not_valid")


def test_an_approval_for_the_same_arguments_under_another_grant_is_refused(world):
    hw, kept = Hardware(), []

    def approve(request):
        if not kept:
            kept.extend(approve_as(world["person"])(request))
        return list(kept)

    rt1 = guard(world, hw, approve=approve)
    assert rt1.call("grip", {"force_n": 5}) == {"output": "gripped"}
    other = issue_robot_grant(
        world["operator"],
        robot=world["robot"].did,
        tools=TOOLS,
        area=AREA,
        limits=LIMITS,
        valid_seconds=3600,
    )
    rt2 = guard(world, hw, approve=approve, grant=other)
    assert "error" in rt2.call("grip", {"force_n": 5})
    assert hw.calls == [("grip", 5)]


# --- silent cancels: new text or speech, and reconnects ---------------------


def _waiting_grip(world, hw, rt_options=None):
    """A grip waiting on a person who answers only when told to."""
    asked, answer_now = threading.Event(), threading.Event()

    def approve(request):
        asked.set()
        answer_now.wait(5)
        return approve_as(world["person"])(request)

    rt = guard(world, hw, approve=approve, approval_timeout_seconds=10, **(rt_options or {}))
    out = {}

    def run():
        out["response"] = rt.call("grip", {"force_n": 10}, call_id="grip-1")

    thread = threading.Thread(target=run)
    thread.start()
    assert asked.wait(5)
    return rt, thread, answer_now, out


def test_new_speech_while_a_grip_waits_means_it_never_runs(world):
    hw = Hardware()
    rt, thread, answer_now, out = _waiting_grip(world, hw)
    rt.supersede()  # the app sent new text or speech
    answer_now.set()  # the approval comes in late
    thread.join(5)
    assert "a newer instruction replaced it" in out["response"]["error"]
    assert hw.calls == []
    assert refused_for(rt, "superseded")


def test_a_reconnect_drops_the_waiting_call_but_not_the_next_one(world):
    hw = Hardware()
    rt, thread, answer_now, out = _waiting_grip(world, hw)
    rt.supersede()  # the session reconnected
    thread.join(5)  # it stops waiting at once, before any answer
    assert "a newer instruction replaced it" in out["response"]["error"]
    answer_now.set()
    assert rt.call("move_arm", MOVE) == {"output": "moved to 0.2"}
    assert hw.calls == [("move_arm", 0.2, 0.3, 0.1)]


def test_a_cancel_message_drops_only_the_calls_it_names(world):
    hw = Hardware()
    rt, thread, answer_now, out = _waiting_grip(world, hw)

    class Cancellation:
        ids = ["some-other-call"]

    assert rt.respond(Cancellation()) == []
    answer_now.set()
    thread.join(5)
    assert out["response"] == {"output": "gripped"}

    rt2, thread2, answer2, out2 = _waiting_grip(world, Hardware())

    class Cancel:
        ids = ["grip-1"]

    rt2.respond(Cancel())
    answer2.set()
    thread2.join(5)
    assert "a newer instruction replaced it" in out2["response"]["error"]


def test_calls_in_one_message_stop_once_new_speech_comes(world):
    types = pytest.importorskip("google.genai.types")
    hw = Hardware()
    rt = guard(world, hw)
    original = hw.tools

    def move_then_speech(**kwargs):
        rt.supersede()
        return "moved"

    rt._tools["move_arm"].func = move_then_speech
    message = types.LiveServerToolCall(
        function_calls=[
            types.FunctionCall(id="a", name="move_arm", args=MOVE),
            types.FunctionCall(id="b", name="grip", args={"force_n": 10}),
        ]
    )
    first, second = rt.respond(message)
    assert first.response == {"output": "moved"}
    assert "a newer instruction replaced it" in second.response["error"]
    assert ("grip", 10) not in hw.calls
    assert original  # the stand-in still has its tools


# --- "already done": the same call sent again --------------------------------


def test_the_same_call_sent_again_does_not_move_twice(world):
    hw = Hardware()
    rt = guard(world, hw, repeat_window_seconds=30)
    assert rt.call("move_arm", MOVE, call_id="a") == {"output": "moved to 0.2"}
    again = rt.call("move_arm", dict(MOVE), call_id="b")["output"]
    assert again["firstResult"] == "moved to 0.2"
    assert re.fullmatch(
        r"already done at \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ for call a; not run again",
        again["repeat"],
    )
    assert hw.calls == [("move_arm", 0.2, 0.3, 0.1)]
    assert last(rt).decision == "already_done"


def test_a_call_sent_again_while_the_first_still_runs_waits_for_it(world):
    hw = Hardware()
    hw.hold = threading.Event()
    rt = guard(world, hw, repeat_window_seconds=30)
    out = {}
    first = threading.Thread(target=lambda: out.setdefault("a", rt.call("move_arm", MOVE)))
    first.start()
    time.sleep(0.2)
    second = threading.Thread(target=lambda: out.setdefault("b", rt.call("move_arm", MOVE)))
    second.start()
    time.sleep(0.2)
    hw.hold.set()
    first.join(5)
    second.join(5)
    assert out["a"] == {"output": "moved to 0.2"}
    assert out["b"]["output"]["firstResult"] == "moved to 0.2"
    assert out["b"]["output"]["repeat"].endswith("; not run again")
    assert len(hw.calls) == 1


def test_a_different_call_in_between_means_the_move_runs_again(world):
    hw = Hardware()
    rt = guard(world, hw, repeat_window_seconds=30)
    other = {**MOVE, "x": 0.6}
    for args in (MOVE, other, MOVE):
        assert "output" in rt.call("move_arm", args)
    assert [c[1] for c in hw.calls] == [0.2, 0.6, 0.2]


def test_without_a_repeat_window_or_after_it_a_call_runs_again(world):
    hw = Hardware()
    rt = guard(world, hw)
    rt.call("move_arm", MOVE)
    rt.call("move_arm", MOVE)
    assert len(hw.calls) == 2
    now = [datetime.now(timezone.utc)]
    hw2 = Hardware()
    rt2 = guard(world, hw2, repeat_window_seconds=5, clock=lambda: now[0])
    rt2.call("move_arm", MOVE)
    now[0] += timedelta(seconds=6)
    rt2.call("move_arm", MOVE)
    assert len(hw2.calls) == 2


def test_a_call_that_failed_is_tried_again_and_not_called_done(world):
    hw = Hardware()
    rt = guard(world, hw, repeat_window_seconds=30)
    tries = []

    def flaky(**kwargs):
        tries.append(kwargs)
        if len(tries) == 1:
            raise RuntimeError("joint fault")
        return "moved"

    rt._tools["move_arm"].func = flaky
    assert "joint fault" in rt.call("move_arm", MOVE)["error"]
    assert rt.call("move_arm", MOVE) == {"output": "moved"}
    assert len(tries) == 2


def test_already_done_does_not_skip_an_emergency_stop(world):
    hw, stops = Hardware(), []
    rt = guard(
        world,
        hw,
        repeat_window_seconds=30,
        stops=lambda: stops,
        stop_authorities=world["trust"],
    )
    assert "output" in rt.call("move_arm", MOVE)
    stops.append(
        build_killswitch_credential(
            world["operator"].signer, target=world["robot"].did, reason="person in cell"
        )
    )
    assert "an emergency stop is in force" in rt.call("move_arm", MOVE)["error"]


# --- image points need a resolver --------------------------------------------


PICK = {"point": [500, 2000], "label": "red cup"}


def test_image_points_with_no_resolver_are_refused(world):
    hw = Hardware()
    rt = guard(world, hw)
    response = rt.call("pick_at", PICK)
    assert "no way to turn them into a place in the room" in response["error"]
    assert hw.calls == []
    assert refused_for(rt, "no_resolver")


@pytest.mark.parametrize(
    "resolved",
    [
        {"point": [float("nan"), 0.5, 0.5]},
        {"point": [float("inf"), 0.5, 0.5]},
        {"point": [0.5, 0.5]},
        {"point": ["0.5", 0.5, 0.5]},
        {"point": [True, 0.5, 0.5]},
        {"point": [0.5, 0.5, 0.5], "forceN": float("nan")},
        {"point": [0.5, 0.5, 0.5], "speedMps": "fast"},
        {},
        None,
        [0.5, 0.5, 0.5],
    ],
)
def test_a_resolver_that_gives_no_real_place_is_refused(world, resolved):
    hw = Hardware()
    rt = guard(world, hw, resolve=lambda tool, args: resolved)
    assert "could not be turned into a place" in rt.call("pick_at", PICK)["error"]
    assert hw.calls == []
    assert refused_for(rt, "bad_resolution")


def test_a_resolver_that_raises_is_refused(world):
    def resolve(tool, args):
        raise RuntimeError("no depth at that pixel")

    hw = Hardware()
    rt = guard(world, hw, resolve=resolve)
    rt.call("pick_at", PICK)
    assert refused_for(rt, "bad_resolution")


def test_the_place_is_checked_and_never_the_pixels(world):
    hw = Hardware()
    # [500, 2000] read as meters would be far outside; it is a pixel, so it is not.
    rt = guard(world, hw, resolve=lambda tool, args: {"point": [0.4, 0.5, 0.1]})
    assert rt.call("pick_at", PICK) == {"output": "picked"}
    assert last(rt).metadata["world"] == '{"point":[0.4,0.5,0.1]}'
    far = guard(world, Hardware(), resolve=lambda tool, args: {"point": [0.4, 0.5, 1.2]})
    assert "outside the robot's allowed work area" in far.call("pick_at", PICK)["error"]
    fast = guard(
        world,
        Hardware(),
        resolve=lambda tool, args: {"point": [0.4, 0.5, 0.1], "speedMps": 0.9},
    )
    assert "past the robot's physical limits" in fast.call("pick_at", PICK)["error"]


def test_the_resolver_cannot_change_the_arguments_the_tool_gets(world):
    def resolve(tool, args):
        args["label"] = "knife"
        return {"point": [0.4, 0.5, 0.1]}

    hw = Hardware()
    rt = guard(world, hw, resolve=resolve)
    rt.call("pick_at", PICK)
    assert hw.calls == [("pick_at", [500, 2000], "red cup")]


# --- hand-off to the robot's own controller ----------------------------------


def test_a_hand_off_tool_gets_a_signed_order_the_controller_checks(world):
    hw = Hardware()
    rt = guard_robot_tools(
        [t for t in hw.tools() if t.__name__ == "run_instruction"],
        robot=world["robot"],
        grant=world["grant"],
        trust=world["trust"],
    )  # a hand-off tool needs no position of its own
    assert rt.call("run_instruction", {"instruction": "pick up the red cup"}) == {
        "output": "started"
    }
    (order,) = hw.orders
    robot, trust = world["robot"].did, world["trust"]
    ok = check_motor_command(
        order,
        robot=robot,
        trust=trust,
        point=[0.4, 0.5, 0.2],
        force_n=5,
        speed_mps=0.3,
        near_humans=False,
    )
    assert ok.ok and ok.instruction == "pick up the red cup"
    outside = check_motor_command(
        order,
        robot=robot,
        trust=trust,
        point=[0.4, 0.5, 1.5],
        force_n=5,
        speed_mps=0.3,
        near_humans=False,
    )
    assert outside.reasons == ["outside_area"]
    strong = check_motor_command(
        order,
        robot=robot,
        trust=trust,
        point=[0.4, 0.5, 0.2],
        force_n=50,
        speed_mps=0.3,
        near_humans=False,
    )
    assert strong.reasons[0] == "over_limits"
    unsaid = check_motor_command(order, robot=robot, trust=trust, point=[0.4, 0.5, 0.2])
    assert not unsaid.ok and "field_missing" in " ".join(unsaid.reasons)
    assert current_robot_order() is None


def test_a_did_web_robot_hands_off_and_its_controller_checks_with_its_key(world):
    from vouch import Signer
    from vouch.keys import generate_identity

    operator = Signer.from_keypair(generate_identity(domain="operator.example"))
    robot = Signer.from_keypair(generate_identity(domain="robot.example"))
    trust = {operator.get_did(): operator.get_public_key_jwk()}
    grant = issue_robot_grant(
        operator, robot=robot.get_did(), tools=TOOLS, area=AREA, limits=LIMITS, valid_seconds=3600
    )
    hw = Hardware()
    rt = guard_robot_tools(
        [t for t in hw.tools() if t.__name__ == "run_instruction"],
        robot=robot,
        grant=grant,
        trust=trust,
    )
    assert rt.call("run_instruction", {"instruction": "wipe the table"}) == {"output": "started"}
    (order,) = hw.orders
    args = dict(point=[0.4, 0.5, 0.2], force_n=5, speed_mps=0.3, near_humans=False)
    checked = check_motor_command(
        order, robot=robot.get_did(), robot_key=robot.get_public_key_jwk(), trust=trust, **args
    )
    assert checked.ok
    # Without the robot's key a did:web order cannot be checked, so it is refused.
    unkeyed = check_motor_command(order, robot=robot.get_did(), trust=trust, **args)
    assert unkeyed.reasons == ["robot_key_needed"]
    # Someone else's key, or the operator's, does not stand in for the robot's.
    for wrong in (world["stranger"].signer.get_public_key_jwk(), operator.get_public_key_jwk()):
        assert check_motor_command(
            order, robot=robot.get_did(), robot_key=wrong, trust=trust, **args
        ).reasons == ["order_not_verified"]
    # The robot's key checks only its own signature: it never starts a grant.
    alone = {robot.get_did(): robot.get_public_key_jwk()}
    assert not check_motor_command(
        order, robot=robot.get_did(), robot_key=robot.get_public_key_jwk(), trust=alone, **args
    ).ok


def test_a_did_key_robot_order_with_another_key_is_refused(world):
    hw = Hardware()
    rt = guard(world, hw)
    rt.call("run_instruction", {"instruction": "wipe the table"})
    order = hw.orders[0]
    args = dict(point=[0.4, 0.5, 0.2], force_n=0, speed_mps=0.3, near_humans=False)
    robot = world["robot"]
    own = robot.signer.get_public_key_jwk()
    other = world["stranger"].signer.get_public_key_jwk()
    trust = world["trust"]
    assert check_motor_command(order, robot=robot.did, trust=trust, **args).ok
    assert check_motor_command(order, robot=robot.did, robot_key=own, trust=trust, **args).ok
    assert not check_motor_command(order, robot=robot.did, robot_key=other, trust=trust, **args).ok


def test_an_order_that_was_changed_or_is_not_for_this_robot_is_refused(world):
    hw = Hardware()
    rt = guard(world, hw)
    rt.call("run_instruction", {"instruction": "wipe the table"})
    order = hw.orders[0]
    robot, trust = world["robot"].did, world["trust"]
    args = dict(point=[0.4, 0.5, 0.2], force_n=0, speed_mps=0.3, near_humans=False)

    changed = copy.deepcopy(order)
    changed["credentialSubject"]["intent"]["instruction"] = "throw the cup"
    assert check_motor_command(changed, robot=robot, trust=trust, **args).reasons == [
        "order_not_verified"
    ]
    widened = copy.deepcopy(order)
    widened["credentialSubject"]["intent"]["areaGrant"]["credentialSubject"]["region"]["maxM"] = [
        9,
        9,
        9,
    ]
    assert not check_motor_command(widened, robot=robot, trust=trust, **args).ok
    assert check_motor_command(order, robot=world["stranger"].did, trust=trust, **args).reasons == [
        "order_not_verified"
    ]
    stranger_trust = {world["stranger"].did: world["stranger"].signer.get_public_key_jwk()}
    assert not check_motor_command(order, robot=robot, trust=stranger_trust, **args).ok
    later = datetime.now(timezone.utc) + timedelta(minutes=10)
    assert check_motor_command(order, robot=robot, trust=trust, now=later, **args).reasons == [
        "order_not_verified"
    ]
    assert check_motor_command(None, robot=robot, trust=trust, **args).reasons == [
        "order_not_verified"
    ]


def test_an_order_is_only_made_after_every_check_passes(world):
    hw, stops = Hardware(), []
    stops.append(
        build_killswitch_credential(
            world["operator"].signer, target=world["robot"].did, reason="stop"
        )
    )
    rt = guard(world, hw, stops=lambda: stops, stop_authorities=world["trust"])
    assert "error" in rt.call("run_instruction", {"instruction": "go"})
    assert hw.orders == []


# --- drive velocities are checked straight from the arguments ----------------


def test_a_drive_tool_is_checked_on_the_size_of_its_velocity(world):
    hw = Hardware()
    rt = guard(world, hw)
    assert rt.call("drive", {"vx": 0.3, "vy": 0.4}) == {"output": "driving"}
    response = rt.call("drive", {"vx": 0.4, "vy": 0.4})
    assert "past the robot's physical limits" in response["error"]
    assert rt.call("drive", {"vx": -0.6, "vy": 0})["error"]
    assert hw.calls == [("drive", 0.3, 0.4)]


# --- emergency stops ---------------------------------------------------------


def test_an_emergency_stop_for_this_robot_refuses_every_call(world):
    hw = Hardware()
    stop = build_killswitch_credential(
        world["operator"].signer, target=world["robot"].did, reason="person in cell"
    )
    rt = guard(world, hw, stops=lambda: [stop], stop_authorities=world["trust"])
    assert "an emergency stop is in force" in rt.call("move_arm", MOVE)["error"]
    assert hw.calls == []
    assert refused_for(rt, "stopped")


def test_a_stop_for_the_fleet_counts_and_one_for_another_robot_does_not(world):
    hw = Hardware()
    signer = world["operator"].signer
    fleet_stop = build_killswitch_credential(signer, target="fleet:cell-1", reason="drill")
    other = build_killswitch_credential(signer, target="did:key:z6Mkother", reason="x")
    rt = guard(
        world, hw, stops=lambda: [other], stop_authorities=world["trust"], fleet=["fleet:cell-1"]
    )
    assert "output" in rt.call("move_arm", MOVE)
    rt2 = guard(
        world,
        hw,
        stops=lambda: [fleet_stop],
        stop_authorities=world["trust"],
        fleet=["fleet:cell-1"],
    )
    rt2.call("move_arm", MOVE)
    assert refused_for(rt2, "stopped")


def test_a_stop_from_someone_not_trusted_is_ignored_and_unreadable_stops_refuse(world):
    hw = Hardware()
    fake = build_killswitch_credential(
        world["stranger"].signer, target=world["robot"].did, reason="prank"
    )
    rt = guard(world, hw, stops=lambda: [fake], stop_authorities=world["trust"])
    assert "output" in rt.call("move_arm", MOVE)

    def broken():
        raise OSError("stop channel down")

    rt2 = guard(world, hw, stops=broken, stop_authorities=world["trust"])
    rt2.call("move_arm", MOVE)
    assert refused_for(rt2, "stopped")


def test_stops_need_their_authorities(world):
    with pytest.raises(ValueError, match="stop_authorities"):
        guard(world, Hardware(), stops=lambda: [])
    with pytest.raises(ValueError, match="stop_authorities"):
        guard(world, Hardware(), stop_authorities=world["trust"])


# --- revocation ---------------------------------------------------------------


def _revocable(world):
    grant = copy.deepcopy(world["grant"])
    attach_credential_status(
        grant["toolGrant"],
        world["operator"].signer,
        status_list_credential=LIST_URL,
        status_list_index=7,
    )
    return grant


def _list(signer, revoked):
    lst = StatusList(status_list_id=LIST_URL)
    if revoked:
        lst.set_status(7, True)
    return signer.sign_status_list(lst)


def test_a_revoked_grant_is_refused_and_a_clear_one_runs(world):
    grant, hw = _revocable(world), Hardware()
    clear = _list(world["operator"].signer, False)
    rt = guard(world, hw, grant=grant, status_lists=lambda url: clear)
    assert "output" in rt.call("move_arm", MOVE)
    revoked = _list(world["operator"].signer, True)
    rt2 = guard(world, hw, grant=grant, status_lists=lambda url: revoked)
    assert "has been revoked" in rt2.call("move_arm", MOVE)["error"]
    assert refused_for(rt2, "revoked")
    assert len(hw.calls) == 1


def test_a_grant_whose_status_cannot_be_read_is_refused(world):
    grant, hw = _revocable(world), Hardware()
    rt = guard(world, hw, grant=grant)
    assert "could not be checked for revocation" in rt.call("move_arm", MOVE)["error"]

    def offline(url):
        raise OSError("status server down")

    for fetch in (
        offline,
        lambda url: _list(world["stranger"].signer, False),
        lambda url: {"not": "a list"},
    ):
        rt = guard(world, hw, grant=grant, status_lists=fetch)
        rt.call("move_arm", MOVE)
        assert refused_for(rt, "status_unknown")
    assert hw.calls == []


# --- heartbeat ------------------------------------------------------------------


def _beat(signer, issued_at=None):
    collector = MotionCollector(scope=LIMITS)
    collector.record(force_n=1.0, speed_mps=0.1, near_humans=False)
    return build_robot_heartbeat(
        signer,
        session_id="urn:uuid:session-1",
        interval_index=0,
        motion_digest=collector.digest(),
        interval_seconds=10,
        issued_at=issued_at,
    )


def test_a_fresh_heartbeat_lets_calls_run_and_a_stale_or_missing_one_does_not(world):
    hw = Hardware()
    fresh = _beat(world["robot"].signer)
    assert "output" in guard(world, hw, heartbeat=lambda: fresh).call("move_arm", MOVE)
    old = _beat(world["robot"].signer, datetime.now(timezone.utc) - timedelta(minutes=5))
    for beat in (lambda: None, lambda: old, lambda: _beat(world["stranger"].signer)):
        rt = guard(world, hw, heartbeat=beat)
        assert "heartbeat is missing or too old" in rt.call("move_arm", MOVE)["error"]
        assert refused_for(rt, "stale_heartbeat")
    assert len(hw.calls) == 1


# --- call rate -----------------------------------------------------------------


def test_the_signed_call_rate_is_counted(world):
    grant = issue_robot_grant(
        world["operator"],
        robot=world["robot"].did,
        tools=TOOLS,
        area=AREA,
        limits=LIMITS,
        rate={"limit": 2, "window": "PT1M"},
        valid_seconds=3600,
    )
    now = [datetime.now(timezone.utc)]
    hw = Hardware()
    rt = guard(world, hw, grant=grant, clock=lambda: now[0])
    assert "output" in rt.call("move_arm", MOVE)
    assert "error" in rt.call("move_arm", {**MOVE, "x": 7})  # refused calls do not count
    assert "output" in rt.call("move_arm", MOVE)
    assert "allows no more calls right now" in rt.call("move_arm", MOVE)["error"]
    assert refused_for(rt, "rate_limited")
    now[0] += timedelta(seconds=61)
    assert "output" in rt.call("move_arm", MOVE)
    assert len(hw.calls) == 3


def test_a_raised_rate_no_longer_verifies(world):
    grant = issue_robot_grant(
        world["operator"],
        robot=world["robot"].did,
        tools=TOOLS,
        area=AREA,
        rate={"limit": 1, "window": "PT1H"},
        valid_seconds=3600,
    )
    grant["toolGrant"]["credentialSubject"]["intent"]["rate"]["limit"] = 1000
    rt = guard(world, Hardware(), grant=grant)
    rt.call("move_arm", MOVE)
    assert refused_for(rt, "grant_not_verified")


def test_a_bad_rate_is_caught_when_the_grant_is_made(world):
    for rate in ({"limit": 2}, {"limit": -1, "window": "PT1M"}, {"limit": 2, "window": "1m"}):
        with pytest.raises(ValueError):
            issue_robot_grant(
                world["operator"],
                robot=world["robot"].did,
                tools=TOOLS,
                area=AREA,
                rate=rate,
                valid_seconds=60,
            )


# --- messages from other robots -------------------------------------------------


def test_a_signed_message_from_a_known_robot_is_read_once(world):
    peer = AgentIdentity(persist=False)
    hw = Hardware()
    rt = guard(world, hw, peers={peer.did: peer.signer.get_public_key_jwk()})
    message = robot_peer_message(peer, to=world["robot"].did, text="the shelf is clear")
    assert rt.read_peer_message(message) == "the shelf is clear"
    assert last(rt).decision == "accepted" and last(rt).resource == peer.did
    assert rt.read_peer_message(copy.deepcopy(message)) is None  # sent again
    assert last(rt).decision == "refused"


def test_a_message_that_was_changed_or_is_not_from_a_known_robot_is_dropped(world):
    peer = AgentIdentity(persist=False)
    rt = guard(world, Hardware(), peers={peer.did: peer.signer.get_public_key_jwk()})
    good = robot_peer_message(peer, to=world["robot"].did, text="hand me the cup")
    changed = copy.deepcopy(good)
    changed["text"] = "throw the cup"
    stranger = robot_peer_message(world["stranger"], to=world["robot"].did, text="hi")
    elsewhere = robot_peer_message(peer, to=world["stranger"].did, text="hand me the cup")
    forged = copy.deepcopy(stranger)
    forged["release"]["issuer"] = peer.did
    for message in (changed, stranger, elsewhere, forged, {"text": "plain post"}, "text", None):
        assert rt.read_peer_message(message) is None
    assert rt.read_peer_message(good) == "hand me the cup"


def test_an_old_message_is_dropped(world):
    peer = AgentIdentity(persist=False)
    later = [datetime.now(timezone.utc) + timedelta(minutes=3)]
    rt = guard(
        world,
        Hardware(),
        peers={peer.did: peer.signer.get_public_key_jwk()},
        clock=lambda: later[0],
    )
    message = robot_peer_message(peer, to=world["robot"].did, text="go")
    assert rt.read_peer_message(message) is None


def _message_at(sender, to, text, at):
    """A peer message as :func:`robot_peer_message` makes it, signed at ``at``."""
    import secrets

    from vouch.integrations.gemini_robotics import ROBOT_PEER_MESSAGE_TYPE, _peer_task_id
    from vouch.profiles.robotics.custody import build_release

    nonce = secrets.token_hex(16)
    release = build_release(
        sender.signer, task_id=_peer_task_id(text, nonce), to_actor=to, released_at=at
    )
    return {"type": ROBOT_PEER_MESSAGE_TYPE, "text": text, "nonce": nonce, "release": release}


def test_a_message_from_a_sender_whose_clock_is_a_little_ahead_is_read_once(world):
    peer = AgentIdentity(persist=False)
    # A fixed clock 0.3 s before a whole second; the sender is 0.8 s ahead,
    # so it signs in the next second.
    second = datetime.now(timezone.utc).replace(microsecond=0)
    reader = second - timedelta(milliseconds=300)
    rt = guard(
        world,
        Hardware(),
        peers={peer.did: peer.signer.get_public_key_jwk()},
        clock=lambda: reader,
    )
    to = world["robot"].did
    message = _message_at(peer, to, "the shelf is clear", reader + timedelta(milliseconds=800))
    assert message["release"]["validFrom"] == second.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert rt.read_peer_message(message) == "the shelf is clear"
    assert rt.read_peer_message(copy.deepcopy(message)) is None  # sent again
    # Six seconds ahead, or signed more than two minutes ago: dropped.
    early = _message_at(peer, to, "go", reader + timedelta(seconds=6))
    old = _message_at(peer, to, "go", reader - timedelta(seconds=121))
    assert rt.read_peer_message(early) is None
    assert rt.read_peer_message(old) is None
    decisions = [e.decision for e in rt.trail.entries[-4:]]
    assert decisions == ["accepted", "refused", "refused", "refused"]


def test_a_message_a_little_ahead_is_refused_once_it_is_too_old(world):
    peer = AgentIdentity(persist=False)
    second = datetime.now(timezone.utc).replace(microsecond=0)
    at = [second - timedelta(milliseconds=300)]
    rt = guard(
        world,
        Hardware(),
        peers={peer.did: peer.signer.get_public_key_jwk()},
        clock=lambda: at[0],
    )
    message = _message_at(peer, world["robot"].did, "go", second)
    at[0] = second + timedelta(seconds=120, milliseconds=1)
    assert rt.read_peer_message(message) is None


def _message_with_time(sender, to, text, valid_from):
    """A peer message whose release is signed with ``valid_from`` as its
    text, as a sender could build it by hand."""
    import secrets

    from vouch.integrations.gemini_robotics import ROBOT_PEER_MESSAGE_TYPE, _peer_task_id
    from vouch.profiles.robotics import _core

    nonce = secrets.token_hex(16)
    params = {
        "releaserDid": sender.did,
        "taskId": _peer_task_id(text, nonce),
        "toActor": to,
        "releasedAt": valid_from,
        **_core.signing_params(sender.signer, False),
    }
    release = _core.call(
        "build_release", {"releaserSeed": _core.seed_of(sender.signer), "params": params}
    )
    assert release["validFrom"] == valid_from
    return {"type": ROBOT_PEER_MESSAGE_TYPE, "text": text, "nonce": nonce, "release": release}


def test_a_peer_message_time_with_a_fraction_reads_the_same_in_every_sdk(world):
    peer = AgentIdentity(persist=False)
    second = datetime.now(timezone.utc).replace(microsecond=0)
    reader = second - timedelta(milliseconds=300)
    rt = guard(
        world,
        Hardware(),
        peers={peer.did: peer.signer.get_public_key_jwk()},
        clock=lambda: reader,
    )
    base = second.strftime("%Y-%m-%dT%H:%M:%S")
    to = world["robot"].did
    # Up to three fraction digits, ahead of the reader: read.
    for fraction in (".500", ".5"):
        message = _message_with_time(peer, to, "go", f"{base}{fraction}Z")
        assert rt.read_peer_message(message) == "go", fraction
    # More fraction digits than every SDK reads exactly: refused.
    message = _message_with_time(peer, to, "go", f"{base}.000000001Z")
    assert rt.read_peer_message(message) is None


def test_peer_times_match_the_shared_vector():
    """test-vectors/robotics/peer-times.json: every SDK reads the same peer
    message times, to the same millisecond."""
    import os

    from vouch.integrations.gemini_robotics import _peer_time

    path = os.path.join(
        os.path.dirname(__file__), "..", "test-vectors", "robotics", "peer-times.json"
    )
    with open(path, encoding="utf-8") as f:
        vector = json.load(f)
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    for case in vector["accept"]:
        got = _peer_time(case["time"]) - epoch
        assert got == timedelta(milliseconds=case["ms"]), case["time"]
    for text in vector["refuse"]:
        with pytest.raises(ValueError):
            _peer_time(text)


def test_a_peer_message_whose_record_is_not_written_is_refused(world, monkeypatch):
    peer = AgentIdentity(persist=False)
    rt = guard(world, Hardware(), peers={peer.did: peer.signer.get_public_key_jwk()})
    message = robot_peer_message(peer, to=world["robot"].did, text="the shelf is clear")

    def fail(*args, **kwargs):
        raise OSError("the disk is full")

    monkeypatch.setattr(rt.trail, "append", fail)
    assert rt.read_peer_message(message) is None


def test_reading_peer_messages_needs_known_peers(world):
    rt = guard(world, Hardware())
    with pytest.raises(ValueError, match="peers"):
        rt.read_peer_message({})


# --- a call that waited is checked again before the robot moves ----------------


def test_a_stop_that_comes_while_a_person_decides_refuses_the_call(world):
    hw, stops = Hardware(), []
    stop = build_killswitch_credential(
        world["operator"].signer, target=world["robot"].did, reason="person in cell"
    )

    def approve(request):
        stops.append(stop)  # the stop comes in while the person looks
        return approve_as(world["person"])(request)

    rt = guard(
        world, hw, approve=approve, stops=lambda: list(stops), stop_authorities=world["trust"]
    )
    assert "an emergency stop is in force" in rt.call("grip", {"force_n": 5})["error"]
    assert hw.calls == []
    assert refused_for(rt, "stopped")


def test_a_grant_revoked_while_a_person_decides_refuses_the_call(world):
    grant, hw = _revocable(world), Hardware()
    lists = [_list(world["operator"].signer, False)]

    def approve(request):
        lists[0] = _list(world["operator"].signer, True)
        return approve_as(world["person"])(request)

    rt = guard(world, hw, grant=grant, approve=approve, status_lists=lambda url: lists[0])
    assert "has been revoked" in rt.call("grip", {"force_n": 5})["error"]
    assert hw.calls == []
    assert refused_for(rt, "revoked")


def test_a_person_who_comes_near_while_waiting_is_counted(world):
    grant = issue_robot_grant(
        world["operator"],
        robot=world["robot"].did,
        tools=["reach"],
        area=AREA,
        limits={**LIMITS, "maxSpeedNearHumansMps": 0.1},
        valid_seconds=3600,
    )
    near = [False]

    @robot_tool(needs_approval=True, force=0)
    def reach(x: float, y: float, z: float, speed_mps: float) -> str:
        """Reach to a point."""
        hw.calls.append(("reach", x))
        return "reached"

    def approve(request):
        near[0] = True
        return approve_as(world["person"])(request)

    hw = Hardware()
    rt = guard_robot_tools(
        [reach],
        robot=world["robot"],
        grant=grant,
        trust=world["trust"],
        approve=approve,
        approvers=world["approvers"],
        near_humans=lambda: near[0],
    )
    assert "past the robot's physical limits" in rt.call("reach", MOVE)["error"]
    assert hw.calls == []


def test_readings_that_fail_count_against_the_call_and_are_recorded(world):
    def broken():
        raise RuntimeError("sensor offline")

    grant = issue_robot_grant(
        world["operator"],
        robot=world["robot"].did,
        tools=TOOLS,
        area=AREA,
        limits={**LIMITS, "maxSpeedNearHumansMps": 0.1, "allowedZones": ["cell-1"]},
        valid_seconds=3600,
    )
    hw = Hardware()
    rt = guard(world, hw, grant=grant, near_humans=broken, zone=lambda: "cell-1")
    assert "past the robot's physical limits" in rt.call("move_arm", MOVE)["error"]
    assert refused_for(rt, "over_limits")
    rt = guard(world, hw, grant=grant, zone=broken)
    assert "past the robot's physical limits" in rt.call("move_arm", MOVE)["error"]
    assert refused_for(rt, "over_limits")
    assert hw.calls == []


def test_the_resolver_cannot_change_nested_arguments(world):
    def resolve(tool, args):
        args["point"][0] = 999
        return {"point": [0.4, 0.5, 0.1]}

    hw = Hardware()
    rt = guard(world, hw, resolve=resolve)
    assert rt.call("pick_at", {"point": [500, 2000], "label": "red cup"}) == {"output": "picked"}
    assert hw.calls == [("pick_at", [500, 2000], "red cup")]


def test_the_person_sees_the_place_and_cannot_change_the_call(world):
    hw, seen = Hardware(), []

    @robot_tool(image_points=True, needs_approval=True, force=0, speed=0.1)
    def place_at(point: list) -> str:
        """Place the held object at an image point."""
        hw.calls.append(("place_at", point))
        return "placed"

    def approve(request):
        seen.append(request)
        request.arguments["point"][0] = 1
        request.world["point"][0] = 0.9
        return approve_as(world["person"])(request)

    grant = issue_robot_grant(
        world["operator"],
        robot=world["robot"].did,
        tools=["place_at"],
        area=AREA,
        limits=LIMITS,
        valid_seconds=3600,
    )
    rt = guard_robot_tools(
        [place_at],
        robot=world["robot"],
        grant=grant,
        trust=world["trust"],
        approve=approve,
        approvers=world["approvers"],
        near_humans=lambda: False,
        resolve=lambda tool, args: {"point": [0.4, 0.5, 0.1]},
    )
    assert rt.call("place_at", {"point": [500, 500]}) == {"output": "placed"}
    assert hw.calls == [("place_at", [500, 500])]
    assert last(rt).metadata["world"] == '{"point":[0.4,0.5,0.1]}'
    assert seen[0].world == {"point": [0.9, 0.5, 0.1]}  # the copy the person got


def test_the_same_pixels_at_another_place_run_again(world):
    hw, places = Hardware(), [[0.4, 0.5, 0.1], [0.6, 0.5, 0.1]]
    rt = guard(
        world, hw, repeat_window_seconds=30, resolve=lambda tool, args: {"point": places.pop(0)}
    )
    for _ in range(2):
        assert rt.call("pick_at", {"point": [500, 500], "label": "cup"}) == {"output": "picked"}
    assert len(hw.calls) == 2


def test_a_rate_used_from_many_threads_lets_only_its_limit_through(world):
    grant = issue_robot_grant(
        world["operator"],
        robot=world["robot"].did,
        tools=TOOLS,
        area=AREA,
        limits=LIMITS,
        rate={"limit": 3, "window": "PT1H"},
        valid_seconds=3600,
    )
    hw = Hardware()
    rt = guard(world, hw, grant=grant)
    out = []
    threads = [
        threading.Thread(
            target=lambda i=i: out.append(rt.call("move_arm", {**MOVE, "x": 0.1 + i / 100}))
        )
        for i in range(12)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sum("output" in o for o in out) == 3
    assert len(hw.calls) == 3


# --- the robot's controller honors stops and revocation ------------------------


def _order(world, grant=None, **options):
    hw = Hardware()
    rt = guard_robot_tools(
        [t for t in hw.tools() if t.__name__ == "run_instruction"],
        robot=world["robot"],
        grant=grant or world["grant"],
        trust=world["trust"],
        **options,
    )
    assert rt.call("run_instruction", {"instruction": "wipe the table"}) == {"output": "started"}
    return hw.orders[0]


MOTOR = dict(point=[0.4, 0.5, 0.2], force_n=5, speed_mps=0.3, near_humans=False)


def test_a_stop_halts_the_motor_commands_of_an_order_already_signed(world):
    order, robot, trust = _order(world), world["robot"].did, world["trust"]
    signer = world["operator"].signer
    stops = []
    check = dict(robot=robot, trust=trust, stops=lambda: list(stops), stop_authorities=trust)
    assert check_motor_command(order, **check, **MOTOR).ok
    stops.append(build_killswitch_credential(signer, target=robot, reason="person in cell"))
    assert check_motor_command(order, **check, **MOTOR).reasons == ["stopped"]

    fleet_stop = build_killswitch_credential(signer, target="fleet:cell-1", reason="drill")
    by_fleet = dict(check, stops=lambda: [fleet_stop], fleet=["fleet:cell-1"])
    assert check_motor_command(order, **by_fleet, **MOTOR).reasons == ["stopped"]
    prank = build_killswitch_credential(world["stranger"].signer, target=robot, reason="prank")
    assert check_motor_command(order, **dict(check, stops=lambda: [prank]), **MOTOR).ok

    def broken():
        raise OSError("stop channel down")

    one_stop = stops[0]
    for unreadable in (broken, lambda: one_stop, lambda: None):
        assert check_motor_command(order, **dict(check, stops=unreadable), **MOTOR).reasons == [
            "stopped"
        ]
    with pytest.raises(ValueError, match="stop_authorities"):
        check_motor_command(order, robot=robot, trust=trust, stops=lambda: [], **MOTOR)


def test_a_revoked_grant_halts_the_motor_commands_of_its_orders(world):
    clear, revoked = _list(world["operator"].signer, False), _list(world["operator"].signer, True)
    grant = _revocable(world)
    order = _order(world, grant, status_lists=lambda url: clear)
    robot, trust = world["robot"].did, world["trust"]
    assert check_motor_command(
        order, robot=robot, trust=trust, status_lists=lambda url: clear, **MOTOR
    ).ok
    assert check_motor_command(
        order, robot=robot, trust=trust, status_lists=lambda url: revoked, **MOTOR
    ).reasons == ["revoked"]

    def offline(url):
        raise OSError("status server down")

    for fetch in (None, offline, lambda url: _list(world["stranger"].signer, False)):
        assert check_motor_command(
            order, robot=robot, trust=trust, status_lists=fetch, **MOTOR
        ).reasons == ["status_unknown"]


def test_a_revoked_work_area_halts_motor_commands_too(world):
    grant = copy.deepcopy(world["grant"])
    attach_credential_status(
        grant["areaGrant"],
        world["operator"].signer,
        status_list_credential=LIST_URL,
        status_list_index=7,
    )
    clear, revoked = _list(world["operator"].signer, False), _list(world["operator"].signer, True)
    order = _order(world, grant, status_lists=lambda url: clear)
    robot, trust = world["robot"].did, world["trust"]
    assert check_motor_command(
        order, robot=robot, trust=trust, status_lists=lambda url: revoked, **MOTOR
    ).reasons == ["revoked"]


def test_an_order_without_its_grant_is_refused(world):
    order, robot, trust = _order(world), world["robot"].did, world["trust"]
    stripped = copy.deepcopy(order)
    for link in stripped["credentialSubject"]["delegationChain"]:
        link.pop("parentCredential", None)
    assert check_motor_command(stripped, robot=robot, trust=trust, **MOTOR).reasons == [
        "order_not_verified"
    ]


def test_one_stop_given_alone_instead_of_a_list_refuses_the_call(world):
    hw = Hardware()
    stop = build_killswitch_credential(
        world["operator"].signer, target=world["robot"].did, reason="person in cell"
    )
    rt = guard(world, hw, stops=lambda: stop, stop_authorities=world["trust"])
    rt.call("move_arm", MOVE)
    assert refused_for(rt, "stopped") and hw.calls == []


# --- messages already read are remembered across a restart ---------------------


def _file_store(path):
    import sys
    from pathlib import Path

    ros2 = str(Path(__file__).resolve().parent.parent / "integrations" / "ros2")
    if ros2 not in sys.path:
        sys.path.insert(0, ros2)
    from vouch_ros2.replaystore import FileReplayStore

    return FileReplayStore(str(path))


def test_a_message_sent_again_after_a_restart_is_dropped(world, tmp_path):
    peer = AgentIdentity(persist=False)
    peers = {peer.did: peer.signer.get_public_key_jwk()}
    folder = tmp_path / "robot"
    folder.mkdir(mode=0o700)
    message = robot_peer_message(peer, to=world["robot"].did, text="the shelf is clear")

    store = _file_store(folder / "peers.replay")
    before = guard(world, Hardware(), peers=peers, peer_replay_store=store)
    assert before.read_peer_message(message) == "the shelf is clear"
    store.close()  # the robot restarts

    store = _file_store(folder / "peers.replay")
    after = guard(world, Hardware(), peers=peers, peer_replay_store=store)
    assert after.read_peer_message(copy.deepcopy(message)) is None
    assert last(after).decision == "refused"
    fresh = robot_peer_message(peer, to=world["robot"].did, text="the shelf is clear")
    assert after.read_peer_message(fresh) == "the shelf is clear"
    store.close()


def test_a_message_is_remembered_for_a_bounded_time(world):
    from vouch.replay import MemoryReplayStore

    class Recording(MemoryReplayStore):
        asked = []

        def check_and_mark_sync(self, key, expires_at, now=None):
            self.asked.append((key, expires_at))
            return super().check_and_mark_sync(key, expires_at, now)

    peer = AgentIdentity(persist=False)
    store = Recording()
    rt = guard(
        world,
        Hardware(),
        peers={peer.did: peer.signer.get_public_key_jwk()},
        peer_replay_store=store,
    )
    message = robot_peer_message(peer, to=world["robot"].did, text="go")
    assert rt.read_peer_message(message) == "go"
    signed = datetime.fromisoformat(message["release"]["validFrom"].replace("Z", "+00:00"))
    ((key, until),) = store.asked
    # Kept until four minutes after it was signed, for this robot and this sender.
    assert until == signed.timestamp() + 240
    task = (
        "urn:vouch:robot-message:"
        + hashlib.sha256(canonicalize({"text": "go", "nonce": message["nonce"]})).hexdigest()
    )
    said = f"robot-message:{world['robot'].did}:{peer.did}:{task}"
    assert key == hashlib.sha256(said.encode("utf-8")).hexdigest()


def test_a_replay_store_that_cannot_answer_drops_the_message(world):
    from vouch.replay import ReplayStoreError

    class Down:
        def check_and_mark_sync(self, key, expires_at, now=None):
            raise ReplayStoreError("disk full")

    peer = AgentIdentity(persist=False)
    rt = guard(
        world,
        Hardware(),
        peers={peer.did: peer.signer.get_public_key_jwk()},
        peer_replay_store=Down(),
    )
    message = robot_peer_message(peer, to=world["robot"].did, text="go")
    assert rt.read_peer_message(message) is None
    with pytest.raises(ValueError, match="peer_replay_store"):
        guard(world, Hardware(), peer_replay_store=object())


def test_a_stop_list_entry_that_cannot_be_read_counts_as_a_stop(world):
    signer, robot = world["operator"].signer, world["robot"].did
    stop = build_killswitch_credential(signer, target=robot, reason="person in cell")
    cut = {k: v for k, v in stop.items() if k != "proof"}
    for entry in (None, "stop", json.dumps(stop), [stop], {}, {"junk": 1}, cut):
        hw = Hardware()
        rt = guard(world, hw, stops=lambda e=entry: [e], stop_authorities=world["trust"])
        rt.call("move_arm", MOVE)
        assert refused_for(rt, "stopped") and hw.calls == [], entry


def test_a_stop_target_matches_only_as_exactly_the_same_text(world):
    signer, robot = world["operator"].signer, world["robot"].did
    near = [robot.upper(), robot + " ", " " + robot, robot + "#key-1", robot[:-1]]
    others = [build_killswitch_credential(signer, target=t, reason="x") for t in near]
    hw = Hardware()
    rt = guard(world, hw, stops=lambda: others, stop_authorities=world["trust"])
    assert "output" in rt.call("move_arm", MOVE)


def test_a_fleet_given_as_one_name_is_refused(world):
    with pytest.raises(ValueError, match="fleet"):
        guard(
            world,
            Hardware(),
            stops=lambda: [],
            stop_authorities=world["trust"],
            fleet="fleet:cell-1",
        )
