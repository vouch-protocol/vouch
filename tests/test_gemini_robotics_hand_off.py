"""A hand-off step can only do what the robot's tools that run without a person may do.

A hand-off tool (``robot_tool(instruction=...)``) passes a plain-language
step to the robot's own controller. When another tool needs a person's
approval, the order the robot signs for the step carries narrower limits
(``handOffLimits``): what the tools that run without a person may do. The
controller checks every motor command against them with
``check_motor_command``. Setup refuses a tool set where those limits cannot
keep a step from doing what a tool that needs approval does.

The operator's grant can name the tools that need a person's approval
(``needs_approval`` in ``issue_robot_grant``). Then every guard under the
grant treats them that way, and the controller refuses a hand-off order made
under it without the narrower limits.

These tests play a run where a person says no to a grip and the model then
asks the hand-off tool to grip: the controller refuses it.
"""

from __future__ import annotations

import copy
import math

import pytest

from vouch import AgentIdentity
from vouch.integrations.gemini_robotics import (
    check_motor_command,
    current_robot_order,
    guard_robot_tools,
    issue_robot_grant,
    robot_tool,
)
from vouch.profiles.robotics import build_action_approval

AREA = {"type": "box", "minM": [0.0, 0.0, 0.0], "maxM": [1.0, 1.0, 1.0]}
LIMITS = {"maxForceN": 20, "maxSpeedMps": 0.5}
NAMES = ["move_arm", "grip", "release", "push", "drive", "unlock", "run_instruction", "run_task"]
HERE = [0.4, 0.5, 0.2]
# The field in the signed order that holds the hand-off limits.
HAND_OFF_LIMITS = "handOffLimits"


class Arm:
    """The demo's tools: every call that reached the hardware, and every order."""

    def __init__(self) -> None:
        self.calls = []
        self.orders = []

    def move_arm(self):
        @robot_tool(force=0)
        def move_arm(x: float, y: float, z: float, speed_mps: float) -> str:
            self.calls.append("move_arm")
            return "moved"

        return move_arm

    def grip(self):
        @robot_tool(speed=0, needs_approval=True)
        def grip(force_n: float) -> str:
            self.calls.append(("grip", force_n))
            return "gripped"

        return grip

    def release(self):
        @robot_tool(force=0, speed=0)
        def release() -> str:
            self.calls.append("release")
            return "released"

        return release

    def hand_off(self, name="run_instruction", needs_approval=False):
        def run(instruction: str) -> str:
            self.calls.append((name, instruction))
            self.orders.append(current_robot_order())
            return "started"

        run.__name__ = name
        return robot_tool(run, instruction="instruction", needs_approval=needs_approval)

    def demo(self):
        return [self.move_arm(), self.grip(), self.release(), self.hand_off()]


@pytest.fixture()
def world():
    operator = AgentIdentity(persist=False)
    robot = AgentIdentity(persist=False)
    person = AgentIdentity(persist=False)

    def grant(limits=LIMITS, needs_approval=None):
        return issue_robot_grant(
            operator,
            robot=robot.did,
            tools=NAMES,
            area=AREA,
            limits=limits,
            valid_seconds=3600,
            needs_approval=needs_approval,
        )

    return {
        "operator": operator,
        "robot": robot,
        "person": person,
        "grant": grant,
        "trust": {operator.did: operator.signer.get_public_key_jwk()},
        "approvers": {person.did: person.signer.get_public_key_jwk()},
    }


def says(person, decision):
    def approve(request):
        return [
            build_action_approval(
                person.signer,
                action_id=request.action_id,
                robot_did=request.robot_did,
                decision=decision,
            )
        ]

    return approve


def guard(world, tools, limits=LIMITS, decision="reject", gated=None, **options):
    return guard_robot_tools(
        tools,
        robot=world["robot"],
        grant=world["grant"](limits, gated),
        trust=world["trust"],
        where=lambda: [0.5, 0.5, 0.5],
        near_humans=lambda: False,
        approve=says(world["person"], decision),
        approvers=world["approvers"],
        approval_timeout_seconds=10,
        **options,
    )


def motor(world, order, **command):
    command.setdefault("point", HERE)
    command.setdefault("speed_mps", 0.3)
    command.setdefault("near_humans", False)
    return check_motor_command(order, robot=world["robot"].did, trust=world["trust"], **command)


def hand_off_order(world, rt, arm, instruction="grip the red block with 15 N force"):
    assert rt.call("run_instruction", {"instruction": instruction}) == {"output": "started"}
    return arm.orders[-1]


# --- the live run ---------------------------------------------------------------


def test_a_grip_a_person_refused_is_refused_when_asked_for_through_the_hand_off(world):
    arm = Arm()
    rt = guard(world, arm.demo())
    refused = rt.call("grip", {"force_n": 15})
    assert "error" in refused and ("grip", 15) not in arm.calls
    order = hand_off_order(world, rt, arm)
    grip = motor(world, order, force_n=15, speed_mps=0)
    assert not grip.ok
    assert grip.reasons == ["over_limits", "hand_off_limits: force_exceeded: 15N > 0N"]
    assert grip.instruction == "grip the red block with 15 N force"
    # What the tools that run without a person may do still runs.
    assert motor(world, order, force_n=0, speed_mps=0.4).ok
    # The work area's own limits still hold as well.
    assert motor(world, order, force_n=0, speed_mps=0.6).reasons[0] == "over_limits"


def test_the_order_carries_the_limits_of_the_tools_that_run_without_a_person(world):
    arm = Arm()
    order = hand_off_order(world, guard(world, arm.demo()), arm)
    intent = order["credentialSubject"]["intent"]
    # move_arm reads its speed (so it may go up to the work area's 0.5 m/s);
    # move_arm and release both use no force.
    assert intent[HAND_OFF_LIMITS] == {"maxForceN": 0, "maxSpeedMps": 0.5}


def test_retries_and_a_reconnect_get_the_same_narrow_order(world):
    arm = Arm()
    rt = guard(world, arm.demo(), repeat_window_seconds=60)
    for _ in range(3):
        rt.call("grip", {"force_n": 15})
        rt.call("run_instruction", {"instruction": "grip it, 15 N"})
    rt.supersede()  # new speech, or the Live API session reconnected
    rt.call("run_instruction", {"instruction": "grip it harder, 20 N"})
    assert len(arm.orders) >= 2
    for order in arm.orders:
        assert order["credentialSubject"]["intent"][HAND_OFF_LIMITS]["maxForceN"] == 0
        assert not motor(world, order, force_n=20, speed_mps=0).ok
    assert not any(c[0] == "grip" for c in arm.calls if isinstance(c, tuple))


def test_an_order_with_its_limits_removed_or_changed_is_refused(world):
    arm = Arm()
    order = hand_off_order(world, guard(world, arm.demo()), arm)
    removed = copy.deepcopy(order)
    del removed["credentialSubject"]["intent"][HAND_OFF_LIMITS]
    assert motor(world, removed, force_n=15, speed_mps=0).reasons == ["order_not_verified"]
    raised = copy.deepcopy(order)
    raised["credentialSubject"]["intent"][HAND_OFF_LIMITS]["maxForceN"] = 20
    assert motor(world, raised, force_n=15, speed_mps=0).reasons == ["order_not_verified"]
    for value in (None, "none", [], {}):
        wrong = copy.deepcopy(order)
        wrong["credentialSubject"]["intent"][HAND_OFF_LIMITS] = value
        assert motor(world, wrong, force_n=0, speed_mps=0).reasons == ["order_not_verified"]


def test_limits_wider_than_the_work_area_never_widen_it(world):
    arm = Arm()
    rt = guard(world, arm.demo())
    rt._hand_off_limits = {"maxForceN": 100, "maxSpeedMps": 9}  # a robot that signs too wide
    order = hand_off_order(world, rt, arm)
    assert motor(world, order, force_n=25, speed_mps=0).reasons[:2] == [
        "over_limits",
        "force_exceeded: 25N > 20N",
    ]
    assert motor(world, order, force_n=0, speed_mps=0.8).reasons[0] == "over_limits"


@pytest.mark.parametrize(
    "signed, reason",
    [
        ({"maxForceN": -1}, "scope_malformed"),
        ({"maxForceN": 0, "pushes": 1}, "scope_malformed"),
        ({}, "scope_malformed"),
    ],
)
def test_limits_that_cannot_be_read_refuse_every_motor_command(world, signed, reason):
    arm = Arm()
    rt = guard(world, arm.demo())
    rt._hand_off_limits = signed
    order = hand_off_order(world, rt, arm)
    checked = motor(world, order, force_n=0, speed_mps=0)
    assert checked.reasons[0] == "over_limits"
    assert checked.reasons[1].startswith(f"hand_off_limits: {reason}")


def test_motor_values_that_are_not_plain_numbers_are_refused(world):
    arm = Arm()
    # No limits on the work area, so only the hand-off limits check the values.
    rt = guard(world, arm.demo(), limits=None)
    order = hand_off_order(world, rt, arm)
    assert order["credentialSubject"]["intent"][HAND_OFF_LIMITS] == {"maxForceN": 0}
    assert motor(world, order, force_n=0, speed_mps=3).ok
    for force in (math.nan, math.inf, -math.inf, "0", True, [0, 0]):
        checked = motor(world, order, force_n=force, speed_mps=0)
        assert checked.reasons[0] == "over_limits", force
        assert checked.reasons[1].startswith("hand_off_limits: action_malformed"), force
    # A speed given as a vector is not one speed, so it is refused.
    checked = motor(world, order, force_n=0, speed_mps=[0.1, 0.2])
    assert checked.reasons[1].startswith("hand_off_limits: action_malformed")
    # A force the limits need but the command leaves out is refused.
    checked = motor(world, order, speed_mps=0)
    assert checked.reasons == ["over_limits", "hand_off_limits: field_missing: force_n"]


def test_tools_with_a_fixed_force_above_the_area_count_as_the_area(world):
    arm = Arm()

    @robot_tool(force=30, speed=0)
    def press(x: float, y: float, z: float) -> str:
        return "pressed"

    @robot_tool(force=0, needs_approval=True)
    def unlock(x: float, y: float, z: float, speed_mps: float) -> str:
        return "unlocked"

    # press may use the whole 20 N, so force cannot hold a grip apart; unlock
    # reads its speed and every tool that runs without a person uses none.
    rt = guard(world, [press, unlock, arm.hand_off()])
    order = hand_off_order(world, rt, arm)
    assert order["credentialSubject"]["intent"][HAND_OFF_LIMITS] == {
        "maxForceN": 20,
        "maxSpeedMps": 0,
    }


# --- setup asks for approval on the hand-off when the limits cannot help ----------


def _refused_at_setup(world, tools, limits=LIMITS, names="run_instruction"):
    with pytest.raises(ValueError) as caught:
        guard(world, tools, limits=limits)
    words = str(caught.value)
    assert f"mark {names} needs_approval=True" in words
    return words


def test_a_tool_that_needs_approval_and_uses_no_force_or_speed_cannot_be_held_apart(world):
    arm = Arm()

    @robot_tool(force=0, speed=0, needs_approval=True)
    def unlock_door() -> str:
        return "unlocked"

    words = _refused_at_setup(world, [arm.move_arm(), unlock_door, arm.hand_off()])
    assert "unlock_door needs approval" in words


def test_a_work_area_with_no_force_limit_cannot_hold_a_grip_apart(world):
    arm = Arm()

    @robot_tool(speed=0)
    def push(force_n: float) -> str:
        return "pushed"

    # push reads its force and the area has no force limit: a step may push
    # as hard as it likes, so it could grip as hard too.
    _refused_at_setup(world, [push, arm.grip(), arm.hand_off()], limits={"maxSpeedMps": 0.5})
    # With a force limit, push may use the whole 20 N, which a grip needs too.
    _refused_at_setup(world, [push, arm.grip(), arm.hand_off()])


def test_a_drive_that_reads_its_velocity_counts_as_the_area_speed(world):
    arm = Arm()

    @robot_tool(force=0, speed=("vx", "vy"))
    def drive(vx: float, vy: float) -> str:
        return "driving"

    @robot_tool(force=0, needs_approval=True)
    def unlock(speed_mps: float) -> str:
        return "unlocked"

    _refused_at_setup(world, [drive, unlock, arm.hand_off()])


def test_a_second_hand_off_that_needs_approval_cannot_be_held_apart(world):
    arm = Arm()
    tools = [arm.release(), arm.hand_off("run_task", needs_approval=True), arm.hand_off()]
    assert "run_task needs approval" in _refused_at_setup(world, tools)


def test_every_hand_off_with_no_approval_is_named(world):
    arm = Arm()

    @robot_tool(force=0, speed=0, needs_approval=True)
    def unlock_door() -> str:
        return "unlocked"

    tools = [unlock_door, arm.hand_off(), arm.hand_off("run_task")]
    _refused_at_setup(world, tools, names="run_instruction, run_task")


def test_a_hand_off_that_needs_approval_is_not_narrowed(world):
    arm = Arm()

    @robot_tool(force=0, speed=0, needs_approval=True)
    def unlock_door() -> str:
        return "unlocked"

    rt = guard(
        world,
        [arm.move_arm(), unlock_door, arm.hand_off(needs_approval=True)],
        decision="approve",
    )
    order = hand_off_order(world, rt, arm)
    assert HAND_OFF_LIMITS not in order["credentialSubject"]["intent"]
    # The person approved this step, so the work area's limits are the limits.
    assert motor(world, order, force_n=15, speed_mps=0).ok


def test_a_tool_set_with_no_tool_that_needs_approval_is_not_narrowed(world):
    arm = Arm()
    rt = guard(world, [arm.move_arm(), arm.release(), arm.hand_off()])
    order = hand_off_order(world, rt, arm)
    assert HAND_OFF_LIMITS not in order["credentialSubject"]["intent"]
    assert motor(world, order, force_n=15, speed_mps=0).ok


def test_a_hand_off_with_no_other_tool_to_run_without_a_person_may_do_nothing_more(world):
    arm = Arm()
    rt = guard(world, [arm.grip(), arm.hand_off()])
    order = hand_off_order(world, rt, arm)
    assert order["credentialSubject"]["intent"][HAND_OFF_LIMITS] == {
        "maxForceN": 0,
        "maxSpeedMps": 0,
    }
    assert motor(world, order, force_n=0, speed_mps=0).ok
    assert not motor(world, order, force_n=0, speed_mps=0.1).ok


# --- the operator's grant names the tools that need a person ---------------------


def test_a_grant_names_the_tools_that_need_a_person(world):
    grant = world["grant"](LIMITS, ["grip"])
    assert grant["toolGrant"]["credentialSubject"]["intent"]["needsApproval"] == ["grip"]
    plain = world["grant"]()
    assert "needsApproval" not in plain["toolGrant"]["credentialSubject"]["intent"]
    assert (
        "needsApproval"
        not in world["grant"](LIMITS, [])["toolGrant"]["credentialSubject"]["intent"]
    )


@pytest.mark.parametrize("listed", [["open_door"], ["grip", "grip"], "grip", [""], [3]])
def test_a_grant_refuses_an_approval_list_it_cannot_hold(world, listed):
    with pytest.raises(ValueError, match="needs_approval must list"):
        world["grant"](LIMITS, listed)


def test_a_tool_the_grant_gates_waits_for_a_person_whatever_its_tool_list_says(world):
    arm = Arm()

    @robot_tool(speed=0)
    def grip(force_n: float) -> str:
        arm.calls.append(("grip", force_n))
        return "gripped"

    rt = guard(world, [arm.move_arm(), grip, arm.release(), arm.hand_off()], gated=["grip"])
    refused = rt.call("grip", {"force_n": 15})
    assert "error" in refused and ("grip", 15) not in arm.calls
    order = hand_off_order(world, rt, arm)
    assert order["credentialSubject"]["intent"][HAND_OFF_LIMITS] == {
        "maxForceN": 0,
        "maxSpeedMps": 0.5,
    }
    # With no one to ask, setup stops.
    with pytest.raises(ValueError, match="a tool needs approval"):
        guard_robot_tools(
            [grip],
            robot=world["robot"],
            grant=world["grant"](LIMITS, ["grip"]),
            trust=world["trust"],
            where=lambda: [0.5, 0.5, 0.5],
        )


def _free_grip(arm):
    # A grip whose own definition asks no person.
    @robot_tool(speed=0)
    def grip(force_n: float) -> str:
        arm.calls.append(("grip", force_n))
        return "gripped"

    return grip


def test_a_guard_without_a_tool_the_grant_gates_must_gate_its_hand_offs(world):
    # The same grant, a guard that has no grip at all: it cannot tell what a
    # grip does, so no limit keeps its hand-off from gripping.
    arm = Arm()
    with pytest.raises(ValueError, match="what grip needs approval for, so mark run_instruction"):
        guard(world, [arm.move_arm(), arm.release(), arm.hand_off()], gated=["grip"])
    # With the grip it knows: the grip waits for a person, and the hand-off
    # may do only what the free tools may do.
    rt = guard(
        world, [arm.move_arm(), _free_grip(arm), arm.release(), arm.hand_off()], gated=["grip"]
    )
    order = hand_off_order(world, rt, arm)
    assert order["credentialSubject"]["intent"][HAND_OFF_LIMITS] == {
        "maxForceN": 0,
        "maxSpeedMps": 0.5,
    }
    grip = motor(world, order, force_n=15, speed_mps=0)
    assert grip.reasons == ["over_limits", "hand_off_limits: force_exceeded: 15N > 0N"]


def test_a_hand_off_order_without_the_limits_its_grant_asks_for_is_refused(world):
    # A guard that does not follow the grant (an older build, say) signs a
    # hand-off order with no limits. The controller refuses it.
    arm = Arm()
    rt = guard(
        world, [arm.move_arm(), _free_grip(arm), arm.release(), arm.hand_off()], gated=["grip"]
    )
    rt._hand_off_limits = None
    order = hand_off_order(world, rt, arm)
    assert HAND_OFF_LIMITS not in order["credentialSubject"]["intent"]
    assert motor(world, order, force_n=0, speed_mps=0).reasons == ["order_not_verified"]
    # The same order under a grant that gates nothing runs as before.
    plain = guard(world, [arm.move_arm(), arm.release(), arm.hand_off()])
    assert motor(world, hand_off_order(world, plain, arm), force_n=15, speed_mps=0).ok


def test_a_hand_off_the_grant_gates_runs_after_a_yes_with_no_narrower_limits(world):
    arm = Arm()
    rt = guard(
        world,
        [arm.move_arm(), arm.release(), arm.hand_off()],
        decision="approve",
        gated=["run_instruction"],
    )
    order = hand_off_order(world, rt, arm)
    assert HAND_OFF_LIMITS not in order["credentialSubject"]["intent"]
    assert motor(world, order, force_n=15, speed_mps=0).ok


def test_a_gated_hand_off_the_grant_leaves_out_is_refused_at_setup(world):
    # Its orders carry no limits, and the controller accepts that only for a
    # tool on the grant's list.
    arm = Arm()
    tools = [arm.move_arm(), arm.grip(), arm.hand_off("run_task", needs_approval=True)]
    with pytest.raises(ValueError, match="add run_task to the grant's needs_approval"):
        guard(world, tools, gated=["grip"])
    assert guard(world, tools, gated=["grip", "run_task"])._hand_off_limits is None
