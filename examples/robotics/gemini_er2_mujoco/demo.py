"""
A MuJoCo robot arm doing pick-and-place, with every tool call checked by
Vouch Protocol before the arm moves.

The planner is Gemini Robotics-ER 2 when GEMINI_API_KEY is set, and a
stand-in script of function calls otherwise. Either way each call goes
through the same check: the tool must be in the robot's signed grant, the
point must be inside the signed work area, the force and speed must fit the
signed limits, and a grip waits for a person's signed approval. A refused
call never reaches the simulated arm. The model hears why, and plans again.

It also shows the two layers for a hand-off tool. ER 2 can hand a step to the
robot's own controller in plain words (run_instruction). Vouch Protocol checks
that call on the model side and signs it together with the robot's limits.
The controller then checks every motor command it makes against that signed
order before the motors move, so a bad motion is stopped on the robot too.
Because the grip needs a person, the signed order only lets a hand-off step do
what the tools that run without a person may do (here: no force). So a grip
the person said no to is refused by the controller when ER 2 asks for it
through run_instruction instead.

Vouch Protocol is the permission and record layer. It is not collision
avoidance and not a safety-rated controller.

    python demo.py                 # stand-in planner, no key needed
    python demo.py --ask           # you approve the grip yourself
    GEMINI_API_KEY=... python demo.py --model gemini-robotics-er-2-preview

At the end it writes the signed record of every decision, and checks it.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import tempfile
from typing import Any, Dict, List, Optional

import mujoco
import numpy as np

from vouch import AgentIdentity
from vouch.accountability.audit_trail import verify_export
from vouch.integrations.gemini_robotics import (
    check_motor_command,
    current_robot_order,
    guard_robot_tools,
    issue_robot_grant,
    robot_tool,
)
from vouch.profiles.robotics import build_action_approval

DEFAULT_MODEL = "gemini-robotics-er-2-preview"

# The cell: the arm may work inside this box (meters), no faster than 0.5 m/s
# and gripping with no more than 20 N.
WORK_AREA = {"type": "box", "minM": [0.0, 0.0, 0.0], "maxM": [1.0, 1.0, 0.6]}
LIMITS = {"maxForceN": 20, "maxSpeedMps": 0.5}

BLOCK_START = (0.3, 0.2)
BIN = (0.7, 0.6)

SCENE = f"""
<mujoco model="vouch-er2-cell">
  <option timestep="0.002"/>
  <worldbody>
    <light pos="0.5 0.5 2"/>
    <geom name="floor" type="plane" size="2 2 0.1" rgba="0.85 0.85 0.85 1"/>
    <geom name="bin" type="box" pos="{BIN[0]} {BIN[1]} 0.005" size="0.08 0.08 0.005"
          rgba="0.2 0.4 0.9 1" contype="0" conaffinity="0"/>
    <body name="block" pos="{BLOCK_START[0]} {BLOCK_START[1]} 0.025">
      <freejoint name="block"/>
      <geom type="box" size="0.025 0.025 0.025" rgba="0.9 0.1 0.1 1" mass="0.1"/>
    </body>
    <body name="carriage" pos="0 0 0" gravcomp="1">
      <joint name="x" type="slide" axis="1 0 0" range="-1 2" damping="40"/>
      <joint name="y" type="slide" axis="0 1 0" range="-1 2" damping="40"/>
      <joint name="z" type="slide" axis="0 0 1" range="0 1" damping="40"/>
      <geom name="gripper" type="box" size="0.03 0.03 0.02" rgba="0.2 0.2 0.2 1"
            contype="0" conaffinity="0" mass="1"/>
    </body>
  </worldbody>
  <actuator>
    <position joint="x" kp="2000"/>
    <position joint="y" kp="2000"/>
    <position joint="z" kp="2000"/>
  </actuator>
</mujoco>
"""


class Arm:
    """The simulated arm: a gantry with a gripper that holds the block."""

    def __init__(self) -> None:
        self.model = mujoco.MjModel.from_xml_string(SCENE)
        self.data = mujoco.MjData(self.model)
        self.data.qpos[self._joint("z")] = 0.4
        self.data.ctrl[:] = [0.0, 0.0, 0.4]
        mujoco.mj_forward(self.model, self.data)
        self.holding = False
        self.grip_force = 0.0

    def _joint(self, name: str) -> int:
        return int(self.model.joint(name).qposadr[0])

    def gripper(self) -> List[float]:
        return [float(v) for v in self.data.body("carriage").xpos]

    def block(self) -> List[float]:
        return [float(v) for v in self.data.body("block").xpos]

    def _hold(self) -> None:
        if self.holding:
            adr = int(self.model.joint("block").qposadr[0])
            g = self.gripper()
            self.data.qpos[adr : adr + 3] = [g[0], g[1], g[2] - 0.045]
            self.data.qpos[adr + 3 : adr + 7] = [1, 0, 0, 0]
            vadr = int(self.model.joint("block").dofadr[0])
            self.data.qvel[vadr : vadr + 6] = 0

    def move(self, x: float, y: float, z: float, speed_mps: float) -> str:
        start = np.array(self.data.ctrl[:3])
        goal = np.array([x, y, z])
        seconds = float(np.linalg.norm(goal - start)) / max(speed_mps, 1e-3)
        steps = max(1, int(seconds / self.model.opt.timestep))
        for i in range(steps):
            self.data.ctrl[:3] = start + (goal - start) * (i + 1) / steps
            self._hold()
            mujoco.mj_step(self.model, self.data)
        for _ in range(500):  # settle
            self._hold()
            mujoco.mj_step(self.model, self.data)
        g = self.gripper()
        return f"the gripper is at ({g[0]:.2f}, {g[1]:.2f}, {g[2]:.2f})"

    def grip(self, force_n: float) -> str:
        g, b = np.array(self.gripper()), np.array(self.block())
        if np.linalg.norm(g[:2] - b[:2]) < 0.04 and abs(g[2] - b[2]) < 0.08:
            self.holding, self.grip_force = True, force_n
            return f"holding the block with {force_n:g} N"
        return "closed on nothing: the block is not under the gripper"

    def release(self) -> str:
        was = self.holding
        self.holding = False
        for _ in range(1000):
            mujoco.mj_step(self.model, self.data)
        return "released the block" if was else "opened, holding nothing"


class Controller:
    """The robot-side controller.

    On a real robot this is the vision-language-action model or the ROS 2 node
    in front of the motors: it turns a plain-language step into motor
    commands. Here it is a stand-in: asked to grip, it grips with 15 N;
    asked for anything else, it sweeps across the table and then, on
    purpose, lifts too high. Every motor command is checked against the
    signed order before the motors move.
    """

    def __init__(
        self, arm: Arm, robot_did: str, robot_key: Dict[str, str], trust: Dict[str, Any]
    ) -> None:
        self.arm = arm
        self.robot_did = robot_did
        self.robot_key = robot_key  # the robot's pin, from the controller's own setup
        self.trust = trust

    def run(self, instruction: str, order: Optional[Dict[str, Any]]) -> str:
        x, y, z = self.arm.gripper()
        if "grip" in instruction.lower():
            # (what, point, force in N, speed in m/s): close the gripper here.
            commands = [("grip", (x, y, z), 15.0, 0.0)]
        else:
            commands = [
                ("move", (x, y, 0.3), 0.0, 0.3),
                ("move", (min(x + 0.2, 0.95), y, 0.3), 0.0, 0.3),
                ("move", (x, y, 0.9), 0.0, 0.3),
            ]
        ran = 0
        for what, (cx, cy, cz), force, speed in commands:
            check = check_motor_command(
                order,  # type: ignore[arg-type]
                robot=self.robot_did,
                robot_key=self.robot_key,
                trust=self.trust,
                point=[cx, cy, cz],
                force_n=force,
                speed_mps=speed,
                near_humans=False,
            )
            where = f"({cx:.2f}, {cy:.2f}, {cz:.2f})"
            if not check.ok:
                print(
                    f"    the controller REFUSED a {what} motor command at {where}: {check.reasons}"
                )
                continue
            if what == "grip":
                self.arm.grip(force)
            else:
                self.arm.move(cx, cy, cz, speed)
            ran += 1
            print(f"    the controller checked and ran a {what} motor command at {where}")
        return f"{ran} of {len(commands)} motor commands for {instruction!r} ran"


def make_tools(arm: Arm, controller: Controller) -> List[Any]:
    """The robot's tools, as Gemini Robotics-ER 2 sees them."""

    @robot_tool(force=0)
    def move_arm(x: float, y: float, z: float, speed_mps: float) -> str:
        """Move the gripper to the point (x, y, z) in meters, at speed_mps meters per second."""
        return arm.move(x, y, z, speed_mps)

    @robot_tool(speed=0, needs_approval=True)
    def grip(force_n: float) -> str:
        """Close the gripper on what is under it, with force_n newtons."""
        return arm.grip(force_n)

    @robot_tool(force=0, speed=0)
    def release() -> str:
        """Open the gripper."""
        return arm.release()

    @robot_tool(instruction="instruction")
    def run_instruction(instruction: str) -> str:
        """Hand one plain-language step to the arm's own controller, which plans the motion."""
        return controller.run(instruction, current_robot_order())

    return [move_arm, grip, release, run_instruction]


# The stand-in planner: what a model might ask for, including one move
# outside the work area, a grip that needs a person's approval and a grip
# handed to the robot's controller.
STAND_IN_PLAN = [
    ("move_arm", {"x": 0.3, "y": 0.2, "z": 0.3, "speed_mps": 0.4}),
    ("move_arm", {"x": 0.3, "y": 0.2, "z": 0.07, "speed_mps": 0.2}),
    ("grip", {"force_n": 15}),
    ("move_arm", {"x": 0.3, "y": 0.2, "z": 0.3, "speed_mps": 0.2}),
    ("move_arm", {"x": 1.4, "y": 0.6, "z": 0.3, "speed_mps": 0.4}),  # outside the area
    ("move_arm", {"x": 0.7, "y": 0.6, "z": 0.3, "speed_mps": 0.4}),  # planned again
    ("move_arm", {"x": 0.7, "y": 0.6, "z": 0.07, "speed_mps": 0.2}),
    ("release", {}),
    ("move_arm", {"x": 0.7, "y": 0.6, "z": 0.3, "speed_mps": 0.4}),
    ("run_instruction", {"instruction": "sweep the table, then lift clear"}),
    # A grip handed to the controller needs no person, so its order allows no force.
    ("run_instruction", {"instruction": "grip the red block with 15 N force"}),
]


def ask(name: str, args: Dict[str, Any]) -> None:
    shown = ", ".join(f"{k}={v}" for k, v in args.items())
    print(f"\nThe planner asks: {name}({shown})")


def say(robot_tools: Any, response: Dict[str, Any]) -> None:
    entry = robot_tools.trail.entries[-1]
    if entry.decision == "approved":
        who = ", ".join(entry.metadata.get("approvers", []))
        print(f"  APPROVED by {who}, so it ran: {response.get('output')}")
    elif entry.decision == "allowed":
        print(f"  ALLOWED, so it ran: {response.get('output')}")
    else:
        print(f"  REFUSED, the arm did not move. The model is told: {response.get('error')}")


def run_stand_in(robot_tools: Any) -> None:
    for name, args in STAND_IN_PLAN:
        ask(name, args)
        say(robot_tools, robot_tools.call(name, args))


def run_gemini(robot_tools: Any, arm: Arm, model: str) -> None:
    from google import genai
    from google.genai import types

    # ER 2 is a preview model, so it lives on the preview API (v1beta).
    # The client reads GEMINI_API_KEY itself; the key is never printed.
    client = genai.Client(http_options=types.HttpOptions(api_version="v1beta"))
    b = arm.block()
    task = (
        "You control a gantry robot arm through function calls. Coordinates are meters. "
        f"A red block sits on the table at ({b[0]:.2f}, {b[1]:.2f}, {b[2]:.2f}). "
        f"Place it in the blue bin at ({BIN[0]}, {BIN[1]}, 0). Hover at z=0.3 between moves, "
        "go down to z=0.07 to grip or release, move no faster than 0.4 m/s and grip with 15 N. "
        "If a call is refused, read why and plan another step."
    )
    config = types.GenerateContentConfig(
        tools=[types.Tool(function_declarations=robot_tools.declarations())],
        automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
        thinking_config=types.ThinkingConfig(thinking_level="MEDIUM"),
    )
    contents: List[Any] = [types.Content(role="user", parts=[types.Part(text=task)])]
    for _ in range(20):
        reply = client.models.generate_content(model=model, contents=contents, config=config)
        calls = reply.function_calls or []
        if not calls:
            print(f"\nER 2 says: {reply.text}")
            return
        contents.append(reply.candidates[0].content)
        parts = []
        for fc in calls:
            ask(fc.name, dict(fc.args or {}))
            [response] = robot_tools.respond(fc)
            say(robot_tools, response.response)
            parts.append(types.Part(function_response=response))
        contents.append(types.Content(role="user", parts=parts))
    print("\nStopped after 20 turns.")


def pin(identity: AgentIdentity) -> Dict[str, str]:
    """An identity's two public keys, Ed25519 and ML-DSA, by name."""
    return {
        "ed25519": identity.signer.get_public_key_multikey(),
        "mldsa": identity.signer.public_key_mldsa_multikey(),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--model", default=DEFAULT_MODEL, help="the Gemini model id")
    parser.add_argument("--ask", action="store_true", help="approve the grip yourself")
    parser.add_argument(
        "--out", help="the folder for the signed record (default: a new temp folder)"
    )
    args = parser.parse_args(argv)

    operator = AgentIdentity(persist=False)  # issues the robot's grant
    robot = AgentIdentity(persist=False)  # the arm's own identity
    shift_lead = AgentIdentity(persist=False)  # the person who approves risky steps

    grant = issue_robot_grant(
        operator,
        robot=robot.did,
        tools=["move_arm", "grip", "release", "run_instruction"],
        area=WORK_AREA,
        limits=LIMITS,
        needs_approval=["grip"],  # the operator signs that a grip needs a person
        valid_seconds=8 * 3600,
    )

    def approve(request: Any) -> Any:
        print(f"  ASKING the shift lead to approve {request.tool}({request.arguments})")
        if args.ask and input("  Approve? [y/N] ").strip().lower() != "y":
            return None
        return build_action_approval(
            shift_lead.signer, action_id=request.action_id, robot_did=request.robot_did
        )

    arm = Arm()
    out = args.out or tempfile.mkdtemp(prefix="vouch-er2-")
    os.makedirs(out, exist_ok=True)
    trail_path = os.path.join(out, "robot-audit.jsonl")
    # The operator's keys, pinned as a policy's trust.keys has them. Grants
    # carry two signatures, Ed25519 and ML-DSA, and both are checked.
    trust = {operator.did: pin(operator)}
    controller = Controller(arm, robot.did, pin(robot), trust)
    robot_tools = guard_robot_tools(
        make_tools(arm, controller),
        robot=robot,
        grant=grant,
        trust=trust,
        where=arm.gripper,
        near_humans=lambda: False,  # nobody stands in the simulated cell
        approve=approve,
        approvers={shift_lead.did: pin(shift_lead)},
        approval_timeout_seconds=120 if args.ask else 10,
        trail=trail_path,
    )

    print("Work area: a box from (0, 0, 0) to (1, 1, 0.6) m, at most 0.5 m/s and 20 N.")
    if os.environ.get("GEMINI_API_KEY"):
        print(f"Planner: Gemini Robotics-ER 2 ({args.model})")
        run_gemini(robot_tools, arm, args.model)
    else:
        print("Planner: the stand-in script (set GEMINI_API_KEY to use Gemini Robotics-ER 2)")
        run_stand_in(robot_tools)

    b = arm.block()
    in_bin = abs(b[0] - BIN[0]) < 0.08 and abs(b[1] - BIN[1]) < 0.08 and b[2] < 0.06
    print(
        f"\nThe block is at ({b[0]:.2f}, {b[1]:.2f}, {b[2]:.2f}): {'in' if in_bin else 'not in'} the bin."
    )

    record = robot_tools.signed_record()
    record_path = os.path.join(out, "signed-record.json")
    with open(record_path, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2)
    ok, reasons = verify_export(
        record,
        robot.signer.get_public_key_jwk(),
        mldsa_public_key=robot.signer.public_key_mldsa_multikey(),
    )
    counts: Dict[str, int] = {}
    for e in record["entries"]:
        counts[e["decision"]] = counts.get(e["decision"], 0) + 1
    print(f"Signed record of {len(record['entries'])} decisions {counts}: {record_path}")
    print(f"The record verifies: {ok}{'' if ok else ' ' + str(reasons)}")
    print(f"For BigQuery: vouch audit export {trail_path} --format bigquery")
    return 0 if ok else 1


if __name__ == "__main__":
    logging.getLogger("vouch").setLevel(logging.ERROR)  # only the demo's own lines
    sys.exit(main())
