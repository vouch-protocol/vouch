"""Write vector.json: what the Gemini Robotics guard decides for each tool call.

Each case is a robot's signed grant, one or more function calls as Gemini
Robotics-ER 2 sends them, and what the guard must answer: the decision, the
reason codes and the exact function response, refusal words included. Every
Vouch Protocol SDK that guards Gemini Robotics tools plays the cases.

Run from the repository root:

    PYTHONPATH=. python test-vectors/gemini-robotics/generate.py          # write it
    PYTHONPATH=. python test-vectors/gemini-robotics/generate.py --check  # play it
    PYTHONPATH=. python test-vectors/gemini-robotics/generate.py --declarations

--declarations writes only declarations.json: the Gemini function
declarations Google's Gen AI SDK makes for the vector's tools, which every
SDK's guard must give for the same tools. It needs google-genai.

Writing makes new grants (they are signed now and hold for 20 years), so
the file changes each time. --check plays the saved file against the
Python guard and fails when any answer differs.
"""

import base64
import copy
import hashlib
import inspect
import json
import logging
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vouch import Signer
from vouch.crypto import multikey
from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair
from vouch.integrations.gemini_robotics import (
    ROBOT_GRANT_TYPE,
    check_motor_command,
    current_robot_order,
    guard_robot_tools,
    issue_robot_grant,
    robot_tool,
)
from vouch.profiles.robotics import (
    MotionCollector,
    attach_credential_status,
    build_action_approval,
    build_geoscoped_grant,
    build_robot_heartbeat,
)
from vouch.profiles.robotics.blackbox import build_killswitch_credential
from vouch.status.list import StatusList

HERE = Path(__file__).resolve().parent
VECTOR = HERE / "vector.json"
DECLARATIONS = HERE / "declarations.json"
TWENTY_YEARS = 20 * 365 * 24 * 3600
AREA = {"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}
LIMITS = {"maxForceN": 20, "maxSpeedMps": 0.5}
KINDS = {
    "number": float,
    "integer": int,
    "boolean": bool,
    "string": str,
    "array": list,
    "object": dict,
    # A kind the declaration mapping does not know: it gets no type.
    "any": Any,
}
LIST_URL = "https://operator.example/status/robots/1"
FLEET = "fleet:cell-1"
GRANTED = ["move_arm", "grip", "open_gripper", "pick_at", "run_instruction", "drive"]

TOOLS = [
    {
        "name": "move_arm",
        "parameters": {"x": "number", "y": "number", "z": "number", "speed_mps": "number"},
        "robotTool": {"position": ["x", "y", "z"], "force": 0, "speed": "speed_mps"},
    },
    {
        "name": "grip",
        "parameters": {"force_n": "number"},
        "robotTool": {"force": "force_n", "speed": 0, "needsApproval": True},
    },
    {
        "name": "open_gripper",
        "parameters": {"wide": "boolean", "tries": "integer"},
        "defaults": {"wide": True, "tries": 1},
        "robotTool": {"force": 0, "speed": 0},
    },
    {
        "name": "navigate",
        "parameters": {"x": "number", "y": "number", "z": "number"},
        "robotTool": {"position": ["x", "y", "z"], "force": 0, "speed": 0},
    },
    {
        "name": "pick_at",
        "parameters": {"point": "array", "label": "string"},
        "robotTool": {"imagePoints": True, "force": 0, "speed": 0.1},
    },
    {
        "name": "run_instruction",
        "parameters": {"instruction": "string"},
        "robotTool": {"instruction": "instruction"},
    },
    {
        "name": "drive",
        "parameters": {"vx": "number", "vy": "number"},
        "robotTool": {"force": 0, "speed": ["vx", "vy"]},
    },
    {
        # Only declared, never granted: a description, an object argument, an
        # argument of a kind the declaration mapping does not know, and a
        # default of None (which the Gen AI SDK writes as no default).
        "name": "label_item",
        "description": "Write a label on the item the arm holds.",
        "parameters": {"fields": "object", "style": "any", "note": "string"},
        "defaults": {"note": None},
        "robotTool": {"force": 0, "speed": 0},
    },
    {
        "name": "fly",
        "parameters": {"vx": "number", "vy": "number", "vz": "number"},
        "robotTool": {"force": 0, "speed": ["vx", "vy", "vz"]},
    },
]
PICK = {"point": [500, 2000], "label": "red cup"}

MOVE = {"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


class Party:
    """A signer made from a fixed Ed25519 seed and a saved ML-DSA key pair,
    so the vector names its keys."""

    def __init__(self, seed_byte: int) -> None:
        self.seed = bytes([seed_byte]) * 32
        raw = (
            Ed25519PrivateKey.from_private_bytes(self.seed)
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        x = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        self.did = "did:key:" + multikey.encode_ed25519_public(raw)
        jwk = {
            "kty": "OKP",
            "crv": "Ed25519",
            "d": base64.urlsafe_b64encode(self.seed).rstrip(b"=").decode(),
            "x": x,
        }
        # The ML-DSA-44 key pair is made fresh on each write, and saved.
        self.mldsa = generate_mldsa_keypair()
        self.signer = Signer(private_key=json.dumps(jwk), did=self.did, mldsa_keypair=self.mldsa)
        self.public_jwk = {"kty": "OKP", "crv": "Ed25519", "x": x}

    def pin(self) -> Dict[str, str]:
        """Both public keys by name, as a policy's trust.keys pins them."""
        return {
            "ed25519": self.signer.get_public_key_multikey(),
            "mldsa": multikey.encode_mldsa_public(self.mldsa[0]),
        }

    def saved(self) -> Dict[str, str]:
        return {
            "seed": b64(self.seed),
            "did": self.did,
            "mldsaPublicKey": b64(self.mldsa[0]),
            "mldsaSecretKey": b64(self.mldsa[1]),
        }


def party_from(saved: Dict[str, str]) -> Party:
    party = Party(0)
    seed = base64.b64decode(saved["seed"])
    raw = (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    x = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    party.seed = seed
    party.did = saved["did"]
    jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "d": base64.urlsafe_b64encode(seed).rstrip(b"=").decode(),
        "x": x,
    }
    party.mldsa = (
        base64.b64decode(saved["mldsaPublicKey"]),
        base64.b64decode(saved["mldsaSecretKey"]),
    )
    party.signer = Signer(private_key=json.dumps(jwk), did=party.did, mldsa_keypair=party.mldsa)
    party.public_jwk = {"kty": "OKP", "crv": "Ed25519", "x": x}
    return party


def make_grants(parties: Dict[str, Party]) -> Dict[str, Any]:
    op, robot, stranger = parties["operator"], parties["robot"], parties["stranger"]
    main = issue_robot_grant(
        op.signer,
        robot=robot.did,
        tools=GRANTED,
        area=AREA,
        limits=LIMITS,
        valid_seconds=TWENTY_YEARS,
        grant_id="urn:vouch:test:cell-1",
    )
    rate_two = issue_robot_grant(
        op.signer,
        robot=robot.did,
        tools=GRANTED,
        area=AREA,
        limits=LIMITS,
        rate={"limit": 2, "window": "PT1H"},
        valid_seconds=TWENTY_YEARS,
        grant_id="urn:vouch:test:cell-rate",
    )
    revocable = copy.deepcopy(main)
    attach_credential_status(
        revocable["toolGrant"], op.signer, status_list_credential=LIST_URL, status_list_index=7
    )
    ended = copy.deepcopy(main)
    ended["areaGrant"] = build_geoscoped_grant(
        op.signer,
        holder_did=robot.did,
        grant_id="urn:vouch:test:cell-ended",
        region=AREA,
        valid_seconds=3600,
        physical_scope=LIMITS,
        valid_from=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    other = copy.deepcopy(main)
    other["areaGrant"] = build_geoscoped_grant(
        op.signer,
        holder_did=stranger.did,
        grant_id="urn:vouch:test:cell-other",
        region=AREA,
        valid_seconds=TWENTY_YEARS,
        physical_scope=LIMITS,
    )
    near_people = issue_robot_grant(
        op.signer,
        robot=robot.did,
        tools=["move_arm"],
        area=AREA,
        limits={"maxForceN": 20, "maxSpeedMps": 1.0, "maxSpeedNearHumansMps": 0.25},
        valid_seconds=TWENTY_YEARS,
        grant_id="urn:vouch:test:cell-near-people",
    )
    widened = copy.deepcopy(main)
    widened["areaGrant"]["credentialSubject"]["region"]["maxM"] = [9, 9, 9]
    added = copy.deepcopy(main)
    added["toolGrant"]["credentialSubject"]["intent"]["action"].append("navigate")
    by_stranger = issue_robot_grant(
        stranger.signer,
        robot=robot.did,
        tools=["move_arm"],
        area=AREA,
        limits=LIMITS,
        valid_seconds=TWENTY_YEARS,
        grant_id="urn:vouch:test:cell-stranger",
    )
    flying = issue_robot_grant(
        op.signer,
        robot=robot.did,
        tools=["fly"],
        area=AREA,
        limits={"maxForceN": 20, "maxSpeedMps": 2.33},
        valid_seconds=TWENTY_YEARS,
        grant_id="urn:vouch:test:cell-flying",
    )

    def gating(tools: List[str], grant_id: str, limits: Any = LIMITS) -> Dict[str, Any]:
        return issue_robot_grant(
            op.signer,
            robot=robot.did,
            tools=GRANTED,
            area=AREA,
            limits=limits,
            needs_approval=tools,
            valid_seconds=TWENTY_YEARS,
            grant_id=grant_id,
        )

    return {
        "main": main,
        "flying": flying,
        "gatesGrip": gating(["grip"], "urn:vouch:test:cell-gates-grip"),
        "gatesHandOff": gating(["run_instruction"], "urn:vouch:test:cell-gates-hand-off"),
        "gatesDrive": gating(["drive"], "urn:vouch:test:cell-gates-drive"),
        "speedOnly": gating([], "urn:vouch:test:cell-speed-only", {"maxSpeedMps": 0.5}),
        "noLimits": gating([], "urn:vouch:test:cell-no-limits", None),
        "nearPeople": near_people,
        "areaEnded": ended,
        "areaForAnotherRobot": other,
        "areaWidened": widened,
        "toolAdded": added,
        "byStranger": by_stranger,
        "rateTwoAnHour": rate_two,
        "revocable": revocable,
    }


def make_status_lists(parties: Dict[str, Party]) -> Dict[str, Any]:
    """Signed status lists at LIST_URL: bit 7 clear, set, and one signed by a stranger."""

    def signed(who: Party, revoked: bool) -> Dict[str, Any]:
        lst = StatusList(status_list_id=LIST_URL)
        if revoked:
            lst.set_status(7, True)
        return who.signer.sign_status_list(lst, valid_seconds=TWENTY_YEARS)

    op, stranger = parties["operator"], parties["stranger"]
    return {
        "clear": signed(op, False),
        "revoked": signed(op, True),
        "byStranger": signed(stranger, False),
    }


def make_stops(parties: Dict[str, Party]) -> Dict[str, Any]:
    """Emergency stops: for the robot, for its fleet, for another robot, from a stranger."""
    op, robot, stranger = parties["operator"], parties["robot"], parties["stranger"]
    return {
        "forRobot": build_killswitch_credential(op.signer, target=robot.did, reason="test"),
        "forFleet": build_killswitch_credential(op.signer, target=FLEET, reason="test"),
        "forAnotherRobot": build_killswitch_credential(
            op.signer, target=stranger.did, reason="test"
        ),
        "byStranger": build_killswitch_credential(stranger.signer, target=robot.did, reason="test"),
    }


def make_heartbeats(parties: Dict[str, Party]) -> Dict[str, Any]:
    """A heartbeat from long ago (a fresh one cannot be saved in a file)."""
    collector = MotionCollector(scope=LIMITS)
    collector.record(force_n=1.0, speed_mps=0.1, near_humans=False)
    return {
        "stale": build_robot_heartbeat(
            parties["robot"].signer,
            session_id="urn:uuid:session-1",
            interval_index=0,
            motion_digest=collector.digest(),
            interval_seconds=10,
            issued_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
    }


def step(
    name: str, args: Any, approval: str = "", call_id: str = "", motor: Any = None
) -> Dict[str, Any]:
    s: Dict[str, Any] = {"call": {"name": name, "args": args}}
    if call_id:
        s["call"]["id"] = call_id
    if approval:
        s["approval"] = approval
    if motor is not None:
        s["motor"] = motor
    return s


def command(force: Any, speed: Any, point: Any = None) -> Dict[str, Any]:
    """A motor command the robot's controller checks against a hand-off order."""
    return {
        "point": point or [0.4, 0.5, 0.2],
        "forceN": force,
        "speedMps": speed,
        "nearHumans": False,
    }


HAND_OFF_GRIP = {"instruction": "grip the red block with 15 N force"}


CASES: List[Dict[str, Any]] = [
    {"name": "a move inside the area runs", "steps": [step("move_arm", MOVE)]},
    {
        "name": "numbers sent as text are read as numbers",
        "steps": [
            step("move_arm", {"x": "0.2", "y": "0.3", "z": "1e-1", "speed_mps": "0.2"}),
            step("open_gripper", {"wide": "false", "tries": "2"}),
        ],
    },
    {"name": "defaults are filled in and checked", "steps": [step("open_gripper", {})]},
    {"name": "an unknown tool is refused", "steps": [step("self_destruct", {})]},
    {
        "name": "a tool the grant leaves out is refused",
        "steps": [step("navigate", {"x": 0.5, "y": 0.5, "z": 0.5})],
    },
    {"name": "an extra argument is refused", "steps": [step("move_arm", {**MOVE, "force_n": 500})]},
    {
        "name": "a missing argument is refused",
        "steps": [step("move_arm", {"y": 0.3, "z": 0.1, "speed_mps": 0.2})],
    },
    {
        "name": "text that is not a number is refused",
        "steps": [
            step("move_arm", {**MOVE, "x": "near"}),
            step("move_arm", {**MOVE, "x": "NaN"}),
            step("move_arm", {**MOVE, "x": "Infinity"}),
            step("move_arm", {**MOVE, "x": True}),
        ],
    },
    {
        "name": "whole numbers and true or false are strict",
        "steps": [
            step("open_gripper", {"tries": 1.5}),
            step("open_gripper", {"tries": "2.0"}),
            step("open_gripper", {"tries": 9007199254740993}),
            step("open_gripper", {"wide": "yes"}),
        ],
    },
    {"name": "arguments that are not an object are refused", "steps": [step("move_arm", "x=0.2")]},
    {
        "name": "a point on the edge of the area runs",
        "steps": [step("move_arm", {"x": 1, "y": 0, "z": 1, "speed_mps": 0.1})],
    },
    {
        "name": "a point just outside the area is refused",
        "steps": [
            step("move_arm", {"x": 1.0000001, "y": 0.5, "z": 0.5, "speed_mps": 0.1}),
            step("move_arm", {"x": -0.0000001, "y": 0.5, "z": 0.5, "speed_mps": 0.1}),
        ],
    },
    {
        "name": "huge coordinates are refused",
        "steps": [
            step("move_arm", {"x": 1e300, "y": 0.5, "z": 0.5, "speed_mps": 0.1}),
            step("move_arm", {"x": 10**30, "y": 0.5, "z": 0.5, "speed_mps": 0.1}),
            step("move_arm", {"x": -1e300, "y": -1e300, "z": -1e300, "speed_mps": 0.1}),
        ],
    },
    {
        "name": "a tool with no point is checked where the robot is",
        "where": [3, 0.5, 0.5],
        "steps": [step("open_gripper", {})],
    },
    {
        "name": "speed past the limit is refused",
        "steps": [step("move_arm", {**MOVE, "speed_mps": 0.9})],
    },
    {
        "name": "with no person near, the full speed limit applies",
        "grant": "nearPeople",
        "steps": [step("move_arm", {**MOVE, "speed_mps": 0.5})],
    },
    {
        "name": "when nobody says whether a person is near, the slower limit applies",
        "grant": "nearPeople",
        "nearHumans": None,
        "steps": [step("move_arm", {**MOVE, "speed_mps": 0.5})],
    },
    {
        "name": "with a person near, the slower limit applies",
        "grant": "nearPeople",
        "nearHumans": True,
        "steps": [step("move_arm", {**MOVE, "speed_mps": 0.5})],
    },
    {
        "name": "force past the limit is refused before anyone is asked",
        "steps": [step("grip", {"force_n": 30}, approval="approve")],
    },
    {"name": "an approved grip runs", "steps": [step("grip", {"force_n": 10}, approval="approve")]},
    {
        "name": "no answer from a person is refused",
        "steps": [step("grip", {"force_n": 10}, approval="none")],
    },
    {
        "name": "a person who says no is refused",
        "steps": [step("grip", {"force_n": 10}, approval="reject")],
    },
    {
        "name": "an approval from someone who may not approve is refused",
        "steps": [step("grip", {"force_n": 10}, approval="stranger")],
    },
    {
        "name": "an approval for a different call is refused",
        "steps": [step("grip", {"force_n": 10}, approval="otherCall")],
    },
    {
        "name": "an approval for another robot is refused",
        "steps": [step("grip", {"force_n": 10}, approval="otherRobot")],
    },
    {
        "name": "a replayed approval is refused",
        "steps": [
            step("grip", {"force_n": 10}, approval="approve"),
            step("grip", {"force_n": 10}, approval="repeat"),
        ],
    },
    {
        "name": "an ended work area is refused",
        "grant": "areaEnded",
        "steps": [step("move_arm", MOVE)],
    },
    {
        "name": "a work area for another robot is refused",
        "grant": "areaForAnotherRobot",
        "steps": [step("move_arm", MOVE)],
    },
    {
        "name": "a widened work area no longer verifies",
        "grant": "areaWidened",
        "steps": [step("move_arm", {**MOVE, "x": 5})],
    },
    {
        "name": "a tool grant with an added tool no longer verifies",
        "grant": "toolAdded",
        "steps": [step("navigate", {"x": 0.5, "y": 0.5, "z": 0.5}), step("move_arm", MOVE)],
    },
    {
        "name": "a grant from someone the robot does not trust is refused",
        "grant": "byStranger",
        "steps": [step("move_arm", MOVE)],
    },
    {
        "name": "an emergency stop for the robot refuses every call",
        "stops": ["forRobot"],
        "steps": [step("move_arm", MOVE), step("run_instruction", {"instruction": "go"})],
    },
    {
        "name": "an emergency stop for the robot's fleet refuses the call",
        "stops": ["forFleet"],
        "fleet": [FLEET],
        "steps": [step("move_arm", MOVE)],
    },
    {
        "name": "stops for another robot or from a stranger are ignored",
        "stops": ["forAnotherRobot", "byStranger", "forFleet"],
        "steps": [step("move_arm", MOVE)],
    },
    {
        "name": "a missing or stale heartbeat is refused",
        "heartbeat": "none",
        "steps": [step("move_arm", MOVE)],
    },
    {
        "name": "a heartbeat from long ago is refused",
        "heartbeat": "stale",
        "steps": [step("open_gripper", {})],
    },
    {
        "name": "a grant whose status bit is clear runs",
        "grant": "revocable",
        "statusList": "clear",
        "steps": [step("move_arm", MOVE)],
    },
    {
        "name": "a revoked grant is refused",
        "grant": "revocable",
        "statusList": "revoked",
        "steps": [step("move_arm", MOVE)],
    },
    {
        "name": "a grant whose status cannot be checked is refused",
        "grant": "revocable",
        "steps": [step("move_arm", MOVE)],
    },
    {
        "name": "a status list signed by someone else is refused",
        "grant": "revocable",
        "statusList": "byStranger",
        "steps": [step("move_arm", MOVE)],
    },
    {
        "name": "the signed call rate is counted, refused calls do not count",
        "grant": "rateTwoAnHour",
        "steps": [
            step("move_arm", MOVE),
            step("move_arm", {**MOVE, "x": 7}),
            step("navigate", {"x": 0.5, "y": 0.5, "z": 0.5}),
            step("move_arm", MOVE),
            step("move_arm", MOVE),
        ],
    },
    {"name": "image points with no resolver are refused", "steps": [step("pick_at", PICK)]},
    {
        "name": "image points are checked where the resolver puts them",
        "resolve": {"point": [0.4, 0.5, 0.1]},
        "steps": [step("pick_at", PICK)],
    },
    {
        "name": "a resolver place outside the area is refused",
        "resolve": {"point": [0.4, 0.5, 1.2]},
        "steps": [step("pick_at", PICK)],
    },
    {
        "name": "a resolver speed past the limit is refused",
        "resolve": {"point": [0.4, 0.5, 0.1], "speedMps": 0.9},
        "steps": [step("pick_at", PICK)],
    },
    {
        "name": "a resolver that gives no real place is refused",
        "resolve": "nan",
        "steps": [step("pick_at", PICK)],
    },
    {
        "name": "a resolver that gives two numbers is refused",
        "resolve": {"point": [0.4, 0.5]},
        "steps": [step("pick_at", PICK)],
    },
    {
        "name": "a hand-off instruction runs with no position",
        "where": [3, 3, 3],
        "steps": [step("run_instruction", {"instruction": "pick up the red cup"})],
    },
    {
        "name": "a drive is checked on the size of its velocity",
        "steps": [
            step("drive", {"vx": 0.3, "vy": 0.4}),
            step("drive", {"vx": 0.4, "vy": 0.4}),
            step("drive", {"vx": -0.6, "vy": 0}),
        ],
    },
    {
        # The parts are squared and added in the order given, one after
        # another. In the first order that comes out just over the 2.33 limit
        # (2.3300000000000005), and in the second right on it.
        "name": "the parts of a velocity are added one after another, in order",
        "grant": "flying",
        "steps": [
            step("fly", {"vx": 1.36, "vy": 1.83, "vz": 0.48}),
            step("fly", {"vx": 0.48, "vy": 1.36, "vz": 1.83}),
        ],
    },
    {
        "name": "a velocity too large to square is refused",
        "grant": "flying",
        "steps": [step("fly", {"vx": 1e200, "vy": 0, "vz": 0})],
    },
    {
        "name": "the same call sent again is answered without moving again",
        "repeatWindow": 60,
        "steps": [
            step("move_arm", MOVE, call_id="call-1"),
            step("move_arm", MOVE, call_id="call-2"),
            step("move_arm", {**MOVE, "x": 0.6}, call_id="call-3"),
            step("move_arm", MOVE, call_id="call-4"),
        ],
    },
    {
        "name": "without a repeat window the same call runs again",
        "steps": [step("move_arm", MOVE), step("move_arm", MOVE)],
    },
    {
        "name": "a grip a person said no to is refused when handed to the controller",
        "steps": [
            step("grip", {"force_n": 15}, approval="reject"),
            step(
                "run_instruction",
                HAND_OFF_GRIP,
                motor=[command(15, 0), command(0, 0.4), command(0, 0.6)],
            ),
        ],
    },
    {
        "name": "an approval that comes after new speech does not move the robot",
        "steps": [
            step("grip", {"force_n": 10}, approval="supersede"),
            step("grip", {"force_n": 10}, approval="approve"),
        ],
    },
]


def make_tool(spec: Dict[str, Any], ran: List[Any], orders: Any = None) -> Any:
    """A Python function with the tool's name and arguments; it answers '<name> ran'.
    A hand-off tool keeps its signed order in ``orders``."""
    name = spec["name"]
    defaults = spec.get("defaults", {})
    params = [
        inspect.Parameter(
            p,
            inspect.Parameter.KEYWORD_ONLY,
            annotation=KINDS[kind],
            default=defaults.get(p, inspect.Parameter.empty),
        )
        for p, kind in spec["parameters"].items()
    ]

    def tool(**kwargs: Any) -> str:
        ran.append((name, kwargs))
        if orders is not None:
            orders.append(current_robot_order())
        return f"{name} ran"

    tool.__name__ = name
    tool.__doc__ = spec.get("description")
    tool.__signature__ = inspect.Signature(params)  # type: ignore[attr-defined]
    tool.__annotations__ = {p.name: p.annotation for p in params}
    rt = spec["robotTool"]
    return robot_tool(
        tool,
        position=rt.get("position"),
        force=rt.get("force"),
        speed=rt.get("speed"),
        needs_approval=rt.get("needsApproval", False),
        image_points=rt.get("imagePoints", False),
        instruction=rt.get("instruction"),
    )


def play(vector: Dict[str, Any], case: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every step's answer, from the Python guard."""
    parties = {k: party_from(v) for k, v in vector["parties"].items()}
    person, stranger = parties["person"], parties["stranger"]
    ran: List[Any] = []
    orders: List[Any] = []
    tools = [make_tool(spec, ran, orders) for spec in vector["tools"]]
    kept: List[Any] = []
    mode = {"now": ""}

    def approve(request: Any) -> Any:
        m = mode["now"]
        if m == "none":
            return None
        if m == "supersede":
            rt.supersede()  # new text or speech came while the person was deciding
        if m == "repeat":
            return list(kept)
        who = stranger if m == "stranger" else person
        action_id = request.action_id + ("-other" if m == "otherCall" else "")
        robot_did = "did:web:other-robot.example" if m == "otherRobot" else request.robot_did
        made = [
            build_action_approval(
                who.signer,
                action_id=action_id,
                robot_did=robot_did,
                decision="reject" if m == "reject" else "approve",
            )
        ]
        kept[:] = made
        return made

    near = case.get("nearHumans", False)
    trust = {parties["operator"].did: parties["operator"].pin()}
    options: Dict[str, Any] = {}
    if "stops" in case:
        stops = [vector["stops"][n] for n in case["stops"]]
        options.update(stops=lambda: stops, stop_authorities=trust, fleet=case.get("fleet"))
    if "heartbeat" in case:
        beat = vector["heartbeats"].get(case["heartbeat"])
        options["heartbeat"] = lambda: beat
    if "statusList" in case:
        status_list = vector["statusLists"][case["statusList"]]
        options["status_lists"] = lambda url: status_list
    if "resolve" in case:
        said = case["resolve"]
        resolved = {"point": [float("nan"), 0.5, 0.5]} if said == "nan" else said
        options["resolve"] = lambda tool, args: copy.deepcopy(resolved)
    if "repeatWindow" in case:
        options["repeat_window_seconds"] = case["repeatWindow"]
    rt = guard_robot_tools(
        tools,
        robot=parties["robot"].signer,
        grant=vector["grants"][case.get("grant", "main")],
        trust=trust,
        where=lambda: list(case.get("where", [0.5, 0.5, 0.5])),
        near_humans=lambda: near,
        approve=approve,
        approvers={person.did: person.pin()},
        approval_timeout_seconds=10,
        **options,
    )
    out = []
    for s in case["steps"]:
        mode["now"] = s.get("approval", "")
        before = len(ran)
        response = rt.call(
            s["call"]["name"], copy.deepcopy(s["call"]["args"]), call_id=s["call"].get("id")
        )
        entry = rt.trail.entries[-1]
        motor: List[Dict[str, Any]] = []
        for c in s.get("motor", []):
            # The robot's controller checks each motor command against the order.
            checked = check_motor_command(
                orders[-1] if len(ran) > before else None,
                robot=parties["robot"].did,
                trust=trust,
                robot_key=parties["robot"].pin(),
                point=c["point"],
                force_n=c["forceN"],
                speed_mps=c["speedMps"],
                near_humans=c["nearHumans"],
            )
            motor.append({"ok": checked.ok, "reasons": checked.reasons})
        if entry.decision == "already_done":
            # The time of the first run is the only part that changes from run to run.
            note = response["output"]["repeat"]
            response["output"]["repeat"] = re.sub(
                r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", "<time>", note
            )
        out.append(
            {
                "decision": entry.decision,
                "reasons": entry.metadata["reasons"],
                "response": response,
                "hardwareCalled": len(ran) > before,
            }
        )
        if "motor" in s:
            order = orders[-1] if len(ran) > before else None
            intent = (order or {}).get("credentialSubject", {}).get("intent", {})
            out[-1]["handOffLimits"] = intent.get("handOffLimits")
            out[-1]["motor"] = motor
    return out


#: Tool sets the guard is built with, and whether setup refuses them: a
#: hand-off tool that needs no person must not be able to do what a tool
#: that needs a person does.
SETUPS: List[Dict[str, Any]] = [
    {
        "name": "a grip that reads its force is held apart by the hand-off limits",
        "tools": ["move_arm", "grip", "open_gripper", "run_instruction"],
    },
    {
        "name": "a tool that needs approval and uses no force or speed cannot be held apart",
        "tools": ["move_arm", "unlock_door", "run_instruction"],
    },
    {
        "name": "a tool that reads its force with no person means a grip cannot be held apart",
        "tools": ["push", "grip", "run_instruction"],
    },
    {
        "name": "a drive that reads its velocity means a speed cannot be held apart",
        "tools": ["drive", "spin", "run_instruction"],
    },
    {
        "name": "a second hand-off that needs approval cannot be held apart",
        "tools": ["open_gripper", "run_task", "run_instruction"],
    },
    {
        "name": "every hand-off that needs no approval is named",
        "tools": ["unlock_door", "run_instruction", "run_other"],
    },
    {
        "name": "a hand-off that needs approval needs no limits of its own",
        "tools": ["unlock_door", "run_task"],
    },
    {
        "name": "with no tool that needs approval nothing is narrowed",
        "tools": ["push", "run_instruction"],
    },
    {
        "name": "a grip beside a hand-off alone leaves the hand-off no force and no speed",
        "tools": ["grip", "run_instruction"],
    },
    {
        "name": "a fixed force above the work area counts as the work area's limit",
        "tools": ["press", "spin", "run_instruction"],
    },
    {
        "name": "a fixed force or speed below zero counts as zero",
        "tools": ["nudge", "spin", "run_instruction"],
    },
    {
        "name": "every free tool fixing its force gives a force limit the work area does not set",
        "tools": ["move_arm", "grip", "run_instruction"],
        "grant": "speedOnly",
    },
    {
        "name": "a work area with no limits leaves only the force the free tools fix",
        "tools": ["move_arm", "grip", "run_instruction"],
        "grant": "noLimits",
    },
    {
        "name": "a grant that gates a grip this guard does not have refuses its free hand-off",
        "tools": ["move_arm", "open_gripper", "run_instruction"],
        "grant": "gatesGrip",
    },
    {
        "name": "a grant that gates a drive this guard does not have refuses its free hand-off",
        "tools": ["move_arm", "open_gripper", "run_instruction"],
        "grant": "gatesDrive",
    },
    {
        "name": "a tool the grant gates needs approval whatever its own definition says",
        "tools": ["drive", "run_instruction"],
        "grant": "gatesDrive",
    },
    {
        "name": "a grant that gates the hand-off leaves it unnarrowed",
        "tools": ["move_arm", "open_gripper", "run_instruction"],
        "grant": "gatesHandOff",
    },
]

#: The extra tools the setups use, beside the vector's own.
SETUP_TOOLS = [
    {
        "name": "unlock_door",
        "parameters": {},
        "robotTool": {"force": 0, "speed": 0, "needsApproval": True},
    },
    {
        "name": "push",
        "parameters": {"force_n": "number"},
        "robotTool": {"speed": 0},
    },
    {
        "name": "spin",
        "parameters": {"speed_mps": "number"},
        "robotTool": {"force": 0, "needsApproval": True},
    },
    {
        "name": "run_task",
        "parameters": {"instruction": "string"},
        "robotTool": {"instruction": "instruction", "needsApproval": True},
    },
    {
        "name": "run_other",
        "parameters": {"instruction": "string"},
        "robotTool": {"instruction": "instruction"},
    },
    {
        "name": "press",
        "parameters": {},
        "robotTool": {"force": 30, "speed": 0},
    },
    {
        "name": "nudge",
        "parameters": {},
        "robotTool": {"force": -5, "speed": -1},
    },
]


def play_setup(vector: Dict[str, Any], setup: Dict[str, Any]) -> Dict[str, Any]:
    """Whether the Python guard builds with the setup's tools, the hand-off
    tools the refusal names (it says to mark them as needing approval), and the
    limits a hand-off tool that runs with no person's approval signs into its
    orders (None when it is refused or not narrowed)."""
    parties = {k: party_from(v) for k, v in vector["parties"].items()}
    person = parties["person"]
    every = {t["name"]: t for t in vector["tools"] + vector["setupTools"]}
    try:
        rt = guard_robot_tools(
            [make_tool(every[n], []) for n in setup["tools"]],
            robot=parties["robot"].signer,
            grant=vector["grants"][setup.get("grant", "main")],
            trust={parties["operator"].did: parties["operator"].pin()},
            where=lambda: [0.5, 0.5, 0.5],
            approve=lambda request: None,
            approvers={person.did: person.pin()},
        )
    except ValueError as exc:
        named = re.search(r"so mark (.+?) needs_approval=True", str(exc))
        if named is None:
            raise
        return {"refused": True, "mark": named.group(1).split(", "), "handOffLimits": None}
    return {"refused": False, "mark": [], "handOffLimits": rt._hand_off_limits}


#: Orders the robot itself signed for run_instruction, played through the
#: robot's controller: the grant they are under and the handOffLimits they
#: carry ("absent": none).
ORDERS: List[Dict[str, Any]] = [
    {"name": "limits that are null refuse every command", "limits": None},
    {"name": "limits that are text refuse every command", "limits": "none"},
    {"name": "limits that set nothing refuse every command", "limits": {}},
    {"name": "a limit below zero refuses every command", "limits": {"maxForceN": -1}},
    {"name": "an unknown limit refuses every command", "limits": {"maxForceN": 0, "pushes": 1}},
    {"name": "a grant with no approval list needs no limits", "limits": "absent"},
    {
        "name": "a grant that gates a grip refuses an order with no limits",
        "limits": "absent",
        "grant": "gatesGrip",
    },
    {
        "name": "a grant that gates a grip holds an order to its limits",
        "limits": {"maxForceN": 0, "maxSpeedMps": 0.5},
        "grant": "gatesGrip",
    },
    {
        "name": "a grant that gates the hand-off needs no limits on it",
        "limits": "absent",
        "grant": "gatesHandOff",
    },
]

#: The motor commands each order is checked with.
ORDER_COMMANDS = [command(0, 0.1), command(15, 0)]


def make_order(vector: Dict[str, Any], spec: Dict[str, Any]) -> Dict[str, Any]:
    """An order for run_instruction the robot signs itself, holding for as
    long as its grant."""
    from vouch.autosign import sign_intent

    robot = party_from(vector["parties"]["robot"])
    grant = vector["grants"][spec.get("grant", "main")]
    extra: Dict[str, Any] = {
        "argumentsSha256": hashlib.sha256(b"vector").hexdigest(),
        "callId": "call-" + re.sub(r"[^a-z]+", "-", spec["name"]),
        "instruction": "grip the red block with 15 N force",
        "areaGrant": grant["areaGrant"],
    }
    if spec["limits"] != "absent":
        extra["handOffLimits"] = spec["limits"]
    return sign_intent(
        "run_instruction",
        target=robot.did,
        resource=grant["toolGrant"]["credentialSubject"]["intent"]["resource"],
        signer=robot.signer,
        parent_credential=grant["toolGrant"],
        publish=False,
        extra=extra,
        valid_seconds=TWENTY_YEARS,
    )


def play_order(vector: Dict[str, Any], played: Dict[str, Any]) -> List[Dict[str, Any]]:
    """What the robot's controller answers for each of the order's commands."""
    operator = party_from(vector["parties"]["operator"])
    robot = party_from(vector["parties"]["robot"])
    out = []
    for c in played["commands"]:
        checked = check_motor_command(
            played["order"],
            robot=robot.did,
            trust={operator.did: operator.pin()},
            robot_key=robot.pin(),
            point=c["point"],
            force_n=c["forceN"],
            speed_mps=c["speedMps"],
            near_humans=c["nearHumans"],
        )
        out.append({"ok": checked.ok, "reasons": checked.reasons})
    return out


def declarations() -> List[Dict[str, Any]]:
    """The function declarations the Python guard gives for the vector's tools."""
    parties = {"operator": Party(1), "robot": Party(2)}
    grant = issue_robot_grant(
        parties["operator"].signer,
        robot=parties["robot"].did,
        tools=GRANTED,
        area=AREA,
        limits=LIMITS,
        valid_seconds=3600,
    )
    rt = guard_robot_tools(
        [make_tool(spec, []) for spec in TOOLS],
        robot=parties["robot"].signer,
        grant=grant,
        trust={parties["operator"].did: parties["operator"].public_jwk},
        where=lambda: [0.5, 0.5, 0.5],
        approve=lambda request: None,
        approvers={parties["operator"].did: parties["operator"].public_jwk},
    )
    return [d.model_dump(mode="json", exclude_none=True) for d in rt.declarations()]


def build() -> Dict[str, Any]:
    parties = {"operator": Party(1), "robot": Party(2), "person": Party(3), "stranger": Party(4)}
    vector = {
        "description": (
            "What the Gemini Robotics guard answers for each function call. Parties are "
            "Ed25519 seeds with ML-DSA-44 key pairs (base64); every credential carries both "
            "proofs. The guard trusts the operator and the person by pins: "
            "{did: {ed25519: Multikey, mldsa: Multikey}}. Grants are RobotToolGrant objects. Each tool answers "
            "'<name> ran' when it runs. 'where' is the robot's position (default [0.5, 0.5, 0.5]); "
            "'nearHumans' is what the sensor says (default false). A tool's 'defaults' are its "
            "arguments' default values and its 'description' is what its declaration says "
            "about it. A step's approval says what the approve function "
            "returns: approve (the person approves this call), none (no answer), reject (the "
            "person says no), stranger (someone not listed approves), otherCall (an approval "
            "for another action id), otherRobot (for another robot), repeat (the approval of "
            "the step before), supersede (new text or speech comes while the person decides: "
            "supersede() is called, then the person approves). A case's 'stops' names the "
            "emergency stops seen (the operator is the only stop authority) and 'fleet' the "
            "fleet names the robot answers to; 'heartbeat' names the latest heartbeat (none: "
            "there is none); 'statusList' names the list the status fetch returns (left out: "
            "no fetch is given); 'resolve' is what the image-point resolver returns ('nan': a "
            "point whose first number is NaN; left out: no resolver); 'repeatWindow' is the "
            "repeat window in seconds. A call's 'id' is its function call id; in a repeat answer the "
            "time of the first run is written as <time>. A step's 'motor' lists motor commands the "
            "robot's controller checks against the step's hand-off order (no order: the call did "
            "not run), with the robot and the trust of the case; its expect holds the order's "
            "'handOffLimits' (null when it has none) and each command's ok and reasons. "
            "'setups' are tool sets (named from 'tools' and 'setupTools') the guard is built with "
            "under the grant 'grant' names (default main), with where, approve and the person as "
            "approver given; 'refused' says setup refuses them, 'mark' names the hand-off tools "
            "the refusal says to mark as needing approval, and 'handOffLimits' is what a hand-off "
            "tool that needs no approval signs into its orders (null when refused or not "
            "narrowed). 'orders' are orders for run_instruction the robot signed itself; each "
            "of its 'commands' is checked by the robot's controller against the order, with "
            "the robot as robot and the operator as the only trusted issuer, and 'expect' "
            "holds each command's ok and reasons."
        ),
        "version": "3.1",
        "parties": {k: p.saved() for k, p in parties.items()},
        "grantType": ROBOT_GRANT_TYPE,
        "tools": TOOLS,
        "setupTools": SETUP_TOOLS,
        "grants": make_grants(parties),
        "statusLists": make_status_lists(parties),
        "stops": make_stops(parties),
        "heartbeats": make_heartbeats(parties),
        "cases": [],
        "setups": [],
        "orders": [],
    }
    for case in CASES:
        played = copy.deepcopy(case)
        for s, got in zip(played["steps"], play(vector, case)):
            s["expect"] = got
        vector["cases"].append(played)
    for setup in SETUPS:
        vector["setups"].append({**setup, "expect": play_setup(vector, setup)})
    for spec in ORDERS:
        played = {
            "name": spec["name"],
            "order": make_order(vector, spec),
            "commands": ORDER_COMMANDS,
        }
        vector["orders"].append({**played, "expect": play_order(vector, played)})
    return vector


def main() -> None:
    if "--declarations" in sys.argv:
        DECLARATIONS.write_text(json.dumps(declarations(), indent=1) + "\n", encoding="utf-8")
        print(f"wrote {DECLARATIONS}")
        return
    if "--check" in sys.argv:
        vector = json.loads(VECTOR.read_text(encoding="utf-8"))
        bad = 0
        for case in vector["cases"]:
            got = play(vector, case)
            want = [s["expect"] for s in case["steps"]]
            if got != want:
                bad += 1
                print(f"differs: {case['name']}\n  want {want}\n  got  {got}")
        for setup in vector["setups"]:
            if play_setup(vector, setup) != setup["expect"]:
                bad += 1
                print(f"differs: {setup['name']}")
        for played in vector["orders"]:
            if play_order(vector, played) != played["expect"]:
                bad += 1
                print(f"differs: {played['name']}")
        if json.loads(DECLARATIONS.read_text(encoding="utf-8")) != declarations():
            bad += 1
            print("differs: the function declarations")
        if bad:
            sys.exit(1)
        print(f"{len(vector['cases'])} cases play the same, and the declarations match")
        return
    VECTOR.write_text(json.dumps(build(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {VECTOR}")


if __name__ == "__main__":
    logging.getLogger("vouch").setLevel(logging.ERROR)
    main()
