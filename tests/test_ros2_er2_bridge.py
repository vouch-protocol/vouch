"""The Gemini Robotics-ER 2 bridge takes the robot's position from a live pose.

integrations/ros2/examples/gemini_er2_bridge.py needs ROS 2 to run. These
tests load it against small stand-ins for the ROS 2 modules, so the bridge's
own logic runs without a ROS 2 install.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import tempfile
import types
from typing import Any, Dict, List
import unittest
from unittest import mock

from vouch import Signer, generate_identity
from vouch.integrations.gemini_robotics import issue_robot_grant

REPO = Path(__file__).resolve().parents[1]
ROS2_ROOT = REPO / "integrations" / "ros2"
if str(ROS2_ROOT) not in sys.path:
    sys.path.insert(0, str(ROS2_ROOT))


class _Anything:
    """An object any attribute of which is another such object, like a ROS message."""

    def __getattr__(self, name: str) -> Any:
        value = _Anything()
        object.__setattr__(self, name, value)
        return value


class _Message(_Anything):
    Goal = _Anything

    def __init__(self, **kw: Any) -> None:
        for k, v in kw.items():
            object.__setattr__(self, k, v)


class _Done:
    def __init__(self, value: Any) -> None:
        self._value = value

    def add_done_callback(self, callback: Any) -> None:
        callback(self)

    def result(self) -> Any:
        return self._value


class _Handle:
    accepted = True

    def get_result_async(self) -> _Done:
        return _Done(types.SimpleNamespace(result=types.SimpleNamespace(stalled=False)))


class _ActionClient:
    goals: List[Any] = []

    def __init__(self, node: Any, kind: Any, name: str) -> None:
        self.name = name

    def wait_for_server(self, timeout_sec: float = 0.0) -> bool:
        return True

    def send_goal_async(self, goal: Any) -> _Done:
        _ActionClient.goals.append((self.name, goal))
        return _Done(_Handle())


class _Node:
    now = 100.0

    def __init__(self, name: str) -> None:
        self.subscriptions: Dict[str, Any] = {}

    def create_publisher(self, kind: Any, topic: str, depth: int) -> Any:
        return types.SimpleNamespace(publish=lambda msg: None)

    def create_subscription(self, kind: Any, topic: str, callback: Any, depth: int) -> None:
        self.subscriptions[topic] = (kind, callback)

    def get_logger(self) -> Any:
        return types.SimpleNamespace(warning=lambda *a: None, info=lambda *a: None)

    def get_clock(self) -> Any:
        clock = types.SimpleNamespace(nanoseconds=int(_Node.now * 1e9))
        return types.SimpleNamespace(now=lambda: clock)


def _fake_ros() -> Dict[str, types.ModuleType]:
    mods: Dict[str, types.ModuleType] = {}

    def mod(name: str, **attrs: Any) -> None:
        m = types.ModuleType(name)
        m.__dict__.update(attrs)
        mods[name] = m

    mod("rclpy", init=lambda: None, shutdown=lambda: None)
    mod("rclpy.action", ActionClient=_ActionClient)
    mod("rclpy.executors", MultiThreadedExecutor=object)
    mod("rclpy.node", Node=_Node)
    mod("std_msgs", msg=None)
    mod("std_msgs.msg", String=_Message)
    mod("geometry_msgs")
    mod(
        "geometry_msgs.msg",
        PoseStamped=type("PoseStamped", (_Message,), {}),
        PoseWithCovarianceStamped=type("PoseWithCovarianceStamped", (_Message,), {}),
    )
    mod("nav_msgs")
    mod("nav_msgs.msg", Odometry=type("Odometry", (_Message,), {}))
    mod("control_msgs")
    mod("control_msgs.action", GripperCommand=_Message)
    mod("nav2_msgs")
    mod("nav2_msgs.action", NavigateToPose=_Message)
    return mods


def _load_bridge() -> Any:
    path = ROS2_ROOT / "examples" / "gemini_er2_bridge.py"
    with mock.patch.dict(sys.modules, _fake_ros()):
        spec = importlib.util.spec_from_file_location("gemini_er2_bridge_under_test", path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


def _signer() -> Any:
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=kp.did), kp


def _pose(x: float, y: float, *, stamp: float, frame: str = "map") -> Any:
    sec = int(stamp)
    header = types.SimpleNamespace(
        stamp=types.SimpleNamespace(sec=sec, nanosec=int(round((stamp - sec) * 1e9))),
        frame_id=frame,
    )
    position = types.SimpleNamespace(x=x, y=y, z=0.0)
    return types.SimpleNamespace(
        header=header, pose=types.SimpleNamespace(pose=types.SimpleNamespace(position=position))
    )


class TestEr2BridgePose(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_bridge()

    def setUp(self) -> None:
        _Node.now = 100.0
        _ActionClient.goals = []
        operator, op_kp = _signer()
        self.robot, _ = _signer()
        grant = issue_robot_grant(
            operator,
            robot=self.robot.get_did(),
            tools=["navigate"],
            area={"type": "box", "minM": [0, 0, -1], "maxM": [5, 5, 1]},
            limits={"maxForceN": 10.0, "maxSpeedMps": 1.0},
            valid_seconds=3600,
        )
        trust = {operator.get_did(): op_kp.public_key_jwk}
        self.config = {"grant": grant, "trust": trust, "approvers": trust}
        self.bridge = self.mod.Er2Bridge(
            self.robot.get_did(), None, trust, {}, [], grant, self.config
        )
        self.tmp = tempfile.TemporaryDirectory(prefix="vouch-er2-")
        self.config["trail"] = str(Path(self.tmp.name) / "trail.jsonl")
        self.tools = self.mod.guard_bridge_tools(self.bridge, self.robot, self.config, None)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _pose_in(self, *args: Any, **kw: Any) -> None:
        _kind, callback = self.bridge.subscriptions["amcl_pose"]
        callback(_pose(*args, **kw))

    def _navigate(self, cid: str) -> Dict[str, Any]:
        return self.tools.call("navigate", {"x": 1.0, "y": 1.0}, call_id=cid)

    def test_no_motion_until_a_fresh_pose_arrives(self) -> None:
        self.assertIn("error", self._navigate("n1"))
        self.assertEqual(_ActionClient.goals, [])
        self._pose_in(1.0, 1.0, stamp=100.0)
        self.assertNotIn("error", self._navigate("n2"))
        self.assertEqual(len(_ActionClient.goals), 1)

    def test_a_stale_pose_stops_motion(self) -> None:
        self._pose_in(1.0, 1.0, stamp=100.0)
        _Node.now = 101.0
        self.assertIn("error", self._navigate("n3"))
        self.assertEqual(_ActionClient.goals, [])

    def test_a_late_or_other_frame_pose_never_counts(self) -> None:
        self._pose_in(1.0, 1.0, stamp=97.0)  # measured 3 s ago
        self._pose_in(1.0, 1.0, stamp=100.0, frame="odom")
        self.assertIn("error", self._navigate("n4"))
        self.assertEqual(_ActionClient.goals, [])

    def test_arriving_at_a_goal_does_not_set_the_position(self) -> None:
        self._pose_in(1.0, 1.0, stamp=100.0)
        self.assertNotIn("error", self._navigate("n5"))
        # Only a new pose says where the robot is: once the last one is stale,
        # the next goal is refused even though the last one arrived.
        _Node.now = 100.6
        self.assertIn("error", self.tools.call("navigate", {"x": 2.0, "y": 2.0}, call_id="n6"))
        self.assertEqual(len(_ActionClient.goals), 1)

    def test_the_pose_source_is_configurable(self) -> None:
        bridge = self.mod.Er2Bridge(
            self.robot.get_did(),
            None,
            self.config["trust"],
            {},
            [],
            self.config["grant"],
            {"poseTopic": "odom", "poseType": "odometry", "poseFrame": "odom"},
        )
        kind, _ = bridge.subscriptions["odom"]
        self.assertEqual(kind.__name__, "Odometry")
        self.assertEqual(bridge.pose.frame, "odom")
        with self.assertRaises(ValueError):
            self.mod.Er2Bridge(
                self.robot.get_did(),
                None,
                self.config["trust"],
                {},
                [],
                self.config["grant"],
                {"poseType": "tf"},
            )


if __name__ == "__main__":
    unittest.main()
