# Copyright 2026 Vouch Protocol Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Gate ROS 2 ``geometry_msgs/msg/Twist`` velocity commands on ``/cmd_vel``.

This is a generic ROS 2 example (not tied to any single model or MCP server).
An upstream planner or tool runner proposes a planar drive command
``drive(vx, vy, wz=0.0)`` in meters per second and radians per second. Before
any ``Twist`` message reaches ``/cmd_vel``, Vouch Protocol checks the call
against the robot's signed grant:

  * the grant is signed by a trusted operator, in window, and not revoked;
  * no emergency stop from a trusted stop authority is active;
  * a fresh pose of the robot has arrived (``nav_msgs/msg/Odometry`` on
    ``odom`` by default), and that position is inside the signed work area;
  * the linear speed vector ``hypot(vx, vy)`` fits ``maxSpeedMps`` (and
    ``maxSpeedNearHumansMps`` whenever ``near_humans`` is true or unknown);
  * every decision is written to a hash-chained audit trail.

If a call is refused, no ``Twist`` message is published on ``/cmd_vel``.

Until the first pose arrives, and whenever the last one is older than
``maxPoseAgeSeconds`` by its own ``header.stamp``, every drive call is
refused. A pose stamped ahead of this node's clock, or in a frame other than
``poseFrame`` (the frame the signed work area is drawn in), is dropped.

Emergency stops on ``vouch/emergency_stop`` are kept once each, only while
they apply to this robot and are in date, and at most ``maxStops`` of them.
Status lists on ``vouch/status_list`` are kept only when the issuer whose
grant points at that list signed them, and only when they are not dated ahead
of this node's clock. A list never replaces one with a later ``validFrom``.

Vouch Protocol is the permission and record layer. It is not collision
avoidance and not a safety-rated velocity controller: keep the robot's own
emergency stop, velocity smoother, and safety controller in place.

    python3 cmd_vel_twist_gate.py --config twist_gate.json < calls.jsonl

``twist_gate.json`` holds ``robotDid``, ``robotPrivateKey``, ``grant`` (from
``issue_robot_grant``), and ``trust`` (``{operator_did: public_key}``). It may
also hold ``stopAuthorities``, ``fleet``, ``trail``, ``cmdVelTopic`` (default
``cmd_vel``), ``maxAngularRadPerSec`` (default ``2.0``), ``poseTopic``
(default ``odom``), ``poseType`` (``odometry``, ``pose_stamped`` or
``pose_with_covariance_stamped``; default ``odometry``),
``poseFrame`` (default ``odom``, the frame an ``odom`` Odometry reports in:
set it to the frame of the work area), ``maxPoseAgeSeconds`` (default
``0.5``), and ``maxStops`` (default ``64``).
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence

from vouch import Signer
from vouch.integrations.gemini_robotics import guard_robot_tools, robot_tool
from vouch_ros2.standing import (
    DEFAULT_MAX_POSE_AGE_SECONDS,
    DEFAULT_MAX_STOPS,
    DEFAULT_POSE_TYPE,
    POSE_TYPES,
    PoseTracker,
    status_list_owners,
    StatusListBook,
    StopBook,
    update_from,
)

DEFAULT_CMD_VEL_TOPIC = 'cmd_vel'
DEFAULT_MAX_ANGULAR_RAD_PER_SEC = 2.0
DEFAULT_POSE_TOPIC = 'odom'
DEFAULT_POSE_FRAME = 'odom'


def build_twist_guard(
    *,
    robot: Signer,
    grant: Dict[str, Any],
    trust: Dict[str, Any],
    publish_twist: Callable[[float, float, float], None],
    where: Callable[[], Sequence[float]],
    near_humans: Callable[[], Optional[bool]],
    max_angular_rad_per_sec: float = DEFAULT_MAX_ANGULAR_RAD_PER_SEC,
    stops: Optional[Callable[[], List[Dict[str, Any]]]] = None,
    stop_authorities: Optional[Dict[str, Any]] = None,
    fleet: Optional[Sequence[str]] = None,
    status_lists: Optional[Callable[[str], Dict[str, Any]]] = None,
    trail: Optional[str] = None,
    repeat_window_seconds: Optional[float] = None,
) -> Any:
    """
    Build a guarded ``drive(vx, vy, wz=0.0)`` tool that forwards to ``publish_twist``.

    Kept free of ``rclpy`` so the gating behavior can be tested without a ROS 2
    installation. ``publish_twist`` is called only after the grant, work area,
    linear speed magnitude, emergency stop, status list, and angular rate checks
    all pass.
    """
    if (
        isinstance(max_angular_rad_per_sec, bool)
        or not isinstance(max_angular_rad_per_sec, (int, float))
        or not math.isfinite(float(max_angular_rad_per_sec))
        or float(max_angular_rad_per_sec) < 0.0
    ):
        raise ValueError('max_angular_rad_per_sec must be a finite number >= 0')
    angular_cap = float(max_angular_rad_per_sec)

    @robot_tool(force=0, speed=('vx', 'vy'))
    def drive(vx: float, vy: float = 0.0, wz: float = 0.0) -> str:
        """Publish a planar Twist command (vx, vy in m/s, wz in rad/s)."""
        for name, value in (('vx', vx), ('vy', vy), ('wz', wz)):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f'{name} must be a finite number')
            if not math.isfinite(float(value)):
                raise ValueError(f'{name} must be a finite number')
        if abs(float(wz)) > angular_cap:
            raise ValueError(
                f'angular velocity |wz|={abs(float(wz)):.3f} rad/s exceeds '
                f'limit {angular_cap:.3f} rad/s'
            )
        publish_twist(float(vx), float(vy), float(wz))
        return f'published Twist(vx={float(vx)}, vy={float(vy)}, wz={float(wz)})'

    kwargs: Dict[str, Any] = {
        'robot': robot,
        'grant': grant,
        'trust': trust,
        'where': where,
        'near_humans': near_humans,
        'trail': trail,
    }
    if stops is not None and stop_authorities:
        kwargs['stops'] = stops
        kwargs['stop_authorities'] = stop_authorities
        if fleet:
            kwargs['fleet'] = list(fleet)
    if status_lists is not None:
        kwargs['status_lists'] = status_lists
    if repeat_window_seconds is not None:
        kwargs['repeat_window_seconds'] = repeat_window_seconds

    return guard_robot_tools([drive], **kwargs)


def _pose_message_class(pose_type: str) -> Any:  # pragma: no cover - requires ROS 2
    if pose_type == 'odometry':
        from nav_msgs.msg import Odometry

        return Odometry
    if pose_type == 'pose_stamped':
        from geometry_msgs.msg import PoseStamped

        return PoseStamped
    from geometry_msgs.msg import PoseWithCovarianceStamped

    return PoseWithCovarianceStamped


def _run_ros_node(config: Dict[str, Any]) -> None:  # pragma: no cover - requires ROS 2
    from geometry_msgs.msg import Twist
    import rclpy
    from rclpy.executors import MultiThreadedExecutor
    from rclpy.node import Node
    from std_msgs.msg import String

    class TwistGateNode(Node):
        """ROS 2 node that forwards checked drive calls as ``geometry_msgs/Twist``."""

        def __init__(self) -> None:
            super().__init__('vouch_cmd_vel_twist_gate')
            self._lock = threading.Lock()
            self.stop_authorities = config.get('stopAuthorities') or {}
            self.stops = StopBook(
                authorities=self.stop_authorities,
                targets=[config['robotDid']] + list(config.get('fleet') or []),
                max_stops=int(config.get('maxStops', DEFAULT_MAX_STOPS)),
            )
            self.status_lists = StatusListBook(
                trust=config['trust'], owners=status_list_owners(config['grant'])
            )
            # The node's own clock, so a robot on simulated time works too.
            self.pose = PoseTracker(
                float(config.get('maxPoseAgeSeconds', DEFAULT_MAX_POSE_AGE_SECONDS)),
                frame=config.get('poseFrame', DEFAULT_POSE_FRAME),
                clock=lambda: self.get_clock().now().nanoseconds / 1e9,
            )
            self.pose_type = config.get('poseType', DEFAULT_POSE_TYPE)
            if self.pose_type not in POSE_TYPES:
                raise ValueError(f'poseType must be one of {", ".join(POSE_TYPES)}')
            self.person_near: Optional[bool] = None
            topic = config.get('cmdVelTopic', DEFAULT_CMD_VEL_TOPIC)
            self.cmd_vel = self.create_publisher(Twist, topic, 10)
            self.create_subscription(
                _pose_message_class(self.pose_type),
                config.get('poseTopic', DEFAULT_POSE_TOPIC),
                self._on_pose,
                10,
            )
            self.create_subscription(String, 'vouch/emergency_stop', self._on_stop, 10)
            self.create_subscription(String, 'vouch/status_list', self._on_status_list, 10)

        def publish_twist(self, vx: float, vy: float, wz: float) -> None:
            """Publish a planar ``geometry_msgs/Twist`` on the configured topic."""
            msg = Twist()
            msg.linear.x = vx
            msg.linear.y = vy
            msg.angular.z = wz
            self.cmd_vel.publish(msg)

        def current_position(self) -> List[float]:
            """Return the robot's fresh position, or raise when it is missing or stale."""
            return self.pose.current()

        def _on_pose(self, msg: Any) -> None:
            if not update_from(self.pose, msg, self.pose_type):
                self.get_logger().warning(
                    'dropped a pose that is stale, stamped ahead, in another frame, or unreadable'
                )

        def current_near_humans(self) -> Optional[bool]:
            """Return whether a person is nearby (None fails safe to near-human cap)."""
            with self._lock:
                return self.person_near

        def current_stops(self) -> List[Dict[str, Any]]:
            """Return the verified emergency stops still in date."""
            return self.stops.active()

        def get_status_list(self, url: str) -> Dict[str, Any]:
            """Return the newest signed status list for ``url`` or raise KeyError."""
            return self.status_lists.get(url)

        def _on_stop(self, msg: Any) -> None:
            try:
                stop = json.loads(msg.data)
            except (ValueError, TypeError):
                return
            if self.stops.add(stop):
                self.get_logger().warning('emergency stop active: refusing drive calls')

        def _on_status_list(self, msg: Any) -> None:
            try:
                status_list = json.loads(msg.data)
            except (ValueError, TypeError):
                self.get_logger().warning('dropped an unreadable status list')
                return
            if not isinstance(status_list, dict):
                self.get_logger().warning('dropped a non-object status list')
                return
            if not self.status_lists.offer(status_list):
                self.get_logger().warning(
                    'dropped a status list that is unsigned, untrusted, or not newer'
                )

    rclpy.init()
    node = TwistGateNode()
    executor = MultiThreadedExecutor()
    executor.add_node(node)
    spinner = threading.Thread(target=executor.spin, daemon=True)
    spinner.start()

    robot = Signer(private_key=config['robotPrivateKey'], did=config['robotDid'])
    guarded = build_twist_guard(
        robot=robot,
        grant=config['grant'],
        trust=config['trust'],
        publish_twist=node.publish_twist,
        where=node.current_position,
        near_humans=node.current_near_humans,
        max_angular_rad_per_sec=float(
            config.get('maxAngularRadPerSec', DEFAULT_MAX_ANGULAR_RAD_PER_SEC)
        ),
        stops=node.current_stops if node.stop_authorities else None,
        stop_authorities=node.stop_authorities or None,
        fleet=config.get('fleet'),
        status_lists=node.get_status_list,
        trail=config.get('trail'),
    )

    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                call = json.loads(line)
            except ValueError as exc:
                print(json.dumps({'error': f'invalid JSON call: {exc}'}), flush=True)
                continue
            if not isinstance(call, dict):
                print(json.dumps({'error': 'call must be a JSON object'}), flush=True)
                continue
            response = guarded.call(
                call.get('name'),
                call.get('args'),
                call_id=call.get('id'),
            )
            print(json.dumps(response), flush=True)
    finally:
        executor.shutdown()
        node.destroy_node()
        rclpy.shutdown()


def main(argv: Optional[List[str]] = None) -> None:  # pragma: no cover - CLI entry
    """Run the ``/cmd_vel`` Twist gate reading JSON calls from stdin."""
    parser = argparse.ArgumentParser(description='Gate ROS 2 /cmd_vel Twist calls.')
    parser.add_argument('--config', required=True, help='JSON config file path')
    args = parser.parse_args(argv)
    with open(args.config, encoding='utf-8') as handle:
        config = json.load(handle)
    _run_ros_node(config)


if __name__ == '__main__':  # pragma: no cover - CLI entry
    main()
