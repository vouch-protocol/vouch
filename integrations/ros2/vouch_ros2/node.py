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
``vouch_action_gate``: the ROS 2 node that sits between planner and actuators.

By default each proposed action must arrive as a signed action request (a
Vouch credential from a trusted planner); see ``vouch_ros2.core.RequestVerifier``.

Every message this node handles is a ``std_msgs/String`` carrying JSON, so the
package stays a pure ``ament_python`` build with no ``rosidl`` message
generation and no ``ament_cmake`` dependency. Point it at whatever your planner
already publishes by remapping topics; the payload shape is documented in the
package README.

The node owns no policy. It reads parameters, hands them to
:func:`vouch_ros2.params.core_from_params`, and for each incoming message asks
:class:`vouch_ros2.core.ActionGateCore` for a decision:

  * allowed -> republished on ``allowed_action_topic`` (the actuator side)
  * denied  -> the reasons go out on ``denial_topic``; nothing reaches actuators

rclpy is imported guarded so ``import vouch_ros2`` works on a machine with no
ROS installed and the core stays unit testable.
"""

from __future__ import annotations

import json
from typing import Any, Optional

from .core import ActionGateError, Decision, shown
from .params import core_from_params, PARAMETERS

try:  # pragma: no cover - exercised only where ROS 2 is installed
    import rclpy
    from rclpy.logging import get_logger as _ros_logger
    from rclpy.node import Node as _RclpyNode
    from rclpy.qos import DurabilityPolicy, HistoryPolicy, QoSProfile, ReliabilityPolicy
    from std_msgs.msg import String

    try:
        from rclpy.executors import ExternalShutdownException as _ExternalShutdown
    except ImportError:  # older rclpy: Ctrl-C arrives as KeyboardInterrupt only
        _ExternalShutdown = KeyboardInterrupt  # type: ignore[assignment,misc]

    ROS_AVAILABLE = True
    ROS_IMPORT_ERROR: Optional[BaseException] = None
except ImportError as exc:  # pragma: no cover - the no-ROS path taken by tests
    rclpy = None  # type: ignore[assignment]
    _ros_logger = None  # type: ignore[assignment]
    _ExternalShutdown = KeyboardInterrupt  # type: ignore[assignment,misc]
    String = None  # type: ignore[assignment]
    DurabilityPolicy = HistoryPolicy = QoSProfile = ReliabilityPolicy = None  # type: ignore
    _RclpyNode = object  # type: ignore[assignment,misc]
    ROS_AVAILABLE = False
    ROS_IMPORT_ERROR = exc

NODE_NAME = 'vouch_action_gate'

_NO_ROS_HELP = (
    'rclpy is not importable, so the Vouch action gate cannot run as a ROS 2 node. '
    'Source a ROS 2 Jazzy install first (`source /opt/ros/jazzy/setup.bash`). '
    'The gating, provenance and black-box logic in vouch_ros2.core needs no ROS '
    'and can be used directly from plain Python.'
)


def decision_log_line(decision: Decision) -> str:
    """
    Return the one log line for a decision.

    The task, action id, request id and reasons come from the caller, so each is
    shown only as plain printable text of bounded length (see
    :func:`vouch_ros2.core.shown`): a message can never write a second log line.
    """
    what = decision.action.task or decision.action.action_id
    if decision.allowed:
        return f'ALLOW {shown(what) or "-"}'
    what = what or decision.request_id
    reasons = '; '.join(shown(reason, 512) or '' for reason in decision.reasons)
    return f'DENY {shown(what) or "-"}: {reasons}'


def require_ros() -> None:
    """Raise a helpful error when rclpy is missing."""
    if not ROS_AVAILABLE:
        raise ImportError(_NO_ROS_HELP) from ROS_IMPORT_ERROR


def _latched_qos(depth: int = 1) -> Any:
    """Transient-local QoS so a late subscriber still receives the attestation."""
    return QoSProfile(
        depth=depth,
        history=HistoryPolicy.KEEP_LAST,
        reliability=ReliabilityPolicy.RELIABLE,
        durability=DurabilityPolicy.TRANSIENT_LOCAL,
    )


class VouchActionGate(_RclpyNode):
    """Gates planner-proposed actions against a signed PhysicalCapabilityScope."""

    def __init__(self, **node_kwargs: Any) -> None:
        require_ros()
        super().__init__(NODE_NAME, **node_kwargs)

        for name, default in PARAMETERS:
            self.declare_parameter(name, default)
        params = {name: self.get_parameter(name).value for name, _ in PARAMETERS}

        self.core, info = core_from_params(params, clock=self._clock_hm)
        for warning in info['warnings']:
            self.get_logger().warning(warning)
        verifier = self.core.request_verifier
        trusted = sorted(verifier.trusted) if verifier is not None else []
        operators = sorted(verifier.operators) if verifier is not None else []
        self.get_logger().info(
            f'vouch action gate armed: did={info["did"]} scope={json.dumps(info["scope"])} '
            f'provenance_verified={self.core.provenance_verified} '
            f'signed_requests={"required" if verifier is not None else "off"} '
            f'trusted_planners={trusted} trusted_operators={operators}'
        )

        depth = int(params['queue_depth'])
        self._allowed_pub = self.create_publisher(String, params['allowed_action_topic'], depth)
        self._denial_pub = self.create_publisher(String, params['denial_topic'], depth)
        self._provenance_pub = self.create_publisher(
            String, params['provenance_topic'], _latched_qos()
        )
        self._head_pub = self.create_publisher(
            String, params['blackbox_head_topic'], _latched_qos()
        )
        self._subscription = self.create_subscription(
            String, params['proposed_action_topic'], self.on_proposed_action, depth
        )

        # Publish the startup attestation once, latched, so anything that joins
        # the graph later can still see what model this robot is running.
        self._provenance_pub.publish(String(data=json.dumps(self.core.provenance)))
        self._publish_head()

        self.get_logger().info(
            f'gating {params["proposed_action_topic"]} -> {params["allowed_action_topic"]} '
            f'(denials on {params["denial_topic"]})'
        )

    # -- callbacks ---------------------------------------------------------

    def on_proposed_action(self, msg: Any) -> None:
        """Gate one proposed action. Only allowed actions reach the actuators."""
        try:
            decision = self.core.evaluate(msg.data)
        except Exception as exc:  # noqa: BLE001 - a bad payload must never actuate
            reason = f'unparsable_action: {type(exc).__name__}'
            self.get_logger().error(f'rejecting unparsable proposed action: {reason}')
            self._denial_pub.publish(String(data=json.dumps({'reasons': [reason]})))
            return
        self._publish_decision(decision)

    def _publish_decision(self, decision: Decision) -> None:
        if decision.allowed:
            self._allowed_pub.publish(String(data=json.dumps(decision.actuator_payload())))
            self.get_logger().info(decision_log_line(decision))
        else:
            self._denial_pub.publish(String(data=json.dumps(decision.denial_payload())))
            self.get_logger().warning(decision_log_line(decision))
        self._publish_head()

    def _publish_head(self) -> None:
        counts = self.core.counts()
        self._head_pub.publish(
            String(
                data=json.dumps(
                    {
                        'head': self.core.head(),
                        'entries': self.core.entry_count(),
                        'allowed': counts['allowed'],
                        'denied': counts['denied'],
                    }
                )
            )
        )

    def _clock_hm(self) -> str:
        """
        Return "HH:MM" UTC from the wall clock, for shift-window checks.

        Never the ROS clock: with use_sim_time it follows /clock, which any
        node on the graph can publish, so a shift window would be whatever
        time that node says.
        """
        import datetime

        return datetime.datetime.now(datetime.timezone.utc).strftime('%H:%M')

    def report_on_shutdown(self) -> None:
        """Log the final black-box state so an operator sees the chain verdict."""
        self.core.flush()
        chain_ok, error = self.core.verify_chain()
        counts = self.core.counts()
        self.get_logger().info(
            f'black box: entries={self.core.entry_count()} allowed={counts["allowed"]} '
            f'denied={counts["denied"]} chain_verifies={chain_ok}'
            + (f' ({error})' if error else '')
        )


def main(args: Optional[list] = None) -> None:
    """Console entry point (``ros2 run vouch_ros2 vouch_action_gate``)."""
    require_ros()
    rclpy.init(args=args)
    try:
        node = VouchActionGate()
    except ActionGateError as exc:
        # A gate that cannot arm must not run: say why, and exit non-zero.
        _ros_logger(NODE_NAME).fatal(f'refusing to start: {exc}')
        if rclpy.ok():
            rclpy.shutdown()
        raise SystemExit(1) from None
    try:
        rclpy.spin(node)
    except (KeyboardInterrupt, _ExternalShutdown):
        pass
    finally:
        node.report_on_shutdown()
        node.core.close()
        node.destroy_node()
        if rclpy.ok():
            rclpy.shutdown()


__all__ = [
    'NODE_NAME',
    'ROS_AVAILABLE',
    'VouchActionGate',
    'decision_log_line',
    'main',
    'require_ros',
]


if __name__ == '__main__':
    main()
