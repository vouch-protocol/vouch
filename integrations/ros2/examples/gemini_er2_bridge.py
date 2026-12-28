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
Gemini Robotics-ER 2 to ROS 2: check each function call, then send it as an action.

ER 2 asks for ``navigate(x, y)`` or ``grip(force_n)``. Each call goes through
the Vouch Protocol check first (the robot's signed grant, work area and
limits, and a person's approval for ``grip``). Only an allowed call becomes a
ROS 2 action goal:

  * ``navigate`` -> ``nav2_msgs/action/NavigateToPose`` on ``navigate_to_pose``;
  * ``grip`` -> ``control_msgs/action/GripperCommand`` on ``gripper_cmd``
    (``max_effort`` is the force).

A refused call sends no goal. Function calls come in as JSON lines on stdin,
one per line: ``{"id": "c1", "name": "navigate", "args": {"x": 1, "y": 2}}``.
Each answer goes out as a JSON line on stdout, ready to hand back to ER 2 as
the function response. A grip publishes its approval request on
``vouch/approval_request`` and waits for a signed approval on
``vouch/approval``.

    python3 gemini_er2_bridge.py --config bridge.json < calls.jsonl

``bridge.json`` holds ``robotDid`` and ``robotKey`` (the robot's DID and
private JWK), ``grant`` (from
``issue_robot_grant``), ``trust`` and ``approvers`` (``{did: public key}``).
"""

import argparse
import json
import sys
import threading

from control_msgs.action import GripperCommand
from nav2_msgs.action import NavigateToPose
import rclpy
from rclpy.action import ActionClient
from rclpy.executors import MultiThreadedExecutor
from rclpy.node import Node
from std_msgs.msg import String
from vouch import Signer
from vouch.integrations.gemini_robotics import guard_robot_tools, robot_tool

GOAL_SECONDS = 60.0
APPROVAL_SECONDS = 120.0


def _wait(future, seconds):
    """Wait for an rclpy future that the executor thread completes."""
    done = threading.Event()
    future.add_done_callback(lambda _: done.set())
    if not done.wait(seconds):
        raise TimeoutError('the action server did not answer in time')
    return future.result()


class Er2Bridge(Node):
    """Turns checked ER 2 function calls into ROS 2 action goals."""

    def __init__(self):
        super().__init__('vouch_er2_bridge')
        self.nav = ActionClient(self, NavigateToPose, 'navigate_to_pose')
        self.gripper = ActionClient(self, GripperCommand, 'gripper_cmd')
        self.requests = self.create_publisher(String, 'vouch/approval_request', 10)
        self.create_subscription(String, 'vouch/approval', self._on_approval, 10)
        self.position = [0.0, 0.0, 0.0]
        self._approvals = {}
        self._arrived = threading.Condition()

    def _send(self, client, goal):
        if not client.wait_for_server(timeout_sec=5.0):
            raise RuntimeError('the action server is not running')
        handle = _wait(client.send_goal_async(goal), GOAL_SECONDS)
        if not handle.accepted:
            raise RuntimeError('the action server did not accept the goal')
        return _wait(handle.get_result_async(), GOAL_SECONDS)

    def tools(self):
        """Return the robot's tools, as ER 2 sees them."""

        @robot_tool(force=0, speed=0)
        def navigate(x: float, y: float, z: float = 0.0) -> str:
            """Drive the base to the point (x, y) on the map, in meters."""
            goal = NavigateToPose.Goal()
            goal.pose.header.frame_id = 'map'
            goal.pose.pose.position.x = float(x)
            goal.pose.pose.position.y = float(y)
            goal.pose.pose.orientation.w = 1.0
            self._send(self.nav, goal)
            self.position = [float(x), float(y), float(z)]
            return f'arrived at ({x}, {y})'

        @robot_tool(speed=0, needs_approval=True)
        def grip(force_n: float) -> str:
            """Close the gripper with force_n newtons."""
            goal = GripperCommand.Goal()
            goal.command.position = 0.0
            goal.command.max_effort = float(force_n)
            result = self._send(self.gripper, goal).result
            return 'holding' if result.stalled or result.reached_goal else 'closed on nothing'

        return [navigate, grip]

    def _on_approval(self, msg):
        try:
            approval = json.loads(msg.data)
            action_id = approval['credentialSubject']['actionId']
        except (ValueError, KeyError, TypeError):
            return
        with self._arrived:
            self._approvals.setdefault(action_id, []).append(approval)
            self._arrived.notify_all()

    def approve(self, request):
        """Ask on vouch/approval_request, and wait for approvals of this call."""
        asked = {
            'actionId': request.action_id,
            'robotDid': request.robot_did,
            'tool': request.tool,
            'arguments': request.arguments,
        }
        self.requests.publish(String(data=json.dumps(asked)))
        with self._arrived:
            # The guard stops waiting first and refuses; this only frees the thread.
            arrived = self._arrived.wait_for(
                lambda: request.action_id in self._approvals, timeout=APPROVAL_SECONDS + 5
            )
            return self._approvals.pop(request.action_id) if arrived else None


def main():
    """Read ER 2 function calls on stdin and answer each on stdout."""
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument('--config', required=True, help='bridge.json')
    args = parser.parse_args()
    with open(args.config, encoding='utf-8') as f:
        config = json.load(f)
    key = config['robotKey']
    robot = Signer(private_key=json.dumps(key), did=config['robotDid'])

    rclpy.init()
    bridge = Er2Bridge()
    executor = MultiThreadedExecutor()
    executor.add_node(bridge)
    threading.Thread(target=executor.spin, daemon=True).start()
    robot_tools = guard_robot_tools(
        bridge.tools(),
        robot=robot,
        grant=config['grant'],
        trust=config['trust'],
        where=lambda: bridge.position,
        approve=bridge.approve,
        approvers=config['approvers'],
        approval_timeout=APPROVAL_SECONDS,
        trail=config.get('trail', 'er2-bridge-audit.jsonl'),
    )
    try:
        for line in sys.stdin:
            if not line.strip():
                continue
            call = json.loads(line)
            response = robot_tools.call(call.get('name'), call.get('args'), call_id=call.get('id'))
            answer = {'id': call.get('id'), 'name': call.get('name'), 'response': response}
            print(json.dumps(answer), flush=True)
    finally:
        executor.shutdown()
        bridge.destroy_node()
        rclpy.shutdown()


if __name__ == '__main__':
    main()
