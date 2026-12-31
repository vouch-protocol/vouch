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
``vouch/approval``. A line ``{"supersede": true}`` (send it when the app gives
ER 2 new text or speech, or reconnects) drops any call still waiting, so a
late approval never moves the robot.

``run_instruction(instruction)`` hands a plain-language step to the robot's
own controller (a vision-language-action model node). That takes two layers:

  * the model side: the call is checked like any other, then signed together
    with the robot's work area and limits. The bridge publishes the
    instruction and that signed order on ``vouch/instruction``;
  * the robot side: the controller asks to move by publishing each motor
    command on ``vouch/motor_command_request``. The bridge checks it against
    the signed order with ``check_motor_command`` and passes it on to
    ``vouch/motor_command`` only when it fits. A command that does not fit is
    dropped and logged.

Because ``grip`` needs a person's approval, the signed order also limits a
hand-off step to what ``navigate`` may do: no force, and at most
``navigate``'s speed. So a grip asked for through ``run_instruction`` is
refused. Each motor command must carry ``force_n`` and ``speed_mps``. A
command that leaves one out is dropped.

Emergency stops come in on ``vouch/emergency_stop`` and signed status lists on
``vouch/status_list`` (each as JSON text). A stop from a stop authority halts
every call and every motor command, including those of an order that was
already signed. A revoked grant does the same, and so does a grant whose
status list has not arrived. Each stop is kept once, while it is in date. A
status list is kept only when a trusted issuer signed it, and an older list
never replaces a newer one.

A line ``{"peerMessage": {...}}`` on stdin is a signed message from another
robot (``robot_peer_message``). Its text is printed as ``{"peerText": ...}``
only when it checks out. Messages already read are kept in a file
(``peerReplayStore``), so one sent again after a restart is still dropped.

Vouch Protocol is the permission and record layer. It is not collision
avoidance and not a safety-rated controller: keep the robot's own emergency
stop and safety controller in place.

    python3 gemini_er2_bridge.py --config bridge.json < calls.jsonl

``bridge.json`` holds ``robotDid`` and ``robotPrivateKey`` (the robot's DID
and private JWK), ``robotMldsaPublicKey`` and ``robotMldsaSecretKey`` (the
robot's ML-DSA key pair, standard base64), ``grant`` (from
``issue_robot_grant``, best with ``needs_approval=["grip"]`` so the grant
itself says a grip needs a person), and ``trust`` and ``approvers``. Every credential
carries two signatures, Ed25519 and ML-DSA, so ``trust`` and ``approvers``
pin both keys of each DID, as a policy's ``trust.keys`` does:
``{did: {"ed25519": Multikey, "mldsa": Multikey}}``. It may also hold
``stopAuthorities`` and ``peers`` (pins the same way), ``fleet`` (names a
stop may use for this robot), ``trail`` and ``peerReplayStore`` (file
paths), and where the robot's pose comes from: ``poseTopic`` (default
``amcl_pose``), ``poseType`` (``pose_with_covariance_stamped`` by default,
or ``odometry`` or ``pose_stamped``), ``poseFrame`` (default ``map``, the
frame of the navigate goals: set it to the frame the work area is drawn in)
and ``maxPoseAgeSeconds`` (default ``0.5``).

The robot's position comes from that live pose. Until a fresh pose arrives,
and whenever the last one is older than ``maxPoseAgeSeconds`` by its own
``header.stamp``, every call that moves the robot is refused. A pose in
another frame, or stamped ahead of the node's clock, is dropped.
"""

import argparse
import base64
import json
import sys
import threading

from control_msgs.action import GripperCommand
from nav2_msgs.action import NavigateToPose
import rclpy
from rclpy.action import ActionClient
from rclpy.executors import MultiThreadedExecutor
from rclpy.node import Node
from geometry_msgs.msg import PoseStamped, PoseWithCovarianceStamped
from nav_msgs.msg import Odometry
from std_msgs.msg import String
from vouch import Signer
from vouch.integrations.gemini_robotics import (
    check_motor_command,
    current_robot_order,
    guard_robot_tools,
    robot_tool,
)
from vouch_ros2.replaystore import FileReplayStore
from vouch_ros2.standing import (
    DEFAULT_MAX_POSE_AGE_SECONDS,
    POSE_TYPES,
    PoseTracker,
    status_list_owners,
    StatusListBook,
    StopBook,
    update_from,
)

GOAL_SECONDS = 60.0
APPROVAL_SECONDS = 120.0
# The top speed of the base, in m/s. Keep it the same as max_vel_x in the Nav2
# controller, so the speed the check sees is the speed the base drives at.
NAV_MAX_SPEED_MPS = 0.5
# Where the robot is, by default: the localizer's pose in the map frame, the
# frame the navigate goals and the signed work area use.
DEFAULT_POSE_TOPIC = 'amcl_pose'
DEFAULT_POSE_TYPE = 'pose_with_covariance_stamped'
DEFAULT_POSE_FRAME = 'map'
POSE_MESSAGES = {
    'odometry': Odometry,
    'pose_stamped': PoseStamped,
    'pose_with_covariance_stamped': PoseWithCovarianceStamped,
}


def _wait(future, seconds):
    """Wait for an rclpy future that the executor thread completes."""
    done = threading.Event()
    future.add_done_callback(lambda _: done.set())
    if not done.wait(seconds):
        raise TimeoutError('the action server did not answer in time')
    return future.result()


class Er2Bridge(Node):
    """Turns checked ER 2 function calls into ROS 2 action goals."""

    def __init__(self, robot_did, robot_key, trust, stop_authorities, fleet, grant, pose=None):
        super().__init__('vouch_er2_bridge')
        pose = pose or {}
        self.robot_did = robot_did
        self.robot_key = robot_key  # the robot's pin (both public keys), from this config
        self.trust = trust
        self.stop_authorities = stop_authorities
        self.fleet = fleet
        self.stops = StopBook(authorities=stop_authorities, targets=[robot_did, *fleet])
        self.status_lists = StatusListBook(trust=trust, owners=status_list_owners(grant))
        self.pose_type = pose.get('poseType', DEFAULT_POSE_TYPE)
        if self.pose_type not in POSE_TYPES:
            raise ValueError(f'poseType must be one of {", ".join(POSE_TYPES)}')
        # Measured on the node's own clock, so simulated time works too.
        self.pose = PoseTracker(
            float(pose.get('maxPoseAgeSeconds', DEFAULT_MAX_POSE_AGE_SECONDS)),
            frame=pose.get('poseFrame', DEFAULT_POSE_FRAME),
            clock=lambda: self.get_clock().now().nanoseconds / 1e9,
        )
        self.create_subscription(
            POSE_MESSAGES[self.pose_type],
            pose.get('poseTopic', DEFAULT_POSE_TOPIC),
            self._on_pose,
            10,
        )
        self.nav = ActionClient(self, NavigateToPose, 'navigate_to_pose')
        self.gripper = ActionClient(self, GripperCommand, 'gripper_cmd')
        self.requests = self.create_publisher(String, 'vouch/approval_request', 10)
        self.instructions = self.create_publisher(String, 'vouch/instruction', 10)
        self.motors = self.create_publisher(String, 'vouch/motor_command', 10)
        self.create_subscription(String, 'vouch/approval', self._on_approval, 10)
        self.create_subscription(String, 'vouch/motor_command_request', self._on_motor_command, 10)
        self.create_subscription(String, 'vouch/emergency_stop', self._on_stop, 10)
        self.create_subscription(String, 'vouch/status_list', self._on_status_list, 10)
        self.order = None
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

        @robot_tool(force=0, speed=NAV_MAX_SPEED_MPS)
        def navigate(x: float, y: float, z: float = 0.0) -> str:
            """Drive the base to the point (x, y) on the map, in meters."""
            # The guard checks the goal against the work area. The robot must
            # also know where it is now: with no fresh pose, no goal is sent.
            self.current_position()
            goal = NavigateToPose.Goal()
            goal.pose.header.frame_id = 'map'
            goal.pose.pose.position.x = float(x)
            goal.pose.pose.position.y = float(y)
            goal.pose.pose.orientation.w = 1.0
            self._send(self.nav, goal)
            return f'arrived at ({x}, {y})'

        @robot_tool(speed=0, needs_approval=True)
        def grip(force_n: float) -> str:
            """Close the gripper with force_n newtons."""
            goal = GripperCommand.Goal()
            goal.command.position = 0.0
            goal.command.max_effort = float(force_n)
            result = self._send(self.gripper, goal).result
            return 'holding' if result.stalled or result.reached_goal else 'closed on nothing'

        @robot_tool(instruction='instruction')
        def run_instruction(instruction: str) -> str:
            """Hand one plain-language step to the robot's own controller."""
            self.order = current_robot_order()
            message = {'instruction': instruction, 'order': self.order}
            self.instructions.publish(String(data=json.dumps(message)))
            return 'the controller started the step'

        return [navigate, grip, run_instruction]

    def current_position(self):
        """Return where the robot is, from a fresh pose; raise when there is none."""
        return self.pose.current()

    def _on_pose(self, msg):
        """Keep a pose that is fresh by its stamp and in the work area's frame."""
        if not update_from(self.pose, msg, self.pose_type):
            self.get_logger().warning(
                'dropped a pose that is stale, stamped ahead, in another frame, or unreadable'
            )

    def read_stops(self):
        """Return the stops in force (the guard and the motor check read them)."""
        return self.stops.active()

    def read_status_list(self, url):
        """Return the signed status list for url (a KeyError refuses the call)."""
        return self.status_lists.get(url)

    def standing(self):
        """Return the stop and revocation options both checks share."""
        if not self.stop_authorities:
            return {'status_lists': self.read_status_list}
        return {
            'stops': self.read_stops,
            'stop_authorities': self.stop_authorities,
            'fleet': self.fleet,
            'status_lists': self.read_status_list,
        }

    def _on_stop(self, msg):
        """Keep a stop for this robot signed by a stop authority, once, while in date."""
        try:
            stop = json.loads(msg.data)
        except (ValueError, TypeError):
            return
        # A stop fails safe: one signed by a stop authority's Ed25519 key is
        # honored, with or without its ML-DSA proof.
        if self.stops.add(stop):
            self.get_logger().warning('emergency stop: every call and motor command is refused')

    def _on_status_list(self, msg):
        """Keep a status list only when a trusted issuer signed it and it is newer."""
        try:
            status_list = json.loads(msg.data)
        except (ValueError, TypeError):
            status_list = None
        if not self.status_lists.offer(status_list):
            self.get_logger().warning(
                'dropped a status list that is unsigned, untrusted, or older'
            )

    def _on_motor_command(self, msg):
        """Check one motor command from the controller against the signed order."""
        try:
            command = json.loads(msg.data)
            check = check_motor_command(
                self.order,
                robot=self.robot_did,
                robot_key=self.robot_key,
                trust=self.trust,
                point=command['point'],
                force_n=command.get('force_n'),
                speed_mps=command.get('speed_mps'),
                near_humans=command.get('near_humans'),
                zone=command.get('zone'),
                **self.standing(),
            )
        except (ValueError, KeyError, TypeError):
            self.get_logger().warning('dropped a motor command that could not be read')
            return
        if not check.ok:
            self.get_logger().warning(f'dropped a motor command: {check.reasons}')
            return
        self.motors.publish(String(data=msg.data))

    def _on_approval(self, msg):
        try:
            approval = json.loads(msg.data)
            approves = approval['credentialSubject']['approves']
        except (ValueError, KeyError, TypeError):
            return
        # A VouchApproval names what it approves as "action:<action id>".
        if not isinstance(approves, str) or not approves.startswith('action:'):
            return
        action_id = approves.split(':', 1)[1]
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
            'callId': request.call_id,
            'expires': request.expires,
        }
        self.requests.publish(String(data=json.dumps(asked)))
        with self._arrived:
            # The guard stops waiting first and refuses; this only frees the thread.
            arrived = self._arrived.wait_for(
                lambda: request.action_id in self._approvals, timeout=APPROVAL_SECONDS + 5
            )
            return self._approvals.pop(request.action_id) if arrived else None


def guard_bridge_tools(bridge, robot, config, peer_store):
    """
    Guard the bridge's tools. The robot's position comes from its live pose.

    Until a fresh pose in the work area's frame has arrived, and whenever the
    last one is stale, every call that moves the robot is refused.
    """
    return guard_robot_tools(
        bridge.tools(),
        robot=robot,
        grant=config['grant'],
        trust=config['trust'],
        where=bridge.current_position,
        approve=bridge.approve,
        approvers=config['approvers'],
        approval_timeout_seconds=APPROVAL_SECONDS,
        peers=config.get('peers'),
        peer_replay_store=peer_store,
        trail=config.get('trail', 'er2-bridge-audit.jsonl'),
        **bridge.standing(),
    )


def main():
    """Read ER 2 function calls on stdin and answer each on stdout."""
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument('--config', required=True, help='bridge.json')
    args = parser.parse_args()
    with open(args.config, encoding='utf-8') as f:
        config = json.load(f)
    key = config['robotPrivateKey']
    mldsa = (
        base64.b64decode(config['robotMldsaPublicKey']),
        base64.b64decode(config['robotMldsaSecretKey']),
    )
    robot = Signer(private_key=json.dumps(key), did=config['robotDid'], mldsa_keypair=mldsa)

    rclpy.init()
    bridge = Er2Bridge(
        config['robotDid'],
        {
            'ed25519': robot.get_public_key_multikey(),
            'mldsa': robot.public_key_mldsa_multikey(),
        },
        config['trust'],
        config.get('stopAuthorities', {}),
        config.get('fleet', []),
        config['grant'],
        config,
    )
    peer_store = FileReplayStore(config.get('peerReplayStore', 'er2-bridge-peers.replay'))
    executor = MultiThreadedExecutor()
    executor.add_node(bridge)
    threading.Thread(target=executor.spin, daemon=True).start()
    robot_tools = guard_bridge_tools(bridge, robot, config, peer_store)
    try:
        for line in sys.stdin:
            if not line.strip():
                continue
            call = json.loads(line)
            if call.get('supersede'):
                robot_tools.supersede()
                continue
            if 'peerMessage' in call:
                if not config.get('peers'):
                    continue  # this robot takes no messages from other robots
                text = robot_tools.read_peer_message(call['peerMessage'])
                if text is not None:
                    print(json.dumps({'peerText': text}), flush=True)
                continue
            response = robot_tools.call(call.get('name'), call.get('args'), call_id=call.get('id'))
            answer = {'id': call.get('id'), 'name': call.get('name'), 'response': response}
            print(json.dumps(answer), flush=True)
    finally:
        peer_store.close()
        executor.shutdown()
        bridge.destroy_node()
        rclpy.shutdown()


if __name__ == '__main__':
    main()
