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
Verify ROS 2 topic messages by publisher cryptographic key, not node name.

ROS 2 topics are many-to-many. Without SROS2, another client on the same
network can publish to a topic using the exact same ROS node name as a trusted
publisher, and clients behind ``rosbridge`` share one bridge node name.

This generic ROS 2 example signs each application message with the publisher's
Vouch Protocol key (``robot_peer_message``) and verifies every received message
on the subscriber side (``read_peer_message``) against a pinned peer key map
and a persistent replay store (``FileReplayStore``):

  * messages from an unlisted key are dropped;
  * messages modified in transit are dropped;
  * messages addressed to a different robot DID are dropped;
  * messages replayed later (including after a restart) are dropped;
  * every accepted or dropped message is written to the audit trail.

The replay store is a file, so it lasts across restarts. It is
``peerReplayStore`` when the config sets it, and otherwise
``$ROS_HOME/vouch_ros2/peer-replay-<hash of the robot DID>.jsonl``
(``~/.ros`` when ``ROS_HOME`` is not set).

This pattern works on signed JSON topic payloads (``std_msgs/msg/String``).
For unmodified raw sensor topics, pair it with SROS2 DDS access control.

    python3 signed_peer_topic.py --config peer_topic.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from typing import Any, Dict, List, Optional

from vouch import generate_identity, Signer
from vouch.integrations.gemini_robotics import (
    guard_robot_tools,
    issue_robot_grant,
    robot_peer_message,
    robot_tool,
)
from vouch_ros2.replaystore import FileReplayStore

DEFAULT_INBOUND_TOPIC = 'peer/signed_message'
DEFAULT_VERIFIED_TOPIC = 'peer/verified_message'


def peer_replay_store_path(config: Dict[str, Any]) -> str:
    """
    Return the file that remembers accepted peer messages across restarts.

    ``peerReplayStore`` wins when set. Otherwise the file sits under the ROS
    home directory (``$ROS_HOME``, or ``~/.ros``) as
    ``vouch_ros2/peer-replay-<hash of robotDid>.jsonl``.
    """
    explicit = config.get('peerReplayStore')
    if isinstance(explicit, str) and explicit:
        return explicit
    did = config.get('robotDid')
    if not isinstance(did, str) or not did:
        raise ValueError('robotDid must be set to place the peer replay store')
    home = os.environ.get('ROS_HOME') or os.path.join(os.path.expanduser('~'), '.ros')
    digest = hashlib.sha256(did.encode('utf-8')).hexdigest()[:16]
    return os.path.join(home, 'vouch_ros2', f'peer-replay-{digest}.jsonl')


def sign_topic_message(
    sender: Signer,
    *,
    recipient_did: str,
    text: str,
) -> str:
    """Return a JSON string carrying a signed peer message for ``recipient_did``."""
    return json.dumps(robot_peer_message(sender, to=recipient_did, text=text))


def build_peer_topic_verifier(
    *,
    robot: Signer,
    peers: Dict[str, Any],
    replay_store_path: str = '',
    trail: Optional[str] = None,
    operator: Optional[Signer] = None,
    grant: Optional[Dict[str, Any]] = None,
    trust: Optional[Dict[str, Any]] = None,
) -> Any:
    """
    Build a peer-message verifier backed by ``guard_robot_tools`` and replay storage.

    Kept free of ``rclpy`` so tests can verify valid, untrusted, tampered,
    wrong-recipient, and replayed messages (including across restarts) without
    ROS 2 installed. When ``grant`` and ``trust`` are omitted, a minimal grant
    from an ephemeral issuer (distinct from ``robot``) initializes the guard.
    """
    if not isinstance(peers, dict) or not peers:
        raise ValueError('peers must map at least one trusted sender DID to its public key')
    if (grant is None) != (trust is None):
        raise ValueError('grant and trust must either both be provided or both be omitted')

    @robot_tool(force=0, speed=0)
    def noop() -> str:
        """Return a constant string for a receive-only peer verifier."""
        return 'ok'

    if grant is None and trust is None:
        if operator is not None:
            if operator.get_did() == robot.get_did():
                raise ValueError('operator must have a different DID from robot')
            issuer = operator
            issuer_pub = operator.get_public_key_jwk()
        else:
            kp = generate_identity()
            issuer = Signer(private_key=kp.private_key_jwk, did=kp.did)
            issuer_pub = kp.public_key_jwk
        grant = issue_robot_grant(
            issuer,
            robot=robot.get_did(),
            tools=['noop'],
            area={'type': 'box', 'minM': [-1, -1, -1], 'maxM': [1, 1, 1]},
            limits={'maxForceN': 1, 'maxSpeedMps': 1},
            valid_seconds=3600,
        )
        trust = {issuer.get_did(): issuer_pub}

    replay_store = FileReplayStore(replay_store_path) if replay_store_path else None
    guard = guard_robot_tools(
        [noop],
        robot=robot,
        grant=grant,
        trust=trust,
        where=lambda: [0.0, 0.0, 0.0],
        near_humans=lambda: False,
        peers=peers,
        peer_replay_store=replay_store,
        trail=trail,
    )
    return guard, replay_store


def verify_topic_payload(guard: Any, raw_payload: str) -> Optional[str]:
    """Verify one JSON ``std_msgs/String`` payload. Returns verified text or None."""
    if not isinstance(raw_payload, str):
        return None
    try:
        envelope = json.loads(raw_payload)
    except (ValueError, TypeError):
        return None
    if not isinstance(envelope, dict):
        return None
    return guard.read_peer_message(envelope)


def _run_ros_node(config: Dict[str, Any]) -> None:  # pragma: no cover - requires ROS 2
    import rclpy
    from rclpy.node import Node
    from std_msgs.msg import String

    robot = Signer(private_key=config['robotPrivateKey'], did=config['robotDid'])
    guard, replay_store = build_peer_topic_verifier(
        robot=robot,
        peers=config['peers'],
        replay_store_path=peer_replay_store_path(config),
        trail=config.get('trail'),
    )

    class SignedPeerTopicNode(Node):
        """Forwards only cryptographically verified peer messages to ``verified_topic``."""

        def __init__(self) -> None:
            super().__init__('vouch_signed_peer_topic')
            inbound = config.get('inboundTopic', DEFAULT_INBOUND_TOPIC)
            verified = config.get('verifiedTopic', DEFAULT_VERIFIED_TOPIC)
            self.verified_pub = self.create_publisher(String, verified, 10)
            self.create_subscription(String, inbound, self._on_message, 10)

        def _on_message(self, msg: Any) -> None:
            text = verify_topic_payload(guard, msg.data)
            if text is None:
                self.get_logger().warning('dropped unverified or replayed peer topic message')
                return
            self.verified_pub.publish(String(data=text))

    rclpy.init()
    node = SignedPeerTopicNode()
    try:
        rclpy.spin(node)
    finally:
        node.destroy_node()
        if replay_store is not None:
            replay_store.close()
        rclpy.shutdown()


def main(argv: Optional[List[str]] = None) -> None:  # pragma: no cover - CLI entry
    """Run the signed peer-topic verifier node."""
    parser = argparse.ArgumentParser(description='Verify signed ROS 2 peer topic messages.')
    parser.add_argument('--config', required=True, help='JSON config file path')
    args = parser.parse_args(argv)
    with open(args.config, encoding='utf-8') as handle:
        config = json.load(handle)
    _run_ros_node(config)


if __name__ == '__main__':  # pragma: no cover - CLI entry
    main()
