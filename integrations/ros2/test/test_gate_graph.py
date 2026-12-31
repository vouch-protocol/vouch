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
The action gate on a real ROS 2 graph, run by ``colcon test``.

One process, two nodes: the gate (``VouchActionGate``) and the self-test
planner (``GateSelfTest``). They talk over DDS like any two nodes would. The
planner reads the robot DID from the gate's latched provenance topic, sends
signed requests, and checks what comes out on the actuator and denial topics:
the valid request is allowed, and the tampered, out-of-grant, expired, replayed
and untrusted ones are denied. Then a planner the gate does not list drives
under a listed operator's grant: allowed inside the grant, denied outside it,
and denied when the grant widens the robot, lasts too long, has expired, is
revoked (its status list is in the gate's status_list_dir) or comes from an
operator the gate does not list.

Needs rclpy, so it skips where ROS 2 is not installed (unless
VOUCH_ROS2_REQUIRE_ROS is set, as the CI job does). The same cases are
checked without ROS in the repository's tests/test_ros2_action_gate.py.
"""

import json
import os
import time
import uuid

import pytest

if os.environ.get('VOUCH_ROS2_REQUIRE_ROS'):
    import rclpy  # CI sets this: a missing rclpy there is a failure, not a skip
else:
    rclpy = pytest.importorskip('rclpy')

from rclpy.executors import SingleThreadedExecutor  # noqa: E402
from rclpy.parameter import Parameter  # noqa: E402

from vouch_ros2.node import VouchActionGate  # noqa: E402
from vouch_ros2.selftest import (  # noqa: E402
    GateSelfTest,
    mldsa_keys_json,
    new_planner,
    trusted_planners_json,
)


def _spin_until(executor, done, timeout):
    deadline = time.monotonic() + timeout
    while not done() and time.monotonic() < deadline:
        executor.spin_once(timeout_sec=0.1)


def test_gate_allows_the_valid_request_and_denies_the_rest(tmp_path):
    planner, did, _ = new_planner()
    operator, operator_did, _ = new_planner()
    delegate, _, _ = new_planner()
    namespace = '/vouch_selftest_' + uuid.uuid4().hex[:8]
    log_path = os.path.join(str(tmp_path), 'blackbox.jsonl')
    status_dir = os.path.join(str(tmp_path), 'status-lists')

    rclpy.init()
    try:
        gate = VouchActionGate(
            namespace=namespace,
            parameter_overrides=[
                Parameter(
                    'request.trusted_planners_json',
                    Parameter.Type.STRING,
                    trusted_planners_json(did),
                ),
                Parameter('blackbox.log_path', Parameter.Type.STRING, log_path),
                Parameter(
                    'request.trusted_operators_json',
                    Parameter.Type.STRING,
                    trusted_planners_json(operator_did),
                ),
                # Each signer holds both keys, Ed25519 and ML-DSA, and a
                # did:key names only the Ed25519 one: the gate is told the
                # ML-DSA keys to check their post-quantum proofs with.
                Parameter(
                    'request.mldsa_keys_json',
                    Parameter.Type.STRING,
                    mldsa_keys_json(planner, operator, delegate),
                ),
                Parameter('request.status_list_dir', Parameter.Type.STRING, status_dir),
                Parameter('request.fetch_status_lists', Parameter.Type.BOOL, False),
            ],
        )
        tester = GateSelfTest(
            planner,
            operator=operator,
            delegate=delegate,
            status_dir=status_dir,
            namespace=namespace,
        )
        executor = SingleThreadedExecutor()
        executor.add_node(gate)
        executor.add_node(tester)
        _spin_until(executor, lambda: tester.done, 60.0)
        # Let the latched black-box head catch up with the last decision.
        _spin_until(
            executor,
            lambda: (tester.head or {}).get('entries') == 1 + len(tester.results),
            5.0,
        )
        summary = tester.summary()
        executor.remove_node(tester)
        executor.remove_node(gate)
        tester.destroy_node()
        gate.destroy_node()
    finally:
        rclpy.shutdown()

    print(json.dumps(summary, indent=2))
    assert summary['provenanceReceived'], 'the latched provenance attestation never arrived'
    assert [c['case'] for c in summary['cases']] == [
        'valid',
        'tampered',
        'out_of_grant',
        'expired',
        'replayed',
        'untrusted_planner',
        'grant_valid',
        'grant_outside',
        'grant_widened',
        'grant_too_long',
        'grant_expired',
        'grant_revoked',
        'grant_live_before_revoke',
        'grant_revoked_mid_session',
        'grant_unlisted_operator',
    ]
    failed = [c for c in summary['cases'] if not c['passed']]
    assert not failed, failed
    assert summary['passed']
    assert summary['blackboxHead']['allowed'] == 3
    assert summary['blackboxHead']['denied'] == 12

    from vouch.profiles.robotics import verify_blackbox_chain

    with open(log_path, encoding='utf-8') as handle:
        entries = [json.loads(line) for line in handle if line.strip()]
    allowed, denied = 'actuation_allowed', 'actuation_denied'
    assert [e['event'] for e in entries] == (
        ['provenance_recorded', allowed]
        + [denied] * 5
        + [allowed]
        + [denied] * 5
        + [allowed, denied, denied]
    )
    assert verify_blackbox_chain(entries) == (True, None)
