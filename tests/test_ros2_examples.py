"""Unit tests for generic ROS 2 examples (cmd_vel Twist gate and signed peer topic)."""

from __future__ import annotations

import importlib.util
import json
import math
from pathlib import Path
import sys
import tempfile
import unittest

from vouch import Signer, generate_identity
from vouch.integrations.gemini_robotics import issue_robot_grant
from vouch.profiles.robotics import build_killswitch_credential

REPO_ROOT = Path(__file__).resolve().parents[1]
ROS2_ROOT = REPO_ROOT / "integrations" / "ros2"
if str(ROS2_ROOT) not in sys.path:
    sys.path.insert(0, str(ROS2_ROOT))


def _load_example(filename: str):
    path = ROS2_ROOT / "examples" / filename
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _new_signer():
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=kp.did), kp


class TestCmdVelTwistGateExample(unittest.TestCase):
    """Tests for integrations/ros2/examples/cmd_vel_twist_gate.py."""

    @classmethod
    def setUpClass(cls):
        cls.mod = _load_example("cmd_vel_twist_gate.py")

    def _setup_guard(
        self,
        *,
        near_humans=False,
        position=(0.5, 0.5, 0.0),
        max_angular=1.5,
        stops=None,
        stop_authorities=None,
    ):
        operator, op_kp = _new_signer()
        robot, _ = _new_signer()
        grant = issue_robot_grant(
            operator,
            robot=robot.get_did(),
            tools=["drive"],
            area={"type": "box", "minM": [0, 0, 0], "maxM": [2, 2, 1]},
            limits={
                "maxForceN": 10.0,
                "maxSpeedMps": 1.0,
                "maxSpeedNearHumansMps": 0.4,
            },
            valid_seconds=3600,
        )
        published = []
        state = {"near_humans": near_humans, "position": list(position)}
        guarded = self.mod.build_twist_guard(
            robot=robot,
            grant=grant,
            trust={operator.get_did(): op_kp.public_key_jwk},
            publish_twist=lambda vx, vy, wz: published.append((vx, vy, wz)),
            where=lambda: list(state["position"]),
            near_humans=lambda: state["near_humans"],
            max_angular_rad_per_sec=max_angular,
            stops=stops,
            stop_authorities=stop_authorities,
        )
        return guarded, published, state, robot

    def test_in_envelope_twist_is_published(self):
        guarded, published, _, _ = self._setup_guard(near_humans=False)
        resp = guarded.call("drive", {"vx": 0.6, "vy": 0.6, "wz": 0.5}, call_id="c1")
        self.assertIn("output", resp)
        self.assertEqual(published, [(0.6, 0.6, 0.5)])

    def test_diagonal_speed_exceeding_cap_is_refused(self):
        guarded, published, _, _ = self._setup_guard(near_humans=False)
        # hypot(0.8, 0.8) = 1.131 m/s > 1.0 m/s
        resp = guarded.call("drive", {"vx": 0.8, "vy": 0.8, "wz": 0.0}, call_id="c2")
        self.assertIn("error", resp)
        self.assertEqual(published, [])

    def test_near_humans_or_unknown_applies_slower_speed_cap(self):
        guarded, published, state, _ = self._setup_guard(near_humans=True)
        resp = guarded.call("drive", {"vx": 0.5, "vy": 0.0, "wz": 0.0}, call_id="c3")
        self.assertIn("error", resp)
        self.assertEqual(published, [])

        # Unknown presence (None) must also apply the near-human speed cap.
        state["near_humans"] = None
        resp_unknown = guarded.call("drive", {"vx": 0.5, "vy": 0.0, "wz": 0.0}, call_id="c4")
        self.assertIn("error", resp_unknown)
        self.assertEqual(published, [])

        # Inside near-human cap (0.3 m/s <= 0.4 m/s) is allowed.
        resp_ok = guarded.call("drive", {"vx": 0.3, "vy": 0.0, "wz": 0.0}, call_id="c5")
        self.assertIn("output", resp_ok)
        self.assertEqual(published, [(0.3, 0.0, 0.0)])

    def test_outside_work_area_and_emergency_stop_refuse_twist(self):
        safety, safety_kp = _new_signer()
        active_stops = []
        guarded, published, state, robot = self._setup_guard(
            near_humans=False,
            stops=lambda: list(active_stops),
            stop_authorities={safety.get_did(): safety_kp.public_key_jwk},
        )
        state["position"] = [5.0, 0.5, 0.0]
        resp_area = guarded.call("drive", {"vx": 0.2, "vy": 0.0}, call_id="c6")
        self.assertIn("error", resp_area)
        self.assertEqual(published, [])

        state["position"] = [0.5, 0.5, 0.0]
        active_stops.append(
            build_killswitch_credential(safety, target=robot.get_did(), reason="aisle blocked")
        )
        resp_stop = guarded.call("drive", {"vx": 0.2, "vy": 0.0}, call_id="c7")
        self.assertIn("error", resp_stop)
        self.assertEqual(published, [])

    def test_angular_limit_and_non_finite_values_are_refused(self):
        guarded, published, _, _ = self._setup_guard(near_humans=False, max_angular=1.0)
        resp_wz = guarded.call("drive", {"vx": 0.1, "vy": 0.0, "wz": 2.5}, call_id="c8")
        self.assertEqual(published, [])
        self.assertIn("error", resp_wz)

        resp_nan = guarded.call("drive", {"vx": math.nan, "vy": 0.0, "wz": 0.0}, call_id="c9")
        self.assertEqual(published, [])
        self.assertIn("error", resp_nan)

        # Negative linear velocity (reversing) within maxSpeedMps is allowed.
        resp_rev = guarded.call("drive", {"vx": -0.3, "vy": 0.0, "wz": -0.5}, call_id="c-rev")
        self.assertNotIn("error", resp_rev)
        self.assertEqual(published, [(-0.3, 0.0, -0.5)])

        # Booleans, non-numeric strings, infinity, and missing required vx are refused cleanly.
        for bad_args, cid in (
            ({"vx": True, "vy": 0.0, "wz": 0.0}, "c-bool-vx"),
            ({"vx": 0.1, "vy": 0.0, "wz": True}, "c-bool-wz"),
            ({"vx": "fast", "vy": 0.0, "wz": 0.0}, "c-str-vx"),
            ({"vx": math.inf, "vy": 0.0, "wz": 0.0}, "c-inf-vx"),
            ({}, "c-missing-vx"),
        ):
            before = len(published)
            resp_bad = guarded.call("drive", bad_args, call_id=cid)
            self.assertEqual(len(published), before)
            self.assertIn("error", resp_bad)

        with self.assertRaises(ValueError):
            self._setup_guard(max_angular=-1.0)


class TestSignedPeerTopicExample(unittest.TestCase):
    """Tests for integrations/ros2/examples/signed_peer_topic.py."""

    @classmethod
    def setUpClass(cls):
        cls.mod = _load_example("signed_peer_topic.py")

    def test_trusted_peer_accepted_untrusted_tampered_wrong_target_and_replay_dropped(self):
        robot, _ = _new_signer()
        other_robot, _ = _new_signer()
        trusted_peer, peer_kp = _new_signer()
        spoofed_peer, _ = _new_signer()

        with tempfile.TemporaryDirectory(prefix="vouch-peer-topic-") as tmp:
            replay_path = str(Path(tmp) / "peers.replay")
            guard, store = self.mod.build_peer_topic_verifier(
                robot=robot,
                peers={trusted_peer.get_did(): peer_kp.public_key_jwk},
                replay_store_path=replay_path,
            )
            try:
                good = self.mod.sign_topic_message(
                    trusted_peer, recipient_did=robot.get_did(), text="target x=2.0 y=1.0"
                )
                self.assertEqual(self.mod.verify_topic_payload(guard, good), "target x=2.0 y=1.0")

                # Replay on the same running instance is dropped.
                self.assertIsNone(self.mod.verify_topic_payload(guard, good))

                # Spoofed peer (unlisted key, even if sending identical payload text) is dropped.
                spoofed = self.mod.sign_topic_message(
                    spoofed_peer, recipient_did=robot.get_did(), text="target x=2.0 y=1.0"
                )
                self.assertIsNone(self.mod.verify_topic_payload(guard, spoofed))

                # Tampered text or nonce is dropped.
                tampered_obj = json.loads(good)
                tampered_obj["text"] = "target x=9.0 y=9.0"
                self.assertIsNone(self.mod.verify_topic_payload(guard, json.dumps(tampered_obj)))

                tampered_nonce = json.loads(good)
                tampered_nonce["nonce"] = "0" * 32
                self.assertIsNone(self.mod.verify_topic_payload(guard, json.dumps(tampered_nonce)))

                # Signed by trusted peer but addressed to a different robot is dropped.
                wrong_target = self.mod.sign_topic_message(
                    trusted_peer, recipient_did=other_robot.get_did(), text="target x=2.0 y=1.0"
                )
                self.assertIsNone(self.mod.verify_topic_payload(guard, wrong_target))

                # Malformed JSON, non-object JSON, and non-string payloads are dropped.
                self.assertIsNone(self.mod.verify_topic_payload(guard, "{not json"))
                self.assertIsNone(self.mod.verify_topic_payload(guard, "[1, 2, 3]"))
                self.assertIsNone(self.mod.verify_topic_payload(guard, None))
            finally:
                store.close()

            # Replay across a process restart is still dropped via FileReplayStore.
            guard2, store2 = self.mod.build_peer_topic_verifier(
                robot=robot,
                peers={trusted_peer.get_did(): peer_kp.public_key_jwk},
                replay_store_path=replay_path,
            )
            try:
                self.assertIsNone(self.mod.verify_topic_payload(guard2, good))
            finally:
                store2.close()

    def test_build_peer_topic_verifier_validates_inputs(self):
        robot, _ = _new_signer()
        trusted_peer, peer_kp = _new_signer()
        peers = {trusted_peer.get_did(): peer_kp.public_key_jwk}

        with self.assertRaises(ValueError):
            self.mod.build_peer_topic_verifier(robot=robot, peers={})
        with self.assertRaises(ValueError):
            self.mod.build_peer_topic_verifier(robot=robot, peers=peers, operator=robot)
        with self.assertRaises(ValueError):
            self.mod.build_peer_topic_verifier(robot=robot, peers=peers, grant={"dummy": True})
        with self.assertRaises(ValueError):
            self.mod.build_peer_topic_verifier(robot=robot, peers=peers, trust=peers)


if __name__ == "__main__":
    unittest.main()
