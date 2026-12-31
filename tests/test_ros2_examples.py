"""Unit tests for generic ROS 2 examples (cmd_vel Twist gate and signed peer topic)."""

from __future__ import annotations

import importlib.util
import json
import math
from pathlib import Path
import sys
import tempfile
import unittest

import pytest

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


class _Clock:
    def __init__(self, start=100.0):
        self.t = start

    def __call__(self):
        return self.t


class _NS:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def _pose_msg(x, y, z, *, stamped=False):
    pose = _NS(position=_NS(x=x, y=y, z=z))
    return _NS(pose=pose) if stamped else _NS(pose=_NS(pose=pose))


class TestTwistGatePose(unittest.TestCase):
    """The gate refuses every motion until a fresh pose has arrived."""

    @classmethod
    def setUpClass(cls):
        cls.mod = _load_example("cmd_vel_twist_gate.py")

    def _guard(self, where):
        operator, op_kp = _new_signer()
        robot, _ = _new_signer()
        grant = issue_robot_grant(
            operator,
            robot=robot.get_did(),
            tools=["drive"],
            area={"type": "box", "minM": [0, 0, 0], "maxM": [2, 2, 1]},
            limits={"maxForceN": 10.0, "maxSpeedMps": 1.0, "maxSpeedNearHumansMps": 0.4},
            valid_seconds=3600,
        )
        published = []
        guarded = self.mod.build_twist_guard(
            robot=robot,
            grant=grant,
            trust={operator.get_did(): op_kp.public_key_jwk},
            publish_twist=lambda vx, vy, wz: published.append((vx, vy, wz)),
            where=where,
            near_humans=lambda: False,
        )
        return guarded, published

    def test_no_pose_fresh_pose_and_stale_pose(self):
        clock = _Clock()
        pose = self.mod.PoseTracker(0.5, clock=clock)
        guarded, published = self._guard(pose.current)

        resp = guarded.call("drive", {"vx": 0.1}, call_id="p1")
        self.assertIn("error", resp)
        self.assertEqual(published, [])

        self.assertTrue(pose.update(*self.mod.position_of(_pose_msg(0.5, 0.5, 0.0))))
        resp = guarded.call("drive", {"vx": 0.1}, call_id="p2")
        self.assertIn("output", resp)
        self.assertEqual(published, [(0.1, 0.0, 0.0)])

        clock.t += 0.6
        resp = guarded.call("drive", {"vx": 0.1}, call_id="p3")
        self.assertIn("error", resp)
        self.assertEqual(len(published), 1)

        # A fresh pose outside the work area is refused too.
        self.assertTrue(pose.update(5.0, 0.5, 0.0))
        resp = guarded.call("drive", {"vx": 0.1}, call_id="p4")
        self.assertIn("error", resp)
        self.assertEqual(len(published), 1)

    def test_bad_poses_are_not_kept_and_clock_going_back_is_stale(self):
        clock = _Clock()
        pose = self.mod.PoseTracker(0.5, clock=clock)
        for bad in ((math.nan, 0, 0), (0, math.inf, 0), (True, 0, 0), ("1", 0, 0)):
            self.assertFalse(pose.update(*bad))
        with self.assertRaises(LookupError):
            pose.current()
        pose.update(1, 1, 0)
        clock.t -= 1.0
        with self.assertRaises(LookupError):
            pose.current()
        with self.assertRaises(ValueError):
            self.mod.PoseTracker(0)
        with self.assertRaises(ValueError):
            self.mod.PoseTracker(math.nan)

    def test_position_of_reads_each_pose_type(self):
        self.assertEqual(self.mod.position_of(_pose_msg(1, 2, 3)), (1, 2, 3))
        self.assertEqual(
            self.mod.position_of(_pose_msg(1, 2, 3), "pose_with_covariance_stamped"), (1, 2, 3)
        )
        self.assertEqual(
            self.mod.position_of(_pose_msg(1, 2, 3, stamped=True), "pose_stamped"), (1, 2, 3)
        )
        with self.assertRaises(ValueError):
            self.mod.position_of(_pose_msg(1, 2, 3), "tf")


class TestTwistGateStops(unittest.TestCase):
    """Stops are kept once each, while in date, up to a cap, and always stop."""

    @classmethod
    def setUpClass(cls):
        cls.mod = _load_example("cmd_vel_twist_gate.py")

    def setUp(self):
        self.safety, kp = _new_signer()
        self.robot, _ = _new_signer()
        self.authorities = {self.safety.get_did(): kp.public_key_jwk}

    def _book(self, max_stops=4, clock=None):
        return self.mod.StopBook(
            authorities=self.authorities,
            targets=[self.robot.get_did(), "fleet-a"],
            max_stops=max_stops,
            clock=clock,
        )

    def _stop(self, target=None, valid_seconds=None, valid_from=None, signer=None):
        return build_killswitch_credential(
            signer or self.safety,
            target=target or self.robot.get_did(),
            reason="aisle blocked",
            valid_seconds=valid_seconds,
            valid_from=valid_from,
        )

    def test_replayed_stop_is_kept_once(self):
        book = self._book()
        stop = self._stop()
        for _ in range(50):
            self.assertTrue(book.add(json.loads(json.dumps(stop))))
        self.assertEqual(len(book), 1)
        self.assertEqual(len(book.active()), 1)

    def test_expired_stops_are_dropped(self):
        from datetime import datetime, timedelta, timezone

        moment = [datetime.now(timezone.utc)]
        book = self._book(clock=lambda: moment[0])
        self.assertTrue(book.add(self._stop(valid_seconds=5)))
        self.assertTrue(book.add(self._stop(target="fleet-a")))
        moment[0] = moment[0] + timedelta(seconds=30)
        active = book.active()
        self.assertEqual(len(active), 1)
        self.assertNotIn("validUntil", active[0])

    def test_untrusted_or_other_robot_stops_are_not_kept(self):
        stranger, _ = _new_signer()
        book = self._book()
        self.assertFalse(book.add(self._stop(signer=stranger)))
        self.assertFalse(book.add(self._stop(target="did:key:someone-else")))
        tampered = self._stop()
        tampered["credentialSubject"]["reason"] = "changed"
        self.assertFalse(book.add(tampered))
        self.assertFalse(book.add("not a stop"))
        self.assertEqual(len(book), 0)

    def test_cap_holds_and_a_stop_still_stops_the_robot(self):
        from datetime import datetime, timedelta, timezone

        book = self._book(max_stops=3)
        lasting = self._stop()  # never runs out
        self.assertTrue(book.add(lasting))
        start = datetime.now(timezone.utc) - timedelta(seconds=30)
        for i in range(10):
            self.assertTrue(
                book.add(
                    self._stop(valid_seconds=3600 + i, valid_from=start + timedelta(seconds=i))
                )
            )
            self.assertLessEqual(len(book), 3)
        self.assertIn(lasting, book.active())

        operator, op_kp = _new_signer()
        grant = issue_robot_grant(
            operator,
            robot=self.robot.get_did(),
            tools=["drive"],
            area={"type": "box", "minM": [0, 0, 0], "maxM": [2, 2, 1]},
            limits={"maxForceN": 10.0, "maxSpeedMps": 1.0, "maxSpeedNearHumansMps": 0.4},
            valid_seconds=3600,
        )
        published = []
        guarded = self.mod.build_twist_guard(
            robot=self.robot,
            grant=grant,
            trust={operator.get_did(): op_kp.public_key_jwk},
            publish_twist=lambda vx, vy, wz: published.append((vx, vy, wz)),
            where=lambda: [0.5, 0.5, 0.0],
            near_humans=lambda: False,
            stops=book.active,
            stop_authorities=self.authorities,
        )
        resp = guarded.call("drive", {"vx": 0.1}, call_id="s1")
        self.assertIn("error", resp)
        self.assertEqual(published, [])

        with self.assertRaises(ValueError):
            self._book(max_stops=0)


class TestTwistGateStatusLists(unittest.TestCase):
    """An older status list never replaces a newer one."""

    @classmethod
    def setUpClass(cls):
        cls.mod = _load_example("cmd_vel_twist_gate.py")

    def setUp(self):
        self.operator, kp = _new_signer()
        self.trust = {self.operator.get_did(): kp.public_key_jwk}
        self.url = "https://status.example.com/lists/1"

    def _signed(self, revoked, valid_from, signer=None):
        from vouch import StatusList

        lst = StatusList(self.url)
        index = lst.allocate_index()
        if revoked:
            lst.revoke(index)
        return (signer or self.operator).sign_status_list(lst, valid_from=valid_from)

    def test_older_list_cannot_hide_a_newer_revocation(self):
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc).replace(microsecond=0)
        old_clear = self._signed(False, now - timedelta(minutes=10))
        new_revoked = self._signed(True, now - timedelta(minutes=1))
        book = self.mod.StatusListBook(trust=self.trust)

        self.assertTrue(book.offer(old_clear))
        self.assertTrue(book.offer(new_revoked))
        self.assertFalse(book.offer(json.loads(json.dumps(old_clear))))
        self.assertEqual(book.get(self.url), new_revoked)

        # Same validFrom, different content, never replaces the held list.
        same_age = self._signed(False, now - timedelta(minutes=1))
        self.assertFalse(book.offer(same_age))
        self.assertEqual(book.get(self.url), new_revoked)

    @pytest.mark.post_quantum_default
    def test_pinned_issuer_needs_both_signatures(self):
        kp = generate_identity(post_quantum=True)
        operator = Signer(
            private_key=kp.private_key_jwk, did=kp.did, mldsa_keypair=kp.mldsa_keypair()
        )
        pin = {
            "ed25519": operator.get_public_key_multikey(),
            "mldsa": operator.public_key_mldsa_multikey(),
        }
        book = self.mod.StatusListBook(trust={operator.get_did(): pin})
        both = self._signed(False, None, signer=operator)
        ed_only = dict(both)
        ed_only["proof"] = [
            p
            for p in (both["proof"] if isinstance(both["proof"], list) else [both["proof"]])
            if p.get("cryptosuite") == "eddsa-jcs-2022"
        ]
        self.assertFalse(book.offer(ed_only))
        self.assertTrue(book.offer(both))

    def test_unsigned_untrusted_or_unreadable_lists_are_dropped(self):
        from datetime import datetime, timezone

        stranger, _ = _new_signer()
        book = self.mod.StatusListBook(trust=self.trust)
        now = datetime.now(timezone.utc).replace(microsecond=0)
        forged = self._signed(False, now, signer=stranger)
        self.assertFalse(book.offer(forged))

        tampered = self._signed(True, now)
        tampered["validFrom"] = "2099-01-01T00:00:00Z"
        self.assertFalse(book.offer(tampered))

        unsigned = self._signed(False, now)
        unsigned.pop("proof", None)
        self.assertFalse(book.offer(unsigned))

        no_time = self._signed(False, now)
        no_time["validFrom"] = "yesterday"
        self.assertFalse(book.offer(no_time))
        for bad in ("x", [], {"id": 1}):
            self.assertFalse(book.offer(bad))
        with self.assertRaises(KeyError):
            book.get(self.url)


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

    def test_default_replay_store_is_a_file_that_survives_a_restart(self):
        import os
        from unittest import mock

        robot, robot_kp = _new_signer()
        trusted_peer, peer_kp = _new_signer()
        peers = {trusted_peer.get_did(): peer_kp.public_key_jwk}
        with tempfile.TemporaryDirectory(prefix="vouch-ros-home-") as tmp:
            with mock.patch.dict(os.environ, {"ROS_HOME": tmp}):
                config = {"robotDid": robot.get_did()}
                path = self.mod.peer_replay_store_path(config)
                self.assertTrue(path.startswith(tmp))
                self.assertEqual(
                    self.mod.peer_replay_store_path({**config, "peerReplayStore": "x.replay"}),
                    "x.replay",
                )
                with self.assertRaises(ValueError):
                    self.mod.peer_replay_store_path({})
                good = self.mod.sign_topic_message(
                    trusted_peer, recipient_did=robot.get_did(), text="hello"
                )
                for expected in ("hello", None):
                    guard, store = self.mod.build_peer_topic_verifier(
                        robot=robot, peers=peers, replay_store_path=path
                    )
                    try:
                        self.assertIsNotNone(store)
                        self.assertEqual(self.mod.verify_topic_payload(guard, good), expected)
                    finally:
                        store.close()
                self.assertTrue(os.path.exists(path))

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
