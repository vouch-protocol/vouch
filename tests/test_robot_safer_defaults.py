"""
A robot heartbeat counts as live only when its motion was checked against a
scope, and a robot action that does not say whether a person is near is
checked as if one were.
"""

from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    MotionCollector,
    build_robot_heartbeat,
    is_live,
)
from vouch.profiles.robotics.capability import PhysicalAction, check_physical_action

NOW = datetime(2026, 6, 20, 12, 0, 0, tzinfo=timezone.utc)
SCOPE = {"maxForceN": 80.0, "maxSpeedMps": 1.5, "maxSpeedNearHumansMps": 0.25}


@pytest.fixture
def signer():
    kp = generate_identity(domain="robot.example.com")
    return Signer(private_key=kp.private_key_jwk, did=kp.did)


def _beat(signer, digest):
    return build_robot_heartbeat(
        signer,
        session_id="s",
        interval_index=0,
        motion_digest=digest,
        interval_seconds=30,
        issued_at=NOW,
    )


def _checked_digest():
    c = MotionCollector(scope=SCOPE)
    c.record(force_n=1.0, speed_mps=0.1, near_humans=False)
    d = c.digest()
    assert d["scopeChecked"] is True and d["withinEnvelope"] is True
    return d


class TestLivenessNeedsACheckedDigest:
    def test_a_checked_in_envelope_heartbeat_is_live(self, signer):
        assert is_live(_beat(signer, _checked_digest()), now=NOW + timedelta(seconds=5)) is True

    def test_a_heartbeat_with_no_scope_is_not_live(self, signer):
        c = MotionCollector()
        c.record(force_n=1.0, speed_mps=0.1)
        d = c.digest()
        assert d["withinEnvelope"] is True and d["scopeChecked"] is False
        assert is_live(_beat(signer, d), now=NOW + timedelta(seconds=5)) is False

    def test_a_signed_digest_claiming_unchecked_is_not_live(self, signer):
        d = {**_checked_digest(), "scopeChecked": False}
        assert is_live(_beat(signer, d), now=NOW + timedelta(seconds=5)) is False

    def test_a_signed_digest_that_leaves_scope_checked_out_is_not_live(self, signer):
        d = _checked_digest()
        del d["scopeChecked"]
        assert is_live(_beat(signer, d), now=NOW + timedelta(seconds=5)) is False

    def test_a_heartbeat_edited_after_signing_to_drop_the_flag_is_not_live(self, signer):
        hb = _beat(signer, _checked_digest())
        del hb["credentialSubject"]["motionDigest"]["scopeChecked"]
        assert is_live(hb, now=NOW + timedelta(seconds=5)) is False

    def test_an_unreadable_scope_is_not_live(self, signer):
        c = MotionCollector(scope={"maxForceNN": 1})
        c.record(force_n=1.0, speed_mps=0.1)
        assert is_live(_beat(signer, c.digest()), now=NOW + timedelta(seconds=5)) is False

    def test_scope_checked_as_text_is_refused(self, signer):
        hb = _beat(signer, _checked_digest())
        hb["credentialSubject"]["motionDigest"]["scopeChecked"] = "true"
        assert is_live(hb, now=NOW + timedelta(seconds=5)) is False


class TestNearHumansLeftOutCountsAsNear:
    def test_the_typed_action_defaults_to_not_said(self):
        assert PhysicalAction().near_humans is None

    def test_not_said_gets_the_near_humans_cap(self):
        res = check_physical_action(SCOPE, PhysicalAction(force_n=1.0, speed_mps=1.0))
        assert res.ok is False
        assert any(r.startswith("near_humans speed_exceeded") for r in res.reasons)

    def test_only_false_lifts_the_near_humans_cap(self):
        res = check_physical_action(
            SCOPE, PhysicalAction(force_n=1.0, speed_mps=1.0, near_humans=False)
        )
        assert res.ok is True

    @pytest.mark.parametrize("bad", [0, 1, "false", "no"])
    def test_a_near_humans_that_is_not_a_boolean_is_refused(self, bad):
        res = check_physical_action(
            SCOPE, PhysicalAction(force_n=1.0, speed_mps=0.1, near_humans=bad)
        )
        assert res.ok is False

    def test_a_motion_sample_that_does_not_say_counts_as_near(self):
        c = MotionCollector(scope=SCOPE)
        c.record(force_n=1.0, speed_mps=1.0)
        d = c.digest()
        assert d["maxSpeedNearHumansMps"] == 1.0
        assert d["withinEnvelope"] is False
