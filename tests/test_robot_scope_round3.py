"""Robot limits, read the same way in every place they are used.

- Only the party a geoscoped grant goes to (or the grant's own issuer) can
  hand part of it on in a sub-grant. Another key the verifier holds cannot.
- A re-issued credential keeps each value as the same JSON value, decided by
  the core, so ``true`` never stands in for ``1``.
- A ROS 2 action built in code that does not say whether a person is near is
  checked as if one were, and the black box records that it did not say.
- The motion collector's digest is the core's digest of the same samples.
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vouch import Signer, _corecall, generate_identity
from vouch.profiles.robotics import geoscope
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics.liveness import MotionCollector
from vouch.profiles.robotics.quorum_trust import preserves_or_narrows

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "integrations" / "ros2"))

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
BIG = {"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 100.0}
SMALL = {"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 50.0}


def _party(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


# --------------------------------------------------------------------------- #
# Who may sign a geoscoped sub-grant
# --------------------------------------------------------------------------- #


class TestSubGrantSigner:
    def setup_method(self):
        self.auth, self.auth_signer = _party("authority.example.com")
        self.holder, self.holder_signer = _party("holder.example.com")
        self.mallory, self.mallory_signer = _party("mallory.example.com")
        self.parent = geoscope.build_geoscoped_grant(
            self.auth_signer,
            holder_did=self.holder.did,
            grant_id="g1",
            region=BIG,
            physical_scope={"maxForceN": 50.0, "maxSpeedMps": 2.0},
            valid_seconds=3600,
            valid_from=T0,
        )
        self.keys = {
            self.auth.did: self.auth.public_key_jwk,
            self.holder.did: self.holder.public_key_jwk,
            self.mallory.did: self.mallory.public_key_jwk,
        }
        self.roots = {self.auth.did: self.auth.public_key_jwk}
        self.holders = {
            self.holder.did: self.holder.public_key_jwk,
            self.mallory.did: self.mallory.public_key_jwk,
        }
        self.now = datetime(2026, 1, 1, 0, 10, tzinfo=timezone.utc)

    def _sub(self, signer, holder_did):
        return geoscope.build_geoscoped_grant(
            signer,
            holder_did=holder_did,
            grant_id="g2",
            region=SMALL,
            physical_scope={"maxForceN": 20.0, "maxSpeedMps": 1.0},
            parent_grant_id="g1",
            valid_seconds=1800,
            valid_from=T0,
        )

    def _check(self, child):
        return geoscope.verify_geoscoped_sub_grant(
            child, self.parent, root_keys=self.roots, holder_keys=self.holders, now=self.now
        )

    def test_the_holder_can_hand_part_of_the_grant_on(self):
        ok, subject = self._check(self._sub(self.holder_signer, "did:web:helper.example.com"))
        assert ok is True
        assert subject["id"] == "did:web:helper.example.com"

    def test_the_parent_issuer_can_sign_a_sub_grant(self):
        ok, _ = self._check(self._sub(self.auth_signer, self.holder.did))
        assert ok is True

    def test_a_third_key_in_the_key_map_cannot_sub_grant(self):
        child = self._sub(self.mallory_signer, self.mallory.did)
        assert self._check(child) == (False, None)
        # Its own signature is good: the plain verify accepts it.
        assert geoscope.verify_geoscoped_grant(child, self.keys, now=self.now)[0] is True

    def test_a_third_key_cannot_sub_grant_to_the_holder_either(self):
        child = self._sub(self.mallory_signer, self.holder.did)
        assert self._check(child) == (False, None)

    def test_a_resolver_key_source_gives_the_same_answer(self):
        def roots(did):
            return self.roots.get(did)

        def holders(did):
            return self.holders.get(did)

        def check(child):
            return geoscope.verify_geoscoped_sub_grant(
                child, self.parent, root_keys=roots, holder_keys=holders, now=self.now
            )

        assert check(self._sub(self.mallory_signer, self.mallory.did)) == (False, None)
        assert check(self._sub(self.holder_signer, "did:web:helper.example.com"))[0]

    def test_a_sub_grant_from_the_holder_still_narrows(self):
        wide = geoscope.build_geoscoped_grant(
            self.holder_signer,
            holder_did="did:web:helper.example.com",
            grant_id="g3",
            region=SMALL,
            physical_scope={"maxForceN": 500.0, "maxSpeedMps": 1.0},
            parent_grant_id="g1",
            valid_seconds=1800,
            valid_from=T0,
        )
        assert self._check(wide) == (False, None)


# --------------------------------------------------------------------------- #
# Re-issue: the core decides, values compare as JSON values
# --------------------------------------------------------------------------- #

_BASE = {
    "type": ["VerifiableCredential", "X"],
    "issuer": "did:web:a.example.com",
    "validFrom": "2026-01-01T00:00:00Z",
    "validUntil": "2026-02-01T00:00:00Z",
}
_ORIGINAL = {
    **_BASE,
    "credentialSubject": {"id": "did:web:r.example.com", "tier": 1, "ops": ["a", "b"]},
}


@pytest.mark.parametrize(
    "subject, want",
    [
        ({"id": "did:web:r.example.com", "tier": 1, "ops": ["a"]}, True),
        ({"id": "did:web:r.example.com", "tier": True, "ops": ["a"]}, False),
        # 1.0 and 1 are one number, as every language reads the JSON.
        ({"id": "did:web:r.example.com", "tier": 1.0, "ops": ["a"]}, True),
        ({"id": "did:web:r.example.com", "tier": 1.5, "ops": ["a"]}, False),
        ({"id": "did:web:r.example.com", "tier": 1, "ops": [["a"]]}, False),
        ({"id": "did:web:r.example.com", "tier": 1, "ops": ["a", "c"]}, False),
    ],
)
def test_reissue_agrees_with_the_core(subject, want):
    reissued = {**_BASE, "credentialSubject": subject}
    core = _corecall.robotics(
        "preserves_or_narrows", {"params": {"original": _ORIGINAL, "reissued": reissued}}
    )
    assert core is want
    assert preserves_or_narrows(_ORIGINAL, reissued) is want


def test_reissue_with_input_that_has_no_json_form_is_not_a_narrowing():
    odd = {**_BASE, "credentialSubject": {"id": "did:web:r.example.com", "tier": {1, 2}}}
    assert preserves_or_narrows(odd, odd) is False
    assert preserves_or_narrows(_ORIGINAL, "not a credential") is False
    assert preserves_or_narrows(_ORIGINAL, _ORIGINAL, authority_did=7) is False


# --------------------------------------------------------------------------- #
# ROS 2: an action built in code that does not say who is near
# --------------------------------------------------------------------------- #

NEAR_CAP = {"maxSpeedMps": 5.0, "maxSpeedNearHumansMps": 0.1}


def test_a_proposed_action_that_does_not_say_is_checked_as_near():
    import vouch_ros2.core as rc

    pa = rc.ProposedAction(speed_mps=3.0)
    assert pa.near_humans is None
    assert pa.near_humans_given is False
    assert rc.missing_fields([NEAR_CAP], pa) == ["field_missing: near_humans"]
    assert pa.to_physical_action().near_humans is None

    said_no = rc.ProposedAction(speed_mps=3.0, near_humans=False)
    assert said_no.near_humans_given is True
    assert rc.missing_fields([NEAR_CAP], said_no) == []


def test_the_gate_denies_a_direct_proposed_action_under_a_near_cap():
    import test_ros2_action_gate as gate_tests
    import vouch_ros2.core as rc

    core = gate_tests.make_core(scope=dict(NEAR_CAP))
    denied = core.evaluate(rc.ProposedAction(action_id="a1", task="move", speed_mps=3.0))
    assert denied.allowed is False
    assert "field_missing: near_humans" in denied.reasons
    assert denied.denial_payload()["nearHumans"] is None

    allowed = core.evaluate(
        rc.ProposedAction(action_id="a2", task="move", speed_mps=3.0, near_humans=False)
    )
    assert allowed.allowed is True, allowed.reasons


def test_the_black_box_records_that_the_planner_did_not_say():
    import test_ros2_action_gate as gate_tests
    from vouch.profiles.robotics.blackbox import open_entry

    core = gate_tests.make_core(scope={"maxForceN": 50.0, "maxSpeedMps": 1.0})
    d = core.evaluate({"actionId": "a1", "task": "pick", "speedMps": 0.5, "forceN": 5.0})
    assert d.allowed is True, d.reasons
    body = open_entry(core.entries()[-1], b"\x11" * 32)
    assert body["nearHumans"] is None

    d = core.evaluate(
        {"actionId": "a2", "task": "pick", "speedMps": 0.5, "forceN": 5.0, "nearHumans": False}
    )
    assert d.allowed is True, d.reasons
    assert open_entry(core.entries()[-1], b"\x11" * 32)["nearHumans"] is False


# --------------------------------------------------------------------------- #
# The motion digest comes from the core
# --------------------------------------------------------------------------- #


def _core_digest(scope, samples):
    return _corecall.robotics("motion_digest", {"params": {"scope": scope, "samples": samples}})


@pytest.mark.parametrize(
    "scope",
    [
        None,
        {
            "maxForceN": 20.0,
            "maxSpeedMps": 1.0,
            "maxSpeedNearHumansMps": 0.25,
            "allowedZones": ["a"],
        },
        {"maxForceNN": 20.0},
        {},
    ],
)
def test_the_collector_digest_is_the_core_digest(scope):
    samples = [
        {"forceN": 5.0, "speedMps": 0.2, "nearHumans": True, "zone": "a"},
        {"forceN": 30.0, "speedMps": 0.5, "zone": "b"},
        {"speedMps": 0.8, "nearHumans": False, "zone": "a", "timeHm": "10:00"},
        {},
    ]
    c = MotionCollector(scope=scope)
    for s in samples:
        c.record(
            force_n=s.get("forceN"),
            speed_mps=s.get("speedMps"),
            near_humans=s.get("nearHumans"),
            zone=s.get("zone"),
            time_hm=s.get("timeHm"),
        )
    assert c.digest() == _core_digest(scope, samples)
    c.reset()
    assert c.digest() == _core_digest(scope, [])


def test_a_scope_with_no_json_form_counts_every_sample_as_a_breach():
    c = MotionCollector(scope={"maxForceN": float("nan")})
    c.record(force_n=1.0)
    d = c.digest()
    assert d["breachCount"] == 1
    assert d["scopeChecked"] is False
    assert d["withinEnvelope"] is False


@pytest.mark.parametrize(
    "kwargs",
    [
        {"near_humans": "yes"},
        {"near_humans": 1},
        {"zone": 7},
        {"time_hm": 1000},
        {"force_n": float("inf")},
        {"speed_mps": -1.0},
    ],
)
def test_a_malformed_sample_is_refused(kwargs):
    c = MotionCollector(scope={"maxForceN": 20.0})
    with pytest.raises(RoboticsError):
        c.record(**kwargs)
    assert c.digest()["samples"] == 0


def test_a_long_interval_still_gives_a_digest():
    """More samples than one core request can carry still give the core's digest."""
    scope = {"maxForceN": 20.0, "maxSpeedMps": 1.0, "allowedZones": ["a"]}
    c = MotionCollector(scope=scope)
    for _ in range(30000):
        c.record(force_n=5.0, speed_mps=0.5, near_humans=False, zone="a")
    c.record(force_n=50.0, speed_mps=0.5, near_humans=False, zone="b")
    d = c.digest()
    assert d["samples"] == 30001
    assert d["breachCount"] == 1
    assert d["zoneBreaches"] == 1
    assert d["maxForceN"] == 50.0
    assert d["scopeChecked"] is True
    assert d["withinEnvelope"] is False
