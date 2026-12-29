"""
A limit a robot check cannot apply never allows a motion.

Covers the rules that sit next to the readable-scope rule: an action must give
every value its scope limits, a hand-over envelope needs a force cap and a
speed cap, an operating domain needs to see the zones, a zoned door grant
needs a request from that zone, a geoscoped sub-grant keeps its parent's
limits, a re-issue keeps every field, an autonomy step holds only its two
members, and a motion digest says whether it was checked against a scope.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, _corecall, generate_identity
from vouch.profiles.robotics import (
    MotionCollector,
    PhysicalAction,
    authorize_access,
    attenuates_grant,
    build_access_grant,
    build_access_request,
    build_physical_scope_credential,
    check_physical_action,
    preserves_or_narrows,
)
from vouch.profiles.robotics import geoscope, handover, odd
from vouch.profiles.robotics.capability import verify_physical_scope_credential
from vouch.profiles.robotics.identity import RoboticsError

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
IN_WINDOW = T0 + timedelta(minutes=5)
FULL = {
    "maxForceN": 20.0,
    "maxSpeedMps": 0.5,
    "maxSpeedNearHumansMps": 0.25,
    "allowedZones": ["cell-3"],
    "shiftWindows": [{"start": "08:00", "end": "18:00"}],
}
SPHERE = {"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 50.0}
INNER = {"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 10.0}


def _party(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


# --------------------------------------------------------------------------- #
# An action must give every value its scope limits
# --------------------------------------------------------------------------- #


def test_an_action_with_no_values_is_refused_once_per_limit():
    res = check_physical_action(FULL, PhysicalAction())
    assert res.ok is False
    assert res.reasons == [
        "field_missing: force_n",
        "field_missing: speed_mps",
        "field_missing: zone",
        "field_missing: time_hm",
    ]


@pytest.mark.parametrize(
    "scope",
    [
        {"allowedZones": []},
        {"shiftWindows": []},
        {"allowedZones": ["dock"]},
        {"shiftWindows": [{"start": "00:00", "end": "00:00"}]},
    ],
)
def test_a_zone_or_time_scope_refuses_a_motion_that_leaves_it_out(scope):
    loud = PhysicalAction(force_n=9999, speed_mps=99, near_humans=True)
    res = check_physical_action(scope, loud)
    assert res.ok is False
    assert all(r.startswith("field_missing:") for r in res.reasons)


def test_the_typed_action_left_unsaid_is_checked_as_near():
    # Left as None the action does not say, and it gets the near-human cap.
    # False says no person is near.
    scope = {"maxSpeedNearHumansMps": 0.1}
    assert check_physical_action(scope, PhysicalAction(speed_mps=3.0)).ok is False
    assert check_physical_action(scope, PhysicalAction(speed_mps=3.0, near_humans=False)).ok
    assert check_physical_action(scope, PhysicalAction(speed_mps=3.0, near_humans=True)).ok is False


def test_a_json_action_that_leaves_out_near_humans_gets_the_near_human_cap():
    scope = {"maxSpeedNearHumansMps": 0.1}
    res = _corecall.robotics(
        "check_physical_action_scope", {"scope": scope, "action": {"speedMps": 3.0}}
    )
    assert res["ok"] is False
    assert res["reasons"] == ["near_humans speed_exceeded: 3 m/s > 0.1 m/s"]
    said_no = {"speedMps": 3.0, "nearHumans": False}
    res = _corecall.robotics("check_physical_action_scope", {"scope": scope, "action": said_no})
    assert res["ok"] is True


def test_a_motion_sample_that_leaves_out_a_limited_value_is_a_breach():
    c = MotionCollector(scope=FULL)
    c.record(force_n=1.0, speed_mps=0.1, zone="cell-3")  # no time, and the scope has windows
    assert c.digest()["breachCount"] == 1


def test_a_scope_credential_still_verifies():
    kp, signer = _party("fleet.example.com")
    cred = build_physical_scope_credential(
        signer, subject_did="did:web:r", max_force_n=50, max_speed_mps=1.0, valid_seconds=600
    )
    ok, scope = verify_physical_scope_credential(cred, {kp.did: kp.public_key_jwk})
    assert ok is True and scope == {"maxForceN": 50.0, "maxSpeedMps": 1.0}
    other, _ = _party("stranger.example.com")
    assert verify_physical_scope_credential(cred, {kp.did: other.public_key_jwk}) == (False, None)
    tampered = json.loads(json.dumps(cred))
    tampered["credentialSubject"]["physicalScope"]["maxForceN"] = 500.0
    assert verify_physical_scope_credential(tampered, {kp.did: kp.public_key_jwk}) == (
        False,
        None,
    )


# --------------------------------------------------------------------------- #
# The hand-over envelope needs a force cap and a speed cap
# --------------------------------------------------------------------------- #


def _envelope(force, speed, scope):
    return _corecall.robotics(
        "handover_in_envelope", {"params": {"forceN": force, "speedMps": speed, "scope": scope}}
    )


@pytest.mark.parametrize(
    "scope, force, speed",
    [
        ({"maxSpeedMps": 0.2}, 10000.0, 0.1),
        ({"maxSpeedNearHumansMps": 0.2}, 10000.0, 0.1),
        ({"maxForceN": 10.0}, 5.0, 100.0),
        ({"allowedZones": ["a"]}, 1.0, 0.1),
    ],
)
def test_a_scope_that_leaves_force_or_speed_open_is_never_an_envelope(scope, force, speed):
    assert _envelope(force, speed, scope) is False


def test_a_force_cap_with_a_speed_cap_is_an_envelope():
    assert _envelope(5.0, 0.1, {"maxForceN": 10.0, "maxSpeedNearHumansMps": 0.2}) is True
    assert _envelope(5.0, 0.1, {"maxForceN": 10.0, "maxSpeedMps": 0.2}) is True
    assert _envelope(50.0, 0.1, {"maxForceN": 10.0, "maxSpeedMps": 0.2}) is False


def test_a_signed_handover_against_a_speed_only_scope_is_not_in_envelope():
    _, robot = _party("robot.example.com")
    cred = handover.build_human_handover(
        robot,
        robot_did=robot.get_did(),
        recipient="nurse-1",
        object_id="tray-1",
        force_n=5000.0,
        speed_mps=0.1,
        scope={"maxSpeedMps": 0.2},
    )
    assert cred["credentialSubject"]["inEnvelope"] is False


# --------------------------------------------------------------------------- #
# The operating domain needs to see the zones
# --------------------------------------------------------------------------- #


def test_an_empty_observed_zone_list_is_not_observed():
    res = odd.check_in_domain({"allowedZones": ["a"]}, {"zones": []})
    assert res.ok is False
    assert res.reasons == ["not_observed: zones"]
    assert odd.check_in_domain({"allowedZones": ["a"]}, {"zones": ["a"]}).ok is True


# --------------------------------------------------------------------------- #
# A zoned door grant works only from that zone
# --------------------------------------------------------------------------- #


class TestAccessZone:
    def setup_method(self):
        self.op_kp, self.operator = _party("ops.example.com")
        self.robot_kp, self.robot = _party("robot-a.example.com")
        self.grant = build_access_grant(
            self.operator,
            robot_did=self.robot_kp.did,
            resource="door-7",
            operations=["open"],
            zone="lab-1",
            valid_seconds=3600,
            granted_at=T0,
        )

    def _authorize(self, zone, grant=None):
        request = build_access_request(
            self.robot,
            robot_did=self.robot_kp.did,
            resource="door-7",
            operation="open",
            requested_at=IN_WINDOW,
            zone=zone,
        )
        return authorize_access(
            grant or self.grant,
            request,
            {self.op_kp.did: self.op_kp.public_key_jwk},
            {self.robot_kp.did: self.robot_kp.public_key_jwk},
            now=IN_WINDOW,
            seen_nonces=set(),
        )

    def test_a_request_from_the_grant_zone_is_allowed(self):
        res = self._authorize("lab-1")
        assert res.ok is True and res.reasons == []

    def test_a_request_from_another_zone_is_refused(self):
        res = self._authorize("lab-2")
        assert res.ok is False
        assert res.reasons == ["request is from a zone the grant does not allow"]

    def test_a_request_that_names_no_zone_is_refused(self):
        res = self._authorize(None)
        assert res.ok is False
        assert res.reasons == ["request does not name the zone the grant is limited to"]

    def test_a_grant_with_no_zone_allows_any_request(self):
        open_grant = build_access_grant(
            self.operator,
            robot_did=self.robot_kp.did,
            resource="door-7",
            operations=["open"],
            valid_seconds=3600,
            granted_at=T0,
        )
        assert self._authorize(None, grant=open_grant).ok is True
        assert self._authorize("lab-2", grant=open_grant).ok is True

    def test_a_grant_whose_signed_zone_is_not_a_string_does_not_verify(self):
        from vouch.crypto.data_integrity import build_proof, signer_verification_method

        forged = json.loads(json.dumps(self.grant))
        forged.pop("proof")
        forged["credentialSubject"]["zone"] = ["lab-1"]
        forged["proof"] = build_proof(
            forged,
            self.operator._raw_priv,
            verification_method=signer_verification_method(self.op_kp.did),
            created=T0,
        )
        res = self._authorize("lab-1", grant=forged)
        assert res.ok is False
        assert res.reasons == ["grant invalid or out of window"]

    def test_an_empty_zone_is_refused_when_building(self):
        with pytest.raises(RoboticsError):
            build_access_request(
                self.robot,
                robot_did=self.robot_kp.did,
                resource="door-7",
                operation="open",
                zone="",
            )
        with pytest.raises(RoboticsError):
            build_access_grant(
                self.operator,
                robot_did=self.robot_kp.did,
                resource="door-7",
                operations=["open"],
                zone="",
                valid_seconds=60,
            )


@pytest.mark.parametrize(
    "parent_zone, child_zone, want",
    [
        ("lab-1", "lab-1", True),
        ("lab-1", None, False),
        ("lab-1", "lab-2", False),
        (["lab-1"], "anywhere", False),
        (7, "anywhere", False),
        ("", "anywhere", False),
        (None, ["lab-1"], False),
        (None, "lab-1", True),
    ],
)
def test_grant_attenuation_reads_the_zone_strictly(parent_zone, child_zone, want):
    def grant(zone):
        subject = {"resource": "door-7", "operations": ["open"]}
        if zone is not None:
            subject["zone"] = zone
        return {"credentialSubject": subject}

    assert attenuates_grant(grant(parent_zone), grant(child_zone)) is want


# --------------------------------------------------------------------------- #
# A geoscoped sub-grant keeps its parent's limits
# --------------------------------------------------------------------------- #


class TestGeoscopedSubGrant:
    def setup_method(self):
        self.kp, self.signer = _party("authority.example.com")
        self.keys = {self.kp.did: self.kp.public_key_jwk}
        # One start time for every grant: a sub-grant may not end after its parent.
        self.start = datetime.now(timezone.utc)
        self.parent = self._grant("g-parent", SPHERE, {"maxForceN": 10.0}, parent_id=None)

    def _grant(self, grant_id, region, scope, parent_id="g-parent", seconds=600):
        return geoscope.build_geoscoped_grant(
            self.signer,
            holder_did="did:web:r",
            grant_id=grant_id,
            region=region,
            physical_scope=scope,
            parent_grant_id=parent_id,
            valid_seconds=seconds,
            valid_from=self.start,
        )

    def test_a_narrower_sub_grant_verifies(self):
        child = self._grant("g-1", INNER, {"maxForceN": 5.0})
        ok, subject = geoscope.verify_geoscoped_sub_grant(child, self.parent, root_keys=self.keys)
        assert ok is True and subject["grantId"] == "g-1"

    @pytest.mark.parametrize(
        "region, scope",
        [
            (INNER, {"maxForceN": 1000.0}),
            (INNER, None),
            (INNER, {"allowedZones": ["a"]}),
            ({**SPHERE, "radiusM": 500.0}, {"maxForceN": 5.0}),
        ],
    )
    def test_a_sub_grant_that_drops_or_widens_a_limit_is_refused(self, region, scope):
        child = self._grant("g-2", region, scope)
        assert geoscope.verify_geoscoped_sub_grant(child, self.parent, root_keys=self.keys) == (
            False,
            None,
        )

    def test_a_sub_grant_that_outlives_its_parent_is_refused(self):
        child = self._grant("g-long", INNER, {"maxForceN": 5.0}, seconds=30 * 24 * 3600)
        assert geoscope.verify_geoscoped_sub_grant(child, self.parent, root_keys=self.keys) == (
            False,
            None,
        )

    @pytest.mark.parametrize("parent_id", ["OTHER", None, "g-1"])
    def test_a_sub_grant_must_name_its_parent(self, parent_id):
        child = self._grant("g-1", INNER, {"maxForceN": 5.0}, parent_id=parent_id)
        assert geoscope.verify_geoscoped_sub_grant(child, self.parent, root_keys=self.keys) == (
            False,
            None,
        )

    def test_the_region_only_check_is_unchanged(self):
        child = self._grant("g-3", INNER, None)
        ok, parent = geoscope.verify_geoscoped_grant(self.parent, self.keys)
        assert ok
        ok, _ = geoscope.verify_geoscoped_grant(child, self.keys, parent_region=parent["region"])
        assert ok is True

    def test_a_parent_that_is_not_a_verified_grant_refuses(self):
        child = self._grant("g-4", INNER, {"maxForceN": 5.0})
        subject = self.parent["credentialSubject"]
        for parent in (None, {}, subject, "g-parent"):
            assert geoscope.verify_geoscoped_sub_grant(child, parent, root_keys=self.keys) == (
                False,
                None,
            )

    def test_a_parent_under_a_wrong_key_refuses(self):
        other, other_signer = _party("other.example.com")
        child = self._grant("g-5", INNER, {"maxForceN": 5.0})
        keys = {other.did: other.public_key_jwk}
        assert geoscope.verify_geoscoped_sub_grant(child, self.parent, root_keys=keys) == (
            False,
            None,
        )

    def test_a_tampered_parent_or_child_is_refused(self):
        child = self._grant("g-6", INNER, {"maxForceN": 5.0})
        bad_child = copy.deepcopy(child)
        bad_child["credentialSubject"]["physicalScope"]["maxForceN"] = 1.0
        assert geoscope.verify_geoscoped_sub_grant(bad_child, self.parent, root_keys=self.keys) == (
            False,
            None,
        )
        bad_parent = copy.deepcopy(self.parent)
        bad_parent["credentialSubject"]["physicalScope"]["maxForceN"] = 1000.0
        assert geoscope.verify_geoscoped_sub_grant(child, bad_parent, root_keys=self.keys) == (
            False,
            None,
        )


# --------------------------------------------------------------------------- #
# A re-issue keeps every field
# --------------------------------------------------------------------------- #


def _reissue(**subject):
    return {
        "type": ["VerifiableCredential", "EphemerisScopedGrantCredential"],
        "issuer": "did:web:authority.example.com",
        "credentialSubject": {"id": "did:web:r", "grantId": "g-1", **subject},
    }


def test_a_reissue_that_drops_a_limit_is_not_a_narrowing():
    original = _reissue(region=SPHERE, physicalScope={"maxForceN": 10.0}, zones=["a"])
    narrower = _reissue(region=SPHERE, physicalScope={"maxForceN": 5.0}, zones=["a"])
    assert preserves_or_narrows(original, narrower) is True
    assert preserves_or_narrows(original, _reissue(region=SPHERE, zones=["a"])) is False
    no_list = _reissue(region=SPHERE, physicalScope={"maxForceN": 5.0})
    assert preserves_or_narrows(original, no_list) is False
    widened = _reissue(region=SPHERE, physicalScope={"maxForceN": 50.0}, zones=["a"])
    assert preserves_or_narrows(original, widened) is False


def test_python_and_the_core_agree_on_a_dropped_field():
    original = _reissue(region=SPHERE, physicalScope={"maxForceN": 10.0})
    dropped = _reissue(region=SPHERE)
    core = _corecall.robotics(
        "preserves_or_narrows", {"params": {"original": original, "reissued": dropped}}
    )
    assert core is False
    assert preserves_or_narrows(original, dropped) is False


# --------------------------------------------------------------------------- #
# An autonomy step holds only its staleness limit and its scope
# --------------------------------------------------------------------------- #


def test_a_limit_on_the_step_outside_its_scope_is_refused():
    steps = [{"maxStalenessEpochs": 0, "physicalScope": {"allowedZones": ["a"]}, "maxForceN": 5}]
    problem = _corecall.robotics("schedule_problem", {"params": {"steps": steps}})
    assert problem is not None
    fine = [{"maxStalenessEpochs": 0, "physicalScope": {"allowedZones": ["a"], "maxForceN": 5}}]
    assert _corecall.robotics("schedule_problem", {"params": {"steps": fine}}) is None


# --------------------------------------------------------------------------- #
# A motion digest says whether it was checked
# --------------------------------------------------------------------------- #


def test_a_digest_with_no_scope_is_not_monitoring_evidence():
    from vouch.profiles.robotics.conformance import check_conformance

    c = MotionCollector()
    c.record(force_n=5000.0, speed_mps=50.0, near_humans=True)
    digest = c.digest()
    assert digest["scopeChecked"] is False and digest["withinEnvelope"] is True
    heartbeat = {
        "type": ["VerifiableCredential", "RobotHeartbeatCredential"],
        "credentialSubject": {"id": "did:web:r", "motionDigest": digest},
    }
    report = check_conformance([heartbeat], "iso-ts-15066")
    met = {r["id"]: r["satisfied"] for r in report["requirements"]}
    assert met["iso15066-monitoring"] is False


def test_a_digest_with_scope_checked_given_as_text_is_malformed():
    from vouch.profiles.robotics.liveness import validate_motion_digest

    c = MotionCollector(scope=FULL)
    digest = dict(c.digest(), scopeChecked="yes")
    with pytest.raises(RoboticsError):
        validate_motion_digest(digest)
