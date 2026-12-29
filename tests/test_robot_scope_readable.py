"""A robot scope the checks cannot read in full never allows a motion.

The plain robotics checks take their limits as JSON objects: a physical scope,
a lease or grant scope, a handover envelope, a geoscope region, a kinematic
envelope. A member the check does not know (a misspelt cap, or a whole signed
credential handed in where the scope goes), or a scope with no limit at all,
is refused.

The shared vector test-vectors/robotics/scope_vector.json pins the same cases
for every language.
"""

import copy
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, _corecall, generate_identity
from vouch.profiles.robotics import (
    PhysicalAction,
    attenuates,
    build_delegation_lease,
    build_physical_scope_credential,
    check_physical_action,
    lease_permits,
    verify_delegation_lease,
    verify_physical_scope_credential,
)
from vouch.profiles.robotics import capability, conformance, geoscope, handover, localization, odd
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics.liveness import MotionCollector
from vouch.profiles.robotics.wear import attenuate_for_wear

VECTOR = os.path.join(
    os.path.dirname(__file__), "..", "test-vectors", "robotics", "scope_vector.json"
)

SCOPE = {"maxForceN": 20, "maxSpeedMps": 0.5, "maxSpeedNearHumansMps": 0.25}
FAST = PhysicalAction(force_n=80, speed_mps=2.0, near_humans=True)
GENTLE = PhysicalAction(force_n=10, speed_mps=0.2, near_humans=True)


def _signer():
    kp = generate_identity("authority.example.com")
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


@pytest.fixture(scope="module")
def signed_scope():
    kp, signer = _signer()
    cred = build_physical_scope_credential(
        signer,
        subject_did="did:web:robot.example.com",
        max_force_n=20,
        max_speed_mps=0.5,
        max_speed_near_humans_mps=0.25,
        valid_seconds=3600,
        # A module fixture runs before the per-test opt-out.
        post_quantum=False,
    )
    return kp, signer, cred


# --------------------------------------------------------------------------- #
# The four cases: a real scope, misspelt limits, an empty scope, a credential
# --------------------------------------------------------------------------- #


def test_a_real_scope_refuses_a_fast_motion_with_two_reasons():
    res = check_physical_action(SCOPE, FAST)
    assert res.ok is False
    assert len(res.reasons) == 2
    assert res.reasons[0].startswith("force_exceeded")
    assert res.reasons[1].startswith("near_humans speed_exceeded")


def test_a_real_scope_allows_a_gentle_motion():
    assert check_physical_action(SCOPE, GENTLE).ok is True


def test_misspelt_limits_are_refused():
    res = check_physical_action({"maxForceNN": 20, "maxSpeedMsp": 0.5}, FAST)
    assert res.ok is False
    assert 'scope_malformed: unknown member "maxForceNN"' in res.reasons
    assert 'scope_malformed: unknown member "maxSpeedMsp"' in res.reasons
    assert "scope_malformed: the scope sets no limit" in res.reasons
    # A gentle motion is refused too: the scope cannot be read at all.
    assert check_physical_action({"maxForceNN": 20}, GENTLE).ok is False


def test_one_unknown_member_beside_real_limits_is_refused():
    res = check_physical_action({**SCOPE, "maxSpeedNearHuman": 0.1}, GENTLE)
    assert res.ok is False
    assert res.reasons == ['scope_malformed: unknown member "maxSpeedNearHuman"']


def test_an_empty_scope_is_refused():
    res = check_physical_action({}, GENTLE)
    assert res.ok is False
    assert res.reasons == ["scope_malformed: the scope sets no limit"]
    assert check_physical_action({}, PhysicalAction()).ok is False


def test_a_signed_credential_in_place_of_a_scope_is_refused(signed_scope):
    _, _, cred = signed_scope
    res = check_physical_action(cred, GENTLE)
    assert res.ok is False
    assert 'scope_malformed: unknown member "credentialSubject"' in res.reasons
    assert 'scope_malformed: unknown member "proof"' in res.reasons
    # Its own physicalScope is a real scope, and that is what to pass.
    assert check_physical_action(cred["credentialSubject"]["physicalScope"], GENTLE).ok


@pytest.mark.parametrize("not_a_scope", [[], [SCOPE], "maxForceN", 20, None, True])
def test_anything_but_a_plain_object_is_refused(not_a_scope):
    res = check_physical_action(not_a_scope, GENTLE)
    assert res.ok is False
    assert res.reasons == ["scope_malformed: not an object"]


def test_scope_problems_names_each_problem(signed_scope):
    _, _, cred = signed_scope
    assert capability.scope_problems(SCOPE) == []
    assert capability.scope_problems({"allowedZones": []}) == []
    assert capability.scope_problems({}) == ["scope_malformed: the scope sets no limit"]
    assert len(capability.scope_problems(cred)) >= 6
    # A cap with no JSON form and an unknown member is still refused.
    assert capability.scope_problems({"maxForceNN": float("nan")})


def test_a_time_window_with_an_extra_member_is_refused():
    extra = {"start": "06:00", "end": "18:00", "days": ["mon"]}
    assert capability.parse_window(extra) is None
    res = check_physical_action({"shiftWindows": [extra]}, PhysicalAction(time_hm="09:00"))
    assert res.ok is False
    assert res.reasons == ["scope_malformed: shiftWindows is not a list of HH:MM windows"]
    res = odd.check_in_domain({"timeWindows": [extra]}, {"timeHm": "09:00"})
    assert res.ok is False
    assert res.reasons == ["domain_malformed: timeWindows"]


def test_a_scope_that_limits_only_zones_or_times_still_checks():
    assert check_physical_action({"allowedZones": ["a"]}, PhysicalAction(zone="a")).ok
    assert not check_physical_action({"allowedZones": ["a"]}, PhysicalAction(zone="b")).ok
    windows = {"shiftWindows": [{"start": "06:00", "end": "18:00"}]}
    assert check_physical_action(windows, PhysicalAction(time_hm="09:00")).ok
    assert not check_physical_action(windows, PhysicalAction(time_hm="23:00")).ok


# --------------------------------------------------------------------------- #
# The signed scope and the other places a scope is read
# --------------------------------------------------------------------------- #


def test_a_scope_credential_with_no_limit_is_not_built():
    _, signer = _signer()
    with pytest.raises(RoboticsError, match="sets no limit"):
        build_physical_scope_credential(signer, subject_did="did:web:r", valid_seconds=60)


def test_a_signed_scope_that_cannot_be_read_does_not_verify(signed_scope):
    kp, signer, cred = signed_scope
    from vouch.crypto.data_integrity import build_proof, signer_verification_method

    assert verify_physical_scope_credential(cred, {kp.did: kp.public_key_jwk})[0]
    for bad in ({}, {"maxForceNN": 20}):
        forged = copy.deepcopy(cred)
        forged.pop("proof")
        forged["credentialSubject"]["physicalScope"] = bad
        forged["proof"] = build_proof(
            forged,
            signer._raw_priv,
            verification_method=signer_verification_method(kp.did),
        )
        assert verify_physical_scope_credential(forged, {kp.did: kp.public_key_jwk}) == (
            False,
            None,
        )


def test_attenuation_needs_two_readable_scopes():
    assert attenuates(SCOPE, {**SCOPE, "maxForceN": 10})
    assert not attenuates(SCOPE, {**SCOPE, "maxForceNX": 1})
    assert not attenuates({**SCOPE, "maxForceNX": 1}, SCOPE)
    assert not attenuates({}, SCOPE)
    assert not attenuates(SCOPE, {})


def test_a_lease_scope_must_be_readable():
    kp, signer = _signer()
    for bad in ({}, {"maxForceNN": 20}):
        with pytest.raises(RoboticsError, match="scope_malformed"):
            build_delegation_lease(
                signer, robot_did="did:web:r", lease_id="l1", scope=bad, valid_seconds=60
            )
    good = build_delegation_lease(
        signer, robot_did="did:web:r", lease_id="l1", scope=SCOPE, valid_seconds=600
    )
    keys = {kp.did: kp.public_key_jwk}
    ok, subject = verify_delegation_lease(good, keys, expected_robot="did:web:r")
    assert ok
    assert lease_permits(subject, GENTLE, good, public_key=keys)
    assert not lease_permits(subject, FAST, good, public_key=keys)


def test_a_handover_envelope_needs_a_force_or_speed_limit():
    _, signer = _signer()
    robot = signer.get_did()

    def verdict(scope):
        cred = handover.build_human_handover(
            signer,
            robot_did=robot,
            recipient="did:web:person",
            object_id="cup",
            force_n=5.0,
            speed_mps=0.1,
            scope=scope,
        )
        return cred["credentialSubject"]["inEnvelope"]

    assert verdict(SCOPE) is True
    assert verdict({}) is False
    assert verdict({"maxForceNN": 20}) is False
    assert verdict({"allowedZones": ["cell-1"]}) is False


def test_a_domain_that_limits_nothing_is_out_of_domain():
    res = odd.check_in_domain({}, {})
    assert res.ok is False
    assert res.reasons == ["domain_malformed: the domain sets no limit"]
    assert odd.check_in_domain({"conditions": {}}, {"conditions": {}}).ok is False
    assert odd.check_in_domain({"maxSpeedMps": 2.0}, {"maxSpeedMps": 1.0}).ok is True
    res = odd.check_in_domain({"maxSpeedMPS": 2.0}, {"maxSpeedMps": 1.0})
    assert res.ok is False
    assert res.reasons[0] == "unknown_dimension: maxSpeedMPS"


def test_a_region_with_an_unknown_member_is_refused():
    sphere = {"type": "sphere", "centerM": [0, 0, 0], "radiusM": 50.0}
    assert geoscope.region_contains(sphere, [1, 1, 0])
    with pytest.raises(RoboticsError, match="unknown region member"):
        geoscope.region_contains({**sphere, "radiusMax": 5.0}, [1, 1, 0])
    with pytest.raises(RoboticsError, match="unknown region member"):
        geoscope.region_attenuates(sphere, {**sphere, "radiusM": 1.0, "maxAltM": 3})
    assert not geoscope.geoscope_permits({"region": {**sphere, "radiusMax": 5.0}}, [1, 1, 0])
    assert not geoscope.geoscope_permits(
        {"region": sphere, "physicalScope": {"maxForceNN": 20}}, [1, 1, 0]
    )
    assert not geoscope.geoscope_permits({"region": sphere, "physicalScope": {}}, [1, 1, 0])
    assert geoscope.geoscope_permits({"region": sphere, "physicalScope": SCOPE}, [1, 1, 0])


def test_a_geoscoped_grant_scope_must_be_readable():
    kp, signer = _signer()
    sphere = {"type": "sphere", "centerM": [0, 0, 0], "radiusM": 50.0}
    with pytest.raises(RoboticsError, match="scope_malformed"):
        geoscope.build_geoscoped_grant(
            signer,
            holder_did="did:web:r",
            grant_id="g1",
            region=sphere,
            valid_seconds=60,
            physical_scope={"maxForceNN": 20},
        )
    good = geoscope.build_geoscoped_grant(
        signer,
        holder_did="did:web:r",
        grant_id="g1",
        region=sphere,
        valid_seconds=600,
        physical_scope=SCOPE,
    )
    ok, subject = geoscope.verify_geoscoped_grant(good, {kp.did: kp.public_key_jwk})
    assert ok and geoscope.geoscope_permits(subject, [1, 1, 0])


@pytest.mark.parametrize(
    "envelope",
    [
        {},
        {"maxSpeedMPS": 1000.0},
        {"maxSpeedMps": 2.0, "note": "x"},
        {"maxSpeedMps": 2.0, "maxDeltaVMps": 1.0},
        {"maxSpeedMps": -1.0},
        {"maxSpeedMps": "2"},
        {"model": "j2", "maxDeltaVMps": 1.0},
        {"model": "two-body", "maxDeltaVMPS": 1.0},
        {"model": "two-body", "muM3S2": 0},
    ],
)
def test_a_kinematic_envelope_that_cannot_be_read_is_refused(envelope):
    with pytest.raises(RoboticsError):
        localization.kinematically_reachable(
            prior_position=[7.0e6, 0, 0],
            claimed_position=[7.0e6, 10, 0],
            elapsed_seconds=10,
            envelope=envelope,
            prior_velocity=[0.0, 7600.0, 0.0],
        )


def test_a_real_kinematic_envelope_still_decides():
    kw = dict(prior_position=[0, 0, 0], claimed_position=[10, 0, 0], elapsed_seconds=10)
    assert localization.kinematically_reachable(envelope={"maxSpeedMps": 2.0}, **kw)
    assert not localization.kinematically_reachable(envelope={"maxSpeedMps": 0.5}, **kw)
    assert localization.kinematically_reachable(envelope={"maxDeltaVMps": 2.0}, **kw)


def test_wear_needs_a_readable_scope():
    assert attenuate_for_wear(SCOPE, 0.5)["maxForceN"] == 10
    for bad in ({}, {"maxForceNN": 20}):
        with pytest.raises(RoboticsError):
            attenuate_for_wear(bad, 0.5)


def test_conformance_counts_only_a_readable_scope():
    def limits_met(physical_scope):
        cred = {
            "type": ["VerifiableCredential", "PhysicalCapabilityScope"],
            "credentialSubject": {"id": "did:web:r", "physicalScope": physical_scope},
        }
        report = conformance.check_conformance([cred], "ul-3300", robot_did="did:web:r")
        return {r["id"]: r["satisfied"] for r in report["requirements"]}["ul3300-operating-limits"]

    real = {**SCOPE, "allowedZones": ["a"]}
    assert limits_met(real) is True
    assert limits_met({**real, "maxForceNX": 1}) is False
    assert limits_met({"maxSpeedMps": "fast", "allowedZones": ["a"]}) is False


def test_a_motion_log_against_an_unreadable_scope_counts_every_sample():
    collector = MotionCollector(scope={"maxForceNN": 20})
    collector.record(force_n=1.0, speed_mps=0.1)
    digest = collector.digest()
    assert digest["withinEnvelope"] is False
    assert digest["breachCount"] == 1


# --------------------------------------------------------------------------- #
# The shared vector
# --------------------------------------------------------------------------- #


def _vector():
    with open(VECTOR, encoding="utf-8") as f:
        return json.load(f)


def test_the_scope_vector_is_big_enough():
    assert len(_vector()["cases"]) >= 60


@pytest.mark.parametrize("case", _vector()["cases"], ids=lambda c: c["name"])
def test_scope_vector_case(case):
    if case.get("error"):
        with pytest.raises((_corecall.CoreError, ValueError)):
            _corecall.robotics(case["fn"], case["request"])
        return
    assert _corecall.robotics(case["fn"], case["request"]) == case["expect"]


def test_the_lease_window_in_the_vector_is_still_open():
    # The vector's leases run for an hour from its fixed start; its `now` is
    # inside that hour, so a refusal there is about the scope, never the time.
    now = datetime.fromisoformat(_vector()["now"].replace("Z", "+00:00"))
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert start <= now < start + timedelta(hours=1)


@pytest.mark.parametrize("case", _vector()["typedActions"], ids=lambda c: c["name"])
def test_scope_vector_typed_action(case):
    # The same move through the typed PhysicalAction, with any value the case
    # leaves out left unset.
    a = case["action"]
    action = PhysicalAction(
        force_n=a.get("forceN"),
        speed_mps=a.get("speedMps"),
        near_humans=a.get("nearHumans"),
        zone=a.get("zone"),
        time_hm=a.get("timeHm"),
    )
    res = check_physical_action(case["scope"], action)
    assert {"ok": res.ok, "reasons": res.reasons} == case["expect"]
