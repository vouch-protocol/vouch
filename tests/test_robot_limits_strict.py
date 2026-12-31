"""Robot limits are read strictly, everywhere they enter.

- An action that does not say whether a person is near is checked as if one
  were, in the typed Python API and in the motion collector, the same as the
  core's JSON check.
- A motion digest only says its samples were checked when its scope could be
  read in full, and monitoring evidence needs at least one sample.
- The core builders refuse a parameter they do not know, so a misspelt limit
  never drops out of a signed credential.
- A signed grant with a subject member it does not define is refused.
- Grant attenuation needs two real grants.
- A scope credential verifies through one core call.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, _corecall, generate_identity
from vouch.crypto import data_integrity
from vouch.profiles.robotics import (
    PhysicalAction,
    build_physical_scope_credential,
    check_physical_action,
    conformance,
)
from vouch.profiles.robotics import _core, access, geoscope
from vouch.profiles.robotics.capability import verify_physical_scope_credential
from vouch.profiles.robotics.liveness import MotionCollector

NEAR_ONLY = {"maxSpeedNearHumansMps": 0.1}
SPHERE = {"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 50.0}


def _party(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


def _resign(credential, signer):
    c = copy.deepcopy(credential)
    c.pop("proof", None)
    c["proof"] = data_integrity.build_proof(
        c,
        signer._raw_priv,
        verification_method=data_integrity.signer_verification_method(signer.get_did()),
        proof_purpose="assertionMethod",
    )
    return c


# --------------------------------------------------------------------------- #
# Not saying whether a person is near counts as near
# --------------------------------------------------------------------------- #


def test_the_typed_default_does_not_say_whether_a_person_is_near():
    assert PhysicalAction().near_humans is None


def test_an_unsaid_person_near_gets_the_near_human_cap():
    res = check_physical_action(NEAR_ONLY, PhysicalAction(speed_mps=3.0))
    assert res.ok is False
    assert res.reasons == ["near_humans speed_exceeded: 3 m/s > 0.1 m/s"]


def test_the_typed_check_matches_the_core_json_check():
    scope = {"maxSpeedMps": 20.0, "maxSpeedNearHumansMps": 8.0, "allowedZones": ["downtown"]}
    typed = check_physical_action(scope, PhysicalAction(speed_mps=15.0, zone="downtown"))
    raw = _corecall.robotics(
        "check_physical_action_scope",
        {"scope": scope, "action": {"speedMps": 15.0, "zone": "downtown"}},
    )
    assert typed.ok is False and raw["ok"] is False
    assert typed.reasons == raw["reasons"]


def test_saying_no_person_is_near_gets_the_plain_cap():
    assert check_physical_action(NEAR_ONLY, PhysicalAction(speed_mps=3.0, near_humans=False)).ok


@pytest.mark.parametrize("bad", [1, 0, "yes", "false", [], {}])
def test_a_near_humans_that_is_not_a_boolean_is_refused(bad):
    res = check_physical_action(NEAR_ONLY, PhysicalAction(speed_mps=0.01, near_humans=bad))
    assert res.ok is False
    assert res.reasons == ["action_malformed: near_humans is not a boolean"]


def test_the_collector_counts_an_unsaid_sample_against_the_near_human_cap():
    collector = MotionCollector(scope=NEAR_ONLY)
    collector.record(speed_mps=3.0)
    digest = collector.digest()
    assert digest["breachCount"] == 1 and digest["withinEnvelope"] is False
    assert digest["maxSpeedNearHumansMps"] == 3.0
    assert collector.snapshot_samples()[0].near_humans is None


def test_the_collector_matches_the_core_collector():
    collector = MotionCollector(scope=NEAR_ONLY)
    collector.record(speed_mps=3.0)
    collector.record(speed_mps=3.0, near_humans=False)
    core = _corecall.robotics(
        "motion_digest",
        {
            "params": {
                "scope": NEAR_ONLY,
                "samples": [{"speedMps": 3.0}, {"speedMps": 3.0, "nearHumans": False}],
            }
        },
    )
    assert collector.digest() == core


# --------------------------------------------------------------------------- #
# A digest says "checked" only for a scope it could read, with samples
# --------------------------------------------------------------------------- #


def _heartbeat(digest):
    return {
        "type": ["VerifiableCredential", "RobotHeartbeatCredential"],
        "credentialSubject": {"id": "did:web:robot.example.com", "motionDigest": digest},
    }


def _monitoring(digest):
    report = conformance.check_conformance([_heartbeat(digest)], "iso-ts-15066")
    return {r["id"]: r["satisfied"] for r in report["requirements"]}["iso15066-monitoring"]


@pytest.mark.parametrize("scope", [{"maxForceNN": 1}, {}, {"maxForceN": "20"}])
def test_an_unreadable_scope_is_never_checked_monitoring(scope):
    digest = MotionCollector(scope=scope).digest()
    assert digest["scopeChecked"] is False
    assert _monitoring(digest) is False


def test_a_readable_scope_with_no_samples_is_not_monitoring_evidence():
    digest = MotionCollector(scope={"maxForceN": 20.0}).digest()
    assert digest["scopeChecked"] is True and digest["samples"] == 0
    assert _monitoring(digest) is False


def test_a_readable_scope_with_a_clean_sample_is_monitoring_evidence():
    collector = MotionCollector(scope={"maxForceN": 20.0})
    collector.record(force_n=5.0)
    assert _monitoring(collector.digest()) is True


# --------------------------------------------------------------------------- #
# The core builders refuse a parameter they do not know
# --------------------------------------------------------------------------- #


def test_a_misspelt_scope_limit_never_reaches_the_signed_credential():
    _, signer = _party("authority.example.com")
    with pytest.raises((_corecall.CoreError, ValueError), match="maxForceNN"):
        _corecall.robotics(
            "build_physical_scope_credential",
            {
                "signerSeed": _b64seed(signer),
                "params": {
                    "issuerDid": signer.get_did(),
                    "subjectDid": "did:web:r",
                    "maxForceNN": 20,
                    "maxSpeedMps": 0.5,
                    "validFrom": "2026-01-01T00:00:00Z",
                    "postQuantum": False,
                },
            },
        )


def test_a_misspelt_grant_parameter_is_refused():
    _, signer = _party("authority.example.com")
    with pytest.raises((_corecall.CoreError, ValueError), match="physicalScopee"):
        _corecall.robotics(
            "build_geoscoped_grant",
            {
                "seed": _b64seed(signer),
                "params": {
                    "issuerDid": signer.get_did(),
                    "holderDid": "did:web:r",
                    "grantId": "g-1",
                    "region": SPHERE,
                    "physicalScopee": {"maxForceN": 1},
                    "validSeconds": 600,
                    "postQuantum": False,
                },
            },
        )
    with pytest.raises((_corecall.CoreError, ValueError), match="zonee"):
        _corecall.robotics(
            "build_access_grant",
            {
                "operatorSeed": _b64seed(signer),
                "params": {
                    "operatorDid": signer.get_did(),
                    "robotDid": "did:web:r",
                    "resource": "door-7",
                    "operations": ["open"],
                    "zonee": "bay-A",
                    "grantedAt": "2026-01-01T00:00:00Z",
                    "postQuantum": False,
                },
            },
        )


def _b64seed(signer):
    return _core.seed_of(signer)


# --------------------------------------------------------------------------- #
# A signed grant with a member it does not define is refused
# --------------------------------------------------------------------------- #


def test_a_geoscoped_grant_with_a_misspelt_scope_member_is_refused():
    kp, signer = _party("authority.example.com")
    keys = {kp.did: kp.public_key_jwk}
    grant = geoscope.build_geoscoped_grant(
        signer, holder_did="did:web:r", grant_id="g-1", region=SPHERE, valid_seconds=600
    )
    assert geoscope.verify_geoscoped_grant(grant, keys)[0] is True
    grant["credentialSubject"]["physicalScopee"] = {"maxForceN": 20.0, "maxSpeedMps": 0.5}
    assert geoscope.verify_geoscoped_grant(_resign(grant, signer), keys) == (False, None)


def test_an_access_grant_with_a_misspelt_zone_is_refused():
    kp, operator = _party("operator.example.com")
    robot_kp, robot = _party("robot.example.com")
    grant = access.build_access_grant(
        operator,
        robot_did=robot.get_did(),
        resource="bay-A/charger",
        operations=["start"],
        zone="bay-A",
        valid_seconds=600,
    )
    del grant["credentialSubject"]["zone"]
    grant["credentialSubject"]["zones"] = "bay-A"
    grant = _resign(grant, operator)
    assert access.verify_access_grant(grant, {kp.did: kp.public_key_jwk})[0] is False
    request = access.build_access_request(
        robot,
        robot_did=robot.get_did(),
        resource="bay-A/charger",
        operation="start",
        zone="anywhere",
    )
    res = access.authorize_access(
        grant,
        request,
        operator_public_key={kp.did: kp.public_key_jwk},
        robot_public_key={robot_kp.did: robot_kp.public_key_jwk},
        seen_nonces=set(),
    )
    assert res.ok is False


# --------------------------------------------------------------------------- #
# Grant attenuation needs two real grants
# --------------------------------------------------------------------------- #


DOOR = {"resource": "door-7", "operations": ["open"]}


@pytest.mark.parametrize(
    "parent, child",
    [
        ({}, {}),
        ({**DOOR, "zone": "bay-A"}, dict(DOOR)),
        ({"credentialSubject": {"operations": ["open"]}}, {"credentialSubject": dict(DOOR)}),
        ({"credentialSubject": dict(DOOR)}, {"credentialSubject": {**DOOR, "operations": [7]}}),
        ({"credentialSubject": dict(DOOR)}, {"credentialSubject": {**DOOR, "operations": []}}),
        ({"credentialSubject": "x"}, {"credentialSubject": dict(DOOR)}),
    ],
)
def test_attenuation_needs_two_real_grants(parent, child):
    assert access.attenuates_grant(parent, child) is False


def test_a_real_narrowing_still_attenuates():
    parent = {"credentialSubject": {**DOOR, "operations": ["open", "close"]}}
    assert access.attenuates_grant(parent, {"credentialSubject": dict(DOOR)}) is True


# --------------------------------------------------------------------------- #
# A scope credential verifies through one core call
# --------------------------------------------------------------------------- #


class TestVerifyScopeCredential:
    def setup_method(self):
        self.kp, self.signer = _party("authority.example.com")
        self.keys = {self.kp.did: self.kp.public_key_jwk}
        self.cred = build_physical_scope_credential(
            self.signer,
            subject_did="did:web:robot.example.com",
            max_force_n=20.0,
            allowed_zones=["cell-3"],
            valid_seconds=600,
        )

    def test_a_good_credential_gives_its_scope(self):
        ok, scope = verify_physical_scope_credential(
            self.cred, self.keys, subject_did="did:web:robot.example.com"
        )
        assert ok is True and scope == {"maxForceN": 20.0, "allowedZones": ["cell-3"]}

    def test_a_wrong_key_tamper_or_robot_gives_nothing(self):
        other, _ = _party("other.example.com")
        wrong = {self.kp.did: other.public_key_jwk}
        assert verify_physical_scope_credential(self.cred, wrong) == (False, None)
        bad = copy.deepcopy(self.cred)
        bad["credentialSubject"]["physicalScope"]["maxForceN"] = 1000.0
        assert verify_physical_scope_credential(bad, self.keys) == (False, None)
        assert verify_physical_scope_credential(
            self.cred, self.keys, subject_did="did:web:other.example.com"
        ) == (False, None)

    def test_an_expired_credential_gives_nothing(self):
        later = datetime.now(timezone.utc) + timedelta(days=1)
        assert verify_physical_scope_credential(self.cred, self.keys, now=later) == (False, None)

    def test_a_re_signed_misspelt_scope_gives_nothing(self):
        bad = copy.deepcopy(self.cred)
        bad["credentialSubject"]["physicalScope"] = {"maxForceNN": 20}
        assert verify_physical_scope_credential(_resign(bad, self.signer), self.keys) == (
            False,
            None,
        )
