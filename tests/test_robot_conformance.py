"""Tests for the robotics regulatory conformance profiles, checker, and attestation."""

import unittest

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    PROFILES,
    build_conformance_attestation,
    build_killswitch_credential,
    build_physical_scope_credential,
    build_provenance_attestation,
    build_safety_record,
    check_conformance,
    mint_robot_identity,
    profile,
    report_digest,
    verify_conformance_attestation,
)
from vouch.profiles.robotics.conformance import (
    CITATION_DESCRIPTIVE,
    CITATION_STATUSES,
)
from vouch.profiles.robotics.identity import RoboticsError, SoftwareRootOfTrust
from vouch.profiles.robotics.safety_record import SafetyEventLog


def _party(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


def _full_credential_set(robot, robot_did, authority):
    root = SoftwareRootOfTrust(kind="TPM")
    identity = mint_robot_identity(
        robot, root, make="Acme", model="AR-7", serial="SN-1", owner="did:web:owner.example.com"
    )
    config = {"temperature": 0.0}
    prov = build_provenance_attestation(
        robot,
        robot_did=robot_did,
        model_name="OpenVLA-7B",
        weights_hash="uW",
        safety_policy="uP",
        config=config,
        version="1.0",
    )
    scope = build_physical_scope_credential(
        robot,
        subject_did=robot_did,
        max_force_n=80.0,
        max_speed_mps=1.5,
        max_speed_near_humans_mps=0.25,
        allowed_zones=["cell-3"],
    )
    log = SafetyEventLog()
    log.append("near_miss", severity="low")
    record = build_safety_record(authority, robot_did=robot_did, summary=log.summarize())
    killswitch = build_killswitch_credential(
        authority, target=robot_did, reason="operator stop capability"
    )
    return [identity, prov, scope, record, killswitch]


class TestProfiles(unittest.TestCase):
    def test_all_profiles_are_well_formed(self):
        for prof in PROFILES.values():
            self.assertIn("regime", prof)
            self.assertTrue(prof["requirements"])
            for req in prof["requirements"]:
                for key in ("id", "clause", "title", "credential", "fields"):
                    self.assertIn(key, req)

    def test_profile_lookup_and_unknown(self):
        self.assertTrue(profile("iso-10218")["version"].startswith("2011"))
        with self.assertRaises(RoboticsError):
            profile("does-not-exist")

    def test_every_requirement_declares_its_citation_provenance(self):
        # A crosswalk is only as authoritative as its sources, so every
        # requirement says where its clause number came from.
        for prof in PROFILES.values():
            for req in prof["requirements"]:
                self.assertIn(req["citation"], CITATION_STATUSES)

    def test_ul_3300_citations_are_descriptive_not_clauses(self):
        # UL 3300 is paywalled and no clause numbering was available, so the
        # profile must not present its topic names as citable clauses.
        for req in PROFILES["ul-3300"]["requirements"]:
            self.assertEqual(req["citation"], CITATION_DESCRIPTIVE)


class TestChecker(unittest.TestCase):
    def setUp(self):
        self.robot_kp, self.robot = _party("ar7.example.com")
        _, self.authority = _party("authority.example.com")
        self.creds = _full_credential_set(self.robot, self.robot_kp.did, self.authority)

    def test_full_set_conforms_to_eu_ai_act(self):
        report = check_conformance(self.creds, "eu-ai-act-high-risk")
        self.assertTrue(report["conforms"])
        self.assertEqual(report["satisfiedCount"], report["totalCount"])
        self.assertEqual(report["totalCount"], 5)
        self.assertTrue(all(r["satisfied"] for r in report["requirements"]))

    def test_full_set_conforms_to_iso_10218(self):
        self.assertTrue(check_conformance(self.creds, "iso-10218")["conforms"])

    def test_missing_credential_fails_its_requirement(self):
        # Drop the safety record: the record-keeping requirement should fail.
        without_record = [c for c in self.creds if "RobotSafetyRecordCredential" not in c["type"]]
        report = check_conformance(without_record, "eu-ai-act-high-risk")
        self.assertFalse(report["conforms"])
        failed = [r for r in report["requirements"] if not r["satisfied"]]
        self.assertEqual([r["id"] for r in failed], ["eu-aia-record-keeping"])

    def test_missing_field_fails_even_when_credential_present(self):
        # A scope without the near-human cap fails the AI Act human-oversight clause.
        scope_no_human = build_physical_scope_credential(
            self.robot,
            subject_did=self.robot_kp.did,
            max_force_n=80.0,
            max_speed_mps=1.5,
            allowed_zones=["cell-3"],
        )
        creds = [c for c in self.creds if "PhysicalCapabilityScope" not in c["type"]]
        creds.append(scope_no_human)
        report = check_conformance(creds, "eu-ai-act-high-risk")
        oversight = next(r for r in report["requirements"] if r["id"] == "eu-aia-human-oversight")
        self.assertFalse(oversight["satisfied"])

    def test_empty_set_conforms_to_nothing(self):
        report = check_conformance([], "ul-3300")
        self.assertEqual(report["satisfiedCount"], 0)
        self.assertFalse(report["conforms"])

    def test_report_is_deterministic(self):
        a = check_conformance(self.creds, "iso-ts-15066")
        b = check_conformance(self.creds, "iso-ts-15066")
        self.assertEqual(report_digest(a), report_digest(b))

    def test_report_totals_the_citation_provenance_of_its_requirements(self):
        report = check_conformance(self.creds, "eu-ai-act-high-risk")
        self.assertEqual(sum(report["citations"].values()), report["totalCount"])
        self.assertEqual(set(report["citations"]), set(CITATION_STATUSES))
        for result in report["requirements"]:
            self.assertIn(result["citation"], CITATION_STATUSES)

    def test_a_conforming_ul_3300_report_still_says_its_clauses_are_descriptive(self):
        # The point of the summary: a reader sees CONFORMS and, right beside
        # it, that no clause in the profile can actually be looked up.
        report = check_conformance(self.creds, "ul-3300")
        self.assertEqual(report["citations"][CITATION_DESCRIPTIVE], report["totalCount"])
        self.assertEqual(report["citations"]["verified-primary"], 0)


class TestAttestation(unittest.TestCase):
    def setUp(self):
        self.robot_kp, self.robot = _party("ar7.example.com")
        self.auth_kp, self.authority = _party("assessor.example.com")
        self.creds = _full_credential_set(self.robot, self.robot_kp.did, self.authority)

    def test_attestation_roundtrip(self):
        report = check_conformance(self.creds, "iso-10218")
        att = build_conformance_attestation(
            self.authority, robot_did=self.robot_kp.did, report=report
        )
        ok, subject = verify_conformance_attestation(
            att, {self.auth_kp.did: self.auth_kp.public_key_jwk}
        )
        self.assertTrue(ok)
        self.assertTrue(subject["conforms"])
        self.assertEqual(subject["profileId"], "iso-10218")
        self.assertEqual(subject["reportDigest"], report_digest(report))
        # The citation summary travels with the signed attestation, so a
        # consumer reading only the subject still sees how well-sourced it is.
        self.assertEqual(subject["citations"], report["citations"])

    def test_wrong_key_rejected(self):
        report = check_conformance(self.creds, "iso-10218")
        att = build_conformance_attestation(
            self.authority, robot_did=self.robot_kp.did, report=report
        )
        ok, _ = verify_conformance_attestation(
            att, {self.robot_kp.did: self.robot_kp.public_key_jwk}
        )
        self.assertFalse(ok)

    def test_tampered_report_breaks_digest(self):
        report = check_conformance(self.creds, "iso-10218")
        att = build_conformance_attestation(
            self.authority, robot_did=self.robot_kp.did, report=report
        )
        att["credentialSubject"]["report"]["conforms"] = False
        ok, _ = verify_conformance_attestation(att, {self.auth_kp.did: self.auth_kp.public_key_jwk})
        self.assertFalse(ok)

    def test_report_must_come_from_checker(self):
        with self.assertRaises(RoboticsError):
            build_conformance_attestation(
                self.authority, robot_did=self.robot_kp.did, report={"x": 1}
            )


if __name__ == "__main__":
    unittest.main()


class TestRequirementStrength(unittest.TestCase):
    """
    Regression guards for three checker weaknesses: presence alone is not
    evidence. Each of these satisfied its requirement before the fix.
    """

    def _satisfied(self, credentials, profile_id, requirement_id):
        report = check_conformance(credentials, profile_id)
        return next(r for r in report["requirements"] if r["id"] == requirement_id)["satisfied"]

    def test_zero_events_without_a_log_head_is_not_a_record(self):
        # totalEvents == 0 is "present" (the checker rejects None/[]/{}, not 0),
        # so a robot that recorded nothing used to evidence a records clause.
        creds = [
            {
                "type": ["VerifiableCredential", "RobotSafetyRecordCredential"],
                "credentialSubject": {"id": "did:web:r", "totalEvents": 0},
            }
        ]
        for profile_id, req_id in (
            ("iso-10218", "iso10218-records"),
            ("eu-machinery-2023-1230", "eu-mr-records"),
            ("ul-3300", "ul3300-records"),
        ):
            self.assertFalse(self._satisfied(creds, profile_id, req_id), profile_id)

    def test_records_requirement_is_met_when_anchored_to_the_chain(self):
        creds = [
            {
                "type": ["VerifiableCredential", "RobotSafetyRecordCredential"],
                "credentialSubject": {"id": "did:web:r", "totalEvents": 2, "logHead": "uHEAD"},
            }
        ]
        self.assertTrue(self._satisfied(creds, "iso-10218", "iso10218-records"))

    def test_a_breaching_heartbeat_does_not_evidence_monitoring(self):
        def heartbeat(within_envelope, checked=True):
            return [
                {
                    "type": ["VerifiableCredential", "RobotHeartbeatCredential"],
                    "credentialSubject": {
                        "id": "did:web:r",
                        "motionDigest": {
                            "samples": 3,
                            "maxForceN": 9.0,
                            "maxSpeedMps": 9.0,
                            "maxSpeedNearHumansMps": 9.0,
                            "zoneBreaches": 0 if within_envelope else 7,
                            "breachCount": 0 if within_envelope else 7,
                            "withinEnvelope": within_envelope,
                            **({"scopeChecked": True} if checked else {}),
                        },
                    },
                }
            ]

        self.assertFalse(self._satisfied(heartbeat(False), "iso-ts-15066", "iso15066-monitoring"))
        self.assertTrue(self._satisfied(heartbeat(True), "iso-ts-15066", "iso15066-monitoring"))
        # No breach from a collector that had no scope is not evidence.
        unchecked = heartbeat(True, checked=False)
        self.assertFalse(self._satisfied(unchecked, "iso-ts-15066", "iso15066-monitoring"))

    def test_identity_without_an_attestation_is_not_hardware_bound(self):
        kind_only = [
            {
                "type": ["VerifiableCredential", "RobotIdentityCredential"],
                "credentialSubject": {"id": "did:web:r", "hardwareRoot": {"kind": "TPM"}},
            }
        ]
        attested = [
            {
                "type": ["VerifiableCredential", "RobotIdentityCredential"],
                "credentialSubject": {
                    "id": "did:web:r",
                    "hardwareRoot": {"kind": "TPM", "attestation": "uSIG"},
                },
            }
        ]
        for profile_id, req_id in (
            ("iso-10218", "iso10218-identification"),
            ("ul-3300", "ul3300-identity"),
        ):
            self.assertFalse(self._satisfied(kind_only, profile_id, req_id), profile_id)
            self.assertTrue(self._satisfied(attested, profile_id, req_id), profile_id)

    def test_workspace_limb_of_the_limits_requirement_is_checked(self):
        no_zones = [
            {
                "type": ["VerifiableCredential", "PhysicalCapabilityScope"],
                "credentialSubject": {
                    "id": "did:web:r",
                    "physicalScope": {"maxForceN": 80.0, "maxSpeedMps": 1.5},
                },
            }
        ]
        self.assertFalse(self._satisfied(no_zones, "iso-10218", "iso10218-limits"))

    def test_eu_ai_act_requires_non_empty_killswitch_command(self):
        for bad in ("", "   ", False, 42, None):
            creds = [
                {
                    "type": ["VerifiableCredential", "KillSwitchCredential"],
                    "credentialSubject": {"id": "did:web:r", "command": bad},
                }
            ]
            self.assertFalse(
                self._satisfied(creds, "eu-ai-act-high-risk", "eu-aia-human-interrupt"),
                f"bad command {bad!r} must not satisfy eu-aia-human-interrupt",
            )

        good = [
            {
                "type": ["VerifiableCredential", "KillSwitchCredential"],
                "credentialSubject": {"id": "did:web:r", "command": "emergency_stop"},
            }
        ]
        self.assertTrue(self._satisfied(good, "eu-ai-act-high-risk", "eu-aia-human-interrupt"))

        # Scoped to robot_did: another robot's kill switch cannot fill the gap.
        report_other = check_conformance(good, "eu-ai-act-high-risk", robot_did="did:web:other")
        req_other = next(
            r for r in report_other["requirements"] if r["id"] == "eu-aia-human-interrupt"
        )
        self.assertFalse(req_other["satisfied"])

    def test_eu_machinery_records_cites_annex_iii_1_1_9(self):
        reqs = profile("eu-machinery-2023-1230")["requirements"]
        mr_records = next(r for r in reqs if r["id"] == "eu-mr-records")
        self.assertEqual(mr_records["clause"], "Reg (EU) 2023/1230, Annex III 1.1.9")
        on_121 = [r for r in reqs if r["clause"] == "Reg (EU) 2023/1230, Annex III 1.2.1"]
        self.assertEqual(len(on_121), 1)
