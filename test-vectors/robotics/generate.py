#!/usr/bin/env python3
"""
Generate the robotics interop vector (Phase 5.1-5.3).

Deterministic (fixed seeds, fixed validFrom). Pins the new byte-level
computations so other languages reproduce them: the hardware-root binding inside
a RobotIdentityCredential, and the config hash inside a ModelProvenanceAttestation.

Run:  python test-vectors/robotics/generate.py
"""

import base64
import json
import os
import sys
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests"))

import _classical  # noqa: E402

from vouch import Signer  # noqa: E402
from vouch.profiles.robotics import (  # noqa: E402
    MotionCollector,
    PerceptionLog,
    SafetyEventLog,
    SoftwareRootOfTrust,
    build_access_grant,
    build_access_request,
    build_action_approval,
    build_decommission,
    build_delegation_lease,
    build_embodiment,
    build_fused_attestation,
    build_handoff,
    build_release,
    build_key_rotation,
    build_ownership_transfer,
    build_consent_evidence,
    build_consent_token,
    build_status_list_entry,
    build_wear_attestation,
    attenuate_for_wear,
    check_conformance,
    config_hash,
    fusion_inputs_digest,
    hash_capture,
    hash_frame,
    hash_fused_output,
    mint_robot_identity,
    report_digest,
    sign_robot_post_quantum,
)

ROBOT_SEED = bytes(range(32))
HW_SEED = bytes([7] * 32)
ROBOT_DID = "did:web:robot.example.com"
VALID_FROM = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def main():
    # The credentials here pin byte-level computations, and carry the Ed25519
    # proof alone, as every language checks them. The post-quantum identity
    # below is signed with both proofs on purpose.
    _classical.apply_here()
    sk = Ed25519PrivateKey.from_private_bytes(ROBOT_SEED)
    pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    priv_jwk = json.dumps({"kty": "OKP", "crv": "Ed25519", "d": b64u(ROBOT_SEED), "x": b64u(pub)})
    public_jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64u(pub)}

    from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair

    # The robot holds an ML-DSA-44 key too, made fresh on each run.
    signer = Signer(private_key=priv_jwk, did=ROBOT_DID, mldsa_keypair=generate_mldsa_keypair())
    root = SoftwareRootOfTrust(seed=HW_SEED, kind="TPM")
    identity = mint_robot_identity(
        signer,
        root,
        make="Acme Robotics",
        model="AR-7",
        serial="SN-000123",
        owner="did:web:owner.example.com",
        valid_from=VALID_FROM,
        lifecycle=[{"event": "manufactured", "timestamp": "2026-01-01T00:00:00Z"}],
    )

    # Post-quantum: the same robot identity re-signed under the hybrid
    # classical-plus-ML-DSA-44 cryptosuite. Other languages verify it (the ML-DSA
    # key is generated at build time and pinned alongside the credential).
    pq_identity = sign_robot_post_quantum(dict(identity), signer)
    robot_mldsa_public_multikey = signer.public_key_mldsa_multikey()

    config = {"temperature": 0.0, "max_torque": 12.5, "guardrails": ["no_humans_zone"]}

    # Liveness: a deterministic motion digest from fixed samples against a scope.
    physical_scope = {
        "maxForceN": 80.0,
        "maxSpeedMps": 1.5,
        "maxSpeedNearHumansMps": 0.25,
        "allowedZones": ["cell-3"],
    }
    collector = MotionCollector(scope=physical_scope)
    collector.record(force_n=12.0, speed_mps=0.4, near_humans=False, zone="cell-3")
    collector.record(force_n=20.0, speed_mps=0.2, near_humans=True, zone="cell-3")
    motion_digest = collector.digest()

    # Safety record: a deterministic hash-linked ledger (fixed timestamps).
    log = SafetyEventLog()
    log.append(
        "near_miss", severity="low", details={"zone": "cell-3"}, timestamp="2026-01-01T00:00:00Z"
    )
    log.append("envelope_breach", severity="high", timestamp="2026-01-01T00:01:00Z")
    safety_entries = log.entries()
    safety_summary = log.summarize()

    # Revocation: a deterministic BitstringStatusList credentialStatus entry.
    status_entry = build_status_list_entry(
        status_list_credential="https://fleet.example.com/status/1",
        status_list_index=42,
    )

    # Perception: a deterministic frame hash and a hash-linked perception log.
    sample_frame = bytes(range(64))
    plog = PerceptionLog()
    plog.record(
        sensor_id="cam-front",
        modality="camera",
        frame=sample_frame,
        timestamp="2026-01-01T00:00:00Z",
    )
    plog.record(
        sensor_id="lidar-top",
        modality="lidar",
        frame_hash=hash_frame(b"scan-0"),
        timestamp="2026-01-01T00:00:01Z",
    )
    perception_entries = plog.entries()

    # Lease: a Python-signed delegation lease other languages VERIFY (not
    # reproduce, since the proof carries a wall-clock created). A long window so
    # the fixture verifies at any realistic current time.
    lease = build_delegation_lease(
        signer,
        robot_did=ROBOT_DID,
        lease_id="lease-vector-1",
        scope=physical_scope,
        valid_seconds=10 * 365 * 24 * 60 * 60,
        valid_from=VALID_FROM,
    )

    # Physical quorum: two Python-signed approvals from fixed approver keys, for a
    # fixed action. Other languages verify the M-of-N reaches threshold 2.
    def signer_from_seed(seed: bytes, did: str):
        s = Ed25519PrivateKey.from_private_bytes(seed)
        p = s.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        jwk = json.dumps({"kty": "OKP", "crv": "Ed25519", "d": b64u(seed), "x": b64u(p)})
        return Signer(private_key=jwk, did=did), {"kty": "OKP", "crv": "Ed25519", "x": b64u(p)}

    approver1, approver1_pub = signer_from_seed(bytes([1] * 32), "did:web:approver-1.example.com")
    approver2, approver2_pub = signer_from_seed(bytes([2] * 32), "did:web:approver-2.example.com")
    action_id = "vector-action-1"
    approvals = [
        build_action_approval(
            approver1, action_id=action_id, robot_did=ROBOT_DID, valid_from=VALID_FROM
        ),
        build_action_approval(
            approver2, action_id=action_id, robot_did=ROBOT_DID, valid_from=VALID_FROM
        ),
    ]

    # A lease whose window closed long ago (one hour from VALID_FROM). Every
    # language must refuse it when the caller passes no clock: the verifier then
    # checks the window against its host clock, never skips the check.
    expired_lease = build_delegation_lease(
        signer,
        robot_did=ROBOT_DID,
        lease_id="lease-vector-expired",
        scope=physical_scope,
        valid_seconds=60 * 60,
        valid_from=VALID_FROM,
    )

    # Approvals from a listed approver whose proof is missing or malformed. Each
    # one is skipped on its own; it never fails the whole authorization, so the
    # two good approvals still reach threshold 2.
    malformed_approvals = []
    for mutate in (
        lambda a: a.pop("proof"),
        lambda a: a["proof"].__setitem__("proofValue", "z0OIl"),
        lambda a: a.__setitem__("proof", "not-a-proof"),
    ):
        bad = json.loads(json.dumps(approvals[0]))
        mutate(bad)
        malformed_approvals.append(bad)
    quorum_with_malformed = malformed_approvals + approvals

    # Lifecycle: Python-signed transfer, key rotation, and decommission that other
    # languages verify. The key rotation is signed by the robot's current key
    # (robot_public_key_jwk verifies it).
    owner_a, owner_a_pub = signer_from_seed(bytes([3] * 32), "did:web:owner-a.example.com")
    authority, authority_pub = signer_from_seed(bytes([4] * 32), "did:web:authority.example.com")
    new_robot, _ = signer_from_seed(bytes([5] * 32), ROBOT_DID)
    ownership_transfer = build_ownership_transfer(
        owner_a,
        robot_did=ROBOT_DID,
        to_owner="did:web:owner-b.example.com",
        transferred_at=VALID_FROM,
        credential_id="urn:uuid:00000000-0000-4000-8000-00000000c001",
    )
    key_rotation = build_key_rotation(
        signer,
        robot_did=ROBOT_DID,
        new_key_multibase=new_robot.get_public_key_multikey(),
        rotated_at=VALID_FROM,
    )
    decommission = build_decommission(
        authority,
        robot_did=ROBOT_DID,
        reason="end of service life",
        final_disposition="recycled",
        decommissioned_at=VALID_FROM,
    )

    # Embodiment: an agent (mind) with a fixed key moves body-a -> body-b, every
    # link signed by the same agent key. Other languages verify the continuity chain.
    agent_signer, agent_pub = signer_from_seed(bytes([6] * 32), "did:web:agent.example.com")
    embodiment_a = build_embodiment(
        agent_signer,
        agent_did="did:web:agent.example.com",
        body_did="did:web:body-a.example.com",
        body_hardware_root="uROOTA",
        embodied_at=VALID_FROM,
        valid_seconds=3600,
    )
    embodiment_b = build_embodiment(
        agent_signer,
        agent_did="did:web:agent.example.com",
        body_did="did:web:body-b.example.com",
        body_hardware_root="uROOTB",
        from_body="did:web:body-a.example.com",
        embodied_at=datetime(2026, 1, 1, 1, 0, 0, tzinfo=timezone.utc),
    )

    # Custody: a task moves human picker -> robot A -> robot B, each handoff signed
    # by the receiver. Robot B receives it damaged, so the condition change localizes
    # to robot A. Other languages verify the chain and the localization.
    picker_did = "did:web:worker-jane.example.com"
    robot_a_signer, robot_a_pub = signer_from_seed(bytes([7] * 32), "did:web:robot-a.example.com")
    robot_b_signer, robot_b_pub = signer_from_seed(bytes([8] * 32), "did:web:robot-b.example.com")
    picker_signer, picker_pub = signer_from_seed(bytes([12] * 32), picker_did)
    second_hop = datetime(2026, 1, 1, 0, 10, 0, tzinfo=timezone.utc)
    handoff_1 = build_handoff(
        robot_a_signer,
        task_id="tote-42",
        from_actor=picker_did,
        to_actor="did:web:robot-a.example.com",
        condition="intact",
        handoff_at=VALID_FROM,
        release=build_release(
            picker_signer,
            task_id="tote-42",
            to_actor="did:web:robot-a.example.com",
            released_at=VALID_FROM,
        ),
        credential_id="urn:uuid:00000000-0000-4000-8000-00000000d001",
    )
    handoff_2 = build_handoff(
        robot_b_signer,
        task_id="tote-42",
        from_actor="did:web:robot-a.example.com",
        to_actor="did:web:robot-b.example.com",
        condition="damaged",
        handoff_at=second_hop,
        release=build_release(
            robot_a_signer,
            task_id="tote-42",
            to_actor="did:web:robot-b.example.com",
            released_at=second_hop,
        ),
        prev_handoff_id="urn:uuid:00000000-0000-4000-8000-00000000d001",
        credential_id="urn:uuid:00000000-0000-4000-8000-00000000d002",
    )

    # Infrastructure access: an operator grants robot A bounded access to a
    # resource, and robot A presents a request for one operation. Other languages
    # authorize the request offline against the grant. A long window so the fixture
    # authorizes at any realistic current time.
    access_operator, access_operator_pub = signer_from_seed(
        bytes([9] * 32), "did:web:facility-ops.example.com"
    )
    access_robot, access_robot_pub = signer_from_seed(
        bytes([10] * 32), "did:web:robot-a.example.com"
    )
    access_grant = build_access_grant(
        access_operator,
        robot_did="did:web:robot-a.example.com",
        resource="door-3",
        operations=["open", "close"],
        zone="cell-3",
        valid_seconds=10 * 365 * 24 * 60 * 60,
        granted_at=VALID_FROM,
    )
    access_request = build_access_request(
        access_robot,
        robot_did="did:web:robot-a.example.com",
        resource="door-3",
        operation="open",
        requested_at=VALID_FROM,
        zone="cell-3",
    )

    # Fused-sensor provenance: a fused world model bound to a fixed set of input
    # frame hashes and a fusion method, signed by the robot. Other languages
    # reproduce the input digest and the fused-output hash, and verify the
    # attestation under the robot key.
    fused_input_frames = [b"cam-front-0", b"lidar-top-0", b"radar-0"]
    fused_input_frame_hashes = [hash_frame(f) for f in fused_input_frames]
    fused_output_bytes = b"world-model-0"
    fused_attestation = build_fused_attestation(
        signer,
        robot_did=ROBOT_DID,
        fusion_method="occupancy-grid-v1",
        input_frame_hashes=fused_input_frame_hashes,
        fused_output=fused_output_bytes,
        captured_at=VALID_FROM,
        valid_from=VALID_FROM,
    )

    # Wear and degradation: a two-link wear history signed by the robot that other
    # languages verify, and a fixed physical scope narrowed for a wear level of 0.25
    # (a 0.75 factor, exact in binary floating point) that they reproduce.
    wear_a = build_wear_attestation(
        signer,
        robot_did=ROBOT_DID,
        wear_level=0.1,
        metrics={"actuatorWear": 0.1, "cycleCount": 40000},
        valid_from=VALID_FROM,
    )
    wear_b = build_wear_attestation(
        signer,
        robot_did=ROBOT_DID,
        wear_level=0.3,
        metrics={"actuatorWear": 0.3, "cycleCount": 120000},
        prev_proof=wear_a["proof"]["proofValue"],
        valid_from=VALID_FROM,
    )
    wear_input_scope = {
        "maxForceN": 80.0,
        "maxSpeedMps": 1.5,
        "maxSpeedNearHumansMps": 0.25,
        "allowedZones": ["cell-3"],
        "shiftWindows": [{"start": "08:00", "end": "18:00"}],
    }
    wear_attenuation_level = 0.25
    expected_attenuated_scope = attenuate_for_wear(wear_input_scope, wear_attenuation_level)

    # Bystander consent: a bystander signs a consent token bound to a fixed capture
    # hash and this robot, and the robot signs a consent evidence committing that
    # token under the explicit-consent basis. Other languages reproduce the capture
    # hash and verify both the token (bound to the capture) and the evidence.
    consent_bystander, consent_bystander_pub = signer_from_seed(
        bytes([11] * 32), "did:web:person-1.example.com"
    )
    consent_capture_hash = hash_capture(b"bystander-frame-0")
    consent_token = build_consent_token(
        consent_bystander,
        bystander_did="did:web:person-1.example.com",
        capture_hash=consent_capture_hash,
        robot_did=ROBOT_DID,
        valid_seconds=10 * 365 * 24 * 60 * 60,
        granted_at=VALID_FROM,
    )
    consent_evidence = build_consent_evidence(
        signer,
        robot_did=ROBOT_DID,
        capture_hash=consent_capture_hash,
        basis="explicit-consent",
        consent_tokens=[consent_token],
        valid_from=VALID_FROM,
    )

    # Conformance: a fixed credential set (the checker reads structure and fields,
    # not proofs, so these are plain credentials) and the deterministic report and
    # digest other languages reproduce.
    conformance_credentials = [
        {
            "type": ["VerifiableCredential", "RobotIdentityCredential"],
            "credentialSubject": {
                "id": ROBOT_DID,
                "make": "Acme",
                "model": "AR-7",
                "serial": "SN-000123",
                "hardwareRoot": {"kind": "TPM"},
            },
        },
        {
            "type": ["VerifiableCredential", "ModelProvenanceAttestation"],
            "credentialSubject": {
                "id": ROBOT_DID,
                "vla": {
                    "modelName": "OpenVLA-7B",
                    "weightsHash": "uWEIGHTS",
                    "safetyPolicy": "uPOLICY",
                    "configHash": "uCONFIG",
                },
            },
        },
        {
            "type": ["VerifiableCredential", "PhysicalCapabilityScope"],
            "credentialSubject": {
                "id": ROBOT_DID,
                "physicalScope": {
                    "maxForceN": 80.0,
                    "maxSpeedMps": 1.5,
                    "maxSpeedNearHumansMps": 0.25,
                    "allowedZones": ["cell-3"],
                },
            },
        },
        {
            "type": ["VerifiableCredential", "RobotSafetyRecordCredential"],
            "credentialSubject": {"id": ROBOT_DID, "totalEvents": 2, "logHead": "uHEAD"},
        },
        {
            "type": ["VerifiableCredential", "KillSwitchCredential"],
            "credentialSubject": {
                "id": ROBOT_DID,
                "command": "emergency_stop",
                "reason": "operator stop capability",
                "issuedBy": "did:web:authority.example.com",
            },
        },
    ]
    conformance_profile_id = "eu-ai-act-high-risk"
    conformance_report = check_conformance(conformance_credentials, conformance_profile_id)

    doc = {
        "description": (
            "Robotics interop vector. Pins the deterministic byte-level "
            "computations so other languages reproduce them: the hardware-root "
            "binding (RobotIdentityCredential), the config hash "
            "(ModelProvenanceAttestation), the motion digest (liveness), the "
            "hash-linked safety ledger and its summary (safety_record), the "
            "credentialStatus entry (revocation), and the frame hash plus the "
            "hash-linked perception log (perception). It also includes "
            "Python-signed credentials other languages VERIFY rather than "
            "reproduce: a delegation lease, a set of physical-quorum approvals, "
            "the lifecycle credentials (ownership transfer, key rotation, "
            "decommission), and a hybrid post-quantum robot identity "
            "(RobotIdentityCredential under a proof set of eddsa-jcs-2022 and "
            "mldsa44-jcs-2024). It also "
            "pins a regulatory conformance report and digest computed from a fixed "
            "credential set against a named profile, and an agent embodiment "
            "continuity chain (AgentEmbodimentCredential links signed by one agent "
            "key across bodies), and a physical custody handoff chain "
            "(CustodyHandoffCredential links across human and robot actors), and a "
            "bounded infrastructure access grant plus a matching access request "
            "(InfrastructureAccessGrant signed by an operator, "
            "InfrastructureAccessRequest signed by a robot) that other languages "
            "authorize offline, and a fused-sensor provenance attestation "
            "(FusedPerceptionAttestation) binding a fused world model to its input "
            "frame hashes and a fusion method, with the input digest and the "
            "fused-output hash reproduced deterministically and the attestation "
            "verified under the robot key, and a robot wear history "
            "(RobotWearAttestation links signed by the robot, each linking to the "
            "previous one by its proof) that other languages verify, with a physical "
            "capability scope narrowed for a wear level that they reproduce, and a "
            "bystander-consent pair (a BystanderConsentToken signed by a bystander "
            "and bound to a capture hash and this robot, plus a "
            "BystanderConsentEvidence signed by the robot under the explicit-consent "
            "basis) that other languages verify against the reproduced capture hash. "
            "It also carries an expired delegation lease that every language must "
            "refuse when no clock is passed (the verifier uses its host clock), and "
            "a quorum whose malformed approvals are each skipped while the good "
            "ones still authorize. "
            "Every credential is issuer-bound: verify it with a {issuer DID: key} map (a bare key "
            "verifies only a did:key issuer). Physical-quorum approvals are short-lived, so verify "
            "them at quorum_now. Custody handoffs carry the releasing actor's signed release and "
            "link by id, and transfers carry fixed ids. "
            "Credential proof values are not pinned because the proof carries a "
            "wall-clock created timestamp."
        ),
        "version": "1.14",
        "robot_public_key_jwk": public_jwk,
        "robot_identity_credential": identity,
        "config": config,
        "expected_config_hash": config_hash(config),
        "physical_scope": physical_scope,
        "expected_motion_digest": motion_digest,
        "safety_log_entries": safety_entries,
        "expected_safety_log_head": log.head(),
        "expected_safety_summary": safety_summary,
        "expected_credential_status_entry": status_entry,
        "expected_frame_hash": hash_frame(sample_frame),
        "perception_log_entries": perception_entries,
        "expected_perception_log_head": plog.head(),
        "delegation_lease_credential": lease,
        "delegation_lease_expired_credential": expired_lease,
        "quorum_action_id": action_id,
        "quorum_now": "2026-01-01T00:01:00Z",
        "quorum_approvals": approvals,
        "quorum_approver_keys": {
            "did:web:approver-1.example.com": approver1_pub,
            "did:web:approver-2.example.com": approver2_pub,
        },
        "quorum_approvals_with_malformed": quorum_with_malformed,
        "expected_quorum_with_malformed": {
            "authorized": True,
            "approvers": [
                "did:web:approver-1.example.com",
                "did:web:approver-2.example.com",
            ],
        },
        "ownership_transfer_credential": ownership_transfer,
        "ownership_transfer_owner_key": owner_a_pub,
        "key_rotation_credential": key_rotation,
        "decommission_credential": decommission,
        "decommission_authority_key": authority_pub,
        "conformance_credentials": conformance_credentials,
        "conformance_profile_id": conformance_profile_id,
        "expected_conformance_report": conformance_report,
        "expected_conformance_report_digest": report_digest(conformance_report),
        "pq_robot_identity_credential": pq_identity,
        "robot_mldsa_public_multikey": robot_mldsa_public_multikey,
        "embodiment_chain": [embodiment_a, embodiment_b],
        "embodiment_agent_key": agent_pub,
        "custody_chain": [handoff_1, handoff_2],
        "custody_origin_actor": picker_did,
        "custody_actor_keys": {
            "did:web:robot-a.example.com": robot_a_pub,
            "did:web:robot-b.example.com": robot_b_pub,
            picker_did: picker_pub,
        },
        "custody_task_id": "tote-42",
        "access_grant_credential": access_grant,
        "access_request_credential": access_request,
        "access_operator_key": access_operator_pub,
        "access_robot_key": access_robot_pub,
        "fused_input_frame_hashes": fused_input_frame_hashes,
        # Version "1" (newline join) is what fielded attestations carry; version
        # "2" (JCS array) is what new attestations carry.
        "expected_fusion_inputs_digest": fusion_inputs_digest(
            fused_input_frame_hashes, version="1"
        ),
        "expected_fusion_inputs_digest_v2": fusion_inputs_digest(
            fused_input_frame_hashes, version="2"
        ),
        "expected_fused_output_hash": hash_fused_output(fused_output_bytes),
        "fused_perception_attestation": fused_attestation,
        "wear_chain": [wear_a, wear_b],
        # Verify the wear history at this moment: its newest reading must be
        # fresh (no older than a day) when it is checked.
        "wear_now": "2026-01-01T01:00:00Z",
        "wear_input_scope": wear_input_scope,
        "wear_attenuation_level": wear_attenuation_level,
        "expected_attenuated_scope": expected_attenuated_scope,
        "expected_consent_capture_hash": consent_capture_hash,
        "consent_token_credential": consent_token,
        "consent_evidence_credential": consent_evidence,
        "consent_bystander_key": consent_bystander_pub,
    }
    path = os.path.join(os.path.dirname(__file__), "vector.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
