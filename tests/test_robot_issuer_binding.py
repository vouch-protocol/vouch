"""
Adversarial tests for robotics issuer binding, validity windows, verified-signer
counting, self-attestation, chain pinning and head-anchored logs.

Every test here describes an attack that the robotics verifiers must refuse:
a proof made with one party's key but claiming another issuer, a credential
used outside its window, one key counted as many signers, a link spliced from
another robot's chain, or a log cut short.
"""

import importlib.util
import json
import os
import warnings
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vouch import Signer, generate_identity
from vouch.crypto import data_integrity
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.profiles.robotics import (
    SoftwareRootOfTrust,
    build_action_approval,
    build_blackbox_head,
    build_collective_action,
    build_conformance_attestation,
    build_continuity_approval,
    build_control_handoff,
    build_bundle_custody_transfer,
    build_decommission,
    build_distress_attestation,
    build_fused_attestation,
    build_handoff,
    build_interaction_attestation,
    build_key_continuity_predelegation,
    build_key_rotation,
    build_killswitch_credential,
    build_ownership_transfer,
    build_passport,
    build_perception_attestation,
    build_perception_claim,
    build_range_observation,
    build_release,
    build_safety_record,
    build_swarm_membership,
    build_trust_state_update,
    check_conformance,
    collect_verified,
    count_consistent,
    cross_check_perception,
    bundle_custody_chain_ok,
    is_quarantined,
    accept_trust_state_update,
    mint_robot_identity,
    node_standing,
    open_entry,
    verify_action_authorization,
    verify_blackbox_chain,
    verify_blackbox_head,
    verify_collective_action,
    verify_conformance_attestation,
    verify_control_chain,
    verify_ownership_chain,
    verify_decommission,
    verify_fused_attestation,
    verify_handoff_chain,
    verify_key_continuity,
    verify_key_history,
    verify_key_rotation,
    verify_killswitch_credential,
    verify_passport,
    verify_perception_attestation,
    verify_perception_segment,
    verify_robot_credential,
    verify_robot_identity,
    verify_robotics_credential,
    verify_safety_record,
)
from vouch.profiles.robotics.blackbox import BlackBoxLog


def _entry_hash(body):
    """An attacker re-hashing an edited entry (multibase SHA-256 of its JCS form)."""
    import base64
    import hashlib

    from vouch.crypto.jcs import canonicalize

    clean = {k: v for k, v in body.items() if k != "entryHash"}
    digest = hashlib.sha256(canonicalize(clean)).digest()
    return "u" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


from vouch.profiles.robotics.identity import _binding_bytes, _mb64
from vouch.profiles.robotics.perception import PerceptionLog
from vouch.profiles.robotics.safety_record import SafetyEventLog
from vouch.profiles.robotics._signing import attach_proof

NOW = datetime.now(timezone.utc)


def _mission(cred_id, speed):
    return {
        "id": cred_id,
        "issuer": "did:x:mission-authority",
        "type": ["VerifiableCredential", "MissionCredential"],
        "credentialSubject": {"id": "did:x:node", "physicalScope": {"maxSpeedMps": speed}},
    }


def did_key_party():
    kp = generate_did_key_identity()
    return kp, Signer.from_keypair(kp)


def did_web_party(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


def resign(credential, signer, purpose="assertionMethod"):
    credential.pop("proof", None)
    credential["proof"] = data_integrity.build_proof(
        credential, signer._raw_priv, signer.verification_method_id(), proof_purpose=purpose
    )
    return credential


# --------------------------------------------------------------------------- #
# The shared helper: issuer binding
# --------------------------------------------------------------------------- #


class TestIssuerBinding:
    def test_killswitch_signed_by_mallory_claiming_authority_is_refused(self):
        akp, authority = did_key_party()
        mkp, mallory = did_key_party()
        ks = build_killswitch_credential(mallory, target="did:x:robot", reason="x")
        ks.pop("proof")
        ks["issuer"] = authority.did
        ks["credentialSubject"]["issuedBy"] = authority.did
        attach_proof(ks, mallory)
        ok, _ = verify_killswitch_credential(
            ks, mkp.public_key_jwk, trusted_authorities={authority.did}
        )
        assert ok is False

    def test_decommission_signed_by_mallory_claiming_authority_is_refused(self):
        akp, authority = did_key_party()
        mkp, mallory = did_key_party()
        dc = build_decommission(mallory, robot_did="did:x:robot", reason="x")
        dc.pop("proof")
        dc["issuer"] = authority.did
        attach_proof(dc, mallory)
        ok, _ = verify_decommission(dc, mkp.public_key_jwk, trusted_authorities={authority.did})
        assert ok is False

    def test_did_key_issuer_with_a_different_bare_key_is_refused(self):
        akp, authority = did_key_party()
        mkp, mallory = did_key_party()
        ks = build_killswitch_credential(authority, target="did:x:robot", reason="x")
        res = verify_robotics_credential(ks, mkp.public_key_jwk, "KillSwitchCredential")
        assert res.ok is False
        # the right key works for a did:key issuer; with no key at all the
        # authority must be named in trusted_authorities
        assert verify_killswitch_credential(ks, akp.public_key_jwk)[0] is True
        assert verify_killswitch_credential(ks, None)[0] is False
        assert (
            verify_killswitch_credential(ks, None, trusted_authorities={authority.did})[0] is True
        )

    def test_did_web_issuer_with_a_bare_key_is_refused(self):
        kp, s = did_web_party("authority.example.com")
        ks = build_killswitch_credential(s, target="did:x:robot", reason="x")
        assert verify_killswitch_credential(ks, kp.public_key_jwk)[0] is False
        assert verify_killswitch_credential(ks, {kp.did: kp.public_key_jwk})[0] is True
        assert verify_killswitch_credential(ks, lambda did: kp.public_key_jwk)[0] is True

    def test_key_map_entry_for_another_did_is_not_used(self):
        kp, s = did_web_party("authority.example.com")
        okp, _ = did_web_party("other.example.com")
        ks = build_killswitch_credential(s, target="did:x:robot", reason="x")
        assert verify_killswitch_credential(ks, {okp.did: kp.public_key_jwk})[0] is False

    def test_proof_purpose_must_be_assertion_method(self):
        akp, authority = did_key_party()
        ks = build_killswitch_credential(authority, target="did:x:robot", reason="x")
        resign(ks, authority, purpose="authentication")
        assert verify_killswitch_credential(ks, akp.public_key_jwk)[0] is False

    def test_issued_by_field_must_be_the_issuer(self):
        akp, authority = did_key_party()
        ks = build_killswitch_credential(authority, target="did:x:robot", reason="x")
        ks["credentialSubject"]["issuedBy"] = "did:web:someone-else"
        resign(ks, authority)
        assert verify_killswitch_credential(ks, akp.public_key_jwk)[0] is False

    def test_type_as_object_is_refused(self):
        akp, authority = did_key_party()
        ks = build_killswitch_credential(authority, target="did:x:robot", reason="x")
        ks["type"] = {"KillSwitchCredential": True}
        resign(ks, authority)
        assert verify_killswitch_credential(ks, akp.public_key_jwk)[0] is False

    def test_pq_verify_robot_credential_refuses_forged_issuer(self):
        akp, authority = did_key_party()
        mkp, mallory = did_key_party()
        ks = build_killswitch_credential(mallory, target="did:x:robot", reason="x")
        ks.pop("proof")
        ks["issuer"] = authority.did
        attach_proof(ks, mallory)
        assert verify_robot_credential(ks, mkp.public_key_jwk, require_post_quantum=False) is False


# --------------------------------------------------------------------------- #
# Validity windows and strict time parsing
# --------------------------------------------------------------------------- #


class TestWindows:
    def test_expired_killswitch_is_refused(self):
        akp, authority = did_key_party()
        ks = build_killswitch_credential(
            authority,
            target="did:x:robot",
            reason="x",
            valid_from=datetime(2020, 1, 1, tzinfo=timezone.utc),
            valid_seconds=60,
        )
        assert verify_killswitch_credential(ks, akp.public_key_jwk)[0] is False

    def test_future_killswitch_is_refused(self):
        akp, authority = did_key_party()
        ks = build_killswitch_credential(
            authority,
            target="did:x:robot",
            reason="x",
            valid_from=datetime(2031, 1, 1, tzinfo=timezone.utc),
        )
        assert verify_killswitch_credential(ks, akp.public_key_jwk)[0] is False

    @pytest.mark.parametrize(
        "until", ["2020-01-01T00:00:00.000Z", "2020-01-01T00:00:00+00:00", 1, None, "not-a-date"]
    )
    def test_passport_window_parses_strictly(self, until):
        kp, s = did_key_party()
        p = build_passport(
            s,
            robot_did=s.did,
            make="m",
            model="m",
            owner="did:web:o",
            authorized_actions=["move"],
            valid_from=datetime(2019, 1, 1, tzinfo=timezone.utc),
        )
        p["validUntil"] = until
        resign(p, s)
        # an already past (or unreadable, or non-string) end time never passes
        assert verify_passport(p, kp.public_key_jwk)[0] is False

    def test_collective_action_checks_memberships_at_action_time(self):
        ckp, coord = did_key_party()
        old = build_swarm_membership(
            coord,
            robot_did="did:x:m1",
            swarm_id="s",
            valid_from=datetime(2020, 1, 1, tzinfo=timezone.utc),
            valid_seconds=60,
        )
        action = build_collective_action(
            coord, swarm_id="s", action="lift", participants=["did:x:m1"]
        )
        ok, unverified = verify_collective_action(action, ckp.public_key_jwk, memberships=[old])
        assert ok is False and unverified == ["did:x:m1"]

    def test_membership_from_another_coordinator_does_not_count(self):
        ckp, coord = did_key_party()
        okp, other = did_key_party()
        m = build_swarm_membership(other, robot_did="did:x:m1", swarm_id="s")
        action = build_collective_action(
            coord, swarm_id="s", action="lift", participants=["did:x:m1"]
        )
        keys = lambda did: {coord.did: ckp.public_key_jwk, other.did: okp.public_key_jwk}.get(did)  # noqa: E731
        ok, unverified = verify_collective_action(action, keys, memberships=[m])
        assert ok is False and unverified == ["did:x:m1"]


# --------------------------------------------------------------------------- #
# Malformed input never raises
# --------------------------------------------------------------------------- #


class TestMalformed:
    def test_deep_nesting_returns_false(self):
        akp, authority = did_key_party()
        ks = build_killswitch_credential(authority, target="did:x:robot", reason="x")
        deep = {}
        cur = deep
        for _ in range(100_000):
            cur["a"] = {}
            cur = cur["a"]
        ks["credentialSubject"]["scope"] = deep
        res = verify_robotics_credential(ks, akp.public_key_jwk, "KillSwitchCredential")
        assert res.ok is False and "nests" in res.reason

    def test_oversized_signed_credential_is_refused(self):
        akp, authority = did_key_party()
        # The core refuses to build a credential this large, so sign it directly.
        from vouch.profiles.robotics._signing import attach_proof

        ks = build_killswitch_credential(authority, target="did:x:robot", reason="x")
        ks.pop("proof")
        ks["credentialSubject"]["reason"] = "x" * 2_000_000
        attach_proof(ks, authority)
        assert verify_killswitch_credential(ks, akp.public_key_jwk)[0] is False

    @pytest.mark.parametrize("bad", [None, [], "x", 7, {"type": 5}])
    def test_non_credentials_return_false(self, bad):
        res = verify_robotics_credential(bad, None, "KillSwitchCredential")
        assert res.ok is False and res.issuer is None and res.subject is None

    def test_blackbox_chain_refuses_bool_seq_and_none(self):
        log = BlackBoxLog(key=os.urandom(32))
        log.append("a", {"x": 1})
        log.append("b", {"x": 2})
        entries = log.entries()
        entries[1]["seq"] = True
        entries[1]["entryHash"] = _entry_hash(entries[1])
        assert verify_blackbox_chain(entries)[0] is False
        assert verify_blackbox_chain(None)[0] is False
        assert verify_blackbox_chain([None])[0] is False


# --------------------------------------------------------------------------- #
# Counting verified signers, never names in the body
# --------------------------------------------------------------------------- #


class TestCounting:
    def test_one_key_cannot_quarantine_by_naming_three_observers(self):
        mkp, mallory = did_key_party()
        members = {mallory.did, "did:x:m1", "did:x:m2"}
        creds = []
        for name in sorted(members):
            d = build_distress_attestation(
                mallory, target_did="did:x:victim", reason="r", evidence_ref="e", epoch=1
            )
            d["credentialSubject"]["observer"] = name
            creds.append(resign(d, mallory))
        # Mallory's distress verifies, but the names she wrote as observer are
        # not the signer, so only she counts.
        assert not is_quarantined(
            creds,
            target_did="did:x:victim",
            threshold=2,
            member_dids=members,
            window=(0, 10),
            trusted_issuers=members,
        )

    def test_two_member_dids_sharing_one_key_count_once(self):
        kp1, s1 = did_web_party("m1.example")
        s2 = Signer(private_key=kp1.private_key_jwk, did="did:web:m2.example")
        creds = [
            build_distress_attestation(
                s, target_did="did:x:v", reason="r", evidence_ref="e", epoch=1
            )
            for s in (s1, s2)
        ]
        keys = {kp1.did: kp1.public_key_jwk, "did:web:m2.example": kp1.public_key_jwk}
        pairs = collect_verified(creds, keys, "DistressAttestation", role_field="observer")
        members = set(keys)
        assert len(pairs) == 2
        assert not is_quarantined(
            creds,
            target_did="did:x:v",
            threshold=2,
            member_dids=members,
            window=(0, 10),
            public_keys=keys,
            dedupe_by_key=True,
        )

    def test_trust_update_domains_come_from_the_anchor_map(self):
        akp, anchor = did_key_party()
        change = {"op": "revoke"}
        ups = [
            build_trust_state_update(anchor, scope="s", change=change, epoch=5, failure_domain=d)
            for d in ("A", "B", "C")
        ]
        anchors = {anchor.did: (akp.public_key_jwk, "A")}
        assert not accept_trust_state_update(ups, anchors=anchors, current_epoch=1, threshold=2)

    def test_trust_update_from_unprovisioned_anchor_is_ignored(self):
        akp, anchor = did_key_party()
        xkp, stranger = did_key_party()
        change = {"op": "revoke"}
        ups = [
            build_trust_state_update(s, scope="s", change=change, epoch=5, failure_domain="x")
            for s in (anchor, stranger)
        ]
        anchors = {anchor.did: (akp.public_key_jwk, "A")}
        assert not accept_trust_state_update(ups, anchors=anchors, current_epoch=1, threshold=2)

    def test_conflicting_same_epoch_updates_are_refused(self):
        (akp, a), (bkp, b) = did_key_party(), did_key_party()
        anchors = {a.did: (akp.public_key_jwk, "A"), b.did: (bkp.public_key_jwk, "B")}
        u1 = build_trust_state_update(a, scope="s", change={"op": 1}, epoch=5, failure_domain="A")
        u2 = build_trust_state_update(b, scope="s", change={"op": 1}, epoch=5, failure_domain="B")
        u3 = build_trust_state_update(a, scope="s", change={"op": 2}, epoch=5, failure_domain="A")
        assert accept_trust_state_update([u1, u2], anchors=anchors, current_epoch=4, threshold=2)
        assert not accept_trust_state_update(
            [u1, u2, u3], anchors=anchors, current_epoch=4, threshold=2
        )

    def _continuity(self, epoch=5, supersedes="mission-1"):
        akp, auth = did_key_party()
        members = [did_key_party() for _ in range(3)]
        pre = build_key_continuity_predelegation(
            auth,
            mission_credential_id=supersedes,
            member_dids=[s.did for _, s in members],
            threshold=2,
            epoch_window=(1, 10),
        )
        return akp, auth, members, pre

    def test_one_member_key_cannot_meet_the_continuity_threshold(self):
        akp, auth, members, pre = self._continuity()
        mal = members[0][1]
        approvals = []
        for _, named in members:
            a = build_continuity_approval(mal, reissuance_id="r", supersedes="mission-1", epoch=5)
            a["credentialSubject"]["member"] = named.did
            approvals.append(resign(a, mal))
        assert not verify_key_continuity(
            predelegation=pre,
            authority_public_key=akp.public_key_jwk,
            reissuance_id="r",
            supersedes="mission-1",
            approvals=approvals,
            member_keys=None,
            superseded_credential=_mission("mission-1", 2.0),
            reissued_credential=_mission("r", 1.0),
        )

    def test_predelegation_for_another_credential_is_refused(self):
        akp, auth, members, pre = self._continuity(supersedes="mission-OTHER")
        approvals = [
            build_continuity_approval(s, reissuance_id="r", supersedes="mission-1", epoch=5)
            for _, s in members[:2]
        ]
        assert not verify_key_continuity(
            predelegation=pre,
            authority_public_key=akp.public_key_jwk,
            reissuance_id="r",
            supersedes="mission-1",
            approvals=approvals,
            member_keys=None,
            superseded_credential=_mission("mission-1", 2.0),
            reissued_credential=_mission("r", 1.0),
        )

    def test_predelegation_not_signed_by_the_authority_is_refused(self):
        akp, auth, members, pre = self._continuity()
        xkp, _ = did_key_party()
        approvals = [
            build_continuity_approval(s, reissuance_id="r", supersedes="mission-1", epoch=5)
            for _, s in members[:2]
        ]
        common = dict(
            reissuance_id="r",
            supersedes="mission-1",
            approvals=approvals,
            member_keys=None,
            superseded_credential=_mission("mission-1", 2.0),
            reissued_credential=_mission("r", 1.0),
        )
        assert verify_key_continuity(
            predelegation=pre, authority_public_key=akp.public_key_jwk, **common
        )
        assert not verify_key_continuity(
            predelegation=pre, authority_public_key=xkp.public_key_jwk, **common
        )

    def test_continuity_approvals_outside_the_epoch_window_do_not_count(self):
        akp, auth, members, pre = self._continuity()
        approvals = [
            build_continuity_approval(s, reissuance_id="r", supersedes="mission-1", epoch=99)
            for _, s in members[:2]
        ]
        assert not verify_key_continuity(
            predelegation=pre,
            authority_public_key=akp.public_key_jwk,
            reissuance_id="r",
            supersedes="mission-1",
            approvals=approvals,
            member_keys=None,
            superseded_credential=_mission("mission-1", 2.0),
            reissued_credential=_mission("r", 1.0),
        )

    def test_one_key_cannot_outvote_an_honest_perception_node(self):
        mkp, mallory = did_key_party()
        hkp, honest = did_key_party()
        creds = []
        for name in ("did:x:a", "did:x:b", "did:x:c"):
            c = build_perception_claim(mallory, scene_nonce="n", feature="f", value=50.0, epoch=1)
            c["credentialSubject"]["id"] = name
            creds.append(resign(c, mallory))
        creds.append(
            build_perception_claim(honest, scene_nonce="n", feature="f", value=10.0, epoch=1)
        )
        res = cross_check_perception(
            creds, tolerance=1.0, threshold=2, trusted_issuers={mallory.did, honest.did}
        )
        # The names mallory wrote into the bodies are not signers, so nobody is
        # corroborated and only the one real node remains in play.
        assert res == {"corroborated": [], "flagged": [honest.did]}

    def test_node_standing_ignores_self_attestation_and_non_members(self):
        nkp, node = did_key_party()
        pkp, peer = did_key_party()
        creds = [
            build_interaction_attestation(node, peer_did=node.did, outcome="ok", epoch=10),
            build_interaction_attestation(peer, peer_did=node.did, outcome="ok", epoch=10),
        ]
        trusted = {node.did, peer.did}
        st = node_standing(
            creds,
            node_did=node.did,
            current_epoch=10,
            half_life_epochs=5,
            member_dids={node.did},
            trusted_issuers=trusted,
        )
        assert st == 0.0
        st2 = node_standing(
            creds,
            node_did=node.did,
            current_epoch=10,
            half_life_epochs=5,
            member_dids={node.did, peer.did},
            trusted_issuers=trusted,
        )
        assert st2 == pytest.approx(1.0)

    def test_one_observer_counts_once_for_location(self):
        okp, obs = did_key_party()
        creds = [
            build_range_observation(
                obs,
                target_did="did:x:t",
                observer_position=[0, 0, 0],
                measured_range_m=100.0,
                nonce=f"n{i}",
                epoch=1,
            )
            for i in range(3)
        ]
        pairs = collect_verified(
            creds,
            None,
            "RangeObservationCredential",
            role_field="observer",
            trusted_issuers={obs.did},
        )
        assert len(pairs) == 3
        assert count_consistent(creds, [100, 0, 0], tolerance_m=1.0, trusted_issuers={obs.did}) == 1

    def test_bundle_link_naming_another_custodian_breaks_the_chain(self):
        okp, origin = did_key_party()
        mkp, mallory = did_key_party()
        t = build_bundle_custody_transfer(
            mallory, bundle_id="b", previous_custodian=origin.did, epoch=1
        )
        t["credentialSubject"]["custodian"] = "did:x:trusted-relay"
        resign(t, mallory)
        # Mallory's link verifies, but it names another custodian, so the chain breaks.
        assert not bundle_custody_chain_ok(
            [t], bundle_id="b", originator=origin.did, trusted_issuers={mallory.did}
        )

    def test_physical_quorum_counts_keys_and_vetoes_on_reject(self):
        kp1, s1 = did_web_party("a1.example")
        s1b = Signer(private_key=kp1.private_key_jwk, did="did:web:a1b.example")
        kp2, s2 = did_web_party("a2.example")
        keys = {
            kp1.did: kp1.public_key_jwk,
            "did:web:a1b.example": kp1.public_key_jwk,
            kp2.did: kp2.public_key_jwk,
        }
        apps = [build_action_approval(s, action_id="x", robot_did="did:x:r") for s in (s1, s1b)]
        ok, who = verify_action_authorization(
            apps, action_id="x", robot_did="did:x:r", approver_keys=keys, threshold=2
        )
        assert ok is False and len(who) == 1
        now = datetime.now(timezone.utc)
        later = now + timedelta(seconds=1)
        apps = [
            build_action_approval(s1, action_id="x", robot_did="did:x:r"),
            build_action_approval(
                s2, action_id="x", robot_did="did:x:r", valid_from=now - timedelta(seconds=5)
            ),
            build_action_approval(
                s2,
                action_id="x",
                robot_did="did:x:r",
                decision="reject",
                valid_from=later - timedelta(seconds=2),
            ),
        ]
        ok, _ = verify_action_authorization(
            apps, action_id="x", robot_did="did:x:r", approver_keys=keys, threshold=1
        )
        assert ok is False

    def test_physical_quorum_refuses_long_lived_approvals(self):
        kp1, s1 = did_web_party("a1.example")
        keys = {kp1.did: kp1.public_key_jwk}
        app = build_action_approval(s1, action_id="x", robot_did="did:x:r", valid_seconds=86400)
        ok, _ = verify_action_authorization(
            [app], action_id="x", robot_did="did:x:r", approver_keys=keys, threshold=1
        )
        assert ok is False


# --------------------------------------------------------------------------- #
# Self-attestations, key rotation, hardware root
# --------------------------------------------------------------------------- #


class TestSelfAttestation:
    def test_identity_issued_for_another_robot_is_refused(self):
        kp, robot = did_key_party()
        root = SoftwareRootOfTrust(kind="TPM")
        cred = mint_robot_identity(robot, root, make="m", model="m", serial="s")
        other = "did:x:victim-robot"
        cred["credentialSubject"]["id"] = other
        robot_key = robot.get_public_key_multikey()
        cred["credentialSubject"]["hardwareRoot"]["attestation"] = _mb64(
            root.sign(_binding_bytes(other, robot_key))
        )
        resign(cred, robot)
        assert verify_robot_identity(cred, kp.public_key_jwk)[0] is False

    def test_identity_hardware_root_pin(self):
        kp, robot = did_key_party()
        root = SoftwareRootOfTrust(kind="TPM")
        fake = SoftwareRootOfTrust(kind="TPM")
        cred = mint_robot_identity(robot, root, make="m", model="m", serial="s")
        assert verify_robot_identity(
            cred, kp.public_key_jwk, hardware_root_key=root.public_key_multibase()
        )[0]
        assert not verify_robot_identity(
            cred, kp.public_key_jwk, hardware_root_key=fake.public_key_multibase()
        )[0]

    def test_fused_attestation_for_another_robot_is_refused(self):
        kp, robot = did_key_party()
        att = build_fused_attestation(
            robot,
            robot_did="did:x:other",
            fusion_method="kalman",
            input_frame_hashes=["uA", "uB"],
            fused_output_hash="uC",
        )
        assert verify_fused_attestation(att, kp.public_key_jwk)[0] is False

    def test_rotation_previous_key_must_be_the_verifying_key(self):
        kp, robot = did_web_party("robot.example.com")
        xkp, _ = did_key_party()
        new_mb = Signer.from_keypair(generate_did_key_identity()).get_public_key_multikey()
        rot = build_key_rotation(robot, robot_did=robot.did, new_key_multibase=new_mb)
        rot["credentialSubject"]["previousKey"] = Signer.from_keypair(xkp).get_public_key_multikey()
        resign(rot, robot)
        assert verify_key_rotation(rot, kp.public_key_jwk)[0] is False

    def test_key_history_ignores_caller_label_map_and_refuses_forks(self):
        kp1, k1 = did_web_party("robot.example.com")
        mal = generate_identity(domain="robot.example.com")
        mal_s = Signer(private_key=mal.private_key_jwk, did=k1.did)
        mb1 = k1.get_public_key_multikey()
        attacker_new = Signer.from_keypair(generate_did_key_identity()).get_public_key_multikey()
        forged = build_key_rotation(mal_s, robot_did=k1.did, new_key_multibase=attacker_new)
        forged["credentialSubject"]["previousKey"] = mb1
        resign(forged, mal_s)
        ok, _ = verify_key_history([forged], mb1, {mb1: mal.public_key_jwk})
        assert ok is False
        # a cycle back to the origin key is a fork
        s2kp = generate_identity(domain="robot.example.com")
        s2 = Signer(private_key=s2kp.private_key_jwk, did=k1.did)
        r1 = build_key_rotation(
            k1, robot_did=k1.did, new_key_multibase=s2.get_public_key_multikey()
        )
        r2 = build_key_rotation(s2, robot_did=k1.did, new_key_multibase=mb1)
        assert verify_key_history([r1], mb1)[0] is True
        assert verify_key_history([r1, r2], mb1)[0] is False

    def test_root_identity_without_a_hardware_pin_is_not_hardware_rooted(self):
        from test_robot_root_identity import _scenario  # noqa: PLC0415
        from vouch.profiles.robotics import (
            build_robot_identity_credential,
            verify_robot_identity_chain,
        )

        s = _scenario()
        unpinned = build_robot_identity_credential(
            s["manufacturer"],
            robot_did=s["robot"].did,
            hardware_key_multibase=s["robot_key_mb"],
            attributes={"make": "Acme Robotics", "model": "AR-7", "serial": "SN-000123"},
        )
        r = verify_robot_identity_chain(
            unpinned,
            s["recognized"],
            s["robot_hw_cred"],
            trusted_root=s["root"].did,
            robot_public_key=s["robot_pub"],
        )
        assert r.ok is True and r.hardware_rooted is False
        # the r06 attack: a robot key thief mints a "hardware" credential with its own root
        forged = mint_robot_identity(
            s["robot"], SoftwareRootOfTrust(kind="TPM"), make="Acme", model="AR-7", serial="SN"
        )
        r2 = verify_robot_identity_chain(
            s["authority"],
            s["recognized"],
            forged,
            trusted_root=s["root"].did,
            robot_public_key=s["robot_pub"],
        )
        assert r2.ok is False and r2.reason == "hardware_root_mismatch"
        assert r2.hardware_rooted is False


# --------------------------------------------------------------------------- #
# Chains pin their subject, link by id, and move forward in time
# --------------------------------------------------------------------------- #


T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


class TestChains:
    def test_ownership_link_from_another_robot_is_refused(self):
        (_akp, a), (_bkp, b) = did_key_party(), did_key_party()
        t1 = build_ownership_transfer(a, robot_did="did:x:r1", to_owner=b.did)
        t2 = build_ownership_transfer(
            b, robot_did="did:x:r2", to_owner="did:x:c", prev_transfer_id=t1["id"]
        )
        ok, _ = verify_ownership_chain([t1, t2], {}, robot_did="did:x:r1")
        assert ok is False

    def test_ownership_link_without_previous_id_is_refused(self):
        (_akp, a), (_bkp, b) = did_key_party(), did_key_party()
        t1 = build_ownership_transfer(a, robot_did="did:x:r1", to_owner=b.did)
        t2 = build_ownership_transfer(b, robot_did="did:x:r1", to_owner="did:x:c")
        ok, _ = verify_ownership_chain([t1, t2], {}, robot_did="did:x:r1")
        assert ok is False

    def test_ownership_links_out_of_time_order_are_refused(self):
        (_akp, a), (_bkp, b) = did_key_party(), did_key_party()
        t1 = build_ownership_transfer(
            a, robot_did="did:x:r1", to_owner=b.did, transferred_at=T0 + timedelta(days=2)
        )
        t2 = build_ownership_transfer(
            b,
            robot_did="did:x:r1",
            to_owner="did:x:c",
            prev_transfer_id=t1["id"],
            transferred_at=T0,
        )
        ok, _ = verify_ownership_chain([t1, t2], {}, robot_did="did:x:r1")
        assert ok is False

    def test_custody_handoff_needs_the_releasers_signature(self):
        (_jkp, jane), (_akp, a), (_mkp, mal) = did_key_party(), did_key_party(), did_key_party()
        no_release = build_handoff(a, task_id="t", from_actor=jane.did, to_actor=a.did)
        assert (
            verify_handoff_chain([no_release], None, task_id="t", origin_actor=jane.did)[0] is False
        )
        fake = build_release(mal, task_id="t", to_actor=a.did)
        forged = build_handoff(a, task_id="t", from_actor=jane.did, to_actor=a.did, release=fake)
        assert verify_handoff_chain([forged], None, task_id="t", origin_actor=jane.did)[0] is False
        good = build_handoff(
            a,
            task_id="t",
            from_actor=jane.did,
            to_actor=a.did,
            release=build_release(jane, task_id="t", to_actor=a.did),
        )
        assert verify_handoff_chain([good], None, task_id="t", origin_actor=jane.did)[0] is True
        # with no known first holder the chain proves nothing (M1)
        assert verify_handoff_chain([good], None, task_id="t")[0] is False
        assert (
            verify_handoff_chain([good], None, task_id="other", origin_actor=jane.did)[0] is False
        )

    def test_control_link_from_another_robot_is_refused(self):
        (_akp, a), (_bkp, b) = did_key_party(), did_key_party()
        h1 = build_control_handoff(
            a, robot_did="did:x:r1", from_controller=b.did, to_controller=a.did, mode="teleoperated"
        )
        h2 = build_control_handoff(
            b,
            robot_did="did:x:r2",
            from_controller=a.did,
            to_controller=b.did,
            mode="autonomous",
            prev_handoff_id=h1["id"],
        )
        assert verify_control_chain([h1, h2], {}, robot_did="did:x:r1")[0] is False


# --------------------------------------------------------------------------- #
# Head-anchored logs and AES-GCM associated data
# --------------------------------------------------------------------------- #


class TestAnchoredLogs:
    def _log(self, n=3):
        log = BlackBoxLog(key=os.urandom(32))
        for i in range(n):
            log.append(f"e{i}", {"i": i})
        return log

    def test_truncated_or_rebuilt_blackbox_fails_against_the_signed_head(self):
        kp, robot = did_key_party()
        log = self._log()
        head = build_blackbox_head(robot, log)
        assert verify_blackbox_head(head, kp.public_key_jwk, entries=log.entries()) == (True, None)
        truncated = log.entries()[:-1]
        assert verify_blackbox_chain(truncated)[0] is True  # links alone cannot tell
        assert verify_blackbox_head(head, kp.public_key_jwk, entries=truncated)[0] is False
        rebuilt = self._log().entries()
        assert verify_blackbox_head(head, kp.public_key_jwk, entries=rebuilt)[0] is False

    def test_relabelled_entry_does_not_decrypt(self):
        log = self._log()
        entries = log.entries()
        entries[1]["event"] = "harmless"
        entries[1]["entryHash"] = _entry_hash(entries[1])
        from vouch.profiles.robotics.blackbox import BlackBoxError

        with pytest.raises(BlackBoxError):
            open_entry(entries[1], log.key)
        assert open_entry(log.entries()[1], log.key) == {"i": 1}

    def test_legacy_entries_still_open_with_a_warning(self):
        key = os.urandom(32)
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, b'{"i":1}', None)
        entry = {"version": "1.0", "seq": 0, "event": "e", "ciphertext": _mb64(nonce + ct)}
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            assert open_entry(entry, key) == {"i": 1}
        assert any("not bound" in str(w.message) for w in caught)

    def test_safety_record_checks_entries_against_its_head(self):
        kp, robot = did_key_party()
        ledger = SafetyEventLog()
        ledger.append("incident", severity="high")
        ledger.append("near_miss", severity="low")
        rec = build_safety_record(robot, robot_did=robot.did, summary=ledger.summarize())
        assert verify_safety_record(rec, kp.public_key_jwk, entries=ledger.entries())[0] is True
        assert (
            verify_safety_record(rec, kp.public_key_jwk, entries=ledger.entries()[:1])[0] is False
        )

    def test_perception_segment_checks_entries_against_its_head(self):
        kp, robot = did_key_party()
        plog = PerceptionLog()
        for i in range(3):
            plog.record(sensor_id="cam", modality="camera", frame=bytes([i]))
        att = build_perception_attestation(
            robot,
            robot_did=robot.did,
            sensor_id="cam",
            modality="camera",
            frame_hash=plog.entries()[-1]["frameHash"],
            log_head=plog.head(),
            log_count=plog.count(),
        )
        assert verify_perception_segment(plog.entries(), att, kp.public_key_jwk)[0] is True
        assert verify_perception_segment(plog.entries()[:2], att, kp.public_key_jwk)[0] is False
        assert verify_perception_attestation(att, kp.public_key_jwk)[0] is True


# --------------------------------------------------------------------------- #
# Conformance summary must match the embedded report
# --------------------------------------------------------------------------- #


def test_conformance_summary_must_match_the_report():
    kp, assessor = did_key_party()
    report = check_conformance([], "eu-ai-act-high-risk")
    att = build_conformance_attestation(assessor, robot_did="did:x:r", report=report)
    att["credentialSubject"]["satisfiedCount"] = report["totalCount"]
    resign(att, assessor)
    assert verify_conformance_attestation(att, kp.public_key_jwk)[0] is False


# --------------------------------------------------------------------------- #
# MCP tools
# --------------------------------------------------------------------------- #


@pytest.mark.skipif(
    importlib.util.find_spec("mcp") is None, reason="the MCP signer needs the MCP SDK"
)
class TestMcpTools:
    def test_robot_verify_credential_refuses_forged_issuer(self):
        from vouch.servers import mcp_signer as server

        akp, authority = did_key_party()
        mkp, mallory = did_key_party()
        ks = build_killswitch_credential(mallory, target="did:x:robot", reason="x")
        ks.pop("proof")
        ks["issuer"] = authority.did
        attach_proof(ks, mallory)
        out = server.robot_verify_credential(json.dumps(ks), mkp.public_key_jwk)
        assert out.startswith("INVALID")
        out2 = server.robot_verify_credential(json.dumps([1, 2]), mkp.public_key_jwk)
        assert out2.startswith("INVALID")

    def test_verify_disconnected_edge_binds_issuer_and_survives_non_objects(self):
        from vouch.servers import mcp_signer as server

        okp, obs = did_key_party()
        mkp, mallory = did_key_party()
        o = build_range_observation(
            mallory,
            target_did="did:x:t",
            observer_position=[0, 0, 0],
            measured_range_m=1.0,
            nonce="n",
            epoch=1,
        )
        o.pop("proof")
        o["issuer"] = obs.did
        attach_proof(o, mallory)
        assert server.verify_disconnected_edge(json.dumps(o), mkp.public_key_jwk).startswith(
            "REJECTED"
        )
        assert server.verify_disconnected_edge("[1]", mkp.public_key_jwk).startswith("REJECTED")
        good = build_range_observation(
            obs,
            target_did="did:x:t",
            observer_position=[0, 0, 0],
            measured_range_m=1.0,
            nonce="n",
            epoch=1,
        )
        assert server.verify_disconnected_edge(json.dumps(good), okp.public_key_jwk).startswith(
            "VERIFIED"
        )
