"""Adversarial tests for the second hardening round of the robotics package.

Each test names the finding it covers. Every one of them fails on the code
before this round: either the attack succeeded, or the API the fix needs did
not exist.
"""

from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer
from vouch.profiles.robotics import (
    PhysicalAction,
    build_access_grant,
    build_control_handoff,
    build_decommission,
    build_delegation_lease,
    build_handoff,
    build_killswitch_credential,
    build_ownership_transfer,
    build_release,
    check_conformance,
    lease_permits,
    verify_access_grant,
    verify_control_chain,
    verify_ownership_chain,
    verify_decommission,
    verify_delegation_lease,
    verify_handoff_chain,
    verify_killswitch_credential,
)
from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    MAX_SAFE_INT,
    VerifiedPair,
    collect_verified,
    is_strict_int,
    verify_robotics_credential,
)
from vouch.profiles.robotics.accumulator import SparseMerkleTree
from vouch.profiles.robotics.bundle import (
    bind_credential_to_bundle,
    bundle_custody_chain_ok,
    verify_bundle_trust,
)
from vouch.profiles.robotics.capability import (
    build_physical_scope_credential,
    verify_physical_scope_credential,
)
from vouch.profiles.robotics.conformance import (
    build_conformance_attestation,
    verify_conformance_attestation,
)
from vouch.profiles.robotics.dtn_revocation import (
    build_conditional_revocation,
    build_revocation_accumulator_root,
    build_validity_root,
    build_validity_witness,
    verify_conditional_revocation,
    verify_non_revocation,
    verify_validity_witness,
)
from vouch.profiles.robotics.edge_trust import (
    build_autonomy_schedule,
    build_integrity_risk_attestation,
    integrity_attestation_hash,
    verify_autonomy_schedule,
    verify_integrity_chain,
)
from vouch.profiles.robotics.freshness import build_freshness_token, verify_freshness_token
from vouch.profiles.robotics.handshake import TrustPolicy, build_accept, build_hello, verify_accept
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics.localization import (
    build_range_observation,
    location_confirmed,
    verify_range_observation,
)
from vouch.profiles.robotics.odd import build_odd_credential, check_in_domain, verify_odd_credential
from vouch.profiles.robotics.perception_consensus import (
    build_perception_claim,
    cross_check_perception,
    node_standing,
    verify_perception_claim,
)
from vouch.profiles.robotics.physical_quorum import (
    build_action_approval,
    verify_action_authorization,
)
from vouch.profiles.robotics.quorum_trust import (
    build_distress_attestation,
    is_quarantined,
    preserves_or_narrows,
)
from vouch.profiles.robotics.swarm import build_swarm_membership, verify_swarm_membership
from vouch.profiles.robotics.teleop import (
    check_control_continuity,
    controller_at,
    verify_control_handoff,
)
from vouch.identity.root_of_trust import generate_did_key_identity

ROBOT = "did:web:robot.example"


def dk():
    kp = generate_did_key_identity()
    return kp, Signer.from_keypair(kp)


def resign(obj, signer):
    obj.pop("proof", None)
    return attach_proof(obj, signer)


# --------------------------------------------------------------------------- #
# H1: no key source means no did:key issuer is trusted for authority
# --------------------------------------------------------------------------- #


class TestH1AuthorityNeedsAKeySource:
    """A freshly minted did:key (the attacker) signs authority credentials."""

    def setup_method(self):
        self.mkp, self.mallory = dk()

    def test_killswitch(self):
        ks = build_killswitch_credential(self.mallory, target=ROBOT, reason="x")
        assert verify_killswitch_credential(ks, None)[0] is False
        assert verify_killswitch_credential(ks, {})[0] is False
        assert verify_killswitch_credential(ks, None, trusted_authorities=set())[0] is False
        named = {self.mallory.did}
        assert verify_killswitch_credential(ks, None, trusted_authorities=named)[0] is True

    def test_decommission(self):
        dc = build_decommission(self.mallory, robot_did=ROBOT, reason="x")
        assert verify_decommission(dc, None, robot_did=ROBOT)[0] is False
        assert verify_decommission(dc, None, robot_did=ROBOT, trusted_authorities=set())[0] is False

    def test_access_grant(self):
        g = build_access_grant(
            self.mallory, robot_did=ROBOT, resource="door", operations=["open"], valid_seconds=60
        )
        assert verify_access_grant(g, None)[0] is False
        assert verify_access_grant(g, None, trusted_operators={self.mallory.did})[0] is True

    def test_lease(self):
        lease = build_delegation_lease(
            self.mallory, robot_did=ROBOT, lease_id="L", scope={"maxForceN": 5000}, valid_seconds=60
        )
        assert verify_delegation_lease(lease, None, expected_robot=ROBOT)[0] is False

    def test_physical_scope(self):
        sc = build_physical_scope_credential(self.mallory, subject_did=ROBOT, max_force_n=5000)
        assert verify_physical_scope_credential(sc, None, subject_did=ROBOT)[0] is False
        # the robot's own DID as "subject" pin does not make an authority out of anyone
        own = build_physical_scope_credential(
            self.mallory, subject_did=self.mallory.did, max_force_n=5000
        )
        assert verify_physical_scope_credential(own, None, subject_did=self.mallory.did)[0] is False

    def test_conformance(self):
        report = check_conformance([], "ul-3300")
        att = build_conformance_attestation(self.mallory, robot_did=ROBOT, report=report)
        assert verify_conformance_attestation(att, None)[0] is False
        assert verify_conformance_attestation(att, None, trusted_issuers={self.mallory.did})[0]

    def test_autonomy_schedule(self):
        steps = [{"maxStalenessEpochs": 10, "physicalScope": {"maxForceN": 10000}}]
        sch = build_autonomy_schedule(self.mallory, subject_did=ROBOT, steps=steps)
        assert verify_autonomy_schedule(sch, None, expected_subject=ROBOT)[0] is False

    def test_freshness_token(self):
        tok = build_freshness_token(self.mallory, subject_did=ROBOT, epoch=5, nonce="n")
        res = verify_freshness_token(
            tok, None, verifier_epoch=5, expected_subject=ROBOT, expected_nonce="n"
        )
        assert res[0] is False

    def test_validity_root(self):
        root = build_validity_root(self.mallory, valid_ids=["urn:forged"], epoch=5)
        w = build_validity_witness(valid_ids=["urn:forged"], credential_id="urn:forged")
        ok, _ = verify_validity_witness(
            witness=w,
            signed_root_credential=root,
            authority_public_key=None,
            credential_id="urn:forged",
            verifier_epoch=5,
        )
        assert ok is False

    def test_accumulator_root(self):
        tree = SparseMerkleTree()
        root = build_revocation_accumulator_root(self.mallory, tree=tree, epoch=5)
        proof = tree.non_revocation_proof("urn:c")
        ok, _ = verify_non_revocation(
            credential_id="urn:c",
            proof=proof,
            signed_root_credential=root,
            authority_public_key=None,
            verifier_epoch=5,
        )
        assert ok is False

    def test_conditional_revocation(self):
        rv = build_conditional_revocation(
            self.mallory, target_credential_id="urn:c", subject_did=ROBOT, deadline_epoch=1
        )
        assert verify_conditional_revocation(rv, None)[0] is False

    def test_bundle(self):
        b = bind_credential_to_bundle(
            self.mallory, bundle_id="b", payload_hash="h", intent={}, epoch=5, nonce="n"
        )
        ok, _ = verify_bundle_trust(b, None, payload_hash="h", verifier_epoch=5, expected_nonce="n")
        assert ok is False

    def test_odd_credential(self):
        c = build_odd_credential(self.mallory, robot_did=ROBOT, max_speed_mps=50.0)
        assert verify_odd_credential(c, None, robot_did=ROBOT)[0] is False
        assert verify_odd_credential(c, None, trusted_operators={self.mallory.did})[0] is True

    def test_swarm_membership(self):
        m = build_swarm_membership(self.mallory, swarm_id="s", robot_did=ROBOT)
        assert verify_swarm_membership(m, None, swarm_id="s")[0] is False
        assert verify_swarm_membership(m, None, coordinator_did=self.mallory.did)[0] is True

    def test_approvals_need_keys_or_a_member_set(self):
        aps = [
            build_action_approval(dk()[1], action_id="cut", robot_did=ROBOT, valid_seconds=60)
            for _ in range(3)
        ]
        ok, who = verify_action_authorization(
            aps, action_id="cut", robot_did=ROBOT, approver_keys={}, threshold=2
        )
        assert ok is False and who == []
        members = {a["issuer"] for a in aps}
        ok, who = verify_action_authorization(
            aps,
            action_id="cut",
            robot_did=ROBOT,
            approver_keys={},
            threshold=2,
            approver_set=members,
        )
        assert ok is True and len(who) == 3

    def test_generic_helper(self):
        ks = build_killswitch_credential(self.mallory, target=ROBOT, reason="x")
        kw = {"window": "from_required"}
        assert verify_robotics_credential(ks, None, "KillSwitchCredential", **kw).ok is False
        # a self-attestation the caller pins verifies under the embedded key
        pinned = verify_robotics_credential(
            ks, None, "KillSwitchCredential", issuer_did=self.mallory.did, **kw
        )
        assert pinned.ok is True
        # a pin for someone else does not
        other = verify_robotics_credential(ks, None, "KillSwitchCredential", issuer_did=ROBOT, **kw)
        assert other.ok is False


class TestH1ThresholdsNeedAKeyMapOrMemberSet:
    def test_perception_sybil(self):
        claims = [
            build_perception_claim(dk()[1], scene_nonce="s", feature="f", value=42.0, epoch=1)
            for _ in range(5)
        ]
        honest = build_perception_claim(dk()[1], scene_nonce="s", feature="f", value=7.0, epoch=1)
        pairs = collect_verified(claims + [honest], None, "SharedPerceptionClaim")
        assert pairs == []
        res = cross_check_perception(claims + [honest], tolerance=0.1, threshold=2)
        assert res == {"corroborated": [], "flagged": []}

    def test_location_sybil(self):
        obs = [
            build_range_observation(
                dk()[1],
                target_did=ROBOT,
                observer_position=[float(i * 10), 0, 0],
                measured_range_m=abs(100.0 - i * 10),
                nonce="n",
                epoch=1,
            )
            for i in range(4)
        ]
        assert location_confirmed(obs, [100, 0, 0], tolerance_m=1, threshold=4) is False
        members = {o["issuer"] for o in obs}
        assert (
            location_confirmed(
                obs, [100, 0, 0], tolerance_m=1, threshold=4, trusted_issuers=members
            )
            is True
        )

    def test_bundle_custody_sybil(self):
        from vouch.profiles.robotics.bundle import build_bundle_custody_transfer

        _, origin = dk()
        _, relay = dk()
        t = build_bundle_custody_transfer(
            relay, bundle_id="b", previous_custodian=origin.did, epoch=1
        )
        assert not bundle_custody_chain_ok([t], bundle_id="b", originator=origin.did)

    def test_single_verifier_pins(self):
        _, obs = dk()
        o = build_range_observation(
            obs,
            target_did=ROBOT,
            observer_position=[0, 0, 0],
            measured_range_m=1.0,
            nonce="n",
            epoch=1,
        )
        assert verify_range_observation(o, None)[0] is False
        assert verify_range_observation(o, None, observer_did=obs.did)[0] is True


# --------------------------------------------------------------------------- #
# L2: caller-built pairs prove nothing
# --------------------------------------------------------------------------- #


def test_l2_caller_built_pairs_are_ignored():
    members = {f"did:web:m{i}" for i in range(3)}
    forged = [(m, {"id": "did:web:bad", "observer": m, "epoch": 5}) for m in sorted(members)]
    assert not is_quarantined(
        forged, target_did="did:web:bad", threshold=3, member_dids=members, window=(0, 10)
    )
    with pytest.raises(TypeError):
        VerifiedPair("did:web:m0", {})


def test_l2_real_pairs_still_count():
    parties = [dk() for _ in range(3)]
    creds = [
        build_distress_attestation(
            s, target_did="did:web:bad", reason="r", evidence_ref="e", epoch=5
        )
        for _, s in parties
    ]
    keys = {s.did: kp.public_key_jwk for kp, s in parties}
    assert is_quarantined(
        creds,
        target_did="did:web:bad",
        threshold=3,
        member_dids=set(keys),
        window=(0, 10),
        public_keys=keys,
    )


# --------------------------------------------------------------------------- #
# L9: trusted issuers must be a set
# --------------------------------------------------------------------------- #


def test_l9_string_trusted_issuers_refused():
    kp, a = dk()
    ks = build_killswitch_credential(a, target=ROBOT, reason="x")
    keys = {a.did: kp.public_key_jwk}
    # "did:key:z6Mk..." is a substring of itself plus a suffix: a str must never match
    assert verify_killswitch_credential(ks, keys, trusted_authorities=a.did + "x")[0] is False
    assert verify_killswitch_credential(ks, keys, trusted_authorities=a.did)[0] is False
    assert verify_killswitch_credential(ks, keys, trusted_authorities={a.did})[0] is True
    with pytest.raises(RoboticsError):
        node_standing(
            [], node_did="did:x:n", current_epoch=1, half_life_epochs=1, member_dids="did:x"
        )


# --------------------------------------------------------------------------- #
# M1: chains need their origin
# --------------------------------------------------------------------------- #


def test_m1_ownership_chain_needs_origin():
    _, mallory = dk()
    t = build_ownership_transfer(mallory, robot_did=ROBOT, to_owner=mallory.did)
    assert verify_ownership_chain([t], None, robot_did=ROBOT)[0] is False
    assert (
        verify_ownership_chain([t], None, robot_did=ROBOT, origin_owner="did:web:owner")[0] is False
    )
    # the real first owner, pinned, verifies without a key map
    ok, owner = verify_ownership_chain(
        [t], None, robot_did=ROBOT, origin_owner=mallory.did, history_only=True
    )
    assert ok is True and owner is None


def test_m1_custody_and_control_chains_need_origin():
    (_, jane), (_, a) = dk(), dk()
    good = build_handoff(
        a,
        task_id="t",
        from_actor=jane.did,
        to_actor=a.did,
        release=build_release(jane, task_id="t", to_actor=a.did),
    )
    assert verify_handoff_chain([good], None, task_id="t")[0] is False
    assert verify_handoff_chain([good], None, task_id="t", origin_actor=jane.did)[0] is True
    ckp, c = dk()
    h = build_control_handoff(
        c, robot_did=ROBOT, from_controller=jane.did, to_controller=c.did, mode="teleoperated"
    )
    keys = {c.did: ckp.public_key_jwk}
    assert verify_control_chain([h], keys, robot_did=ROBOT)[0] is False
    assert verify_control_chain([h], keys, robot_did=ROBOT, origin_controller=jane.did)[0] is True


# --------------------------------------------------------------------------- #
# M2: preserves_or_narrows
# --------------------------------------------------------------------------- #


def _orig(**kw):
    base = {
        "type": ["VerifiableCredential", "X"],
        "id": "urn:old",
        "issuer": "did:x:authority",
        "validFrom": "2026-06-01T00:00:00Z",
        "credentialStatus": {"type": "BitstringStatusListEntry", "statusListIndex": "1"},
        "credentialSubject": {"id": "did:x:r", "role": "low"},
    }
    base.update(kw)
    return base


def test_m2_preserves_or_narrows():
    o = _orig()
    same = dict(o, id="urn:new")
    assert preserves_or_narrows(o, same) is True
    assert preserves_or_narrows(o, dict(same, validFrom="2000-01-01T00:00:00Z")) is False
    assert preserves_or_narrows(o, {k: v for k, v in same.items() if k != "validFrom"}) is False
    assert preserves_or_narrows(o, dict(same, issuer="did:x:someone-else")) is False
    assert preserves_or_narrows(o, dict(same, issuer="did:x:auth2"), authority_did="did:x:auth2")
    assert (
        preserves_or_narrows(o, {k: v for k, v in same.items() if k != "credentialStatus"}) is False
    )
    assert preserves_or_narrows(o, dict(same, credentialStatus=None)) is False
    assert preserves_or_narrows(o, dict(same, evidence=["x"])) is False


# --------------------------------------------------------------------------- #
# L1: lease_permits reads the window from signed data
# --------------------------------------------------------------------------- #


def test_l1_lease_permits_refuses_a_redated_copy():
    kp, op = dk()
    lease = build_delegation_lease(
        op, robot_did=ROBOT, lease_id="L", scope={"maxForceN": 50}, valid_seconds=60
    )
    sub = lease["credentialSubject"]
    keys = {op.did: kp.public_key_jwk}
    later = datetime.now(timezone.utc) + timedelta(days=30)
    fake = dict(lease, validUntil="2099-01-01T00:00:00Z")
    act = PhysicalAction(force_n=10)
    assert lease_permits(sub, act, fake, public_key=keys, now=later) is False
    assert lease_permits(sub, act, lease, public_key=keys) is True


# --------------------------------------------------------------------------- #
# L3: teleop type guards
# --------------------------------------------------------------------------- #


def test_l3_teleop_malformed_shapes_do_not_raise():
    kp, a = dk()
    h = build_control_handoff(
        a, robot_did=ROBOT, from_controller="did:x:b", to_controller=a.did, mode="teleoperated"
    )
    h["credentialSubject"]["mode"] = ["teleoperated"]
    h = resign(h, a)
    assert verify_control_handoff(h, {a.did: kp.public_key_jwk})[0] is False
    odd = {"validFrom": "2026-01-01T00:00:00Z", "credentialSubject": ["x"]}
    assert controller_at([odd], "2026-06-01T00:00:00Z") is None
    assert check_control_continuity([odd]).ok is False


# --------------------------------------------------------------------------- #
# L4: unknown ODD dimensions
# --------------------------------------------------------------------------- #


def test_l4_unknown_odd_dimension_is_out_of_domain():
    res = check_in_domain({"maxPayloadKg": 1}, {"maxPayloadKg": 500})
    assert res.ok is False
    # Its only member is unknown, so it also sets no limit the check can read.
    assert res.reasons == [
        "unknown_dimension: maxPayloadKg",
        "domain_malformed: the domain sets no limit",
    ]
    assert check_in_domain({"maxSpeedMps": 2.0}, {"maxSpeedMps": 1.0}).ok is True


# --------------------------------------------------------------------------- #
# L5: perception claims need a scene and a feature
# --------------------------------------------------------------------------- #


def test_l5_claims_without_scene_or_feature_do_not_take_part():
    parties = [dk() for _ in range(3)]
    creds = []
    for _, s in parties:
        c = build_perception_claim(s, scene_nonce="s", feature="f", value=1.0, epoch=1)
        c["credentialSubject"]["sceneNonce"] = None
        creds.append(resign(c, s))
    members = {s.did for _, s in parties}
    pairs = collect_verified(creds, None, "SharedPerceptionClaim", trusted_issuers=members)
    assert len(pairs) == 3
    assert cross_check_perception(creds, tolerance=1.0, threshold=1, trusted_issuers=members) == {
        "corroborated": [],
        "flagged": [],
    }
    with pytest.raises(RoboticsError):
        cross_check_perception(
            creds, tolerance=1.0, threshold=1, scene_nonce="", trusted_issuers=members
        )


# --------------------------------------------------------------------------- #
# L6: integer grammar
# --------------------------------------------------------------------------- #


def test_l6_strict_int_grammar():
    assert is_strict_int(MAX_SAFE_INT) and is_strict_int(-MAX_SAFE_INT)
    assert not is_strict_int(MAX_SAFE_INT + 1)
    assert not is_strict_int(-MAX_SAFE_INT - 1)
    assert not is_strict_int(5.0)
    assert not is_strict_int(True)
    from vouch.profiles.robotics.freshness import epoch_acceptable

    assert MAX_SAFE_INT == 2**53 - 1
    assert not epoch_acceptable(2**53, verifier_epoch=2**53 - 1, tier="routine")
    with pytest.raises(RoboticsError):
        epoch_acceptable(1, verifier_epoch=2**53, tier="routine")


# --------------------------------------------------------------------------- #
# L7: ACCEPT needs issuedAt and a bounded session
# --------------------------------------------------------------------------- #


def test_l7_accept_without_issued_at_or_with_endless_session():
    _, a = dk()
    _, b = dk()
    pol = TrustPolicy(accept_unknown=True)
    h = build_hello(a, proposed_scope=["move"])
    acc = build_accept(b, hello=h, hello_public_key=None, policy=pol, offered_scope=["move"])
    assert verify_accept(acc, None, hello=h, policy=pol)[0] is True
    no_issued = {k: v for k, v in acc.items() if k not in ("proof", "issuedAt")}
    assert verify_accept(resign(no_issued, b), None, hello=h, policy=pol)[0] is False
    endless = {k: v for k, v in acc.items() if k != "proof"}
    endless["validUntil"] = "2099-01-01T00:00:00Z"
    assert verify_accept(resign(endless, b), None, hello=h, policy=pol)[0] is False


# --------------------------------------------------------------------------- #
# L8: DTN verifiers take the verifier's clock
# --------------------------------------------------------------------------- #


def test_l8_dtn_verifiers_take_now():
    kp, s = dk()
    c = build_perception_claim(s, scene_nonce="s", feature="f", value=1.0, epoch=1)
    c["validFrom"] = "2030-01-01T00:00:00Z"
    c = resign(c, s)
    keys = {s.did: kp.public_key_jwk}
    assert verify_perception_claim(c, keys)[0] is False
    assert verify_perception_claim(c, keys, now="2031-01-01T00:00:00Z")[0] is True
    rv = build_conditional_revocation(
        s, target_credential_id="urn:c", subject_did=ROBOT, deadline_epoch=1
    )
    rv["validUntil"] = "2020-01-01T00:00:00Z"
    rv = resign(rv, s)
    assert verify_conditional_revocation(rv, keys)[0] is False
    assert verify_conditional_revocation(rv, keys, now="2019-06-01T00:00:00Z")[0] is True


# --------------------------------------------------------------------------- #
# L10: a reject dated slightly ahead still vetoes
# --------------------------------------------------------------------------- #


def test_l10_future_reject_still_vetoes():
    (k1, a1), (k2, a2) = dk(), dk()
    keys = {a1.did: k1.public_key_jwk, a2.did: k2.public_key_jwk}
    aps = [build_action_approval(a, action_id="cut", robot_did=ROBOT) for a in (a1, a2)]
    ahead = datetime.now(timezone.utc) + timedelta(seconds=5)
    rej = build_action_approval(
        a2, action_id="cut", robot_did=ROBOT, decision="reject", valid_from=ahead
    )
    common = dict(action_id="cut", robot_did=ROBOT, approver_keys=keys, threshold=2)
    assert verify_action_authorization(aps, **common)[0] is True
    assert verify_action_authorization(aps + [rej], **common)[0] is False
    # an approval dated ahead never counts
    early = build_action_approval(a1, action_id="cut", robot_did=ROBOT, valid_from=ahead)
    assert verify_action_authorization([early, aps[1]], **common)[0] is False


# --------------------------------------------------------------------------- #
# L11: integrity chain against the verifier's last head
# --------------------------------------------------------------------------- #


def test_l11_integrity_chain_continues_from_the_prior_head():
    _, node = dk()
    a1 = build_integrity_risk_attestation(node, cumulative_risk=0.6, epoch=1)
    a2 = build_integrity_risk_attestation(
        node, cumulative_risk=0.7, epoch=2, prev_hash=integrity_attestation_hash(a1)
    )
    fresh = build_integrity_risk_attestation(node, cumulative_risk=0.0, epoch=3)
    pin = dict(verifier_epoch=3, expected_subject=node.did)
    head = integrity_attestation_hash(a2)
    assert verify_integrity_chain([a1, a2], None, **pin)[0] is True
    # a fresh one-link chain with zero risk no longer passes a verifier that remembers
    assert verify_integrity_chain([fresh], None, **pin)[0] is True
    assert verify_integrity_chain([fresh], None, prior_head=head, seen_epoch=2, **pin)[0] is False
    a3 = build_integrity_risk_attestation(node, cumulative_risk=0.8, epoch=3, prev_hash=head)
    assert verify_integrity_chain([a2, a3], None, prior_head=head, seen_epoch=2, **pin)[0] is True
    assert verify_integrity_chain([a1, a2], None, seen_epoch=2, **pin)[0] is False


# --------------------------------------------------------------------------- #
# W5 L5 (round 1): check_conformance about one robot
# --------------------------------------------------------------------------- #


def test_conformance_report_bound_to_one_robot():
    other = {
        "type": ["VerifiableCredential", "RobotSafetyRecordCredential"],
        "credentialSubject": {"id": "did:x:other", "totalEvents": 1, "logHead": "u"},
    }
    mine = check_conformance([other], "ul-3300", robot_did=ROBOT)
    anyone = check_conformance([other], "ul-3300")
    assert mine["robotDid"] == ROBOT
    assert mine["satisfiedCount"] < anyone["satisfiedCount"]
    kp, s = dk()
    att = build_conformance_attestation(s, robot_did="did:x:other", report=mine)
    # a report about ROBOT cannot be attested as being about another robot
    assert verify_conformance_attestation(att, {s.did: kp.public_key_jwk})[0] is False
