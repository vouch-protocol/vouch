"""
Adversarial tests for physical limits, handshakes, leases and the disconnected edge.

Each test is an attack that must be refused: a sub-scope that drops a limit, a NaN
that slips past a comparison, a handshake answered by the wrong peer, a lease used
by another robot, a replayed or stale edge attestation, a revocation that only
looks renewed, or a snapshot that was re-dated by hand.
"""

import math
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.profiles.robotics import (
    MotionCollector,
    PhysicalAction,
    TrustPolicy,
    attenuate_for_wear,
    attenuates,
    autonomy_permits,
    build_accept,
    build_beam_presence,
    build_confirm,
    build_delegation_lease,
    build_freshness_token,
    build_fused_attestation,
    build_hello,
    build_human_handover,
    build_integrity_risk_attestation,
    build_odd_conformance,
    build_presence_attestation,
    build_provenance_attestation,
    build_robot_heartbeat,
    build_time_quality_attestation,
    build_validity_root,
    build_validity_witness,
    check_in_domain,
    check_physical_action,
    fusion_inputs_digest,
    integrity_attestation_hash,
    integrity_authority_level,
    is_live,
    lease_permits,
    provenance_attestation_id,
    select_envelope,
    verify_accept,
    verify_autonomy_schedule,
    verify_beam_presence,
    verify_confirm,
    verify_delegation_lease,
    verify_freshness_token,
    verify_fused_attestation,
    verify_human_handover,
    verify_integrity_chain,
    verify_lease_chain,
    verify_odd_conformance,
    verify_presence_attestation,
    verify_provenance_chain,
    verify_time_quality_attestation,
    verify_validity_witness,
)
from vouch.profiles.robotics.handshake import HandshakeError
from vouch.profiles.robotics.identity import RoboticsError
from vouch.profiles.robotics._signing import attach_proof
from vouch.status.list import (
    StatusList,
    build_status_list_credential,
    build_status_list_entry,
    evaluate_snapshot_freshness,
)

NOW = datetime.now(timezone.utc)


def dk():
    kp = generate_did_key_identity()
    return kp, Signer.from_keypair(kp)


def web(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


def resign(obj, signer):
    obj.pop("proof", None)
    return attach_proof(obj, signer)


SCOPE = {"maxForceN": 80.0, "maxSpeedMps": 1.5, "allowedZones": ["a", "b"]}


# --------------------------------------------------------------------------- #
# H5 / M8: attenuation and finite numbers
# --------------------------------------------------------------------------- #


class TestScopes:
    PARENT = {"maxSpeedMps": 2.0, "shiftWindows": [{"start": "08:00", "end": "18:00"}]}

    @pytest.mark.parametrize(
        "child",
        [
            {"maxSpeedMps": 1.0},  # drops the windows: any hour
            {"maxSpeedMps": 1.0, "shiftWindows": []},
            {"maxSpeedMps": 1.0, "shiftWindows": [{"start": "07:00", "end": "09:00"}]},
            {"maxSpeedMps": 1.0, "shiftWindows": [{"start": "8:00", "end": "9:00"}]},
            {"maxSpeedMps": 1.0, "shiftWindows": [{"start": "09:00", "end": "24:00"}]},
            {"maxSpeedMps": 1.0, "shiftWindows": "08:00-09:00"},
            {"maxSpeedMps": "unlimited", "shiftWindows": [{"start": "09:00", "end": "10:00"}]},
            {"maxSpeedMps": float("nan"), "shiftWindows": [{"start": "09:00", "end": "10:00"}]},
            {"maxSpeedMps": True, "shiftWindows": [{"start": "09:00", "end": "10:00"}]},
        ],
    )
    def test_child_that_widens_or_is_malformed_never_attenuates(self, child):
        assert attenuates(self.PARENT, child) is False

    def test_well_formed_narrower_child_attenuates(self):
        child = {"maxSpeedMps": 1.0, "shiftWindows": [{"start": "09:00", "end": "10:00"}]}
        assert attenuates(self.PARENT, child) is True

    def test_empty_window_list_allows_no_time(self):
        res = check_physical_action({"shiftWindows": []}, PhysicalAction(time_hm="09:00"))
        assert res.ok is False

    @pytest.mark.parametrize(
        "action",
        [
            PhysicalAction(force_n=float("nan")),
            PhysicalAction(speed_mps=float("inf")),
            PhysicalAction(force_n=-1.0),
            PhysicalAction(speed_mps=0.1, near_humans="true"),
            PhysicalAction(time_hm="9am"),
        ],
    )
    def test_malformed_action_is_a_violation(self, action):
        scope = dict(SCOPE, shiftWindows=[{"start": "00:00", "end": "23:59"}])
        assert check_physical_action(scope, action).ok is False

    @pytest.mark.parametrize(
        "bad", [{"maxForceN": "5000"}, {"maxForceN": None}, {"allowedZones": "a"}]
    )
    def test_malformed_scope_is_a_violation(self, bad):
        assert check_physical_action(bad, PhysicalAction(force_n=1.0, zone="a")).ok is False

    def test_near_human_cap_never_above_general_cap(self):
        scope = {"maxSpeedMps": 0.5, "maxSpeedNearHumansMps": 2.0}
        assert (
            check_physical_action(scope, PhysicalAction(speed_mps=1.0, near_humans=True)).ok
            is False
        )

    def test_wear_refuses_nan_and_malformed_scope(self):
        with pytest.raises(RoboticsError):
            attenuate_for_wear(SCOPE, float("nan"))
        with pytest.raises(RoboticsError):
            attenuate_for_wear({"maxForceN": "lots"}, 0.1)

    def test_motion_collector_refuses_nan(self):
        c = MotionCollector(scope=SCOPE)
        with pytest.raises(RoboticsError):
            c.record(force_n=float("nan"))


# --------------------------------------------------------------------------- #
# M15: is_live
# --------------------------------------------------------------------------- #


class TestLiveness:
    def _hb(self, signer, digest, interval_seconds=30):
        return build_robot_heartbeat(
            signer,
            session_id="s",
            interval_index=0,
            motion_digest=digest,
            interval_seconds=interval_seconds,
            issued_at=NOW,
        )

    def test_zero_sample_digest_is_not_live(self):
        _, s = dk()
        hb = self._hb(s, MotionCollector(scope=SCOPE).digest())
        assert is_live(hb, now=NOW + timedelta(seconds=1)) is False

    def test_self_declared_huge_cadence_is_capped(self):
        _, s = dk()
        c = MotionCollector(scope=SCOPE)
        c.record(force_n=1.0, speed_mps=0.1, zone="a")
        hb = self._hb(s, c.digest(), interval_seconds=10**9)
        assert is_live(hb, now=NOW + timedelta(days=30)) is False
        assert is_live(hb, now=NOW + timedelta(seconds=10)) is True

    def test_envelope_flag_must_match_breach_count(self):
        _, s = dk()
        c = MotionCollector(scope=SCOPE)
        c.record(force_n=999.0, zone="a")
        hb = self._hb(s, c.digest())
        # the builder refuses an inconsistent digest, so forge one by hand and re-sign
        hb["credentialSubject"]["motionDigest"]["withinEnvelope"] = True
        resign(hb, s)
        assert is_live(hb, now=NOW + timedelta(seconds=1)) is False


# --------------------------------------------------------------------------- #
# M11 / M12: handover and ODD
# --------------------------------------------------------------------------- #


def test_handover_without_a_verdict_is_still_recomputed():
    kp, robot = dk()
    h = build_human_handover(
        robot, robot_did=robot.did, recipient="did:x:p", object_id="o", force_n=500.0, speed_mps=0.1
    )
    assert "inEnvelope" not in h["credentialSubject"]
    assert verify_human_handover(h, kp.public_key_jwk, scope=SCOPE)[0] is False
    assert verify_human_handover(h, kp.public_key_jwk)[0] is True


def test_odd_missing_observation_is_out_of_domain():
    domain = {
        "maxSpeedMps": 3.0,
        "allowedZones": ["z"],
        "timeWindows": [{"start": "06:00", "end": "20:00"}],
    }
    res = check_in_domain(domain, {"maxSpeedMps": 1.0})
    assert res.ok is False and any(r.startswith("not_observed") for r in res.reasons)
    kp, robot = dk()
    att = build_odd_conformance(
        robot, robot_did=robot.did, domain={}, observed={"maxSpeedMps": 1.0}, interval_index=0
    )
    # Judged against a domain that limits nothing, the robot is never in domain,
    # and the verifier's own domain agrees.
    assert att["credentialSubject"]["inDomain"] is False
    ok, subject = verify_odd_conformance(att, kp.public_key_jwk, domain=domain)
    assert ok is True and subject["inDomain"] is False


# --------------------------------------------------------------------------- #
# M1 / H4: handshake
# --------------------------------------------------------------------------- #


class TestHandshake:
    def setup_method(self):
        self.akp, self.a = dk()
        self.bkp, self.b = dk()
        self.policy = TrustPolicy(accept_unknown=True)

    def _accept(self, hello, **kw):
        return build_accept(
            self.b,
            hello=hello,
            hello_public_key=self.akp.public_key_jwk,
            policy=self.policy,
            offered_scope=["lift", "scan"],
            **kw,
        )

    def test_hello_from_a_claimed_did_signed_by_someone_else_is_refused(self):
        mkp, mallory = dk()
        hello = build_hello(mallory, proposed_scope=["lift"])
        hello["from"] = "did:web:partner.example.com"
        resign(hello, mallory)
        with pytest.raises(HandshakeError):
            build_accept(
                self.b,
                hello=hello,
                hello_public_key=mkp.public_key_jwk,
                policy=TrustPolicy(trusted_domains={"partner.example.com"}),
                offered_scope=["lift"],
            )

    def test_hello_addressed_to_another_node_is_refused(self):
        hello = build_hello(self.a, proposed_scope=["lift"], peer_did="did:x:someone-else")
        with pytest.raises(HandshakeError):
            self._accept(hello)

    def test_stale_hello_is_refused(self):
        hello = build_hello(self.a, proposed_scope=["lift"])
        hello["issuedAt"] = "2020-01-01T00:00:00Z"
        resign(hello, self.a)
        with pytest.raises(HandshakeError):
            self._accept(hello)

    def test_widened_scope_or_wrong_peer_or_expired_accept_is_refused(self):
        hello = build_hello(self.a, proposed_scope=["lift"], peer_did=self.b.did)
        accept = self._accept(hello)
        assert verify_accept(accept, None, hello=hello)[0] is True
        wide = dict(accept, boundedScope=["lift", "weld"])
        assert verify_accept(resign(wide, self.b), None, hello=hello)[0] is False
        _, c = dk()
        imposter = self._accept(hello)
        imposter["from"] = c.did
        assert verify_accept(resign(imposter, c), None, hello=hello)[0] is False
        late = NOW + timedelta(hours=1)
        assert verify_accept(accept, None, hello=hello, now=late)[0] is False

    def test_confirm_must_come_from_the_initiator_within_the_session(self):
        hello = build_hello(self.a, proposed_scope=["lift", "scan"], peer_did=self.b.did)
        accept = self._accept(hello)
        ok, session = verify_accept(accept, None, hello=hello)
        assert ok
        confirm = build_confirm(self.a, session=session)
        assert verify_confirm(confirm, None, accept=accept) is True
        _, c = dk()
        stranger = dict(confirm, **{"from": c.did})
        assert verify_confirm(resign(stranger, c), None, accept=accept) is False
        wider = dict(confirm, acceptedScope=["lift", "scan", "weld"])
        assert verify_confirm(resign(wider, self.a), None, accept=accept) is False
        assert verify_confirm(confirm, None, accept=accept, now=NOW + timedelta(hours=1)) is False
        with pytest.raises(HandshakeError):
            build_confirm(self.a, session=session, now=NOW + timedelta(hours=1))


# --------------------------------------------------------------------------- #
# W6 M8 / D4: leases
# --------------------------------------------------------------------------- #


class TestLeases:
    def setup_method(self):
        self.vkp, self.vendor = dk()
        self.ikp, self.integrator = dk()
        self.robot = "did:x:robot-1"

    def _root(self, **kw):
        return build_delegation_lease(
            self.vendor,
            robot_did=self.integrator.did,
            lease_id="root",
            scope=SCOPE,
            valid_seconds=3600,
            **kw,
        )

    def _child(self, signer=None, parent_id="root", scope=None, seconds=600):
        return build_delegation_lease(
            signer or self.integrator,
            robot_did=self.robot,
            lease_id="child",
            scope=scope or {"maxForceN": 40.0, "maxSpeedMps": 1.0, "allowedZones": ["a"]},
            valid_seconds=seconds,
            parent_lease_id=parent_id,
        )

    def test_lease_for_another_robot_is_refused(self):
        child = self._child()
        keys = {self.integrator.did: self.ikp.public_key_jwk}
        assert verify_delegation_lease(child, keys, expected_robot="did:x:other")[0] is False
        assert verify_delegation_lease(child, keys, expected_robot=self.robot)[0] is True
        # with no key, a did:key issuer is not trusted unless named
        assert verify_delegation_lease(child, None, expected_robot=self.robot)[0] is False
        assert (
            verify_delegation_lease(
                child, None, expected_robot=self.robot, trusted_issuers={self.integrator.did}
            )[0]
            is True
        )

    def test_lease_chain(self):
        roots = {self.vendor.did}
        good = [self._root(), self._child()]
        assert verify_lease_chain(good, None, expected_robot=self.robot, root_issuers=roots)[0]
        _, stranger = dk()
        cases = [
            [self._root(), self._child(signer=stranger)],  # not the holder of the parent
            [self._root(), self._child(parent_id="other")],  # names another parent
            [self._root(), self._child(seconds=7200)],  # outlives the parent
            [
                self._root(),
                self._child(scope={"maxForceN": 500.0, "maxSpeedMps": 1.0, "allowedZones": ["a"]}),
            ],
        ]
        for chain in cases:
            assert not verify_lease_chain(
                chain, None, expected_robot=self.robot, root_issuers=roots
            )[0]
        assert not verify_lease_chain(
            good, None, expected_robot=self.robot, root_issuers={stranger.did}
        )[0]

    def test_lease_permits_needs_the_credential(self):
        child = self._child()
        sub = child["credentialSubject"]
        keys = {self.integrator.did: self.ikp.public_key_jwk}
        act = PhysicalAction(force_n=1.0, speed_mps=0.1, zone="a")
        assert lease_permits(sub, act, child, public_key=keys) is True
        assert lease_permits(sub, act, public_key=keys) is False
        # a copy with a re-dated window is no longer the signed lease (L1)
        redated = dict(child, validUntil="2099-01-01T00:00:00Z")
        assert lease_permits(sub, act, redated, public_key=keys) is False


# --------------------------------------------------------------------------- #
# M7: presence and beam caps
# --------------------------------------------------------------------------- #


def test_presence_tolerance_is_capped_by_the_verifier():
    kp, node = dk()
    att = build_presence_attestation(
        node,
        peer_did="did:x:p",
        nonce="n",
        claimed_position=[100, 0, 0],
        measured_range_m=400.0,
        tolerance_m=1e6,
    )
    assert (
        verify_presence_attestation(
            att, None, verifier_position=[0, 0, 0], expected_nonce="n", issuer_did=node.did
        )[0]
        is False
    )
    with pytest.raises(RoboticsError):
        verify_presence_attestation(att, None, verifier_position=[0, 0, 0])
    assert (
        verify_presence_attestation(att, None, verifier_position=["x", 0, 0], expected_nonce="n")[0]
        is False
    )


def test_beamwidth_is_capped_by_the_verifier():
    _, term = dk()
    att = build_beam_presence(
        term, peer_did="did:x:p", nonce="n", pointing=[1, 0, 0], beamwidth_rad=math.pi * 2
    )
    assert verify_beam_presence(att, None, peer_direction=[0, 1, 0], expected_nonce="n")[0] is False


# --------------------------------------------------------------------------- #
# W6 M6 / M7: freshness and edge attestations
# --------------------------------------------------------------------------- #


class TestEdge:
    def test_freshness_token_is_not_a_bearer_pass(self):
        rkp, relay = dk()
        tok = build_freshness_token(relay, subject_did="did:x:a", epoch=5)
        with pytest.raises(RoboticsError):
            verify_freshness_token(tok, None, verifier_epoch=5, expected_subject=None)
        with pytest.raises(RoboticsError):
            verify_freshness_token(tok, None, verifier_epoch=5, expected_subject="did:x:a")
        seen = set()
        relay_keys = {relay.did: rkp.public_key_jwk}
        # no key: a token from any did:key relay would count, so it is refused
        assert not verify_freshness_token(
            tok, None, verifier_epoch=5, expected_subject="did:x:a", seen_nonces=set()
        )[0]
        assert verify_freshness_token(
            tok, relay_keys, verifier_epoch=5, expected_subject="did:x:a", seen_nonces=seen
        )[0]
        assert not verify_freshness_token(
            tok, relay_keys, verifier_epoch=5, expected_subject="did:x:a", seen_nonces=seen
        )[0]

    def test_time_quality_refuses_nan_old_and_replayed(self):
        _, node = dk()
        with pytest.raises(RoboticsError):
            build_time_quality_attestation(
                node, source_class="x", since_discipline_s=1, uncertainty_s=float("nan"), epoch=1
            )
        att = build_time_quality_attestation(
            node, source_class="gnss", since_discipline_s=1, uncertainty_s=0.1, epoch=3
        )
        pin = {"expected_subject": node.did}
        assert not verify_time_quality_attestation(
            att, None, verifier_epoch=10, seen_nonces=set(), **pin
        )[0]
        assert not verify_time_quality_attestation(
            att, None, verifier_epoch=3, seen_nonces=set(), seen_epoch=4, **pin
        )[0]
        assert verify_time_quality_attestation(
            att, None, verifier_epoch=3, seen_nonces=set(), **pin
        )[0]
        # without a key or a pinned subject, nothing says who the node is
        assert not verify_time_quality_attestation(att, None, verifier_epoch=3, seen_nonces=set())[
            0
        ]

    def test_integrity_chain_risk_only_grows_and_links(self):
        _, node = dk()
        a1 = build_integrity_risk_attestation(node, cumulative_risk=0.5, epoch=1)
        a2 = build_integrity_risk_attestation(
            node, cumulative_risk=0.1, epoch=2, prev_hash=integrity_attestation_hash(a1)
        )
        assert not verify_integrity_chain(
            [a1, a2], None, verifier_epoch=2, expected_subject=node.did
        )[0]
        a3 = build_integrity_risk_attestation(
            node, cumulative_risk=0.6, epoch=2, prev_hash="uWRONG"
        )
        assert not verify_integrity_chain(
            [a1, a3], None, verifier_epoch=2, expected_subject=node.did
        )[0]
        a4 = build_integrity_risk_attestation(
            node, cumulative_risk=0.6, epoch=2, prev_hash=integrity_attestation_hash(a1)
        )
        assert verify_integrity_chain([a1, a4], None, verifier_epoch=2, expected_subject=node.did)[
            0
        ]
        assert integrity_authority_level(float("nan")) == "suspect"

    def test_a_signed_but_widening_schedule_is_refused_at_use(self):
        _, auth = dk()
        sched = {
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "AutonomyDecaySchedule"],
            "issuer": auth.did,
            "credentialSubject": {
                "id": "did:x:node",
                "steps": [
                    {"maxStalenessEpochs": 10, "physicalScope": {"maxSpeedMps": 0.5}},
                    {"maxStalenessEpochs": 100, "physicalScope": {"maxSpeedMps": 5.0}},
                ],
            },
        }
        attach_proof(sched, auth)  # built by hand, bypassing the builder's check
        assert verify_autonomy_schedule(sched, None, expected_subject="did:x:node")[0] is False
        sub = sched["credentialSubject"]
        assert select_envelope(sub, 50) is None
        assert not autonomy_permits(sub, 50, PhysicalAction(speed_mps=4.0))
        assert (
            select_envelope({"steps": [{"maxStalenessEpochs": 10, "physicalScope": {}}]}, True)
            is None
        )


# --------------------------------------------------------------------------- #
# W6 H3: carried validity witness
# --------------------------------------------------------------------------- #


def test_validity_witness_with_too_many_steps_is_refused():
    _, auth = dk()
    ids = ["a", "b"]
    root = build_validity_root(auth, valid_ids=ids, epoch=1)
    w = build_validity_witness(valid_ids=ids, credential_id="a")
    w["steps"] = w["steps"] * 65
    ok, epoch = verify_validity_witness(
        witness=w,
        signed_root_credential=root,
        authority_public_key=None,
        credential_id="a",
        verifier_epoch=1,
    )
    assert ok is False and epoch is None


# --------------------------------------------------------------------------- #
# W6 M3: verified snapshot gate
# --------------------------------------------------------------------------- #


def test_snapshot_gate_checks_signature_issuer_and_bit_before_age():
    now = datetime.now(timezone.utc)
    akp, auth = dk()
    sl = StatusList(status_list_id="https://s.example/1")
    idx = sl.allocate_index()
    entry = build_status_list_entry(
        status_list_credential="https://s.example/1", status_list_index=idx
    )
    old = attach_proof(
        build_status_list_credential(
            issuer_did=auth.did,
            status_list=sl,
            credential_id="https://s.example/1",
            valid_from=now - timedelta(days=5),
        ),
        auth,
    )
    common = dict(tier="critical", credential_status=entry, credential_issuer=auth.did, now=now)
    assert evaluate_snapshot_freshness(snapshot=old, **common).allow is False
    redated = dict(old, validFrom=(now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    verdict = evaluate_snapshot_freshness(snapshot=redated, **common)
    assert verdict.allow is False and "does not verify" in verdict.reason
    fresh = attach_proof(
        build_status_list_credential(
            issuer_did=auth.did,
            status_list=sl,
            credential_id="https://s.example/1",
            valid_from=now - timedelta(minutes=1),
        ),
        auth,
    )
    assert evaluate_snapshot_freshness(snapshot=fresh, **common).allow is True
    sl.revoke(idx)
    revoked = attach_proof(
        build_status_list_credential(
            issuer_did=auth.did,
            status_list=sl,
            credential_id="https://s.example/1",
            valid_from=now - timedelta(minutes=1),
        ),
        auth,
    )
    assert evaluate_snapshot_freshness(snapshot=revoked, **common).allow is False
    _, other = dk()
    assert (
        evaluate_snapshot_freshness(
            snapshot=fresh, **dict(common, credential_issuer=other.did)
        ).allow
        is False
    )


# --------------------------------------------------------------------------- #
# L6 / D5: fusion digest and provenance chain
# --------------------------------------------------------------------------- #


def test_fusion_digest_v2_has_no_newline_collision():
    assert fusion_inputs_digest(["a\nb"]) != fusion_inputs_digest(["a", "b"])
    with pytest.raises(RoboticsError):
        fusion_inputs_digest(["a\nb"], version="1")
    kp, robot = dk()
    att = build_fused_attestation(
        robot,
        robot_did=robot.did,
        fusion_method="k",
        input_frame_hashes=["uA", "uB"],
        fused_output_hash="uC",
    )
    assert att["credentialSubject"]["inputsDigestVersion"] == "2"
    assert verify_fused_attestation(att, None, robot_did=robot.did)[0] is True
    assert verify_fused_attestation(att, None)[0] is False


def test_provenance_chain_checks_supersedes():
    _, robot = dk()
    p1 = build_provenance_attestation(
        robot, robot_did=robot.did, model_name="m", weights_hash="u1", safety_policy="p"
    )
    p2 = build_provenance_attestation(
        robot,
        robot_did=robot.did,
        model_name="m",
        weights_hash="u2",
        safety_policy="p",
        supersedes=provenance_attestation_id(p1),
    )
    assert verify_provenance_chain([p1, p2], None, robot_did=robot.did, issuer_did=robot.did)[0]
    assert verify_provenance_chain([p1, p2], None, robot_did=robot.did)[0] is False
    p3 = build_provenance_attestation(
        robot,
        robot_did=robot.did,
        model_name="m",
        weights_hash="u3",
        safety_policy="p",
        supersedes="urn:whatever",
    )
    assert verify_provenance_chain([p1, p3], None, robot_did=robot.did)[0] is False


# --------------------------------------------------------------------------- #
# W5 ports M6: access and consent windows parse strictly; access requests replay
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("until", ["not-a-date", "2020-01-01T00:00:00.000Z", "T24:00:00Z", 5])
def test_access_grant_and_consent_token_unparseable_or_past_window_is_invalid(until):
    from vouch.profiles.robotics import (
        build_access_grant,
        build_consent_token,
        verify_access_grant,
        verify_consent_token,
    )

    opkp, op = dk()
    grant = build_access_grant(
        op, robot_did="did:x:r", resource="door", operations=["open"], valid_seconds=600
    )
    grant["validUntil"] = until
    assert verify_access_grant(resign(grant, op), opkp.public_key_jwk)[0] is False
    bykp, by = dk()
    tok = build_consent_token(by, bystander_did=by.did, capture_hash="uC", robot_did="did:x:r")
    tok["validUntil"] = until
    assert (
        verify_consent_token(
            resign(tok, by), bykp.public_key_jwk, capture_hash="uC", robot_did="did:x:r"
        )[0]
        is False
    )


def test_access_request_replay_and_age_are_refused():
    from vouch.profiles.robotics import authorize_access, build_access_grant, build_access_request

    _, op = dk()
    _, robot = dk()
    grant = build_access_grant(
        op, robot_did=robot.did, resource="door", operations=["open"], valid_seconds=600
    )
    req = build_access_request(robot, robot_did=robot.did, resource="door", operation="open")
    seen = set()
    ops = {"trusted_operators": {op.did}}
    # no operator key and no trusted operator: any did:key could grant access
    assert authorize_access(grant, req, None, None, seen_nonces=set()).ok is False
    assert authorize_access(grant, req, None, None, seen_nonces=seen, **ops).ok is True
    assert authorize_access(grant, req, None, None, seen_nonces=seen, **ops).ok is False
    old = build_access_request(
        robot,
        robot_did=robot.did,
        resource="door",
        operation="open",
        requested_at=NOW - timedelta(minutes=10),
    )
    assert authorize_access(grant, old, None, None, seen_nonces=set(), **ops).ok is False
