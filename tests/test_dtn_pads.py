"""
Tests for the DTN / disconnected-edge PAD implementations (PAD-107, 110-124).
"""

import math

import pytest

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    # freshness (107, 119)
    build_freshness_token,
    verify_freshness_token,
    decay_weight,
    decay_permits,
    # dtn_revocation (112, 120)
    build_conditional_revocation,
    verify_conditional_revocation,
    conditional_revocation_active,
    build_validity_root,
    build_validity_witness,
    verify_validity_witness,
    build_revocation_renewal,
    build_range_observation,
    verify_range_observation,
    count_consistent,
    location_confirmed,
    kinematically_reachable,
    within_beam,
    build_beam_presence,
    verify_beam_presence,
    # quorum_trust (110, 111, 116)
    build_distress_attestation,
    verify_distress_attestation,
    is_quarantined,
    build_trust_state_update,
    accept_trust_state_update,
    build_key_continuity_predelegation,
    build_continuity_approval,
    verify_key_continuity,
    # edge_trust (115, 117, 118)
    build_time_quality_attestation,
    time_quality_permits,
    build_autonomy_schedule,
    verify_autonomy_schedule,
    select_envelope,
    autonomy_permits,
    integrity_authority_level,
    # perception_consensus (122, 123)
    cross_check_perception,
    node_standing,
    # bundle (124)
    bind_credential_to_bundle,
    verify_bundle_trust,
    bundle_custody_chain_ok,
)
from vouch.profiles.robotics import PhysicalAction
from vouch.profiles.robotics.identity import RoboticsError


_KEYRING: dict = {}


def _signed(items, cred_type):
    """Sign hand-built (issuer, subject) pairs as real credentials of
    `cred_type`, one Ed25519 key per issuer DID (kept across calls)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from vouch.crypto import data_integrity

    out = []
    for issuer, subject in items:
        sk = _KEYRING.setdefault(issuer, Ed25519PrivateKey.generate())
        cred = {
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", cred_type],
            "issuer": issuer,
            "credentialSubject": dict(subject),
        }
        cred["proof"] = data_integrity.build_proof(cred, sk, f"{issuer}#key-1")
        out.append(cred)
    return out


def _keys(creds):
    """The {did: key} map for credentials made by :func:`_signed`."""
    return {c["issuer"]: _KEYRING[c["issuer"]].public_key() for c in creds}


def signer(domain):
    kp = generate_identity(domain=domain)
    return Signer(private_key=kp.private_key_jwk, did=kp.did), kp


# ---- PAD-107 freshness token ---------------------------------------------- #


def test_freshness_token_within_and_over_gap():
    relay, kp = signer("relay.example")
    tok = build_freshness_token(relay, subject_did="did:web:node", epoch=100, nonce="n1")
    keys = {kp.did: kp.public_key_jwk}
    common = dict(expected_subject="did:web:node", expected_nonce="n1")
    ok, sub = verify_freshness_token(tok, keys, verifier_epoch=100, tier="critical", **common)
    assert ok and sub["epoch"] == 100
    # critical gap budget is 1; epoch 4 behind fails critical, passes routine (budget 100)
    ok_c, _ = verify_freshness_token(tok, keys, verifier_epoch=104, tier="critical", **common)
    ok_r, _ = verify_freshness_token(tok, keys, verifier_epoch=104, tier="routine", **common)
    assert not ok_c and ok_r
    # a token for another node, or replayed, is refused
    ok_o, _ = verify_freshness_token(
        tok, keys, verifier_epoch=100, expected_subject="did:web:other", expected_nonce="n1"
    )
    seen = set()
    ok_1, _ = verify_freshness_token(
        tok, keys, verifier_epoch=100, expected_subject="did:web:node", seen_nonces=seen
    )
    ok_2, _ = verify_freshness_token(
        tok, keys, verifier_epoch=100, expected_subject="did:web:node", seen_nonces=seen
    )
    assert not ok_o and ok_1 and not ok_2


def test_freshness_token_rollback_rejected():
    relay, kp = signer("relay.example")
    tok = build_freshness_token(relay, subject_did="did:web:node", epoch=50)
    ok, _ = verify_freshness_token(
        tok,
        {kp.did: kp.public_key_jwk},
        verifier_epoch=50,
        seen_epoch=60,
        expected_subject="did:web:node",
        seen_nonces=set(),
    )
    assert not ok


# ---- PAD-119 graded decay ------------------------------------------------- #


def test_decay_weight_and_permit():
    assert decay_weight(elapsed_epochs=0, half_life_epochs=10) == pytest.approx(1.0)
    assert decay_weight(elapsed_epochs=10, half_life_epochs=10) == pytest.approx(0.5)
    # critical needs 0.9; after one half-life weight 0.5 -> denied; routine (0.1) allowed
    assert not decay_permits(elapsed_epochs=10, half_life_epochs=10, tier="critical")
    assert decay_permits(elapsed_epochs=10, half_life_epochs=10, tier="routine")


# ---- PAD-112 dead-man revocation ------------------------------------------ #


def test_conditional_revocation_fires_without_renewal():
    auth, kp = signer("authority.example")
    cr = build_conditional_revocation(
        auth, target_credential_id="cred-1", subject_did="did:web:node", deadline_epoch=100
    )
    ok, sub = verify_conditional_revocation(cr, {kp.did: kp.public_key_jwk})
    assert ok
    assert not conditional_revocation_active(sub, current_epoch=100)  # deadline not passed
    assert conditional_revocation_active(sub, current_epoch=101)  # passed, no renewal
    renewal = build_revocation_renewal(
        auth, target_credential_id="cred-1", subject_did="did:web:node", renewal_epoch=100
    )
    assert not conditional_revocation_active(
        sub,
        current_epoch=101,
        authority_did=kp.did,
        renewals=[renewal],
        public_keys={kp.did: kp.public_key_jwk},
    )  # renewed at deadline
    # a renewal from anyone else, or for another credential, does not cancel it
    other, okp = signer("other.example")
    forged = build_revocation_renewal(
        other, target_credential_id="cred-1", subject_did="did:web:node", renewal_epoch=100
    )
    assert conditional_revocation_active(
        sub,
        current_epoch=101,
        authority_did=kp.did,
        renewals=[forged],
        public_keys={okp.did: okp.public_key_jwk},
    )


# ---- PAD-120 carried validity witness ------------------------------------- #


def test_validity_witness_roundtrip_and_negative():
    auth, kp = signer("authority.example")
    valid = ["cred-a", "cred-b", "cred-c", "cred-d"]
    root = build_validity_root(auth, valid_ids=valid, epoch=7)
    w = build_validity_witness(valid_ids=valid, credential_id="cred-c")
    keys = {kp.did: kp.public_key_jwk}
    common = dict(authority_public_key=keys, credential_id="cred-c", verifier_epoch=7)
    assert verify_validity_witness(witness=w, signed_root_credential=root, **common) == (True, 7)
    # a witness against a different (revoked) set/root must fail
    root2 = build_validity_root(auth, valid_ids=["cred-a", "cred-b"], epoch=8)
    assert not verify_validity_witness(
        witness=w, signed_root_credential=root2, **dict(common, verifier_epoch=8)
    )[0]
    # the sibling's witness for the credential actually presented, a stale root,
    # and a rolled-back root are all refused
    assert not verify_validity_witness(
        witness=w, signed_root_credential=root, **dict(common, credential_id="cred-a")
    )[0]
    assert not verify_validity_witness(
        witness=w, signed_root_credential=root, **dict(common, verifier_epoch=50)
    )[0]
    assert not verify_validity_witness(
        witness=w, signed_root_credential=root, seen_epoch=8, **common
    )[0]


def test_validity_witness_rejects_non_member():
    with pytest.raises(RoboticsError):
        build_validity_witness(valid_ids=["a", "b"], credential_id="z")


# ---- PAD-113 proof-of-location -------------------------------------------- #


def _obs(did, pos, rng):
    return (
        did,
        {"id": "did:web:t", "observer": did, "observerPosition": pos, "measuredRangeM": rng},
    )


def test_location_confirmed_by_threshold():
    obs = [
        _obs("did:web:o1", [0, 0, 0], 100.0),
        _obs("did:web:o2", [200, 0, 0], 100.0),
        _obs("did:web:o3", [0, 200, 0], 100.0),
    ]
    # target at (100,0,0): dist to obs = 100, 100, ~141. Two consistent within tol 2.
    obs = _signed(obs, "RangeObservationCredential")
    keys = _keys(obs)
    # with no keys and no member set, nobody is known, so nothing counts
    assert count_consistent(obs, [100, 0, 0], tolerance_m=2.0) == 0
    assert count_consistent(obs, [100, 0, 0], tolerance_m=2.0, public_keys=keys) == 2
    assert location_confirmed(obs, [100, 0, 0], tolerance_m=2.0, threshold=2, public_keys=keys)
    assert not location_confirmed(obs, [100, 0, 0], tolerance_m=2.0, threshold=3, public_keys=keys)
    # a credential whose signature does not verify never counts
    tampered = [dict(c) for c in obs]
    tampered[0]["credentialSubject"] = dict(tampered[0]["credentialSubject"], measuredRangeM=1.0)
    assert count_consistent(tampered, [100, 0, 0], tolerance_m=2.0, public_keys=keys) == 1


def test_range_observation_signs_and_verifies():
    obs, kp = signer("observer.example")
    o = build_range_observation(
        obs,
        target_did="did:web:t",
        observer_position=[1, 2, 3],
        measured_range_m=10.0,
        nonce="n",
        epoch=1,
    )
    ok, sub = verify_range_observation(o, {kp.did: kp.public_key_jwk})
    assert ok and sub["measuredRangeM"] == 10.0


# ---- PAD-114 kinematic plausibility --------------------------------------- #


def test_kinematic_reachable_surface_and_orbital():
    # surface: 5 m/s over 10 s reaches 50 m
    assert kinematically_reachable(
        prior_position=[0, 0, 0],
        claimed_position=[40, 0, 0],
        elapsed_seconds=10,
        envelope={"maxSpeedMps": 5},
    )
    assert not kinematically_reachable(
        prior_position=[0, 0, 0],
        claimed_position=[80, 0, 0],
        elapsed_seconds=10,
        envelope={"maxSpeedMps": 5},
    )
    # orbital: |v0|=100 + dv 10 over 1 s => reach 110
    assert kinematically_reachable(
        prior_position=[0, 0, 0],
        claimed_position=[105, 0, 0],
        elapsed_seconds=1,
        envelope={"maxDeltaVMps": 10},
        prior_velocity=[100, 0, 0],
    )
    assert not kinematically_reachable(
        prior_position=[0, 0, 0],
        claimed_position=[200, 0, 0],
        elapsed_seconds=1,
        envelope={"maxDeltaVMps": 10},
        prior_velocity=[100, 0, 0],
    )


# ---- PAD-121 optical beam presence ---------------------------------------- #


def test_within_beam_and_attestation():
    assert within_beam([1, 0, 0], [1, 0.01, 0], beamwidth_rad=math.radians(10))
    assert not within_beam([1, 0, 0], [0, 1, 0], beamwidth_rad=math.radians(10))
    s, kp = signer("term.example")
    att = build_beam_presence(
        s, peer_did="did:web:peer", nonce="n", pointing=[1, 0, 0], beamwidth_rad=math.radians(10)
    )
    ok, _ = verify_beam_presence(
        att, {kp.did: kp.public_key_jwk}, peer_direction=[1, 0.02, 0], expected_nonce="n"
    )
    bad, _ = verify_beam_presence(
        att, {kp.did: kp.public_key_jwk}, peer_direction=[0, 1, 0], expected_nonce="n"
    )
    assert ok and not bad


# ---- PAD-110 swarm quarantine --------------------------------------------- #


def _distress(observer, epoch=5):
    return (observer, {"id": "did:web:bad", "observer": observer, "epoch": epoch})


def test_quarantine_needs_threshold_distinct_members():
    members = {f"did:web:m{i}" for i in range(4)}
    subs = _signed(
        [
            _distress("did:web:m0"),
            _distress("did:web:m1"),
            _distress("did:web:m1", 6),  # duplicate signer
            _distress("did:web:outsider"),  # not a member
        ],
        "DistressAttestation",
    )
    assert not is_quarantined(
        subs,
        target_did="did:web:bad",
        threshold=3,
        member_dids=members,
        window=(0, 10),
        public_keys=_keys(subs),
    )
    subs += _signed([_distress("did:web:m2")], "DistressAttestation")
    assert is_quarantined(
        subs,
        target_did="did:web:bad",
        threshold=3,
        member_dids=members,
        window=(0, 10),
        public_keys=_keys(subs),
    )


def test_distress_signs_and_verifies():
    m, kp = signer("m.example")
    d = build_distress_attestation(
        m, target_did="did:web:bad", reason="out_of_envelope", evidence_ref="frame:abc", epoch=5
    )
    ok, sub = verify_distress_attestation(d, {kp.did: kp.public_key_jwk})
    assert ok and sub["reason"] == "out_of_envelope"


# ---- PAD-111 quorum-of-orbits --------------------------------------------- #


def test_accept_update_needs_distinct_domains_and_no_rollback():
    change = {"op": "revoke", "did": "did:web:x"}
    (a1, k1), (a2, k2), (b1, k3) = signer("a1.example"), signer("a2.example"), signer("b1.example")
    anchors = {
        k1.did: (k1.public_key_jwk, "orbit-A"),
        k2.did: (k2.public_key_jwk, "orbit-A"),
        k3.did: (k3.public_key_jwk, "orbit-B"),
    }

    def upd(s):
        return build_trust_state_update(
            s, scope="revocations", change=change, epoch=10, failure_domain="ignored"
        )

    ups = [upd(a1), upd(a2)]  # two anchors, one failure domain
    assert not accept_trust_state_update(ups, anchors=anchors, current_epoch=9, threshold=2)
    ups.append(upd(b1))
    assert accept_trust_state_update(ups, anchors=anchors, current_epoch=9, threshold=2)
    # rollback and same-epoch replay are rejected
    assert not accept_trust_state_update(ups, anchors=anchors, current_epoch=11, threshold=2)
    assert not accept_trust_state_update(ups, anchors=anchors, current_epoch=10, threshold=2)
    # a recorded (scope, epoch) is accepted once
    seen = set()
    assert accept_trust_state_update(
        ups, anchors=anchors, current_epoch=9, threshold=2, accepted=seen
    )
    assert ("revocations", 10) in seen
    assert not accept_trust_state_update(
        ups, anchors=anchors, current_epoch=9, threshold=2, accepted=seen
    )


# ---- PAD-116 key continuity ----------------------------------------------- #


def test_key_continuity_threshold_approvals():
    auth, akp = signer("authority.example")
    members = [f"did:web:m{i}" for i in range(3)]
    parties = [signer(f"m{i}.example") for i in range(3)]
    members = [kp.did for _, kp in parties]
    member_keys = {kp.did: kp.public_key_jwk for _, kp in parties}
    pre = build_key_continuity_predelegation(
        auth,
        mission_credential_id="mission-1",
        member_dids=members,
        threshold=2,
        epoch_window=(10, 30),
    )
    # two authorized members approve the reissuance
    approvals = [
        build_continuity_approval(
            parties[i][0], reissuance_id="reissue-1", supersedes="mission-1", epoch=20
        )
        for i in range(2)
    ]
    common = dict(
        predelegation=pre,
        authority_public_key={akp.did: akp.public_key_jwk},
        reissuance_id="reissue-1",
        supersedes="mission-1",
        member_keys=member_keys,
    )
    superseded = {
        "id": "mission-1",
        "issuer": akp.did,
        "type": ["VerifiableCredential", "MissionCredential"],
        "credentialSubject": {"id": "did:web:node", "physicalScope": {"maxSpeedMps": 2.0}},
    }
    narrower = dict(superseded, id="reissue-1")
    narrower["credentialSubject"] = {"id": "did:web:node", "physicalScope": {"maxSpeedMps": 1.0}}
    wider = dict(superseded, id="reissue-1")
    wider["credentialSubject"] = {"id": "did:web:node", "physicalScope": {"maxSpeedMps": 9.0}}
    ok_args = dict(common, superseded_credential=superseded, reissued_credential=narrower)
    assert verify_key_continuity(approvals=approvals, **ok_args)
    assert not verify_key_continuity(approvals=approvals[:1], **ok_args)
    # preserve_or_narrow: the re-issued credential may not widen the original
    assert not verify_key_continuity(
        approvals=approvals,
        **dict(common, superseded_credential=superseded, reissued_credential=wider),
    )


# ---- PAD-115 time quality ------------------------------------------------- #


def test_time_quality_gate():
    s, kp = signer("node.example")
    good = build_time_quality_attestation(
        s, source_class="gnss", since_discipline_s=5, uncertainty_s=0.5, epoch=9, nonce="t1"
    )
    from vouch.profiles.robotics import verify_time_quality_attestation

    keys = {kp.did: kp.public_key_jwk}
    ok, sub = verify_time_quality_attestation(good, keys, verifier_epoch=10, expected_nonce="t1")
    assert ok
    assert time_quality_permits(sub, tier="critical")  # 0.5 <= 1.0
    # an old attestation (epoch gap) or a replayed nonce is refused
    assert not verify_time_quality_attestation(good, keys, verifier_epoch=50, expected_nonce="t1")[
        0
    ]
    seen = {"t1"}
    assert not verify_time_quality_attestation(good, keys, verifier_epoch=10, seen_nonces=seen)[0]
    poor = build_time_quality_attestation(
        s, source_class="rc-oscillator", since_discipline_s=1e6, uncertainty_s=120.0, epoch=10
    )
    _, psub = verify_time_quality_attestation(poor, keys, verifier_epoch=10, seen_nonces=set())
    assert not time_quality_permits(psub, tier="critical")  # 120 > 1
    assert time_quality_permits(psub, tier="routine")  # 120 <= 3600


# ---- PAD-117 autonomy envelope -------------------------------------------- #


def test_autonomy_envelope_narrows_with_staleness():
    auth, kp = signer("authority.example")
    steps = [
        {
            "maxStalenessEpochs": 10,
            "physicalScope": {"maxSpeedMps": 2.0, "allowedZones": ["a", "b"]},
        },
        {"maxStalenessEpochs": 100, "physicalScope": {"maxSpeedMps": 0.5, "allowedZones": ["a"]}},
    ]
    sched = build_autonomy_schedule(auth, subject_did="did:web:node", steps=steps)
    ok, sub = verify_autonomy_schedule(
        sched, {kp.did: kp.public_key_jwk}, expected_subject="did:web:node"
    )
    assert ok
    assert not verify_autonomy_schedule(
        sched, {kp.did: kp.public_key_jwk}, expected_subject="did:web:other"
    )[0]
    assert select_envelope(sub, 5)["maxSpeedMps"] == 2.0
    assert select_envelope(sub, 50)["maxSpeedMps"] == 0.5
    # past the last step there is no authority unless the caller holds the last
    assert select_envelope(sub, 101) is None
    assert select_envelope(sub, 101, hold_last=True)["maxSpeedMps"] == 0.5
    assert select_envelope(sub, -1) is None
    assert autonomy_permits(sub, 5, PhysicalAction(speed_mps=1.5, zone="b"))
    assert not autonomy_permits(sub, 50, PhysicalAction(speed_mps=1.5, zone="b"))  # narrowed


def test_autonomy_schedule_rejects_widening():
    auth, _ = signer("authority.example")
    bad = [
        {"maxStalenessEpochs": 10, "physicalScope": {"maxSpeedMps": 0.5}},
        {"maxStalenessEpochs": 100, "physicalScope": {"maxSpeedMps": 2.0}},  # widens
    ]
    with pytest.raises(RoboticsError):
        build_autonomy_schedule(auth, subject_did="did:web:node", steps=bad)


# ---- PAD-118 integrity risk ----------------------------------------------- #


def test_integrity_authority_level():
    assert integrity_authority_level(0.1) == "full"
    assert integrity_authority_level(0.4) == "narrowed"
    assert integrity_authority_level(0.8) == "suspect"


# ---- PAD-122 byzantine sensor agreement ----------------------------------- #


def _claim(did, value):
    return (did, {"id": did, "sceneNonce": "s1", "feature": "range", "value": value})


def test_cross_check_flags_outlier():
    subs = _signed(
        [
            _claim("did:web:a", 10.0),
            _claim("did:web:b", 10.2),
            _claim("did:web:c", 9.9),
            _claim("did:web:liar", 50.0),
        ],
        "SharedPerceptionClaim",
    )
    res = cross_check_perception(subs, tolerance=1.0, threshold=2, public_keys=_keys(subs))
    assert "did:web:liar" in res["flagged"]
    assert set(res["corroborated"]) == {"did:web:a", "did:web:b", "did:web:c"}


# ---- PAD-123 mutual-attestation mesh -------------------------------------- #


def test_node_standing_recent_and_distinct():
    def att(p, e):
        return (p, {"id": "did:web:n", "attestor": p, "outcome": "ok", "epoch": e})

    subs = _signed(
        [att("did:web:p1", 100), att("did:web:p2", 90), att("did:web:p1", 80)],  # older dup
        "InteractionAttestation",
    )
    st = node_standing(
        subs,
        public_keys=_keys(subs),
        node_did="did:web:n",
        current_epoch=100,
        half_life_epochs=10,
        member_dids={"did:web:p1", "did:web:p2"},
    )
    # p1 freshest at 100 -> weight 1.0; p2 at 90 -> weight 0.5; total 1.5
    assert st == pytest.approx(1.5)


# ---- PAD-124 bundle custody ----------------------------------------------- #


def test_bundle_trust_and_custody_chain():
    orig, okp = signer("origin.example")
    bc = bind_credential_to_bundle(
        orig,
        bundle_id="b-1",
        payload_hash="sha256:abc",
        intent={"action": "deliver"},
        epoch=3,
        nonce="b1",
    )
    keys = {okp.did: okp.public_key_jwk}
    common = dict(verifier_epoch=5, expected_nonce="b1")
    ok, _ = verify_bundle_trust(bc, keys, payload_hash="sha256:abc", **common)
    assert ok
    bad, _ = verify_bundle_trust(bc, keys, payload_hash="sha256:TAMPERED", **common)
    assert not bad
    seen = set()
    assert verify_bundle_trust(
        bc, keys, payload_hash="sha256:abc", verifier_epoch=5, seen_nonces=seen
    )[0]
    assert not verify_bundle_trust(
        bc, keys, payload_hash="sha256:abc", verifier_epoch=5, seen_nonces=seen
    )[0]  # replay
    assert not verify_bundle_trust(
        bc, keys, payload_hash="sha256:abc", verifier_epoch=500, expected_nonce="b1"
    )[0]  # too old for the routine tier
    origin_did = orig.get_did()

    def link(custodian, prev, epoch):
        return (
            custodian,
            {"id": "b-1", "custodian": custodian, "previousCustodian": prev, "epoch": epoch},
        )

    transfers = _signed(
        [link("did:web:relay1", origin_did, 1), link("did:web:relay2", "did:web:relay1", 2)],
        "BundleCustodyTransfer",
    )
    assert bundle_custody_chain_ok(
        transfers, bundle_id="b-1", originator=origin_did, public_keys=_keys(transfers)
    )
    broken = [transfers[0]] + _signed(
        [link("did:web:relay2", "did:web:GHOST", 2)], "BundleCustodyTransfer"
    )
    assert not bundle_custody_chain_ok(
        broken, bundle_id="b-1", originator=origin_did, public_keys=_keys(broken)
    )
