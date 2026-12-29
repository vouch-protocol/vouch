"""
Vehicle-to-vehicle trust: meeting another fleet, platooning, shared hazards.

Two autonomous trucks from different fleets meet on a motorway and agree a
bounded session, limited to what both sides offer. A platoon coordinator signs
who is in the platoon and who took part in a group braking manoeuvre. Cars that
see the same stalled vehicle cross-check their signed reports, and a vehicle
that several peers report as misbehaving is quarantined locally.

Run it:  python examples/autonomous_vehicles/06_v2v_and_platooning.py
"""

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    TrustPolicy,
    build_accept,
    build_collective_action,
    build_confirm,
    build_distress_attestation,
    build_hello,
    build_perception_claim,
    build_swarm_membership,
    check_presence,
    cross_check_perception,
    is_quarantined,
    verify_accept,
    verify_collective_action,
    verify_confirm,
)


def did_web(domain: str) -> Signer:
    return Signer.from_keypair(generate_identity(domain))


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())


def key_of(*signers: Signer) -> dict:
    return {s.did: s.get_public_key_multikey() for s in signers}


def mldsa_of(*signers: Signer) -> dict:
    # Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
    return {s.did: s.public_key_mldsa_multikey() for s in signers}


def main() -> None:
    # 1. Two trucks from different fleets agree a bounded session.
    truck_a = did_web("truck-a.fleet-one.example")
    truck_b = did_web("truck-b.fleet-two.example")
    hello = build_hello(
        truck_a,
        proposed_scope=["platoon-follow", "share-hazards", "share-route"],
        peer_did=truck_b.did,
    )
    policy = TrustPolicy(trusted_domains={"truck-a.fleet-one.example"})
    accept = build_accept(
        truck_b,
        hello=hello,
        hello_public_key=key_of(truck_a),
        policy=policy,
        offered_scope=["platoon-follow", "share-hazards"],
        mldsa_keys=mldsa_of(truck_a),
    )
    ok, session = verify_accept(
        accept,
        key_of(truck_b),
        hello=hello,
        expected_nonce=hello["nonce"],
        mldsa_keys=mldsa_of(truck_b),
    )
    confirm = build_confirm(truck_a, session=session)
    print("1. session agreed:", ok, "| scope:", session.scope)
    print(
        "   confirm verifies:",
        verify_confirm(confirm, key_of(truck_a), accept=accept, mldsa_keys=mldsa_of(truck_a)),
    )

    stranger = did_web("unknown.example")
    hello_x = build_hello(stranger, proposed_scope=["platoon-follow"], peer_did=truck_b.did)
    try:
        build_accept(
            truck_b,
            hello=hello_x,
            hello_public_key=key_of(stranger),
            policy=policy,
            offered_scope=["platoon-follow"],
            mldsa_keys=mldsa_of(stranger),
        )
        print("   truck from an untrusted domain: accepted")
    except Exception as exc:  # the responder refuses to sign an ACCEPT
        print("   truck from an untrusted domain: refused |", type(exc).__name__)

    # 2. Is the peer really where it says? Truck A's radar measured 15.3 m.
    ok, residual = check_presence(
        verifier_position=[0.0, 0.0, 0.0],
        claimed_peer_position=[-15.0, 0.0, 0.0],
        measured_range_m=15.3,
        tolerance_m=1.0,
    )
    print("2. peer claims 15 m behind, radar agrees:", ok)
    ok, residual = check_presence(
        verifier_position=[0.0, 0.0, 0.0],
        claimed_peer_position=[-2000.0, 0.0, 0.0],
        measured_range_m=15.3,
        tolerance_m=1.0,
    )
    print("   relayed message claiming 2 km away:", ok, "| off by (m):", round(residual))

    # 3. Platoon membership and a group manoeuvre, signed by the coordinator.
    coordinator = new_signer()
    members = [new_signer() for _ in range(3)]
    memberships = [
        build_swarm_membership(
            coordinator, swarm_id="platoon-I80-0612", robot_did=m.did, role=role, valid_seconds=7200
        )
        for m, role in zip(members, ["lead", "follower", "follower"])
    ]
    brake = build_collective_action(
        coordinator,
        swarm_id="platoon-I80-0612",
        action="coordinated-brake-to-60kph",
        participants=[m.did for m in members],
    )
    ok, unverified = verify_collective_action(
        brake, key_of(coordinator), memberships=memberships, mldsa_keys=mldsa_of(coordinator)
    )
    print(
        "3. group brake attributed to admitted members:",
        ok,
        "| without membership:",
        len(unverified),
    )
    outsider = new_signer()
    padded = build_collective_action(
        coordinator,
        swarm_id="platoon-I80-0612",
        action="coordinated-brake-to-60kph",
        participants=[m.did for m in members] + [outsider.did],
    )
    ok, unverified = verify_collective_action(
        padded, key_of(coordinator), memberships=memberships, mldsa_keys=mldsa_of(coordinator)
    )
    print("   a participant who was never admitted:", ok, "| named:", unverified == [outsider.did])

    # 4. Three cars report the distance to a stalled vehicle. One lies.
    cars = [new_signer() for _ in range(4)]
    readings = [52.1, 51.8, 52.4, 12.0]
    claims = [
        build_perception_claim(
            c, scene_nonce="hazard-A12-km34", feature="stalled_vehicle_range_m", value=v, epoch=900
        )
        for c, v in zip(cars, readings)
    ]
    verdict = cross_check_perception(
        claims, tolerance=1.0, threshold=2, public_keys=key_of(*cars), mldsa_keys=mldsa_of(*cars)
    )
    liar_flagged = verdict["flagged"] == [cars[3].did]
    print(
        "4. corroborated reports:",
        len(verdict["corroborated"]),
        "| the outlier flagged:",
        liar_flagged,
    )

    # 5. Peers sign distress reports against a vehicle broadcasting false hazards.
    rogue = new_signer()
    reports = [
        build_distress_attestation(
            c,
            target_did=rogue.did,
            reason="false-hazard-broadcast",
            evidence_ref=f"log-{i}",
            epoch=901,
        )
        for i, c in enumerate(cars[:3])
    ]
    member_set = {c.did for c in cars}
    q = is_quarantined(
        reports,
        target_did=rogue.did,
        threshold=3,
        member_dids=member_set,
        window=(895, 905),
        public_keys=key_of(*cars),
        mldsa_keys=mldsa_of(*cars),
    )
    print("5. three peers report the rogue, quarantined:", q)
    q = is_quarantined(
        reports[:1] * 3,
        target_did=rogue.did,
        threshold=3,
        member_dids=member_set,
        window=(895, 905),
        public_keys=key_of(*cars),
        mldsa_keys=mldsa_of(*cars),
    )
    print("   one peer sends its report three times:", q)
    q = is_quarantined(
        reports,
        target_did=rogue.did,
        threshold=3,
        member_dids=member_set,
        window=(950, 960),
        public_keys=key_of(*cars),
        mldsa_keys=mldsa_of(*cars),
    )
    print("   same reports after the window has passed:", q)


if __name__ == "__main__":
    main()
