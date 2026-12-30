"""
Perception provenance, sensor fusion and localization claims.

The car hashes every camera, lidar and radar frame as it is captured and links
the records into a log. It signs the log head, and signs a record of each fused
world model naming exactly which frames went in. Where the car says it was is
checked against physics (could it have got there?) and against roadside units
that measured their distance to it.

Run it:  python examples/autonomous_vehicles/05_perception_and_localization.py
"""

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    PerceptionLog,
    build_fused_attestation,
    build_perception_attestation,
    build_range_observation,
    hash_frame,
    kinematically_reachable,
    location_confirmed,
    verify_fused_attestation,
    verify_fusion_inputs,
    verify_perception_attestation,
    verify_perception_segment,
)


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())


def main() -> None:
    car = new_signer()
    car_key = {car.did: car.get_public_key_multikey()}
    # Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
    car_mldsa = {car.did: car.public_key_mldsa_multikey()}

    # 1. Record each frame's hash at capture. The frames stay on the car.
    frames = {
        "cam-front": (b"front camera frame 001", "camera"),
        "lidar-roof": (b"roof lidar sweep 001", "lidar"),
        "radar-front": (b"front radar return 001", "radar"),
    }
    log = PerceptionLog()
    for sensor_id, (frame, modality) in frames.items():
        log.record(sensor_id=sensor_id, modality=modality, frame=frame)

    # The car signs the log head and count, sealing this stretch of perception.
    seal = build_perception_attestation(
        car,
        robot_did=car.did,
        sensor_id="cam-front",
        modality="camera",
        frame_hash=hash_frame(frames["cam-front"][0]),
        log_head=log.head(),
        log_count=log.count(),
    )
    ok, reason = verify_perception_segment(log.entries(), seal, car_key, mldsa_keys=car_mldsa)
    print("1. perception log matches the signed seal:", ok)

    # An investigator holding the camera frame confirms it is the one recorded.
    ok, _ = verify_perception_attestation(
        seal, car_key, frame=frames["cam-front"][0], mldsa_keys=car_mldsa
    )
    print("   original camera frame:", ok)
    ok, _ = verify_perception_attestation(
        seal, car_key, frame=b"edited camera frame", mldsa_keys=car_mldsa
    )
    print("   edited camera frame:", ok)

    # Someone deletes the radar record from the log.
    trimmed = log.entries()[:2]
    ok, reason = verify_perception_segment(trimmed, seal, car_key, mldsa_keys=car_mldsa)
    print("   log with a record removed:", ok, "|", reason)

    # 2. The fused world model the planner acted on, bound to its exact inputs.
    world_model = b"occupancy grid: cyclist 14 m ahead, lane 2"
    inputs = [hash_frame(f) for f, _ in frames.values()]
    fused = build_fused_attestation(
        car,
        robot_did=car.did,
        fusion_method="bev-occupancy-v3",
        input_frame_hashes=inputs,
        fused_output=world_model,
    )
    ok, _ = verify_fused_attestation(fused, car_key, fused_output=world_model, mldsa_keys=car_mldsa)
    print("2. fused world model verifies:", ok)
    ok, missing = verify_fusion_inputs(fused, log.entries())
    print("   every fused input is in the perception log:", ok)
    ok, _ = verify_fused_attestation(
        fused, car_key, fused_output=b"occupancy grid: lane clear", mldsa_keys=car_mldsa
    )
    print("   a different world model presented later:", ok)
    sneaky = build_fused_attestation(
        car,
        robot_did=car.did,
        fusion_method="bev-occupancy-v3",
        input_frame_hashes=inputs[:2] + [hash_frame(b"frame never captured")],
        fused_output=world_model,
    )
    ok, missing = verify_fusion_inputs(sneaky, log.entries())
    print("   fusion that used a frame the car never logged:", ok, "| missing:", len(missing))

    # 3. Could the car really be where it says? 2.0 s ago it was at the origin.
    envelope = {"maxSpeedMps": 45.0}
    near = kinematically_reachable(
        prior_position=[0.0, 0.0, 0.0],
        claimed_position=[58.0, 3.0, 0.0],
        elapsed_seconds=2.0,
        envelope=envelope,
    )
    jump = kinematically_reachable(
        prior_position=[0.0, 0.0, 0.0],
        claimed_position=[1800.0, 0.0, 0.0],
        elapsed_seconds=2.0,
        envelope=envelope,
    )
    print("3. 58 m in 2 s:", near, "| 1.8 km in 2 s (a spoofed satellite fix):", jump)

    # 4. Three roadside units each sign the distance they measured to the car.
    rsus = [new_signer() for _ in range(3)]
    rsu_positions = [[0.0, 30.0, 6.0], [120.0, -20.0, 6.0], [-80.0, -40.0, 6.0]]
    true_position = [40.0, 0.0, 0.0]

    def distance(a, b):
        return sum((x - y) ** 2 for x, y in zip(a, b)) ** 0.5

    observations = [
        build_range_observation(
            rsu,
            target_did=car.did,
            observer_position=pos,
            measured_range_m=distance(pos, true_position),
            nonce=f"slot-{i}",
            epoch=7001,
        )
        for i, (rsu, pos) in enumerate(zip(rsus, rsu_positions))
    ]
    rsu_keys = {r.did: r.get_public_key_multikey() for r in rsus}
    rsu_mldsa = {r.did: r.public_key_mldsa_multikey() for r in rsus}
    for label, claim in (
        ("claimed (40, 0, 0)", true_position),
        ("claimed (240, 0, 0)", [240.0, 0.0, 0.0]),
    ):
        ok = location_confirmed(
            observations,
            claim,
            tolerance_m=2.0,
            threshold=2,
            target_did=car.did,
            public_keys=rsu_keys,
            mldsa_keys=rsu_mldsa,
        )
        print(f"4. {label}, 2 of 3 roadside units agree:", ok)


if __name__ == "__main__":
    main()
