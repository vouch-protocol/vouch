# Perception, sensor fusion and localization

After a collision, everyone wants the same footage. What did the car's cameras see? Did the lidar pick up the cyclist? Where exactly was the car?

Sensor logs can be edited, trimmed or swapped after the fact. A satellite position fix can be spoofed by a cheap transmitter in the next lane.

This guide shows how the car fingerprints every sensor frame as it is captured, how it signs what went into the world model it acted on, and how a claimed position is checked against physics and against roadside units.

## Words used here

- **Frame**: one capture from one sensor: a camera image, a lidar sweep, a radar return. Modalities are `camera`, `lidar`, `radar`, `depth`, `audio` and `thermal`.
- **Perception log**: a list of frame records (sensor, modality, time, frame hash), each linked to the previous record by its hash, so changing or removing one breaks the links. The frames themselves stay on the car; only hashes go in the log.
- **Log head**: the hash of the last record. The car signs it together with the record count to seal a stretch of the log.
- **Fused world model**: the combined picture the planner acts on, such as an occupancy grid or a list of tracked objects.
- **Kinematic plausibility**: a check that a new position could have been reached from the last trusted one in the time that passed, at the vehicle's top speed.
- **Roadside unit (RSU)**: fixed equipment at the road that can measure its distance to a passing vehicle and sign that measurement.

## Who signs and who verifies

| Record | Signs | Verifies |
| --- | --- | --- |
| Frame records and the sealed log head | The car | Investigators, insurers, the operator |
| Fused world model | The car | The same, against the perception log |
| Range measurements | Each roadside unit | The car, a fleet server or an investigator |

## Step by step

```python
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
```

**1. Record each frame and seal the log.** `PerceptionLog.record` hashes the frame and links the record. `build_perception_attestation` signs a frame hash together with the log head and count. `verify_perception_segment` checks that a log matches what the car sealed, and `verify_perception_attestation(..., frame=...)` checks that a frame someone hands you is the one recorded. Every signature check in this guide now gets the signer's ML-DSA key too.

```python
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
```

**2. Sign the fused world model with its exact inputs.** `build_fused_attestation` binds the hash of the fused output to the ordered list of input frame hashes and the fusion method. `verify_fusion_inputs` then checks that every input appears in the car's perception log.

```python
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
```

**3. Check a position against physics.** `kinematically_reachable` refuses a position that the car could not have reached at its top speed in the time since its last trusted position.

```python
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
```

**4. Confirm a position with roadside units.** Each unit signs the distance it measured. `location_confirmed` counts the distinct units whose signed distance agrees with the claimed position, within a tolerance, and confirms only at a threshold. A unit counts once, and only for its own signed measurement.

```python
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
```

## How a forgery is refused

- **An edited frame**: its hash no longer matches the signed one.
- **A removed record**: the log no longer matches the signed head and count.
- **A different world model shown later**: its hash does not match the signed fused output.
- **Fusion that used an unlogged frame**: `verify_fusion_inputs` names the missing input.
- **A spoofed position jump**: refused by the kinematic check.
- **A position the roadside units do not support**: fewer than the threshold agree, so it is not confirmed.

## Run it

```bash
python examples/autonomous_vehicles/05_perception_and_localization.py
```

```text
1. perception log matches the signed seal: True
   original camera frame: True
   edited camera frame: False
   log with a record removed: False | log has 2 entries, the signed head says 3
2. fused world model verifies: True
   every fused input is in the perception log: True
   a different world model presented later: False
   fusion that used a frame the car never logged: False | missing: 1
3. 58 m in 2 s: True | 1.8 km in 2 s (a spoofed satellite fix): False
4. claimed (40, 0, 0), 2 of 3 roadside units agree: True
4. claimed (240, 0, 0), 2 of 3 roadside units agree: False
```

## Good to know

- Only hashes are stored, so the log proves what was seen without keeping personal data. See [Passenger consent and privacy](11-passenger-consent.md) for the basis on which a capture was made.
- A long log is checked in segments from a file with bounded memory, using `vouch.profiles.robotics.segments.verify_log_stream`.
- Signed range measurements, beam presence and time quality all go through the same hardware seam (`vouch.profiles.robotics.hardware`), where a vehicle plugs in its own radio, GNSS and clock drivers.

Next: [Vehicle-to-vehicle trust and platooning](06-v2v-and-platooning.md). Back to the [index](README.md).
