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

{{code:05_perception_and_localization.py|from vouch import|def main}}

**1. Record each frame and seal the log.** `PerceptionLog.record` hashes the frame and links the record. `build_perception_attestation` signs a frame hash together with the log head and count. `verify_perception_segment` checks that a log matches what the car sealed, and `verify_perception_attestation(..., frame=...)` checks that a frame someone hands you is the one recorded.

{{code:05_perception_and_localization.py|car = new_signer()|# 2. The fused}}

**2. Sign the fused world model with its exact inputs.** `build_fused_attestation` binds the hash of the fused output to the ordered list of input frame hashes and the fusion method. `verify_fusion_inputs` then checks that every input appears in the car's perception log.

{{code:05_perception_and_localization.py|# 2. The fused|# 3. Could the car}}

**3. Check a position against physics.** `kinematically_reachable` refuses a position that the car could not have reached at its top speed in the time since its last trusted position.

{{code:05_perception_and_localization.py|# 3. Could the car|# 4. Three roadside}}

**4. Confirm a position with roadside units.** Each unit signs the distance it measured. `location_confirmed` counts the distinct units whose signed distance agrees with the claimed position, within a tolerance, and confirms only at a threshold. A unit counts once, and only for its own signed measurement.

{{code:05_perception_and_localization.py|# 4. Three roadside|if __name__}}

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

{{output:05_perception_and_localization.py}}

## Good to know

- Only hashes are stored, so the log proves what was seen without keeping personal data. See [Passenger consent and privacy](11-passenger-consent.md) for the basis on which a capture was made.
- A long log is checked in segments from a file with bounded memory, using `vouch.profiles.robotics.segments.verify_log_stream`.
- Signed range measurements, beam presence and time quality all go through the same hardware seam (`vouch.profiles.robotics.hardware`), where a vehicle plugs in its own radio, GNSS and clock drivers.

Next: [Vehicle-to-vehicle trust and platooning](06-v2v-and-platooning.md). Back to the [index](README.md).
