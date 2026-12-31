"""A robot records its safety events into an encrypted black-box and signs a
seal over it. A verifier checks the record is whole and unaltered, without
the black-box key."""

import copy
import os

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    SafetyEventRecorder,
    build_safety_evidence,
    verify_safety_evidence,
)

robot_keys = generate_identity()  # a throwaway robot identity
robot = Signer.from_keypair(robot_keys)
# Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
robot_mldsa = {robot_keys.did: robot.public_key_mldsa_multikey()}

# 1. The robot records its safety-event stream. Each entry is encrypted and
#    linked to the one before it.
recorder = SafetyEventRecorder(key=os.urandom(32))  # the black-box key stays on the robot
recorder.record("SIPP", "frame_ingested", {"camera": 3}, timestamp="2026-07-12T09:00:10Z")
recorder.record("SAIM", "camera_blockage_cleared", {"camera": 2}, timestamp="2026-07-12T09:01:00Z")
recorder.record("SEI", "multi_camera_fused", {"objects": 3}, timestamp="2026-07-12T09:02:30Z")
recorder.record(
    "SDM", "slow_stop", {"reason": "out_of_distribution"}, timestamp="2026-07-12T09:03:15Z"
)
recorder.record("estop", "emergency_stop", {"by": "operator-7"}, timestamp="2026-07-12T09:04:40Z")

# 2. The robot seals the record: the head and the entry count, tied to its
#    identity and to the certified stack it ran on.
seal = build_safety_evidence(
    robot,
    halos_stack={
        "igxSom": "IGX-Thor-SoM",
        "halosCore": "Halos Core Linux 1.0",
        "blueprint": ["SAIM", "SEI", "SDM"],
    },
    window={"from": "2026-07-12T09:00:00Z", "to": "2026-07-12T09:05:00Z"},
    recorder=recorder,
)


def check(label, entries, expect, why=""):
    """A verifier holds the seal and the encrypted entries, but no black-box key."""
    ok, _ = verify_safety_evidence(
        seal,
        {robot_keys.did: robot_keys.public_key_jwk},
        entries=entries,
        mldsa_keys=robot_mldsa,
    )
    assert ok == expect
    print(f"{label}: {'verified' if ok else 'refused (' + why + ')'}")


entries = recorder.entries()
check("the record as sealed", entries, True)

# 3. Someone edits one event. Its hash no longer fits the chain.
tampered = copy.deepcopy(entries)
tampered[2]["event"] = "nothing_happened"
check("one event edited", tampered, False, "its hash no longer fits the chain")

# 4. Someone drops the last event. The length and head no longer match the seal.
check("last event dropped", entries[:-1], False, "the length and head no longer match the seal")
