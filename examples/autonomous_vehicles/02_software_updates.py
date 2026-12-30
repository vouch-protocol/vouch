"""
Over-the-air software updates with a signed provenance history.

The manufacturer signs a record of the driving software it shipped to one car:
the build's hash, the safety policy and the exact configuration. Each
over-the-air (OTA) update signs a new record that names the one it replaces,
so the car's software history is a chain anyone can walk.

Run it:  python examples/autonomous_vehicles/02_software_updates.py
"""

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    build_provenance_attestation,
    config_hash,
    hash_frame,
    provenance_attestation_id,
    verify_provenance_attestation,
    verify_provenance_chain,
)


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())


def main() -> None:
    maker = new_signer()
    car = new_signer()
    maker_key = {maker.did: maker.get_public_key_multikey()}
    # Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
    maker_mldsa = {maker.did: maker.public_key_mldsa_multikey()}

    build_v1 = b"drive-stack 4.0 build image bytes"
    config_v1 = {"maxSpeedKph": 90, "followGapS": 2.0, "unprotectedLeftTurns": False}
    v1 = build_provenance_attestation(
        maker,
        robot_did=car.did,
        model_name="drive-stack",
        weights_hash=hash_frame(build_v1),
        safety_policy="safety-case-ref-2026-03",
        config=config_v1,
        version="4.0",
    )

    build_v2 = b"drive-stack 4.1 build image bytes"
    config_v2 = {"maxSpeedKph": 90, "followGapS": 2.2, "unprotectedLeftTurns": True}
    v2 = build_provenance_attestation(
        maker,
        robot_did=car.did,
        model_name="drive-stack",
        weights_hash=hash_frame(build_v2),
        safety_policy="safety-case-ref-2026-09",
        config=config_v2,
        version="4.1",
        supersedes=provenance_attestation_id(v1),
    )

    ok, latest = verify_provenance_chain(
        [v1, v2], maker_key, robot_did=car.did, mldsa_keys=maker_mldsa
    )
    print("OTA history verifies:", ok, "| running version:", latest["vla"]["version"])

    # The car (or an inspector) checks the installed image and config match the record.
    installed = hash_frame(build_v2)
    print("installed image matches the record:", installed == latest["vla"]["weightsHash"])
    ok, _ = verify_provenance_attestation(v2, maker_key, config=config_v2, mldsa_keys=maker_mldsa)
    print("running config matches the record:", ok)

    # Someone changes a setting on the car without a signed update.
    drifted = dict(config_v2, followGapS=0.8)
    ok, _ = verify_provenance_attestation(v2, maker_key, config=drifted, mldsa_keys=maker_mldsa)
    print("config changed outside an update:", ok, "| recorded hash:", config_hash(config_v2)[:12])

    # An attacker reorders the history to make the old build look current.
    ok, _ = verify_provenance_chain([v2, v1], maker_key, robot_did=car.did, mldsa_keys=maker_mldsa)
    print("history replayed out of order:", ok)

    # An attacker signs an "update" with their own key.
    attacker = new_signer()
    fake = build_provenance_attestation(
        attacker,
        robot_did=car.did,
        model_name="drive-stack",
        weights_hash=hash_frame(b"malicious build"),
        safety_policy="safety-case-ref-2026-09",
        version="4.2",
        supersedes=provenance_attestation_id(v2),
    )
    ok, _ = verify_provenance_chain(
        [v1, v2, fake], maker_key, robot_did=car.did, mldsa_keys=maker_mldsa
    )
    print("update signed by someone else:", ok)


if __name__ == "__main__":
    main()
