"""
Passenger consent and pedestrian privacy.

A robotaxi's cabin camera records a ride for safety. The passenger signs a
consent token bound to that one recording, so it cannot be reused for another.
The car signs the basis on which it captured each recording: explicit consent
for the cabin, a redaction for the street view. Only hashes are kept in the
evidence, never images or anyone's identity data.

Run it:  python examples/autonomous_vehicles/11_passenger_consent.py
"""

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    build_consent_evidence,
    build_consent_token,
    hash_capture,
    verify_consent_evidence,
    verify_consent_token,
)


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())


def main() -> None:
    car = new_signer()
    passenger = new_signer()  # the rider's app holds this key
    car_key = {car.did: car.get_public_key_multikey()}
    rider_key = {passenger.did: passenger.get_public_key_multikey()}
    # Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
    mldsa_keys = {s.did: s.public_key_mldsa_multikey() for s in (car, passenger)}

    # 1. The cabin recording for ride 5521, and the rider's consent for it.
    cabin_clip = b"cabin camera, ride 5521"
    clip_hash = hash_capture(cabin_clip)
    token = build_consent_token(
        passenger,
        bystander_did=passenger.did,
        capture_hash=clip_hash,
        robot_did=car.did,
        scope="cabin-safety-recording",
        valid_seconds=24 * 3600,
    )
    ok, _ = verify_consent_token(
        token, rider_key, capture_hash=clip_hash, robot_did=car.did, mldsa_keys=mldsa_keys
    )
    print("1. rider's consent token verifies:", ok)

    evidence = build_consent_evidence(
        car,
        robot_did=car.did,
        capture_hash=clip_hash,
        basis="explicit-consent",
        consent_tokens=[token],
    )
    ok, sub = verify_consent_evidence(
        evidence,
        car_key,
        capture=cabin_clip,
        consent_tokens=[token],
        bystander_keys=rider_key,
        mldsa_keys=mldsa_keys,
    )
    print("   car's consent evidence verifies:", ok, "| basis:", sub["basis"])

    # The operator tries to reuse the same consent for a different ride's footage.
    other_clip = b"cabin camera, ride 5530"
    ok, _ = verify_consent_token(
        token,
        rider_key,
        capture_hash=hash_capture(other_clip),
        robot_did=car.did,
        mldsa_keys=mldsa_keys,
    )
    print("   same token checked against another ride:", ok)
    reused = build_consent_evidence(
        car,
        robot_did=car.did,
        capture_hash=hash_capture(other_clip),
        basis="explicit-consent",
        consent_tokens=[token],
    )
    ok, _ = verify_consent_evidence(
        reused,
        car_key,
        capture=other_clip,
        consent_tokens=[token],
        bystander_keys=rider_key,
        mldsa_keys=mldsa_keys,
    )
    print("   evidence for another ride that cites this token:", ok)

    # A recording swapped after the fact no longer matches the evidence.
    ok, _ = verify_consent_evidence(
        evidence,
        car_key,
        capture=b"different footage",
        consent_tokens=[token],
        bystander_keys=rider_key,
        mldsa_keys=mldsa_keys,
    )
    print("   evidence checked against swapped footage:", ok)

    # 2. Street view: faces and plates blurred before storage.
    street = b"front camera frame at crossing"
    redacted = b"front camera frame at crossing, faces and plates blurred"
    street_ev = build_consent_evidence(
        car,
        robot_did=car.did,
        capture_hash=hash_capture(street),
        basis="redacted",
        redaction_hash=hash_capture(redacted),
    )
    ok, sub = verify_consent_evidence(street_ev, car_key, capture=street, mldsa_keys=mldsa_keys)
    print("2. street capture evidence verifies:", ok, "| basis:", sub["basis"])
    print("   stored copy is the redacted one:", sub["redactionHash"] == hash_capture(redacted))
    try:
        build_consent_evidence(
            car, robot_did=car.did, capture_hash=hash_capture(street), basis="we-felt-like-it"
        )
        print("   an unknown basis: accepted")
    except Exception as exc:
        print("   an unknown basis: refused |", type(exc).__name__)


if __name__ == "__main__":
    main()
