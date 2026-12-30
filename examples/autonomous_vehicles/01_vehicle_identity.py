"""
Vehicle identity and the manufacturer root of trust.

A robotaxi proves three things to anyone who checks it, offline:
  1. its signing key lives in its own secure element (hardware-rooted identity),
  2. a manufacturer that a pinned trust anchor recognizes vouched for it,
  3. a scannable passport on the car says who operates it and whether it is active.

Run it:  python examples/autonomous_vehicles/01_vehicle_identity.py
"""

import copy

from vouch import Signer, generate_identity
from vouch.identity.root_of_trust import build_recognized_issuer
from vouch.profiles.robotics import (
    ACTION_ISSUE_ROBOT_IDENTITY,
    SoftwareRootOfTrust,
    build_passport,
    build_robot_identity_credential,
    encode_passport,
    mint_robot_identity,
    verify_passport,
    verify_robot_identity,
    verify_robot_identity_chain,
)


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())


def main() -> None:
    anchor = new_signer()  # the trust anchor a verifier pins
    maker = new_signer()  # the vehicle manufacturer
    fleet = new_signer()  # the robotaxi fleet operator
    car = new_signer()  # the vehicle's own identity key

    # The anchor recognizes the manufacturer as allowed to issue vehicle identities.
    recognized = build_recognized_issuer(
        anchor, issuer_did=maker.did, recognized_actions=[ACTION_ISSUE_ROBOT_IDENTITY]
    )

    # The car binds its key to its secure element. SoftwareRootOfTrust stands in
    # for the TPM or hardware security module in this example.
    secure_element = SoftwareRootOfTrust(kind="TPM")
    hw_cred = mint_robot_identity(
        car, secure_element, make="Example Motors", model="RT-1", serial="VIN-EXAMPLE-0001"
    )
    # Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
    car_mldsa = {car.did: car.public_key_mldsa_multikey()}
    ok, subject = verify_robot_identity(
        hw_cred, {car.did: car.get_public_key_multikey()}, mldsa_keys=car_mldsa
    )
    print(
        "1. key bound to the secure element:", ok, "| root kind:", subject["hardwareRoot"]["kind"]
    )

    # The manufacturer vouches for this car, its key and its secure element.
    maker_cred = build_robot_identity_credential(
        maker,
        robot_did=car.did,
        hardware_key_multibase=car.get_public_key_multikey(),
        attributes={"make": "Example Motors", "model": "RT-1", "serial": "VIN-EXAMPLE-0001"},
        hardware_root_key_multibase=secure_element.public_key_multibase(),
    )
    # A did:key names the Ed25519 key alone, so the verifier pins each ML-DSA key,
    # as it pins the anchor.
    mldsa_keys = {s.did: s.public_key_mldsa_multikey() for s in (anchor, maker, car)}
    result = verify_robot_identity_chain(
        maker_cred,
        recognized,
        hw_cred,
        trusted_root=anchor.did,
        robot_public_key=car.get_public_key_multikey(),
        mldsa_keys=mldsa_keys,
    )
    print(
        "2. chain from the pinned anchor:",
        result.ok,
        "| hardware rooted:",
        result.hardware_rooted,
        "| model:",
        result.attributes["model"],
    )

    # A verifier that pins a different anchor refuses the same chain.
    other_anchor = new_signer()
    wrong = verify_robot_identity_chain(
        maker_cred,
        recognized,
        hw_cred,
        trusted_root=other_anchor.did,
        robot_public_key=car.get_public_key_multikey(),
        mldsa_keys=mldsa_keys,
    )
    print("   pinned a different anchor:", wrong.ok, "| reason:", wrong.reason)

    # A clone: an attacker copies the car's credential but holds another key.
    clone = new_signer()
    cloned = verify_robot_identity_chain(
        maker_cred,
        recognized,
        hw_cred,
        trusted_root=anchor.did,
        robot_public_key=clone.get_public_key_multikey(),
        mldsa_keys=mldsa_keys,
    )
    print("   clone with another key:", cloned.ok, "| reason:", cloned.reason)

    # 3. A passport for the windscreen QR code, signed by the fleet operator.
    passport = build_passport(
        fleet,
        robot_did=car.did,
        make="Example Motors",
        model="RT-1",
        owner=fleet.did,
        authorized_actions=["carry-passengers", "public-roads"],
        certification="example-type-approval-ref",
        valid_seconds=30 * 24 * 3600,
    )
    uri = encode_passport(passport)
    fleet_key = {fleet.did: fleet.get_public_key_multikey()}
    fleet_mldsa = {fleet.did: fleet.public_key_mldsa_multikey()}
    ok, summary = verify_passport(
        uri, fleet_key, trusted_issuers={fleet.did}, mldsa_keys=fleet_mldsa
    )
    print("3. passport scan:", ok, "| status:", summary["status"], "| URI prefix:", uri[:15])

    forged = copy.deepcopy(passport)
    forged["credentialSubject"]["authorizedActions"].append("emergency-vehicle")
    ok, _ = verify_passport(forged, fleet_key, trusted_issuers={fleet.did}, mldsa_keys=fleet_mldsa)
    print("   passport with an added permission:", ok)

    suspended = build_passport(
        fleet,
        robot_did=car.did,
        make="Example Motors",
        model="RT-1",
        owner=fleet.did,
        authorized_actions=["carry-passengers"],
        status="suspended",
        valid_seconds=3600,
    )
    ok, summary = verify_passport(
        suspended, fleet_key, trusted_issuers={fleet.did}, mldsa_keys=fleet_mldsa
    )
    print("   suspended car scans as:", ok, "| status:", summary["status"])


if __name__ == "__main__":
    main()
