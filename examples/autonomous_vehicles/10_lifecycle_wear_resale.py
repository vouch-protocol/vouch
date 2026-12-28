"""
A vehicle's whole life: wear, resale, key rotation, scrappage and long-lived keys.

The car signs its own wear level over the years, and its driving limits shrink
with it. Each sale is signed by the owner who sells, and the car signs which
sale it now follows. A new key is authorised by
the old key. At the end, a scrappage record retires the car. Credentials that
must outlive classical signatures carry a second, post-quantum proof.

Run it:  python examples/autonomous_vehicles/10_lifecycle_wear_resale.py
"""

import copy

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    SoftwareRootOfTrust,
    attenuate_for_wear,
    attenuates,
    build_ownership_head,
    build_decommission,
    build_key_rotation,
    build_ownership_transfer,
    build_wear_attestation,
    is_post_quantum,
    mint_robot_identity,
    sign_robot_post_quantum,
    verify_ownership_chain,
    verify_decommission,
    verify_key_history,
    verify_robot_post_quantum,
    verify_robot_credential,
    verify_wear_chain,
)


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())


def main() -> None:
    car = new_signer()
    car_key = {car.did: car.get_public_key_multikey()}

    # 1. Wear history: each record links to the one before it by its proof.
    #    The buyer asks the car for a fresh reading with its own challenge, so
    #    the newest record is made in front of the buyer.
    w1 = build_wear_attestation(
        car, robot_did=car.did, wear_level=0.05, metrics={"odometerKm": 12000}
    )
    w2 = build_wear_attestation(
        car,
        robot_did=car.did,
        wear_level=0.3,
        metrics={"odometerKm": 180000, "brakePadMm": 5},
        prev_proof=w1["proof"]["proofValue"],
    )
    w3 = build_wear_attestation(
        car,
        robot_did=car.did,
        wear_level=0.45,
        metrics={"odometerKm": 240000, "brakePadMm": 3},
        prev_proof=w2["proof"]["proofValue"],
        challenge="buyer-check-4821",
    )
    ok, latest = verify_wear_chain([w1, w2, w3], car_key, challenge="buyer-check-4821")
    print("1. wear history verifies:", ok, "| latest wear level:", latest["wearLevel"])
    factory = {"maxSpeedMps": 30.0, "maxSpeedNearHumansMps": 10.0}
    worn = attenuate_for_wear(factory, latest["wearLevel"])
    print("   limits after wear:", worn, "| a valid narrowing:", attenuates(factory, worn))
    rewritten = copy.deepcopy(w2)
    rewritten["credentialSubject"]["wearLevel"] = 0.1
    ok, _ = verify_wear_chain([w1, rewritten, w3], car_key, challenge="buyer-check-4821")
    print("   wear level edited down before a sale:", ok)
    ok, _ = verify_wear_chain([w1, w2], car_key, challenge="buyer-check-4821")
    print("   history cut before the newest reading:", ok)

    # 2. Ownership: fleet -> leasing company -> private buyer. Each sale is
    #    signed by the owner who sells, and the car itself signs which sale it
    #    now follows (its custody head).
    fleet, lessor, buyer = new_signer(), new_signer(), new_signer()
    t1 = build_ownership_transfer(fleet, robot_did=car.did, to_owner=lessor.did)
    t2 = build_ownership_transfer(
        lessor, robot_did=car.did, to_owner=buyer.did, prev_transfer_id=t1["id"]
    )
    owner_keys = {s.did: s.get_public_key_multikey() for s in (fleet, lessor, buyer)}
    head = build_ownership_head(
        car, robot_did=car.did, owner=buyer.did, head_transfer_id=t2["id"], challenge="reg-77"
    )
    ok, owner = verify_ownership_chain(
        [t1, t2],
        owner_keys,
        robot_did=car.did,
        origin_owner=fleet.did,
        custody_head=head,
        challenge="reg-77",
    )
    print("2. ownership verifies:", ok, "| the car confirms the buyer owns it:", owner == buyer.did)
    ok, _ = verify_ownership_chain(
        [t1],
        owner_keys,
        robot_did=car.did,
        origin_owner=fleet.did,
        custody_head=head,
        challenge="reg-77",
    )
    print("   the leasing company shows the chain cut at itself:", ok)
    scammer = new_signer()
    t_fake = build_ownership_transfer(
        scammer,
        robot_did=car.did,
        to_owner=scammer.did,
        from_owner=lessor.did,
        prev_transfer_id=t1["id"],
    )
    keys_with_scammer = dict(owner_keys, **{scammer.did: scammer.get_public_key_multikey()})
    ok, _ = verify_ownership_chain(
        [t1, t_fake],
        keys_with_scammer,
        robot_did=car.did,
        origin_owner=fleet.did,
        history_only=True,
    )
    print("   a 'sale' signed by someone who never owned it:", ok)

    # 3. Key rotation, for example after a secure-element replacement. Repeated
    #    rotation needs a DID whose key can change, such as did:web.
    car_did = "did:web:car-0001.fleet.example"
    keys = [generate_identity(domain="car-0001.fleet.example") for _ in range(3)]
    k1, k2, k3 = (Signer(private_key=k.private_key_jwk, did=car_did) for k in keys)
    r1 = build_key_rotation(
        k1, robot_did=car_did, new_key_multibase=k2.get_public_key_multikey(), reason="ecu-replaced"
    )
    r2 = build_key_rotation(
        k2, robot_did=car_did, new_key_multibase=k3.get_public_key_multikey(), reason="scheduled"
    )
    ok, current = verify_key_history([r1, r2], k1.get_public_key_multikey(), robot_did=car_did)
    print(
        "3. key history verifies:",
        ok,
        "| current key is the third key:",
        current == k3.get_public_key_multikey(),
    )
    rogue = Signer(
        private_key=generate_identity(domain="car-0001.fleet.example").private_key_jwk, did=car_did
    )
    r_bad = build_key_rotation(
        rogue, robot_did=car_did, new_key_multibase=rogue.get_public_key_multikey()
    )
    ok, _ = verify_key_history([r1, r_bad], k1.get_public_key_multikey(), robot_did=car_did)
    print("   rotation signed by a key that was never current:", ok)

    # 4. Scrappage: an authorised treatment facility retires the car.
    facility = new_signer()
    scrap = build_decommission(
        facility, robot_did=car.did, reason="end of life", final_disposition="recycled"
    )
    facility_key = {facility.did: facility.get_public_key_multikey()}
    ok, sub = verify_decommission(
        scrap, facility_key, trusted_authorities={facility.did}, robot_did=car.did
    )
    print("4. scrappage record verifies:", ok, "| disposition:", sub["finalDisposition"])
    ok, _ = verify_decommission(
        scrap, facility_key, trusted_authorities={new_signer().did}, robot_did=car.did
    )
    print("   from a facility the verifier does not recognise:", ok)

    # 5. A 15-year credential carries an Ed25519 proof and an ML-DSA-44 proof.
    identity = mint_robot_identity(
        car,
        SoftwareRootOfTrust(kind="TPM"),
        make="Example Motors",
        model="RT-1",
        serial="VIN-EXAMPLE-0001",
    )
    pq_identity = sign_robot_post_quantum(copy.deepcopy(identity), car)
    ml_key = car.public_key_mldsa()
    print(
        "5. carries a post-quantum proof:",
        is_post_quantum(pq_identity),
        "| both proofs verify:",
        verify_robot_post_quantum(pq_identity, car.get_public_key_multikey(), ml_key),
    )
    print(
        "   older classical credential verifies once the verifier opts out:",
        verify_robot_credential(
            identity, car.get_public_key_multikey(), require_post_quantum=False
        ),
    )
    tampered = copy.deepcopy(pq_identity)
    tampered["credentialSubject"]["serial"] = "VIN-CLONED"
    print(
        "   post-quantum credential with an edited serial:",
        verify_robot_post_quantum(tampered, car.get_public_key_multikey(), ml_key),
    )


if __name__ == "__main__":
    main()
