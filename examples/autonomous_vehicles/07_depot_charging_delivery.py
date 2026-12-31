"""
Depot gates, chargers and parcel delivery.

A depot operator grants a robotaxi the right to open the yard gate and use a
charger for one night. The gate and the charger decide on their own, with no
call to a server, and each request works once. A delivery van carries a parcel
from the hub to a pavement robot, which hands it to the customer: every hop is
signed by the party that took the parcel, so damage traces to one hop.

Run it:  python examples/autonomous_vehicles/07_depot_charging_delivery.py
"""

from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    attenuates_grant,
    authorize_access,
    build_access_grant,
    build_access_request,
    build_handoff,
    build_handover_ack,
    build_human_handover,
    build_release,
    locate_condition_change,
    verify_handoff_chain,
    verify_handover_ack,
    verify_human_handover,
)


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())


def key_of(*signers: Signer) -> dict:
    return {s.did: s.get_public_key_multikey() for s in signers}


def mldsa_of(*signers: Signer) -> dict:
    # Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
    return {s.did: s.public_key_mldsa_multikey() for s in signers}


def main() -> None:
    depot = new_signer()
    car = new_signer()

    depot_car_mldsa = mldsa_of(depot, car)

    # 1. Tonight's grant: open the yard gate and use charger bay 4.
    gate_grant = build_access_grant(
        depot,
        robot_did=car.did,
        resource="depot-7/gate-north",
        operations=["open"],
        valid_seconds=10 * 3600,
    )
    charge_grant = build_access_grant(
        depot,
        robot_did=car.did,
        resource="depot-7/charger-bay-4",
        operations=["plug-in", "start-charge", "stop-charge"],
        zone="bay-4",
        valid_seconds=10 * 3600,
    )

    gate_seen = set()  # the gate's own replay memory
    req = build_access_request(
        car, robot_did=car.did, resource="depot-7/gate-north", operation="open"
    )
    res = authorize_access(
        gate_grant,
        req,
        key_of(depot),
        key_of(car),
        seen_nonces=gate_seen,
        mldsa_keys=depot_car_mldsa,
    )
    print("1. gate opens for the car:", res.ok)
    res = authorize_access(
        gate_grant,
        req,
        key_of(depot),
        key_of(car),
        seen_nonces=gate_seen,
        mldsa_keys=depot_car_mldsa,
    )
    print("   same request replayed by a recorder:", res.ok, "|", res.reasons)

    charger_seen = set()
    req = build_access_request(
        car,
        robot_did=car.did,
        resource="depot-7/charger-bay-4",
        operation="start-charge",
        zone="bay-4",
    )
    res = authorize_access(
        charge_grant,
        req,
        key_of(depot),
        key_of(car),
        seen_nonces=charger_seen,
        mldsa_keys=depot_car_mldsa,
    )
    print("   charger starts:", res.ok)
    req = build_access_request(
        car,
        robot_did=car.did,
        resource="depot-7/charger-bay-4",
        operation="override-power-limit",
        zone="bay-4",
    )
    res = authorize_access(
        charge_grant,
        req,
        key_of(depot),
        key_of(car),
        seen_nonces=charger_seen,
        mldsa_keys=depot_car_mldsa,
    )
    print("   car asks for an operation it was not granted:", res.ok, "|", res.reasons)

    other_car = new_signer()
    req = build_access_request(
        other_car,
        robot_did=other_car.did,
        resource="depot-7/charger-bay-4",
        operation="start-charge",
        zone="bay-4",
    )
    res = authorize_access(
        charge_grant,
        req,
        key_of(depot),
        key_of(other_car),
        seen_nonces=charger_seen,
        mldsa_keys=mldsa_of(depot, other_car),
    )
    print("   a different car presents this car's grant:", res.ok)

    narrow = build_access_grant(
        depot,
        robot_did=car.did,
        resource="depot-7/charger-bay-4",
        operations=["plug-in"],
        zone="bay-4",
        valid_seconds=3600,
    )
    wider = build_access_grant(
        depot,
        robot_did=car.did,
        resource="depot-7/charger-bay-4",
        operations=["plug-in", "unlock-cabinet"],
        zone="bay-4",
        valid_seconds=3600,
    )
    print("   sub-grant that narrows:", attenuates_grant(charge_grant, narrow))
    print("   sub-grant that adds an operation:", attenuates_grant(charge_grant, wider))

    # 2. A parcel's journey: hub staff -> delivery van -> pavement robot.
    hub, van, robot = new_signer(), new_signer(), new_signer()
    t0 = datetime.now(timezone.utc) - timedelta(hours=2)
    r1 = build_release(hub, task_id="parcel-88123", to_actor=van.did, released_at=t0)
    h1 = build_handoff(
        van,
        task_id="parcel-88123",
        from_actor=hub.did,
        to_actor=van.did,
        condition="sealed",
        release=r1,
        handoff_at=t0,
    )
    r2 = build_release(
        van, task_id="parcel-88123", to_actor=robot.did, released_at=t0 + timedelta(hours=1)
    )
    h2 = build_handoff(
        robot,
        task_id="parcel-88123",
        from_actor=van.did,
        to_actor=robot.did,
        condition="box crushed",
        release=r2,
        prev_handoff_id=h1["id"],
        handoff_at=t0 + timedelta(hours=1),
    )
    keys = key_of(hub, van, robot)
    custody_mldsa = mldsa_of(hub, van, robot)
    ok, holder = verify_handoff_chain(
        [h1, h2], keys, task_id="parcel-88123", origin_actor=hub.did, mldsa_keys=custody_mldsa
    )
    print("2. custody chain verifies:", ok, "| holder now is the robot:", holder == robot.did)
    change = locate_condition_change([h1, h2])
    print(
        "   condition changed from",
        repr(change["fromCondition"]),
        "to",
        repr(change["toCondition"]),
        "| while the van held it:",
        change["responsibleHolder"] == van.did,
    )
    ok, _ = verify_handoff_chain(
        [h2], keys, task_id="parcel-88123", origin_actor=hub.did, mldsa_keys=custody_mldsa
    )
    print("   chain with the first hop cut out:", ok)

    # 3. The robot hands the parcel to the customer within its near-people limits.
    customer = new_signer()
    envelope = {"maxForceN": 30.0, "maxSpeedNearHumansMps": 0.25}
    handover = build_human_handover(
        robot,
        robot_did=robot.did,
        recipient=customer.did,
        object_id="parcel-88123",
        force_n=12.0,
        speed_mps=0.1,
        scope=envelope,
    )
    ok, sub = verify_human_handover(
        handover, key_of(robot), scope=envelope, mldsa_keys=mldsa_of(robot)
    )
    print("3. handover verifies:", ok, "| inside the envelope:", sub["inEnvelope"])
    ack = build_handover_ack(customer, recipient_did=customer.did, handover=handover)
    ok, _ = verify_handover_ack(
        ack, key_of(customer), handover=handover, mldsa_keys=mldsa_of(customer)
    )
    print("   customer's signed receipt:", ok)
    handover["credentialSubject"]["forceN"] = 2.0
    ok, _ = verify_human_handover(
        handover, key_of(robot), scope=envelope, mldsa_keys=mldsa_of(robot)
    )
    print("   handover record edited afterwards:", ok)


if __name__ == "__main__":
    main()
