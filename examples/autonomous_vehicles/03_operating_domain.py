"""
Operational design domain (ODD), geofenced authority and shift leases.

The fleet operator signs the domain a robotaxi is approved for: which zones,
how fast, in what weather, and at what hours. The car signs a report for each
interval saying what it observed, and the verifier recomputes the in-domain
verdict itself. A geofenced grant ties extra authority to where the car is, and
a short delegation lease gives the car tonight's shift, checked offline.

Run it:  python examples/autonomous_vehicles/03_operating_domain.py
"""

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    PhysicalAction,
    build_delegation_lease,
    build_geoscoped_grant,
    build_odd_conformance,
    build_odd_credential,
    check_in_domain,
    geoscope_permits,
    lease_permits,
    verify_delegation_lease,
    verify_geoscoped_grant,
    verify_odd_conformance,
    verify_odd_credential,
)


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())


def main() -> None:
    fleet = new_signer()
    car = new_signer()
    fleet_key = {fleet.did: fleet.get_public_key_multikey()}
    car_key = {car.did: car.get_public_key_multikey()}
    # Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
    fleet_mldsa = {fleet.did: fleet.public_key_mldsa_multikey()}
    car_mldsa = {car.did: car.public_key_mldsa_multikey()}

    # 1. The approved operating domain, signed by the fleet operator.
    odd = build_odd_credential(
        fleet,
        robot_did=car.did,
        allowed_zones=["downtown", "airport-loop"],
        max_speed_mps=20.0,  # about 72 km/h
        conditions={"maxWindMps": 15.0, "minVisibilityM": 200.0},
        time_windows=[{"start": "05:00", "end": "23:00"}],
        valid_seconds=90 * 24 * 3600,
    )
    ok, domain = verify_odd_credential(
        odd, fleet_key, robot_did=car.did, trusted_operators={fleet.did}, mldsa_keys=fleet_mldsa
    )
    print("1. operating domain verifies:", ok, "| zones:", domain["allowedZones"])

    # 2. Before each trip segment the planner checks what the car observes.
    clear_day = {
        "maxSpeedMps": 16.5,
        "zones": ["downtown"],
        "conditions": {"maxWindMps": 6.0, "minVisibilityM": 900.0},
        "timeHm": "14:10",
    }
    fog = dict(clear_day, conditions={"maxWindMps": 6.0, "minVisibilityM": 80.0})
    print("2. clear afternoon in downtown:", check_in_domain(domain, clear_day).ok)
    res = check_in_domain(domain, fog)
    print("   fog bank:", res.ok, "|", res.reasons)
    no_sensor = {"maxSpeedMps": 16.5, "zones": ["downtown"], "timeHm": "14:10"}
    res = check_in_domain(domain, no_sensor)
    print("   weather not observed:", res.ok, "|", res.reasons)

    # 3. The car signs what it observed over interval 41. The verifier recomputes
    #    the verdict from the observations, so the car cannot simply claim "in domain".
    report = build_odd_conformance(
        car, robot_did=car.did, domain=domain, observed=clear_day, interval_index=41
    )
    ok, subject = verify_odd_conformance(report, car_key, domain=domain, mldsa_keys=car_mldsa)
    print("3. signed interval report:", ok, "| inDomain:", subject["inDomain"])
    report["credentialSubject"]["observed"]["zones"] = ["downtown", "stadium"]
    ok, _ = verify_odd_conformance(report, car_key, domain=domain, mldsa_keys=car_mldsa)
    print("   report edited after signing:", ok)

    # 4. Geofenced authority: driverless repositioning only inside the depot yard.
    #    Positions are metres in the depot's local frame.
    yard = {"type": "box", "minM": [0.0, 0.0, -5.0], "maxM": [400.0, 250.0, 20.0]}
    grant = build_geoscoped_grant(
        fleet,
        holder_did=car.did,
        grant_id="depot-7-yard-mode",
        region=yard,
        valid_seconds=8 * 3600,  # one shift; a place-bound grant always ends
        physical_scope={"maxSpeedMps": 4.0},
    )
    ok, gsub = verify_geoscoped_grant(grant, fleet_key, mldsa_keys=fleet_mldsa)
    print("4. yard grant verifies:", ok)
    print("   car at (120, 80, 0):", geoscope_permits(gsub, [120.0, 80.0, 0.0]))
    print("   car at (650, 80, 0), out on the street:", geoscope_permits(gsub, [650.0, 80.0, 0.0]))

    # 5. Tonight's shift lease: short, offline-checkable, speed and zone bounded.
    lease = build_delegation_lease(
        fleet,
        robot_did=car.did,
        lease_id="night-shift-2026-12-06",
        scope={"maxSpeedMps": 20.0, "maxSpeedNearHumansMps": 8.0, "allowedZones": ["downtown"]},
        valid_seconds=8 * 3600,
    )
    ok, lsub = verify_delegation_lease(
        lease, fleet_key, expected_robot=car.did, mldsa_keys=fleet_mldsa
    )
    print("5. shift lease verifies:", ok)
    cruise = PhysicalAction(speed_mps=15.0, near_humans=False, zone="downtown")
    school = PhysicalAction(speed_mps=12.0, near_humans=True, zone="downtown")
    elsewhere = PhysicalAction(speed_mps=15.0, zone="airport-loop")
    for label, action in (
        ("15 m/s downtown", cruise),
        ("12 m/s with pedestrians close", school),
        ("airport loop tonight", elsewhere),
    ):
        print(
            f"   {label}:",
            lease_permits(lsub, action, lease, public_key=fleet_key, mldsa_keys=fleet_mldsa),
        )


if __name__ == "__main__":
    main()
