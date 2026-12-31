# Operating domain and geofenced authority

A driverless taxi service is approved for the downtown grid and the airport loop, below 72 km/h, in daylight and evening hours, when visibility is above 200 metres.

Then a fog bank rolls in off the river.

The approval says where the car may drive and in what conditions. Somebody has to check, every few seconds, that the car is still inside it, and after the trip somebody else will want proof that it was. This guide covers that, plus two related pieces: authority that only holds inside a mapped area, and a short shift lease the car can check on its own.

## Words used here

- **Operational design domain (ODD)**: the conditions a driving system is designed to work in: roads and zones, speed, weather, light and time of day. SAE J3016 uses this term.
- **Operating-domain credential**: the ODD written down as a signed credential by the operator. Here it can hold allowed zones, a maximum speed, condition bounds (a `max...` key is an upper bound, a `min...` key a lower bound) and time windows.
- **ODD conformance attestation**: a record the car signs for one time interval, saying what it observed and whether that was inside the domain.
- **Geoscoped grant**: authority that holds only while the vehicle's own position is inside a region (a sphere, a box or an altitude band in a shared metric frame), and only until it expires. Every geoscoped grant carries an end time.
- **Delegation lease**: a short-lived grant with a physical scope (speed, speed near people, zones, time windows) that the car checks itself, with no network call.

## Who signs and who verifies

| Record | Signs | Verifies |
| --- | --- | --- |
| Operating domain | The fleet operator | The car's planner, auditors, regulators |
| Interval report | The car | The operator or an auditor, who recomputes the verdict |
| Geoscoped grant | The operator or the site owner | The car, at each action, against its own position |
| Shift lease | The operator | The car, before each action |

## Step by step

```python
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
```

**1. The operator signs the domain.** `verify_odd_credential` checks the operator's signature, the validity window, that the domain is for this car, and that the operator is one you trust. Every check in this guide now gets the signer's ML-DSA key too.

```python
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
```

**2. Check what the car observes.** `check_in_domain` compares observations against the domain and returns a reason for every dimension that is out. It fails closed: a dimension the domain limits but nobody observed is out of domain (`not_observed`), and a dimension the checker does not know (a misspelt key, say) is out too, because a limit that is silently ignored limits nothing.

```python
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
```

**3. The car signs an interval report.** The verifier passes the approved domain and the check is run again over the car's own reported observations, so the car cannot claim "in domain" when its numbers say otherwise.

```python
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
```

**4. Tie authority to a place.** Here the operator lets the car reposition itself driverless only inside the depot yard, for one shift. The grant also carries a 4 m/s speed cap in its `physicalScope` for the car's controller to hold. `geoscope_permits` is evaluated against the car's own position fix at each action. When you check a sub-grant, pass the parent's region as `parent_region`, and a sub-grant that does not fit inside it is refused (`region_attenuates`).

```python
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
```

**5. Give the car tonight's shift.** The lease is checked on the car: signature, time window, and whether the proposed action fits. `lease_permits` re-checks the lease every time it is asked. Leases can be chained (operator to depot to car) and each link may only narrow the one above (`verify_lease_chain`).

```python
# 5. Tonight's shift lease: short, offline-checkable, speed and zone bounded.
lease = build_delegation_lease(
    fleet,
    robot_did=car.did,
    lease_id="night-shift-2026-12-06",
    scope={"maxSpeedMps": 20.0, "maxSpeedNearHumansMps": 8.0, "allowedZones": ["downtown"]},
    valid_seconds=8 * 3600,
)
ok, lsub = verify_delegation_lease(lease, fleet_key, expected_robot=car.did, mldsa_keys=fleet_mldsa)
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
```

## How a forgery is refused

- **Edited interval report**: changing the observed zones after signing breaks the car's signature.
- **A false "in domain" verdict**: the verifier recomputes the verdict from the domain it holds, so a report that says `inDomain: true` over out-of-domain observations does not verify.
- **A domain from someone else**: `trusted_operators` limits domains to operators you name.
- **A wider sub-lease or sub-region**: a child lease that raises a cap, adds a zone or widens a window is refused, and so is a sub-grant that grows the region when it is checked against its parent's region.

## Run it

```bash
python examples/autonomous_vehicles/03_operating_domain.py
```

```text
1. operating domain verifies: True | zones: ['downtown', 'airport-loop']
2. clear afternoon in downtown: True
   fog bank: False | ['condition_out_of_domain: minVisibilityM 80 < 200']
   weather not observed: False | ['not_observed: conditions']
3. signed interval report: True | inDomain: True
   report edited after signing: False
4. yard grant verifies: True
   car at (120, 80, 0): True
   car at (650, 80, 0), out on the street: False
5. shift lease verifies: True
   15 m/s downtown: True
   12 m/s with pedestrians close: False
   airport loop tonight: False
```

## Good to know

- The same physical-scope check (`check_physical_action`) also works on its own credential (`build_physical_scope_credential`), for limits the car must respect at all times, independent of any shift.
- Time windows use the vehicle's local `HH:MM` clock. Pass `timeHm` from the car's own clock, never from a request.
- Positions in a geoscoped grant are metres in one frame. Use the same local frame for the grant and the position fix.
- These records are designed to support evidence for ODD monitoring as described in SAE J3016 and ISO 21448 (SOTIF). They do not by themselves certify a system.

Next: [Remote operation and the emergency stop](04-remote-operation.md). Back to the [index](README.md).
