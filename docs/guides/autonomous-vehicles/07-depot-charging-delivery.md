# Depot access, charging and parcel delivery

It is 2 a.m. A robotaxi finishes its last ride and heads back to the depot. The gate has to decide whether to open. Then a charger has to decide whether to start.

The depot's network link is down for maintenance, again.

Across town, a delivery van hands a parcel to a small pavement robot, which carries it the last hundred metres to a customer. When the parcel arrives crushed, who had it when it got damaged?

This guide shows how an operator grants a vehicle the right to use a gate or a charger, decided at the device with no network call, and how a parcel's journey becomes a signed chain of custody that ends in a signed receipt.

## Words used here

- **Access grant**: a signed permission from an operator naming a vehicle, a resource (a gate, a charger bay), the operations allowed on it, an optional zone and a time window.
- **Access request**: a signed request from the vehicle for one operation on one resource, with a fresh nonce (a one-time random value).
- **Replay memory**: the set of nonces a device has already accepted, so a recorded request cannot be played back.
- **Custody handoff**: a signed record that one party took a parcel from another, optionally noting its condition. The receiver signs it; the releaser signs a matching release.
- **Human handover**: a record, signed by the robot, of handing an object to a person, with the force and speed at that moment and whether they stayed inside the near-people limits.

## Who signs and who verifies

| Record | Signs | Verifies |
| --- | --- | --- |
| Access grant | The depot operator | The gate or charger, offline |
| Access request | The vehicle | The gate or charger, offline |
| Release and handoff | The party giving up the parcel, and the party taking it | The sender, the customer, an insurer |
| Handover and receipt | The robot, then the customer | Both, and anyone they show it to |

## Step by step

```python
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
```

**1. Grant access and decide at the device.** `authorize_access` checks the operator's grant, the vehicle's request, that the operation is allowed, that the moment is inside the window and that the request is fresh (60 seconds by default). It records the nonce, so the same request works once. `attenuates_grant` checks that a sub-grant only narrows operations, zone and window. Every signature check in this guide now gets the signers' ML-DSA keys too.

```python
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
req = build_access_request(car, robot_did=car.did, resource="depot-7/gate-north", operation="open")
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
```

**2. Record the parcel's journey.** Each hop has a release signed by the party handing over and a handoff signed by the party taking over. `verify_handoff_chain` walks the hops from the origin you name and returns the current holder. `locate_condition_change` finds the first hop where the recorded condition changed and names who held the parcel then.

```python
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
```

**3. Hand over to the customer.** The robot signs the force and speed at release, and the verifier recomputes whether that was inside the near-people envelope. The customer signs a receipt bound to that one handover.

```python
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
ok, sub = verify_human_handover(handover, key_of(robot), scope=envelope, mldsa_keys=mldsa_of(robot))
print("3. handover verifies:", ok, "| inside the envelope:", sub["inEnvelope"])
ack = build_handover_ack(customer, recipient_did=customer.did, handover=handover)
ok, _ = verify_handover_ack(ack, key_of(customer), handover=handover, mldsa_keys=mldsa_of(customer))
print("   customer's signed receipt:", ok)
handover["credentialSubject"]["forceN"] = 2.0
ok, _ = verify_human_handover(handover, key_of(robot), scope=envelope, mldsa_keys=mldsa_of(robot))
print("   handover record edited afterwards:", ok)
```

## How a forgery is refused

- **A replayed request**: refused with `request was already used (replay)`.
- **An operation that was not granted**: refused with `operation not permitted by the grant`.
- **A different car presenting this car's grant**: the grant names the car it was issued to, and the request must be signed by that car.
- **A chain with a hop cut out**: the chain no longer starts from the origin you named, so it fails.
- **An edited handover record**: the robot's signature breaks.

## Run it

```bash
python examples/autonomous_vehicles/07_depot_charging_delivery.py
```

```text
1. gate opens for the car: True
   same request replayed by a recorder: False | ['request was already used (replay)']
   charger starts: True
   car asks for an operation it was not granted: False | ['operation not permitted by the grant']
   a different car presents this car's grant: False
   sub-grant that narrows: True
   sub-grant that adds an operation: False
2. custody chain verifies: True | holder now is the robot: True
   condition changed from 'sealed' to 'box crushed' | while the van held it: True
   chain with the first hop cut out: False
3. handover verifies: True | inside the envelope: True
   customer's signed receipt: True
   handover record edited afterwards: False
```

## Good to know

- Keep the device's replay memory for at least the request lifetime plus clock skew, so a request cannot come back after a restart.
- Check the custody chain with `verify_handoff_chain` before trusting `locate_condition_change`, which only compares the records it is given.
- Payment for the charge is a separate step. See [The in-car AI assistant](12-in-car-assistant.md) for budgets.
- `holder_at` returns who held the parcel at any moment the chain covers.

Next: [Event data recorder and safety record](08-event-recorder-and-safety-record.md). Back to the [index](README.md).
