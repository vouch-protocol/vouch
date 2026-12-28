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

{{code:07_depot_charging_delivery.py|from datetime import|def main}}

**1. Grant access and decide at the device.** `authorize_access` checks the operator's grant, the vehicle's request, that the operation is allowed, that the moment is inside the window and that the request is fresh (60 seconds by default). It records the nonce, so the same request works once. `attenuates_grant` checks that a sub-grant only narrows operations, zone and window.

{{code:07_depot_charging_delivery.py|depot = new_signer()|# 2. A parcel}}

**2. Record the parcel's journey.** Each hop has a release signed by the party handing over and a handoff signed by the party taking over. `verify_handoff_chain` walks the hops from the origin you name and returns the current holder. `locate_condition_change` finds the first hop where the recorded condition changed and names who held the parcel then.

{{code:07_depot_charging_delivery.py|# 2. A parcel|# 3. The robot}}

**3. Hand over to the customer.** The robot signs the force and speed at release, and the verifier recomputes whether that was inside the near-people envelope. The customer signs a receipt bound to that one handover.

{{code:07_depot_charging_delivery.py|# 3. The robot|if __name__}}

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

{{output:07_depot_charging_delivery.py}}

## Good to know

- Keep the device's replay memory for at least the request lifetime plus clock skew, so a request cannot come back after a restart.
- Check the custody chain with `verify_handoff_chain` before trusting `locate_condition_change`, which only compares the records it is given.
- Payment for the charge is a separate step. See [The in-car AI assistant](12-in-car-assistant.md) for budgets.
- `holder_at` returns who held the parcel at any moment the chain covers.

Next: [Event data recorder and safety record](08-event-recorder-and-safety-record.md). Back to the [index](README.md).
