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

{{code:03_operating_domain.py|from vouch import|def main}}

**1. The operator signs the domain.** `verify_odd_credential` checks the operator's signature, the validity window, that the domain is for this car, and that the operator is one you trust.

{{code:03_operating_domain.py|fleet = new_signer()|# 2. Before each trip}}

**2. Check what the car observes.** `check_in_domain` compares observations against the domain and returns a reason for every dimension that is out. It fails closed: a dimension the domain limits but nobody observed is out of domain (`not_observed`), and a dimension the checker does not know (a misspelt key, say) is out too, because a limit that is silently ignored limits nothing.

{{code:03_operating_domain.py|# 2. Before each trip|# 3. The car signs}}

**3. The car signs an interval report.** The verifier passes the approved domain and the check is run again over the car's own reported observations, so the car cannot claim "in domain" when its numbers say otherwise.

{{code:03_operating_domain.py|# 3. The car signs|# 4. Geofenced}}

**4. Tie authority to a place.** Here the operator lets the car reposition itself driverless only inside the depot yard, for one shift. The grant also carries a 4 m/s speed cap in its `physicalScope` for the car's controller to hold. `geoscope_permits` is evaluated against the car's own position fix at each action. When you check a sub-grant, pass the parent's region as `parent_region`, and a sub-grant that does not fit inside it is refused (`region_attenuates`).

{{code:03_operating_domain.py|# 4. Geofenced|# 5. Tonight}}

**5. Give the car tonight's shift.** The lease is checked on the car: signature, time window, and whether the proposed action fits. `lease_permits` re-checks the lease every time it is asked. Leases can be chained (operator to depot to car) and each link may only narrow the one above (`verify_lease_chain`).

{{code:03_operating_domain.py|# 5. Tonight|if __name__}}

## How a forgery is refused

- **Edited interval report**: changing the observed zones after signing breaks the car's signature.
- **A false "in domain" verdict**: the verifier recomputes the verdict from the domain it holds, so a report that says `inDomain: true` over out-of-domain observations does not verify.
- **A domain from someone else**: `trusted_operators` limits domains to operators you name.
- **A wider sub-lease or sub-region**: a child lease that raises a cap, adds a zone or widens a window is refused, and so is a sub-grant that grows the region when it is checked against its parent's region.

## Run it

```bash
python examples/autonomous_vehicles/03_operating_domain.py
```

{{output:03_operating_domain.py}}

## Good to know

- The same physical-scope check (`check_physical_action`) also works on its own credential (`build_physical_scope_credential`), for limits the car must respect at all times, independent of any shift.
- Time windows use the vehicle's local `HH:MM` clock. Pass `timeHm` from the car's own clock, never from a request.
- Positions in a geoscoped grant are metres in one frame. Use the same local frame for the grant and the position fix.
- These records are designed to support evidence for ODD monitoring as described in SAE J3016 and ISO 21448 (SOTIF). They do not by themselves certify a system.

Next: [Remote operation and the emergency stop](04-remote-operation.md). Back to the [index](README.md).
