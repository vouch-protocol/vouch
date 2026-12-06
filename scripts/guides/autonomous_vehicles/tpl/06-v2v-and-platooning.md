# Vehicle-to-vehicle trust and platooning

Two autonomous trucks from different fleets meet on the motorway. Driving close together in a line (a platoon) saves a lot of fuel, but only if each truck trusts what the one in front tells it about braking.

They have never met. Neither fleet runs the other's servers.

Further down the road, three cars see the same stalled van and broadcast a warning. A fourth car broadcasts something very different. Who do you believe?

This guide shows how two vehicles agree a limited session with no broker, how a platoon's members and its group actions are signed, how cars cross-check each other's reports, and how a misbehaving vehicle is quarantined locally.

## Words used here

- **V2V / V2X**: vehicle-to-vehicle and vehicle-to-everything messages: between vehicles, and with roadside units and infrastructure.
- **Handshake**: three signed messages (HELLO, ACCEPT, CONFIRM). The session scope is the intersection of what both sides offer, never the union.
- **Trust policy**: the list of did:web domains a vehicle will accept a HELLO from.
- **Platoon coordinator**: the party (a lead truck or a platooning service) that admits members and records group actions.
- **Perception claim**: a signed value one vehicle reports about a shared scene, such as the distance to a hazard.
- **Distress attestation**: a signed report by one vehicle that another is misbehaving, with a pointer to its evidence.
- **Epoch**: a counter that the network advances, used here instead of wall-clock time.

## Who signs and who verifies

| Record | Signs | Verifies |
| --- | --- | --- |
| HELLO, ACCEPT, CONFIRM | Each truck, in turn | The other truck |
| Platoon membership | The coordinator | Any member, any roadside unit |
| Group manoeuvre | The coordinator | Anyone, against the memberships |
| Hazard reports | Each car | Every car receiving them |
| Distress reports | Each car | Every car deciding whether to quarantine |

## Step by step

{{code:06_v2v_and_platooning.py|from vouch import|def main}}

**1. Agree a bounded session.** Truck B signs an ACCEPT only if truck A's HELLO verifies and its domain passes B's trust policy. The ACCEPT must be fresh (at most 300 seconds old) and the session lasts at most an hour.

{{code:06_v2v_and_platooning.py|# 1. Two trucks|# 2. Is the peer}}

**2. Check the peer is where it says.** A captured message can be replayed from far away. `check_presence` compares the range the truck's own sensor measured with the distance implied by the peer's claimed position. `build_presence_attestation` signs that check, bound to a handshake nonce.

{{code:06_v2v_and_platooning.py|# 2. Is the peer|# 3. Platoon}}

**3. Sign membership and group actions.** The coordinator admits each truck with a role, and signs each group manoeuvre with its participants. `verify_collective_action` checks every participant holds a membership in the same platoon, from the same coordinator, valid at the time of the action, and names any that do not.

{{code:06_v2v_and_platooning.py|# 3. Platoon|# 4. Three cars}}

**4. Cross-check hazard reports.** Each report counts for the vehicle that signed it. A vehicle is corroborated when at least `threshold` other signers agree within the tolerance; otherwise it is flagged. A vehicle that signs two different values is flagged too.

{{code:06_v2v_and_platooning.py|# 4. Three cars|# 5. Peers sign}}

**5. Quarantine a misbehaving vehicle locally.** `is_quarantined` is true when at least `threshold` distinct members signed distress reports against the target within an epoch window. The quarantine lapses on its own once the reports age out of the window.

{{code:06_v2v_and_platooning.py|# 5. Peers sign|if __name__}}

## How a forgery is refused

- **A truck from an untrusted domain**: the responder refuses to sign an ACCEPT.
- **A widened session**: the scope is the intersection of both offers, so neither side can grant itself more.
- **A replayed message from far away**: the measured range does not match the claimed position.
- **A participant who was never admitted**: named in the result, and the group action fails.
- **One vehicle reporting three times**: it counts once, so it cannot reach the quarantine threshold alone.

## Run it

```bash
python examples/autonomous_vehicles/06_v2v_and_platooning.py
```

{{output:06_v2v_and_platooning.py}}

## Good to know

- Quarantine assumes fewer than `threshold` of the members are dishonest. Choose the threshold for the group size you expect.
- `node_standing` gives a decaying standing score from signed peer interactions, for vehicles that meet often.
- These are signed message formats and verifier checks. They are designed to sit above the vehicle's radio stack and its existing message security, such as IEEE 1609.2 or ETSI ITS security.

Next: [Depot access, charging and parcel delivery](07-depot-charging-delivery.md). Back to the [index](README.md).
