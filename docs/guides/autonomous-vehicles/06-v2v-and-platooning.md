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

```python
from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    TrustPolicy,
    build_accept,
    build_collective_action,
    build_confirm,
    build_distress_attestation,
    build_hello,
    build_perception_claim,
    build_swarm_membership,
    check_presence,
    cross_check_perception,
    is_quarantined,
    verify_accept,
    verify_collective_action,
    verify_confirm,
)


def did_web(domain: str) -> Signer:
    return Signer.from_keypair(generate_identity(domain))


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())


def key_of(*signers: Signer) -> dict:
    return {s.did: s.get_public_key_multikey() for s in signers}


def mldsa_of(*signers: Signer) -> dict:
    # Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
    return {s.did: s.public_key_mldsa_multikey() for s in signers}
```

**1. Agree a bounded session.** Truck B signs an ACCEPT only if truck A's HELLO verifies and its domain passes B's trust policy. The ACCEPT must be fresh (at most 300 seconds old) and the session lasts at most an hour. Every signature check in this guide now gets the signers' ML-DSA keys too.

```python
# 1. Two trucks from different fleets agree a bounded session.
truck_a = did_web("truck-a.fleet-one.example")
truck_b = did_web("truck-b.fleet-two.example")
hello = build_hello(
    truck_a,
    proposed_scope=["platoon-follow", "share-hazards", "share-route"],
    peer_did=truck_b.did,
)
policy = TrustPolicy(trusted_domains={"truck-a.fleet-one.example"})
accept = build_accept(
    truck_b,
    hello=hello,
    hello_public_key=key_of(truck_a),
    policy=policy,
    offered_scope=["platoon-follow", "share-hazards"],
    mldsa_keys=mldsa_of(truck_a),
)
ok, session = verify_accept(
    accept,
    key_of(truck_b),
    hello=hello,
    expected_nonce=hello["nonce"],
    mldsa_keys=mldsa_of(truck_b),
)
confirm = build_confirm(truck_a, session=session)
print("1. session agreed:", ok, "| scope:", session.scope)
print(
    "   confirm verifies:",
    verify_confirm(confirm, key_of(truck_a), accept=accept, mldsa_keys=mldsa_of(truck_a)),
)

stranger = did_web("unknown.example")
hello_x = build_hello(stranger, proposed_scope=["platoon-follow"], peer_did=truck_b.did)
try:
    build_accept(
        truck_b,
        hello=hello_x,
        hello_public_key=key_of(stranger),
        policy=policy,
        offered_scope=["platoon-follow"],
        mldsa_keys=mldsa_of(stranger),
    )
    print("   truck from an untrusted domain: accepted")
except Exception as exc:  # the responder refuses to sign an ACCEPT
    print("   truck from an untrusted domain: refused |", type(exc).__name__)
```

**2. Check the peer is where it says.** A captured message can be replayed from far away. `check_presence` compares the range the truck's own sensor measured with the distance implied by the peer's claimed position. `build_presence_attestation` signs that check, bound to a handshake nonce.

```python
# 2. Is the peer really where it says? Truck A's radar measured 15.3 m.
ok, residual = check_presence(
    verifier_position=[0.0, 0.0, 0.0],
    claimed_peer_position=[-15.0, 0.0, 0.0],
    measured_range_m=15.3,
    tolerance_m=1.0,
)
print("2. peer claims 15 m behind, radar agrees:", ok)
ok, residual = check_presence(
    verifier_position=[0.0, 0.0, 0.0],
    claimed_peer_position=[-2000.0, 0.0, 0.0],
    measured_range_m=15.3,
    tolerance_m=1.0,
)
print("   relayed message claiming 2 km away:", ok, "| off by (m):", round(residual))
```

**3. Sign membership and group actions.** The coordinator admits each truck with a role, and signs each group manoeuvre with its participants. `verify_collective_action` checks every participant holds a membership in the same platoon, from the same coordinator, valid at the time of the action, and names any that do not.

```python
# 3. Platoon membership and a group manoeuvre, signed by the coordinator.
coordinator = new_signer()
members = [new_signer() for _ in range(3)]
memberships = [
    build_swarm_membership(
        coordinator, swarm_id="platoon-I80-0612", robot_did=m.did, role=role, valid_seconds=7200
    )
    for m, role in zip(members, ["lead", "follower", "follower"])
]
brake = build_collective_action(
    coordinator,
    swarm_id="platoon-I80-0612",
    action="coordinated-brake-to-60kph",
    participants=[m.did for m in members],
)
ok, unverified = verify_collective_action(
    brake, key_of(coordinator), memberships=memberships, mldsa_keys=mldsa_of(coordinator)
)
print(
    "3. group brake attributed to admitted members:",
    ok,
    "| without membership:",
    len(unverified),
)
outsider = new_signer()
padded = build_collective_action(
    coordinator,
    swarm_id="platoon-I80-0612",
    action="coordinated-brake-to-60kph",
    participants=[m.did for m in members] + [outsider.did],
)
ok, unverified = verify_collective_action(
    padded, key_of(coordinator), memberships=memberships, mldsa_keys=mldsa_of(coordinator)
)
print("   a participant who was never admitted:", ok, "| named:", unverified == [outsider.did])
```

**4. Cross-check hazard reports.** Each report counts for the vehicle that signed it. A vehicle is corroborated when at least `threshold` other signers agree within the tolerance; otherwise it is flagged. A vehicle that signs two different values is flagged too.

```python
# 4. Three cars report the distance to a stalled vehicle. One lies.
cars = [new_signer() for _ in range(4)]
readings = [52.1, 51.8, 52.4, 12.0]
claims = [
    build_perception_claim(
        c, scene_nonce="hazard-A12-km34", feature="stalled_vehicle_range_m", value=v, epoch=900
    )
    for c, v in zip(cars, readings)
]
verdict = cross_check_perception(
    claims, tolerance=1.0, threshold=2, public_keys=key_of(*cars), mldsa_keys=mldsa_of(*cars)
)
liar_flagged = verdict["flagged"] == [cars[3].did]
print(
    "4. corroborated reports:",
    len(verdict["corroborated"]),
    "| the outlier flagged:",
    liar_flagged,
)
```

**5. Quarantine a misbehaving vehicle locally.** `is_quarantined` is true when at least `threshold` distinct members signed distress reports against the target within an epoch window. The quarantine lapses on its own once the reports age out of the window.

```python
# 5. Peers sign distress reports against a vehicle broadcasting false hazards.
rogue = new_signer()
reports = [
    build_distress_attestation(
        c,
        target_did=rogue.did,
        reason="false-hazard-broadcast",
        evidence_ref=f"log-{i}",
        epoch=901,
    )
    for i, c in enumerate(cars[:3])
]
member_set = {c.did for c in cars}
q = is_quarantined(
    reports,
    target_did=rogue.did,
    threshold=3,
    member_dids=member_set,
    window=(895, 905),
    public_keys=key_of(*cars),
    mldsa_keys=mldsa_of(*cars),
)
print("5. three peers report the rogue, quarantined:", q)
q = is_quarantined(
    reports[:1] * 3,
    target_did=rogue.did,
    threshold=3,
    member_dids=member_set,
    window=(895, 905),
    public_keys=key_of(*cars),
    mldsa_keys=mldsa_of(*cars),
)
print("   one peer sends its report three times:", q)
q = is_quarantined(
    reports,
    target_did=rogue.did,
    threshold=3,
    member_dids=member_set,
    window=(950, 960),
    public_keys=key_of(*cars),
    mldsa_keys=mldsa_of(*cars),
)
print("   same reports after the window has passed:", q)
```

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

```text
1. session agreed: True | scope: ['platoon-follow', 'share-hazards']
   confirm verifies: True
   truck from an untrusted domain: refused | HandshakeError
2. peer claims 15 m behind, radar agrees: True
   relayed message claiming 2 km away: False | off by (m): 1985
3. group brake attributed to admitted members: True | without membership: 0
   a participant who was never admitted: False | named: True
4. corroborated reports: 3 | the outlier flagged: True
5. three peers report the rogue, quarantined: True
   one peer sends its report three times: False
   same reports after the window has passed: False
```

## Good to know

- Quarantine assumes fewer than `threshold` of the members are dishonest. Choose the threshold for the group size you expect.
- `node_standing` gives a decaying standing score from signed peer interactions, for vehicles that meet often.
- These are signed message formats and verifier checks. They are designed to sit above the vehicle's radio stack and its existing message security, such as IEEE 1609.2 or ETSI ITS security.

Next: [Depot access, charging and parcel delivery](07-depot-charging-delivery.md). Back to the [index](README.md).
