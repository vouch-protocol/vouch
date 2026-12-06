# Lifecycle, wear and resale

A robotaxi runs for five years in a city fleet. Then it goes to a leasing company, then to a private buyer as an ordinary car with a driving assistant. Fifteen years after it left the factory, it ends up at a recycling yard.

Along the way its brakes wear, its sensors drift, its secure element is replaced once, and it changes hands three times.

Each of those moments changes what should be trusted: how hard the car may drive, who owns it, which key speaks for it, and whether it should be on the road at all. This guide shows each one as a signed record.

## Words used here

- **Wear attestation**: a record the car signs of its own condition as a wear level from 0 (as new) to 1 (fully worn), with optional metrics. Each record links to the one before by its signature.
- **Attenuation for wear**: a rule that scales the car's numeric limits down by its wear level. The result is always a valid narrowing of the original limits.
- **Ownership transfer**: a record signed by the current owner that passes the vehicle to a new owner. Transfers link into a chain.
- **Key rotation**: a record signed by the current key that names the next key. Rotations link into a key history.
- **Decommission**: a record from an authority, such as an authorised treatment facility, that retires the vehicle and states what happened to it.
- **Post-quantum proof**: a second signature with ML-DSA-44, a signature scheme designed to resist quantum computers, carried next to the Ed25519 signature. The two proofs are separate and each verifies on its own.

## Who signs and who verifies

| Record | Signs | Verifies |
| --- | --- | --- |
| Wear history | The car | The operator, a buyer, an insurer |
| Ownership transfers | Each selling owner | A buyer, a registry, a depot |
| Key rotations | The outgoing key | Anyone who knew the original key |
| Decommission | An authority the verifier recognises | Anyone the car tries to talk to |
| Post-quantum proof | The same signer as the classical proof | Verifiers that know the ML-DSA-44 key |

## Step by step

```python
import copy

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    SoftwareRootOfTrust,
    attenuate_for_wear,
    attenuates,
    build_decommission,
    build_key_rotation,
    build_ownership_transfer,
    build_wear_attestation,
    is_pq,
    mint_robot_identity,
    sign_pq,
    verify_custody_chain,
    verify_decommission,
    verify_key_history,
    verify_pq,
    verify_robot_credential,
    verify_wear_chain,
)


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())
```

**1. Record wear and narrow the limits.** `verify_wear_chain` checks every signature, the links and the time order. `attenuate_for_wear` scales caps down by the latest wear level, and `attenuates` confirms the result only narrows the original.

```python
car = new_signer()
car_key = {car.did: car.get_public_key_multikey()}

# 1. Wear history: each record links to the one before it by its proof.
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
ok, latest = verify_wear_chain([w1, w2], car_key)
print("1. wear history verifies:", ok, "| latest wear level:", latest["wearLevel"])
factory = {"maxSpeedMps": 30.0, "maxSpeedNearHumansMps": 10.0}
worn = attenuate_for_wear(factory, latest["wearLevel"])
print("   limits after wear:", worn, "| a valid narrowing:", attenuates(factory, worn))
rewritten = copy.deepcopy(w2)
rewritten["credentialSubject"]["wearLevel"] = 0.1
ok, _ = verify_wear_chain([w1, rewritten], car_key)
print("   wear level edited down before a sale:", ok)
```

**2. Pass ownership along.** `verify_custody_chain` starts from the original owner you name and checks that each transfer is signed by the owner at that point. It returns the owner at the end of the chain it was given. A registry or a depot that keeps every transfer it sees holds the newest one, so a buyer checks the seller's chain against that record before paying.

```python
# 2. Ownership: fleet -> leasing company -> private buyer.
fleet, lessor, buyer = new_signer(), new_signer(), new_signer()
t1 = build_ownership_transfer(fleet, robot_did=car.did, to_owner=lessor.did)
t2 = build_ownership_transfer(
    lessor, robot_did=car.did, to_owner=buyer.did, prev_transfer_id=t1["id"]
)
owner_keys = {s.did: s.get_public_key_multikey() for s in (fleet, lessor, buyer)}
ok, owner = verify_custody_chain(
    [t1, t2], owner_keys, robot_did=car.did, origin_owner=fleet.did
)
print(
    "2. ownership chain verifies:",
    ok,
    "| last owner in this chain is the buyer:",
    owner == buyer.did,
)
scammer = new_signer()
t_fake = build_ownership_transfer(
    scammer,
    robot_did=car.did,
    to_owner=scammer.did,
    from_owner=lessor.did,
    prev_transfer_id=t1["id"],
)
keys_with_scammer = dict(owner_keys, **{scammer.did: scammer.get_public_key_multikey()})
ok, _ = verify_custody_chain(
    [t1, t_fake], keys_with_scammer, robot_did=car.did, origin_owner=fleet.did
)
print("   a 'sale' signed by someone who never owned it:", ok)
```

**3. Rotate keys.** Each rotation is signed by the key it replaces. `verify_key_history` starts from the original key and refuses a fork or a cycle. A vehicle that rotates more than once uses a DID method whose key can change, such as did:web or did:webvh.

```python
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
```

**4. Retire the car.** `verify_decommission` checks the signature and, with `trusted_authorities`, that the authority is one you recognise. A verifier that sees a valid decommission refuses to trust the vehicle from then on.

```python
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
```

**5. Make long-lived records last.** `sign_pq` adds an ML-DSA-44 proof next to the Ed25519 proof. `verify_pq` requires both. `verify_robot_credential` accepts a classical credential or the proof set, so a fleet can move over gradually, and `migrate_to_pq` re-signs credentials already in the field.

```python
# 5. A 15-year credential carries an Ed25519 proof and an ML-DSA-44 proof.
identity = mint_robot_identity(
    car,
    SoftwareRootOfTrust(kind="TPM"),
    make="Example Motors",
    model="RT-1",
    serial="VIN-EXAMPLE-0001",
)
pq_identity = sign_pq(copy.deepcopy(identity), car)
ml_key = car.public_key_mldsa44()
print(
    "5. carries a post-quantum proof:",
    is_pq(pq_identity),
    "| both proofs verify:",
    verify_pq(pq_identity, car.get_public_key_multikey(), ml_key),
)
print(
    "   older classical credential still verifies:",
    verify_robot_credential(identity, car.get_public_key_multikey()),
)
tampered = copy.deepcopy(pq_identity)
tampered["credentialSubject"]["serial"] = "VIN-CLONED"
print(
    "   post-quantum credential with an edited serial:",
    verify_pq(tampered, car.get_public_key_multikey(), ml_key),
)
```

## How a forgery is refused

- **Wear edited down before a sale**: the record's signature breaks, and so does the link from the next record.
- **A sale signed by someone who never owned the car**: the chain fails at that link.
- **A rotation signed by a key that was never current**: the key history fails.
- **A scrappage record from an unknown facility**: refused by the allowlist.
- **An edited post-quantum credential**: both proofs break.

## Run it

```bash
python examples/autonomous_vehicles/10_lifecycle_wear_resale.py
```

```text
1. wear history verifies: True | latest wear level: 0.3
   limits after wear: {'maxSpeedMps': 21.0, 'maxSpeedNearHumansMps': 7.0} | a valid narrowing: True
   wear level edited down before a sale: False
2. ownership chain verifies: True | last owner in this chain is the buyer: True
   a 'sale' signed by someone who never owned it: False
3. key history verifies: True | current key is the third key: True
   rotation signed by a key that was never current: False
4. scrappage record verifies: True | disposition: recycled
   from a facility the verifier does not recognise: False
5. carries a post-quantum proof: True | both proofs verify: True
   older classical credential still verifies: True
   post-quantum credential with an edited serial: False
```

## Good to know

- At a sale, ask the car for a fresh wear attestation with a short `valid_seconds` and check it with `now=`. The buyer then sees the condition today, linked to the history.
- Ownership transfers and decommissions can be bound to a status list like any other credential, as in [Revocation while offline](09-offline-revocation.md).
- `SoftwareRootOfTrust` in the example stands in for the vehicle's secure element.

Next: [Passenger consent and privacy](11-passenger-consent.md). Back to the [index](README.md).
