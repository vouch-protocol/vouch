# Lifecycle, wear and resale

A robotaxi runs for five years in a city fleet. Then it goes to a leasing company, then to a private buyer as an ordinary car with driver assistance. Fifteen years after it left the factory, it ends up at a recycling yard.

Along the way its brakes wear, its sensors drift, its secure element is replaced once, and it changes hands three times.

Each of those moments changes what should be trusted: how hard the car may drive, who owns it, which key speaks for it, and whether it should be on the road at all. This guide shows each one as a signed record.

## Words used here

- **Wear attestation**: a record the car signs of its own condition as a wear level from 0 (as new) to 1 (fully worn), with optional metrics. Each record links to the one before by its signature.
- **Attenuation for wear**: a rule that scales the car's numeric limits down by its wear level. The result is always a valid narrowing of the original limits.
- **Ownership transfer**: a record signed by the current owner that passes the vehicle to a new owner. Transfers link into a chain.
- **Custody head**: a record the car signs naming the sale it now follows and its owner. A former owner no longer has the car, so it can't get a fresh one naming itself.
- **Challenge**: a one-time word the verifier makes up and asks the car to sign back, so the answer was made just now, for this verifier.
- **Key rotation**: a record signed by the current key that names the next key. Rotations link into a key history.
- **Decommission**: a record from an authority, such as an authorised treatment facility, that retires the vehicle and states what happened to it.
- **Post-quantum proof**: a second signature with ML-DSA-44, a signature scheme designed to resist quantum computers, carried next to the Ed25519 signature. The two proofs are separate and each verifies on its own.

## Who signs and who verifies

| Record | Signs | Verifies |
| --- | --- | --- |
| Wear history | The car | The operator, a buyer, an insurer |
| Ownership transfers | Each selling owner | A buyer, a registry, a depot |
| Custody head | The car | A buyer, a registry, a depot |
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
    build_ownership_head,
    build_decommission,
    build_key_rotation,
    build_ownership_transfer,
    build_wear_attestation,
    proof_reference,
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
```

**1. Record wear and narrow the limits.** `verify_wear_chain` checks every signature, the links and the time order. It also checks the history is whole at both ends: the first record starts it, and the newest one is fresh (no older than a day by default). At a sale, the buyer asks the car for a reading with the buyer's own challenge, so the newest record is made right then. `attenuate_for_wear` scales caps down by the latest wear level, and `attenuates` confirms the result only narrows the original. Every signature check in this guide now gets the signers' ML-DSA keys too.

```python
car = new_signer()
car_key = {car.did: car.get_public_key_multikey()}
# Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
car_mldsa = {car.did: car.public_key_mldsa_multikey()}

# 1. Wear history: each record links to the one before it by its proof.
#    The buyer asks the car for a fresh reading with its own challenge, so
#    the newest record is made in front of the buyer.
w1 = build_wear_attestation(car, robot_did=car.did, wear_level=0.05, metrics={"odometerKm": 12000})
w2 = build_wear_attestation(
    car,
    robot_did=car.did,
    wear_level=0.3,
    metrics={"odometerKm": 180000, "brakePadMm": 5},
    prev_proof=proof_reference(w1),
)
w3 = build_wear_attestation(
    car,
    robot_did=car.did,
    wear_level=0.45,
    metrics={"odometerKm": 240000, "brakePadMm": 3},
    prev_proof=proof_reference(w2),
    challenge="buyer-check-4821",
)
ok, latest = verify_wear_chain(
    [w1, w2, w3], car_key, challenge="buyer-check-4821", mldsa_keys=car_mldsa
)
print("1. wear history verifies:", ok, "| latest wear level:", latest["wearLevel"])
factory = {"maxSpeedMps": 30.0, "maxSpeedNearHumansMps": 10.0}
worn = attenuate_for_wear(factory, latest["wearLevel"])
print("   limits after wear:", worn, "| a valid narrowing:", attenuates(factory, worn))
rewritten = copy.deepcopy(w2)
rewritten["credentialSubject"]["wearLevel"] = 0.1
ok, _ = verify_wear_chain(
    [w1, rewritten, w3], car_key, challenge="buyer-check-4821", mldsa_keys=car_mldsa
)
print("   wear level edited down before a sale:", ok)
ok, _ = verify_wear_chain([w1, w2], car_key, challenge="buyer-check-4821", mldsa_keys=car_mldsa)
print("   history cut before the newest reading:", ok)
```

**2. Pass ownership along.** `verify_ownership_chain` starts from the original owner you name and checks that each transfer is signed by the owner at that point. Then it checks the car's own custody head: it must name the last sale and its buyer, be fresh, and carry the verifier's challenge. Only then does it name a current owner. To audit past sales alone, pass `history_only=True`; the result then names no current owner.

```python
# 2. Ownership: fleet -> leasing company -> private buyer. Each sale is
#    signed by the owner who sells, and the car itself signs which sale it
#    now follows (its custody head).
fleet, lessor, buyer = new_signer(), new_signer(), new_signer()
t1 = build_ownership_transfer(fleet, robot_did=car.did, to_owner=lessor.did)
t2 = build_ownership_transfer(
    lessor, robot_did=car.did, to_owner=buyer.did, prev_transfer_id=t1["id"]
)
owner_keys = {s.did: s.get_public_key_multikey() for s in (fleet, lessor, buyer)}
owner_mldsa = {s.did: s.public_key_mldsa_multikey() for s in (car, fleet, lessor, buyer)}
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
    mldsa_keys=owner_mldsa,
)
print("2. ownership verifies:", ok, "| the car confirms the buyer owns it:", owner == buyer.did)
ok, _ = verify_ownership_chain(
    [t1],
    owner_keys,
    robot_did=car.did,
    origin_owner=fleet.did,
    custody_head=head,
    challenge="reg-77",
    mldsa_keys=owner_mldsa,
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
scammer_mldsa = {scammer.did: scammer.public_key_mldsa_multikey()}
ok, _ = verify_ownership_chain(
    [t1, t_fake],
    keys_with_scammer,
    robot_did=car.did,
    origin_owner=fleet.did,
    history_only=True,
    mldsa_keys=dict(owner_mldsa, **scammer_mldsa),
)
print("   a 'sale' signed by someone who never owned it:", ok)
```

**3. Rotate keys.** Each rotation is signed by the key it replaces. `verify_key_history` starts from the original key and refuses a fork or a cycle. A vehicle that rotates more than once uses a DID method whose key can change, such as did:web or did:webvh.

```python
# 3. Key rotation, for example after a secure-element replacement. Repeated
#    rotation needs a DID whose key can change, such as did:web.
car_did = "did:web:car-0001.fleet.example"
keys = [generate_identity(domain="car-0001.fleet.example") for _ in range(3)]
# The car keeps one ML-DSA key while its Ed25519 key rotates.
ml_pair = keys[0].mldsa_keypair()
k1, k2, k3 = (
    Signer(private_key=k.private_key_jwk, did=car_did, mldsa_keypair=ml_pair) for k in keys
)
rotation_mldsa = {car_did: k1.public_key_mldsa_multikey()}
r1 = build_key_rotation(
    k1, robot_did=car_did, new_key_multibase=k2.get_public_key_multikey(), reason="ecu-replaced"
)
r2 = build_key_rotation(
    k2, robot_did=car_did, new_key_multibase=k3.get_public_key_multikey(), reason="scheduled"
)
ok, current = verify_key_history(
    [r1, r2], k1.get_public_key_multikey(), robot_did=car_did, mldsa_keys=rotation_mldsa
)
print(
    "3. key history verifies:",
    ok,
    "| current key is the third key:",
    current == k3.get_public_key_multikey(),
)
rogue_kp = generate_identity(domain="car-0001.fleet.example")
rogue = Signer(
    private_key=rogue_kp.private_key_jwk, did=car_did, mldsa_keypair=rogue_kp.mldsa_keypair()
)
r_bad = build_key_rotation(
    rogue, robot_did=car_did, new_key_multibase=rogue.get_public_key_multikey()
)
ok, _ = verify_key_history(
    [r1, r_bad], k1.get_public_key_multikey(), robot_did=car_did, mldsa_keys=rotation_mldsa
)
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
facility_mldsa = {facility.did: facility.public_key_mldsa_multikey()}
ok, sub = verify_decommission(
    scrap,
    facility_key,
    trusted_authorities={facility.did},
    robot_did=car.did,
    mldsa_keys=facility_mldsa,
)
print("4. scrappage record verifies:", ok, "| disposition:", sub["finalDisposition"])
ok, _ = verify_decommission(
    scrap,
    facility_key,
    trusted_authorities={new_signer().did},
    robot_did=car.did,
    mldsa_keys=facility_mldsa,
)
print("   from a facility the verifier does not recognise:", ok)
```

**5. Make long-lived records last.** `sign_robot_post_quantum` adds an ML-DSA-44 proof next to the Ed25519 proof. `verify_robot_post_quantum` requires both. `verify_robot_credential` asks for both proofs, and takes an older classical credential only with `require_post_quantum=False`, so a fleet can move over gradually, and `migrate_to_post_quantum` re-signs credentials already in the field.

```python
# 5. A 15-year credential carries an Ed25519 proof and an ML-DSA-44 proof.
identity = mint_robot_identity(
    car,
    SoftwareRootOfTrust(kind="TPM"),
    make="Example Motors",
    model="RT-1",
    serial="VIN-EXAMPLE-0001",
    post_quantum=False,  # stands for a credential issued before ML-DSA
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
```

## How a forgery is refused

- **Wear edited down before a sale**: the record's signature breaks, and so does the link from the next record.
- **A history cut before its newest, highest reading**: refused, because the newest record left does not carry the buyer's challenge. Without a challenge, it is refused once that record is more than a day old.
- **A former owner showing the chain cut at its own purchase**: refused, because the car's custody head names the later sale.
- **A sale signed by someone who never owned the car**: the chain fails at that link.
- **A rotation signed by a key that was never current**: the key history fails.
- **A scrappage record from an unknown facility**: refused by the allowlist.
- **An edited post-quantum credential**: both proofs break.

## Run it

```bash
python examples/autonomous_vehicles/10_lifecycle_wear_resale.py
```

```text
1. wear history verifies: True | latest wear level: 0.45
   limits after wear: {'maxSpeedMps': 16.5, 'maxSpeedNearHumansMps': 5.5} | a valid narrowing: True
   wear level edited down before a sale: False
   history cut before the newest reading: False
2. ownership verifies: True | the car confirms the buyer owns it: True
   the leasing company shows the chain cut at itself: False
   a 'sale' signed by someone who never owned it: False
3. key history verifies: True | current key is the third key: True
   rotation signed by a key that was never current: False
4. scrappage record verifies: True | disposition: recycled
   from a facility the verifier does not recognise: False
5. carries a post-quantum proof: True | both proofs verify: True
   older classical credential verifies once the verifier opts out: True
   post-quantum credential with an edited serial: False
```

## Good to know

- Pick the challenge yourself, fresh for each check, and pass the same value to the verify call. `max_age_seconds` sets how fresh the newest reading or custody head must be.
- The car signs a new custody head when it accepts a sale, and again whenever someone asks with a challenge.
- Ownership transfers and decommissions can be bound to a status list like any other credential, as in [Revocation while offline](09-offline-revocation.md).
- `SoftwareRootOfTrust` in the example stands in for the vehicle's secure element.

Next: [Passenger consent and privacy](11-passenger-consent.md). Back to the [index](README.md).
