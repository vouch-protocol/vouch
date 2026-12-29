# Vehicle identity and the manufacturer root of trust

A robotaxi pulls up and the app says "your car is here". A traffic officer stops a driverless truck at a checkpoint. A depot gate is asked to open for a car it has never seen.

Each of them is asking the same question: is this really the vehicle it claims to be, and who stands behind it?

A licence plate can be copied. A software key sitting in a config file can be copied too, and then a cloned car looks exactly like the original. This guide shows how a vehicle proves who it is in a way a copy cannot repeat, and how anyone can check it offline.

## Words used here

- **DID (decentralized identifier)**: a name for the vehicle, like `did:key:z6Mk...`, that comes with a public key. Anyone holding the DID can check the vehicle's signatures.
- **Credential**: a signed statement in the Verifiable Credentials format. Here every credential carries two signatures over its canonical bytes, Ed25519 and post-quantum ML-DSA, and every check gets the signer's ML-DSA key too.
- **Secure element**: a tamper-resistant chip in the vehicle (a TPM, a hardware security module or an automotive security chip) that holds a key which never leaves it.
- **Trust anchor**: the one key a verifier pins in advance and trusts. Everything else is checked back to it.
- **Recognized issuer**: a manufacturer that the trust anchor has signed off as allowed to issue vehicle identities.
- **Passport**: a compact signed summary of the vehicle that fits in a QR code or NFC tag and verifies with no network.

## Who signs and who verifies

| Step | Signs | Verifies |
| --- | --- | --- |
| Hardware binding | The vehicle's secure element signs "this key belongs to this DID" | Anyone with the vehicle's credential |
| Vehicle identity | The vehicle signs its own identity credential | Anyone |
| Manufacturer vouching | The manufacturer signs make, model, serial (VIN), the vehicle key and the secure-element key | A verifier that pins the trust anchor |
| Recognition | The trust anchor signs that the manufacturer may issue vehicle identities | The same verifier |
| Passport | The fleet operator (or the vehicle) signs a short status summary | Riders, officers, gates, first responders |

## Step by step

The example uses fresh keys for everyone. In a real vehicle the identity key is generated inside the secure element.

```python
import copy

from vouch import Signer, generate_identity
from vouch.identity.root_of_trust import build_recognized_issuer
from vouch.profiles.robotics import (
    ACTION_ISSUE_ROBOT_IDENTITY,
    SoftwareRootOfTrust,
    build_passport,
    build_robot_identity_credential,
    encode_passport,
    mint_robot_identity,
    verify_passport,
    verify_robot_identity,
    verify_robot_identity_chain,
)


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())
```

**1. Bind the vehicle key to its secure element.** The secure element signs the canonical bytes of `{"key": <vehicle key>, "robotDid": <vehicle DID>}`. The credential carries that signature next to the secure element's own public key, so verification checks two independent signatures. `SoftwareRootOfTrust` is the development stand-in; a production vehicle implements the `HardwareRootOfTrust` interface over its real chip.

```python
anchor = new_signer()  # the trust anchor a verifier pins
maker = new_signer()  # the vehicle manufacturer
fleet = new_signer()  # the robotaxi fleet operator
car = new_signer()  # the vehicle's own identity key

# The anchor recognizes the manufacturer as allowed to issue vehicle identities.
recognized = build_recognized_issuer(
    anchor, issuer_did=maker.did, recognized_actions=[ACTION_ISSUE_ROBOT_IDENTITY]
)

# The car binds its key to its secure element. SoftwareRootOfTrust stands in
# for the TPM or hardware security module in this example.
secure_element = SoftwareRootOfTrust(kind="TPM")
hw_cred = mint_robot_identity(
    car, secure_element, make="Example Motors", model="RT-1", serial="VIN-EXAMPLE-0001"
)
# Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
car_mldsa = {car.did: car.public_key_mldsa_multikey()}
ok, subject = verify_robot_identity(
    hw_cred, {car.did: car.get_public_key_multikey()}, mldsa_keys=car_mldsa
)
print("1. key bound to the secure element:", ok, "| root kind:", subject["hardwareRoot"]["kind"])
```

**2. The manufacturer vouches for the vehicle, and a pinned anchor recognizes the manufacturer.** `verify_robot_identity_chain` walks from the one trust anchor you pinned, to the manufacturer it recognized, to the vehicle. It also checks that the vehicle's own credential names the same DID and key, and that the secure-element signature comes from the exact chip the manufacturer named. Only then is `hardware_rooted` set.

```python
# The manufacturer vouches for this car, its key and its secure element.
maker_cred = build_robot_identity_credential(
    maker,
    robot_did=car.did,
    hardware_key_multibase=car.get_public_key_multikey(),
    attributes={"make": "Example Motors", "model": "RT-1", "serial": "VIN-EXAMPLE-0001"},
    hardware_root_key_multibase=secure_element.public_key_multibase(),
)
# A did:key names the Ed25519 key alone, so the verifier pins each ML-DSA key,
# as it pins the anchor.
mldsa_keys = {s.did: s.public_key_mldsa_multikey() for s in (anchor, maker, car)}
result = verify_robot_identity_chain(
    maker_cred,
    recognized,
    hw_cred,
    trusted_root=anchor.did,
    robot_public_key=car.get_public_key_multikey(),
    mldsa_keys=mldsa_keys,
)
print(
    "2. chain from the pinned anchor:",
    result.ok,
    "| hardware rooted:",
    result.hardware_rooted,
    "| model:",
    result.attributes["model"],
)

# A verifier that pins a different anchor refuses the same chain.
other_anchor = new_signer()
wrong = verify_robot_identity_chain(
    maker_cred,
    recognized,
    hw_cred,
    trusted_root=other_anchor.did,
    robot_public_key=car.get_public_key_multikey(),
    mldsa_keys=mldsa_keys,
)
print("   pinned a different anchor:", wrong.ok, "| reason:", wrong.reason)

# A clone: an attacker copies the car's credential but holds another key.
clone = new_signer()
cloned = verify_robot_identity_chain(
    maker_cred,
    recognized,
    hw_cred,
    trusted_root=anchor.did,
    robot_public_key=clone.get_public_key_multikey(),
    mldsa_keys=mldsa_keys,
)
print("   clone with another key:", cloned.ok, "| reason:", cloned.reason)
```

**3. Put a passport on the vehicle.** The fleet operator signs a short summary: make, model, operator, what the vehicle may do, a certification reference and a status of `active`, `suspended` or `decommissioned`. `encode_passport` turns it into a `vouch-passport:` URI for a QR code. A scanner verifies it with no network call. A suspended vehicle still verifies, with its status shown, so the scanner can refuse to ride or cooperate.

```python
# 3. A passport for the windscreen QR code, signed by the fleet operator.
passport = build_passport(
    fleet,
    robot_did=car.did,
    make="Example Motors",
    model="RT-1",
    owner=fleet.did,
    authorized_actions=["carry-passengers", "public-roads"],
    certification="example-type-approval-ref",
    valid_seconds=30 * 24 * 3600,
)
uri = encode_passport(passport)
fleet_key = {fleet.did: fleet.get_public_key_multikey()}
fleet_mldsa = {fleet.did: fleet.public_key_mldsa_multikey()}
ok, summary = verify_passport(uri, fleet_key, trusted_issuers={fleet.did}, mldsa_keys=fleet_mldsa)
print("3. passport scan:", ok, "| status:", summary["status"], "| URI prefix:", uri[:15])

forged = copy.deepcopy(passport)
forged["credentialSubject"]["authorizedActions"].append("emergency-vehicle")
ok, _ = verify_passport(forged, fleet_key, trusted_issuers={fleet.did}, mldsa_keys=fleet_mldsa)
print("   passport with an added permission:", ok)

suspended = build_passport(
    fleet,
    robot_did=car.did,
    make="Example Motors",
    model="RT-1",
    owner=fleet.did,
    authorized_actions=["carry-passengers"],
    status="suspended",
    valid_seconds=3600,
)
ok, summary = verify_passport(
    suspended, fleet_key, trusted_issuers={fleet.did}, mldsa_keys=fleet_mldsa
)
print("   suspended car scans as:", ok, "| status:", summary["status"])
```

## How a forgery is refused

- **Wrong anchor**: a verifier that pinned a different anchor gets `recognized_issuer_not_from_root`. A manufacturer recognized by someone you do not trust counts for nothing.
- **Cloned identity**: an attacker who copies every credential but holds a different key gets `hardware_root_invalid`. The secure element signed a binding to the real key, and that signature cannot be redone without the chip.
- **Edited passport**: adding a permission such as `emergency-vehicle` after signing breaks the signature.
- **Untrusted issuer**: `trusted_issuers` limits passports to operators you name.

## Run it

```bash
python examples/autonomous_vehicles/01_vehicle_identity.py
```

```text
1. key bound to the secure element: True | root kind: TPM
2. chain from the pinned anchor: True | hardware rooted: True | model: RT-1
   pinned a different anchor: False | reason: recognized_issuer_not_from_root
   clone with another key: False | reason: hardware_root_invalid
3. passport scan: True | status: active | URI prefix: vouch-passport:
   passport with an added permission: False
   suspended car scans as: True | status: suspended
```

## Good to know

- The same credential shape can name any unit with its own secure element, such as an electronic control unit (ECU) or a telematics box. Each one mints its own identity bound to its own chip.
- `verify_robot_identity_chain` takes an `is_revoked` callback, so a verifier can refuse a recognized issuer or a vehicle identity that has since been revoked.
- The identity, passport and chain checks run in the shared Rust core, so the same credential verifies in Python, TypeScript, Go, Rust, Swift, Kotlin/JVM, .NET, C/C++ and the browser.

Next: [Software updates and provenance](02-software-updates.md). Back to the [index](README.md).
