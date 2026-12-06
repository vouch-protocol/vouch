# Vehicle identity and the manufacturer root of trust

A robotaxi pulls up and the app says "your car is here". A traffic officer stops a driverless truck at a checkpoint. A depot gate is asked to open for a car it has never seen.

Each of them is asking the same question: is this really the vehicle it claims to be, and who stands behind it?

A licence plate can be copied. A software key sitting in a config file can be copied too, and then a cloned car looks exactly like the original. This guide shows how a vehicle proves who it is in a way a copy cannot repeat, and how anyone can check it offline.

## Words used here

- **DID (decentralized identifier)**: a name for the vehicle, like `did:key:z6Mk...`, that comes with a public key. Anyone holding the DID can check the vehicle's signatures.
- **Credential**: a signed statement in the Verifiable Credentials format. Here every credential carries an Ed25519 signature over its canonical bytes.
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

{{code:01_vehicle_identity.py|import copy|def main}}

**1. Bind the vehicle key to its secure element.** The secure element signs the canonical bytes of `{"key": <vehicle key>, "robotDid": <vehicle DID>}`. The credential carries that signature next to the secure element's own public key, so verification checks two independent signatures. `SoftwareRootOfTrust` is the development stand-in; a production vehicle implements the `HardwareRootOfTrust` interface over its real chip.

{{code:01_vehicle_identity.py|anchor = new_signer()|# The manufacturer vouches}}

**2. The manufacturer vouches for the vehicle, and a pinned anchor recognizes the manufacturer.** `verify_robot_identity_chain` walks from the one trust anchor you pinned, to the manufacturer it recognized, to the vehicle. It also checks that the vehicle's own credential names the same DID and key, and that the secure-element signature comes from the exact chip the manufacturer named. Only then is `hardware_rooted` set.

{{code:01_vehicle_identity.py|# The manufacturer vouches|# 3. A passport}}

**3. Put a passport on the vehicle.** The fleet operator signs a short summary: make, model, operator, what the vehicle may do, a certification reference and a status of `active`, `suspended` or `decommissioned`. `encode_passport` turns it into a `vouch-passport:` URI for a QR code. A scanner verifies it with no network call. A suspended vehicle still verifies, with its status shown, so the scanner can refuse to ride or cooperate.

{{code:01_vehicle_identity.py|# 3. A passport|if __name__}}

## How a forgery is refused

- **Wrong anchor**: a verifier that pinned a different anchor gets `recognized_issuer_not_from_root`. A manufacturer recognized by someone you do not trust counts for nothing.
- **Cloned identity**: an attacker who copies every credential but holds a different key gets `hardware_root_invalid`. The secure element signed a binding to the real key, and that signature cannot be redone without the chip.
- **Edited passport**: adding a permission such as `emergency-vehicle` after signing breaks the signature.
- **Untrusted issuer**: `trusted_issuers` limits passports to operators you name.

## Run it

```bash
python examples/autonomous_vehicles/01_vehicle_identity.py
```

{{output:01_vehicle_identity.py}}

## Good to know

- The same credential shape can name any unit with its own secure element, such as an electronic control unit (ECU) or a telematics box. Each one mints its own identity bound to its own chip.
- `verify_robot_identity_chain` takes an `is_revoked` callback, so a verifier can refuse a recognized issuer or a vehicle identity that has since been revoked.
- The identity, passport and chain checks run in the shared Rust core, so the same credential verifies in Python, TypeScript, Go, Rust, Swift, Kotlin/JVM, .NET, C/C++ and the browser.

Next: [Software updates and provenance](02-software-updates.md). Back to the [index](README.md).
