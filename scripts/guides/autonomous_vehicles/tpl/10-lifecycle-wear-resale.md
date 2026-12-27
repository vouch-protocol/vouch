# Lifecycle, wear and resale

A robotaxi runs for five years in a city fleet. Then it goes to a leasing company, then to a private buyer as an ordinary car with a driving assistant. Fifteen years after it left the factory, it ends up at a recycling yard.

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

{{code:10_lifecycle_wear_resale.py|import copy|def main}}

**1. Record wear and narrow the limits.** `verify_wear_chain` checks every signature, the links and the time order. It also checks the history is whole at both ends: the first record starts it, and the newest one is fresh (no older than a day by default). At a sale, the buyer asks the car for a reading with the buyer's own challenge, so the newest record is made right then. `attenuate_for_wear` scales caps down by the latest wear level, and `attenuates` confirms the result only narrows the original.

{{code:10_lifecycle_wear_resale.py|car = new_signer()|# 2. Ownership}}

**2. Pass ownership along.** `verify_ownership_chain` starts from the original owner you name and checks that each transfer is signed by the owner at that point. Then it checks the car's own custody head: it must name the last sale and its buyer, be fresh, and carry the verifier's challenge. Only then does it name a current owner. To audit past sales alone, pass `history_only=True`; the result then names no current owner.

{{code:10_lifecycle_wear_resale.py|# 2. Ownership|# 3. Key rotation}}

**3. Rotate keys.** Each rotation is signed by the key it replaces. `verify_key_history` starts from the original key and refuses a fork or a cycle. A vehicle that rotates more than once uses a DID method whose key can change, such as did:web or did:webvh.

{{code:10_lifecycle_wear_resale.py|# 3. Key rotation|# 4. Scrappage}}

**4. Retire the car.** `verify_decommission` checks the signature and, with `trusted_authorities`, that the authority is one you recognise. A verifier that sees a valid decommission refuses to trust the vehicle from then on.

{{code:10_lifecycle_wear_resale.py|# 4. Scrappage|# 5. A 15-year}}

**5. Make long-lived records last.** `sign_robot_post_quantum` adds an ML-DSA-44 proof next to the Ed25519 proof. `verify_robot_post_quantum` requires both. `verify_robot_credential` accepts a classical credential or the proof set, so a fleet can move over gradually, and `migrate_to_post_quantum` re-signs credentials already in the field.

{{code:10_lifecycle_wear_resale.py|# 5. A 15-year|if __name__}}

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

{{output:10_lifecycle_wear_resale.py}}

## Good to know

- Pick the challenge yourself, fresh for each check, and pass the same value to the verify call. `max_age_seconds` sets how fresh the newest reading or custody head must be.
- The car signs a new custody head when it accepts a sale, and again whenever someone asks with a challenge.
- Ownership transfers and decommissions can be bound to a status list like any other credential, as in [Revocation while offline](09-offline-revocation.md).
- `SoftwareRootOfTrust` in the example stands in for the vehicle's secure element.

Next: [Passenger consent and privacy](11-passenger-consent.md). Back to the [index](README.md).
