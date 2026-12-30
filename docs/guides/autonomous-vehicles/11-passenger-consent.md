# Passenger consent and privacy

A robotaxi has a camera in the cabin. It is there for safety: if a passenger is taken ill or something goes wrong, the operator needs to see.

It also has cameras pointing at the street, recording every pedestrian it passes.

Later, someone asks: on what basis did you record me? And can you prove that without keeping even more of my data?

This guide shows how a passenger signs consent bound to one recording, how the car signs the basis for each capture, and how all of it is kept as hashes, never images or identities.

## Words used here

- **Capture hash**: the SHA-256 fingerprint of a recording. The same hash the perception log uses.
- **Consent token**: a short credential the passenger's app signs, bound to one capture hash and one vehicle, with an optional scope and a validity window.
- **Consent evidence**: a credential the car signs, binding a capture hash to a basis: `explicit-consent`, `posted-notice`, `legitimate-interest` or `redacted`.
- **Redaction hash**: the fingerprint of the blurred copy that was kept, recorded next to the original capture hash.

## Who signs and who verifies

| Record | Signs | Verifies |
| --- | --- | --- |
| Consent token | The passenger | The car, the operator, an auditor |
| Consent evidence | The car | An auditor or data protection officer |
| Redaction record | The car | The same |

## Step by step

```python
from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    build_consent_evidence,
    build_consent_token,
    hash_capture,
    verify_consent_evidence,
    verify_consent_token,
)


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())
```

**1. Bind the passenger's consent to one recording.** `verify_consent_token` checks the passenger's signature, that the token is for this capture and this car, and its window. `verify_consent_evidence` checks the car's signature and basis, recomputes the capture hash when you hand it the recording, and for explicit consent checks that every token verifies and matches a reference the evidence committed to. Both checks now get the ML-DSA keys too.

```python
car = new_signer()
passenger = new_signer()  # the rider's app holds this key
car_key = {car.did: car.get_public_key_multikey()}
rider_key = {passenger.did: passenger.get_public_key_multikey()}
# Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
mldsa_keys = {s.did: s.public_key_mldsa_multikey() for s in (car, passenger)}

# 1. The cabin recording for ride 5521, and the rider's consent for it.
cabin_clip = b"cabin camera, ride 5521"
clip_hash = hash_capture(cabin_clip)
token = build_consent_token(
    passenger,
    bystander_did=passenger.did,
    capture_hash=clip_hash,
    robot_did=car.did,
    scope="cabin-safety-recording",
    valid_seconds=24 * 3600,
)
ok, _ = verify_consent_token(
    token, rider_key, capture_hash=clip_hash, robot_did=car.did, mldsa_keys=mldsa_keys
)
print("1. rider's consent token verifies:", ok)

evidence = build_consent_evidence(
    car,
    robot_did=car.did,
    capture_hash=clip_hash,
    basis="explicit-consent",
    consent_tokens=[token],
)
ok, sub = verify_consent_evidence(
    evidence,
    car_key,
    capture=cabin_clip,
    consent_tokens=[token],
    bystander_keys=rider_key,
    mldsa_keys=mldsa_keys,
)
print("   car's consent evidence verifies:", ok, "| basis:", sub["basis"])

# The operator tries to reuse the same consent for a different ride's footage.
other_clip = b"cabin camera, ride 5530"
ok, _ = verify_consent_token(
    token,
    rider_key,
    capture_hash=hash_capture(other_clip),
    robot_did=car.did,
    mldsa_keys=mldsa_keys,
)
print("   same token checked against another ride:", ok)
reused = build_consent_evidence(
    car,
    robot_did=car.did,
    capture_hash=hash_capture(other_clip),
    basis="explicit-consent",
    consent_tokens=[token],
)
ok, _ = verify_consent_evidence(
    reused,
    car_key,
    capture=other_clip,
    consent_tokens=[token],
    bystander_keys=rider_key,
    mldsa_keys=mldsa_keys,
)
print("   evidence for another ride that cites this token:", ok)

# A recording swapped after the fact no longer matches the evidence.
ok, _ = verify_consent_evidence(
    evidence,
    car_key,
    capture=b"different footage",
    consent_tokens=[token],
    bystander_keys=rider_key,
    mldsa_keys=mldsa_keys,
)
print("   evidence checked against swapped footage:", ok)
```

**2. Record the basis for street captures.** For pedestrians who never enrolled, the car records the basis it relied on. Here it is a redaction, with the fingerprint of the blurred copy it kept.

```python
# 2. Street view: faces and plates blurred before storage.
street = b"front camera frame at crossing"
redacted = b"front camera frame at crossing, faces and plates blurred"
street_ev = build_consent_evidence(
    car,
    robot_did=car.did,
    capture_hash=hash_capture(street),
    basis="redacted",
    redaction_hash=hash_capture(redacted),
)
ok, sub = verify_consent_evidence(street_ev, car_key, capture=street, mldsa_keys=mldsa_keys)
print("2. street capture evidence verifies:", ok, "| basis:", sub["basis"])
print("   stored copy is the redacted one:", sub["redactionHash"] == hash_capture(redacted))
try:
    build_consent_evidence(
        car, robot_did=car.did, capture_hash=hash_capture(street), basis="we-felt-like-it"
    )
    print("   an unknown basis: accepted")
except Exception as exc:
    print("   an unknown basis: refused |", type(exc).__name__)
```

## How a forgery is refused

- **Consent reused for another ride**: the token is bound to one capture hash, so it fails against any other.
- **Evidence for another ride citing the same token**: the token does not match the new capture, so the evidence fails.
- **Swapped footage**: the recomputed capture hash no longer matches.
- **A basis that is not on the list**: refused when the evidence is built, and refused at verification.

## Run it

```bash
python examples/autonomous_vehicles/11_passenger_consent.py
```

```text
1. rider's consent token verifies: True
   car's consent evidence verifies: True | basis: explicit-consent
   same token checked against another ride: False
   evidence for another ride that cites this token: False
   evidence checked against swapped footage: False
2. street capture evidence verifies: True | basis: redacted
   stored copy is the redacted one: True
   an unknown basis: refused | RoboticsError
```

## Good to know

- Only hashes and a basis are stored. No image and no identifying data of a passenger or bystander goes into the evidence.
- The passenger's app can use a fresh DID per ride, so consent tokens cannot be linked across rides.
- Pair this with the perception log in [Perception, sensor fusion and localization](05-perception-and-localization.md): the same capture hash ties the consent to the frame record.
- These records are designed to support evidence for data protection duties. Which basis applies to which capture is a legal decision for the operator.

Next: [The in-car AI assistant](12-in-car-assistant.md). Back to the [index](README.md).
