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

{{code:11_passenger_consent.py|from vouch import|def main}}

**1. Bind the passenger's consent to one recording.** `verify_consent_token` checks the passenger's signature, that the token is for this capture and this car, and its window. `verify_consent_evidence` checks the car's signature and basis, recomputes the capture hash when you hand it the recording, and for explicit consent checks that every token verifies and matches a reference the evidence committed to.

{{code:11_passenger_consent.py|car = new_signer()|# 2. Street view}}

**2. Record the basis for street captures.** For pedestrians who never enrolled, the car records the basis it relied on. Here it is a redaction, with the fingerprint of the blurred copy it kept.

{{code:11_passenger_consent.py|# 2. Street view|if __name__}}

## How a forgery is refused

- **Consent reused for another ride**: the token is bound to one capture hash, so it fails against any other.
- **Evidence for another ride citing the same token**: the token does not match the new capture, so the evidence fails.
- **Swapped footage**: the recomputed capture hash no longer matches.
- **A basis that is not on the list**: refused when the evidence is built, and refused at verification.

## Run it

```bash
python examples/autonomous_vehicles/11_passenger_consent.py
```

{{output:11_passenger_consent.py}}

## Good to know

- Only hashes and a basis are stored. No image and no identifying data of a passenger or bystander goes into the evidence.
- The passenger's app can use a fresh DID per ride, so consent tokens cannot be linked across rides.
- Pair this with the perception log in [Perception, sensor fusion and localization](05-perception-and-localization.md): the same capture hash ties the consent to the frame record.
- These records are designed to support evidence for data protection duties. Which basis applies to which capture is a legal decision for the operator.

Next: [The in-car AI assistant](12-in-car-assistant.md). Back to the [index](README.md).
