# Software updates and provenance

A robotaxi brushes a cyclist on a Tuesday evening. The first question the investigator asks is simple: what software was the car running at that moment, with what settings?

The car got an over-the-air (OTA) update the week before. Without a signed record, the answer is whatever a database says after the fact.

This guide shows how the manufacturer signs a record of each software release it ships to a specific car, how each update names the one it replaces, and how anyone can check the car's software history and its live configuration.

## Words used here

- **Provenance attestation**: a signed record of what software a vehicle runs. It holds a name, a version, the hash of the build, a safety policy reference and the hash of the configuration.
- **Hash**: a short fingerprint of some bytes. Change one byte and the fingerprint changes. Here hashes are SHA-256, written as multibase text starting with `u`.
- **Configuration hash**: the hash of the canonical JSON form of the settings (RFC 8785 JCS), so the same settings always give the same hash in every language.
- **Supersedes link**: the field in a new attestation that names the one it replaces, so the history forms a chain.

## Who signs and who verifies

| Record | Signs | Verifies |
| --- | --- | --- |
| Each release for a vehicle | The manufacturer (or the fleet's software authority) | The vehicle before it switches over, inspectors, investigators, insurers |
| The history | Each link is signed by the same authority and names the one before | Anyone walking the chain |
| The live configuration | Nothing new: the verifier hashes the settings it reads from the car | Anyone holding the settings |

## Step by step

```python
from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    build_provenance_attestation,
    config_hash,
    hash_frame,
    provenance_attestation_id,
    verify_provenance_attestation,
    verify_provenance_chain,
)


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())
```

**1. Sign the release that ships with the car.** `build_provenance_attestation` records the build hash, the safety-policy reference, the version and the configuration hash for one vehicle DID.

```python
maker = new_signer()
car = new_signer()
maker_key = {maker.did: maker.get_public_key_multikey()}
# Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
maker_mldsa = {maker.did: maker.public_key_mldsa_multikey()}

build_v1 = b"drive-stack 4.0 build image bytes"
config_v1 = {"maxSpeedKph": 90, "followGapS": 2.0, "unprotectedLeftTurns": False}
v1 = build_provenance_attestation(
    maker,
    robot_did=car.did,
    model_name="drive-stack",
    weights_hash=hash_frame(build_v1),
    safety_policy="safety-case-ref-2026-03",
    config=config_v1,
    version="4.0",
)
```

**2. Sign the OTA update and link it to the release it replaces.** `provenance_attestation_id(v1)` gives the stable id of the earlier record.

```python
build_v2 = b"drive-stack 4.1 build image bytes"
config_v2 = {"maxSpeedKph": 90, "followGapS": 2.2, "unprotectedLeftTurns": True}
v2 = build_provenance_attestation(
    maker,
    robot_did=car.did,
    model_name="drive-stack",
    weights_hash=hash_frame(build_v2),
    safety_policy="safety-case-ref-2026-09",
    config=config_v2,
    version="4.1",
    supersedes=provenance_attestation_id(v1),
)
```

**3. Walk the history and check the car.** `verify_provenance_chain` checks every signature, that every record is about this car, that each one names the one before, that dates move forward, and that each earlier record was still valid when the next was made. Passing the live configuration to `verify_provenance_attestation` recomputes its hash and compares it with the signed one. Both checks now get the manufacturer's ML-DSA key too.

```python
ok, latest = verify_provenance_chain([v1, v2], maker_key, robot_did=car.did, mldsa_keys=maker_mldsa)
print("OTA history verifies:", ok, "| running version:", latest["vla"]["version"])

# The car (or an inspector) checks the installed image and config match the record.
installed = hash_frame(build_v2)
print("installed image matches the record:", installed == latest["vla"]["weightsHash"])
ok, _ = verify_provenance_attestation(v2, maker_key, config=config_v2, mldsa_keys=maker_mldsa)
print("running config matches the record:", ok)

# Someone changes a setting on the car without a signed update.
drifted = dict(config_v2, followGapS=0.8)
ok, _ = verify_provenance_attestation(v2, maker_key, config=drifted, mldsa_keys=maker_mldsa)
print("config changed outside an update:", ok, "| recorded hash:", config_hash(config_v2)[:12])

# An attacker reorders the history to make the old build look current.
ok, _ = verify_provenance_chain([v2, v1], maker_key, robot_did=car.did, mldsa_keys=maker_mldsa)
print("history replayed out of order:", ok)

# An attacker signs an "update" with their own key.
attacker = new_signer()
fake = build_provenance_attestation(
    attacker,
    robot_did=car.did,
    model_name="drive-stack",
    weights_hash=hash_frame(b"malicious build"),
    safety_policy="safety-case-ref-2026-09",
    version="4.2",
    supersedes=provenance_attestation_id(v2),
)
ok, _ = verify_provenance_chain(
    [v1, v2, fake], maker_key, robot_did=car.did, mldsa_keys=maker_mldsa
)
print("update signed by someone else:", ok)
```

## How a forgery is refused

- **A setting changed outside an update**: the recomputed configuration hash no longer matches the signed one.
- **History replayed out of order**: the supersedes links and dates no longer line up, so the chain fails. An old build cannot be presented as current.
- **An "update" signed by someone else**: the chain is checked against the manufacturer key you supplied, so a record signed by any other key fails the whole history.
- **A different build on the car**: hashing the installed image gives a different value from the signed build hash.

## Run it

```bash
python examples/autonomous_vehicles/02_software_updates.py
```

```text
OTA history verifies: True | running version: 4.1
installed image matches the record: True
running config matches the record: True
config changed outside an update: False | recorded hash: uTRzYxqRRWHS
history replayed out of order: False
update signed by someone else: False
```

## Good to know

- `verify_provenance_chain(..., now=t)` answers "what was valid at time t", which is the question an investigator asks after an incident.
- A release record can carry `valid_seconds`, so a release that has been withdrawn simply stops being accepted after its window.
- A release record can also be bound to a status list and revoked one by one, as in [Revocation while offline](09-offline-revocation.md).
- For records that must stay trustworthy for the whole life of the vehicle, add a post-quantum proof as shown in [Lifecycle, wear and resale](10-lifecycle-wear-resale.md).
- This record is designed to support evidence for software-update management processes such as those in UN Regulation No. 156. It does not by itself make a process compliant.

Next: [Operating domain and geofenced authority](03-operating-domain.md). Back to the [index](README.md).
