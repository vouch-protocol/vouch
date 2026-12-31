# Revocation while offline

A car's key is stolen from a workshop laptop. The fleet revokes it within minutes.

Meanwhile the car is three kilometres into a mountain tunnel with no signal. Or parked under a shopping centre. Or on a rural road with no coverage for an hour.

Signatures can be checked offline. Revocation cannot, in the plain sense: a car that cannot reach the fleet does not know what changed since it last synced. This guide shows the tools that make that honest: judge an old revocation list by how risky the action is, let revocations switch on by themselves, let the car carry proof that it is still in good standing, and narrow what the car may do the longer it is out of contact.

## Words used here

- **Status list**: a signed list of bits, one per credential, where a set bit means revoked (the Bitstring Status List format). A credential points at its bit.
- **Snapshot**: the copy of a status list the vehicle synced at its last contact.
- **Consequence tier**: how risky an action is. `routine` (default budget 30 days), `sensitive` (24 hours) or `critical` (1 hour). An unknown tier counts as critical.
- **Epoch**: a counter the network advances, for example one step every ten minutes. Epochs are used where a vehicle's clock may have drifted.
- **Dead-man revocation**: a revocation the fleet signs in advance. It turns on by itself at a deadline epoch unless the fleet signs a renewal.
- **Validity witness**: a short Merkle proof that a credential id is in the fleet's signed set of valid credentials for an epoch. The vehicle carries it; a verifier needs no status list.
- **Freshness token**: a relay's signature over the current epoch for one vehicle, with a one-time nonce.
- **Autonomy schedule**: a signed list of physical limits that tighten step by step as the number of epochs since last contact grows.

## Who signs and who verifies

| Record | Signs | Verifies |
| --- | --- | --- |
| Status list snapshots | The fleet | Any verifier, against its own clock |
| Dead-man revocation and renewals | The fleet | The car itself and its peers |
| Valid-set root | The fleet | Any verifier holding the car's witness |
| Freshness token | A relay, such as a roadside unit at the tunnel mouth | The car or a peer |
| Autonomy schedule | The fleet | The car, before each action |

## Step by step

```python
from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    PhysicalAction,
    attach_credential_status,
    autonomy_permits,
    build_autonomy_schedule,
    build_conditional_revocation,
    build_delegation_lease,
    build_freshness_token,
    build_revocation_renewal,
    build_validity_root,
    build_validity_witness,
    conditional_revocation_active,
    verify_autonomy_schedule,
    verify_conditional_revocation,
    verify_freshness_token,
    verify_validity_witness,
)
from vouch.status.list import StatusList, evaluate_snapshot_freshness


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())
```

**1. Judge a snapshot by its age and the risk of the action.** `evaluate_snapshot_freshness` checks the snapshot's signature and issuer, reads the credential's bit, then compares the snapshot's age with the tier's budget. A set bit always denies. No snapshot allows only routine actions. Every signature check in this guide now gets the signer's ML-DSA key too.

```python
fleet = new_signer()
car = new_signer()
fleet_key = {fleet.did: fleet.get_public_key_multikey()}
now = datetime.now(timezone.utc)
# Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
fleet_mldsa = {fleet.did: fleet.public_key_mldsa_multikey()}

# 1. A lease bound to a status list, and two snapshots of that list.
status = StatusList(status_list_id="https://fleet.example/status/1")
index = status.allocate_index()
lease = build_delegation_lease(
    fleet,
    robot_did=car.did,
    lease_id="lease-77",
    scope={"maxSpeedMps": 20.0},
    valid_seconds=8 * 3600,
)
lease = attach_credential_status(
    lease,
    fleet,
    status_list_credential="https://fleet.example/status/1",
    status_list_index=index,
)
fresh = fleet.sign_status_list(status, valid_from=now - timedelta(minutes=20))


def resolver(issuer, _vm):
    return fleet_key.get(issuer)


def judge(snapshot, tier):
    return evaluate_snapshot_freshness(
        tier=tier,
        credential_status=lease["credentialStatus"],
        snapshot=snapshot,
        credential_issuer=fleet.did,
        key_resolver=resolver,
        now=now,
    ).allow


print(
    "1. snapshot synced 20 min ago | routine:",
    judge(fresh, "routine"),
    "| critical:",
    judge(fresh, "critical"),
)
old = fleet.sign_status_list(status, valid_from=now - timedelta(hours=3))
print(
    "   snapshot synced 3 h ago     | routine:",
    judge(old, "routine"),
    "| critical:",
    judge(old, "critical"),
)
print(
    "   no snapshot at all          | routine:",
    judge(None, "routine"),
    "| critical:",
    judge(None, "critical"),
)
status.revoke(index)
revoked = fleet.sign_status_list(status, valid_from=now - timedelta(minutes=5))
print("   fresh snapshot, lease revoked | routine:", judge(revoked, "routine"))
```

**2. Pre-sign a revocation that switches on by itself.** The fleet signs it while in contact. After the deadline epoch it is active unless a renewal signed by the same fleet, for the same credential, has been seen. A car that goes dark loses the lease on schedule.

```python
# 2. Dead-man revocation: active after epoch 1000 unless the fleet renews it.
deadman = build_conditional_revocation(
    fleet, target_credential_id="lease-77", subject_did=car.did, deadline_epoch=1000
)
ok, sub = verify_conditional_revocation(deadman, fleet_key, mldsa_keys=fleet_mldsa)
print("2. dead-man revocation verifies:", ok)
print(
    "   epoch 1000, before the deadline passes, active:",
    conditional_revocation_active(sub, current_epoch=1000),
)
print(
    "   epoch 1001, no renewal seen, active:",
    conditional_revocation_active(sub, current_epoch=1001),
)
renewal = build_revocation_renewal(
    fleet, target_credential_id="lease-77", subject_did=car.did, renewal_epoch=1000
)
active = conditional_revocation_active(
    sub,
    current_epoch=1001,
    authority_did=fleet.did,
    renewals=[renewal],
    public_keys=fleet_key,
    mldsa_keys=fleet_mldsa,
)
print("   epoch 1001, renewal from the fleet seen, active:", active)
thief = new_signer()
fake = build_revocation_renewal(
    thief, target_credential_id="lease-77", subject_did=car.did, renewal_epoch=1000
)
active = conditional_revocation_active(
    sub,
    current_epoch=1001,
    authority_did=fleet.did,
    renewals=[fake],
    public_keys={thief.did: thief.get_public_key_multikey()},
    mldsa_keys={thief.did: thief.public_key_mldsa_multikey()},
)
print("   epoch 1001, renewal forged by a thief, active:", active)
```

**3. Carry a proof of good standing.** The fleet signs a Merkle root over its valid ids at an epoch. The car carries the witness for its own lease. `verify_validity_witness` checks the witness against the signed root, for the credential actually presented, and refuses a root older than the tier allows or older than one already seen.

```python
# 3. The car carries a small proof that lease-77 is in the fleet's valid set.
valid = ["lease-12", "lease-40", "lease-77", "lease-91"]
root = build_validity_root(fleet, valid_ids=valid, epoch=1000)
witness = build_validity_witness(valid_ids=valid, credential_id="lease-77")
ok, epoch = verify_validity_witness(
    witness=witness,
    signed_root_credential=root,
    authority_public_key=fleet_key,
    credential_id="lease-77",
    verifier_epoch=1000,
    mldsa_keys=fleet_mldsa,
)
print("3. carried validity proof checks out:", ok, "| root epoch:", epoch)
ok, _ = verify_validity_witness(
    witness=witness,
    signed_root_credential=root,
    authority_public_key=fleet_key,
    credential_id="lease-12",
    verifier_epoch=1000,
    mldsa_keys=fleet_mldsa,
)
print("   same proof presented for another lease:", ok)
ok, _ = verify_validity_witness(
    witness=witness,
    signed_root_credential=root,
    authority_public_key=fleet_key,
    credential_id="lease-77",
    verifier_epoch=1010,
    mldsa_keys=fleet_mldsa,
)
print("   root 10 epochs old, critical action:", ok)
```

**4. Get a signed epoch at the tunnel mouth.** A relay signs the current epoch for this car with a nonce. A verifier accepts it within a tier-scaled gap of its own epoch, once.

```python
# 4. The relay at the tunnel mouth signs the current epoch for this car.
relay = new_signer()
relay_key = {relay.did: relay.get_public_key_multikey()}
relay_mldsa = {relay.did: relay.public_key_mldsa_multikey()}
token = build_freshness_token(relay, subject_did=car.did, epoch=1000, nonce="tunnel-A7-0612")
seen = set()
ok, _ = verify_freshness_token(
    token,
    relay_key,
    verifier_epoch=1000,
    expected_subject=car.did,
    seen_nonces=seen,
    mldsa_keys=relay_mldsa,
)
print("4. relay freshness token:", ok)
ok, _ = verify_freshness_token(
    token,
    relay_key,
    verifier_epoch=1000,
    expected_subject=car.did,
    seen_nonces=seen,
    mldsa_keys=relay_mldsa,
)
print("   the same token replayed:", ok)
```

**5. Narrow authority with time out of contact.** The fleet signs the schedule. Each step may only narrow the one before it. Past the last step there is no authority at all unless the caller chooses to hold the last envelope.

```python
# 5. The longer the car is out of contact, the less it may do.
schedule = build_autonomy_schedule(
    fleet,
    subject_did=car.did,
    steps=[
        {"maxStalenessEpochs": 3, "physicalScope": {"maxSpeedMps": 25.0}},
        {"maxStalenessEpochs": 12, "physicalScope": {"maxSpeedMps": 14.0}},
        {"maxStalenessEpochs": 36, "physicalScope": {"maxSpeedMps": 3.0}},
    ],
)
ok, ssub = verify_autonomy_schedule(
    schedule, fleet_key, expected_subject=car.did, mldsa_keys=fleet_mldsa
)
cruise = PhysicalAction(speed_mps=22.0)
print("5. schedule verifies:", ok)
crawl = PhysicalAction(speed_mps=2.5)
for stale in (1, 6, 30, 40):
    print(
        f"   {stale:>2} epochs since contact | 22 m/s:",
        autonomy_permits(ssub, stale, cruise),
        "| 2.5 m/s to a safe stop:",
        autonomy_permits(ssub, stale, crawl),
    )
```

## How a forgery is refused

- **A revoked lease**: the set bit denies, whatever the snapshot age.
- **A renewal forged by a thief**: it is not signed by the fleet, so the dead-man revocation stays active.
- **A witness reused for another lease**: it is checked for the credential actually presented.
- **An old root**: refused for a critical action once it is outside the epoch gap.
- **A replayed freshness token**: the nonce has been seen.

## Run it

```bash
python examples/autonomous_vehicles/09_offline_revocation.py
```

```text
1. snapshot synced 20 min ago | routine: True | critical: True
   snapshot synced 3 h ago     | routine: True | critical: False
   no snapshot at all          | routine: True | critical: False
   fresh snapshot, lease revoked | routine: False
2. dead-man revocation verifies: True
   epoch 1000, before the deadline passes, active: False
   epoch 1001, no renewal seen, active: True
   epoch 1001, renewal from the fleet seen, active: False
   epoch 1001, renewal forged by a thief, active: True
3. carried validity proof checks out: True | root epoch: 1000
   same proof presented for another lease: False
   root 10 epochs old, critical action: False
4. relay freshness token: True
   the same token replayed: False
5. schedule verifies: True
    1 epochs since contact | 22 m/s: True | 2.5 m/s to a safe stop: True
    6 epochs since contact | 22 m/s: False | 2.5 m/s to a safe stop: True
   30 epochs since contact | 22 m/s: False | 2.5 m/s to a safe stop: True
   40 epochs since contact | 22 m/s: False | 2.5 m/s to a safe stop: False
```

## Good to know

- Offline trust starts with anchors synced while in contact: the fleet keys, the status list and the schedule. Plan the sync points (depots, chargers, tunnel relays) with the consequence tiers in mind.
- `SparseMerkleTree` with `build_revocation_accumulator_root` and `verify_non_revocation` gives the same carried proof over the revoked set, which suits fleets where few credentials are revoked.
- `build_time_quality_attestation` lets a vehicle sign how good its clock is, so a time-dependent decision can require a tight clock for critical actions.
- The same pieces cover every vehicle in a fleet, whether it is in a tunnel, an underground car park or a rural dead zone.

Next: [Lifecycle, wear and resale](10-lifecycle-wear-resale.md). Back to the [index](README.md).
