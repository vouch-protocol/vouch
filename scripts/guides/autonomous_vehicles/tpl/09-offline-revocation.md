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

{{code:09_offline_revocation.py|from datetime import|def main}}

**1. Judge a snapshot by its age and the risk of the action.** `evaluate_snapshot_freshness` checks the snapshot's signature and issuer, reads the credential's bit, then compares the snapshot's age with the tier's budget. A set bit always denies. No snapshot allows only routine actions.

{{code:09_offline_revocation.py|fleet = new_signer()|# 2. Dead-man}}

**2. Pre-sign a revocation that switches on by itself.** The fleet signs it while in contact. After the deadline epoch it is active unless a renewal signed by the same fleet, for the same credential, has been seen. A car that goes dark loses the lease on schedule.

{{code:09_offline_revocation.py|# 2. Dead-man|# 3. The car carries}}

**3. Carry a proof of good standing.** The fleet signs a Merkle root over its valid ids at an epoch. The car carries the witness for its own lease. `verify_validity_witness` checks the witness against the signed root, for the credential actually presented, and refuses a root older than the tier allows or older than one already seen.

{{code:09_offline_revocation.py|# 3. The car carries|# 4. The relay}}

**4. Get a signed epoch at the tunnel mouth.** A relay signs the current epoch for this car with a nonce. A verifier accepts it within a tier-scaled gap of its own epoch, once.

{{code:09_offline_revocation.py|# 4. The relay|# 5. The longer}}

**5. Narrow authority with time out of contact.** The fleet signs the schedule. Each step may only narrow the one before it. Past the last step there is no authority at all unless the caller chooses to hold the last envelope.

{{code:09_offline_revocation.py|# 5. The longer|if __name__}}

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

{{output:09_offline_revocation.py}}

## Good to know

- Offline trust starts with anchors synced while in contact: the fleet keys, the status list and the schedule. Plan the sync points (depots, chargers, tunnel relays) with the consequence tiers in mind.
- `SparseMerkleTree` with `build_revocation_accumulator_root` and `verify_non_revocation` gives the same carried proof over the revoked set, which suits fleets where few credentials are revoked.
- `build_time_quality_attestation` lets a vehicle sign how good its clock is, so a time-dependent decision can require a tight clock for critical actions.
- The same pieces cover every vehicle in a fleet, whether it is in a tunnel, an underground car park or a rural dead zone.

Next: [Lifecycle, wear and resale](10-lifecycle-wear-resale.md). Back to the [index](README.md).
