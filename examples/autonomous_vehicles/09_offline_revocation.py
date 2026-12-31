"""
Revocation while offline: tunnels, car parks and rural dead zones.

A car with no signal still has to decide whether to trust a lease, a peer or
itself. This example shows the pieces Vouch Protocol gives it:
  1. a revocation snapshot judged by its age against how risky the action is,
  2. a dead-man revocation that switches on by itself unless it is renewed,
  3. a compact proof the car carries to show its credential is still valid,
  4. a signed "network time" token from a roadside relay,
  5. an autonomy envelope that narrows the longer the car is out of contact.

Epochs are counters that the network advances (here, one per ten minutes).

Run it:  python examples/autonomous_vehicles/09_offline_revocation.py
"""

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


def main() -> None:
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

    def resolver(issuer, vm):
        # The snapshot carries two proofs: each names the key it was made with.
        if issuer == fleet.did and vm == fleet.mldsa_verification_method_id():
            return fleet.public_key_mldsa_multikey()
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


if __name__ == "__main__":
    main()
