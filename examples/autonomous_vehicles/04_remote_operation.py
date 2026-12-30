"""
Remote operation: who was driving, the emergency stop, and two-person approval.

A robotaxi meets a lane closed for road works. Its driving software hands
control to a remote operator, who guides it past and hands control back. Each
hand-off is signed by the party taking control, so "who was in control at
14:03:20?" has a verifiable answer. A signed emergency stop only counts when it
comes from an allowed authority, and a risky manoeuvre needs two approvers.

Run it:  python examples/autonomous_vehicles/04_remote_operation.py
"""

from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity
from vouch.profiles.robotics import (
    build_action_approval,
    build_control_handoff,
    build_killswitch_credential,
    check_control_continuity,
    controller_at,
    verify_action_authorization,
    verify_control_chain,
    verify_killswitch_credential,
)


def new_signer() -> Signer:
    return Signer.from_keypair(generate_identity())


def main() -> None:
    car = new_signer()
    autonomy = new_signer()  # the driving software's own identity
    remote_op = new_signer()  # a remote operator at the operations centre
    supervisor = new_signer()  # the shift safety supervisor
    keys = {s.did: s.get_public_key_multikey() for s in (autonomy, remote_op, supervisor)}
    # Each credential carries two proofs, Ed25519 and ML-DSA. A check needs both keys.
    mldsa_keys = {s.did: s.public_key_mldsa_multikey() for s in (autonomy, remote_op, supervisor)}

    t0 = datetime.now(timezone.utc) - timedelta(minutes=10)

    # 1. Autonomy asks for help; the remote operator takes control (and signs).
    h1 = build_control_handoff(
        remote_op,
        robot_did=car.did,
        from_controller=autonomy.did,
        to_controller=remote_op.did,
        mode="teleoperated",
        handoff_at=t0,
        valid_seconds=3600,
    )
    # 2. Past the road works, autonomy takes control back (and signs).
    h2 = build_control_handoff(
        autonomy,
        robot_did=car.did,
        from_controller=remote_op.did,
        to_controller=autonomy.did,
        mode="autonomous",
        handoff_at=t0 + timedelta(minutes=3),
        valid_seconds=3600,
        prev_handoff_id=h1["id"],
    )
    ok, current = verify_control_chain(
        [h1, h2], keys, robot_did=car.did, origin_controller=autonomy.did, mldsa_keys=mldsa_keys
    )
    print(
        "1. control chain verifies:", ok, "| in control now is autonomy:", current == autonomy.did
    )

    at = (t0 + timedelta(minutes=1, seconds=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    who = controller_at([h1, h2], at)
    print(
        "2. in control 80 s after the first hand-off was the remote operator:", who == remote_op.did
    )
    print("   timeline continuous:", check_control_continuity([h1, h2]).ok)

    # A forged hand-off: the remote operator tries to sign autonomy's "take back"
    # to shift blame onto the software.
    forged = build_control_handoff(
        remote_op,
        robot_did=car.did,
        from_controller=remote_op.did,
        to_controller=autonomy.did,
        mode="autonomous",
        handoff_at=t0 + timedelta(minutes=1),
        valid_seconds=3600,
        prev_handoff_id=h1["id"],
    )
    ok, _ = verify_control_chain(
        [h1, forged], keys, robot_did=car.did, origin_controller=autonomy.did, mldsa_keys=mldsa_keys
    )
    print("   hand-off signed by the wrong party:", ok)

    # A hand-off with a missing link leaves a seam with nobody accountable.
    h3 = build_control_handoff(
        supervisor,
        robot_did=car.did,
        from_controller=remote_op.did,
        to_controller=supervisor.did,
        mode="teleoperated",
        handoff_at=t0 + timedelta(minutes=5),
        valid_seconds=3600,
        prev_handoff_id=h2["id"],
    )
    seam = check_control_continuity([h1, h2, h3])
    print(
        "   timeline with a skipped seam:",
        seam.ok,
        "| gaps:",
        len(seam.gaps),
        "| overlaps:",
        len(seam.overlaps),
    )

    # 3. Emergency stop, accepted only from the operations centre.
    stop = build_killswitch_credential(
        supervisor, target=car.did, reason="debris reported in lane 2", scope=["drive"]
    )
    ok, sub = verify_killswitch_credential(
        stop, keys, trusted_authorities={supervisor.did}, mldsa_keys=mldsa_keys
    )
    print("3. emergency stop from the supervisor:", ok, "| command:", sub["command"])
    prankster = new_signer()
    fake_stop = build_killswitch_credential(prankster, target=car.did, reason="prank")
    ok, _ = verify_killswitch_credential(
        fake_stop,
        {prankster.did: prankster.get_public_key_multikey()},
        trusted_authorities={supervisor.did},
        mldsa_keys={prankster.did: prankster.public_key_mldsa_multikey()},
    )
    print("   emergency stop from an outsider:", ok)

    # 4. Two-person rule: crossing a closed lane needs 2 of the 3 approvers.
    action = "cross-closed-lane-at-works-site-17"
    approvals = [
        build_action_approval(a, action_id=action, robot_did=car.did, valid_seconds=300)
        for a in (remote_op, supervisor)
    ]
    approver_set = {autonomy.did, remote_op.did, supervisor.did}
    ok, who = verify_action_authorization(
        approvals,
        action_id=action,
        robot_did=car.did,
        approver_keys=keys,
        threshold=2,
        approver_set=approver_set,
        mldsa_keys=mldsa_keys,
    )
    print("4. two approvals for the manoeuvre:", ok, "| approvers counted:", len(who))
    ok, who = verify_action_authorization(
        [approvals[0], approvals[0]],
        action_id=action,
        robot_did=car.did,
        approver_keys=keys,
        threshold=2,
        approver_set=approver_set,
        mldsa_keys=mldsa_keys,
    )
    print("   one approval sent twice:", ok, "| approvers counted:", len(who))


if __name__ == "__main__":
    main()
