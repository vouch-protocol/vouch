# Remote operation and the emergency stop

A robotaxi reaches a lane closed for road works. Cones everywhere, a worker waving traffic through on the wrong side. The driving software is not sure, so it asks for help.

A remote operator at the operations centre takes over, guides the car past the works and hands control back.

Two minutes later there is a scrape on the side of the car. Who was driving at that moment?

This guide shows how each change of control becomes a signed record, how an emergency stop is accepted only from the right people, and how a risky manoeuvre can require two approvers.

## Words used here

- **Controller**: whoever is driving at a given moment. It can be the driving software (which has its own DID) or a human remote operator.
- **Control handoff**: a signed record that one controller took over from another, with a mode of `autonomous`, `teleoperated` or `shared`. The party taking control signs it, because that party takes on the responsibility.
- **Control chain**: the list of handoffs, each naming the one before.
- **Kill switch credential**: a signed emergency stop that says who issued it, for which vehicle, why, and over what scope.
- **Physical quorum**: a rule that an action needs approvals from at least M of a named set of N people, each signing the same action.

## Who signs and who verifies

| Record | Signs | Verifies |
| --- | --- | --- |
| Each handoff | The controller taking over | The car, the operations centre, investigators |
| Emergency stop | An authority on the vehicle's allowlist | The car, before it acts on the stop |
| Approvals for a risky action | Each approver | The car, which counts distinct valid approvers |

## Step by step

```python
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
```

**1. Hand control over and back.** Each handoff is signed by the receiver. `verify_control_chain` needs the controller the chain starts from (`origin_controller`), so nobody can start a chain by "taking control from themselves". It checks each signature, each link, the time order, and that each earlier handoff was still valid when the next began. Every signature check in this guide now gets the signers' ML-DSA keys too.

```python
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
print("1. control chain verifies:", ok, "| in control now is autonomy:", current == autonomy.did)
```

**2. Ask who was in control at a moment, and whether the timeline has holes.** `controller_at` returns the controller at a given time. `check_control_continuity` reports any seam where the next handoff does not start from the previous controller: a gap with nobody accountable, or two controllers claiming the same moment.

```python
at = (t0 + timedelta(minutes=1, seconds=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
who = controller_at([h1, h2], at)
print("2. in control 80 s after the first hand-off was the remote operator:", who == remote_op.did)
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
```

**3. Accept an emergency stop only from the operations centre.** `trusted_authorities` is the allowlist. A stop from anyone else fails, however well formed it is.

```python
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
```

**4. Require two approvers for a risky manoeuvre.** Each approver signs the same action id for this car. `verify_action_authorization` counts distinct valid approvers from the named set and authorizes only at the threshold. Approvals are short-lived (15 minutes at most by default).

```python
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
```

## How a forgery is refused

- **A handoff signed by the wrong party**: the remote operator cannot sign "autonomy took back control" to push the blame onto the software. A handoff must be signed by the controller receiving control.
- **A chain that starts anywhere else**: without the right `origin_controller`, the chain fails.
- **An emergency stop from an outsider**: refused by the allowlist.
- **One approval counted twice**: the same approver counts once. An approval for a different action, a different car, or from outside the approver set does not count.

## Run it

```bash
python examples/autonomous_vehicles/04_remote_operation.py
```

```text
1. control chain verifies: True | in control now is autonomy: True
2. in control 80 s after the first hand-off was the remote operator: True
   timeline continuous: True
   hand-off signed by the wrong party: False
   timeline with a skipped seam: False | gaps: 1 | overlaps: 1
3. emergency stop from the supervisor: True | command: emergency_stop
   emergency stop from an outsider: False
4. two approvals for the manoeuvre: True | approvers counted: 2
   one approval sent twice: False | approvers counted: 1
```

## Good to know

- The DIDs of controllers can be did:web names of the operations centre and its staff roles, so a handoff names a real, accountable party.
- Store the handoffs in the event recorder from [Event data recorder and safety record](08-event-recorder-and-safety-record.md), so the control history and the vehicle data sit in one tamper-evident log.
- Every check runs on the car with keys it already holds, so it keeps working when the link to the operations centre drops.

Next: [Perception, sensor fusion and localization](05-perception-and-localization.md). Back to the [index](README.md).
