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

{{code:04_remote_operation.py|from datetime import|def main}}

**1. Hand control over and back.** Each handoff is signed by the receiver. `verify_control_chain` needs the controller the chain starts from (`origin_controller`), so nobody can start a chain by "taking control from themselves". It checks each signature, each link, the time order, and that each earlier handoff was still valid when the next began.

{{code:04_remote_operation.py|car = new_signer()|at = }}

**2. Ask who was in control at a moment, and whether the timeline has holes.** `controller_at` returns the controller at a given time. `check_control_continuity` reports any seam where the next handoff does not start from the previous controller: a gap with nobody accountable, or two controllers claiming the same moment.

{{code:04_remote_operation.py|at = |# 3. Emergency stop}}

**3. Accept an emergency stop only from the operations centre.** `trusted_authorities` is the allowlist. A stop from anyone else fails, however well formed it is.

{{code:04_remote_operation.py|# 3. Emergency stop|# 4. Two-person}}

**4. Require two approvers for a risky manoeuvre.** Each approver signs the same action id for this car. `verify_action_authorization` counts distinct valid approvers from the named set and authorizes only at the threshold. Approvals are short-lived (15 minutes at most by default).

{{code:04_remote_operation.py|# 4. Two-person|if __name__}}

## How a forgery is refused

- **A handoff signed by the wrong party**: the remote operator cannot sign "autonomy took back control" to push the blame onto the software. A handoff must be signed by the controller receiving control.
- **A chain that starts anywhere else**: without the right `origin_controller`, the chain fails.
- **An emergency stop from an outsider**: refused by the allowlist.
- **One approval counted twice**: the same approver counts once. An approval for a different action, a different car, or from outside the approver set does not count.

## Run it

```bash
python examples/autonomous_vehicles/04_remote_operation.py
```

{{output:04_remote_operation.py}}

## Good to know

- The DIDs of controllers can be did:web names of the operations centre and its staff roles, so a handoff names a real, accountable party.
- Store the handoffs in the event recorder from [Event data recorder and safety record](08-event-recorder-and-safety-record.md), so the control history and the vehicle data sit in one tamper-evident log.
- Every check runs on the car with keys it already holds, so it keeps working when the link to the operations centre drops.

Next: [Perception, sensor fusion and localization](05-perception-and-localization.md). Back to the [index](README.md).
