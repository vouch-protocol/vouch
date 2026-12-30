# Vouch Protocol for autonomous vehicles

Self-driving passenger cars, robotaxis, autonomous trucks and delivery vehicles all raise the same questions, sooner or later:

- Is this really the vehicle it says it is?
- What software was it running, and was it allowed to drive here, in this weather?
- Who was in control at the moment something happened?
- What did it actually see, and where was it?
- Can anyone prove the recording was not edited?

Vouch Protocol answers each of these with a signed record that anyone can check, offline, with the signer's public key. These guides walk through every vehicle use case the current code supports, with real Python you can run and the real output it prints.

## Why sign a boundary the car already keeps

A self-driving car already knows where it may drive. Its operator draws the zone in the car's own software, and the car stays inside it. So why add signatures?

Because today that zone is the operator's own claim. Only the operator can say the car stayed inside, and it says so from its own logs. Vouch Protocol turns the zone into a credential, and that changes who can check it.

- **The right party grants it.** A city, a port, a campus or a depot owner signs the permission to drive there, with an end time. The car shows that grant, so the authority comes from whoever has the right to give it.
- **Anyone can check it, offline.** A traffic officer, an insurer, a depot gate or another fleet's car can verify the grant and the car's identity with a public key, with no access to the operator's systems and no need to trust its word.
- **The authority can take it back.** When a road closes for an emergency, the grant can be revoked or simply expire, and the car can learn of it even with a weak signal ([Revocation while offline](09-offline-revocation.md)).
- **It works across brands.** One format for every fleet, so a city can hand the same kind of grant to every operator and check them all the same way.
- **The record holds up later.** After an incident, signed records show which grant was in force and what the car reported about its position, signed at the time. That evidence stands even when the parties disagree.

The car's own driving and safety software stays in charge of keeping it inside the zone. Vouch Protocol adds the part anyone else can check.

## How to read these guides

Each guide starts with a road scenario, defines its terms, shows who signs and who verifies, then walks through the code step by step and shows how a forgery is refused. Every code block is a slice of a runnable script in [`examples/autonomous_vehicles/`](../../../examples/autonomous_vehicles/), and the output shown is what that script printed. The code blocks of each guide, read top to bottom, also form a script that runs on its own. `tests/test_autonomous_vehicle_examples.py` runs every script and every guide.

Install and run:

```bash
pip install vouch-protocol
python examples/autonomous_vehicles/01_vehicle_identity.py
```

The building blocks live in `vouch.profiles.robotics`. A vehicle is a robot with wheels as far as the code is concerned, so the functions use the word `robot` (`robot_did`, `mint_robot_identity`). The checks run in the shared Rust core, so the same credential verifies in Python, TypeScript, Go, Rust, Swift, Kotlin/JVM, .NET, C/C++ and the browser.

## A few words used everywhere

- **DID (decentralized identifier)**: a name such as `did:key:z6Mk...` or `did:web:fleet.example` that comes with a public key.
- **Credential**: a signed statement in the Verifiable Credentials format, signed with Ed25519 over its RFC 8785 canonical JSON bytes (`eddsa-jcs-2022`).
- **Verify offline**: check a signature with a key you already hold, with no call to any server.
- **Hash**: a SHA-256 fingerprint of some bytes. Change one byte and the hash changes.

## Use cases

| Use case | What it proves | Module and functions | Guide |
| --- | --- | --- | --- |
| Hardware-rooted vehicle identity | This key lives in this vehicle's secure element | `identity.mint_robot_identity`, `verify_robot_identity` | [01](01-vehicle-identity.md) |
| Manufacturer root of trust | A recognized manufacturer vouched for this vehicle, from one pinned anchor | `root_identity.build_robot_identity_credential`, `verify_robot_identity_chain` | [01](01-vehicle-identity.md) |
| Scannable vehicle passport | Operator, permitted uses and status, from a QR code, offline | `passport.build_passport`, `encode_passport`, `verify_passport` | [01](01-vehicle-identity.md) |
| Software release provenance | Which build, safety policy and settings this vehicle runs | `provenance.build_provenance_attestation`, `verify_provenance_attestation`, `config_hash` | [02](02-software-updates.md) |
| Over-the-air update history | The ordered chain of releases, each replacing the one before | `provenance.verify_provenance_chain`, `provenance_attestation_id` | [02](02-software-updates.md) |
| Operational design domain | The zones, speed, conditions and hours the vehicle is approved for | `odd.build_odd_credential`, `verify_odd_credential`, `check_in_domain` | [03](03-operating-domain.md) |
| In-domain interval reports | The vehicle stayed in its domain over an interval, rechecked by the verifier | `odd.build_odd_conformance`, `verify_odd_conformance` | [03](03-operating-domain.md) |
| Geofenced authority | Authority holds only while the vehicle is inside a region | `geoscope.build_geoscoped_grant`, `geoscope_permits` | [03](03-operating-domain.md) |
| Shift lease and physical limits | Short, offline-checkable limits on speed, speed near people, zones and hours | `lease.build_delegation_lease`, `lease_permits`, `verify_lease_chain`, `capability.check_physical_action` | [03](03-operating-domain.md) |
| Remote operation handoffs | Who was in control at any moment, autonomy or a remote operator | `teleop.build_control_handoff`, `verify_control_chain`, `controller_at`, `check_control_continuity` | [04](04-remote-operation.md) |
| Emergency stop | A stop came from an allowed authority | `blackbox.build_killswitch_credential`, `verify_killswitch_credential` | [04](04-remote-operation.md) |
| Two-person approval | M of N named approvers signed the same risky action | `physical_quorum.build_action_approval`, `verify_action_authorization` | [04](04-remote-operation.md) |
| Perception provenance | Which frames each sensor captured, in order, unedited | `perception.PerceptionLog`, `build_perception_attestation`, `verify_perception_segment` | [05](05-perception-and-localization.md) |
| Sensor fusion provenance | The world model acted on came from exactly these logged frames | `fusion.build_fused_attestation`, `verify_fused_attestation`, `verify_fusion_inputs` | [05](05-perception-and-localization.md) |
| Position plausibility | A claimed position was reachable since the last trusted one | `localization.kinematically_reachable` | [05](05-perception-and-localization.md) |
| Position confirmed by roadside units | Enough independent units measured distances that agree | `localization.build_range_observation`, `location_confirmed` | [05](05-perception-and-localization.md) |
| Vehicle-to-vehicle session | Two vehicles from different fleets agreed a limited scope | `handshake.build_hello`, `build_accept`, `verify_accept`, `build_confirm` | [06](06-v2v-and-platooning.md) |
| Proof of presence | A peer's claimed position matches the measured range | `presence.check_presence`, `build_presence_attestation` | [06](06-v2v-and-platooning.md) |
| Platoon membership and group actions | Who was in the platoon and who took part in a manoeuvre | `swarm.build_swarm_membership`, `build_collective_action`, `verify_collective_action` | [06](06-v2v-and-platooning.md) |
| Cross-checked hazard reports | Which reports are corroborated by other vehicles | `perception_consensus.build_perception_claim`, `cross_check_perception` | [06](06-v2v-and-platooning.md) |
| Local quarantine | Enough peers reported a vehicle as misbehaving, within a window | `quorum_trust.build_distress_attestation`, `is_quarantined` | [06](06-v2v-and-platooning.md) |
| Depot gate and charger access | The operator allowed this vehicle this operation, now, once | `access.build_access_grant`, `build_access_request`, `authorize_access`, `attenuates_grant` | [07](07-depot-charging-delivery.md) |
| Parcel chain of custody | Who held a parcel at each hop, and where its condition changed | `custody.build_release`, `build_handoff`, `verify_handoff_chain`, `locate_condition_change` | [07](07-depot-charging-delivery.md) |
| Hand-over to a customer | The handover stayed inside near-people limits, with a signed receipt | `handover.build_human_handover`, `build_handover_ack` | [07](07-depot-charging-delivery.md) |
| Event data recorder | An encrypted recording was not edited or cut short, checked without the key | `blackbox.BlackBoxLog`, `build_blackbox_head`, `verify_blackbox_head`, `segments.verify_log_stream` | [08](08-event-recorder-and-safety-record.md) |
| Safety record | Incident, near-miss and takeover counts that match the ledger | `safety_record.SafetyEventLog`, `build_safety_record`, `verify_safety_record` | [08](08-event-recorder-and-safety-record.md) |
| Driving heartbeat | The vehicle is live and stayed inside its limits this interval | `liveness.MotionCollector`, `build_robot_heartbeat`, `is_live` | [08](08-event-recorder-and-safety-record.md) |
| Revocation snapshots by risk | An offline revocation view is fresh enough for this action | `vouch.status.list.evaluate_snapshot_freshness`, `revocation.attach_credential_status` | [09](09-offline-revocation.md) |
| Dead-man revocation | A revocation switches on at a deadline unless renewed | `dtn_revocation.build_conditional_revocation`, `conditional_revocation_active` | [09](09-offline-revocation.md) |
| Carried proof of validity | This credential is in the fleet's signed valid set | `dtn_revocation.build_validity_root`, `verify_validity_witness` | [09](09-offline-revocation.md) |
| Relay freshness token | A relay vouched for the current network epoch | `freshness.build_freshness_token`, `verify_freshness_token` | [09](09-offline-revocation.md) |
| Autonomy that narrows offline | Limits tighten with time out of contact | `edge_trust.build_autonomy_schedule`, `autonomy_permits` | [09](09-offline-revocation.md) |
| Wear and narrowed limits | The vehicle's signed condition, and limits scaled down by it | `wear.build_wear_attestation`, `verify_wear_chain`, `attenuate_for_wear` | [10](10-lifecycle-wear-resale.md) |
| Ownership and resale | The chain of owners from the first | `lifecycle.build_ownership_transfer`, `verify_ownership_chain` | [10](10-lifecycle-wear-resale.md) |
| Key rotation | Each new key was authorised by the one before | `lifecycle.build_key_rotation`, `verify_key_history` | [10](10-lifecycle-wear-resale.md) |
| Scrappage | A recognised authority retired the vehicle | `lifecycle.build_decommission`, `verify_decommission` | [10](10-lifecycle-wear-resale.md) |
| Post-quantum proofs | A record carries Ed25519 and ML-DSA-44 proofs, each checked | `pq.sign_robot_post_quantum`, `verify_robot_post_quantum`, `verify_robot_credential`, `migrate_to_post_quantum` | [10](10-lifecycle-wear-resale.md) |
| Passenger consent | A passenger consented to this one recording | `consent.build_consent_token`, `verify_consent_token` | [11](11-passenger-consent.md) |
| Capture basis and redaction | The basis for each capture, kept as hashes | `consent.build_consent_evidence`, `verify_consent_evidence` | [11](11-passenger-consent.md) |
| AI assistant budget | A payment is inside the owner's limits and uses | `vouch.profiles.budgets.build_budget_credential`, `BudgetVerifier` | [12](12-in-car-assistant.md) |
| Delegation with conditions | A sub-agent's right traces to the owner, with every condition kept | `vouch.profiles.reasoning.caveats.build_capability`, `verify_capability` | [12](12-in-car-assistant.md) |
| Signed AI assistant requests | This request came from this AI assistant, unchanged | `Signer.sign`, `vouch.verify` | [12](12-in-car-assistant.md) |

Every entry in the table is supported now.

## The guides

1. [Vehicle identity and the manufacturer root of trust](01-vehicle-identity.md)
2. [Software updates and provenance](02-software-updates.md)
3. [Operating domain and geofenced authority](03-operating-domain.md)
4. [Remote operation and the emergency stop](04-remote-operation.md)
5. [Perception, sensor fusion and localization](05-perception-and-localization.md)
6. [Vehicle-to-vehicle trust and platooning](06-v2v-and-platooning.md)
7. [Depot access, charging and parcel delivery](07-depot-charging-delivery.md)
8. [Event data recorder and safety record](08-event-recorder-and-safety-record.md)
9. [Revocation while offline](09-offline-revocation.md)
10. [Lifecycle, wear and resale](10-lifecycle-wear-resale.md)
11. [Passenger consent and privacy](11-passenger-consent.md)
12. [The in-car AI assistant](12-in-car-assistant.md)

## How the pieces fit on one trip

A robotaxi leaves the depot. The gate checks its access grant (07). The car carries a hardware-rooted identity vouched for by its manufacturer (01), a signed record of the software it runs (02), its approved operating domain and tonight's shift lease (03).

On the road it records every sensor frame and signs what it fused (05), checks its position against physics and roadside units (05), and agrees limited sessions with vehicles from other fleets (06). Every interval it signs a heartbeat and an in-domain report (08, 03).

At road works a remote operator takes over and hands back, each step signed (04). In a tunnel, its authority narrows with time out of contact, and a lease revoked while it was underground stops working on schedule (09).

Back at the depot it charges (07), its wear is recorded (10), and its event recorder and safety record are ready for anyone entitled to check them (08). The passenger's consent for the cabin camera is bound to that ride's recording (11), and the in-car AI assistant paid for the charge inside its budget (12).

## Standards

These records are designed to support evidence for the processes that automotive standards and regulations describe, including ISO/SAE 21434 and UN R155 (cybersecurity), UN R156 (software updates), ISO 26262 and ISO 21448 (functional safety and SOTIF), the SAE J3016 driving-automation levels and event-data-recorder rules. Using them does not by itself make a product compliant with any of these.

## More

- The full robotics reference: [`docs/robotics.md`](../../robotics.md)
- Offline and disconnected operation: [`docs/dtn-bounded-staleness-revocation.md`](../../dtn-bounded-staleness-revocation.md)
