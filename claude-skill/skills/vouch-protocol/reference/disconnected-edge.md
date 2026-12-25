# Disconnected-Edge Trust (including space)

Vouch Protocol makes trust decisions locally, with no live connection to a home server. Use this for robots and devices that often can't reach home: in orbit, on the lunar surface, deep underground, under water, or anywhere a round trip to an Earth-based registry is impossible or too slow for a real-time decision.

Space is the hardest case. The same building blocks serve any disconnected robot, so a satellite constellation and an underground mine use one mechanism.

## The general class: DDIL environments

Space is the headline example, but the wider group is what defense and communications people call **DDIL (Denied, Degraded, Intermittent, or Limited)** connectivity.

Every one of these works the same way:

1. Hand out trust anchors (the public keys you trust) during a contact window.
2. Verify offline.
3. Limit how old your revocation news may be, based on how serious the action is.

| Domain | Example edge nodes | Why the round trip fails |
| --- | --- | --- |
| Orbital / cislunar | satellites, rovers, probes, cislunar relays | light-time and line-of-sight windows |
| Subsea | ROVs, AUVs, ocean gliders, pipeline crawlers | RF does not penetrate water; acoustic links are kbps |
| Subterranean | mining, tunnel-boring, cave rescue, deep wells | rock blocks all RF |
| Polar / remote wilderness | Antarctic stations, wildfire crews, remote sensors | no infrastructure, satellite-only, weather outages |
| Tactical / defense edge | dismounted units, BLOS UAV swarms, GPS-denied ops | connectivity actively denied by an adversary |
| Aviation | transoceanic flights, high-altitude platforms, BVLOS drones | no continuous ground link |
| Maritime | vessels mid-ocean, autonomous shipping, offshore rigs | intermittent, expensive satcom |
| Grid / industrial | substations, pipeline SCADA, field agriculture robots | air-gapped by design or no cell coverage |

The same Vouch Protocol code serves all of these. Only the physical link and how often contact happens change.

## Why offline verification is possible

A Vouch Protocol credential is a self-contained `eddsa-jcs-2022` Verifiable Credential. To verify it, you need the issuer's public key. You don't need a live network call.

So two nodes that hold each other's trust anchors can authenticate and pass authority to each other with no connection home.

**One thing to be clear about:** offline trust works because trust anchors are handed out during a contact window. That step doesn't go away.

Vouch Protocol makes the offline exchange sound and makes staleness (how old your information is) explicit. It doesn't pretend a node can trust a peer it has never had any root for. "Spontaneous discovery with no prior configuration" is a myth: the trust anchors are the configuration, and they must be synced at some point.

## What runs offline today

- **Offline mutual authentication.** Two nodes in different trust domains run the three-message robot-to-robot handshake (HELLO, ACCEPT, CONFIRM). They agree a session whose scope is the overlap of what each side offers, never the union. No central broker. (`vouch.profiles.robotics.handshake`)
- **Authority that travels with the craft.** A short-lived, scope-bounded `DelegationLeaseCredential` and a scannable passport let a probe or rover prove what it's allowed to do, and act on it while out of contact. Leases nest, and each sub-grant can only narrow the one above it. (`vouch.profiles.robotics.lease`, `vouch.profiles.robotics.passport`)
- **Provenance at the moment of capture.** Signed perception provenance ties each sensor frame's hash to the node's key and links the frames by hash. So a node can prove what its sensors saw, and a swapped frame is detectable. (`vouch.profiles.robotics.perception`)

## The hard part: revocation that is honest about time

Authentication, delegation and provenance all verify offline against anchors handed out earlier. Revocation is different. It's a question of freshness, not of signatures.

A disconnected verifier holds a status-list snapshot synced at last contact. A credential revoked after that sync still looks valid to it. `verify_status` honestly answers only "revoked per the snapshot I hold."

Vouch Protocol handles this with **bounded-staleness revocation**:

1. The verifier uses its own clock (`now=`, which every disconnected-edge verifier takes).
2. It weighs the age of its last-synced snapshot against how serious the action is.
3. It fails closed (refuses) when its view is too old.

```python
from vouch.status.list import evaluate_freshness, CONSEQUENCE_CRITICAL

# snapshot = the BitstringStatusListCredential synced at last contact (or None)
# now = this node's own clock
verdict = evaluate_freshness(tier=CONSEQUENCE_CRITICAL, snapshot=snapshot, now=now)
if verdict.allow and not revoked_bit:
    ...  # authorize
```

Consequence tiers and their default staleness budgets (each deployment can change them):

| Tier        | Example                          | Default budget |
| ----------- | -------------------------------- | -------------- |
| `routine`   | a telemetry beacon               | 30 days        |
| `sensitive` | accept a data-payload handoff    | 24 hours       |
| `critical`  | execute a physical maneuver      | 1 hour         |

The gate fails closed whenever things are unclear:

- An unknown tier is treated as critical.
- A snapshot past its own `validUntil`, or with a malformed `validFrom`, is treated as absent.
- An absent snapshot allows only routine actions.
- A *known* revocation always denies, however fresh the snapshot is.

There's also a **presenter-side proof of freshness**, where the one presenting the credential proves it's recent:

- A relay issues a short-lived `FreshnessToken`. That's a SessionVoucher bound to a monotonic DTN epoch (a counter that only goes up; DTN is delay-tolerant networking).
- The verifier requires the presenter to show one within an epoch window set by the tier.
- Epochs are used instead of wall-clock time because clocks drift on disconnected nodes.

## Where this is defined

- Spec: `docs/dtn-bounded-staleness-revocation.md`
- Runnable example: `examples/disconnected_exchange_demo.py`. Two nodes complete the full offline exchange over a simulated high-latency link, with the socket layer turned off to prove nothing phones home.
- API: `vouch.status.list.evaluate_freshness`, `FreshnessVerdict`, `DEFAULT_STALENESS_BUDGETS`, `CONSEQUENCE_ROUTINE` / `_SENSITIVE` / `_CRITICAL`
- Robotics primitives: `vouch.profiles.robotics` (handshake, lease, passport, perception)

## Shipped disconnected-edge modules (disclosed PAD-106 to PAD-124)

All of these are implemented as open-layer formats and verifier checks. Getting readings from hardware (such as ranging, TPM and orbital propagators) is the caller's job.

- `vouch.status.list.evaluate_freshness`: consequence-tiered revocation staleness (106)
- `vouch.profiles.robotics.freshness`: presenter freshness token + graded trust decay (107, 119)
- `vouch.profiles.robotics.presence`: channel-geometry (range/Doppler) proof of presence (108)
- `vouch.profiles.robotics.geoscope`: ephemeris/geometric-scoped authority (109)
  - A grant holds only `id`, `grantId`, `region`, `physicalScope` and
    `parentGrantId`. `verify_geoscoped_sub_grant` checks a sub-grant against its
    signed parent grant, with two key sets: `root_keys` (who may issue a root
    grant; the parent must be one) and `holder_keys` (the key of the party the
    parent goes to; a did:key holder needs none). The sub-grant is signed by
    that holder or by the parent's issuer, names the parent, has its own grant
    id, ends no later, sits inside the parent's region and keeps or narrows the
    parent's limits.
- `vouch.profiles.robotics.quorum_trust`: swarm quarantine, quorum-of-orbits, key continuity (110, 111, 116)
- `vouch.profiles.robotics.dtn_revocation`: dead-man revocation, carried validity witness (112, 120)
- `vouch.profiles.robotics.localization`: proof-of-location, kinematic plausibility, beam presence (113, 114, 121)
- `vouch.profiles.robotics.edge_trust`: time-quality, autonomy envelope, integrity-risk narrowing (115, 117, 118)
- `vouch.profiles.robotics.perception_consensus`: Byzantine sensor agreement, mesh standing (122, 123)
- `vouch.profiles.robotics.bundle`: DTN Bundle Protocol custody binding (124)

## Hardware-facing seam

`vouch.profiles.robotics.hardware` is where real devices plug in.

It defines typed Protocols (interfaces your drivers fill in): `NavigationSource`, `RangeSensor`, `DopplerSensor`, `PointingSource`, `ClockSource`, `EpochSource`, `IntegrityMonitor`. A platform implements them with its own drivers.

It also ships:

- `Simulated*` reference implementations,
- capture and verify-live adapters: `capture_presence_attestation`, `verify_presence_live`, `capture_range_observation`, `capture_beam_presence`, `capture_time_quality`, `capture_integrity_risk`, `issue_freshness_token`, `check_kinematics_live`.

A driver only needs to match the Protocol's shape (duck typing). The trust logic doesn't change.

This is the line between two worlds. On one side are the trust checks, which are deterministic and testable. On the other is platform sensing: radio ranging, IMU/GNSS, laser terminal attitude, TPM, radiation monitor, relay epoch counter.
