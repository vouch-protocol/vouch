# Robotics: the complete guide to Vouch Protocol for robots and embodied agents

Vouch Protocol gives robots the same signed identity, accountability and
ongoing trust it gives software agents. It also adds the pieces that only
matter once an agent has a body and can hurt someone.

Use this guide when you build, run, inspect or insure a robot and need to prove
who it is, what it ran, what it was allowed to do, and what it actually did.

Each capability below covers the same things, in the same order: what it is,
the problem it solves, how it works, the API, a worked example, and exactly
what verification checks.

## The shared foundation

Every robotics piece is built on the same machinery as the rest of Vouch
Protocol. So there's nothing new to trust at the cryptography level:

- Credentials are W3C Verifiable Credentials with an `eddsa-jcs-2022` Data
  Integrity proof. That's an Ed25519 signature over the RFC 8785 JCS canonical
  bytes, a SHA-256 digest, and `proofValue` as multibase base58btc.
- Binary values that aren't keys (attestations, config hashes, ciphertext,
  entry hashes) use multibase base64url: a leading `u`, then base64url-no-pad.
- The same credential verifies in every language:
  - The logic lives once in the Rust core (`core/vouch-core`, module
    `robotics`). It reaches Swift, Kotlin/JVM, .NET, C/C++ and the browser
    through the UniFFI and WASM wrappers.
  - Python, TypeScript and Go each carry a byte-identical reference
    implementation (`vouch.profiles.robotics`, `packages/sdk-ts/src/robotics`,
    `go-sidecar/robotics`).
  - A robotics credential signed in any one of them verifies in all the
    others. The shared interop vector in `test-vectors/robotics/vector.json`
    proves it.

These are open formats plus reference implementations. Hosted black-box storage
and fleet-scale kill-switch infrastructure are left to whoever deploys them.

One design rule runs through the whole module: the core doesn't care what
hardware it runs on, and it always gives the same output for the same input.
It never reaches for a clock, a random number or a TPM by itself. The caller
passes in timestamps, nonces, session ids and hardware attestations. So output
can be reproduced, and a real deployment can send signing to a secure element
while a test sends it to a software key.

## What every robotics verifier asks for

A robotics verifier never guesses who signed. Each one needs the inputs below,
and refuses without them:

- **Both public keys.** A signed robot credential carries two signatures,
  Ed25519 and ML-DSA. A `did:key` name holds only the Ed25519 key, and a map of
  Ed25519 keys does not hold the ML-DSA one. So also pass
  `mldsa_keys={did: signer.public_key_mldsa_multikey()}`, with every signer in
  it. An agent with a web address identity (did:web) lists both keys in its web
  document.
- **A key source.** Pass a key map (`{DID: key}`), a set of trusted issuers, or
  pin the issuer's key. With none of these, a `did:key` issuer verifies only
  when you pin it or the verifier's trusted-issuer set names it. A
  trusted-issuer set is a set or list of DIDs, never a single string.
- **An origin** for any chain of ownership, custody or control. The chain is
  checked from the party you name (`origin_owner=`, `origin_actor=`,
  `origin_body=`). So a chain that looks valid but starts somewhere else is
  refused.
- **A time.** Verifiers that decide whether something is current take `now=`.
  The delayed-network verifiers (disconnected edge) need it too.
  `lease_permits` checks the lease again each time it's asked, every time.
- `verify_accept` (the handshake) needs the ACCEPT's `issuedAt`, no more than 300
  seconds old, and a session of at most 3600 seconds.
- `check_conformance(credentials, profile_id, robot_did=...)` takes the robot
  the report is about.
- Numbers in a signed robotics credential are whole numbers within plus or minus
  (2^53 - 1), the same range in every language.

In the worked examples below, a name such as `robot`, `operator`, `owner`,
`approver_one` or `agent` is a `Signer` made with
`Signer.from_keypair(generate_identity())`, and `robot_did` is `robot.did`.

---

## 1. Hardware-rooted identity

`vouch.profiles.robotics.identity`

What it is: a `RobotIdentityCredential` that ties a robot's software identity
key to a physical hardware root of trust: a TPM, a secure enclave or an
on-board secure element. It also records the robot's make, model, serial,
owner and lifecycle history. Use it so a robot can prove which machine it is.

The problem it solves: a software-only identity can be copied to another
machine. If a robot's DID and key live in a config file, a cloned robot looks
exactly like the original. Rooting the identity in hardware means it can't be
moved: it's provably tied to one piece of silicon.

How it works:

1. The robot issues the credential to itself, with its own Ed25519 key.
2. The hardware root signs a binding: the JCS canonical bytes of
   `{"key": <robot key multibase>, "robotDid": <robot DID>}`.
3. That signature goes into `credentialSubject.hardwareRoot.attestation`, next
   to the hardware root's own public key.

So verification checks two separate signatures:

- the credential proof (the robot key signed the document), and
- the hardware attestation (the hardware root signed the binding that ties that
  key to that DID).

The API: `mint_robot_identity` and `verify_robot_identity`. There's also the
`robot_identity_binding` helper, which returns the exact bytes a TPM-backed root
must sign, so a hardware backend can sign them outside the SDK. The reference
SDKs add a `SoftwareRootOfTrust` for development, and a `HardwareRootOfTrust`
interface that a real backend implements.

Worked example (Python):

```python
from vouch import Signer, generate_identity
from vouch.profiles.robotics import identity

robot = Signer.from_keypair(generate_identity("robot.example.com"))     # a did:web identity
robot_did = robot.did
root = identity.SoftwareRootOfTrust(kind="TPM")          # a real deployment uses the TPM
cred = identity.mint_robot_identity(
    robot, root,
    make="Acme Robotics", model="AR-7", serial="SN-000123",
    owner="did:web:owner.example.com",
)
keys = {robot.did: robot.get_public_key_multikey()}      # DID -> Ed25519 key
robot_mldsa = {robot.did: robot.public_key_mldsa_multikey()}   # DID -> ML-DSA key
ok, subject = identity.verify_robot_identity(cred, keys, mldsa_keys=robot_mldsa)
assert ok and subject["make"] == "Acme Robotics"
```

Security boundary: verification fails closed (refuses) if any of these is true:

- the type is wrong,
- the credential proof is invalid,
- the hardware public key is missing or isn't Ed25519, or
- the attestation doesn't verify against the binding.

Say an attacker swaps in their own hardware key and re-signs the credential. It
still fails, because the attestation no longer matches the `{key, robotDid}`
binding.

---

## 2. Model and config provenance

`vouch.profiles.robotics.provenance`

What it is: a signed `ModelProvenanceAttestation`. It records the
vision-language-action (VLA) model name, the weights hash, the safety policy and
a hash of the running configuration. Use it to prove what software a robot was
running.

The problem it solves: "what software and safety policy was this robot running
when the incident happened?" Without a signed record, the answer is whatever the
logs say after the fact. Provenance makes it signed and tamper-evident (any
change shows), and it survives over-the-air (OTA) updates.

How it works:

- The attestation carries a `vla` block with `modelName`, `weightsHash`,
  `safetyPolicy`, an optional `version`, and a `configHash`.
- The config hash is the multibase SHA-256 of the JCS-canonical config object.
  So any verifier can reproduce it from the same config, and spot drift.
- On an OTA update, the robot signs a new attestation with a `supersedes` link
  to the previous one. That forms a chain you can walk to answer "what was
  running at time T?".

The API: `build_provenance_attestation`, `verify_provenance_attestation` and
`config_hash`. If you pass the config to the verifier, it also checks that the
recorded `configHash` reproduces.

Worked example (TypeScript):

```ts
import { buildProvenanceAttestation, verifyProvenanceAttestation } from '@vouch-protocol-official/sdk';

const att = await buildProvenanceAttestation(signer, {
  robotDid, modelName: 'openvla-7b', weightsHash: 'u...', safetyPolicy: 'did:web:authority#policy-v3',
  config: { temperature: 0.0, max_torque: 12.5, guardrails: ['no_humans_zone'] },
});
const { ok, subject } = verifyProvenanceAttestation(att, publicKey, config);
```

Security boundary: verification fails on a wrong type, an invalid proof, or,
when a config is supplied, a `configHash` that doesn't match. Anyone holding the
expected config can spot a robot running a different config from the one it
attested.

---

## 3. Physical capability scope

`vouch.profiles.robotics.capability`

What it is: a `PhysicalCapabilityScope` credential that carries physical
limits: max force, max speed, a tighter speed cap near humans, allowed zones and
shift windows. A controller checks it before every movement (actuation). Use it
to set how hard, how fast and where a robot may move.

The problem it solves: a permission like "operate the arm" says nothing about
how hard or how fast. Physical scope makes those limits signed and enforced. It
also makes handed-down authority shrink-only. So a sub-task can never quietly
give itself more force, or a wider zone, than its parent.

How it works:

- The scope is a JSON object inside the credential subject.
- A controller calls the check function with a proposed action. It gets back
  whether the action is allowed, plus a reason for each limit it breaks.
- A scope sets at least one of five limits (`maxForceN`, `maxSpeedMps`,
  `maxSpeedNearHumansMps`, `allowedZones`, `shiftWindows`) and uses only those
  names. A misspelt name, an empty scope, or a whole credential in the scope's
  place allows nothing.
- An action gives every value the scope limits. A scope with `maxForceN` needs
  the action's force, a speed cap needs its speed, `allowedZones` needs its
  zone, and `shiftWindows` needs its time. A value left out is refused with
  `field_missing: <name>`. An action that does not say whether a person is near
  is checked against the near-humans cap. To say no person is near, say so:
  `near_humans=False` in Python, `near_humans: Some(false)` in Rust,
  `nearHumans: false` in TypeScript and JSON, `NoHumansNear: true` in Go.
  In Rust, `near_humans` is an `Option<bool>`, and `None` counts as near.
- A robotics call refuses a request member it does not read, with its name.
  So a misspelt pin such as `subjectDID` (for `subjectDid`) or `robotDID` (for
  `robotDid`) stops the call instead of being skipped. In TypeScript, a limit
  set to `undefined` inside any object is sent as `null`, so it is refused the
  same way as Python's `None`.
- Delegation follows an attenuation rule (attenuation means "can only narrow").
  A child scope is valid only if:
  - every numeric cap is less than or equal to the parent's,
  - every allowed zone is a subset of the parent's, and
  - every shift window fits inside some parent window.

The API: `build_physical_scope_credential`, `check_physical_action` (returns ok
plus reasons) and `attenuates(parent, child)` (the narrow-only guard). The check
and attenuation functions accept both native and JSON-decoded scope shapes. So
a scope issued in one language is enforced the same way in another.

Worked example (Go):

```go
scope := cred["credentialSubject"].(map[string]any)["physicalScope"].(map[string]any)
// The scope sets maxSpeedMps 2.0 and maxSpeedNearHumansMps 0.5.
res := robotics.CheckPhysicalAction(scope, robotics.PhysicalAction{
    SpeedMps: ptr(1.5), NearHumans: true,   // rejected: near-humans cap is 0.5 m/s
})
// res.OK == false, res.Reasons == ["near_humans speed_exceeded: 1.5 m/s > 0.5 m/s"]
```

Security boundary: the runtime check rejects an action that goes over any
granted limit, or that leaves out a value the scope limits. A limit the scope
does not name is left open, by design. The same rules hold for leases,
geoscoped grants, operating domains and handover envelopes. An operating
domain limits at least one thing, and a handover envelope sets both a force
cap and a speed cap. The attenuation
check stops a child from gaining power. A child is rejected if it raises a cap,
drops a cap the parent set, adds a zone outside the parent's set, or widens a
window.

---

## 4. Robot-to-robot trust handshake

`vouch.profiles.robotics.handshake`

What it is: a three-message exchange (HELLO, ACCEPT, CONFIRM). Two robots from
different organisations use it to check each other's identity and agree on a
limited cooperation session. Use it when robots from different fleets meet and
must work together.

The problem it solves: when robots from different fleets meet, each needs to
know the other is who it claims to be. They also need to agree on a safe,
limited set of shared actions, with no central authority in the middle.

How it works:

1. The initiator signs a HELLO that proposes a scope and a fresh nonce (a
   one-time random value).
2. The responder checks the HELLO signature, and checks the initiator's
   `did:web` domain against its trust policy.
3. The responder signs an ACCEPT. Its `boundedScope` is the overlap
   (intersection) of the proposed scope and what the responder offers, never
   the union.
4. The initiator checks the ACCEPT, and confirms the nonce matches its HELLO.
5. The initiator signs a CONFIRM, which closes the session.

Each message is an `eddsa-jcs-2022` signed object, so checking identity reuses
the shared verifier.

The API: `build_hello`, `build_accept`, `verify_accept`, `build_confirm`,
`verify_confirm`, plus `TrustPolicy` (allow by domain, or accept unknowns
explicitly) and `BoundedSession`.

Trust policy rules:

- A trust policy names a `did:web` by its domain. A domain on its own trusts
  that one DID only. `"partner.example.com"` trusts
  `did:web:partner.example.com` and nothing under it.
- To trust a DID with a path, name it with the path, joined by a colon:
  `"partner.example.com:team"` trusts `did:web:partner.example.com:team`.
- A `did:webvh` DID is trusted under the same name.
- A HELLO names the responder it's for (`peer_did`).
- An ACCEPT must carry an `issuedAt` no more than 300 seconds old, and the
  session it grants lasts at most 3600 seconds.

Worked example (Python):

```python
from vouch import Signer, generate_identity
from vouch.profiles.robotics import handshake

a = Signer.from_keypair(generate_identity("robot-a.example.com"))
b = Signer.from_keypair(generate_identity("robot-b.example.com"))
a_keys = {a.did: a.get_public_key_multikey()}
b_keys = {b.did: b.get_public_key_multikey()}
a_mldsa = {a.did: a.public_key_mldsa_multikey()}
b_mldsa = {b.did: b.public_key_mldsa_multikey()}

policy = handshake.TrustPolicy(trusted_domains={"robot-a.example.com"})
hello = handshake.build_hello(a, proposed_scope=["lift", "carry", "scan"], peer_did=b.did)
accept = handshake.build_accept(b, hello=hello, hello_public_key=a_keys,
                                policy=policy, offered_scope=["carry", "scan", "weld"],
                                mldsa_keys=a_mldsa)
ok, session = handshake.verify_accept(accept, b_keys, hello=hello, expected_nonce=hello["nonce"],
                                      mldsa_keys=b_mldsa)
print(ok, session.scope)                                  # True ['carry', 'scan']
confirm = handshake.build_confirm(a, session=session)
print(handshake.verify_confirm(confirm, a_keys, accept=accept, mldsa_keys=a_mldsa))   # True
```

Security boundary:

- The responder signs an acceptance only if the HELLO signature verifies and the
  initiator's domain passes the policy.
- The session scope is the overlap of both offers, so neither side can widen the
  other's grant.
- The nonce ties the acceptance to its HELLO.
- A tampered message fails signature verification.

---

## 5. Black box and kill switch

`vouch.profiles.robotics.blackbox`

Two related capabilities ship together: a flight recorder, and a signed
emergency stop.

**The black box** is a flight recorder you can only add to. It's encrypted with
AES-256-GCM, and each entry is linked to the one before by a hash.

- Each entry encrypts its payload under a 32-byte key. The encrypted blob is
  `nonce(12) || ciphertext || tag(16)`, the same layout in every language.
- Each entry also carries a `seq`, a `prevHash` linking to the previous entry,
  and an `entryHash` over its own JCS-canonical body.

That gives two separate properties:

- The chain shows tampering without the key. Any changed field breaks its
  `entryHash`, and any reordering breaks `prevHash`.
- The payloads open only with the key.

So an auditor can prove nothing was changed, without being able to read the
contents. The key holder can read them.

**The kill switch** is an emergency stop you can verify. A
`KillSwitchCredential` proves who issued the stop, over what scope, and why.
With an attested-authority allowlist, verification rejects any issuer that isn't
on the list. So a rogue actor can't forge a stop that looks legitimate.

The API: `BlackBoxLog` (append, open, head, entries), `open_entry`,
`verify_blackbox_chain`, `genesis_prev_hash`, plus
`build_killswitch_credential` and `verify_killswitch_credential`.

Worked example (Python):

```python
import os
from vouch.profiles.robotics import blackbox

key = os.urandom(32)
log = blackbox.BlackBoxLog(key)                        # 32-byte AES key
entry = log.append("motion", {"speed": 1.5, "joint": "elbow"})
ok, error = blackbox.verify_blackbox_chain(log.entries())     # verifiable without the key
payload = log.open_entry(entry)                        # only the key holder can read this
assert ok and payload["speed"] == 1.5

stop = blackbox.build_killswitch_credential(operator, target=robot_did,
                                            reason="human in path", scope=["arm", "drive"])
ok, subject = blackbox.verify_killswitch_credential(
    stop, {operator.did: operator.get_public_key_multikey()},
    trusted_authorities={operator.did},
    mldsa_keys={operator.did: operator.public_key_mldsa_multikey()})
assert ok
```

Security boundary:

- Chain verification fails on a seq gap, a broken `prevHash` link, or a
  recomputed `entryHash` that doesn't match (tampering).
- Decryption fails under the wrong key.
- The kill switch fails on a wrong type, an invalid proof, or, with an
  allowlist, an issuer that isn't an attested authority.

---

## 6. Scannable robot passport

`vouch.profiles.robotics.passport`

What it is: a small, signed `RobotPassport`, encoded into a `vouch-passport:`
URI for a QR code or NFC tag. Anyone can scan it to check a robot's owner,
allowed actions, certification and current standing, offline, with no network
call. Think of a passport photo page you can check without phoning the embassy.

The problem it solves: a person standing in front of a robot needs to know it's
legitimate and what it's allowed to do, often with no connection. The passport
puts a summary you can verify on the robot itself.

How it works:

- The passport credential carries the robot's identity summary and a `status`
  (active, suspended or decommissioned).
- `encode_passport` turns the JCS-canonical credential into a multibase payload
  behind the `vouch-passport:` scheme. So a scanner checks the signature
  locally.
- The encoding always gives the same output for the same input. So a passport
  encoded in any language decodes and verifies in the others.

The API: `build_passport`, `encode_passport`, `decode_passport`,
`verify_passport`.

Security boundary:

- Verification is fully offline. The verifier supplies the issuer key.
- An expired passport fails.
- A suspended or decommissioned passport still verifies, but its status is
  shown. So a scanner refuses to cooperate, instead of quietly treating it as
  inactive.
- A tampered passport, or a wrong type, is rejected.

---

## 7. Robot liveness heartbeat

`vouch.profiles.robotics.liveness`

What it is: a `RobotHeartbeatCredential` that a robot signs about itself at
regular intervals. Use it to keep proving a robot is still inside its limits, long
after it was first trusted.

Each heartbeat carries a "motion digest": a summary of what the robot physically
did over the interval. That's peak force in newtons, peak speed in m/s, peak
speed while a human was near, and a count of zone breaches. It also says
whether the robot stayed inside the physical envelope (the limits) its
`PhysicalCapabilityScope` allows.

The problem it solves: a static credential says a robot was trusted when it was
issued. But a physical machine can drift, get damaged or be tampered with
between heartbeats.

This flips "trusted until revoked" to "untrusted until renewed". A verifier
treats the robot as trusted only while a fresh AND in-envelope heartbeat exists.
It's the physical version of the agent Heartbeat Protocol and behavioral
attestation.

How it works:

1. A `MotionCollector` records force, speed, near-human state and zone for each
   sample over the interval. It produces the digest, which is checked against
   the robot's scope.
2. The robot signs the digest into a heartbeat credential.
3. A verifier calls `is_live`. It combines freshness (the heartbeat is recent
   enough) with conformance (the digest was checked against the robot's scope
   and stayed inside it).

A heartbeat that's fresh but out of envelope doesn't count as live. Neither
does one whose digest was not checked against a scope: `scopeChecked` must be
true. So build the `MotionCollector` with the robot's scope.

With no setting of your own, a robot may miss 2 heartbeats before it stops
counting as live (`grace_intervals` in Python, `graceIntervals` elsewhere).
New in 5.0.0: the `scopeChecked` rule and the grace of 2 (before, 3).

The digest also says whether it was checked against a scope it could read in
full (`scopeChecked`). A sample that leaves out a value the scope limits counts
as a breach, and a sample that does not say whether a person is near is
checked against the near-humans cap. The ISO/TS 15066 monitoring clause needs
a digest with at least one sample that was checked against a scope and stayed
inside it.

The API: `MotionCollector` (records per-sample force/speed/near_humans/zone and
produces the digest), `build_robot_heartbeat`, `verify_robot_heartbeat`, `is_live`
(freshness plus a checked, in-envelope digest), and `validate_motion_digest`.

Security boundary: `is_live` fails if the heartbeat is stale, or if the motion
digest fell outside the permitted envelope, or if the digest was not checked
against a scope (`scopeChecked` false or left out). So a robot that went over its force,
speed, near-human speed or zone limits isn't treated as live, even with a
freshly signed heartbeat. Verification fails on a wrong type or an invalid
proof.

---

## 8. Robot credential revocation

`vouch.profiles.robotics.revocation`

What it is: two levels of revocation (taking back trust) for robots. Use it
when one robot credential must stop working, or a whole robot must stop being
trusted.

- **Per-credential revocation** attaches a `BitstringStatusList`
  `credentialStatus` entry to any robot identity, provenance or capability
  credential.
- **Whole-DID revocation** cancels a stolen key or a captured robot across all
  of its credentials at once.

The problem it solves: sometimes one robot credential must be pulled (a stale
provenance attestation, a revoked capability) without touching the rest. But a
stolen key, or a robot someone has physically captured, needs every credential
under that DID cancelled at once.

How it works:

- Per-credential revocation reuses `vouch.status.list`. Attach a status entry
  with `attach_credential_status`, and check it with `check_credential_status`.
- Whole-DID revocation reuses the existing
  `vouch.status.registry.RevocationRegistry`. A robot DID is an ordinary DID,
  so the `.well-known` publishing path works unchanged. The registry is
  re-exported from `vouch.profiles.robotics` for convenience.

The API: `attach_credential_status` and `check_credential_status` (per-credential,
over `vouch.status.list`), plus `RevocationRegistry` (whole-DID, re-exported from
`vouch.status.registry`).

Security boundary:

- A verifier that checks `credentialStatus` rejects a credential whose bit is
  set.
- A verifier that checks the revocation registry rejects every credential under
  a revoked DID.
- The two levels are independent, so a deployment can run both.

---

## 9. Accountable safety record

`vouch.profiles.robotics.safety_record`

What it is: a ledger of incidents and near-misses (`SafetyEventLog`) that you
can only add to. Entries are hash-linked and stored in plain text. Use it to
give a robot a safety history that travels with it.

- Event types: incident, near_miss, manual_override, kill_switch,
  envelope_breach, maintenance.
- Severities: info, low, medium, high, critical.
- A portable `RobotSafetyRecordCredential` sums up a stretch of the ledger in
  one signed artifact.

The problem it solves: a robot's safety history lives in scattered logs that
don't travel, and that an outside party can't trust. This gives the robot a
tamper-evident ledger, plus a signed summary that travels with it across
owners, insurers and regulators.

How it works:

1. The ledger is plain text (unlike the encrypted black box), but it uses the
   same hash-linked chain rules. So tampering shows: `verify_safety_log`
   catches any changed or reordered entry.
2. `summarize_entries` builds a summary over a stretch of the ledger: counts by
   event type and by severity, the period covered, and the ledger head hash
   that anchors the summary to the chain.
3. `build_safety_record` signs that summary into a portable credential, and
   `verify_safety_record` checks it.

The summary reports plain counts, and it's its issuer's own count. Pass
`entries=` to recount it from the ledger, or accept it alone only from an
issuer you name in `trusted_issuers`.

The API: `SafetyEventLog` (append, entries, head), `verify_safety_log`,
`summarize_entries`, `build_safety_record`, and `verify_safety_record`.

Security boundary:

- Log verification fails on any changed or reordered entry.
- The safety-record credential fails on a wrong type or an invalid proof.
- Its head hash ties the signed counts to one specific ledger state. So a
  summary can't quietly claim a cleaner history than the ledger it's anchored
  to.

---

## 10. Perception provenance

`vouch.profiles.robotics.perception`

What it is: a signed record of where each sensor frame came from, made at the
moment of capture. Use it to prove what a robot actually saw.

Each record ties together:

- the frame's hash (multibase SHA-256),
- the sensor id,
- the modality (camera, lidar, radar, depth, audio, thermal),
- the capture time, and
- the robot's DID.

The records are hash-linked into a `PerceptionLog` you can only add to. So the
order of what the robot perceived is tamper-evident. The frames themselves
aren't stored, only their hashes.

The problem it solves: "what did the robot actually see, and in what order,
when it acted?" Raw sensor logs can be edited, reordered or replaced after the
fact. A frame can be swapped for one the robot never captured. Perception
provenance fixes this:

- every frame is tied to a hash at capture,
- the hash-link fixes the order, and
- a verifier holding a frame can confirm it's the one the robot recorded.

How it works:

1. `hash_frame` computes the multibase SHA-256 of the raw frame bytes.
2. Each entry ties that hash to the sensor id, modality, capture time and robot
   DID, and links to the previous entry. So `verify_perception_log` catches any
   changed or reordered entry.
3. A `PerceptionProvenanceCredential` (`build_perception_attestation`) attests
   a single frame, or a stretch of the stream through the log head.
   `verify_perception_attestation` checks it.
4. A verifier that also holds the frame recomputes its hash, to confirm it
   matches the attested one.

The API: `hash_frame`, `PerceptionLog` (append, entries, head),
`verify_perception_log`, `build_perception_attestation`,
`verify_perception_attestation`, and `MODALITIES` (the allowed modality set:
camera, lidar, radar, depth, audio, thermal).

Worked example (Python):

```python
from vouch.profiles.robotics import perception

frame_bytes = b"camera-frame-bytes"
log = perception.PerceptionLog()
entry = log.record(sensor_id="cam-front", modality="camera", frame=frame_bytes)
att = perception.build_perception_attestation(
    robot, robot_did=robot_did, sensor_id="cam-front", modality="camera",
    frame_hash=entry["frameHash"], log_head=log.head())
ok, subject = perception.verify_perception_attestation(
    att, {robot.did: robot.get_public_key_multikey()},
    frame=frame_bytes,                                 # recomputes and compares the hash
    mldsa_keys={robot.did: robot.public_key_mldsa_multikey()})
assert ok
```

Security boundary:

- Log verification fails on any changed or reordered entry.
- The attestation fails on a wrong type or an invalid proof.
- A verifier holding the frame and recomputing its hash catches a swapped
  frame, because the recomputed hash no longer matches the attested one.
- Only hashes are recorded. So the log proves what was perceived without
  keeping the frames themselves.

---

## 11. Delegation lease

`vouch.profiles.robotics.lease`

What it is: a short-lived grant of authority, with set limits, that a robot can
check and act on fully offline, with no network call. Think of a day pass for a
building: it lets you into certain rooms, until a certain time.

An authority issues a `DelegationLeaseCredential`. It limits the robot's
physical capability scope (including allowed zones) for a fixed window. The
robot checks the signature, that the window is current, and that a proposed
action fits the scope.

The problem it solves: a robot often has to act where there's no connection,
and no time to call home. But a broad grant that lasts a long time is exactly
the power you don't want a captured or faulty machine to hold. A delegation
lease gives it just enough authority, for just long enough, and lets it prove
that authority on its own.

How it works:

- The lease credential carries a physical capability scope and a validity
  window.
- The robot checks three things locally:
  1. the issuer signature verifies,
  2. the current time falls inside the window, and
  3. the proposed action fits within the scope (the same shrink-only physical
     scope check from capability 3).
- Leases nest. Each sub-grant can only narrow the one above it, never widen it.
  That forms the open cross-vendor chain: a vendor leases to an integrator, the
  integrator to an operator, the operator to the robot.
- Every check is local, so the whole chain verifies with no network call.

The API: `build_delegation_lease`, `verify_delegation_lease` and `lease_permits`
(does a proposed action fall inside a current, valid lease?).

Worked example (Python):

```python
from vouch.profiles.robotics import (build_delegation_lease, verify_delegation_lease,
                                     lease_permits, PhysicalAction)

lease = build_delegation_lease(
    operator, robot_did=robot_did, lease_id="shift-42",
    scope={"maxForceN": 80.0, "allowedZones": ["dock-a"]}, valid_seconds=3600,   # one-hour window
)
operator_keys = {operator.did: operator.get_public_key_multikey()}
operator_mldsa = {operator.did: operator.public_key_mldsa_multikey()}
ok, subject = verify_delegation_lease(lease, operator_keys, expected_robot=robot_did,
                                      mldsa_keys=operator_mldsa)   # offline
allowed = lease_permits(subject, PhysicalAction(force_n=10.0, zone="dock-a"), lease,
                        public_key=operator_keys, mldsa_keys=operator_mldsa)
assert ok and allowed
```

Security boundary: verification fails closed on any of these:

- a wrong type,
- an invalid signature,
- a window that hasn't started or has expired, or
- a sub-lease that widens any cap, adds a zone, or stretches the window past
  its parent's.

A proposed action outside the leased scope is refused locally. So a robot can't
act beyond the authority it can prove, even with no connection.

---

## 12. Physical quorum

`vouch.profiles.robotics.physical_quorum`

What it is: a signed two-person rule. A high-stakes physical action is allowed
only when at least M of a known set of N approvers have each signed an approval
of the same action. Think of a bank safe that needs two staff members to open
it. The verifier counts distinct valid approvers.

The problem it solves: some physical actions matter enough that no single signer
should be able to trigger them alone. A quorum makes the "two-person rule"
signed and checkable. The action is allowed only when enough separate, known
approvers have each signed the very same action. So one stolen key isn't
enough.

How it works:

1. Each approver signs an `ActionApproval` over the action description.
2. The verifier is given the action, the approvals, the attested approver set
   (N) and the threshold (M).
3. It checks every approval signature, and counts only distinct valid approvers
   from the attested set.
4. It allows the action only when that count reaches M.

These don't count toward the threshold: approvals of a different action,
approvals by a signer outside the attested set, and duplicates from one
approver.

The API: `build_action_approval` (one approver signs the action) and
`verify_action_authorization` (counts distinct valid approvers against M of N).

Worked example (Python):

```python
from vouch.profiles.robotics import build_action_approval, verify_action_authorization

approvals = [build_action_approval(a, action_id="open-cell-gate-3", robot_did=robot_did)
             for a in (approver_one, approver_two)]
approver_keys = {a.did: a.get_public_key_multikey() for a in (approver_one, approver_two)}
authorized, who = verify_action_authorization(
    approvals, action_id="open-cell-gate-3", robot_did=robot_did,
    approver_keys=approver_keys, threshold=2,
    mldsa_keys={a.did: a.public_key_mldsa_multikey() for a in (approver_one, approver_two)},
)
assert authorized, who
```

Security boundary: authorization fails closed unless at least M distinct
approvers from the attested set have each signed the same action. These don't
move the count forward: an approval of a different action, a signature from
outside the attested set, an invalid proof, or the same approver counted twice.
So no single key, and no replayed approval, can reach the threshold alone.

---

## 13. Robot lifecycle

`vouch.profiles.robotics.lifecycle`

What it is: the big changes in a robot's working life, each one a signed
credential a verifier can check: ownership transfer, key rotation and
decommissioning. A robot outlives its first owner, so each change is made
provable instead of assumed. Think of a car's logbook, where every sale is
signed by the seller.

The problem it solves: a robot changes hands, changes its key (on a schedule or
after a theft), and is finally retired. Each of those changes who should be
trusted to act for it. Without signed changes, the current owner, the current
key and the retired status are whatever a database says. Lifecycle makes each
change a credential. So the chain of owners, the key history and retirement can
all be checked from the credentials themselves.

How it works:

- **Ownership transfer.** A `RobotOwnershipTransferCredential` is signed by the
  current owner, to a new owner. Linking each transfer to the one before forms
  a chain of custody, which `verify_ownership_chain` walks end to end.
- **Custody head.** The robot signs a `RobotCustodyHead` (`build_ownership_head`)
  naming the transfer it now follows and its owner. `verify_ownership_chain`
  names a current owner only when a fresh head confirms the end of the chain.
  The head can carry the verifier's challenge. `history_only=True` checks past
  sales alone and names no current owner.
- **Key rotation.** A `RobotKeyRotationCredential` is one where the robot's
  current key authorizes a new key. These form a key history that
  `verify_key_history` walks. It's used for a routine rotation, or after a key
  is stolen.
- **Decommission.** A `RobotDecommissionCredential` is signed by an owner or
  authority to retire the robot. After that, a verifier should refuse to trust
  it.

The API: `build_ownership_transfer`, `verify_ownership_transfer`,
`build_ownership_head`, `verify_ownership_chain`, `build_key_rotation`,
`verify_key_rotation`, `verify_key_history`, `build_decommission` and
`verify_decommission`.

Worked example (Python):

```python
from vouch.profiles.robotics import (
    build_ownership_head, build_ownership_transfer, verify_ownership_chain,
)

transfer = build_ownership_transfer(owner, robot_did=robot_did, to_owner=new_owner.did)
# The robot confirms which sale it follows, echoing the verifier's challenge.
head = build_ownership_head(robot, robot_did=robot_did, owner=new_owner.did,
                          head_transfer_id=transfer["id"], challenge="check-381")
ok, current_owner = verify_ownership_chain(
    [transfer],
    {owner.did: owner.get_public_key_multikey(), robot_did: robot.get_public_key_multikey()},
    robot_did=robot_did, origin_owner=owner.did,        # the owner the robot began with
    custody_head=head, challenge="check-381",
    mldsa_keys={owner.did: owner.public_key_mldsa_multikey(),
                robot_did: robot.public_key_mldsa_multikey()},
)
assert ok and current_owner == new_owner.did
```

Security boundary:

- Each change verifies against the key that was allowed to make it: the current
  owner for a transfer, the current key for a rotation. So a forged transfer or
  an unauthorized key rotation fails.
- `verify_ownership_chain` and `verify_key_history` fail on a broken link. So a
  chain can't skip or reorder a change.
- A chain cut off before the newest sale fails against the robot's fresh
  custody head.
- A verifier that sees a valid decommission refuses to trust the robot from
  then on.
- Verification fails closed on a wrong type or an invalid proof.

---

## 14. Regulatory conformance

`vouch.profiles.robotics.conformance`

What it is: a mapping, which a machine can check, from a robot's Vouch
Protocol credentials to the clauses of a public safety or AI regulation. It's
called a conformance profile. Use it to show which rules a robot's credentials
meet.

Built-in reference profiles cover:

- ISO 10218-1/-2 (industrial robots),
- ISO/TS 15066 (collaborative operation, power and force limiting),
- the EU Machinery Regulation 2023/1230,
- the EU AI Act high-risk requirements, and
- UL 3300 (service and mobile robots).

`check_conformance` runs a profile against a set of credentials and returns a
report that's always the same for the same input. An issuer can sign a
point-in-time conformance attestation over that report.

The problem it solves: a robot may carry a hardware-rooted identity, a physical
scope, a safety record and the rest. But "does this meet ISO 10218-1 or the EU
Machinery Regulation?" is still answered by hand, in a document, against
evidence nobody can recheck. A conformance profile turns that mapping into
something a verifier runs. Each requirement is linked to the credentials that
meet it, and the same inputs always give the same answer.

How it works:

1. A profile is an ordered list of requirements. Each names the clause it maps
   to and the credential evidence it needs.
2. `check_conformance(credentials, profile_id)` walks the profile. For each
   requirement, it decides whether the credentials shown meet it, and cites the
   clause.
3. The report is deterministic: the same credentials and the same profile give
   the same report. `report_digest` gives its multibase SHA-256, so it can be
   referenced by hash.
4. An issuer (the robot, its owner or an assessing authority) calls
   `build_conformance_attestation`. That signs a point-in-time
   `RobotConformanceAttestation` that embeds the report and binds it by digest.
5. `verify_conformance_attestation` checks the signature, and checks that the
   embedded report reproduces its bound digest.

The profiles are a reference crosswalk that makes conformance checkable in the
open. They aren't legal advice. A deployment confirms each mapping against the
current text of the regulation it cites.

The API: `PROFILES` (the built-in reference profiles), `profile` (fetch one by
id), `check_conformance` (credentials plus a profile id to a deterministic
report), `report_digest`, `build_conformance_attestation` and
`verify_conformance_attestation`. Credential type: `RobotConformanceAttestation`.

Worked example (Python):

```python
from vouch.profiles.robotics import identity, check_conformance, build_conformance_attestation

cred = identity.mint_robot_identity(robot, identity.SoftwareRootOfTrust(kind="TPM"),
                                    make="Acme Robotics", model="AR-7", serial="SN-1")
report = check_conformance([cred], "eu-ai-act-high-risk", robot_did=robot_did)
print(report["conforms"], report["satisfiedCount"], "/", report["totalCount"])
attestation = build_conformance_attestation(operator, robot_did=robot_did, report=report)
```

Security boundary:

- The report is deterministic. So anyone with the same credentials and profile
  gets the same result, and can't be shown a different answer.
- The attestation binds its report by digest. So the report can't be swapped
  after signing without breaking verification.
- `verify_conformance_attestation` fails closed on a wrong type, an invalid
  proof, or a report that doesn't reproduce its bound digest.
- The profiles are a reference crosswalk, not a legal ruling. A passing report
  says the cited credentials meet the mapped clauses as the profile defines
  them. A deployment confirms that against the regulation text.

---

## 15. Robotics post-quantum signing

`vouch.profiles.robotics.pq`

What it is: a post-quantum (PQ) signing path for robot credentials, meaning
signatures built to survive quantum computers. The credential carries a Data
Integrity proof set: an `eddsa-jcs-2022` proof and an `mldsa44-jcs-2024` proof
over the same document. Each proof verifies on its own.

The problem it solves: a robot put in service today lives ten to twenty years.
That's longer than classical Ed25519 is expected to stay safe. So a robot
identity signed now could be forged once a quantum computer arrives.

The proof set keeps the classical guarantee for verifiers that only understand
Ed25519 today. It adds a post-quantum proof designed to stay secure for the
robot's working life. That makes the post-quantum profile the recommended
default for robot credentials.

How it works:

- `sign_robot_post_quantum` attaches the proof set to a robot credential, so the credential
  carries both proofs.
- Verification works with older credentials too. `verify_robot_credential`
  verifies a robot credential whether it carries a classical proof or the proof
  set, and detects which by itself. So a fleet can move to PQ step by step,
  without breaking the classical credentials already in the field.
- `verify_robot_post_quantum` verifies the proof set directly. It needs the ML-DSA-44 public
  key, passed as raw bytes or a multikey.
- `is_post_quantum` reports whether a credential carries a post-quantum proof.
- `migrate_to_post_quantum` re-signs a robot's existing classical credential under PQ.
  So a deployment can upgrade credentials already in the field with a software
  re-sign, instead of reissuing from scratch.

The API: `sign_robot_post_quantum`, `is_post_quantum`, `verify_robot_post_quantum`, `verify_robot_credential`,
`migrate_to_post_quantum`, and `HYBRID_CRYPTOSUITE`.

Security boundary:

- `verify_robot_post_quantum` fails closed on a wrong type, a missing or wrong ML-DSA-44 public
  key, or either proof failing to verify. So a post-quantum credential is
  accepted only when both the classical and the post-quantum proof are valid.
- `verify_robot_credential` accepts a classical-only credential as before, and
  a post-quantum credential when both proofs verify. So moving a fleet to PQ
  never breaks the classical credentials still in the field.

This is the open layer. Managed PQ key custody and fleet-wide PQ migration
orchestration are commercial.

---

## 16. Cross-embodiment identity continuity

`vouch.profiles.robotics.embodiment`

What it is: a way for one AI agent (the "mind") to run on one robot body today
and a different body tomorrow, while staying the same accountable identity.
Think of a pilot moving from one plane to another: the planes change, the
pilot's licence stays the same.

- The agent is a policy that holds its own long-lasting Vouch Protocol
  identity.
- An `AgentEmbodimentCredential` ties that agent identity to a specific body (a
  hardware-rooted robot identity) and that body's hardware root, for a period.
- The agent signs that binding with its own key.
- Linking each embodiment to the one before it (`fromBody`) forms a continuity
  chain.

The problem it solves: a fleet often runs one policy across many bodies over
time. A body is taken out for maintenance and the mind moves to another. Or a
long-lived agent outlives the machine it started on.

Without a continuity record, "is this the same accountable agent that acted last
week, now in a different body?" is answered by a database. And there's no way
to prove the mind wasn't quietly copied into two bodies acting at once.

This makes the agent's continuity across bodies provable. Each move is a signed
re-binding to a new body's hardware root. The chain proves one mind carried on,
not several copies.

How it works:

1. `build_embodiment` produces an `AgentEmbodimentCredential`. In it, the
   agent's long-lasting key signs a binding of the agent identity to a body's
   hardware-rooted robot identity, the body's hardware root and a validity
   window. It has a `fromBody` link to the previous embodiment.
2. `verify_embodiment` checks one credential.
3. `verify_continuity_chain` walks the linked chain end to end. It confirms
   each link is signed by the same long-lasting agent key and re-binds to each
   body's hardware root. That shows the same accountable agent carried on
   across bodies.
4. `check_no_fork` confirms the agent was never active in two bodies at once:
   no two embodiments have overlapping active windows on different bodies.

This is the mirror image of the ownership custody chain in lifecycle (13).
There, one body passes between owners, and the body stays the same. Here, one
mind passes between bodies, and the agent identity stays the same and signs
every link.

The API: `build_embodiment`, `verify_embodiment`, `verify_continuity_chain`, and
`check_no_fork`. Credential type: `AgentEmbodimentCredential`.

Worked example (Python):

```python
from datetime import datetime, timedelta, timezone
from vouch.profiles.robotics import build_embodiment, verify_continuity_chain, check_no_fork

now = datetime.now(timezone.utc)
a = build_embodiment(agent, agent_did=agent.did, body_did="body-a", body_hardware_root="uA",
                     embodied_at=now - timedelta(hours=1), valid_seconds=1800)   # body A, for half an hour
b = build_embodiment(agent, agent_did=agent.did, body_did="body-b", body_hardware_root="uB",
                     from_body="body-a", embodied_at=now - timedelta(minutes=30),
                     valid_seconds=7200)                                          # the mind moves to body B
ok, current_body = verify_continuity_chain([a, b], agent.get_public_key_multikey(),
                                           mldsa_keys={agent.did: agent.public_key_mldsa_multikey()})
no_fork, clash = check_no_fork([a, b])
assert ok and current_body == "body-b" and no_fork
```

Security boundary:

- Verification fails closed on a wrong type, an invalid proof, or a link signed
  by a different key than the long-lasting agent identity. So a chain can't
  splice in an embodiment signed by anyone but the agent itself.
- `verify_continuity_chain` fails on a broken `fromBody` link. So the chain
  can't skip or reorder a body.
- `check_no_fork` fails when two embodiments claim overlapping active windows
  on different bodies. So a copied mind acting in two bodies at once is caught.

This is the open layer. Managed key custody and fleet migration are commercial.

---

## 17. Physical custody handoff

`vouch.profiles.robotics.custody`

What it is: a record of who physically held a task or object as it passes
along a chain of people and robots. Think of a courier's signed delivery slip,
signed again at every hand-over.

For example, a person picks an item and hands it to a robot, and that robot
hands it to another robot. Each handoff is a `CustodyHandoffCredential`. It
records that a receiving actor accepted custody of a task or object from a
releasing actor. It's signed by the receiver, the party taking responsibility
for it next.

The problem it solves: when a physical task passes through several hands and
something goes wrong (damage, loss, a swapped item), "who had it when?" is
answered by paperwork. That paperwork doesn't travel, and an outside party
can't trust it.

Custody handoff makes the chain of physical possession provable. Each transfer
is a signed acceptance by the actor who took the thing. So a physical incident
traces to the exact hop, and the exact actor responsible at that moment.

How it works:

1. `build_handoff` produces a `CustodyHandoffCredential`. In it, the receiver
   signs an acceptance of custody from a releasing actor (`fromActor`) to
   itself (`toActor`), at a stated time. It can also record the condition of
   the item at the moment of transfer.
2. Link each handoff so that each `toActor` becomes the next `fromActor`. That
   forms a custody chain.
3. `verify_handoff_chain` walks that chain end to end, to establish who held
   the task or object at every hop.
4. `holder_at` returns who held it at a given time.
5. When a condition is recorded at each handoff, `locate_condition_change`
   compares conditions one after another. It pins a physical change (damage,
   loss) to the hop whose holder was responsible for it.

This is the physical counterpart of the other accountability chains in the
module. The ownership custody chain in lifecycle (13) tracks who owns a body
over its life. Custody handoff tracks who's holding a task or object right now,
as it moves.

The API: `build_handoff`, `verify_handoff`, `verify_handoff_chain`, `holder_at`,
and `locate_condition_change`. Credential type: `CustodyHandoffCredential`.

Worked example (Python):

```python
from vouch.profiles.robotics import (build_release, build_handoff, verify_handoff_chain,
                                     holder_at, locate_condition_change)

release1 = build_release(picker, task_id="tote-42", to_actor=robot_a.did)
h1 = build_handoff(robot_a, task_id="tote-42", from_actor=picker.did, to_actor=robot_a.did,
                   condition="intact", release=release1)
release2 = build_release(robot_a, task_id="tote-42", to_actor=robot_b.did)
h2 = build_handoff(robot_b, task_id="tote-42", from_actor=robot_a.did, to_actor=robot_b.did,
                   condition="damaged", release=release2, prev_handoff_id=h1["id"])
keys = {s.did: s.get_public_key_multikey() for s in (picker, robot_a, robot_b)}
mldsa = {s.did: s.public_key_mldsa_multikey() for s in (picker, robot_a, robot_b)}
ok, holder = verify_handoff_chain([h1, h2], keys, task_id="tote-42", origin_actor=picker.did,
                                  mldsa_keys=mldsa)
change = locate_condition_change([h1, h2])      # the holder responsible for the change
print(ok, holder, change)
```

Security boundary:

- Each handoff verifies against the receiver's key, the party that accepted
  custody. So nobody but the actor taking responsibility can forge a handoff.
- `verify_handoff_chain` fails on a broken link. So the chain can't skip or
  reorder a hop.
- `holder_at` finds the responsible actor for any moment the chain covers.
- `locate_condition_change` pins a change to the hop whose holder was
  accountable for it.
- Verification fails closed on a wrong type or an invalid proof.

This is the open layer. Managed logistics custody orchestration and fleet
tracking are commercial.

---

## 18. Robot-to-infrastructure bounded access

`vouch.profiles.robotics.access`

What it is: a way for a robot to open a door, call a lift, dock at a charger or
run a machine, on authority an operator gave it in advance. The resource checks
it with no network call. Think of a hotel key card that works on your room and
the gym, and only during your stay.

- An infrastructure operator (a warehouse, a hospital, a building) issues an
  operator-signed `InfrastructureAccessGrant`. It names a resource, the
  operations it permits, an optional zone and a time window.
- When the robot wants to act, it presents a robot-signed
  `InfrastructureAccessRequest` for one operation on that resource.
- The resource authorizes it offline.

The problem it solves: a robot moving through a building needs to use fixed
equipment it doesn't own. The resource has to decide, by itself, whether this
robot may do this operation right now.

A central access server would mean a network round trip on every door and every
charger. A shared secret or a cloned badge leaves no record of who did what.

Robot-to-infrastructure bounded access makes the grant and the request signed.
The resource checks operator and robot signatures locally. The grant plus the
request form a tamper-evident record that ties the action to the exact robot
and the exact grant that allowed it.

How it works:

1. `build_access_grant` produces an `InfrastructureAccessGrant`. The operator
   signs a resource identifier, the permitted operations, an optional zone and
   a validity window.
2. `build_access_request` produces a robot-signed
   `InfrastructureAccessRequest`, naming one operation on one resource at a
   stated time, and the zone the robot is in (`zone`).
3. `authorize_access` makes the offline decision at the resource. All of these
   must hold:
   - the grant is valid and operator-signed,
   - the request is valid and robot-signed,
   - the requested operation is one the grant permits,
   - when the grant names a zone, the request names the same zone, and
   - the moment falls inside the window.

   So a resource allows only what its operator allowed.

An operator can issue a sub-grant that narrows an existing grant.
`attenuates_grant` confirms a sub-grant only ever shrinks the operations, zone
or window it inherits, and never widens them. So authority can only narrow down
a chain, the same way as the delegation lease (11) and the physical capability
scope (3). `verify_access_grant` checks a grant on its own.

The API: `build_access_grant`, `verify_access_grant`, `build_access_request`,
`authorize_access`, and `attenuates_grant`. Credential types:
`InfrastructureAccessGrant`, `InfrastructureAccessRequest`.

Worked example (Python):

```python
from vouch.profiles.robotics import build_access_grant, build_access_request, authorize_access

grant = build_access_grant(operator, robot_did=robot_did, resource="dock-door-7",
                           operations=["open", "close"], zone="bay-3", valid_seconds=3600)
request = build_access_request(robot, robot_did=robot_did, resource="dock-door-7",
                               operation="open", zone="bay-3")
seen_nonces = set()                             # the resource's replay cache: each request works once
result = authorize_access(grant, request, {operator.did: operator.get_public_key_multikey()},
                          {robot.did: robot.get_public_key_multikey()}, seen_nonces=seen_nonces,
                          mldsa_keys={s.did: s.public_key_mldsa_multikey() for s in (operator, robot)})
assert result.ok
```

Security boundary:

- `authorize_access` fails closed on a wrong type, an invalid operator or robot
  proof, an operation the grant doesn't permit, a zone the grant doesn't
  allow, or a moment outside the window.
  So a resource allows only an operation an operator signed for, and only while
  the grant is live.
- `attenuates_grant` fails when a sub-grant adds an operation, widens the zone,
  or stretches the window past what it inherits. So a narrowed grant can never
  win back authority it was meant to drop.
- The grant and the request together tie every allowed action to the robot that
  asked and the grant that allowed it.

This is the open layer. Managed access orchestration and fleet-wide grant
issuance are commercial.

---

## 19. Fused-sensor provenance

`vouch.profiles.robotics.fusion`

What it is: a signed record of where a fused world model came from. It's made
when a robot combines many sensor frames into one output it acts on. Use it to
prove the robot's picture of the world was built from what it really sensed.

Perception provenance (10) signs single frames. A robot then fuses many of those
frames (camera, lidar, radar) into one world model, such as an object set, an
occupancy grid or a pose, and acts on that.

A `FusedPerceptionAttestation` is signed by the robot. It ties the fused
output's hash to:

- an ordered list of the input frame hashes,
- a digest over those inputs, and
- a fusion method identifier.

The problem it solves: "did the robot fuse exactly the frames it recorded into
exactly the output it acted on?" A fused world model is what a robot actually
plans and moves on. But the fusion step sits between the signed frames and the
action. So a tampered fusion result, or a dropped or swapped input, would
otherwise leave no trace.

Fused-sensor provenance makes the fusion step provable. The attestation commits
to exactly those inputs and that output. And each input can be checked against
the robot's signed perception log, to confirm every fused input traces to a
frame the robot actually recorded.

How it works:

1. `hash_fused_output` computes the multibase SHA-256 of the raw fused output
   bytes.
2. `fusion_inputs_digest` computes a digest over the ordered input frame
   hashes.
3. `build_fused_attestation` produces a `FusedPerceptionAttestation`. The robot
   signs the fused output hash, the ordered input hashes, that input digest and
   a fusion method identifier.
4. `verify_fused_attestation` reproduces the input digest and, given the raw
   output, its hash. So the attestation commits to exactly those inputs and
   that output.
5. `verify_fusion_inputs` checks each input hash against the robot's signed
   perception log. So every fused input traces to a frame the robot actually
   recorded, and a tampered fusion result or a dropped or swapped input is
   caught.

The API: `hash_fused_output`, `fusion_inputs_digest`, `build_fused_attestation`,
`verify_fused_attestation`, and `verify_fusion_inputs`. Credential type:
`FusedPerceptionAttestation`.

Worked example (Python):

```python
from vouch.profiles.robotics import (build_fused_attestation, verify_fused_attestation,
                                     verify_fusion_inputs, hash_frame)

cam, lidar, radar = b"cam-frame", b"lidar-frame", b"radar-frame"
world_model = b"occupancy-grid"
inputs = [hash_frame(f) for f in (cam, lidar, radar)]
att = build_fused_attestation(robot, robot_did=robot_did, fusion_method="occupancy-grid-v1",
                              input_frame_hashes=inputs, fused_output=world_model)
ok, subject = verify_fused_attestation(att, {robot.did: robot.get_public_key_multikey()},
                                     fused_output=world_model,
                                     mldsa_keys={robot.did: robot.public_key_mldsa_multikey()})
assert ok
```

Security boundary:

- `verify_fused_attestation` reproduces the input digest and the output hash. So
  it fails on a wrong type, an invalid proof, a changed output, or a changed or
  reordered input list. The attestation therefore commits to exactly the inputs
  and the output it was signed over.
- `verify_fusion_inputs` fails when a fused input has no matching entry in the
  robot's signed perception log. So a dropped or swapped input is caught, and
  every fused input traces to a frame the robot actually recorded.

Hardware sensor attestation and managed sensor-fusion orchestration are
commercial.

---

## 20. Wear and degradation attestation

`vouch.profiles.robotics.wear`

What it is: a signed record in which a robot states how worn it is. Use it so
a robot's limits shrink as it ages. Think of an older car with worn brakes
being given a lower speed limit.

- Wear is a number from 0 (as new) to 1 (fully worn).
- Optional detail: actuator wear, calibration drift, cycle count, fault rate.
- Each record is tied to the robot's identity, and hash-linked to the previous
  record by its proof. So the wear history shows any tampering over time.
- A fixed rule, `attenuate_for_wear`, derives a physical capability scope whose
  numeric caps are scaled down by the wear level. The result is a valid
  attenuation (3) of the original scope.

The problem it solves: "does a robot still work inside the limits its condition
calls for, rather than the ones it shipped with?" A robot's actuators, sensors
and calibration drift as it ages. But a fixed factory limit doesn't move. So a
worn robot keeps its original authority, even as its safe margin shrinks.

Wear and degradation attestation makes the robot's own condition a signed,
tamper-evident input to its authority. The wear history can't be quietly
rewritten, and the narrowed scope is provably a subset of the original.

How it works:

1. `build_wear_attestation` produces a wear attestation. The robot signs its
   wear level and any detailed metrics, and links to the previous attestation
   by that attestation's proof. So the records form a hash-linked chain.
2. `verify_wear_attestation` checks a single attestation's proof against the
   robot's identity.
3. `verify_wear_chain` walks the linked attestations, so a rewritten or dropped
   record is caught. The history must be whole at both ends:
   - the first record starts it (or links to `from_proof`), and
   - the newest is fresh (`max_age_seconds`, a day by default) and carries the
     verifier's `challenge` when one is given.
4. `attenuate_for_wear` takes the original physical capability scope and the
   wear level, and returns a scope whose numeric caps are scaled down by that
   level. It only lowers caps, so the result satisfies
   `attenuates(original, worn)`. So a worn robot runs inside tighter, checkable
   limits that come from its own signed condition.

The API: `build_wear_attestation`, `verify_wear_attestation`, `verify_wear_chain`,
and `attenuate_for_wear`. Credential type: `WearAttestation`.

Worked example (Python):

```python
from vouch.profiles.robotics import (build_wear_attestation, verify_wear_chain,
                                     attenuate_for_wear, proof_reference)

w1 = build_wear_attestation(robot, robot_did=robot_did, wear_level=0.1)
w2 = build_wear_attestation(robot, robot_did=robot_did, wear_level=0.4,
                            prev_proof=proof_reference(w1),           # hash-links to the one before
                            challenge="check-512")                   # made for this verifier
ok, latest = verify_wear_chain([w1, w2], {robot.did: robot.get_public_key_multikey()},
                               challenge="check-512",
                               mldsa_keys={robot.did: robot.public_key_mldsa_multikey()})
narrowed = attenuate_for_wear({"maxForceN": 100.0, "maxSpeedMps": 2.0}, latest["wearLevel"])
print(ok, narrowed)
```

Security boundary:

- `verify_wear_attestation` fails on a wrong type, an invalid proof, or an
  attestation that doesn't link to the previous one.
- `verify_wear_chain` fails when a record in the history is rewritten or
  dropped, including the newest one. So the wear history is tamper-evident and
  tied to the robot's identity.
- `attenuate_for_wear` only scales caps down. So its result is a valid
  attenuation of the original scope, and a worn robot works inside tighter,
  checkable limits.

Firmware-level enforcement of the narrowed limits and managed
predictive-maintenance modeling are commercial.

---

## 21. Bystander-consent evidence

`vouch.profiles.robotics.consent`

What it is: a robot working in a shared or public space captures people by
accident. This records, at the moment of capture, why that capture was
allowed. Use it to show consent later without keeping anyone's images.

- The record is tied to the specific capture (by its hash, reusing the
  perception capture hash) and to the robot's identity.
- It holds only hashes, never an image or a bystander's identifying data.
- A bystander (or their device) can sign a `BystanderConsentToken` tied to that
  one capture hash and the robot. So the consent verifies only against the
  capture it was given for, and can't be reused for a different recording.
- The robot signs a `BystanderConsentEvidence` credential. It ties the capture
  to a consent basis: explicit consent, posted notice, legitimate interest, or a
  redaction that was applied. For explicit consent, it also ties the capture to
  the tokens that cover it. These are referenced by their proof value, so no
  identifying data is embedded.

The problem it solves: "on what basis did a robot capture the people around it,
and can that be shown later without keeping anyone's biometrics?" A robot in a
shared space records people it never enrolled. A plain log either keeps
identifying data it shouldn't hold, or proves nothing about why the capture was
allowed.

Bystander-consent evidence makes the permission basis a signed record tied to
the exact capture and the robot. Consent is provable, tied to one recording, and
stored as hashes and a basis instead of images or identities.

How it works:

1. `hash_capture` computes the capture hash (the same hash the perception log
   uses).
2. `build_consent_token` lets a bystander sign a `BystanderConsentToken` over
   that capture hash and the robot's DID. So the token is tied to one capture
   and one robot.
3. `verify_consent_token` checks the bystander's proof, the binding and the
   window. So a token can't be reused for a different recording.
4. `build_consent_evidence` lets the robot sign a `BystanderConsentEvidence`
   credential that ties the capture hash to a basis from `CONSENT_BASES`. For
   explicit consent, it commits to the covering tokens by their proof value,
   and never embeds identifying data.
5. `verify_consent_evidence` checks the robot's proof and the accepted basis.
   - It reproduces the capture hash when the capture is supplied.
   - When tokens and bystander keys are supplied, it confirms every token
     verifies, is tied to this capture and this robot, and matches a committed
     reference.

   So explicit-consent evidence is backed by real tokens for exactly that
   capture.

The API: `hash_capture`, `build_consent_token`, `verify_consent_token`,
`build_consent_evidence`, and `verify_consent_evidence`. Credential types:
`BystanderConsentEvidence` and `BystanderConsentToken`. Accepted bases:
`CONSENT_BASES` (explicit consent, posted notice, legitimate interest, redacted).

Worked example (Python):

```python
from vouch.profiles.robotics import (hash_capture, build_consent_token, build_consent_evidence,
                                     verify_consent_evidence)

frame = b"camera-frame-bytes"
ch = hash_capture(frame)
token = build_consent_token(approver_one, bystander_did=approver_one.did, capture_hash=ch,
                            robot_did=robot_did, valid_seconds=3600)    # the bystander signs
ev = build_consent_evidence(robot, robot_did=robot_did, capture_hash=ch,
                            basis="explicit-consent", consent_tokens=[token])   # the robot signs the basis
ok, subject = verify_consent_evidence(
    ev, {robot.did: robot.get_public_key_multikey()}, capture=frame, consent_tokens=[token],
    bystander_keys={approver_one.did: approver_one.get_public_key_multikey()},
    mldsa_keys={s.did: s.public_key_mldsa_multikey() for s in (robot, approver_one)})
assert ok
```

Security boundary:

- `verify_consent_token` fails on a wrong type, an invalid proof, a token tied
  to a different capture or robot, or an expired token.
- `verify_consent_evidence` fails on a wrong type, an invalid proof, a basis it
  doesn't accept, a capture whose hash doesn't match, explicit-consent evidence
  with no tokens, or any supplied token that doesn't verify or doesn't match a
  committed reference.
- So consent is tied to one capture and to the robot's identity, and can't be
  replayed.
- Only hashes and a basis are stored, never an image or a bystander's
  identifying data. So the evidence can be checked without keeping anyone's
  biometrics.

On-device biometric detection and redaction, and managed consent-registry
orchestration, are commercial.

---

## How they compose

A real deployment uses them together. A robot:

1. has a hardware-rooted identity (1),
2. carries a signed record of the exact model and policy it runs (2),
3. enforces physical limits before every move (3),
4. agrees limited cooperation with robots it meets (4),
5. keeps an encrypted, tamper-evident log, and obeys a kill switch you can
   verify (5),
6. shows a scannable passport anyone can check offline (6),
7. keeps proving it's live and inside its limits with heartbeats it signs
   itself (7),
8. can have any one credential, or its whole DID, revoked (8),
9. carries a tamper-evident safety record that travels with it (9),
10. signs where every sensor frame it captures came from (10),
11. acts on a short-lived offline delegation lease that can only narrow down a
    cross-vendor chain (11),
12. puts its highest-stakes actions behind a physical quorum (12),
13. carries signed lifecycle changes as it changes owners, rotates keys and is
    retired (13),
14. maps its credentials to the clauses of a public safety or AI regulation,
    with a signed conformance report (14),
15. can sign those robot credentials with a post-quantum proof set, so an
    identity issued today still holds once quantum computers arrive (15),
16. carries the same agent identity from one body to the next, along a signed
    continuity chain that proves one mind carried on across bodies without ever
    running in two at once (16),
17. records a signed custody chain as a physical task or object passes from hand
    to hand, so an incident traces to the exact hop and actor who held it (17),
18. acts on operator-signed grants to open a door or dock at a charger,
    authorized offline at the resource, with a record of which robot did what
    (18),
19. signs where a fused world model came from, so the frames it combined and the
    output it acted on are exactly what it committed to, with each fused input
    tracing back to a frame it recorded (19),
20. states its own wear as a signed, hash-linked history, from which a tighter
    physical capability scope is derived, so a worn robot works inside narrower
    checkable limits than the ones it shipped with (20), and
21. records, at capture time, the basis on which it captured the people around
    it, tying that basis to the exact capture and its own identity while holding
    only hashes, so consent is provable without keeping anyone's biometrics
    (21).

Every one of these is the same Verifiable Credential format. So one verifier
and one trust model cover all of them.

## Long logs and the input limits

Use this section when a robot's logs grow large.

- One check of a black-box, safety or perception log, or of an embodiment
  history, reads up to 64 MiB and 1,000,000 items.
- Every other robotics input keeps 1 MiB and 10,000 items.

An operator raises the log limits in `vouch-policy.json`:

```json
{ "version": 1, "robotics": { "maxInputBytes": 268435456, "maxItems": 5000000 } }
```

The ceiling is 1 GiB and 50,000,000 items (256 MiB in WebAssembly). A longer
log is checked in segments. That uses a fixed amount of memory and gives the
same answer as checking the whole log at once:

```python
from vouch.profiles.robotics.segments import verify_log_stream, check_no_fork_stream

ok, reason = verify_log_stream("blackbox.jsonl")       # one JSON entry per line
```

- TypeScript has `verifyLogStream` and `checkNoForkStream`.
- Go has `VerifyLogStream` and `CheckNoForkStream`.
- The state between segments is plain JSON. Pass a 32-byte `state_key` when
  it's stored. A state that was changed in the meantime is refused.

## Group checks take signed credentials

The threshold checks are the ones that count credentials from a group:
count consistency, confirmed location, cross-checked perception, node standing,
quarantine, custody chain and conditional revocation.

- They take the signed credentials, keys and trust settings.
- The Rust core verifies each credential before it counts it.
- With member credentials and no trusted issuers set, they trust nobody:
  standing is 0, and nothing counts toward a quarantine.

## One core entry point

Every robotics check and builder is one JSON call on the Rust core:

- C ABI: `vouch_robotics_call` (and `vouch_robotics_call_limited`)
- WASM: `roboticsCall`
- Python: `vouch._core.robotics`
- Go: `core.Robotics`
- .NET, JVM, C++ and Swift: `Call` / `CallLimited`

For a signer the core doesn't hold, such as a cloud KMS key:

1. `prepare:<builder>` returns the unsigned credential and the bytes to sign.
2. You sign those bytes with your own signer.
3. `finish` attaches the signature, after checking it.

## Quick answers

Short answers to common questions, with the capability number to read.

- Can a robot prove which hardware it is? Yes, hardware-rooted identity (1).
- Can I prove what model and safety policy ran, even after an OTA update? Yes,
  the re-signable provenance attestation (2).
- Can I enforce that a robot slows near people or stays in its zone? Yes, the
  physical capability scope, checked before actuation (3).
- Can two robots from different fleets cooperate safely? Yes, the bounded-trust
  handshake (4).
- Can I prove who hit the emergency stop and stop anyone else from doing it? Yes,
  the kill-switch credential with an attested-authority allowlist (5).
- Can a robot keep a flight recorder that is private but tamper-evident? Yes, the
  encrypted black box (5).
- Can someone scan a robot to check it is legitimate, offline? Yes, the scannable
  passport (6).
- Can a robot keep proving it's still trustworthy while running, long after
  it was issued? Yes, the liveness heartbeat, fresh plus in-envelope (7).
- Can I revoke one robot credential, or kill a compromised or captured robot
  outright? Yes, per-credential status plus whole-DID revocation (8).
- Can a robot carry a tamper-evident safety record across owners, insurers, and
  regulators? Yes, the accountable safety record (9).
- Can a robot prove what it actually perceived, and in what order, when it acted?
  Yes, perception provenance: a hash-linked log of signed frame records, with a
  frame holder able to recompute the hash and confirm it (10).
- Can a robot act on delegated authority offline, with no network call? Yes, a
  short-lived scope-bounded delegation lease it verifies and checks locally,
  attenuating down a cross-vendor chain (11).
- Can I require more than one approver before a high-consequence physical action?
  Yes, a physical quorum: M of N attested approvers must each sign the same
  action (12).
- Can I prove who owns a robot now, that its key history is sound, and that a
  retired robot is no longer trusted? Yes, robot lifecycle: signed ownership
  transfers forming a chain of custody, a key rotation history, and a
  decommission credential a verifier honors by refusing to trust the robot (13).
- Can I check a robot's credentials against a safety or AI regulation and get a
  signed result? Yes, regulatory conformance: machine-checkable reference
  profiles (ISO 10218, ISO/TS 15066, the EU Machinery Regulation, the EU AI Act,
  UL 3300) that produce a deterministic report `check_conformance` builds and
  `build_conformance_attestation` signs, citing the clause each requirement maps
  to (14).
- Will a robot identity signed today still be safe once quantum computers
  arrive? Yes, robotics post-quantum signing: an Ed25519 proof and an
  ML-DSA-44 proof on the same credential, with verification that auto-detects a
  classical credential or a proof set so a fleet migrates gradually without
  breaking credentials already in the field (15).
- Can one agent run on one robot body today and a different body tomorrow and
  still be the same accountable identity? Yes, cross-embodiment identity
  continuity: an embodiment credential binds the agent to a body's hardware root
  for a window, a continuity chain `verify_continuity_chain` walks proves the same
  agent persisted across bodies, and `check_no_fork` confirms it was never
  embodied in two bodies at once (16).
- Can I trace who physically held a task or object as it passed from a person to
  a robot to another robot? Yes, physical custody handoff: each transfer is a
  receiver-signed `CustodyHandoffCredential`, `verify_handoff_chain` walks the
  chain to show who held it at each hop, `holder_at` returns the holder at a given
  time, and `locate_condition_change` pins damage or loss to the responsible hop
  (17).
- Can a robot open a door, call an elevator, or dock at a charger it does not own,
  decided offline at the resource? Yes, robot-to-infrastructure bounded access: an
  operator signs an `InfrastructureAccessGrant` naming a resource, operations, an
  optional zone, and a window, the robot presents a signed
  `InfrastructureAccessRequest`, and `authorize_access` decides at the resource
  with no network call, while `attenuates_grant` keeps every sub-grant narrowing
  only (18).
- Can a robot prove it fused exactly the sensor frames it recorded into the world
  model it acted on? Yes, fused-sensor provenance: a `FusedPerceptionAttestation`
  binds the fused output's hash to the ordered input frame hashes and a fusion
  method, `verify_fused_attestation` reproduces the input digest and the output
  hash so the attestation commits to exactly those inputs and that output, and
  `verify_fusion_inputs` traces every fused input back to a frame in the robot's
  signed perception log (19).
- Can a robot narrow its own authority as it wears out, instead of keeping a static
  factory limit? Yes, wear and degradation attestation: the robot signs its wear
  level (0 as-new to 1 fully worn) with optional metrics into a hash-linked
  history `verify_wear_chain` checks, and `attenuate_for_wear` derives a physical
  capability scope whose caps are scaled down by that wear level, a valid
  attenuation of the original so the robot runs inside a tighter verifiable
  envelope (20).
- Can a robot show on what basis it captured the people around it, without keeping
  their biometrics? Yes, bystander-consent evidence: the robot records a consent
  basis (explicit consent, posted notice, legitimate interest, or redacted) in a
  `BystanderConsentEvidence` credential bound to the exact capture hash and its own
  identity, a bystander can sign a `BystanderConsentToken` bound to that one capture
  so it cannot be replayed, and `verify_consent_evidence` confirms the basis (and,
  for explicit consent, the covering tokens) while only hashes are ever stored (21).
- Can a robot on a certified safety stack such as NVIDIA Halos prove what it actually
  did? Yes, Halos safety-evidence: `SafetyEventRecorder` records the safety-event stream
  (the safety monitor, event integrator, decision maker, and sensor pipeline, plus
  emergency stops and operator actions) into the tamper-evident encrypted black-box, and
  `build_safety_evidence` signs a `HalosSafetyEvidenceCredential` sealing the black-box
  head and entry count bound to the robot's identity and the certified stack elements it
  ran on, so `verify_safety_evidence` confirms the record is unaltered, untruncated,
  attributable, and tied to the certified configuration without the black-box key (22).
- Can a robot turn its credentials into regulatory evidence a notified body can check?
  Yes, the regulatory evidence pack: the robot assembles its hardware-rooted identity,
  model provenance, physical capability scope, safety record, a heartbeat carrying a
  `MotionCollector` motion digest, and perception provenance, and `check_conformance`
  maps that set onto all five built-in profiles (the EU AI Act high-risk requirements,
  ISO 10218, ISO/TS 15066, the EU Machinery Regulation 2023/1230, and UL 3300), citing
  each clause as satisfied or naming the exact gap; `build_conformance_attestation`
  then signs one point-in-time attestation per profile that
  `verify_conformance_attestation` checks offline (14).
- Can a VLA model such as Gemini Robotics ER 2 drive a robot accountably? Yes, the VLA
  accountability loop: the robot verifies the signed `ModelProvenanceAttestation` for
  the exact weights, safety policy, and config before enabling autonomy, gates every
  action the planner proposes with `check_physical_action` against its signed
  `PhysicalCapabilityScope` so an over-speed or out-of-zone action is denied before it
  is attempted, and appends every decision to the encrypted, hash-linked `BlackBoxLog`
  whose chain `verify_blackbox_chain` proves unaltered (2, 3, 5).

## The ROS 2 action gate (`vouch_ros2`)

`integrations/ros2` is a ROS 2 node that sits between a planner (the software
that decides what to do) and a robot's actuators (the motors). Only actions it
allows reach the actuator topic. Use it to put Vouch Protocol checks in front of
a ROS 2 robot.

It runs on ROS 2 Jazzy (Ubuntu 24.04) and Humble (Ubuntu 22.04). A CI job builds
and tests it in the official `ros:jazzy` and `ros:humble` containers on every
change.

To install it:

1. Install `vouch-protocol` from PyPI into the Python that ROS uses.
2. Clone the repository and copy `integrations/ros2` into a colcon workspace.
3. Run `rosdep install --from-paths src --ignore-src -y` for the ROS dependencies.
4. Run `colcon build --packages-select vouch_ros2`.

The package is installed from the repository. It isn't on the ROS index.

For each proposed action, the gate does three things, in order:

1. **Checks the request is signed.**
   - A request is a Vouch Protocol credential with intent action `actuate`, the
     robot's DID as the target, the gate's resource (`request.resource`,
     default `ros2:actuator/action`), and the physical action under
     `physicalAction`.
   - It must come from a planner in `request.trusted_planners_json`, or under a
     grant from an operator in `request.trusted_operators_json`.
   - A tampered, expired, replayed, untrusted or wrong-robot request is denied.
     So is one valid for longer than `request.max_valid_seconds` (60).
   - `request.require_signature` is true by default, and the node refuses to
     start with nobody to trust.
2. **Checks the action fits the robot's physical scope** with
   `check_physical_action` (force, speed, speed near people, zones, shift
   windows).
   - A field a scope limits must be present: no `speed_mps` under a speed cap
     is `field_missing: speed_mps`.
   - The time a shift window is checked at comes from the robot's own clock,
     never from the request.
3. **Records the decision** in the encrypted, hash-linked black box.

Planners sign requests with `sign_action_request`:

```python
from vouch_ros2 import sign_action_request

request = sign_action_request(
    planner,                                   # the planner's Signer
    robot_did="did:web:robot-7.example.com",   # the gate's identity.did
    action={"task": "pick up the cup", "forceN": 20.0, "speedMps": 0.3,
            "nearHumans": True, "zone": "cell-3"},
    valid_seconds=30,
)
publisher.publish(String(data=json.dumps(request)))
```

Each action field has one name, in camelCase: `actionId`, `task`, `forceN`,
`speedMps`, `nearHumans`, `zone` and `timeHm`. A field sent under its old
snake_case name is refused, for example `speed_mps was renamed: use speedMps`.
The gate passes the checked fields on to the actuators under the same names.

**Operator grants.** Listing every planner on every robot doesn't scale. So an
operator (a fleet owner or site supervisor) can vouch for planners instead:

1. The operator signs a grant with
   `sign_operator_grant(operator, planner_did=..., robot_did=..., physical_scope=..., allowed_tasks=..., valid_seconds=...)`.
2. The planner signs each request under it with
   `sign_action_request(..., parent_credential=grant)`.
3. The robot lists only the operator.

The gate checks the chain with the same `vouch.verify` every SDK uses, from the
operator down. Then it adds its own rules:

- A grant's `physicalScope` and `allowedTasks` may only narrow the robot's
  scope, and each grant above it.
- A grant may last at most `request.max_grant_valid_seconds` (one day by
  default).
- A grant with a `credentialStatus` is checked against its status list: synced
  copies in `request.status_list_dir` first, then HTTPS when
  `request.fetch_status_lists` is true. A robot that can't reach the list goes
  on, and the black box records that.

Each failure has one fixed reason: `grant_operator_not_trusted`,
`grant_chain_malformed`, `grant_lifetime_too_long`, `grant_expired`,
`grant_not_for_this_robot`, `grant_chain_invalid`, `grant_scope_malformed`,
`grant_widens_scope`, `grant_revoked`, `grant_status_invalid` and
`outside_grant`.

**What the actuators get.** An allowed action goes out like this:

- At the top level: only the fields the gate checked or set, in `snake_case`
  (`action_id`, `task`, `force_n`, `speed_mps`, `near_humans`, `zone`,
  `time_hm`).
- Plus the `vouch*` keys the gate adds (`vouchEntryHash`, `vouchPlanner`,
  `vouchRequestId`, and `vouchOperator` under a grant).
- Every other key the planner sent goes, unchanged, under one `extra` object.
- A planner's own `vouch*` key is dropped.

Actuators must read limits only from the top-level fields. Nothing under
`extra` was checked.

**Replays across restarts.** The gate remembers each accepted request in a
file, so a restart doesn't let a captured request in again. The file is
`request.replay_store_path`, else `<blackbox.log_path>.replay`, else a file
under `$ROS_HOME/vouch_ros2/` for a robot with a fixed DID.

- The file holds only live entries.
- It's locked to one gate.
- A symbolic link is refused.
- A robot with a throwaway identity refuses any request signed before it
  started (`request_predates_gate_start`).

**Checking a black box afterwards.** `blackbox.log_path` holds one chain across
restarts. Check the whole file, of any size, in constant memory:

```python
from vouch_ros2.core import verify_blackbox_file

ok, problem, entries, head = verify_blackbox_file("/var/log/robot/blackbox.jsonl")
```

`vouch_gate_selftest keygen` and `vouch_gate_selftest run` send thirteen test
requests (valid, tampered, out of scope, expired, replayed, untrusted, and the
grant cases). They exit 0 when each comes out as expected.

`vouch_ros2.core` needs no ROS. So the same gate (`core_from_params`,
`gate.evaluate`) can sit in front of any control stack. The full guide is
`integrations/ros2/README.md`.

## Gemini Robotics-ER 2: check every tool call before the robot moves

New in 5.0.0, in Python, TypeScript, Rust, Go, C++, .NET, Java and
Swift (TypeScript SDK 6.0.0, Go sidecar 1.0.0). Gemini Robotics-ER 2 plans a task and asks for the robot's tools through Gemini API function calling.
Vouch Protocol sits between that call and the hardware, and checks the call
against the robot's signed grant:

1. No trusted emergency stop names the robot, and its heartbeat is fresh (when
   you give one).
2. The grant names the tool, comes from an operator the robot trusts, has not
   ended and has not been revoked.
3. The point is inside the signed work area, in meters, and the force, speed,
   zone and time of day fit the signed limits.
4. The grant's call rate is not used up.
5. A tool marked `needs_approval` has a person's signed approval of that exact
   call.

A refused call never reaches the hardware. The model gets the reason in plain
words as the function response, so it can plan another step. Every decision goes
into a hash-chained record that the robot can sign.

Vouch Protocol is the permission and record layer here. It is not collision
avoidance and it is not a safety controller, so keep the robot's own stop,
limits and safety controller in place.

Python install: `pip install "vouch-protocol[gemini-robotics]"`. TypeScript:
`npm install @vouch-protocol-official/sdk @google/genai`.

```python
from vouch import AgentIdentity
from vouch.integrations.gemini_robotics import guard_robot_tools, issue_robot_grant, robot_tool

operator = AgentIdentity(persist=False)  # kept in memory, for trying it out
robot = AgentIdentity(persist=False)

# The operator signs what this robot may do, once.
grant = issue_robot_grant(
    operator,
    robot=robot.did,
    tools=["move_arm"],
    area={"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 0.6]},
    limits={"maxForceN": 20, "maxSpeedMps": 0.5},
    rate={"limit": 30, "window": "PT1M"},  # at most 30 calls a minute
    valid_seconds=8 * 3600,
)

@robot_tool(force=0)  # a move pushes on nothing
def move_arm(x: float, y: float, z: float, speed_mps: float) -> str:
    """Move the gripper to (x, y, z) in meters."""
    return "moved"

robot_tools = guard_robot_tools(
    [move_arm],
    robot=robot,
    grant=grant,
    # Grants carry two signatures, Ed25519 and ML-DSA, so the pin names both keys.
    trust={
        operator.did: {
            "ed25519": operator.signer.get_public_key_multikey(),
            "mldsa": operator.signer.public_key_mldsa_multikey(),
        }
    },
    trail="robot-audit.jsonl",
)

print(robot_tools.call("move_arm", {"x": 0.4, "y": 0.4, "z": 0.3, "speed_mps": 0.3}))
# {'output': 'moved'}
print(robot_tools.call("move_arm", {"x": 1.4, "y": 0.4, "z": 0.3, "speed_mps": 0.3}))
# {'error': "Vouch Protocol refused move_arm: the point is outside the robot's allowed
#            work area. The robot did not move, so plan another step."}
```

- **Plain calls.** Pass `robot_tools.tools` to `GenerateContentConfig(tools=...)`,
  or answer each call yourself with `robot_tools.respond(call)`.
- **Live API.** Send back `await robot_tools.respond_async(message.tool_call)`
  with `session.send_tool_response`.
- **New speech or a reconnect.** Call `robot_tools.supersede()` whenever you send
  new text or speech, and after a reconnect. A call still waiting is then
  refused, and a late approval does not move the robot. Camera frames alone do
  not need it.
- **Waiting.** A call that waited for a person is checked again right before the
  robot moves, so a stop that came in the meantime still refuses it.
- **Image points.** For a tool marked `image_points=True`, your `resolve=`
  function turns the points into meters first. The pixels are never checked.
- **Hand-off tools.** A tool that passes a plain instruction to the robot's own
  controller gets a signed order. The controller checks each motor command with
  `check_motor_command`, so a stop or a revocation halts that order too. Give
  the controller the robot's pin, both public keys, with `robot_key=`
  (`robotKey` in TypeScript), for did:key and did:web robots alike. New in the
  next release: a hand-off step can only do what the tools that run without a
  person may do: when another tool needs a person's approval, the order carries
  `handOffLimits` (the most force and speed those tools may use), and
  `check_motor_command` holds each motor command to them. So a grip that waits
  for a person is refused when it is asked for through the hand-off, with
  `hand_off_limits: force_exceeded`. When the limits cannot tell the two apart,
  setup asks you to mark the hand-off tool `needs_approval=True`
  (`needsApproval` in TypeScript). Each motor command must say the force and
  speed these limits name. The operator can also list the tools that need a
  person in the grant: `issue_robot_grant(..., needs_approval=["grip"])`
  (`needsApproval: ['grip']` in TypeScript). Then every guard under that grant
  asks a person before a grip, even when its own code does not mark it as risky,
  and narrows its hand-off orders. A guard without a grip tool cannot tell what
  a grip does, so setup asks you to mark its hand-off tools as needing a person
  (adding the grip tool to the guard also works). The controller refuses a
  hand-off order under that grant that carries no `handOffLimits`, as
  `order_not_verified`, unless the hand-off tool is on the list itself. We
  recommend listing your risky tools in the grant.
- **Both signatures.** Grants, approvals and orders carry two signatures,
  Ed25519 and ML-DSA, and both are checked. Each key in `trust`, `approvers`,
  `peers` and `stop_authorities` is a pin with both public keys, as a policy's
  `trust.keys` pins them: `{"ed25519": ..., "mldsa": ...}`. An operator pinned
  by the Ed25519 key alone is refused. A stop signed by the Ed25519 key still
  counts.
- **Ed25519 alone.** `post_quantum=False` on `guard_robot_tools`,
  `check_motor_command` and `issue_robot_grant` (`postQuantum: false` in
  TypeScript) runs the robot with Ed25519 alone, and the guard logs a warning.
  An operator pinned by the Ed25519 key alone is then accepted. A pin that
  names an ML-DSA key still needs that signature.
- **Robot to robot.** `robot_peer_message` signs a message, and the receiver
  reads it with `read_peer_message`. An old or repeated message is dropped.
- **TypeScript.** The same guard is `guardRobotTools` with `issueRobotGrant`, and
  names are in camelCase. A grant with a call rate needs the
  `@vouch-protocol-official/core-wasm` from the same release.
- **Entry points by language.** Python `guard_robot_tools`, TypeScript
  `guardRobotTools`, Rust `vouch_core::sdk::RobotTools::new`, Go
  `robotics.GuardRobotTools`, C++ `vouch::robotics::RobotTools`, .NET
  `RobotTools`, Java `RobotTools`, Swift `RobotTools`.
- **Both proofs in every language.** In Rust, Go, C++, .NET, Java and Swift
  the guard takes the robot's ML-DSA key pair and a `postQuantum` option, the
  grant issuer takes the operator's key pair, a peer message takes the
  sender's, and the motor check takes the robot's pin.
- **Record.** `vouch audit export robot-audit.jsonl --format bigquery --out robot-actions`
  writes rows and a schema ready for `bq load`.

The full guide is `docs/integrations/gemini-robotics.md`, and a MuJoCo arm demo
is in `examples/robotics/gemini_er2_mujoco/`.

## Raspberry Pi

There are ready-made `vouch-protocol` wheels (prebuilt packages) for both kinds
of Raspberry Pi OS. So a Pi needs no compiler.

- 64-bit Raspberry Pi OS (Pi 3, 4, 5, Zero 2 W) gets the Linux aarch64 wheel.
- 32-bit Raspberry Pi OS (Pi 2, 3, 4, 5, Zero 2 W) gets the Linux armv7 wheel.
  pip finds 32-bit builds of the dependencies on piwheels, which Raspberry Pi
  OS already uses.

Install into a virtual environment, and upgrade pip first so it knows the
newest wheel names:

```bash
python3 -m venv ~/vouch-env
~/vouch-env/bin/pip install --upgrade pip
~/vouch-env/bin/pip install vouch-protocol
```

The original Pi Zero, Pi Zero W and Pi 1 (ARMv6) have no ready-made wheel.

The Raspberry Pi Pico is a microcontroller and doesn't run PyPI packages. It can
run the Rust core built without the standard library. See `microcontrollers.md`.

## Worked accountability flows

Two runnable examples put the capabilities above together into full flows.
Both are ported across the SDKs.

**The regulatory evidence pack** (`examples/robotics_ai_act_evidence_pack.py`):

1. builds the six-credential evidence set,
2. shows the gaps the base credentials leave open (ISO/TS 15066 continuous
   monitoring and UL 3300 sensing integrity),
3. closes them with a heartbeat motion digest and perception provenance,
4. prints a CONFORMS/GAPS summary for each of the five profiles, and
5. signs one verifiable conformance attestation per profile.

Full producer-and-verify ports run in TypeScript (`packages/sdk-ts/examples/`),
Go (`go-sidecar/examples/`) and the Rust core (`core/vouch-core/examples/`).
They reproduce the same report digests byte for byte.

**The VLA accountability loop** (`examples/robotics_vla_accountability_loop.py`)
runs three checks as one control loop around a vision-language-action planner:
provenance-on-load, the scope gate before each movement, and the tamper-evident
black box. The same loop is ported to TypeScript, Go and Rust. The Swift, JVM,
.NET and C++ wrappers carry verify-side examples that drive `check_signed_physical_action`,
`check_conformance` and `verify_conformance_attestation` against the shared
interop vector.

## Guides for autonomous vehicles

Twelve step-by-step guides apply the robotics profile to self-driving cars, robotaxis, trucks and delivery vehicles. Each has a script that runs: https://github.com/vouch-protocol/vouch/blob/main/docs/guides/autonomous-vehicles/README.md.

Point people there when they ask about cars, fleets, V2V messages, over-the-air updates, event recorders or resale.

## Status

The numbered capabilities are implemented and tested in Python, TypeScript,
Go and the Rust core. The Rust core flows on to the Swift, Kotlin/JVM, .NET,
C/C++ and WebAssembly wrappers.

Where to look:

- A runnable demo: `examples/robotics_demo.py`.
- The canonical write-up: `docs/robotics.md`.
- A shared interop vector pins the hardware-root binding and the config hash.

What reuses what:

- The liveness heartbeat builds on the agent Heartbeat Protocol.
- The revocation paths reuse `vouch.status.list` and `vouch.status.registry`.
- The safety record reuses the black-box chain rules.
- Perception provenance reuses the same hash-linked log rules.
- The conformance profiles map robotics credentials to the clauses of public
  safety and AI regulations, as an open reference crosswalk.

The novel methods are published as open defensive disclosures: PAD-064
(hardware-rooted identity), PAD-067 (robot-to-robot handshake), PAD-069
(confidential tamper-evident black box) and PAD-070 (scannable offline
passport).

## From the wrapper SDKs (C, C++, .NET, JVM, Swift)

The reference SDKs (Python, TypeScript, Go and the Rust core) carry every
robotics function. The C, C++, .NET, JVM (Java and Kotlin) and Swift wrappers
offer a chosen subset over the same core, the same way they offer the agent
operations:

- a `VouchRobotics` class in .NET, JVM and Swift, and
- a `vouch::robotics` namespace in C++.

That subset is what an application verifies and integrates with:

- `verify_robot_credential`: verify a robot credential whether it carries a
  classical proof or a post-quantum proof set, auto-detected from the credential.
- `mint_robot_identity` and `verify_robot_identity` for a hardware-rooted robot identity.
- `check_conformance` with `build_conformance_attestation` and
  `verify_conformance_attestation` for regulatory conformance.
- `verify_passport` for an offline passport scan.
- `check_signed_physical_action` to enforce a physical capability scope.
- `sign_robot_post_quantum` to attach a post-quantum proof set.
- `authorize_access` to decide an infrastructure access request offline against an
  operator grant.
- `verify_fused_attestation` for fused-sensor provenance, and
  `verify_continuity_chain` for cross-embodiment identity continuity.
- `verify_wear_attestation` with `attenuate_for_wear` for wear and the narrowed
  capability scope.
- `verify_consent_evidence` for bystander-consent evidence.
- `verify_safety_evidence` for Halos safety-evidence.
- `verify_handoff_chain` for a physical custody chain.

Output is byte-identical to the reference SDKs. So a robot credential produced
in one language verifies in every other.

The producer-side operations (handshakes, the black box, physical quorum, the
liveness heartbeat) stay in the reference SDKs. A wrapper application that needs
one of those calls a reference SDK, or a service built on it.

Example, verifying a robot credential from .NET:

```csharp
using VouchProtocol.Core;

bool ok = VouchRobotics.VerifyRobotCredential(credentialJson, ed25519PublicB64);
string report = VouchRobotics.CheckConformance(credentialsJson, "eu-ai-act-high-risk");
```

## One robot per permission

A robot permission must name one robot by its DID. The MCP signer's `robot_check_action` says no to one that does not.
