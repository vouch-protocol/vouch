# Vouch Protocol Overview

Vouch Protocol is an open protocol for AI agent identity and signed action.
Agents have DIDs (Decentralized Identifiers); every action they take
on a real system is issued as a Verifiable Credential signed by the
agent's key. Verifiers check the signature, the agent's authorization,
and the action's freshness before executing.

## What problem does Vouch Protocol solve?

LLM-based agents are increasingly making real-world decisions: opening
tickets, submitting claims, moving money, writing code. Today, the only
trace of "who did this" is a row in a database that says "the API key
named bot-prod did it." That key is shared, rotated rarely, and gives
zero attribution about which prompt or which orchestrator or which
agent generation produced the action.

Vouch Protocol replaces "bot-prod did it" with "did:web:claims-agent issued a
signed credential at 14:02:18 UTC, authorizing action=submit_claim,
target=HC-001, with an Ed25519 proof and an ML-DSA-44 proof, verifiable
against the agent's published DID Document, with the issuer's DID
present in the registry of trusted principals and not revoked."

## Layers

1. **Credential layer**: Verifiable Credentials 2.0 with intent fields specific to the protocol.
   Signed with Ed25519 by default; a post-quantum
   profile is available for forward-looking deployments.
2. **State Verifiability layer**: SessionVoucher credentials that
   carry a decaying trust score. Agents renew with a Heartbeat
   Protocol that includes behavioral attestation and a canary
   commitment chain (silent-failure detection). Authority Freshness
   folds authority state into the same judgement: an authority
   publishes a signed `AuthorityState` carrying a counter that only
   goes up, and a verifier refuses a voucher minted under an older
   counter for a high-consequence action, even when its time-decay
   trust still passes.
3. **Delegation layer**: chains of credentials proving an action was
   authorized down a chain of principals. Each link carries the
   signed grant it came from, and no link may be broader than the one
   before it on action, target, resource, time, rate, or policy.
4. **Revocation layer**: DID-level revocation registry for whole-key
   kills; BitstringStatusList for surgical per-credential retraction.

## Cryptographic profile

- Default: Ed25519 with the `eddsa-jcs-2022` cryptosuite (JCS-canonicalized
  payload, Ed25519 signature, multibase base58btc proofValue).
- Post-quantum: a Data Integrity proof set, an `eddsa-jcs-2022` proof and an
  `mldsa44-jcs-2024` proof (multibase base64url-nopad proofValue) over the same
  document. Each proof verifies on its own, and both must verify for the
  credential to be accepted.

## Release 4.0

Release 4.0 is a simplification. The protocol is the same, and there are fewer
ways to do each thing:

- **One guard engine.** `Guard(policy).check(credential, Call(...))` sits behind
  every receiving side: plain functions, MCP servers, web routes, Hasura, OpenAI
  tool calls and A2A agent cards. Every guard keeps a credential to one hour by
  default, binds it to the exact call, accepts it once, and always applies the
  rules.
- **One policy file.** `vouch-policy.json` says who may call, what each caller may
  do, how old a credential may be and what the network settings are. Every guard,
  the MCP signer, the validator, the sidecar and the media server read it.
  `vouch policy init` writes a starter and `vouch policy check` checks one.
- **One sidecar.** The Go `vouch-sidecar` is the signing sidecar for every
  language. `vouch sidecar` and `vouch-sidecar-ts` find and start it.
- **One key variable.** `VOUCH_KEY` names the signing key: a key file,
  `keyring:<did>`, `kms:aws:<key>`, the key itself, or `ephemeral`.
- **One package, small import.** `pip install vouch-protocol` is the core, and
  each profile, server, guard adapter and framework integration is an extra of
  the same name. `import vouch` gives you 42 names. The rest lives under
  `vouch.crypto`, `vouch.did`, `vouch.keys`, `vouch.identity`, `vouch.delegation`,
  `vouch.status`, `vouch.heartbeat`, `vouch.accountability`, `vouch.profiles`,
  `vouch.servers`, `vouch.tools` and `vouch.integrations`.

## SDKs

One canonical Rust core (`vouch-core`) does the cryptography once, and every
platform is a thin wrapper over it, so a credential signed anywhere verifies
everywhere, byte for byte.

- Python: `pip install vouch-protocol` (extras such as `[langchain]` or `[fastapi]` add what you use), which runs its verify, sign, delegation and guard rules on the core through an extension built into the package, with one ready-made wheel per platform
- TypeScript: `npm install @vouch-protocol-official/sdk`, which runs its verify, sign, delegation and guard rules on the core through WebAssembly
- Go: the Go module and the `vouch-sidecar` binary, which run the same rules on the core through cgo
- Browser and Node.js (WebAssembly): `npm install @vouch-protocol-official/core-wasm`
- Swift (iOS and macOS): the `VouchCore` Swift package, over the core via UniFFI
- JVM (Java and Kotlin): the `io.github.vouch-protocol:vouch-core` Gradle module
- .NET: `VouchProtocol.Core` on NuGet, over the C ABI
- C and C++: the C bindings shipped with the core (header plus prebuilt library)
- Microcontrollers (Raspberry Pi Pico, ESP32-C3): `vouch-core` built without the standard library; see microcontrollers.md

Every implementation produces and verifies identical bytes and passes the same
shared test vectors. See language-sdks.md for what each one covers and how to
install it.

## Identity Sidecar

For LLM-driven agents, run the signer in a separate process. The LLM
process has no access to the private key; prompt injection cannot
exfiltrate what isn't there. There is one sidecar, the Go `vouch-sidecar`
binary, and it reads the policy file. Python (`vouch sidecar`) and TypeScript
(`vouch-sidecar-ts`) only find and start it, and each has a small client.

## Robotics

Vouch Protocol covers robots and embodied agents with twenty-one open capabilities,
built on the same Verifiable Credentials as everything above. The founding six are
hardware-rooted identity (bound to a TPM or secure element), model and config
provenance, physical capability scope (force, speed, a tighter cap near humans,
zones, and shift windows, with narrow-only delegation), a robot-to-robot trust
handshake, an encrypted tamper-evident black box with a verifiable kill switch,
and a scannable offline passport. The other fifteen add a liveness heartbeat,
credential revocation, an accountable safety record, perception provenance,
delegation leases, physical quorum, the robot lifecycle, regulatory conformance,
post-quantum signing, identity continuity across bodies, physical custody
handoff, bounded access to infrastructure, fused-sensor provenance, wear and
degradation attestation, and bystander-consent evidence. They are implemented in Python, TypeScript, Go, and the Rust core (which
flows to the Swift, Kotlin/JVM, .NET, C/C++, and WebAssembly wrappers), so a
robotics credential signed in any language verifies in every other. On ROS 2,
the `vouch_ros2` action gate lets only signed actions that fit the robot's
limits reach its actuators, from planners it trusts or under an operator's
grant. Ready-made wheels cover 64-bit and 32-bit Raspberry Pi OS. See
robotics.md.

## Seeing what happened

Vouch Protocol's own operations can show up in OpenTelemetry traces (sign,
delegate, verify, guard, heartbeat), with no call arguments or keys on a span.
`vouch history <did>` reads every local record about one agent and checks
each one. A team that already runs SPIFFE or SPIRE can tie an agent to the
workload it runs as, so a stolen credential sent from another workload is
refused. The HTTP guard adapters can read the caller's SPIFFE ID from the
verified TLS client certificate (Python, TypeScript and Go). See python-sdk.md,
typescript-sdk.md and go-sidecar.md.

## Compliance mappings

Draft mappings from regulations to Vouch Protocol mechanisms live in
`docs/compliance/` and on the website's compliance page. India's Digital
Personal Data Protection Act, 2023 and the DPDP Rules, 2025 come first
(`docs/compliance/dpdpa.md`): signed actions, guards and signed audit trails for
the security safeguards of section 8(5) and Rule 6; hash-linked trails with
signed heads for the one-year logs of Rules 6(1)(e) and 8(3); revocation and
signed history for breach intimation (section 8(6), Rule 7, a detailed report to
the Board within 72 hours); delegation grants for control over processors
(section 8(1)); and purpose-limited grants plus revocation for consent and its
withdrawal (section 6). Rules 3, 5 to 16, 22 and 23 apply from 13 May 2027, and
Rule 4 (Consent Managers) from 13 November 2026. Lawful ground, notice,
encrypting the data itself, erasure, children's consent, grievances and
cross-border transfer stay with the deployment. The mappings are drafts for
counsel to review, never a compliance guarantee. GDPR, the EU AI Act, NIST SP
800-63 and HIPAA mappings sit beside it.

## Repository

https://github.com/vouch-protocol/vouch

## Community

- Discord: https://discord.gg/mMqx5cG9Y
- Issues: https://github.com/vouch-protocol/vouch/issues

## Accountable-autonomy runtime

Five modules bound and record what an already-authorized agent does, so harm is
hard to hide even for a misaligned agent: Reasoned Action Proofs
(`vouch.profiles.reasoning`, the agent states why and cannot fabricate or rewrite it),
Proof of Deliberation (`vouch.profiles.reasoning.deliberation`, irreversible actions wait out a
challenge window a human can veto), Executable Caveats (`vouch.profiles.reasoning.caveats`, live
conditions that bind every descendant of a delegation and cannot be dropped),
Inference Provenance (`vouch.profiles.media.provenance`, the output is bound to the model and
context that produced it, and is reproducible), and Action Transparency
(`vouch.accountability.transparency`, an append-only RFC 6962 log so an action cannot be
omitted or rewritten). See `accountable-autonomy.md`.
