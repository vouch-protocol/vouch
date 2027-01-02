# Vouch Protocol Overview

Vouch Protocol gives AI agents an identity and makes them sign what they do. Use it when an agent acts on a real system and you need to know which agent did it, and whether it was allowed to.

Each agent has a DID (Decentralized Identifier), a name that leads to its public key. Every action the agent takes on a real system is issued as a Verifiable Credential (a signed, checkable statement) signed with the agent's key.

Before running the action, the verifier checks three things:

1. the signature,
2. the agent's authorization,
3. that the action is fresh (recent, and not replayed).

## What problem does Vouch Protocol solve?

AI agents now make real-world decisions: opening tickets, submitting claims, moving money, writing code.

Today the only trace of "who did this" is often a database row that says "the API key named bot-prod did it." That key is shared and rarely rotated. It says nothing about which prompt, which orchestrator or which agent version produced the action.

Vouch Protocol replaces "bot-prod did it" with something you can check:

"did:web:claims-agent issued a signed credential at 14:02:18 UTC, authorizing action=submit_claim, target=HC-001, with an Ed25519 proof and an ML-DSA-44 proof, verifiable against the agent's published DID Document, with the issuer's DID present in the registry of trusted principals and not revoked."

## Can Vouch Protocol tell if my agent is still doing what I meant?

No. It checks each guarded action against the limits you set, and it records signed actions.

## Layers

1. **Credential layer**: Verifiable Credentials 2.0, with intent fields (what the agent wants to do) specific to the protocol. Signed twice by default, with Ed25519 and with ML-DSA-44 (post-quantum), and verifiers expect both.
2. **State Verifiability layer**: LivePass credentials that carry a trust score that decays over time.
   - Agents renew them with the Heartbeat Protocol. A heartbeat carries the agent's own summary of what it did, and a canary commitment chain, which catches an agent that has silently failed. A heartbeat shows the agent is alive and still allowed, never that it behaves. Guards decide what it may do, one call at a time.
   - Authority Freshness adds the authority's own state to the same decision. An authority publishes a signed `AuthorityState` with a counter that only goes up.
   - For a high-consequence action, a verifier refuses a live pass minted under an older counter, even when its time-decay trust still passes. This applies to sensitive and critical actions, where the guard requires a live pass and has the new counter from the authority.
3. **Delegation layer**: chains of credentials that prove an action was authorized down a line of principals (the people or agents handing on authority).
   - Each link carries the signed grant it came from.
   - No link may be broader than the one before it on action, target, resource, time, rate, or policy.
   - A job card is one grant the owner signs for a whole job. The agent and every helper it makes work under it and share its limits (new in 5.0.0, see Swarms of Agents and Job Cards).
4. **Revocation layer**: two ways to cancel.
   - A DID-level revocation registry kills a whole key.
   - BitstringStatusList retracts one credential at a time.

## Swarms of agents

Approve the job once. Every helper stays inside it. The owner writes one job card, or checks a draft made from the prompt, and signs it once: what the agent is free to do, what it may do only so many times, and what it must ask about first. The agent and every helper it makes share one set of limits. Hit a limit, and only that kind of action stops. The rest carries on. Start one with `vouch job "<prompt>" --tools tools.json -- python agent.py`. Full reference: Swarms of Agents and Job Cards.

## Cryptographic profile

- Default: Ed25519 with the `eddsa-jcs-2022` cryptosuite. The payload is JCS-canonicalized (written in one fixed form), signed with Ed25519, and the proofValue is multibase base58btc.
- Post-quantum: a Data Integrity proof set. That's two proofs over the same document: an `eddsa-jcs-2022` proof and an `mldsa44-jcs-2024` proof (multibase base64url-nopad proofValue). Each proof verifies on its own, and both must verify for the credential to be accepted.

## Release 4.0

Release 4.0 is a simplification. The protocol is the same. There are fewer ways to do each thing:

- **One guard engine.** A guard is the check that runs on the receiving side before a call goes through. `Guard(policy).check(credential, Call(...))` sits behind every receiving side: plain functions, MCP servers, web routes, Hasura, OpenAI tool calls and A2A agent cards. By default, every guard:
  - keeps a credential to one hour,
  - binds it to the exact call,
  - accepts it once,
  - always applies the rules.
- **One policy file.** `vouch-policy.json` says who may call, what each caller may do, how old a credential may be and what the network settings are. Every guard, the MCP signer, the vitals service, the sidecar and the media server read it. `vouch policy init --root yourcompany.com` writes a starting one, and `vouch policy check` checks one.
- **One sidecar.** The Go `vouch-sidecar` is the signing sidecar for every language. `vouch sidecar` and `vouch-sidecar-ts` find and start it.
- **One key variable.** `VOUCH_KEY` names the signing key: a key file, `kms:aws:<key>`, the key itself, or `ephemeral`.
- **One package, small import.** `pip install vouch-protocol` is the core. Each profile, server, guard adapter and framework integration is an extra of the same name. `import vouch` gives you 46 names. The rest lives under `vouch.crypto`, `vouch.did`, `vouch.keys`, `vouch.identity`, `vouch.delegation`, `vouch.status`, `vouch.heartbeat`, `vouch.accountability`, `vouch.profiles`, `vouch.servers`, `vouch.tools` and `vouch.integrations`.

## SDKs

One Rust core (`vouch-core`) does the cryptography once. Every platform is a thin wrapper over it. So a credential signed anywhere verifies everywhere, byte for byte.

- Python: `pip install vouch-protocol` (extras such as `[langchain]` or `[fastapi]` add what you use). It runs its verify, sign, delegation and guard rules on the core through an extension built into the package, with one ready-made wheel per platform
- TypeScript: `npm install @vouch-protocol-official/sdk`. It runs its verify, sign, delegation and guard rules on the core through WebAssembly
- Go: the Go module and the `vouch-sidecar` binary, which run the same rules on the core through cgo
- Browser and Node.js (WebAssembly): `npm install @vouch-protocol-official/core-wasm`
- Swift (iOS and macOS): the `VouchCore` Swift package, over the core via UniFFI
- JVM (Java and Kotlin): on Maven Central, `implementation("io.github.vouch-protocol:vouch-core:5.1.1")` (Java 21 or later)
- .NET: `VouchProtocol.Core` on NuGet, over the C ABI
- C and C++: the C bindings shipped with the core (header plus prebuilt library)
- Microcontrollers (Raspberry Pi Pico, ESP32-C3): `vouch-core` built without the standard library; see microcontrollers.md

Every implementation produces and verifies identical bytes and passes the same shared test vectors. See language-sdks.md for what each one covers and how to install it.

## Identity Sidecar

When an AI model drives your agent, run the signer in a separate process. The model's process has no access to the private key. So a prompt injection can't steal what isn't there.

There is one sidecar, the Go `vouch-sidecar` binary, and it reads the policy file. Python (`vouch sidecar`) and TypeScript (`vouch-sidecar-ts`) only find and start it, and each has a small client.

## Robotics

Vouch Protocol covers robots and embodied agents (AI with a physical body) with a set of open capabilities, in every SDK. They're built on the same Verifiable Credentials as everything above.

The founding six are:

1. hardware-rooted identity (bound to a TPM or secure element),
2. model and config provenance,
3. physical capability scope (force, speed, a tighter cap near humans, zones, and shift windows, with narrow-only delegation),
4. a robot-to-robot trust handshake,
5. an encrypted tamper-evident black box with a verifiable kill switch,
6. a scannable offline passport.

The rest add a liveness heartbeat, credential revocation, an accountable safety record, perception provenance, delegation leases, physical quorum, the robot lifecycle, regulatory conformance, post-quantum signing, identity continuity across bodies, physical custody handoff, bounded access to infrastructure, fused-sensor provenance, wear and degradation attestation, bystander-consent evidence, position and operating-limit checks, handover to a remote operator, the ROS 2 action gate, Gemini Robotics tool-call checks, and safety evidence for NVIDIA Halos stacks.

They're implemented in Python, TypeScript, Go, and the Rust core (which flows to the Swift, Kotlin/JVM, .NET, C/C++, and WebAssembly wrappers). So a robotics credential signed in any language verifies in every other.

On ROS 2, the `vouch_ros2` action gate lets only signed actions that fit the robot's limits reach its actuators. Those actions come from planners it trusts or under an operator's grant. Ready-made wheels cover 64-bit and 32-bit Raspberry Pi OS. See robotics.md.

## Seeing what happened

- Vouch Protocol's own operations can show up in OpenTelemetry traces (sign, delegate, verify, guard, heartbeat). No call arguments or keys go on a span.
- `vouch history <did>` reads every local record about one agent and checks each one.
- A team that already runs SPIFFE or SPIRE (workload identity systems) can tie an agent to the workload it runs as. Then a stolen credential sent from another workload is refused.
- The HTTP guard adapters can read the caller's SPIFFE ID from the verified TLS client certificate (Python, TypeScript and Go).
- New in 5.0.0: a guard in Rust, C++, .NET, Java and Swift reads the caller's SPIFFE ID from that certificate too.

See python-sdk.md, typescript-sdk.md and go-sidecar.md.

## Compliance mappings

Draft mappings from regulations to Vouch Protocol mechanisms live in `docs/compliance/` and on the website's compliance page.

India's Digital Personal Data Protection Act, 2023 and the DPDP Rules, 2025 come first (`docs/compliance/dpdpa.md`). The mapping covers:

- signed actions, guards and signed audit trails for the security safeguards of section 8(5) and Rule 6;
- hash-linked trails with signed heads for the one-year logs of Rules 6(1)(e) and 8(3);
- revocation and signed history for breach intimation (section 8(6), Rule 7, a detailed report to the Board within 72 hours);
- delegation grants for control over processors (section 8(1));
- purpose-limited grants plus revocation for consent and its withdrawal (section 6).

Rules 3, 5 to 16, 22 and 23 apply from 13 May 2027, and Rule 4 (Consent Managers) from 13 November 2026.

Lawful ground, notice, encrypting the data itself, erasure, children's consent, grievances and cross-border transfer stay with the deployment.

The mappings are drafts for counsel to review, never a compliance guarantee. GDPR, the EU AI Act, NIST SP 800-63 and HIPAA mappings sit beside it.

## Repository

https://github.com/vouch-protocol/vouch

## Community

- Discord: https://discord.gg/mMqx5cG9Y
- Issues: https://github.com/vouch-protocol/vouch/issues
- Bugs, feature requests, feedback and questions: https://vouch-protocol.org/support/#tell-us (report a security problem privately at https://github.com/vouch-protocol/vouch/security/advisories/new, never in a public issue)

## Accountable-autonomy runtime

These five modules record and limit what an agent does after it's already authorized. They make what an agent did hard to hide, even if the agent itself is misaligned (working against its owner's goals):

- Reasoned Action Proofs (`vouch.profiles.reasoning`): the agent states why it acted, and can't fabricate or rewrite that reason.
- Proof of Deliberation (`vouch.profiles.reasoning.deliberation`): irreversible actions wait out a challenge window, and a human can veto them.
- Executable Caveats (`vouch.profiles.reasoning.caveats`): live conditions that bind every descendant of a delegation and can't be dropped.
- Inference Provenance (`vouch.profiles.media.provenance`): the output is bound to the model and context that produced it, and is reproducible.
- Action Transparency (`vouch.accountability.transparency`): an append-only RFC 6962 log, so an action can't be left out or rewritten.

See `accountable-autonomy.md`.
