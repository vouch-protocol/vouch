# Language SDKs

Vouch Protocol works the same in every language. You pick the SDK for your
language, and a credential it signs verifies in every other SDK.

That works because there's one shared core, written in Rust (`vouch-core`). It
does the cryptography once:

- JCS canonicalization (one fixed way to write JSON, so every language signs the
  same bytes)
- Ed25519, did:key and multikey
- Data Integrity proofs (eddsa-jcs-2022)
- credential build and verify
- delegation
- dual-proof ML-DSA-44
- BitstringStatusList revocation

Every language SDK is a thin wrapper over that core. The web gets it through
WebAssembly. Native and enterprise platforms get it through a UniFFI / C ABI
layer.

Why do it this way? Canonicalization and proof generation are never written again
per language, so they can't slowly drift apart. A credential signed by any SDK
verifies in every other SDK, byte for byte, and they all pass the same shared
test vectors.

The identity `vouch init` saved opens in Python, Go, Rust, C++, .NET, Java and Swift: `AgentIdentity.load()` (Go: `signer.LoadAgentIdentity(signer.Config{UseSaved: true})`, Rust: `AgentIdentity::load_saved(None)`, C++: `AgentIdentity::load()`, .NET: `AgentIdentity.Load()`). It follows `VOUCH_KEY`, `VOUCH_DID` and `VOUCH_KEY_PASSPHRASE`, and asks you to choose when several identities are saved. An identity whose lock is in the OS vault opens in each of them with nothing to type, and saving with no passphrase puts a new lock there (in TypeScript, through the `vouch-sidecar` binary).

## What is available where

- **Python** (`pip install vouch-protocol`): the original reference SDK. It has
  the signer, the verifier (sync and `averify`), guards, KMS, reputation,
  revocation and the CLI.
  - It's one package with extras (`pip install "vouch-protocol[langchain]"`).
  - `import vouch` gives you 46 names. Everything else you import from its module,
    such as `vouch.crypto`, `vouch.profiles` and `vouch.servers`.
  - These parts run on the Rust core, through an extension built into the
    package: the verifier, signer, delegation and grant-chain checks, attenuation,
    authority state, live passes and JSON canonicalization, Data Integrity
    proofs and key formats, protocol times, status lists, the root of trust,
    recovery, reasoned actions and did:webvh log checks.
  - There's one ready-made wheel per platform, covering Python 3.9 and later, so
    `pip install` needs no compiler. A platform without a ready-made wheel builds
    from source, which needs a Rust toolchain. So does an editable install from a
    checkout (`pip install -e ".[dev]"`).
- **TypeScript** (`npm install @vouch-protocol-official/sdk`): the full SDK for
  Node and the browser.
  - These parts run on the Rust core through `@vouch-protocol-official/core-wasm`,
    which installs with it: the verifier, signer, delegation and grant-chain
    checks, authority state and the guard's session checks, Data Integrity proofs
    and key formats, protocol times, status lists, the root of trust, recovery and
    did:webvh log checks.
  - Node loads the core on first use. In a browser or an edge runtime, call
    `initCore(bytes)` once with the core's `.wasm` bytes before using the SDK.
  - It has the same `Guard` and policy file as Python.
    `@vouch-protocol-official/mcp-guard` guards an MCP server written in
    TypeScript.
- **Go** (the Go module and the `vouch-sidecar` binary): these parts call the Rust
  core through cgo: the verifier, signer, delegation and grant-chain checks and
  authority state, Data Integrity proofs and key formats, protocol times, status
  lists, the root of trust, recovery, reasoned actions and did:webvh log checks.
  The Go code around them handles keys, stores, fetching and the sidecar's HTTP
  server.
- **Browser and Node.js, WebAssembly** (`npm install @vouch-protocol-official/core-wasm`):
  the Rust core compiled to WASM. Runs in browsers and in Node.
- **Swift, for iOS and macOS**: the `VouchCore` Swift package. It's built as an
  XCFramework over the core via UniFFI. Add it with Swift Package Manager.
- **JVM, Java and Kotlin** (`io.github.vouch-protocol:vouch-core`): a Gradle module.
  Java users get a plain class. Kotlin users get the generated UniFFI binding.
- **.NET** (`VouchProtocol.Core` on NuGet): a C# library over the C ABI.
- **C and C++**: the C bindings shipped with the core. That's a header plus a
  prebuilt library, with a Makefile and CMake example. These are bindings, not a
  separate code SDK.
- **Microcontrollers, Rust** (`vouch-core` with `default-features = false` and the
  `alloc` feature): the core without the standard library, for the Raspberry Pi
  Pico and the ESP32-C3. It verifies credentials and checks grants and robot
  commands, with the time passed in. See `microcontrollers.md`.

There are also auto-generated HTTP clients for the media server (sign, verify,
audio):

- TypeScript: `@vouch-protocol-official/api-client`
- Python: `vouch-api-client`

Those talk to a running `vouch media serve` over HTTP. The signing sidecar has
its own small clients: `vouch.servers.sidecar.SidecarClient` in Python and
`SidecarClient` in TypeScript.

The SDKs above do the crypto locally, with no network.

## What every SDK can do

All of the local SDKs cover the same ground:

- Sign and verify Vouch Protocol credentials (eddsa-jcs-2022)
- Verify a credential's validity window
- Post-quantum: the proof set (an eddsa-jcs-2022 proof plus an mldsa44-jcs-2024
  proof on the same credential)
- Delegation: build a link and validate a chain's time-bound rule
- Revocation: check a credential's BitstringStatusList status
- Robotics: the twenty-one embodied-agent capabilities (see the Robotics section below)

Binary values cross the boundary as base64. Credentials and proofs cross as JSON.

## Replicas, live co-signs and new did:webvh identities

These three work the same in all eight languages, and pass the same shared
test vectors.

**A copy of an agent gets its own identity.** Say you run three copies of one
agent. Each copy needs a DID of its own, because one DID can hold only one
live session. So the agent gives each copy a replica grant: permission for the
copy to do what the agent may do, and no more. A copy cannot pass that
permission on to anyone else.

| Language | Call |
|---|---|
| Python | `issue_replica_identity(agent, action=..., target=..., resource=...)` |
| TypeScript | `issueReplicaIdentity(agent, {action, target, resource})` |
| Go | `agent.IssueReplica(action, target, resource, signer.ReplicaOptions{})` |
| Rust | `agent.issue_replica(action, target, resource, ReplicaOptions::default())` |
| C++ | `agent.issue_replica(action, target, resource)` |
| .NET | `agent.IssueReplica(action, target, resource)` |
| Java | `agent.issueReplica(action, target, resource)` |
| Swift | `agent.issueReplica(action:target:resource:)` |

Each gives back the copy's identity and its grant. The copy signs with the
grant as its parent credential.

**An authority signs your action while it happens.** For the most serious
actions, a saved "all is well" from the authority is not enough. The verifier
sends a fresh nonce (a one-time number). The authority's group signs its
current state with that nonce, right now. The verifier accepts the co-sign
only when the nonce matches, it is at most 30 seconds old, the group's key
signed it, and the status is active. An old co-sign cannot be used again,
because its nonce no longer matches. You pass your own signing function, so
the group key can be a 2-of-3 threshold key.

| Language | Make | Check |
|---|---|---|
| Python | `build_live_authority_cosign` | `verify_live_authority_cosign` |
| TypeScript | `buildLiveAuthorityCosign` | `verifyLiveAuthorityCosign` |
| Go | `signer.BuildLiveAuthorityCosign` | `signer.VerifyLiveAuthorityCosign` |
| Rust | `authority_state::build_live_cosign` | `authority_state::verify_live_cosign` |
| C++ | `vouch::build_live_authority_cosign` | `vouch::verify_live_authority_cosign` |
| .NET | `LiveCosign.Build` | `LiveCosign.Verify` |
| Java | `LiveCosign.build` | `LiveCosign.verify` |
| Swift | `LiveCosign.build(...)` | `LiveCosign.verify(...)` |

**Start a did:webvh identity.** A did:webvh DID keeps a signed history of its
key changes. Creating one writes and signs the first entry of that history for
your Ed25519 key. You give the domain (and a path if you want one), and get
back the new DID, the `did.jsonl` text, and the address to host it at. The
same key, domain, path and time always give the same DID in every language.

| Language | Call |
|---|---|
| Python | `vouch.did.webvh.create_log(key, "example.com")` |
| TypeScript | `createDidWebvhLog(key, 'example.com')` |
| Go | `signer.CreateDIDWebVHLog(seed, "example.com", nil, time.Now())` |
| Rust | `did_webvh::create_log(&seed, "example.com", CreatePath::None, now)` |
| C++ | `vouch::create_did_webvh_log(seed, "example.com")` |
| .NET | `DidWebvh.CreateLog(seed, "example.com")` |
| Java | `DidWebvh.createLog(seed, "example.com")` |
| Swift | `DidWebvh.createLog(seed: seed, domain: "example.com")` |

Later changes to the log, such as a new key, are made with the DIF did:webvh
tools.

## Heartbeats and the vitals service

An agent sends a signed heartbeat every interval. A vitals service checks it
and gives back a live pass: a short-lived signed note that says the agent is
running and still itself. The agent sends the pass with each call.

| Language | Send one heartbeat | Check it | Keep beating |
|---|---|---|---|
| Python | `agent.heartbeat(to=vitals.did)` | `Vitals(identity).check(heartbeat)` | `agent.start_heartbeats(to=..., every=60)` |
| TypeScript | `await agent.heartbeat({ to: vitals.did })` | `await new Vitals(identity).check(heartbeat)` | `agent.startHeartbeats(vitals, { every: 60 })` |
| Go | `agent.Heartbeat(v.DID())` | `v, _ := signer.NewVitals(identity)`, then `v.Check(heartbeat)` | `agent.StartHeartbeats(v, time.Minute, nil)` |
| Rust | `agent.heartbeat(vitals.did())` | `Vitals::new(identity)?`, then `vitals.check(&heartbeat)` | `agent.start_heartbeats(&Arc::new(vitals), Duration::from_secs(60))` |

A refusal says why in plain words, the same in all four. A vitals
service never gives a pass to a heartbeat from its own DID or key
(`subject_is_vitals`), so an agent cannot vouch for itself.
`HeartbeatSession` gives the step-by-step form, and `CanaryChain` the chain of
secrets that links one heartbeat to the next. The timer resends a refused
heartbeat and starts a new session after a lapse. A broken canary chain is
reported to you instead, because it means a second copy of the key is running.
The same classes for C++, .NET, Java and Swift are planned.

## Signed media, envelopes and tool checks

Every SDK can sign a picture or a sound and check who made it (new in 4.5.0 outside Python). It can also send a credential in a sealed envelope, sign where an agent can be reached, and check a signed tool before calling it.

```typescript
const { record } = signImageNative(data, seed, { did, displayName: 'Ana' });
console.log(verifyImageNative(data, record).valid);
```

Your own code opens the pictures and sound and connects to the network. See `media.md` for the names and a short example in each language.

## Robotics in every language

All twenty-one robotics primitives work in every language. They run from
hardware-rooted identity and the scannable passport to fused-sensor provenance and
bystander-consent evidence.

They're written once in the Rust core and exposed through the same UniFFI and WASM
wrappers as everything else. So Swift, Kotlin/JVM, .NET, C/C++ and the browser get
them too. Python (`vouch.profiles.robotics`), TypeScript
(`packages/sdk-ts/src/robotics`) and Go (`go-sidecar/robotics`) each carry a
byte-identical reference implementation.

The FFI surface (the boundary between the core and each language) is JSON in,
JSON out. Keys pass as bytes and binary fields as multibase strings, so every
wrapper calls the same shared facade.

Function names follow each language's habits. For example:

- `mint_robot_identity` / `verify_robot_identity` in Python and Go
- `mintRobotIdentity` / `verifyRobotIdentity` in TypeScript
- `roboticsMintIdentity` / `roboticsVerifyIdentity` over the WASM and UniFFI
  boundary

A robotics credential signed in any language verifies in every other. That's
pinned by `test-vectors/robotics/vector.json`. See robotics.md for the
per-capability API and worked examples.

## Verifying in the native wrappers

`VouchAgent.Verify` in .NET (`verify` on the JVM and in Swift, `AgentIdentity::verify` in (new in 4.5.0; on 4.4.1 use `Agent::verify`)
C++) checks a credential. The decision is made on the Rust core.

`VouchAgent` is what the Python and TypeScript SDKs call `AgentIdentity` (or `Agent`). Every language has the name `AgentIdentity`: `vouch::AgentIdentity` in C++ (the same type as `vouch::Agent`), `sdk::AgentIdentity` in Rust, `signer.NewAgentIdentity` in Go, and `AgentIdentity` in .NET, Java and Swift. In .NET and Java it is a small class on top of `VouchAgent`, and in Swift another name for `VouchAgent`, so `VouchAgent` keeps working there.

It accepts the agent's own credentials and those of issuers it trusts. You name
those issuers with `Trust(did, publicKey)` (`trust` on the JVM,
`trust(did:publicKey:)` in Swift, `AgentIdentity::trust` in C++).

- A did:key is accepted only once named there.
- A short-lived credential is accepted once.
- A credential that names a status list is accepted only when you hand the
  list over, or say that your own code checks it. Without that the answer is
  `status_unavailable`.

A status list is the signed file where an issuer cancels credentials. Fetch it
and pass `StatusCheck.Lists(...)` (`StatusCheck.lists` on the JVM, `.lists` in
Swift, `StatusCheck::lists` in C++). The agent checks the list and refuses a
cancelled credential with `revoked`. If your own code checks the list, pass
`StatusCheck.ByCaller` (`byCaller` on the JVM and in Swift,
`StatusCheck::by_caller` in C++). With a `StatusCheck` the answer is a
`VerifyOutcome` with `valid` and `reason`.
A grant the credential comes with can name its own status list. Hand that
one over too; a refusal over it starts with `delegation_`.

`Load` (`load`) brings back a saved identity. The public key must be the
seed's, and a did:key must be that key's own. Any other DID is not compared
with the key.

The wrappers also expose the core's JSON entry points: the verifier's decision
(`VerifyDecision`, `VerifyInputsNeeded`), issuance, replay identity, authority
state, lineage, reasoned actions, ML-DSA-44 and SLH-DSA, the proof set and the
robotics entry point (`Call`, `CallLimited`).

## Check an HTTP request in every language

Check an HTTP request before its handler runs (new in the next release): the guard reads the request on your server and lets it through only with a `Vouch-Credential` header that names this action and this exact request. Use it for requests coming in. To fetch a web address safely, that is a different feature.

| Language | What to call |
|---|---|
| Python | `vouch.guard.fastapi.RouteGuard` |
| TypeScript | `checkRequest` |
| Go | `signer.NewHTTPGuard(gate).Protect(handler, route)` |
| Rust | `sdk::HttpGuard::check` |
| C++ | `vouch::HttpGuard::check` |
| .NET | `HttpGuard.Check` |
| Java | `HttpGuard.check` |
| Swift | `HttpGuard.check(_:_:)` |

To know which workload sends a request, give the guard a `PeerCertificate` (see "Which workload calls" below) and hand the request the client certificate chain your TLS layer checked: `HttpCall::peer_certificate` in Rust and C++, `HttpCall.PeerCertificate` in .NET, `call.peerCertificate(chain)` on an `HttpCall` in Java, and `HttpCall(..., peerCertificate: chain)` in Swift. In Go, set `PeerCertificate` on the `HTTPGuard` to a `*spiffe.PeerReader`, and build the guard with `signer.WithGuardPeerCheck`. The guard reads the caller's SPIFFE ID from that certificate and from nothing else in the request.

## Mobile and native builds

For mobile, the native core compiles on the build server. As with the audio
module, an Expo or EAS build adds a pre-install step. That step installs the Rust
toolchain and the platform targets, so the core compiles for the device.

Each SDK directory has a build script and a README with the exact steps.

## Interop

The shared test vectors live in `test-vectors/`. The strongest one is the
eddsa-jcs-2022 vector. Every SDK makes the exact same proofValue from the same
inputs and verifies the same signed credential. If two SDKs ever disagreed, a
build would fail.

## Which workload calls, and what it may name (new in the next release)

A guard in Rust, C++, .NET, Java and Swift can read the caller's SPIFFE ID from the client certificate of its TLS connection, with the same rules and refusal codes as Python. Give the guard a `PeerCertificate` with the certificate authorities of each trust domain you accept, and pass each call the certificate chain your TLS layer checked.

| Language | Give the guard | Give the call | Give an HTTP request |
|---|---|---|---|
| Rust | `GuardOptions::peer_certificate(PeerCertificate::new(&[("example.org", pem)])?)` | `Call::peer_certificate` | `HttpCall::peer_certificate` |
| C++ | `GuardOptions::peer_certificate` | `Call::peer_certificate` | `HttpCall::peer_certificate` |
| .NET | `new GuardOptions { PeerCertificate = new PeerCertificate(bundles) }` | `Call.PeerCertificate` | `HttpCall.PeerCertificate` |
| Java | `new Guard.Options().peerCertificate(new PeerCertificate(bundles))` | `call.peerCertificate(chain)` | `httpCall.peerCertificate(chain)` |
| Swift | `Guard(policy, peerCertificate: try PeerCertificate(bundles: bundles))` | `Call(..., peerCertificate: chain)` | `HttpCall(..., peerCertificate: chain)` |

- The certificate must hold exactly one `spiffe://` URI, chain to the authority of the trust domain that URI names, and be inside its validity window.
- When a certificate is involved, a SPIFFE ID your code passes in does not count.
- Ed25519 certificates work everywhere. ECDSA and RSA certificates (SPIRE's default is ECDSA) work as they are in .NET, Java and Swift on Apple platforms. In Rust, C++ and Swift on Linux, give a function that checks those signatures (`verify_with` in Rust, the second argument in C++, `verify:` in Swift). Without one, such a certificate is refused.

The same five languages also work out what a call must name as its resource, from its arguments and an optional template such as `"reports/{path}"`: `sdk::call_resource`, `vouch::call_resource`, `Guard.CallResource` and `Guard.callResource`.

In Go, `signer.WithGuardAuthority` (new in the next release) gives the guard your answer to "does the authority behind this call still stand?". A policy tier that checks the authority epoch or asks for a live co-sign needs it. An `*signer.AuthorityEpochs` can be that answer as it is, and then what an authority on the guard's revoked list said never counts, as in Python and TypeScript.

## One name in every language

Every Vouch Protocol SDK now uses one name for one thing. If you know the name in Python, you can find it in TypeScript, Go, C++, .NET, Java and Swift. Each language spells it its own way (`trusted_root` in Python, `trustedRoot` in TypeScript) (new in 4.5.0, and in the next TypeScript release; before that they are `trusted_roots` and `trustedRoots`), but it is the same word.

The earlier names keep working. They give the same answer as the new ones, for a good credential and for a bad one. Nothing about the credentials changes: the same bytes, the same checks, the same reasons. You can move to the new names whenever it suits you.

The new names in the tables here are new in 4.5.0 (TypeScript: the next release). On 4.4.1 (SDK 5.4.1) use the name after "was". For `vouch.CredentialPassport`, import it from `vouch.verifier`.

### Three rules for every pair

- **Old and new give the same answer.** A call with the earlier name and a call with the new name accept and refuse the same credentials.
- **Give one of them, not both.** A call that gets both names is refused before anything is checked: a `TypeError` in Python and TypeScript. In Go, `VerifyWith` returns an error, and the fleet check and the identity chain check answer with OK false and the message as the reason. The message says which two names it got, for example "name the trusted root once, as trusted_root or trusted_roots, not both". In C++, .NET, Java and Swift the two names sit on different calls, so you cannot give both. One small case: `hybrid` set to false counts as left out, in Python and TypeScript, so `post_quantum=True, hybrid=False` is fine.
- **An empty list trusts nobody.** `trusted_root=[]` names no trusted root, so a credential with a chain of grants is refused. With no trusted root at all, such a credential is refused too.

One place takes two names on purpose: the identity chain check (`verify_identity_chain`). There `trusted_root` is the one root you trust, and `pinned_keys` is a map of keys you already hold. They are two different things, so you can give both.

### The shared names

"was" gives the earlier name, which still works.

| What it is | Python | TypeScript | Go | C++, .NET, Java, Swift |
|---|---|---|---|---|
| Who may start a chain of grants, in verify | `trusted_root` (was `trusted_roots`) | `trustedRoot` (was `trustedRoots`) | `WithTrustedRoot` (was `WithTrustedRoots`) | the `trustedRoot` option of `verifyWithKeys` (C++ `trusted_root`, .NET `TrustedRoot`; Swift was `trustedRoots`) |
| Who may issue the first credential, in the fleet check | `trusted_root` (was `trusted_roots`) | `trustedRoot` (was `trustedRoots`) | `TrustedRoot` (was `TrustedRoots`) | .NET `VerifyDelegatedChainOptions.TrustedRoot`, Swift `trustedRoot:` (was `trustedRoots:`); Java and C++ pass it by position |
| Keys you already hold, in the identity chain check | `pinned_keys` (was `trusted_roots`) | `pinnedKeys` (was `trustedRoots`) | `PinnedKeys` (was `TrustedRoots`) | none |
| Build a credential that says who an agent is | `build_agent_identity_credential` (was `build_agent_identity`) | `buildAgentIdentityCredential` (was `buildAgentIdentity`) | `BuildAgentIdentityCredential` (was `BuildAgentIdentity`) | none; the Rust core has `build_agent_identity_credential` |
| What verify tells you about an accepted credential | `vouch.CredentialPassport` (new at the top level) | `CredentialPassport` | `CredentialPassport` | none |
| Sign an intent with post-quantum signatures too | `sign_post_quantum` (was `sign_hybrid`) | `signPostQuantum` (was `signHybrid`) | `SignPostQuantum` (was `SignHybrid`) | none |
| Add those signatures to a finished credential | `attach_proof_set` (was `attach_hybrid_proof`) | `attachProofSet` (was `attachProofHybrid`) | `AttachProofSet` | none |
| Which post-quantum signatures to make | `post_quantum_suites` (was `suites`) | `postQuantumSuites` | `PostQuantumSuites` | none |
| Ask a helper for post-quantum signatures | `post_quantum` (was `hybrid` on the sidecar client, `sign_agent_card`, `sign_model` and `sign_safetensors`) | `postQuantum` (was `hybrid` on the sidecar client) | none | none |
| Verify with keys you hold | `verify` with `public_key=` | `verify` with a key | `VerifyWith` with `WithPublicKey` | `verifyWithKeys(credential, options)` (C++ `verify_with_keys`, .NET `VerifyWithKeys`); the earlier forms take their inputs in order: `VerifyWithKeys`, `VerifyWithRoots`, `VerifyWithRootKeys` |
| The grant you sign under | `parent_credential` (was `parent`) | `parentCredential` (was `parent` in the AI SDK helper) | none | none |
| Memory of used credentials | `MemoryReplayStore`, `RedisReplayStore`, `ReplayStore`, `ReplayStoreError`, `ReplayStoreFullError` (were `MemoryNonceTracker`, `RedisNonceTracker`, `NonceTrackerInterface`, `NonceStoreError`, `NonceStoreFullError`) | `MemoryReplayStore`, `ReplayStore`, `ReplayStoreError` | `MemoryReplayStore`, `ReplayStore` | none |
| The answer of verify | `valid`, `reason` | `valid`, `reason` (were `isValid`, `error`); the type `VerifyOutcome` (was `CredentialVerificationResult`) | `Valid`, `Reason` | none |
| How long to wait for the sidecar | `timeout_seconds` (was `timeout`, also in seconds) | `timeoutSeconds` (was `timeout`, in milliseconds) | none | none |
| Make an SLH-DSA key pair | `generate_slhdsa128_keypair` | `generateSLHDSA128KeyPair` | `GenerateSLHDSA128KeyPair` | `generateSlhdsa128` (C++ `generate_slhdsa128`, .NET `GenerateSlhdsa128`; was `slhdsa128Generate`) |
| Add one signature to a finished credential | `build_proof` returns the proof | `attachProof` | `AttachProof` | `attachProof` (C++ `attach_proof`, .NET `AttachProof`; was `Vouch.sign`) |
| Options of a proof set | none | `BuildProofSetOptions` | `BuildProofSetOptions` (was `BuildDualProofOptions`) | none |
| Error from the core | none | none | none | Swift `VouchError` (was `CoreError`); C++ `VouchError` |
| Version of the TypeScript SDK | none | `VERSION` now says the package's own version | none | none |

`timeoutSeconds` is seconds in both languages. The earlier `timeout` keeps its own unit, so code that uses it does not change.

In TypeScript, `valid` and `reason` read `isValid` and `error`, and they are left out when a result is copied. A spread copy, a JSON round trip or `structuredClone` keeps `isValid` and `error` only. So accept a credential only when `valid === true` (or `isValid === true`). Anything else means refused, and that includes `valid` being missing on a copy.

In the fleet check, a trusted root named by its DID alone works only for a did:key, because a did:key carries its own key. Give any other root's key in the map, for example `{"did:web:yourcompany.com": key}`. You can name a root by its DID alone in Python, TypeScript, .NET and Swift. All four answer the same way: a did:web root with no key, a did:key whose key does not read back, or text that is not a DID at all, is refused with "a trusted root given without its key must be an Ed25519 did:key: give its key too, a fleet root is always a key you hold". A value that is not text, a list or a map, such as a number, raises a TypeError in Python and TypeScript. In both, a set of DIDs works the same as a list. In Go, Java and C++ the fleet check takes the map of keys only.

The options of `verifyWithKeys` have the same names in C++, .NET, Java and Swift, each in its own spelling: `publicKeyB64` (required), `mldsa44PublicKeyB64`, `slhdsa128PublicKeyB64`, `now`, `clockSkewSeconds` (30), `trustedRoot` (nobody) and `requirePostQuantum` (false). Swift drops `B64` and takes raw bytes.

```python
# Python
ok, passport = vouch.verify(credential, trusted_root="did:web:yourcompany.com")
```

```ts
// TypeScript
const result = await verify(credential, undefined, { trustedRoot: 'did:web:yourcompany.com' });
```

```go
// Go
ok, passport, err := signer.VerifyWith(cred, signer.WithTrustedRoot("did:web:yourcompany.com"))
```

```csharp
// .NET
Vouch.VerifyWithKeys(credentialJson, new VerifyOptions { PublicKeyB64 = key, TrustedRoot = "did:web:yourcompany.com" });
```

### Which signatures each call makes

Vouch Protocol has three signatures: Ed25519 (today's signature), ML-DSA-44 and SLH-DSA (the two post-quantum ones). Each one is a separate proof on the credential. A credential with more than one is a proof set.

| Call | Signatures it makes |
|---|---|
| `sign`, `AgentIdentity.sign` | one signature (Ed25519), even when the signer holds post-quantum keys |
| `sign_post_quantum`, `signPostQuantum`, `SignPostQuantum` | Ed25519 and ML-DSA-44, and SLH-DSA too when the signer holds that key. `post_quantum_suites` can pick ML-DSA-44, SLH-DSA or both |
| `attach_proof_set`, `attachProofSet`, `AttachProofSet` | the same as `sign_post_quantum`, on a finished credential |
| `attachProof` | one signature (Ed25519). It replaces any proof already there, so a proof set is dropped. Python's `build_proof` returns the Ed25519 proof for you to add |
| Go `AttachHybridProof` | Ed25519 and ML-DSA-44, never SLH-DSA. Use `AttachProofSet` for SLH-DSA |
| `sign_dual`, `signDual`, `SignDual` | Ed25519 and ML-DSA-44. In TypeScript and Go, SLH-DSA too when you pass that key |
| `sign_proof_set`, `signProofSet`, `SignProofSet` | Ed25519, with ML-DSA-44, SLH-DSA or both, for the keys you give |
| `IssueCredential` (C++, .NET, Java, Swift) | Ed25519; with `postQuantum`, also ML-DSA-44, SLH-DSA or both, for the keys you give |
| `build_agent_identity_credential` | one signature (Ed25519) |
| The sidecar's `/sign` and `/sign/hybrid` | `/sign`: Ed25519. `/sign/hybrid`: Ed25519 and ML-DSA-44, and SLH-DSA too when the identity holds that key |

A verifier always needs the Ed25519 proof. Every other proof on the credential must check out too. When you hand over an ML-DSA-44 or SLH-DSA key, or the issuer's DID document publishes one, that proof is required.

### Names that look alike and stay apart

Some names look the same but do different things, so each keeps its own name:

- `default_expiry_seconds` is set once on an identity, and used when a credential names no lifetime. `valid_seconds` is the lifetime of one credential. Both stay.
- `verify_dual` and `verify_proof_set` keep their names in every language.
- `vouch.verify` is the full check. `Vouch.Verify` in .NET, Java and Swift checks one key you give, with no status check and no memory of used credentials.
- `agent.trust(did, key)` accepts an issuer. A trusted root may start a chain of grants.
- `Passport` belongs to the old token format. `CredentialPassport` is what verify returns.

## Text rules in C++, .NET and Java

- A call that sends text holding a zero character stops with a clear error.
- .NET and Java refuse text that holds half of a character pair the same way.
- Java sends text to the core as UTF-8 on every computer.
- Java reads a credential or an answer as JSON only. A key named twice, a number such as `+1` or `01`, or nesting deeper than 1,024 levels is refused.
