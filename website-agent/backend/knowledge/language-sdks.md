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

## What is available where

- **Python** (`pip install vouch-protocol`): the original reference SDK. It has
  the signer, the verifier (sync and `averify`), guards, KMS, reputation,
  revocation and the CLI.
  - It's one package with extras (`pip install "vouch-protocol[langchain]"`).
  - `import vouch` gives you 42 names. Everything else you import from its module,
    such as `vouch.crypto`, `vouch.profiles` and `vouch.servers`.
  - These parts run on the Rust core, through an extension built into the
    package: the verifier, signer, delegation and grant-chain checks, attenuation,
    authority state, session vouchers and JSON canonicalization, Data Integrity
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

`VouchAgent.Verify` in .NET (`verify` on the JVM and in Swift, `Agent::verify` in
C++) checks a credential. The decision is made on the Rust core.

It accepts the agent's own credentials and those of issuers it trusts. You name
those issuers with `Trust(did, publicKey)` (`trust` on the JVM,
`trust(did:publicKey:)` in Swift, `Agent::trust` in C++).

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
