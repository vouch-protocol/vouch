# Language SDKs

Vouch Protocol has one canonical core written in Rust (`vouch-core`). It does the
cryptography once: JCS canonicalization, Ed25519, did:key and multikey, Data
Integrity proofs (eddsa-jcs-2022), credential build and verify, delegation,
dual-proof ML-DSA-44, and BitstringStatusList revocation. Every language SDK is
a thin wrapper over that core, exposed through WebAssembly for the web and
through a UniFFI / C ABI layer for native and enterprise platforms.

The point of doing it this way: JCS canonicalization and proof generation are
never re-implemented per language, so there is no subtle drift. A credential
signed by any SDK verifies in every other SDK, byte for byte, and they all pass
the same shared test vectors.

## What is available where

- **Python** (`pip install vouch-protocol`): the original reference SDK. Signer,
  verifier (sync and `averify`), guards, KMS, reputation, revocation, CLI. It is
  one package with extras (`pip install "vouch-protocol[langchain]"`), and
  `import vouch` gives you 42 names. The rest is imported from its module, such as
  `vouch.crypto`, `vouch.profiles` and `vouch.servers`.
- **TypeScript** (`npm install @vouch-protocol-official/sdk`) and **Go** (the Go
  module and the `vouch-sidecar` binary): the existing reference SDKs. The
  TypeScript SDK has the same `Guard` and policy file as Python, and
  `@vouch-protocol-official/mcp-guard` guards an MCP server written in TypeScript.
- **Browser and Node.js, WebAssembly** (`npm install @vouch-protocol-official/core-wasm`):
  the Rust core compiled to WASM. Runs in browsers and in Node.
- **Swift, for iOS and macOS**: the `VouchCore` Swift package. Built as an
  XCFramework over the core via UniFFI. Add it with Swift Package Manager.
- **JVM, Java and Kotlin** (`io.github.vouch-protocol:vouch-core`): a Gradle module.
  Java users get a plain class; Kotlin users get the generated UniFFI binding.
- **.NET** (`VouchProtocol.Core` on NuGet): a C# library over the C ABI.
- **C and C++**: the C bindings shipped with the core, a header plus a prebuilt
  library, with a Makefile and CMake example. This is bindings, not a separate
  code SDK.

There are also auto-generated HTTP clients for the media server (sign, verify,
audio) in TypeScript (`@vouch-protocol-official/api-client`) and Python
(`vouch-api-client`). Those talk to a running `vouch media serve` over HTTP, and
the signing sidecar has its own small clients (`vouch.servers.sidecar.SidecarClient`
in Python, `SidecarClient` in TypeScript). The SDKs above do the crypto locally
with no network.

## What every SDK can do

All of the local SDKs cover the same surface:

- Sign and verify Vouch Protocol credentials (eddsa-jcs-2022)
- Verify a credential's validity window
- Post-quantum: the proof set (an eddsa-jcs-2022 proof plus an mldsa44-jcs-2024
  proof on the same credential)
- Delegation: build a link and validate a chain's time-bound rule
- Revocation: check a credential's BitstringStatusList status
- Robotics: the six embodied-agent capabilities (see the Robotics section below)

Binary values cross the boundary as base64; credentials and proofs cross as JSON.

## Robotics in every language

The robotics primitives (hardware-rooted identity, model and config provenance,
physical capability scope, robot-to-robot handshake, an encrypted black box with
a kill switch, and a scannable passport) are implemented once in the Rust core and
exposed through the same UniFFI and WASM wrappers as the rest of the surface, so
Swift, Kotlin/JVM, .NET, C/C++, and the browser get them too. Python
(`vouch.profiles.robotics`), TypeScript (`packages/sdk-ts/src/robotics`), and Go
(`go-sidecar/robotics`) each carry a byte-identical reference implementation.

The FFI surface is JSON-in / JSON-out, with keys passed as bytes and binary fields
as multibase strings, so every wrapper calls the same shared facade. Function names
follow each language's convention: for example `mint_robot_identity` /
`verify_robot_identity` in Python and Go, `mintRobotIdentity` / `verifyRobotIdentity`
in TypeScript, and `roboticsMintIdentity` / `roboticsVerifyIdentity` over the WASM
and UniFFI boundary. A robotics credential signed in any language verifies in every
other, pinned by `test-vectors/robotics/vector.json`. See robotics.md for the
per-capability API and worked examples.

## Mobile and native builds

For mobile, the native core compiles on the build server. As with the audio
module, an Expo or EAS build adds a pre-install step that installs the Rust
toolchain and the platform targets so the core compiles for the device. Each SDK
directory has a build script and a README with the exact steps.

## Interop

The shared vectors live in `test-vectors/`. The strongest one is the
eddsa-jcs-2022 vector: every SDK reproduces the exact same proofValue from the
same inputs and verifies the same signed credential. If two SDKs ever disagreed,
a build would fail.
