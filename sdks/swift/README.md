# VouchCore (Swift SDK)

The Swift SDK for the Vouch Protocol (#32). A thin, idiomatic layer over the
UniFFI bindings to the canonical Rust core (`vouch-core`), so iOS and macOS apps
verify credentials with the exact same bytes as the TypeScript, Python, Go, JVM,
and .NET SDKs. Apache-2.0.

**Reference:** the public classes and methods of this package, with their doc comments, are in the [.NET, JVM and Swift reference](https://vouch-protocol.org/reference/sdks/). The policy file, refusal reasons and the other languages are in the [developer reference](https://vouch-protocol.org/reference/).

## What you get

- JCS canonicalization, Ed25519, did:key/multikey
- Data Integrity proofs (`eddsa-jcs-2022`): sign + verify, with validity-window checks
- Post-quantum: ML-DSA-44, SLH-DSA-SHA2-128s and proof sets (Ed25519 with ML-DSA-44, SLH-DSA, or both). The earlier composite proof is refused
- BitstringStatusList revocation checks
- `VouchAgent.verify` decides on the Rust core. It accepts the agent's own credentials and those of issuers named with `agent.trust(did:publicKey:)`; a did:key is accepted only once named, and a short-lived credential is accepted once
- `AgentIdentity` holds an identity and signs with it. It is the same type as `VouchAgent` (a `typealias`), so code that uses `VouchAgent` keeps working. Python, TypeScript, C++, Swift, .NET and Java all use the name `AgentIdentity`.
- The core's JSON entry points: the verifier's decision, issuance, replay identity, authority state, reasoned actions, and the robotics entry point (`call` / `callLimited`), whose log and history checks take the host's limits (64 MiB and 1,000,000 items by default, up to 1 GiB and 50,000,000)
- Robotics (`VouchRobotics`): verify a robot credential (classical or post-quantum, auto-detected), mint and verify identity, regulatory conformance, passport, and physical action checks. The black-box head, perception segment and robot credential checks take `nowIso` (nil for the host clock)

## Build

The native core ships as an XCFramework. Build it once on macOS (needs Xcode and
the Rust toolchain):

```
./build-xcframework.sh     # -> Frameworks/vouch_coreFFI.xcframework
swift test                 # runs the XCTest suite
```

`build-xcframework.sh` compiles the Rust core for iOS device, iOS simulator
(arm64 + x86_64), and macOS (arm64 + x86_64), regenerates the UniFFI Swift
binding, and assembles the XCFramework.

For an EAS / CI build that produces an iOS app, add a pre-install step that
installs the Rust toolchain and the Apple targets (the same pattern the
`expo-sonic` package documents):

```
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
```

## Use (Swift Package Manager)

```swift
.package(path: "../vouch-protocol/sdks/swift")   // or a tagged URL once published
```

```swift
import VouchCore

let kp = try Vouch.generateEd25519()
let signed = try Vouch.attachProof(
    credentialJson,
    seed: kp.seed,
    verificationMethod: kp.didKey + "#key-1",
    created: "2026-04-26T10:00:00Z"
)
let result = try Vouch.verify(signed, publicKey: kp.publicKey, now: isoNow)
// result.valid, result.proofValid, result.timeValid
```

Binary values are `Data`; credentials and proofs are JSON `String`s. The lower
level UniFFI functions (`canonicalize(json:)`, `generateEd25519()`, ...) are also
exported directly if you prefer them over the `Vouch` namespace.

## Names shared with the other SDKs

The same thing has the same name in every Vouch Protocol SDK. The earlier names keep working and give the same answer.

- `Vouch.verifyWithKeys(_:publicKey:...)` verifies a credential with the keys you hold. Its options are `publicKey` (required), `mldsa44PublicKey`, `slhdsa128PublicKey`, `now`, `clockSkewSeconds`, `trustedRoot` and `requirePostQuantum`. C++, .NET and Java use the same option names, with `B64` on the keys because they take base64 text. The form with `ed25519PublicKey:` and `trustedRoots:` is the earlier one.
- `trustedRoot:` says who may start a chain of grants: one DID, a list of DIDs, or a map from DID to key. `Vouch.verify` and `VouchFleet.verifyDelegatedChain` take it too. With an empty list, nobody is trusted. `trustedRoots:` is its earlier name.
- `Vouch.attachProof` adds one signature (Ed25519) to a finished credential. `Vouch.sign` is its earlier name.
- `VouchError` is the error the core throws. `CoreError` is its earlier name.

```swift
let answer = try Vouch.verifyWithKeys(credentialJson, publicKey: key, trustedRoot: "did:web:yourcompany.com")
let chain = VouchFleet.verifyDelegatedChain(credentials, trustedRoot: [root.did: root.publicKey])
```

There are three signatures: Ed25519, ML-DSA-44 and SLH-DSA. `verifyWithKeys` always needs the Ed25519 signature. Giving the ML-DSA-44 key or the SLH-DSA key makes that signature required too.

## Help for errors

A `VouchError` (`CoreError` is its earlier name) has a `help` property that says what to do next, in one or two plain sentences, or `nil` when there is none. The error message is the same as before. `Vouch.help(forReason:detail:)` looks up the help for a reason you already have.

When a chain of grants is refused, or a credential was already used, there is also a `code`: one fixed word, such as `scope_exceeds_parent`, spelled the same in every language, so your program can match on it. You find it on `VouchError` and on the result of `VouchFleet.verifyDelegatedChain`, and `Vouch.code(forReason:detail:)` looks it up. It is `nil` when there is none.

## Interop

Output is verified byte-for-byte against the shared cross-language vectors in
`test-vectors/`. A proof built here verifies in every other Vouch SDK.
