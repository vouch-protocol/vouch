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
let signed = try Vouch.sign(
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

## Check a credential with your agent

```swift
let agent = try VouchAgent.create(domain: "agent.example")
agent.trust(did: "did:web:partner.example", publicKey: partnerPublicKey)   // an issuer you accept

if try agent.verify(credentialJson) {
    let asked = VouchCredentials.Credential(credentialJson)
    // Now check asked.action, asked.target and asked.resource against the call.
}
```

`trust` takes a DID and its 32-byte public key. If the DID is empty or the key has another length, nothing is trusted and every later `verify` of this agent throws.

`verify` says yes only when all of this is true:

- The issuer is this agent, or one you named with `trust`. A did:key counts only once you have named it.
- The signature is good, and that issuer's key made it.
- The credential has started and has not ended (30 seconds of slack).
- If it comes with grants, they start at an issuer you trust and every step allows the next.
- You see it for the first time. A credential that lasts more than 12 hours can be shown again.
- It names no status list, or you handed the list over and the credential is not cancelled in it.

`verify` does not do these things:

- **It does not compare the credential with the call you are about to run.** Read its action, target and resource, and check that they are the ones of this call.
- **It fetches nothing.** It does not look up a DID document or a status list.
- **It does not check post-quantum signatures.** It refuses a credential that carries one. `Vouch.verifyDecision` checks those.
- **It remembers used credentials only in this agent object.** Another server, or the same program after a restart, does not know them.

`VouchAgent.verifyWith(_:publicKey:)` is a smaller check. It checks the signature and the dates under the key you give. It does not look at the issuer, at used credentials or at status lists.

### Cancelled credentials

An issuer can cancel a credential before it ends. It writes that in a status list, a signed file on its website, and the credential names the file. `verify` does not fetch the file. So it refuses such a credential, with the reason `status_unavailable`, unless you say one of these:

```swift
// You fetched the list. The URL is in credentialStatus.statusListCredential.
let outcome = try agent.verify(credentialJson, status: .lists([url: listText]))

// Or your own code checks the status.
let outcome = try agent.verify(credentialJson, status: .byCaller)

if !outcome.valid { print(outcome.reason ?? "") }
```

Fetch a list over https, and only from the website of an issuer you trust. `verify` then checks that the issuer signed the list and that it has not ended. A cancelled credential is refused with `revoked` or `suspended`. When a grant is the one that was cancelled, the reason starts with `delegation_`. A grant can name its own status list. Hand that one over too: its URL is in the grant's `credentialStatus.statusListCredential`.

`VouchAgent.load(did:seed:publicKey:)` brings back a saved identity. The public key must be the seed's, and a did:key must be that key's own. If they are not, every `sign` and `verify` of that agent throws. Only a did:key is compared with the key. For any other DID, such as a did:web, it checks only that the public key is the seed's.

## Interop

Output is verified byte-for-byte against the shared cross-language vectors in
`test-vectors/`. A proof built here verifies in every other Vouch SDK.
