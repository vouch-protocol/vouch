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
- `Guard` decides whether a call may run, from `vouch-policy.json` or from rules written in Swift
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

## Guard a function

A guard runs your function only when the caller's credential is genuine, is for this very call, is allowed by your policy, and was not used before.

```swift
import VouchCore

// `guard` is a word of the Swift language, so call it `gate`.
let gate = try Guard(
    Rules(target: "crm", trustedRoot: boss.did)          // your service, and whose grants count
        .allow("read_customer", resource: "customers/**"))

let row = try gate.run(credential, Call("read_customer", "customers/7")) {
    try readCustomer(7)                                  // runs only on a yes
}
```

A refusal throws a `RefusedError`. Its `help` says what the caller can do next. The same call works with an `async` function: write `try await gate.run(...)`.

- To keep the rules in a file, write `Guard(Policy.load())`. It reads the file `VOUCH_POLICY` names, or `vouch-policy.json` in the working directory, as JSON. It refuses a file that other users can change. An app that carries its policy in its bundle reads the file itself and calls `Policy.parse(text)`.
- `gate.check(credential, call)` gives a `Decision` and never throws: `allowed`, `reason`, `help`.
- For an MCP server, `gate.checkToolCall(params, resource: "customers/{id}")` takes the `params` of a `tools/call` as JSON. Give it the tool's `inputSchema:` too, so that it knows the tool's arguments and defaults. Run your tool with `decision.arguments`, which are the arguments that were checked.
- Each credential works once. Every guard in one process shares one memory of used credentials. More than one server needs a store they share: write a `ReplayStore` and pass it as `replayStore:`.
- The guard fetches nothing by itself. To accept callers whose keys are on the web, pass `fetchDocument:`, `fetchDidLog:` and `fetchStatusList:`. A call that needs something nobody can fetch is refused.
- Each decision is one line on standard error. Pass `log:` to send it to your own log.

## Help for errors

A `CoreError` has a `help` property that says what to do next, in one or two plain sentences, or `nil` when there is none. The error message is the same as before. `Vouch.help(forReason:detail:)` looks up the help for a reason you already have.

## Interop

Output is verified byte-for-byte against the shared cross-language vectors in
`test-vectors/`. A proof built here verifies in every other Vouch SDK.
