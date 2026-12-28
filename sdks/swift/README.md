# Vouch Protocol Swift SDK (VouchCore)

Vouch Protocol: verifiable identity and signed permissions for AI agents, MCP tools and robots. See which agent did what, and who allowed it. An open standard with one core and SDKs for Python, TypeScript, Go, Rust, C++, .NET, Java and Swift.

This is the Swift SDK: a thin, idiomatic layer over the
UniFFI bindings to the canonical Rust core (`vouch-core`), so iOS and macOS apps
verify credentials with the exact same bytes as the TypeScript, Python, Go, JVM,
and .NET SDKs. Apache-2.0.

**Reference:** the public classes and methods of this package, with their doc comments, are in the [.NET, JVM and Swift reference](https://vouch-protocol.org/reference/sdks/). The policy file, refusal reasons and the other languages are in the [developer reference](https://vouch-protocol.org/reference/).

### Where revocations are kept, and trace spans

`RevocationRegistry` keeps the DIDs you revoke in memory, so they are gone after a restart. There is no Redis store built in. To keep them in Redis or a database, or to share them between servers, write your own `RevocationStore` (three methods: ask, revoke, reinstate) and give it to the registry.

`Telemetry.enable(hook)` gives your tracer one span for each `VouchAgent` sign and verify, with the same names and fields as the Python SDK. A guard gives its own spans to its span option. Heartbeat checks give no span.

## What you get

- JCS canonicalization, Ed25519, did:key/multikey
- Data Integrity proofs (`eddsa-jcs-2022`): sign + verify, with validity-window checks
- Post-quantum: ML-DSA-44, SLH-DSA-SHA2-128s and proof sets (Ed25519 with ML-DSA-44, SLH-DSA, or both). The earlier composite proof is refused
- BitstringStatusList revocation checks
- `VouchAgent.verify` decides on the Rust core. It accepts the agent's own credentials and those of issuers named with `agent.trust(did:publicKey:)`; a did:key is accepted only once named, and a short-lived credential is accepted once
- `AgentIdentity` holds an identity and signs with it. It is the same type as `VouchAgent` (a `typealias`), so code that uses `VouchAgent` keeps working. Python, TypeScript, C++, Swift, .NET and Java all use the name `AgentIdentity`. (`AgentIdentity` is new in 4.5.0; on 4.4.1 use `VouchAgent`)
- `AgentIdentity.load()` opens the identity `vouch init` saved. `AgentIdentity.fromBackend` signs with a key held in a key service.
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

The guard also takes a revocation registry, authority epochs, SPIFFE bindings and a span hook, and checks agent cards (`checkAgentCard`), OpenAI tool calls (`checkOpenAIToolCall`) and Hasura requests (`HasuraWebhook`).

## Stop an agent from code (new in 4.5.0)

Something went wrong with an agent, and you want it out now. A guard can stop it for you, and let it in again later.

```swift
let gate = try Guard(Policy.load())
let done = try gate.revoke("did:key:z6Mk...")   // refused from its next call on
print(done.message)
try gate.unrevoke("did:key:z6Mk...")            // let it in again
```

- `revoke` takes an agent's DID or a grant's JSON text. Text is always read that way, never as a file's name. Give a grant's file as a file URL: `try gate.revoke(URL(fileURLWithPath: "grant.json"))`. Stopping an agent also stops every grant under it.
- The change goes to your server's revoked list, the same file the terminal command `vouch revoke` changes. Every guard reads it again for each call, so the change counts at once, in every process.
- `gate.revoked()` lists who is stopped. A script with no guard calls `Revoking.revoke(what, policy: "vouch-policy.json")`, `Revoking.unrevoke` and `Revoking.revoked(policy:)`.
- The guard needs its policy in a file, or a list named in `checks.revokedList`. A policy written only in code has no list, so it throws `PolicyError`.
- Status-list slots, on the computer that gave a grant, stay with the terminal command `vouch revoke` there.

## Every decision is recorded (new in 4.5.0)

A guard writes one line for each decision, allowed or refused, before its answer goes back. The file is `vouch-audit.jsonl` next to your policy file, or in the working directory when the rules are written in code. Each line holds the time, the agent's DID, the tool or action, what it acts on, the decision, the reason for a refusal, the credential's id and the policy's id. It never holds the call's arguments or the credential. Read it with `vouch history <DID>`.

```swift
let gate = try Guard(Policy.load())
print(gate.auditPath ?? "off")   // where it records, or nil when it is off

try Guard(policy, audit: .off)                                     // record nothing
try Guard(policy, audit: .file("logs/audit.jsonl"))                // this file
try Guard(policy, audit: .file("logs/audit.jsonl", required: true)) // refuse a call that is not recorded
try Guard(policy, audit: .required)                                // the usual file, and refuse a call that is not recorded
```

- The same can go in the policy file: `"audit": false`, `"audit": {"file": "logs/audit.jsonl"}` or `"audit": {"required": true}`. The setting in code wins.
- At start the guard says once, on standard error, where it records.
- When the usual place cannot be written, such as in a read-only container, the guard keeps serving and says so once, with the fix. A file you named that cannot be written stops the guard from starting, with a `PolicyError`.
- With `required`, a call whose line could not be written is refused with the reason `audit not written`.
- Several guards and processes, in any language, can share one file safely.

## Trust data

`StatusList`, `Attenuation`, `LivePass`, `RootOfTrust`, `DidKey`, `Multikey` and `ProtocolTime` cover cancelled credential lists, the narrowing check, live passes, following an agent back to its organization, and keys and times. `Policy.checkRules` asks the policy rules alone. Each one gives the same answers as the Python SDK. Sign a status list before you publish it.

## Names shared with the other SDKs

The same thing has the same name in every Vouch Protocol SDK. The earlier names keep working and give the same answer.

(`trustedRoot` is new in 4.5.0; on 4.4.1 use `trustedRoots`.)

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

## Audit trail, history and actions that wait

Keep a log where a changed or missing line shows, look back at what an agent
did, pass on a permission with limits, and make a big action wait so a person
can stop it. The answers are the same as in Python.

```swift
let trail = try AuditTrail(path: "audit.jsonl")
_ = try trail.append("pay", actor: "did:web:agent.example", resource: "invoice-7")
print(try trail.verify()) // {"ok":true, ...}
```

## Interop

Output is verified byte-for-byte against the shared cross-language vectors in
`test-vectors/`. A proof built here verifies in every other Vouch SDK.

## Budgets, pacing, reputation and task limits

New in the next release. Give an agent a spending budget, keep its total across a restart, hold a training run to an agreed pace, score an agent from signed receipts, and limit each tool call of a task. The names match Python's, and so do the refusal words.

Start with `BudgetVerifier`, `FileLimitStore`, `PaceKeeper`, `ReputationEngine`, `compileTask`, `TaskGrantGuard`, `IssuingEpochs`. The guide is at https://vouch-protocol.org/help/#limits-every-language

`FileLimitStore` keeps totals over a restart on Linux and macOS. It does not open on Windows, because there it cannot check who else may change the file. Use `MemoryLimitStore` there, or keep the file on Linux or macOS.

Also new in the next release: a signed list of an operator's devices. Start with `Pacing.enrollCensusDevice` and `Pacing.buildCensus`.

Also new in the next release: the other pacing rules, one type for each part, such as `PacingOrdering.provePosition`, `PacingPrereg.decideStepAdmission`, `PacingCustody.admitWorkload` and `PacingRestraint.attestRestraint`. Records go in and come out as JSON text.
