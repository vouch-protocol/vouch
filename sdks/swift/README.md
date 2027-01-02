# Vouch Protocol Swift SDK (VouchCore)

Vouch Protocol: verifiable identity and signed permissions for AI agents, MCP tools and robots. See which agent did what, and who allowed it. An open standard with one core and SDKs for Python, TypeScript, Go, Rust, C++, .NET, Java and Swift.

This is the Swift SDK: a thin, idiomatic layer over the
UniFFI bindings to the canonical Rust core (`vouch-core`), so iOS and macOS apps
verify credentials with the exact same bytes as the TypeScript, Python, Go, JVM,
and .NET SDKs. Apache-2.0.

**Reference:** the public classes and methods of this package, with their doc comments, are in the [.NET, JVM and Swift reference](https://vouch-protocol.org/reference/sdks/). The policy file, refusal reasons and the other languages are in the [developer reference](https://vouch-protocol.org/reference/).

### Where revocations are kept, and trace spans

`RevocationRegistry` keeps the DIDs you revoke in memory, so they are gone after a restart. There is no Redis store built in. To keep them in Redis or a database, or to share them between servers, write your own `RevocationStore` (three methods: ask, revoke, reinstate) and give it to the registry.

`Telemetry.enable(hook)` gives your tracer one span for each `AgentIdentity` sign and verify, with the same names and fields as the Python SDK. A guard gives its own spans to its span option. Heartbeat checks give no span.

## What you get

- JCS canonicalization, Ed25519, did:key/multikey
- Data Integrity proofs (`eddsa-jcs-2022`): sign + verify, with validity-window checks
- Post-quantum by default: each credential carries an Ed25519 proof and an ML-DSA proof (ML-DSA-44, or ML-DSA-65), and each check asks for both. SLH-DSA-SHA2-128s and proof sets with it too. The earlier composite proof is refused
- BitstringStatusList revocation checks
- `AgentIdentity.verify` decides on the Rust core. It accepts the agent's own credentials and those of issuers named with `agent.trust(did:publicKey:mldsaPublicKey:)`; a did:key is accepted only once named, and a short-lived credential is accepted once
- `AgentIdentity` holds an identity and signs with it.
- `AgentIdentity.load()` opens the identity `vouch init` saved. `AgentIdentity.fromBackend` signs with a key held in a key service.
- `Guard` decides whether a call may run, from `vouch-policy.json` or from rules written in Swift
- The core's JSON entry points: the verifier's decision, issuance, replay identity, authority state, reasoned actions, and the robotics entry point (`call` / `callLimited`), whose log and history checks take the host's limits (64 MiB and 1,000,000 items by default, up to 1 GiB and 50,000,000)
- Robotics (`VouchRobotics`): verify a robot credential (classical or post-quantum, auto-detected), mint and verify identity, regulatory conformance, passport, and physical action checks. The black-box head, perception segment and robot credential checks take `nowIso` (nil for the host clock). Robot credentials carry two proofs by default, the Ed25519 proof and an ML-DSA-44 proof beside it: a builder's params give the signer's `mldsaSecretKey` and `mldsaPublicKey`, or `"postQuantum": false` for the Ed25519 proof alone. Each robot check takes a last `postQuantumJson` argument, `{"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}`; nil keeps the default rule, which asks for both proofs. `proofReference` gives the reference one record makes to another signed record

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
.package(url: "https://github.com/vouch-protocol/vouch-swift.git", from: "5.1.0")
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

## Start here (new in 5.0.0)

Add the package to your app as shown above, and put this in `main.swift`. It signs an action, checks it, gives a helper a permission, and
guards a call.

```swift
import Foundation
import VouchCore

// Sign one action.
let boss = try AgentIdentity.create()
let credential = try boss.sign(action: "read_customer", target: "crm", resource: "customers/7")

// Verify it.
print(try boss.verify(credential))  // true

// Delegate: the helper may read customers for you.
let helper = try AgentIdentity.create()
let grant = try boss.delegate(to: helper.agentLine(), action: "read_customer", target: "crm", resource: "customers")
let asked = try helper.sign(
    action: "read_customer", target: "crm", resource: "customers/7",
    options: SignOptions(parentCredential: grant))

// Guard: the closure runs only when the call is allowed. Both sign with two
// proofs, Ed25519 and ML-DSA. The rules pin only the boss: the grant names the
// helper's ML-DSA key, because it was made with the helper's line.
let gate = try Guard(
    Rules(target: "crm", trustedRoot: boss.did)
        .trustKey(boss)
        .allow("read_customer", resource: "customers/**"))
let row = try gate.run(asked, Call("read_customer", "customers/7")) { "customer 7" }
print(row)  // customer 7
```

## Guard a function

A guard runs your function only when the caller's credential is genuine, is for this very call, is allowed by your policy, and was not used before.

```swift
import VouchCore

// `guard` is a word of the Swift language, so call it `gate`.
let gate = try Guard(
    Rules(target: "crm", trustedRoot: boss.did)          // your service, and whose grants count
        .trustKey(boss)                                  // your ML-DSA key, for the post-quantum proofs
        .allow("read_customer", resource: "customers/**"))

let row = try gate.run(credential, Call("read_customer", "customers/7")) {
    try readCustomer(7)                                  // runs only on a yes
}
```

A refusal throws a `RefusedError`. Its `help` says what the caller can do next. The same call works with an `async` function: write `try await gate.run(...)`.

- To keep the rules in a file, write `Guard(Policy.load())`. It reads the file `VOUCH_POLICY` names, or `vouch-policy.json` in the working directory, as JSON. It refuses a file that other users can change. An app that carries its policy in its bundle reads the file itself and calls `Policy.parse(text)`.
- `gate.check(credential, call)` gives a `Decision` and never throws: `allowed`, `reason`, `help`.
- `trustKey(did, ed25519:, mldsa:)` pins a DID's keys as Multikeys, or `trustKey(identity)` for an identity you hold. The guard needs a did:key signer's ML-DSA key pinned to check its post-quantum proof. An agent you gave a grant to needs no pin when the grant names its key: `boss.delegate(to: helper.agentLine(), ...)`. A DID's keys are pinned once.
- For an MCP server, `gate.checkToolCall(params, resource: "customers/{id}")` takes the `params` of a `tools/call` as JSON. Give it the tool's `inputSchema:` too, so that it knows the tool's arguments and defaults. Run your tool with `decision.arguments`, which are the arguments that were checked.
- Each credential works once. Every guard in one process shares one memory of used credentials. More than one server needs a store they share: write a `ReplayStore` and pass it as `replayStore:`.
- The guard fetches nothing by itself. To accept callers whose keys are on the web, pass `fetchDocument:`, `fetchDidLog:` and `fetchStatusList:`. A call that needs something nobody can fetch is refused.
- Each decision is one line on standard error. Pass `log:` to send it to your own log.

The guard also takes a revocation registry, authority epochs, SPIFFE bindings and a span hook, and checks agent cards (`checkAgentCard`), OpenAI tool calls (`checkOpenAIToolCall`) and Hasura requests (`HasuraWebhook`). A card that lists the Vouch Protocol A2A extension (`Guard.a2aExtensionURI`) has its credential in that entry: see [the guide](https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md).

## Check an HTTP request (new in 5.1.0)

This runs on your server, before the handler. The request must bring a credential in the `Vouch-Credential` header that names this action and this exact request. It gives the same answers as the Python and TypeScript guards, and the refusal to send back (401, 403, 413 or 503).

```swift
let call = HttpCall(method: "POST", scheme: "https", target: target, headers: headers,
    readBody: { max in body.prefix(max + 1) })
let d = HttpGuard(gate).check(call, try HttpRoute(action: "charge"))
guard d.allowed else { return respond(d.status, d.contentType, d.body) }
```

Give the handler `d.requestBody`, the bytes that were checked.

To hold a spending cap to what a request spends, name the amount and say where it is:

```swift
// POST /pay/5: the path says it.
try HttpRoute(action: "pay", params: ["total": "5"], amount: "path:total")
// POST /charge with {"total": 5}: the JSON body says it.
try HttpRoute(action: "charge", amount: "body:total")
```

A few things to know:

- Many servers stop a header at 8 KB, and a credential can be larger. So a request with a JSON body can carry it there, as `{"vouchProtocol": {"credential": {...}}, ...}`, with `livePass` and `sessionProof` beside it (new in 5.1.0). The credential then names the URL and `#sha256:` with the SHA-256 of the other members in canonical form (RFC 8785). A request that uses the body and a header is refused. On a route with its own `resource` or with `bindBody` off, the signature does not cover the body, so the guard does not look in it, and `lookedInBody` in the answer is false: use nothing from `vouchProtocol` there. Set `bodyCredential: true` to take a credential from the body there too. The guard then refuses a body it cannot read whole as JSON.
- `target` is the path and query as the client sent them, with the whole path. A router that takes a prefix off, such as `/admin`, still counts: a credential for `/x` does not open `/admin/x`.
- `path:total` is a path parameter in `params`, and `body:total` is a member of the JSON body. Write the place your handler reads. Plain `total` works too, and the guard then looks in the path, then in the JSON body, or in the query on a `GET`. When it reads the amount outside the path, it logs once what to write. For the query, write `query:total`, and read it from the query and nowhere else. A request that also says the amount somewhere else, or under a name such as `Total`, `[total]` or `order.total`, is refused.
- Beside an amount in the URL, a body the guard cannot look into, such as an upload, is refused. Set `bodyHasNoAmount: true` when the handler never takes the amount from the body.
- On a route with an amount, the query and a form may each have at most 500 parts, and a `GET` has no body. Some servers read no further than that.
- Give `readBody` for every request, also for a `GET`. A body that cannot be read is refused.
- A resource such as `files/{path...}` could not work. `HttpRoute` throws.

To read the caller's workload from its mTLS client certificate, build the guard with a `PeerCertificate` (below) and pass `peerCertificate:` to `HttpCall`, the chain your TLS layer verified.

## Stop an agent from code (new in 5.0.0)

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

## Every decision is recorded (new in 5.0.0)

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

## Heartbeats and live passes (new in 5.0.0)

An agent proves every minute or so that it is still running and still itself. A vitals service checks each heartbeat and answers with a short-lived live pass, which the agent can send with its calls. Heartbeats and live passes are JSON text.

```swift
import VouchCore

let agent = try AgentIdentity.create()
let vitals = try Vitals(AgentIdentity.create())   // the service has its own identity
try vitals.trustAgent(agent)                      // the agent's second key, given beforehand

try agent.startHeartbeats(vitals, every: 60) { problem in print(problem) }
print(agent.livePass ?? "no live pass yet")
agent.stopHeartbeats()
```

- A heartbeat and a live pass each have two signatures, Ed25519 and ML-DSA (new in 5.1.0), and a check asks for both. The service takes the agent's ML-DSA key from you, with `trustAgent`: the identity, the line `agent.agentLine()` prints, or the DID and the key. It never takes it from a heartbeat. A guard checks a live pass with both of the service's keys, pinned in its policy's `trust.keys`. To work with an older version, sign with one signature (`postQuantum: false`) and accept one (`requirePostQuantum: false`).
- To send one heartbeat yourself, write `let beat = try agent.heartbeat(to: vitals.did)` and then `try vitals.check(beat)`. A refusal throws `HeartbeatRefused`, whose message says why.
- When the vitals service runs somewhere else, give its DID and your own sender: `agent.startHeartbeats(to: did, send: { beat in ... })`. The sender returns the service's answer as JSON.
- After a failed send, `agent.heartbeat(to: did, retry: true)` gives the last heartbeat again.
- An agent cannot be its own vitals service.

## The caller's workload (new in 5.0.0)

The guard can read the caller's SPIFFE ID from its TLS client certificate. An ID your code passes in then does not count.

```swift
let gate = try Guard(
    policy, spiffe: bindings,  // which workload each agent runs as
    peerCertificate: try PeerCertificate(bundles: ["example.org": caPem]))
gate.check(credential, Call("read", resource, peerCertificate: chain))  // DER, leaf first
```

Certificates may use ECDSA P-256 or P-384 with SHA-256 or SHA-384, RSA (PKCS #1 v1.5 or PSS) of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, and ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9881). An ML-DSA certificate marked for encryption is refused too. Anything else, such as Ed25519, P-521, SHA-1 or a smaller RSA key, is refused by name.
`Guard.callResource(argumentsJson, template: "reports/{path}")` gives what a call must name as its resource.

## Trust data

`StatusList`, `Attenuation`, `LivePass`, `RootOfTrust`, `DidKey`, `Multikey` and `ProtocolTime` cover cancelled credential lists, the narrowing check, live passes, following an agent back to its organization, and keys and times. `Policy.checkRules` asks the policy rules alone. Each one gives the same answers as the Python SDK. Sign a status list before you publish it.

## Names shared with the other SDKs

The same thing has the same name in every Vouch Protocol SDK, and each thing has one name.

- `Vouch.verifyWithKeys(_:publicKey:...)` verifies a credential with the keys you hold. Its options are `publicKey` (required), `mldsaPublicKey`, `slhdsa128PublicKey`, `now`, `clockSkewSeconds`, `trustedRoot` and `requirePostQuantum`. C++, .NET and Java use the same option names, with `B64` on the keys because they take base64 text.
- `trustedRoot:` says who may start a chain of grants: one DID, a list of DIDs, or a map from DID to key. `Vouch.verify` and `VouchFleet.verifyDelegatedChain` take it too. With an empty list, nobody is trusted.
- `Vouch.attachProof` adds one signature (Ed25519) to a finished credential.
- `VouchError` is the error the core throws.

```swift
let answer = try Vouch.verifyWithKeys(credentialJson, publicKey: key, trustedRoot: "did:web:yourcompany.com")
let chain = VouchFleet.verifyDelegatedChain(
    credentials, trustedRoot: [root.did: root.publicKey], mldsaKeys: [root.did: root.mldsaPublicKey!])
```

There are three signatures: Ed25519, ML-DSA (ML-DSA-44 or ML-DSA-65; the key's length says which) and SLH-DSA. `verifyWithKeys` always needs the Ed25519 signature. It also needs a post-quantum signature, unless `requirePostQuantum` is false. Giving the ML-DSA key or the SLH-DSA key makes that signature required too.

## Help for errors

A `VouchError` has a `help` property that says what to do next, in one or two plain sentences, or `nil` when there is none. The error message is the same as before. `Vouch.help(forReason:detail:)` looks up the help for a reason you already have.

When a chain of grants is refused, or a credential was already used, there is also a `code`: one fixed word, such as `scope_exceeds_parent`, spelled the same in every language, so your program can match on it. You find it on `VouchError` and on the result of `VouchFleet.verifyDelegatedChain`, and `Vouch.code(forReason:detail:)` looks it up. It is `nil` when there is none.

## Check a credential with your agent

```swift
let agent = try AgentIdentity.create(domain: "agent.example")
agent.trust(did: "did:web:partner.example", publicKey: partnerPublicKey,   // an issuer you accept
            mldsaPublicKey: partnerMldsaPublicKey)

if try agent.verify(credentialJson) {
    let asked = VouchCredentials.Credential(credentialJson)
    // Now check asked.action, asked.target and asked.resource against the call.
}
```

`trust` takes a DID and its 32-byte public key. If the DID is empty or the key has another length, nothing is trusted and every later `verify` of this agent throws.

`verify` says yes only when all of this is true:

- The issuer is this agent, or one you named with `trust`. A did:key counts only once you have named it.
- The signatures are good, and that issuer's keys made them: the Ed25519 one, and the post-quantum one under the ML-DSA key you gave to trust.
- The credential has started and has not ended (30 seconds of slack).
- If it comes with grants, they start at an issuer you trust and every step allows the next.
- You see it for the first time. A credential that lasts more than 12 hours can be shown again.
- It names no status list, or you handed the list over and the credential is not cancelled in it.

`verify` does not do these things:

- **It does not compare the credential with the call you are about to run.** Read its action, target and resource, and check that they are the ones of this call.
- **It fetches nothing.** It does not look up a DID document or a status list.
- **It remembers used credentials only in this agent object.** Another server, or the same program after a restart, does not know them.

`AgentIdentity.verifyWith(_:publicKey:mldsaPublicKey:)` is a smaller check. It checks the signatures and the dates under the keys you give. A credential with a post-quantum proof needs the ML-DSA key. It does not look at the issuer, at used credentials or at status lists.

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

`AgentIdentity.load(did:seed:publicKey:)` brings back a saved identity. The public key must be the seed's, and a did:key must be that key's own. If they are not, every `sign` and `verify` of that agent throws. Only a did:key is compared with the key. For any other DID, such as a did:web, it checks only that the public key is the seed's.

## Post-quantum by default

`sign`, `delegate` and `issueReplica` put two proofs on each credential: one made with the Ed25519 key and one made with the ML-DSA key. `verify` asks for both.

A DID holds only the Ed25519 key. So when you trust an issuer, give its ML-DSA key too. The issuer reads it from `mldsaPublicKey`.

```swift
server.trust(did: partnerDid, publicKey: partnerPublicKey, mldsaPublicKey: partnerMldsaPublicKey)
```

- `AgentIdentity.create()` makes an ML-DSA-44 key. `AgentIdentity.create(postQuantumSuite: "mldsa65-jcs-2024")` makes an ML-DSA-65 key instead. `Vouch.generateMldsa(level: "ML-DSA-87")` makes an ML-DSA-87 key, but nothing signs or verifies with ML-DSA-87 yet.
- To sign with the Ed25519 key alone, pass `postQuantum: false` to `SignOptions`, `DelegateOptions`, `ReplicaOptions`, `SignToolsOptions`, `call`, `VouchFleet.enrollDevice` or `VouchMedia.bindMediaIdentity`, or set `postQuantum = false` in `RootOfTrust.BuildOptions`. An identity with no ML-DSA key, such as one loaded from an Ed25519 key alone or one whose key is held elsewhere, has to do this.
- To accept a credential with the Ed25519 proof alone, pass `requirePostQuantum: false` to `AgentVerifyOptions`, to `verify(_:status:requirePostQuantum:)`, to `Vouch.verifyWithKeys` or to `VouchFleet.verifyDelegatedChain`, or set it in `RootOfTrust.ChainOptions`. This works only while you know no ML-DSA key for that issuer. Once you know one, its proof is always needed. Pin a did:key issuer's ML-DSA key with `mldsaKeys` there.
- Reasoned actions and escrow receipts carry the same two proofs. To sign one, give `mldsaSecretKey` and `mldsaPublicKey` beside the seed, or `"postQuantum": false`. To check one, give the signer's ML-DSA Multikey as `mldsaPublicKey` (the escrow's as `escrowMldsaPublicKey`), or `"requirePostQuantum": false` to accept the Ed25519 proof alone.
- An ML-DSA key is written as a Multikey that starts with "u". The older "z" form is refused.

## Signed records carry both signatures (new in 5.1.0)

Budgets, reputation receipts, governor records, authority states, audit heads and the other signed records carry two signatures, Ed25519 and ML-DSA, and a check asks for both. A signer with no ML-DSA key is refused: `vouch init --add-post-quantum-key` adds one. A check takes the signer's ML-DSA key from you.

```swift
let bank = try AgentIdentity.create()  // holds both keys
let receipt = try buildStateReceipt(
    bank, agent: "did:web:agent.example", interactionId: "order-1", action: "pay", result: "success")

// the bank's two public keys, which you got from the bank
let ed25519 = try Multikey.encodeEd25519Public(bank.publicKey)
let mldsa = try Multikey.encodeMldsaPublic(bank.mldsaPublicKey!)
print(try verifyStateReceipt(receipt, publicKey: ed25519, mldsaPublicKey: mldsa).ok)  // true
```

To read a record made with 5.0.0 or older, which has one signature, pass `requirePostQuantum: false` (in JSON requests, `"requirePostQuantum": false`).

## Audit trail, history and actions that wait

Keep a log where a changed or missing line shows, look back at what an agent
did, pass on a permission with limits, and make a big action wait so a person
can stop it. The answers are the same as in Python.

```swift
let trail = try AuditTrail(path: "audit.jsonl")
_ = try trail.append("pay", actor: "did:web:agent.example", resource: "invoice-7")
print(try trail.verify()) // {"ok":true, ...}
```

## More examples

Each block goes inside a function that can throw, with `import Foundation` and
`import VouchCore`. A heading marked "new in 5.0.0" uses names that 4.4.0 does not have.
`Vouch.generateEd25519()` gives a fresh
key pair with its `seed`, `publicKey` and `didKey`.

### Identities and keys (new in 5.0.0)

```swift
// An identity for your own domain, saved locked with a password.
let shop = try AgentIdentity.create(domain: "shop.example.com")
try shop.save(passphrase: "a long passphrase")

// Open it again. VOUCH_KEY_PASSPHRASE unlocks it.
setenv("VOUCH_KEY_PASSPHRASE", "a long passphrase", 1)
let again = try AgentIdentity.load(did: shop.did)

// A key that stays somewhere else, such as a key service or the Secure Enclave.
// Your function gets the bytes to sign and gives back the signature.
let service = try Vouch.generateEd25519()  // stands in for yours
let remote = try AgentIdentity.fromBackend(
    did: "did:web:shop.example.com",
    publicKey: String(service.didKey.dropFirst("did:key:".count)),
    sign: { bytes in try Vouch.sign(seed: service.seed, message: bytes) })
// The ML-DSA key is not here, so it signs with the Ed25519 key alone.
let paid = try remote.sign(
    action: "pay", target: "bank", resource: "accounts/7", options: SignOptions(postQuantum: false))
```

### Say how much, and hand on a smaller permission (new in 5.0.0)

```swift
let boss = try AgentIdentity.create()
let helper = try AgentIdentity.create()

// The helper may pay from this account, at most 50 each time.
let grant = try boss.delegate(
    to: helper.agentLine(), action: "pay", target: "bank", resource: "accounts/7",
    options: DelegateOptions(maxSpend: 50))
let credential = try helper.sign(
    action: "pay", target: "bank", resource: "accounts/7",
    options: SignOptions(amount: 20, parentCredential: grant))

// A third party accepts the helper because its permission starts at the boss.
let server = try AgentIdentity.create()
server.trust(did: boss.did, publicKey: boss.publicKey, mldsaPublicKey: boss.mldsaPublicKey)
let outcome = try server.verify(credential, options: AgentVerifyOptions(trustedRoot: [boss.did]))
print(outcome.valid, outcome.reason ?? "")
```

### Read a credential, and sign any JSON document (new in 5.0.0)

```swift
let agent = try AgentIdentity.create()
let credential = try agent.sign(action: "read", target: "crm", resource: "customers/7")

// What it says. This reads it and does not verify it.
let read = VouchCredentials.Credential(credential)
print(read.action ?? "", read.resource ?? "")

// Is it well formed? The shape only, never trust.
let shape = AgentIdentity.checkStructureOnly(credential)

// One signature on any JSON document, and the check.
let key = try Vouch.generateEd25519()
let signed = try Vouch.attachProof(
    #"{"note":"shipped","order":7}"#, seed: key.seed,
    verificationMethod: key.didKey + "#key-1", created: "2026-07-01T00:00:00Z")
let good = try Vouch.verifyProof(signed, publicKey: key.publicKey)

// The bytes that are signed, the same in every language.
let canonical = try Vouch.canonicalize(#"{"b":1,"a":2}"#)  // {"a":2,"b":1}
```

### Guard tool calls (new in 5.0.0)

```swift
let agent = try AgentIdentity.create()
let policy = try Rules(target: "crm", trustedRoot: agent.did)
    .trustKey(agent)  // both public keys of the caller
    .allow("read_customer", resource: "customers/**")
    .policy()

// Ask the rules alone, for a caller you have already verified.
let rule = policy.checkRules(
    did: agent.did, action: "read_customer", target: "crm", resource: "customers/7")

let gate = try Guard(policy)

// MCP: the params of a tools/call, with the credential in `_meta`.
let credential = try agent.sign(action: "read_customer", target: "crm", resource: "customers/7")
let params = #"{"name":"read_customer","arguments":{"id":7},"_meta":{"com.vouch-protocol/credential":"#
    + credential + "}}"
let mcp = gate.checkToolCall(params, resource: "customers/{id}")

// OpenAI: the credential comes beside the call.
let call = #"{"type":"function","id":"call_1","function":{"name":"read_customer","arguments":"{\"id\": 8}"}}"#
let openai = gate.checkOpenAIToolCall(
    call, credential: try agent.sign(action: "read_customer", target: "crm", resource: "customers/8"),
    resource: "customers/{id}")

// A2A: give the card's text as you got it. This one carries no credential.
let card = gate.checkAgentCard(#"{"name":"Billing agent"}"#)

// Hasura: call authenticate from your auth webhook with the request headers.
let hook = try HasuraWebhook(gate, resource: "https://db.example.com/v1/graphql")
let answer = hook.authenticate([])  // no credential: 401

// What to say after a no.
print(Vouch.help(forReason: GuardReason.alreadyUsed) ?? "")
```

### Job cards (new in 5.0.0)

A job card is one grant the owner signs for a whole job. It says what the agent, and every helper it makes, may do freely, may do only so many times, and must ask about first. The guard counts every call in one store, so the whole family shares one set of limits.

```swift
let owner = try AgentIdentity.create()
let agent = try AgentIdentity.create()
let store = try MemoryJobStore()

// The owner reads the card and says yes. Only true signs.
let card = try owner.jobCard(
    "Look up 20 customers", to: try agent.agentLine(), tools: #"[{"name":"crm_lookup","arguments":["customer_id"]}]"#,
    target: "acme-dev",
    options: JobCardOptions(store: store, approve: { screen, _ in print(screen); return true }))

// The guard trusts the owner and gets the same store.
let policy = try Rules(target: "acme-dev", trustedRoot: owner.did).allow("crm_lookup", resource: "**").policy()
let gate = try Guard(policy, jobStore: store)

// A call under the card signs the hash of its arguments.
let cardId = String((VouchCredentials.Credential(card).resource ?? "").dropFirst("job:".count))
let arguments = #"{"customer_id":"C1"}"#
let resource = try Job.callResource(cardId: cardId, arguments: arguments)
let credential = try agent.sign(
    action: "crm_lookup", target: "acme-dev", resource: resource,
    options: SignOptions(parentCredential: card))
let decision = gate.check(credential, Call("crm_lookup", resource, arguments: arguments))
```

The same in one line each: the agent makes a helper for some of the card's tools, the helper signs one call, and the tool's server checks it.

```swift
let helper = try agent.helper(["crm_lookup"], options: HelperOptions(parentCredential: card))
let request = try helper.signCall("crm_lookup", arguments: #"{"customer_id":"C1"}"#)
let decision = gate.checkCall(request)  // run the tool with exactly request's arguments
```

A helper's grant and its calls carry both signatures, Ed25519 and ML-DSA. A helper gets both keys when it is made, and its grant names them. The job card names the lead's keys when you make it for `agent.agentLine()`. So a guard has to know one thing: the owner's two keys, in `trust.keys`. A card for a DID alone, or a helper made with 5.0.0, names no second key: when the guard pins the owner with both keys, it checks that agent's Ed25519 signature, and the log names the agent. When the owner is not pinned this way, the guard refuses the call. To take one signature for every call, set `requirePostQuantum` to false in the policy's `credential`, make the card for the DID alone, and pass `postQuantum: false` in `HelperOptions` and `SignCallOptions`.

A helper remembers its chain, so its own `sign`, `signCall` and `helper` need no `parentCredential`. It may do only what its maker may, and only the tools named. Under `vouch job` (which sets `VOUCH_GRANT`) the agent finds its card by itself. A replica made with `issueReplica` is an `AgentIdentity` too, and remembers its grant the same way: under a job card it may make helpers, never another copy.

`MemoryJobStore` counts in this program. `FileJobStore` counts in a folder (`~/.vouch/jobs/<store>`, or under `VOUCH_DIR`), shared by every guard on the computer. Without a `store`, `jobCard` makes a new `FileJobStore` there. `Job.rule` runs any of the core's job rules on JSON, and `Job.callResource` gives the resource a call signs. A guard refuses every call under a card when it has no `jobStore` and the card's folder is not there. Sign your yes to a waiting call with `owner.signJobApproval(card:request:)` and keep it with `store.approve`. `owner.signJobStop(card:)` signs a stop of that card, for `store.stop`.

Guards on several servers count one card at the vitals service it names (`vouch vitals --counter`): `try Guard(policy, jobStore: try VitalsJobStore(url: "http://127.0.0.1:8088", vitals: vitalsDid, storeId: storeId, mldsaPublicKey: vitalsMldsaKey))`. The service's answers have two signatures (new in 5.1.0), and `vouch vitals` prints the second key when it starts. A guard whose policy pins that key in `trust.keys` needs none here. In that call, `storeId` is the card's `countedAt.store`, or the vitals DID when the card names `countedAt.vitals`. The guard sends each signed call to the vitals service, which checks it again, counts it and signs its answer. The guard believes only that service's answer to that very call, and asks once more, right before it allows the call, whether the job was stopped. Plain http goes only to this machine; use https for any other. When the counter cannot be reached, every call under the card is refused. A call can use a slot and still be refused, when its answer comes too late or the job was stopped in between, so a limit is never passed.

When the owner's key has an ML-DSA part, the card, the yes and the stop carry two signatures, Ed25519 and ML-DSA-44, and the guard checks both.

### A helper with wrapped tools (new in 5.1.0)

Wrap your own functions once with `VouchTools.signTools`, and give it the helper. Each call is signed under the card the helper holds, and says exactly which arguments it is for:

```swift
var options = SignToolsOptions()
options.guard = gate
let tools = VouchTools.signTools(
    helper, ["crm_lookup": { arguments, credential in try lookUp(arguments) }],  // your function
    options: options)
let customer = try tools["crm_lookup"]!(#"{"customer_id":"C1"}"#)
```

`helper.call(session, "crm_lookup", arguments: arguments)` does the same for a tool on a guarded MCP server.

A call the card does not allow, or outside the helper's own grant, is not signed and does not run. Each call carries both signatures, Ed25519 and ML-DSA. A helper's do too: its grant names its ML-DSA key. `postQuantum: false` signs with Ed25519 alone. A grant you pass in (`parentCredential`) is used first, then the one the helper holds, then the one `VOUCH_GRANT` names. With `guard`, the guard checks and counts each call before the function runs. Leave it out when the tool's server has a guard of its own, or the call is counted twice. A tool with a guard inside another one with a guard: the same guard checks and counts the call once, and two different guards both check it, so the tool runs only when both say yes. Guards that share a job store count the call once, and guards with a store each count it in each. This holds for a call made on the same thread. A tool that calls another one on a new thread makes a new call, which is counted again.

A card counted at a vitals service (`countedAt.vitals`) needs a live session. Start it at that service, and each MCP call under the card sends its job pass and session proof by itself, and so does a wrapped tool with a `guard`: `try helper.startHeartbeats(at: "http://127.0.0.1:8088")`. `jobPass` and `sessionProof` give the two for a call you send yourself. New in 5.1.0.

The tool runs with exactly the arguments that were signed. When a server lists what a tool takes, a call with an argument the tool does not take is refused. When the card's line goes by an argument, a tool that takes any argument gets only the ones it lists. One that lists none gets the ones that line names. A function you give a `guard` here is such a tool. A lead keeps the job card it made a helper under, and signs everything under it. A call outside the card does not run. To sign an ordinary call, load the lead again and use that one: it holds no card. A replica's tools sign under the replica's grant, and a call outside that grant does not run. Handing on a part of the card (`delegate`) gives back the whole chain, for the other agent to sign with. When a call the guard counted then fails, the error or the log says that it still counts.

### More checks on a guard (new in 5.0.0)

Each is a function of yours, or a store you fill. A function that throws
refuses the call.

```swift
let registry = RevocationRegistry()
try registry.revoke("did:web:rogue.example")

// Cancel every grant given before an authority's latest epoch.
let authority = "did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH"
// Its states carry two signatures: pass mldsaPublicKeys: [authority: its ML-DSA Multikey].
let epochs = try AuthorityEpochs(trusted: [authority])

// One span for each sign, verify and live pass check, such as for OpenTelemetry.
Telemetry.enable { span in print(span) }
Telemetry.disable()

let gate = try Guard(
    Rules(target: "crm", trustedRoot: authority).allow("read_customer", resource: "customers/**"),
    replayStore: MemoryReplayStore(capacity: 10_000),
    // Ask for a live session, and whether the authority still stands.
    authoritySource: { _, _ in #"{"status":"active"}"# },
    lastPulse: { _ in Date() },
    revocationRegistry: { did in try registry.isRevoked(did) },
    authorityEpochs: epochs,
    // The workload a credential is tied to.
    spiffe: SpiffeBindings(),
    // One span for each decision, to put on your tracer.
    onSpan: { span in print(span) })
```

### Sign an agent card

```swift
// The card exactly as you will serve it. Every address in it must be the agent's own.
let billing = try AgentIdentity.create(domain: "agents.example.com")
let signed = try billing.signAgentCard(#"{"name":"Billing agent","url":"https://agents.example.com/a2a"}"#)
print(signed)
```

### Sign the calls your agent makes (new in 5.0.0)

```swift
let agent = try AgentIdentity.create()

// Your own functions: each run is signed first.
let tools = VouchTools.signTools(
    agent,
    ["read_report": { arguments, _ in arguments }],
    options: SignToolsOptions(target: "reports-api"))
let report = try tools["read_report"]!(#"{"id":3}"#)

// A tool on a guarded MCP server. The two functions are your MCP client.
let session = McpSession(
    listTools: { _ in
        #"{"tools":[{"name":"read_customer","inputSchema":{"type":"object","properties":{"id":{"type":"string"}}},"_meta":{"com.vouch-protocol/intent":{"resource":"customers/{id}"}}}]}"#
    },
    callTool: { _ in #"{"content":[]}"# })
let result = try agent.call(session, "read_customer", arguments: #"{"id":"7"}"#, target: "crm")
```

### Fetch safely, and sign through the sidecar (new in 5.0.0)

`VouchNetwork.tls` takes your own TLS function for https, because this package
adds no TLS library.

```swift
// Only public addresses are fetched. This one is this machine, so it throws.
do {
    _ = try VouchFetch.safeFetchJson("https://127.0.0.1/status.json", network: VouchNetwork())
} catch {
    print(error)
}

// The sidecar signs, so the key stays out of your program. With none on this
// port, signing throws.
let sidecar = SidecarClient(url: "http://127.0.0.1:1", timeoutSeconds: 2)
do {
    _ = try sidecar.sign(#"{"action":"read","target":"crm","resource":"customers/7"}"#)
} catch {
    print(error)
}
```

### Cancelled credentials, narrowing and roots of trust (new in 5.0.0)

```swift
let issuer = try Vouch.generateEd25519()
let url = "https://issuer.example.com/status/1"
let now = ProtocolTime.formatProtocolTime(Date())

// Make a list, cancel entry 7, and sign it before you publish it.
let list = try StatusList(url)
try list.revoke(7)
let signedList = try Vouch.attachProof(
    buildStatusListCredential(issuerDid: issuer.didKey, statusList: list),
    seed: issuer.seed, verificationMethod: issuer.didKey + "#key-1", created: now)
let credential = #"{"issuer":""# + issuer.didKey + #"","credentialStatus":"#
    + (try buildStatusListEntry(statusListCredential: url, statusListIndex: 7)) + "}"
let status = try Vouch.checkCredentialStatus(
    credential, statusListsJson: "{\"\(url)\":\(signedList)}",
    issuerPublicKey: issuer.publicKey, now: ProtocolTime.formatProtocolTime(Date()))
print(status)  // reason: revoked

// Each link in a delegation chain must be no wider than the one before.
func link(_ from: String, _ to: String, _ resource: String) -> String {
    #"{"issuer":"\#(from)","subject":"\#(to)","intent":{"action":"read","target":"depot","resource":"\#(resource)"},"#
        + #""validFrom":"2026-07-01T09:00:00Z","validUntil":"2026-07-01T12:00:00Z"}"#
}
var at = Attenuation.Options()
at.nowIso = "2026-07-01T10:00:00Z"
let wider = Attenuation.validateChain(
    [link("did:web:a.example", "did:web:b.example", "https://depot/shelves"),
     link("did:web:b.example", "did:web:c.example", "https://depot")],
    options: at)  // not valid: the second link asks for more

// Follow an agent's identity back to the organization behind it.
let root = try RootOfTrust.generateDidKeyIdentity()
let bank = try RootOfTrust.generateDidKeyIdentity()
let agent = try RootOfTrust.generateDidKeyIdentity()
let recognized = try RootOfTrust.buildRecognizedIssuer(root, issuerDid: bank.did)
let identity = try RootOfTrust.buildAgentIdentityCredential(
    bank, subjectDid: agent.did, attributesJson: #"{"owner":"Acme"}"#)
// Each link carries two proofs: pin the ML-DSA keys of the root and the bank.
var pins = RootOfTrust.ChainOptions()
pins.mldsaKeys = [root.did: root.mldsaPublicKey!, bank.did: bank.mldsaPublicKey!]
let found = try RootOfTrust.verifyIdentityChain(
    identityCredential: identity, recognizedIssuerCredential: recognized, trustedRoot: root.did, options: pins)
print(found.ok, found.issuerDid ?? "")
```

### Fleets of devices (new in 5.0.0)

```swift
let fleet = try AgentIdentity.create()
let device = try AgentIdentity.create()
let grant = try fleet.delegate(to: device.did, action: "read", target: "depot", resource: "shelves")
let action = try device.sign(
    action: "read", target: "depot", resource: "shelves/3",
    options: SignOptions(parentCredential: grant))

// Enroll the device, and cancel it when it is lost.
let registry = VouchFleet.DeviceRegistry()
registry.enroll(device.did, grant: grant)

// Offline: the grant and the action, checked under the fleet's keys. Both carry
// two proofs, so the ML-DSA keys are pinned too.
let checked = VouchFleet.verifyDelegatedChain(
    [grant, action], trustedRoot: [fleet.did: fleet.publicKey],
    mldsaKeys: [fleet.did: fleet.mldsaPublicKey!, device.did: device.mldsaPublicKey!])
print(checked.ok, checked.reason ?? "")
registry.revoke(device.did)
```

### Keys, DIDs and times (new in 5.0.0)

```swift
let key = try Vouch.generateEd25519()

// A DID and its public key, both ways.
let did = try DidKey.didKeyFromEd25519Public(key.publicKey)
let raw = try DidKey.ed25519PublicFromDidKey(did)

// A public key as one short text, and back.
let text = try Multikey.encodeEd25519Public(key.publicKey)
let back = try Multikey.decode(text).publicKey

// A time, read the one way every language reads it.
let when = try ProtocolTime.parseProtocolTime("2026-07-01T00:00:00Z")

// The whole history of a did:webvh identity, from its did.jsonl file.
let log = try String(contentsOfFile: "../../test-vectors/did-webvh/example.jsonl", encoding: .utf8)
let request: [String: Any] = [
    "did": "did:webvh:QmcVV8gJhTXGJBjbTmpfeuUS1GrHyUr8ntX7u4kePMGiFy:example.com",
    "log": log, "now": "2026-07-01T00:00:00Z",
]
let resolved = try Vouch.verifyDidWebvhLog(
    String(decoding: JSONSerialization.data(withJSONObject: request), as: UTF8.self))
```

### Post-quantum, group signing and recovery

The group and recovery functions take and give JSON text.

```swift
let key = try Vouch.generateEd25519()

// An ML-DSA-44 signature next to the Ed25519 one.
let mldsa = try Vouch.generateMldsa()
let dual = try signDual(
    credentialJson: #"{"issuer":""# + key.didKey + #""}"#, ed25519Seed: key.seed,
    mldsaSecret: mldsa.secretKey, mldsaPublic: mldsa.publicKey,
    ed25519Vm: key.didKey + "#key-1", mldsaVm: key.didKey + "#key-2",
    created: "2026-07-01T00:00:00Z")

// SLH-DSA-SHA2-128s, a second kind of post-quantum signature.
let slh = try Vouch.generateSlhdsa128()
let signature = try Vouch.slhdsa128Sign(secretKey: slh.secretKey, message: Data("hello".utf8))

// Any 2 of 3 members make one normal Ed25519 signature.
func object(_ text: String) throws -> [String: Any] {
    try JSONSerialization.jsonObject(with: Data(text.utf8)) as! [String: Any]
}
func json(_ value: Any) throws -> String {
    String(decoding: try JSONSerialization.data(withJSONObject: value), as: UTF8.self)
}
let group = try object(Vouch.thresholdGenerateKey(minSigners: 2, maxSigners: 3))
let members = Array((group["shares"] as! [[String: Any]]).prefix(2))
let message = Data("pay 7".utf8)
var commitments: [String: Any] = [:]
var nonces: [String: String] = [:]
for share in members {
    let round = try object(Vouch.thresholdCommit(json(share)))
    let id = share["identifier"] as! String
    commitments[id] = round["commitments"]
    nonces[id] = (round["nonces"] as! String)
}
var shares: [String: Any] = [:]
for share in members {
    let id = share["identifier"] as! String
    shares[id] = try Vouch.thresholdSignShare(
        message: message, keyShareJson: json(share), noncesB64: nonces[id]!,
        commitmentsJson: json(commitments))
}
let together = try Vouch.thresholdAggregate(
    message: message, commitmentsJson: json(commitments), sharesJson: json(shares),
    groupPublicKeyJson: json(group["group_public_key"]!))

// Split an identity between 3 people. Any 2 bring it back.
let parts = try Vouch.recoverySplitIdentity(key.seed.base64EncodedString(), threshold: 2, shares: 3)
let restored = try Vouch.recoveryRecoverIdentity(parts, did: key.didKey)
```

### Records you can check later (new in 5.0.0)

These take and give JSON text. The signer holds both keys, so each record
carries two signatures.

```swift
let key = try Vouch.generateEd25519()
let pq = try Vouch.generateMldsa()  // the signer's ML-DSA key pair
let signer = #"{"did":"\#(key.didKey)","verificationMethod":"\#(key.didKey)#key-1","#
    + #""mldsaSecretKey":"\#(pq.secretKey.base64EncodedString())","#
    + #""mldsaPublicKey":"\#(pq.publicKey.base64EncodedString())","#
    + #""created":"2026-07-01T00:00:00Z","seed":"\#(key.seed.base64EncodedString())"}"#
let mldsa = try Multikey.encodeMldsaPublic(pq.publicKey)  // what a checker pins

// Say what you expect before an action.
let committed = try Accountability.commitOutcome(
    #"{"signer":"# + signer
        + #","claim":{"price":10},"settlement":{"method":"oracle","resolutionCriteria":"close"}}"#)

// A permission with limits, and a check against them.
let built = try Reasoning.buildCapability(
    #"{"signer":"# + signer
        + #","to":"did:web:helper.example","attenuation":"{\"action\":[\"pay\"]}","#
        + #""caveats":["{\"id\":\"c1\",\"type\":\"value_ceiling\",\"params\":{\"field\":\"amount\",\"max\":100}}"],"#
        + #""validFrom":"2026-07-01T00:00:00Z","now":"2026-07-01T00:00:00Z"}"#)
let answer = try JSONSerialization.jsonObject(with: Data(built.utf8)) as! [String: Any]
let link = answer["document"]!
let linkText = try link as? String
    ?? String(decoding: JSONSerialization.data(withJSONObject: link), as: UTF8.self)
let ask: [String: Any] = [
    "chain": [linkText], "context": #"{"action":"pay","amount":50}"#,
    "rootIssuer": key.didKey, "now": "2026-07-01T00:10:00Z",
]
let verdict = try Reasoning.verifyCapability(
    String(decoding: JSONSerialization.data(withJSONObject: ask), as: UTF8.self),
    // both of the issuer's keys; a did:key carries its Ed25519 key itself
    keyOf: { _ in #"{"ed25519":null,"mldsa":"\#(mldsa)"}"# })
print(verdict)

// Announce a big action and make it wait, so a person can stop it.
let waiting = try Reasoning.commitIntent(
    #"{"signer":"# + signer
        + #","intent":{"action":"wire","target":"bank","resource":"accounts/7"},"#
        + #""reversibilityClass":"irreversible-financial","minSeconds":3600,"opensAt":"2026-07-01T00:00:00Z"}"#)
```

### Reasons, sessions and authority (new in 5.0.0)

```swift
let key = try Vouch.generateEd25519()

// Seal the reason for an action when you sign it.
let intent = #"{"action":"pay","target":"bank","resource":"accounts/7"}"#
let pq = try Vouch.generateMldsa()  // the signer's ML-DSA key pair
let reasoned = try Reasoning.signReasonedAction(
    #"{"mldsaSecretKey":"\#(pq.secretKey.base64EncodedString())","#
        + #""mldsaPublicKey":"\#(pq.publicKey.base64EncodedString())","#
        + #""seed":"\#(key.seed.base64EncodedString())","issuerDid":"\#(key.didKey)","#
        + #""verificationMethod":"\#(key.didKey)#key-1","intent":"# + intent
        + #","justification":{"intent":"# + intent
        + #","evidenceAnchors":[{"type":"tool_result","claim":"invoice approved","ref":"urn:invoice:7","evidenceHash":"zQmExample"}]},"#
        + #""validFrom":"2026-07-01T00:00:00Z","credentialId":"urn:uuid:3"}"#)

// An authority says whether it still stands.
let state = try Vouch.signAuthorityState(
    #"{"issuerDid":"\#(key.didKey)","credentialId":"urn:uuid:4","authorityEpoch":1,"status":"active","#
        + #""validFrom":"2026-07-01T00:00:00Z","validUntil":"2026-07-02T00:00:00Z","#
        + #""mldsaSecretKey":"\#(pq.secretKey.base64EncodedString())","#
        + #""mldsaPublicKey":"\#(pq.publicKey.base64EncodedString())","#
        + #""seed":"\#(key.seed.base64EncodedString())","verificationMethod":"\#(key.didKey)#key-1","#
        + #""created":"2026-07-01T00:00:00Z"}"#)

// The next two read the shared test vectors in this repository.
func read(_ path: String) throws -> [String: Any] {
    try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: path))) as! [String: Any]
}
func json(_ value: Any) throws -> String {
    String(decoding: try JSONSerialization.data(withJSONObject: value), as: UTF8.self)
}

// A live pass: proof that a session was just checked.
let sessions = try read("../../test-vectors/trust-wrappers/vector.json")
let one = ((sessions["livePass"] as! [String: Any])["cases"] as! [[String: Any]])[0]
let live = try LivePass.verify(
    json(one["livePass"]!), vitalsKey: one["key"] as? String,
    at: ProtocolTime.parseProtocolTime(one["now"] as! String).date,
    requirePostQuantum: false)   // this shared pass has one signature
print(live.ok)

// Proof that one key signed two different versions of a session.
let twice = try read("../../test-vectors/heartbeat-equivocation/vector.json")
let proof = (twice["cases"] as! [[String: Any]])[0]["proof"]!
let publicKey = (twice["ed25519"] as! [String: Any])["public_key_b64"] as! String
// These shared heartbeats have one signature.
print(try Vouch.verifyEquivocationProof(json(proof), publicKey: publicKey, requirePostQuantum: false))
```

`Vouch.authorityStateRules(_:)` checks a signed authority state against the
authorities you trust.

### Robots, media and messages (new in 5.0.0)

```swift
let key = try Vouch.generateEd25519()
let chip = try Vouch.generateEd25519()

// A robot's identity, tied to its hardware. attestation is your hardware
// root's statement, as multibase. It carries two proofs: the Ed25519 proof
// and an ML-DSA-44 proof made with the robot's ML-DSA key pair.
let mldsa = try Vouch.generateMldsa()
let robot = try VouchRobotics.mintRobotIdentity(
    robotSeed: key.seed,
    paramsJson: #"{"robotDid":"did:web:arm-7.example.com","make":"Acme","model":"Arm","serial":"7","#
        + #""rootKind":"TPM","rootPublicMultibase":"\#(chip.didKey.dropFirst(8))","#
        + #""attestation":"uAQID","validFrom":"2026-07-01T00:00:00Z","#
        + #""mldsaSecretKey":"\#(mldsa.secretKey.base64EncodedString())","#
        + #""mldsaPublicKey":"\#(mldsa.publicKey.base64EncodedString())"}"#)
// A check pins that key: postQuantumJson {"mldsaKeys": {DID: Multikey}}, with
// the Multikey from Multikey.encodeMldsaPublic(mldsa.publicKey).

// Sign a picture, and check who made it.
let picture = Data("picture bytes".utf8)
// The record carries two signatures, so give both keys to sign and to check.
let signed = try VouchMedia.signImageNative(
    picture, seed: key.seed,
    members: [
        "did": key.didKey, "displayName": "Ana",
        "mldsaSecretKey": mldsa.secretKey.base64EncodedString(),
        "mldsaPublicKey": mldsa.publicKey.base64EncodedString(),
    ])
let checked = try VouchMedia.verifyImageNative(
    picture, record: signed["record"] as! String,
    members: ["mldsaPublicKey": try Multikey.encodeMldsaPublic(mldsa.publicKey)])
print(checked["valid"] as! Bool)

// Send a message to an agent by its DID, whatever the route.
struct Http: Transport {
    var name: String { "http" }
    func canRoute(_ did: String) -> Bool { true }
    func resolve(_ did: String) throws -> String? { "https://b.example/inbox" }
    func send(_ wire: String, to: String) throws -> String {
        "delivered"  // send the wire text with your own client
    }
}
let envelope = try VouchTransport.buildEnvelope([
    "from": "did:web:a.example", "to": "did:web:b.example",
    "payload": #"{"issuer":"did:web:a.example"}"#,
])
let manager = try TransportManager([Http()])
let delivered = try manager.dispatch(envelope["wire"] as! String)
print(delivered.transport)
```

### Why a check failed (new in 5.0.0)

`Vouch.verifyDecision` takes one JSON request and answers in JSON. When the
credential is refused for its dates, `cause` says if the signature holds, and
`windowTime` is the signed time it ended or starts. When your revoked list
refuses it, `revokedEntry` names what is on the list.

```swift
let agent = try AgentIdentity.create()
let credential = try agent.sign(action: "read", target: "crm", resource: "customers/7")

func decide(_ request: [String: Any]) throws -> [String: Any] {
    let text = String(decoding: try JSONSerialization.data(withJSONObject: request), as: UTF8.self)
    let answer = try Vouch.verifyDecision(text)
    return try JSONSerialization.jsonObject(with: Data(answer.utf8)) as! [String: Any]
}

// Check it as if it were years later, so it has ended.
var request: [String: Any] = [
    "credential": credential, "now": "2036-01-01T00:00:00Z",
]
let late = try decide(request)
print(late["reason"]!, late["cause"]!, late["windowTime"]!)

// The same credential, today, with its agent on your revoked list.
request["now"] = ProtocolTime.formatProtocolTime(Date())
request["revokedList"] =
    #"{"version":1,"revoked":[{"did":"\#(agent.did)","at":"2026-07-01T00:00:00Z"}]}"#
let stopped = try decide(request)
print(stopped["reason"]!, stopped["revokedEntry"]!)
```

### Limit how long a grant lasts, and leave things out of a rule (new in 5.0.0)

`credential.maxGrantLifetime` in the policy sets the longest a grant may last.
A rule's `except` list names what the rule does not cover. A policy file or
`Policy.parse` takes both, and `Rules` takes `except:` too.

```swift
let boss = try AgentIdentity.create()
let helper = try AgentIdentity.create()

let policy = try Policy.parse(
    #"{"version":1,"target":"crm","trust":{"roots":["\#(boss.did)"]},"#
        + #""credential":{"maxGrantLifetime":"30d"},"rules":[{"did":"*","allow":["#
        + #"{"action":"read","resource":"reports/**","except":["reports/pay/**"]}]}]}"#)

// The "except" list, asked of the rules alone.
print(policy.checkRules(did: boss.did, action: "read", target: "crm", resource: "reports/q1").allow)  // true
print(policy.checkRules(did: boss.did, action: "read", target: "crm", resource: "reports/pay/7").allow)  // false

// The same list on rules written in code.
_ = try Rules(target: "crm", trustedRoot: boss.did)
    .allow("read", resource: "reports/**", except: ["reports/pay/**"])

// A grant for 90 days is longer than the limit, so the call is refused.
let grant = try boss.delegate(
    to: helper.agentLine(), action: "read", target: "crm", resource: "reports",
    options: DelegateOptions(validSeconds: 90 * 86400))
let asked = try helper.sign(
    action: "read", target: "crm", resource: "reports/q1",
    options: SignOptions(parentCredential: grant))

// The guard needs both public keys of the boss. The grant names the helper's.
let pinned = try Rules(
    target: "crm", trustedRoot: boss.did,
    sections: #"{"credential":{"maxGrantLifetime":"30d"}}"#)
    .trustKey(boss)
    .allow("read", resource: "reports/**", except: ["reports/pay/**"])

let decision = try Guard(pinned).check(asked, Call("read", "reports/q1"))
print(decision.allowed, decision.detail ?? "")
```

### Gemini Robotics tool calls (new in 5.0.0)

A guard checks each robot tool call that Gemini Robotics-ER 2 asks for before the tool runs: it must fit the robot's signed grant, work area and limits. A refused call never reaches the hardware, and the model gets the reason in plain words.

Grants, the robot's calls, approvals and hand-overs carry two proofs, Ed25519 and ML-DSA-44, and both must hold.

```swift
import Foundation
import VouchCore

// Fresh keys, for trying it out.
let operatorKeys = try Vouch.generateEd25519()
let robotKeys = try Vouch.generateEd25519()
let operatorMldsa = try Vouch.generateMldsa()
let robotMldsa = try Vouch.generateMldsa()
let operatorDid = "did:web:operator.example"
let robotDid = "did:web:robot.example"

// The operator signs what this robot may do, once.
var grantOptions = RobotGrantOptions(
    robot: robotDid, tools: ["move_arm"],
    area: #"{"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}"#, valid: 3600)
grantOptions.limits = #"{"maxForceN": 20, "maxSpeedMps": 0.5}"#
grantOptions.mldsaKeys = operatorMldsa
let grant = try VouchRobotics.issueRobotGrant(
    operatorDid: operatorDid, operatorSeed: operatorKeys.seed, options: grantOptions)

let spec = #"{"name": "move_arm", "parameters": {"x": "number", "y": "number", "z": "number", "#
    + #""speed_mps": "number"}, "robotTool": {"force": 0}}"#
let moveArm = RobotTool(spec: spec) { _ in "moved" }

// What the robot trusts for the operator: both of its public keys.
let operatorPin = KeyPin(
    ed25519: operatorKeys.publicKey.base64EncodedString(),
    mldsa: try Multikey.encodeMldsaPublic(operatorMldsa.publicKey))

var options = RobotToolsOptions()
options.mldsaKeys = robotMldsa
options.nearHumans = { false }
options.onRecord = { line in print(line) }   // the record sink

let tools = try RobotTools(
    tools: [moveArm], robotDid: robotDid, robotSeed: robotKeys.seed, grant: grant,
    trust: [operatorDid: operatorPin], options: options)

print(tools.call("move_arm", arguments: #"{"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}"#))
// {"output":"moved"}
```

- The record sink is `onRecord`. It gets each decision line before the tool runs. If it throws, the call is refused.
- `declarations()` gives the Gemini function declarations, as JSON, to hand to the model.
- `trust`, `approvers`, `stopAuthorities` and `peers` map each DID to a `KeyPin` with both public keys.
- `postQuantum = false` in `RobotToolsOptions`, `RobotGrantOptions` or `MotorCommand` is the opt-out: Ed25519 alone. The guard and the motor check log it. A pinned ML-DSA key still needs its proof.
- An emergency stop counts with its Ed25519 proof alone.
- `robotPeerMessage` takes the sender's ML-DSA key pair in `senderMldsaKeys`.
- The guard's copy of the robot's seed and ML-DSA secret key is cleared when the guard is released.
- Give `checkMotorCommand` the robot's pin in `MotorCommand.robotKey`. A did:key robot needs it too, because its ML-DSA key is not in its DID.

The full guide, with approvals, stops, image points and hand-off tools, is [Gemini Robotics-ER 2 with Vouch Protocol](https://github.com/vouch-protocol/vouch/blob/main/docs/integrations/gemini-robotics.md).

## Interop

Output is verified byte-for-byte against the shared cross-language vectors in
`test-vectors/`. A proof built here verifies in every other Vouch SDK.

## Budgets, pacing, reputation and task limits

New in 5.0.0. Give an agent a spending budget, keep its total across a restart, hold a training run to an agreed pace, score an agent from signed receipts, and limit each tool call of a task. The names match Python's, and so do the refusal words.

Start with `BudgetVerifier`, `FileLimitStore`, `PaceKeeper`, `ReputationEngine`, `compileTask`, `TaskGrantGuard`, `IssuingEpochs`. The guide is at https://vouch-protocol.org/help/#limits-every-language

`FileLimitStore` keeps totals over a restart on macOS and Linux, in the one file every Vouch Protocol SDK shares (new in 5.1.0).

Also new in 5.0.0: a signed list of an operator's devices. Start with `Pacing.enrollCensusDevice` and `Pacing.buildCensus`.

Also new in 5.0.0: the other pacing rules, one type for each part, such as `PacingOrdering.provePosition`, `PacingPrereg.decideStepAdmission`, `PacingCustody.admitWorkload` and `PacingRestraint.attestRestraint`. Records go in and come out as JSON text.
