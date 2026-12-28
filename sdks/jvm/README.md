# Vouch Protocol JVM SDK (Kotlin + Java)

The JVM SDK for the Vouch Protocol (#33). It calls the canonical Rust core
(`vouch-core`) through JNA, so Android, Kotlin, and Java apps verify credentials
with the exact same bytes as every other Vouch SDK. Apache-2.0.

**Reference:** the public classes and methods of this package, with their doc comments, are in the [.NET, JVM and Swift reference](https://vouch-protocol.org/reference/sdks/). The policy file, refusal reasons and the other languages are in the [developer reference](https://vouch-protocol.org/reference/).

Two entry points over the same native core:

- **Java**: `com.vouchprotocol.core.Vouch` (a thin JNA wrapper over the cbindgen
  C ABI, no Kotlin runtime required).
- **Kotlin**: the generated UniFFI binding `vouch_core.kt` (bundled), for Kotlin
  callers who want native types.

### Where revocations are kept, and trace spans

`RevocationRegistry` keeps the DIDs you revoke in memory, so they are gone after a restart. There is no Redis store built in. To keep them in Redis or a database, or to share them between servers, write your own `RevocationStore` (three methods: ask, revoke, reinstate) and give it to the registry.

`Telemetry.enable(hook)` gives your tracer one span for each `VouchAgent` sign and verify, with the same names and fields as the Python SDK. A guard gives its own spans to its span option. Heartbeat checks give no span.

## What you get

- JCS canonicalization, Ed25519, did:key/multikey
- Data Integrity proofs (`eddsa-jcs-2022`): sign + verify, with validity-window checks
- Post-quantum proof set verification (Ed25519 with ML-DSA-44, SLH-DSA-SHA2-128s, or both), and SLH-DSA keygen, sign and verify (the earlier composite proof is refused)
- BitstringStatusList revocation checks
- `VouchAgent.verify` decides on the Rust core. It accepts the agent's own credentials and those of issuers named with `agent.trust(did, publicKeyB64)`; a did:key is accepted only once named, and a short-lived credential is accepted once
- `AgentIdentity` holds an identity and signs with it. It is a `VouchAgent` with a clearer name, so it works everywhere a `VouchAgent` is taken, such as `VouchFleet`. Code that uses `VouchAgent` keeps working. Python, TypeScript, C++, Swift, .NET and Java all use the name `AgentIdentity`. (`AgentIdentity` is new in 4.5.0; on 4.4.1 use `VouchAgent`)
- `AgentIdentity.load()` opens the identity `vouch init` saved. `AgentIdentity.fromBackend` signs with a key held in a key service.
- `Guard` decides whether a call may run, from the same `vouch-policy.json` that every other SDK reads, or from `Rules` written in Java
- The core's JSON entry points: the verifier's decision, issuance, replay identity, authority state, reasoned actions, and the robotics entry point (`call` / `callLimited`), whose log and history checks take the host's limits (64 MiB and 1,000,000 items by default, up to 1 GiB and 50,000,000)
- Robotics (`VouchRobotics`): verify a robot credential (classical or post-quantum, auto-detected), mint and verify identity, regulatory conformance, passport, and physical action checks
  The black-box head, perception segment and robot credential checks take the moment to check at (`nowIso`; leave it out for the host clock), and a robot credential from a did:key issuer needs a key or a trusted set to verify.

## Build

```
./build-native.sh     # builds the host native lib + refreshes the Kotlin binding
gradle test           # runs the JUnit suite against the native core
```

`build-native.sh` also prints the cargo-ndk commands to cross-compile the
per-ABI Android `.so` files into `src/main/jniLibs/`.

The host native library is bundled under `src/main/resources/<jna-platform>/`
(e.g. `linux-x86-64/`), so JNA loads it from the jar with no extra setup.

## Use (Java)

```java
import com.vouchprotocol.core.Vouch;

String kp = Vouch.generateEd25519();           // JSON {seed_b64, public_b64, multikey, did_key}
String signed = Vouch.attachProof(credentialJson, seedB64, didKey + "#key-1", "2026-04-26T10:00:00Z");
boolean ok = Vouch.verifyProof(signed, publicB64);
String result = Vouch.verify(signed, publicB64, nowIso, 30);  // JSON {proofValid, timeValid, valid}
```

Binary values are base64 strings; credentials and proofs are JSON strings.

## Guard a call (Java)

Your server hands the guard the credential that came with a call. The guard checks who signed it, that it is for exactly this call, that the rules allow it, and that it was not used before.

```java
Guard gate = new Guard(Policy.load());    // reads vouch-policy.json
// or, with the rules in code:
// Guard gate = new Guard(new Rules().target("crm").trustedRoot(boss.did()).allow("read_customer", "customers/**"));

String row = gate.run(credential, new Call("read_customer", "customers/7"), () -> readCustomer(7));
```

`run` calls your function only when the guard says yes. Otherwise it throws `RefusedException`, and its `help()` says what the caller can do next. Use `check` to get the `Decision` itself. For an MCP server, `checkToolCall(paramsJson, "customers/{id}")` takes the `params` of a `tools/call`, and the tool should run with the `arguments()` of its decision.

A guard remembers used credentials in memory. If you run several servers, give them one store that they share: `new Guard(policy, new Guard.Options().replayStore(...))`. Anything that goes wrong is a no.

The guard also takes a revocation registry, authority epochs, SPIFFE bindings and a span hook, and checks agent cards (`checkAgentCard`), OpenAI tool calls (`checkOpenAIToolCall`) and Hasura requests (`HasuraWebhook`).

## Stop an agent from code (new in 4.5.0)

Something went wrong with an agent, and you want it out now. A guard can stop it for you, and let it in again later.

```java
Guard gate = new Guard(Policy.load());
RevokeResult done = gate.revoke("did:key:z6Mk...");   // refused from its next call on
System.out.println(done.message());
gate.unrevoke("did:key:z6Mk...");                     // let it in again
```

- `revoke` takes an agent's DID or a grant's JSON text. Text is always read that way, never as a file's name. Give a grant's file as a `Path`: `gate.revoke(Path.of("grant.json"))`. Stopping an agent also stops every grant under it.
- The change goes to your server's revoked list, the same file the terminal command `vouch revoke` changes. Every guard reads it again for each call, so the change counts at once, in every process.
- `gate.revoked()` lists who is stopped. A script with no guard calls `Revoking.revoke(what, "vouch-policy.json")`, `Revoking.unrevoke` and `Revoking.revoked`.
- The guard needs its policy in a file, or a list named in `checks.revokedList`. A policy written only in code has no list, so it throws `PolicyException`.
- Status-list slots, on the computer that gave a grant, stay with the terminal command `vouch revoke` there.

## Every decision is recorded (new in 4.5.0)

A guard writes one line for each decision, allowed or refused, before its answer goes back. The file is `vouch-audit.jsonl` next to your policy file, or in the working directory when the rules are written in code. Each line holds the time, the agent's DID, the tool or action, what it acts on, the decision, the reason for a refusal, the credential's id and the policy's id. It never holds the call's arguments or the credential. Read it with `vouch history <DID>`.

```java
Guard gate = new Guard(Policy.load());
System.out.println(gate.auditPath());   // where it records, or null when it is off

new Guard(policy, new Guard.Options().audit(Audit.off()));                                // record nothing
new Guard(policy, new Guard.Options().audit(Audit.file("logs/audit.jsonl")));             // this file
new Guard(policy, new Guard.Options().audit(Audit.file("logs/audit.jsonl").required()));  // refuse a call that is not recorded
new Guard(policy, new Guard.Options().audit(Audit.defaultPlace().required()));            // the usual file, and refuse a call that is not recorded
```

- The same can go in the policy file: `"audit": false`, `"audit": {"file": "logs/audit.jsonl"}` or `"audit": {"required": true}`. The setting in code wins.
- At start the guard says once where it records, on the `java.util.logging` logger named `vouch.audit`.
- When the usual place cannot be written, such as in a read-only container, the guard keeps serving and logs one warning with the fix. A file you named that cannot be written stops the guard from starting, with a `PolicyException`.
- With `required()`, a call whose line could not be written is refused with the reason `audit not written`.
- Several guards and processes, in any language, can share one file safely.

## Check a credential with your agent

```java
VouchAgent agent = VouchAgent.create("agent.example");
agent.trust("did:web:partner.example", partnerPublicKeyB64);   // an issuer you accept

if (agent.verify(credentialJson)) {
    VouchCredentials.Credential asked = new VouchCredentials.Credential(credentialJson);
    // Now check asked.action(), asked.target() and asked.resource() against the call.
}
```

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

`VouchAgent.verifyWith(credentialJson, publicKeyB64)` is a smaller check. It checks the signature and the dates under the key you give. It does not look at the issuer, at used credentials or at status lists.

### Cancelled credentials

An issuer can cancel a credential before it ends. It writes that in a status list, a signed file on its website, and the credential names the file. `verify` does not fetch the file. So it refuses such a credential, with the reason `status_unavailable`, unless you say one of these:

```java
// You fetched the list. The URL is in credentialStatus.statusListCredential.
VerifyOutcome outcome = agent.verify(credentialJson, StatusCheck.lists(Map.of(url, listText)));

// Or your own code checks the status.
VerifyOutcome outcome = agent.verify(credentialJson, StatusCheck.byCaller());

if (!outcome.valid()) System.out.println(outcome.reason());
```

Fetch a list over https, and only from the website of an issuer you trust. `verify` then checks that the issuer signed the list and that it has not ended. A cancelled credential is refused with `revoked` or `suspended`. When a grant is the one that was cancelled, the reason starts with `delegation_`. A grant can name its own status list. Hand that one over too: its URL is in the grant's `credentialStatus.statusListCredential`.

`VouchAgent.load(did, seedB64, publicKeyB64)` brings back a saved identity. The public key must be the seed's, and a did:key must be that key's own. If they are not, it throws a `VouchAgentException`. Only a did:key is compared with the key. For any other DID, such as a did:web, it checks only that the public key is the seed's. The public key is the text the seed's key gives in base64 or base64url, with or without the "=" at the end.

## Audit trail, history and actions that wait

Keep a log where a changed or missing line shows, look back at what an agent
did, pass on a permission with limits, and make a big action wait so a person
can stop it. The answers are the same as in Python.

```java
AuditTrail trail = new AuditTrail("audit.jsonl");
trail.append("pay", "did:web:agent.example", "invoice-7", null, null, null);
System.out.println(trail.verify()); // {"ok":true, ...}
```

## Use (Kotlin / UniFFI)

```kotlin
import uniffi.vouch_core.*

val kp = generateEd25519()
val signed = sign(credentialJson, kp.seed, "${kp.didKey}#key-1", "2026-04-26T10:00:00Z")
val ok = verifyProof(signed, kp.publicKey)     // ByteArray keys, native types
```

## Trust data

`StatusList`, `Attenuation`, `LivePass`, `RootOfTrust`, `DidKey`, `Multikey` and `ProtocolTime` cover cancelled credential lists, the narrowing check, live passes, following an agent back to its organization, and keys and times. Each one gives the same answers as the Python SDK. Sign a status list before you publish it.

## Names shared with the other SDKs

The same thing has the same name in every Vouch Protocol SDK. The earlier names keep working and give the same answer.

(The options form, with `VerifyOptions` and `trustedRoot`, is new in 4.5.0; on 4.4.1 pass the values by position, with `verifyWithRoots` for trusted roots.)

- `Vouch.verifyWithKeys(credentialJson, options)` verifies a credential with the keys you hold. The options are `publicKeyB64` (required), `mldsa44PublicKeyB64`, `slhdsa128PublicKeyB64`, `now`, `clockSkewSeconds`, `trustedRoot` and `requirePostQuantum`. C++, .NET and Swift use the same option names. The positional `verifyWithKeys`, `verifyWithRoots` and `verifyWithRootKeys` are the earlier forms.
- `trustedRoot` says who may start a chain of grants: one DID, a list of DIDs, or a map from DID to key. With none, or with an empty list, nobody is trusted.
- `VouchFleet.verifyDelegatedChain(credentials, trustedRoot)` takes its trusted root by position, as a map from DID to key.
- `Vouch.attachProof` adds one signature (Ed25519) to a finished credential. `Vouch.sign` is its earlier name.
- `Vouch.generateSlhdsa128` makes an SLH-DSA key pair. `Vouch.slhdsa128Generate` is its earlier name.

```java
String answer = Vouch.verifyWithKeys(credentialJson,
    new VerifyOptions().publicKeyB64(publicB64).trustedRoot("did:web:yourcompany.com"));
```

There are three signatures: Ed25519, ML-DSA-44 and SLH-DSA. `verifyWithKeys` always needs the Ed25519 signature. Giving the ML-DSA-44 key or the SLH-DSA key makes that signature required too.

## Text rules

A call that sends text holding a zero character, or half of a character pair, stops with a clear error. Text goes to the core as UTF-8 on every computer. A credential or answer is read as JSON only: a key named twice in one object is refused.

## Help for errors

A `Vouch.VouchException` has a `help()` method that says what to do next, in one or two plain sentences, or `null` when there is none. The error message is the same as before. `Vouch.helpFor(reason, detail)` looks up the help for a reason you already have.

When a chain of grants is refused, or a credential was already used, there is also a code: one fixed word, such as `scope_exceeds_parent`, spelled the same in every language, so your program can match on it. You find it in `code()` on `Vouch.VouchException` and in `code` on the result of `VouchFleet.verifyDelegatedChain`, and `Vouch.codeFor(reason, detail)` looks it up. It is `null` when there is none.

## Verified

A standalone smoke test (`VouchSmoke`) and the JUnit suite confirm cross-impl
interop: the JVM verifies the shared `eddsa-jcs-2022` vector and reproduces its
exact `proofValue` through the native core. To run the smoke directly:

```
javac -cp lib/jna-5.14.0.jar -d build/classes src/main/java/com/vouchprotocol/core/Vouch.java src/test/java/com/vouchprotocol/core/VouchSmoke.java
java -cp build/classes:lib/jna-5.14.0.jar -Djna.library.path=$(pwd)/lib com.vouchprotocol.core.VouchSmoke
```

## Budgets, pacing, reputation and task limits

New in the next release. Give an agent a spending budget, keep its total across a restart, hold a training run to an agreed pace, score an agent from signed receipts, and limit each tool call of a task. The names match Python's, and so do the refusal words.

Start with `BudgetVerifier`, `FileLimitStore`, `PaceKeeper`, `ReputationEngine`, `Governor.compileTask`, `TaskGrantGuard`, `IssuingEpochs`. The guide is at https://vouch-protocol.org/help/#limits-every-language

`FileLimitStore` keeps totals over a restart on Linux and macOS. It does not open on Windows, because there it cannot check who else may change the file. Use `MemoryLimitStore` there, or keep the file on Linux or macOS.

Also new in the next release: a signed list of an operator's devices. Start with `Pacing.enrollCensusDevice` and `Pacing.buildCensus`.

Also new in the next release: the other pacing rules, one class for each part, such as `PacingOrdering.provePosition`, `PacingPrereg.decideStepAdmission`, `PacingCustody.admitWorkload` and `PacingRestraint.attestRestraint`. Records go in and come out as JSON text.
