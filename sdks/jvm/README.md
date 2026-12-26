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

## What you get

- JCS canonicalization, Ed25519, did:key/multikey
- Data Integrity proofs (`eddsa-jcs-2022`): sign + verify, with validity-window checks
- Post-quantum proof set verification (Ed25519 with ML-DSA-44, SLH-DSA-SHA2-128s, or both), and SLH-DSA keygen, sign and verify (the earlier composite proof is refused)
- BitstringStatusList revocation checks
- `VouchAgent.verify` decides on the Rust core. It accepts the agent's own credentials and those of issuers named with `agent.trust(did, publicKeyB64)`; a did:key is accepted only once named, and a short-lived credential is accepted once
- `AgentIdentity` holds an identity and signs with it. It is a `VouchAgent` with a clearer name, so it works everywhere a `VouchAgent` is taken, such as `VouchFleet`. Code that uses `VouchAgent` keeps working. Python, TypeScript, C++, Swift, .NET and Java all use the name `AgentIdentity`.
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

## Use (Kotlin / UniFFI)

```kotlin
import uniffi.vouch_core.*

val kp = generateEd25519()
val signed = sign(credentialJson, kp.seed, "${kp.didKey}#key-1", "2026-04-26T10:00:00Z")
val ok = verifyProof(signed, kp.publicKey)     // ByteArray keys, native types
```

## Names shared with the other SDKs

The same thing has the same name in every Vouch Protocol SDK. The earlier names keep working and give the same answer.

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
