# VouchProtocol.Core (.NET SDK)

The .NET SDK for the Vouch Protocol (#34). It P/Invokes the canonical Rust core
(`vouch-core`) through its cbindgen C ABI, so .NET apps verify credentials with
the exact same bytes as every other Vouch SDK. Apache-2.0.

**Reference:** the public classes and methods of this package, with their doc comments, are in the [.NET, JVM and Swift reference](https://vouch-protocol.org/reference/sdks/). The policy file, refusal reasons and the other languages are in the [developer reference](https://vouch-protocol.org/reference/).

## What you get

- JCS canonicalization, Ed25519, did:key/multikey
- Data Integrity proofs (`eddsa-jcs-2022`): sign + verify, with validity-window checks
- Post-quantum proof set verification (Ed25519 with ML-DSA-44, SLH-DSA-SHA2-128s, or both), and SLH-DSA keygen, sign and verify (the earlier composite proof is refused)
- BitstringStatusList revocation checks
- `VouchAgent.Verify` decides on the Rust core. It accepts the agent's own credentials and those of issuers named with `agent.Trust(did, publicKeyB64)`; a did:key is accepted only once named, and a short-lived credential is accepted once
- `AgentIdentity` holds an identity and signs with it. It is a `VouchAgent` with a clearer name, so it works everywhere a `VouchAgent` is taken, such as `VouchFleet`. Code that uses `VouchAgent` keeps working. Python, TypeScript, C++, Swift, .NET and Java all use the name `AgentIdentity`.
- The core's JSON entry points: the verifier's decision, issuance, replay identity, authority state, reasoned actions, and the robotics entry point (`Call` / `CallLimited`), whose log and history checks take the host's limits (64 MiB and 1,000,000 items by default, up to 1 GiB and 50,000,000)
- Robotics (`VouchRobotics`): verify a robot credential (classical or post-quantum, auto-detected), mint and verify identity, regulatory conformance, passport, and physical action checks
  The black-box head, perception segment and robot credential checks take the moment to check at (`nowIso`; leave it out for the host clock), and a robot credential from a did:key issuer needs a key or a trusted set to verify.

## Build

```
./build-native.sh     # builds the host native lib into runtimes/<rid>/native
dotnet test           # builds the library and runs the xUnit suite
```

Run `build-native.sh` on each platform you target (Linux, macOS, Windows) so all
runtime identifiers are populated. The native library is bundled in the NuGet
package under `runtimes/<rid>/native`, so consumers need no extra setup.

## Use

```csharp
using VouchProtocol.Core;
using System.Text.Json;

using var kp = JsonDocument.Parse(Vouch.GenerateEd25519());
var seed = kp.RootElement.GetProperty("seed_b64").GetString()!;
var pub  = kp.RootElement.GetProperty("public_b64").GetString()!;
var did  = kp.RootElement.GetProperty("did_key").GetString()!;

var signed = Vouch.AttachProof(credentialJson, seed, did + "#key-1", "2026-04-26T10:00:00Z");
bool ok = Vouch.VerifyProof(signed, pub);
var result = Vouch.Verify(signed, pub, nowIso);  // JSON {proofValid, timeValid, valid}
```

Binary values are base64 strings; credentials and proofs are JSON strings.
Methods throw `VouchException` on error.

## Names shared with the other SDKs

The same thing has the same name in every Vouch Protocol SDK. The earlier names keep working and give the same answer.

- `Vouch.VerifyWithKeys(credentialJson, options)` verifies a credential with the keys you hold. The options are `PublicKeyB64` (required), `Mldsa44PublicKeyB64`, `Slhdsa128PublicKeyB64`, `Now`, `ClockSkewSeconds`, `TrustedRoot` and `RequirePostQuantum`. C++, Java and Swift use the same option names. The positional `VerifyWithKeys`, `VerifyWithRoots` and `VerifyWithRootKeys` are the earlier forms.
- `TrustedRoot` says who may start a chain of grants: one DID, a list of DIDs, or a map from DID to key. With none, or with an empty list, nobody is trusted.
- `VouchFleet.VerifyDelegatedChain(credentials, options)` takes `TrustedRoot` too: a map from DID to key, or did:key DIDs, which carry their own key.
- `Vouch.AttachProof` adds one signature (Ed25519) to a finished credential. `Vouch.Sign` is its earlier name.
- `Vouch.GenerateSlhdsa128` makes an SLH-DSA key pair. `Vouch.Slhdsa128Generate` is its earlier name.

```csharp
string answer = Vouch.VerifyWithKeys(credentialJson, new VerifyOptions
{
    PublicKeyB64 = pub,
    TrustedRoot = "did:web:yourcompany.com",
});
```

There are three signatures: Ed25519, ML-DSA-44 and SLH-DSA. `VerifyWithKeys` always needs the Ed25519 signature. Giving the ML-DSA-44 key or the SLH-DSA key makes that signature required too.

## Help for errors

A `VouchException` has a `Help` property that says what to do next, in one or two plain sentences, or `null` when there is none. The error message is the same as before. `Vouch.HelpFor(reason)` looks up the help for a reason you already have.

When a chain of grants is refused, or a credential was already used, there is also a `Code`: one fixed word, such as `scope_exceeds_parent`, spelled the same in every language, so your program can match on it. You find it on `VouchException` and on the result of `VouchFleet.VerifyDelegatedChain`, and `Vouch.CodeFor(reason)` looks it up. It is `null` when there is none.

## Interop

The xUnit suite includes a cross-implementation test: .NET verifies the shared
`eddsa-jcs-2022` vector and reproduces its exact `proofValue` through the native
core. A proof built here verifies in every other Vouch SDK.
