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

var signed = Vouch.Sign(credentialJson, seed, did + "#key-1", "2026-04-26T10:00:00Z");
bool ok = Vouch.VerifyProof(signed, pub);
var result = Vouch.Verify(signed, pub, nowIso);  // JSON {proofValid, timeValid, valid}
```

Binary values are base64 strings; credentials and proofs are JSON strings.
Methods throw `VouchException` on error.

## Guard a call

A `Guard` decides whether a call may run. The credential must verify, come from someone your policy trusts, name exactly this call, be allowed by a rule, and not have been used before. Anything that goes wrong is a no.

```csharp
var agent = AgentIdentity.Create();   // the caller
var gate = new Guard(new Rules(target: "crm", issuers: agent.Did)
    .Allow("read_customer", resource: "customers/**"));

string credential = agent.Sign("read_customer", "crm", "customers/7");   // the caller signs this one call
Decision d = gate.Check(credential, new Call("read_customer", "customers/7"));
Console.WriteLine(d.Allowed ? "go ahead" : d.Help);   // Help says what to do next
```

- To keep the rules in a file, use `new Guard(Policy.Load())`. It reads `vouch-policy.json`.
- `gate.Run(credential, call, () => ReadCustomer(7))` runs your function only on a yes, and throws `RefusedException` otherwise. `RunAsync` does the same for an async function.
- `gate.CheckToolCall(paramsJson, resource: "customers/{id}")` checks an MCP `tools/call`. Run the tool with the `Arguments` it gives back: those are what was checked. Hand over the tool's schema as `inputSchema` when it has defaults.
- To accept callers who hold a grant from you, name yourself as the root: `new Rules(target: "crm", trustedRoot: boss.Did)`.
- Used credentials are remembered in this process. When several servers take the same calls, give them one shared `IReplayStore` in `GuardOptions`.

## Help for errors

A `VouchException` has a `Help` property that says what to do next, in one or two plain sentences, or `null` when there is none. The error message is the same as before. `Vouch.HelpFor(reason)` looks up the help for a reason you already have.

## Interop

The xUnit suite includes a cross-implementation test: .NET verifies the shared
`eddsa-jcs-2022` vector and reproduces its exact `proofValue` through the native
core. A proof built here verifies in every other Vouch SDK.
