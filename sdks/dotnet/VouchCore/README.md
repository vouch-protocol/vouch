# VouchProtocol.Core (.NET SDK)

The .NET SDK for the Vouch Protocol (#34). It P/Invokes the canonical Rust core
(`vouch-core`) through its cbindgen C ABI, so .NET apps verify credentials with
the exact same bytes as every other Vouch SDK. Apache-2.0.

**Reference:** the public classes and methods of this package, with their doc comments, are in the [.NET, JVM and Swift reference](https://vouch-protocol.org/reference/sdks/). The policy file, refusal reasons and the other languages are in the [developer reference](https://vouch-protocol.org/reference/).

## What you get

- JCS canonicalization, Ed25519, did:key/multikey
- Data Integrity proofs (`eddsa-jcs-2022`): sign + verify, with validity-window checks
- Post-quantum proof set verification (Ed25519 with ML-DSA-44, SLH-DSA-SHA2-128s, or both), and SLH-DSA keygen, sign and verify. The earlier composite proof is refused
- BitstringStatusList revocation checks
- `AgentIdentity` holds an identity, signs and verifies.

## Install

```
dotnet add package VouchProtocol.Core
```

## Sign, verify and delegate

```csharp
using System;
using VouchProtocol.Core;

var boss = AgentIdentity.Create();     // you
var helper = AgentIdentity.Create();   // the agent you give work to

// sign one action, then verify it
string signed = boss.Sign("read", "crm", "customers/7");
Console.WriteLine(boss.Verify(signed));   // True

// give the helper part of your permission; the helper signs under it
string grant = boss.Delegate(helper.Did, "read", "crm", "customers");
string underGrant = helper.Sign("read", "crm", "customers/7",
    new SignOptions { ParentCredential = grant });

// check it, naming who may start the chain; the helper's ML-DSA key is pinned first
boss.Trust(helper.Did, helper.PublicKeyB64, helper.MldsaPublicKeyB64);
VerifyOutcome outcome = boss.VerifyWithOptions(underGrant,
    new AgentVerifyOptions { TrustedRoot = new[] { boss.Did }, ExpectedResource = "customers/7" });
Console.WriteLine(outcome.Valid ? "yes" : outcome.Reason);
```

## Guard a call

A `Guard` decides whether a call may run. The credential must verify, come from someone your policy trusts, name exactly this call, be allowed by a rule, and not have been used before. Anything that goes wrong is a no.

```csharp
using System;
using VouchProtocol.Core;

var agent = AgentIdentity.Create();   // the caller
// The caller signs with two proofs, Ed25519 and ML-DSA. A did:key names only
// the Ed25519 key, so the rules pin the caller's ML-DSA key with TrustKey.
var gate = new Guard(new Rules(target: "crm", issuers: agent.Did)
    .TrustKey(agent)
    .Allow("read_customer", resource: "customers/**"));

string credential = agent.Sign("read_customer", "crm", "customers/7");   // the caller signs this one call
Decision d = gate.Check(credential, new Call("read_customer", "customers/7"));
Console.WriteLine(d.Allowed ? "go ahead" : d.Help);   // Help says what to do next
```

- To keep the rules in a file, use `new Guard(Policy.Load())`. It reads `vouch-policy.json`.
- `gate.Run(credential, call, () => ReadCustomer(7))` runs your function only on a yes, and throws `RefusedException` otherwise. `RunAsync` does the same for an async function.
- `gate.CheckToolCall(paramsJson, resource: "customers/{id}")` checks an MCP `tools/call`. Run the tool with the `Arguments` it gives back: those are what was checked. Hand over the tool's schema as `inputSchema` when it has defaults.
- To accept callers who hold a grant from you, name yourself as the root: `new Rules(target: "crm", trustedRoot: boss.Did)`, and pin your ML-DSA key and theirs with `TrustKey`.
- Used credentials are remembered in this process. When several servers take the same calls, give them one shared `IReplayStore` in `GuardOptions`.

## Heartbeats and live passes (new in 5.0.0)

An agent can show every minute that it is still running and still itself. A vitals service checks each heartbeat and answers with a short-lived live pass, which the agent sends with its calls.

```csharp
using System;
using System.Text.Json.Nodes;
using VouchProtocol.Core;

var me = AgentIdentity.Create();
var service = new Vitals(AgentIdentity.Create());

JsonObject pass = service.Check(me.Heartbeat(service.Did));   // one heartbeat, one live pass

me.StopHeartbeats();
me.StartHeartbeats(service, every: 60, onProblem: Console.WriteLine);
Console.WriteLine(me.LivePass?["validUntil"]);                // send me.LivePass with each call
me.StopHeartbeats();
```

- `Check` gives the signed live pass, or throws `HeartbeatRefused`. Its message says why in plain words, and `Reasons` holds the codes.
- For a vitals service on another server, call `StartHeartbeats(did, send)`. `send` delivers the heartbeat and gives back the service's answer.
- `me.Heartbeat(did)` makes one heartbeat for you to send yourself. `me.Heartbeat(did, retry: true)` makes the last one again after a lost answer.
- An agent cannot be its own vitals service.
- `HeartbeatSession` and `CanaryChain` are there when you want to drive the steps yourself.


## Stop an agent from code (new in 5.0.0)

Something went wrong with an agent, and you want it out now. A guard can stop it for you, and let it in again later.

```csharp
var gate = new Guard(Policy.Load());
RevokeResult done = gate.Revoke("did:key:z6Mk...");   // refused from its next call on
Console.WriteLine(done.Message);
gate.Unrevoke("did:key:z6Mk...");                     // let it in again
```

- `Revoke` takes an agent's DID or a grant's JSON text. Text is always read that way, never as a file's name. Give a grant's file as a `FileInfo`: `gate.Revoke(new FileInfo("grant.json"))`. Stopping an agent also stops every grant under it.
- The change goes to your server's revoked list, the same file the terminal command `vouch revoke` changes. Every guard reads it again for each call, so the change counts at once, in every process.
- `gate.Revoked()` lists who is stopped. A script with no guard calls `Revoking.Revoke(what, "vouch-policy.json")`, `Revoking.Unrevoke` and `Revoking.Revoked`.
- The guard needs its policy in a file, or a list named in `checks.revokedList`. A policy written only in code has no list, so it throws `PolicyException`.
- Status-list slots, on the computer that gave a grant, stay with the terminal command `vouch revoke` there.

## Every decision is recorded (new in 5.0.0)

A guard writes one line for each decision, allowed or refused, before its answer goes back. The file is `vouch-audit.jsonl` next to your policy file, or in the working directory when the rules are written in code. Each line holds the time, the agent's DID, the tool or action, what it acts on, the decision, the reason for a refusal, the credential's id and the policy's id. It never holds the call's arguments or the credential. Read it with `vouch history <DID>`.

```csharp
var gate = new Guard(Policy.Load());
Console.WriteLine(gate.AuditPath);   // where it records, or null when it is off

new Guard(policy, new GuardOptions { Audit = Audit.Off });                                    // record nothing
new Guard(policy, new GuardOptions { Audit = Audit.File("logs/audit.jsonl") });               // this file
new Guard(policy, new GuardOptions { Audit = Audit.File("logs/audit.jsonl", required: true) }); // refuse a call that is not recorded
new Guard(policy, new GuardOptions { Audit = Audit.Required });                               // the usual file, and refuse a call that is not recorded
```

- The same can go in the policy file: `"audit": false`, `"audit": {"file": "logs/audit.jsonl"}` or `"audit": {"required": true}`. The setting in code wins.
- At start the guard says once, on standard error, where it records.
- When the usual place cannot be written, such as in a read-only container, the guard keeps serving and says so once, with the fix. A file you named that cannot be written stops the guard from starting, with a `PolicyException`.
- With `required`, a call whose line could not be written is refused with the reason `audit not written`.
- Several guards and processes, in any language, can share one file safely.

## Names shared with the other SDKs

The same thing has the same name in every Vouch Protocol SDK, and each thing has one name.

- `Vouch.VerifyWithKeys(credentialJson, options)` verifies a credential with the keys you hold. The options are `PublicKeyB64` (required), `MldsaPublicKeyB64`, `Slhdsa128PublicKeyB64`, `Now`, `ClockSkewSeconds`, `TrustedRoot` and `RequirePostQuantum`. C++, Java and Swift use the same option names.
- `TrustedRoot` says who may start a chain of grants: one DID, a list of DIDs, or a map from DID to key. With none, or with an empty list, nobody is trusted.
- `VouchFleet.VerifyDelegatedChain(credentials, options)` takes `TrustedRoot` too: a map from DID to key, or did:key DIDs, which carry their own key.
- `Vouch.AttachProof` adds one signature (Ed25519) to a finished credential.
- `Vouch.GenerateSlhdsa128` makes an SLH-DSA key pair.

```csharp
string answer = Vouch.VerifyWithKeys(credentialJson, new VerifyOptions
{
    PublicKeyB64 = pub,
    TrustedRoot = "did:web:yourcompany.com",
});
```

There are three signatures: Ed25519, ML-DSA-44 and SLH-DSA. `VerifyWithKeys` always needs the Ed25519 signature. Giving the ML-DSA-44 key or the SLH-DSA key makes that signature required too.

## Check a credential with your agent

```csharp
var agent = AgentIdentity.Create("agent.example");
agent.Trust("did:web:partner.example", partnerPublicKeyB64);   // an issuer you accept

if (agent.Verify(credentialJson))
{
    var asked = new VouchCredentials.Credential(credentialJson);
    // Now check asked.Action, asked.Target and asked.Resource against the call.
}
```

`Verify` says yes only when all of this is true:

- The issuer is this agent, or one you named with `Trust`. A did:key counts only once you have named it.
- The signature is good, and that issuer's key made it.
- The credential has started and has not ended (30 seconds of slack).
- If it comes with grants, they start at an issuer you trust and every step allows the next.
- You see it for the first time. A credential that lasts more than 12 hours can be shown again.
- It names no status list, or you handed the list over and the credential is not cancelled in it.

`Verify` does not do these things:

- **It does not compare the credential with the call you are about to run.** Read its action, target and resource, and check that they are the ones of this call.
- **It fetches nothing.** It does not look up a DID document or a status list.
- **It does not check post-quantum signatures.** It refuses a credential that carries one. `Vouch.VerifyDecision` checks those.
- **It remembers used credentials only in this agent object.** Another server, or the same program after a restart, does not know them.

`AgentIdentity.VerifyWith(credentialJson, publicKeyB64)` is a smaller check. It checks the signature and the dates under the key you give. It does not look at the issuer, at used credentials or at status lists.

### Cancelled credentials

An issuer can cancel a credential before it ends. It writes that in a status list, a signed file on its website, and the credential names the file. `Verify` does not fetch the file. So it refuses such a credential, with the reason `status_unavailable`, unless you say one of these:

```csharp
// You fetched the list. The URL is in credentialStatus.statusListCredential.
VerifyOutcome outcome = agent.Verify(credentialJson,
    StatusCheck.Lists(new Dictionary<string, string> { [url] = listText }));

// Or your own code checks the status.
VerifyOutcome outcome = agent.Verify(credentialJson, StatusCheck.ByCaller);

if (!outcome.Valid) Console.WriteLine(outcome.Reason);
```

Fetch a list over https, and only from the website of an issuer you trust. `Verify` then checks that the issuer signed the list and that it has not ended. A cancelled credential is refused with `revoked` or `suspended`. When a grant is the one that was cancelled, the reason starts with `delegation_`. A grant can name its own status list. Hand that one over too: its URL is in the grant's `credentialStatus.statusListCredential`.

`AgentIdentity.Load(did, seedB64, publicKeyB64)` brings back a saved identity. The public key must be the seed's, and a did:key must be that key's own. If they are not, it throws a `VouchException`. Only a did:key is compared with the key. For any other DID, such as a did:web, it checks only that the public key is the seed's. The public key is the text the seed's key gives in base64 or base64url, with or without the "=" at the end.

## Build

```
./build-native.sh     # builds the host native lib into runtimes/<rid>/native
dotnet test           # builds the library and runs the xUnit suite
```

Run `build-native.sh` on each platform you target (Linux, macOS, Windows) so all
runtime identifiers are populated. The native library is bundled in the NuGet
package under `runtimes/<rid>/native`, so consumers need no extra setup. On
Linux (x64) the packaged library needs glibc 2.17 or newer.

## Interop

The xUnit suite includes a cross-implementation test: .NET verifies the shared
`eddsa-jcs-2022` vector and reproduces its exact `proofValue` through the native
core. A proof built here verifies in every other Vouch SDK.
