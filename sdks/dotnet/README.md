# VouchProtocol.Core (.NET SDK)

The .NET SDK for the Vouch Protocol (#34). It P/Invokes the canonical Rust core
(`vouch-core`) through its cbindgen C ABI, so .NET apps verify credentials with
the exact same bytes as every other Vouch SDK. Apache-2.0.

**Reference:** the public classes and methods of this package, with their doc comments, are in the [.NET, JVM and Swift reference](https://vouch-protocol.org/reference/sdks/). The policy file, refusal reasons and the other languages are in the [developer reference](https://vouch-protocol.org/reference/).

## What you get

- JCS canonicalization, Ed25519, did:key/multikey
- Data Integrity proofs (`eddsa-jcs-2022`): sign + verify, with validity-window checks
- Post-quantum by default: each credential carries an Ed25519 proof and an ML-DSA proof (ML-DSA-44, or ML-DSA-65), and each check asks for both. Proof sets with SLH-DSA-SHA2-128s too, and SLH-DSA keygen, sign and verify (the earlier composite proof is refused)
- BitstringStatusList revocation checks
- `AgentIdentity.Verify` decides on the Rust core. It accepts the agent's own credentials and those of issuers named with `agent.Trust(did, publicKeyB64, mldsaPublicKeyB64)`; a did:key is accepted only once named, and a short-lived credential is accepted once
- `AgentIdentity` holds an identity and signs with it. Every Vouch Protocol SDK uses this name. (It is new in 5.0.0; in 4.4.0 the class is `VouchAgent`.)
- `AgentIdentity.Load()` opens the identity `vouch init` saved. `AgentIdentity.FromBackend` signs with a key held in a key service.
- The core's JSON entry points: the verifier's decision, issuance, replay identity, authority state, reasoned actions, and the robotics entry point (`Call` / `CallLimited`), whose log and history checks take the host's limits (64 MiB and 1,000,000 items by default, up to 1 GiB and 50,000,000)
- Robotics (`VouchRobotics`): verify a robot credential (classical or post-quantum, auto-detected), mint and verify identity, regulatory conformance, passport, and physical action checks
  The black-box head, perception segment and robot credential checks take the moment to check at (`nowIso`; leave it out for the host clock), and a robot credential from a did:key issuer needs a key or a trusted set to verify.
  Robot credentials carry two proofs by default, the Ed25519 proof and an ML-DSA-44 proof beside it. A builder's params give the signer's `mldsaSecretKey` and `mldsaPublicKey`, or `"postQuantum": false` for the Ed25519 proof alone. Each robot check takes a last `postQuantumJson` argument, `{"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}`; null keeps the default rule, which asks for both proofs. `ProofReference` gives the reference one record makes to another signed record.

## Install

```
dotnet add package VouchProtocol.Core
```

Version 5.0.0 has everything in this file. Version 4.4.0 has only `Vouch`, `VouchAgent`, `VouchCredentials`, `VouchFleet` and `VouchRobotics`.

## Build

```
./build-native.sh     # builds the host native lib into runtimes/<rid>/native
dotnet test           # builds the library and runs the xUnit suite
```

Run `build-native.sh` on each platform you target (Linux, macOS, Windows) so all
runtime identifiers are populated. The native library is bundled in the NuGet
package under `runtimes/<rid>/native`, so consumers need no extra setup. On
Linux (x64) the packaged library needs glibc 2.17 or newer.

## Sign, verify and delegate (new in 5.0.0)

```csharp
using System;
using VouchProtocol.Core;

var boss = AgentIdentity.Create();     // you
var helper = AgentIdentity.Create();   // the agent you give work to

// sign one action, then verify it
string signed = boss.Sign("read", "crm", "customers/7");
Console.WriteLine(boss.Verify(signed));   // True

// give the helper part of your permission; the helper signs under it. Its line
// holds its DID and its ML-DSA key, so nobody has to pin that key
string grant = boss.Delegate(helper.AgentLine(), "read", "crm", "customers");
string underGrant = helper.Sign("read", "crm", "customers/7",
    new SignOptions { ParentCredential = grant });

// check it, naming who may start the chain
VerifyOutcome outcome = boss.VerifyWithOptions(underGrant,
    new AgentVerifyOptions { TrustedRoot = new[] { boss.Did }, ExpectedResource = "customers/7" });
Console.WriteLine(outcome.Valid ? "yes" : outcome.Reason);
```

## Sign with your own Ed25519 key

This is the low-level call, with one signature. `AgentIdentity` above signs with
both keys, which is what a guard asks for.

```csharp
using System;
using System.Text.Json;
using VouchProtocol.Core;

using var kp = JsonDocument.Parse(Vouch.GenerateEd25519());
var seed = kp.RootElement.GetProperty("seed_b64").GetString()!;
var pub  = kp.RootElement.GetProperty("public_b64").GetString()!;
var did  = kp.RootElement.GetProperty("did_key").GetString()!;

var credentialJson = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\",\"https://vouch-protocol.com/contexts/v1\"],\"type\":[\"VerifiableCredential\",\"VouchCredential\"],"
    + "\"issuer\":\"" + did + "\",\"validFrom\":\"2026-04-26T09:00:00Z\",\"validUntil\":\"2026-04-26T12:00:00Z\","
    + "\"credentialSubject\":{\"vouchVersion\":\"1.0\",\"id\":\"" + did + "\","
    + "\"intent\":{\"action\":\"read\",\"target\":\"crm\",\"resource\":\"customers/7\"}}}";
var signed = Vouch.AttachProof(credentialJson, seed, did + "#key-1", "2026-04-26T10:00:00Z");
bool ok = Vouch.VerifyProof(signed, pub);
Console.WriteLine(ok);   // True
```

Binary values are base64 strings; credentials and proofs are JSON strings.
Methods throw `VouchException` on error.

## Guard a call (new in 5.0.0)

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
- `TrustKey(did, ed25519Multikey, mldsaMultikey)` pins a DID's keys, or `TrustKey(identity)` for an identity you hold. The guard needs a did:key signer's ML-DSA key pinned to check its post-quantum proof. An agent you gave a grant to needs no pin when the grant names its key: `boss.Delegate(helper.AgentLine(), ...)`. A DID's keys are pinned once.
- Used credentials are remembered in this process. When several servers take the same calls, give them one shared `IReplayStore` in `GuardOptions`.
- The guard can also check a revocation list (`RevocationRegistry`), authority epochs (`AuthorityEpochs`), the calling workload (`SpiffeBindings`), agent cards (`CheckAgentCard`), OpenAI tool calls (`CheckOpenAIToolCall`) and Hasura requests (`HasuraWebhook`), and hand each decision to your tracer (`GuardOptions.OnSpan`). A card that lists the Vouch Protocol A2A extension (`Guard.A2AExtensionUri`) has its credential in that entry: see [the guide](https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md).

### Where revocations are kept, and trace spans

`RevocationRegistry` keeps the DIDs you revoke in memory, so they are gone after a restart. To keep them in Redis or a database, or to share them between servers, write your own `IRevocationStore` (three methods: ask, revoke, reinstate) and give it to the registry.

`Telemetry.Enable(hook)` gives your tracer one span for each `AgentIdentity` sign and verify, with the same names and fields as the Python SDK. A guard gives its own spans to its span option.

## Check an HTTP request (new in 5.1.0)

This runs on your server, before the handler. The request must bring a credential in the `Vouch-Credential` header that names this action and this exact request. It gives the same answers as the Python and TypeScript guards, and the refusal to send back (401, 403, 413 or 503).

```csharp
var call = new HttpCall { Method = "POST", Scheme = "https", Target = target,
    Headers = headers, ReadBody = max => ReadAtMost(max + 1) };
HttpDecision d = new HttpGuard(gate).Check(call, new HttpRoute("charge"));
if (!d.Allowed) Respond(d.Status, d.ContentType, d.Body);
```

Give the handler `d.RequestBody`, the bytes that were checked.

In ASP.NET Core, take the target as the client sent it, and give the path your router read beside it:

```csharp
string target = context.Features.Get<IHttpRequestFeature>()!.RawTarget;   // Microsoft.AspNetCore.Http.Features
var call = new HttpCall { Target = target, RoutePath = context.Request.Path.Value, /* the rest as above */ };
```

Do not build `Target` from `Path.Value`. That text is decoded, so a `%3F` in it is a `?` already, and the query would start in another place. With `RoutePath`, the guard refuses a target that names another path than the one your router read.

To hold a spending cap to what a request spends, name the amount and say where it is:

```csharp
// POST /pay/5: the path says it.
new HttpRoute("pay") { Amount = "path:total", Parameters = new Dictionary<string, string> { ["total"] = "5" } };
// POST /charge with {"total": 5}: the JSON body says it.
new HttpRoute("charge") { Amount = "body:total" };
```

A few things to know:

- Many servers stop a header at 8 KB, and a credential can be larger. So a request with a JSON body can carry it there, as `{"vouchProtocol": {"credential": {...}}, ...}`, with `livePass` and `sessionProof` beside it (new in 5.1.0). The credential then names the URL and `#sha256:` with the SHA-256 of the other members in canonical form (RFC 8785). A request that uses the body and a header is refused. On a route with its own `Resource` or with `BindBody` off, the signature does not cover the body, so the guard does not look in it, and `LookedInBody` in the answer is false: use nothing from `vouchProtocol` there. Set `BodyCredential = true` to take a credential from the body there too. The guard then refuses a body it cannot read whole as JSON.
- `Target` is the path and query as the client sent them, with the whole path: `RawTarget` in ASP.NET Core. A router that takes a prefix off, such as `/admin`, still counts: a credential for `/x` does not open `/admin/x`.
- `path:total` is a path parameter in `Parameters`, and `body:total` is a member of the JSON body. Write the place your handler reads. Plain `total` works too, and the guard then looks in the path, then in the JSON body, or in the query on a `GET`. When it reads the amount outside the path, it logs once what to write. For the query, write `query:total`. In the handler, take the amount with `[FromRoute]`, `[FromBody]` or `[FromQuery]`, so that no other place can say another one. A request that also says the amount somewhere else, or under a name such as `Total`, `[total]` or `order.total`, is refused.
- Beside an amount in the URL, a body the guard cannot look into, such as an upload, is refused. Set `BodyHasNoAmount = true` when the handler never takes the amount from the body.
- On a route with an amount, the query and a form may each have at most 500 parts, and a `GET` has no body. Some servers read no further than that.
- Put `[FromRoute]` on every path parameter of an MVC action: `Get([FromRoute] string id)`. Without it, ASP.NET Core takes a form field called `id` before the path. So when `Resource` names `{id}`, the guard reads the fields of a form or an upload. It refuses one whose `id` differs from the path's, or with a field name it cannot read. A photo or another file in the upload is fine, as long as the whole upload fits in `credential.maxBytes` of your policy. When every path parameter has `[FromRoute]`, set `PathOnly = true`. The guard then does not look into the form for this, and a larger upload is fine too.
- For an amount in the query, use `[FromQuery] decimal total`. It reads `2.5` the same for every caller. `decimal.Parse(text)` follows the caller's `Accept-Language` when your app uses request localization, and a German one makes 25 of it. If you parse by hand, pass `CultureInfo.InvariantCulture`.
- Give `ReadBody` for every request, also for a `GET`. A body that cannot be read is refused.
- A resource such as `files/{path...}` could not work. Setting `Resource` to it throws an `ArgumentException`.

To read the caller's workload from its mTLS client certificate, build the guard with a `PeerCertificate` (below) and set `PeerCertificate` on the `HttpCall` to the chain your TLS layer verified.

## Stop an agent from code (new in 5.0.0)

Something went wrong with an agent, and you want it out now. A guard can stop it for you, and let it in again later.

```csharp
using System;
using VouchProtocol.Core;

var gate = new Guard(Policy.Load());
string bad = AgentIdentity.Create().Did;   // the DID of the agent to stop
RevokeResult done = gate.Revoke(bad);   // refused from its next call on
Console.WriteLine(done.Message);
gate.Unrevoke(bad);                     // let it in again
```

- `Revoke` takes an agent's DID or a grant's JSON text. Text is always read that way, never as a file's name. Give a grant's file as a `FileInfo`: `gate.Revoke(new FileInfo("grant.json"))`. Stopping an agent also stops every grant under it.
- The change goes to your server's revoked list, the same file the terminal command `vouch revoke` changes. Every guard reads it again for each call, so the change counts at once, in every process.
- `gate.Revoked()` lists who is stopped. A script with no guard calls `Revoking.Revoke(what, "vouch-policy.json")`, `Revoking.Unrevoke` and `Revoking.Revoked`.
- The guard needs its policy in a file, or a list named in `checks.revokedList`. A policy written only in code has no list, so it throws `PolicyException`.
- Status-list slots, on the computer that gave a grant, stay with the terminal command `vouch revoke` there.

## Job cards (new in 5.0.0)

You give your agent one job. A job card says what the agent, and every helper it makes, may do freely, may do only so many times, and must ask you about first. You sign it once, and the guard counts every call in one place.

```csharp
using System;
using VouchProtocol.Core;

var owner = AgentIdentity.Create();   // you
var agent = AgentIdentity.Create();   // the agent that does the job
var store = new MemoryJobStore();     // where the calls are counted

string card = owner.JobCard("Look up 20 customers", new JobCardOptions
{
    To = agent.AgentLine(),
    Tools = """[{"name":"crm_lookup","arguments":["customer_id"]}]""",
    Target = "acme-dev",
    Store = store,
    Approve = (screen, body) => { Console.WriteLine(screen); return true; },   // only true signs
});

var gate = new Guard(Policy.Load(), new GuardOptions { JobStore = store });   // the same store
```

- `Approve` gets the card as plain text and as JSON, and returns true on yes. Without it nothing is signed. `Suggest` lets your own model propose the card, and the Vouch Protocol core still puts back anything it loosens.
- The agent signs each call under the card with `ParentCredential = card`, for the resource `Job.CallResource(cardId, argumentsJson)`. `gate.CheckToolCall` finds that resource by itself. With `gate.Check`, give the call its `Arguments` too.
- Helpers and calls in one line each. `agent.Helper(new[] { "crm_lookup" }, new HelperOptions { ParentCredential = card })` makes a helper with a grant for just those tools, under the card. `helper.SignCall("crm_lookup", """{"customer_id":"C1"}""")` signs one call and gives back the request to send, `{action, arguments, credential}`. On the server, `gate.CheckCall(request)` decides it; run the tool with `decision.Arguments`. What else came with the call, such as the live pass, goes in `new CheckCallOptions { LivePass = pass }`. The agent keeps the card it was given once, and a helper keeps its own chain, so later helpers and calls need no `ParentCredential`. Every call counts against the card's limits with the whole family's.
- A helper's grant and its calls carry both signatures, Ed25519 and ML-DSA. A helper gets both keys when it is made, and its grant names them. The job card names the lead's keys when you make it for `agent.AgentLine()`. So a guard has to know one thing: the owner's two keys, in `trust.keys`. A card for a DID alone, or a helper made with 5.0.0, names no second key: when the guard pins the owner with both keys, it checks that agent's Ed25519 signature, and the log names the agent. When the owner is not pinned this way, the guard refuses the call. To take one signature for every call, set `requirePostQuantum` to false in the policy's `credential`, make the card for the DID alone, and set `PostQuantum = false` in `HelperOptions` and `SignCallOptions`.
- `agent.IssueReplica(action, target, resource)` gives back `(AgentIdentity Replica, string Grant)`. The replica remembers its grant, so it signs with no `ParentCredential`. Made by a helper, it works under the same card and may make helpers there, never another copy.
- `MemoryJobStore` counts in this process. `FileJobStore(storeId, folder, create: true)` counts in a folder that every guard on this computer shares. Left out, `JobCard` makes a `FileJobStore` under `~/.vouch/jobs` (or `$VOUCH_DIR/jobs`) and keeps the card there.
- `store.Read()` shows the counts and the calls that wait for you. Sign your yes to one of them with `owner.SignJobApproval(card, request)` and keep it with `store.Approve(n, approval, card)`. `owner.SignJobStop(card)` signs a stop of that card for `store.Stop(stop, card)`, and `store.Stop()` stops everything counted there.
- `Job.Rule(fn, requestJson)` runs any job rule of the core, such as `job.check`.
- A call under a card is refused when the guard has no job store and the card's folder is not there.
- A card counted at a vitals service needs two things with each call: that card's job pass (`Call.LivePass`) and a session proof (`Call.SessionProof`), made with `Job.SessionProof(signedCall, sessionSeed, null, mldsaSecretB64, mldsaPublicB64)` by the session keys the pass names. It has two signatures (new in 5.1.0). Make the ML-DSA pair with `Vouch.GenerateMldsa()` for each session, keep it in memory, and name its public key to the vitals service as `sessionMldsaKey`. A guard checks the second signature against that name. In MCP they go in `_meta`, the proof under `Job.SessionProofMetaKey`. `Job.SessionKeyOf`, `Job.SessionProofProblem` and `Job.PassContext` help the service and the caller check them.
- Guards on several servers count one card at the vitals service it names (`vouch vitals --counter`): `new GuardOptions { JobStore = new VitalsJobStore("http://127.0.0.1:8088", vitalsDid, storeId) }`, where `storeId` is the card's `countedAt.store`, or the vitals DID when the card names `countedAt.vitals`. The guard sends each signed call to the vitals service, which checks it again, counts it and signs its answer. The guard believes only that service's answer to that very call, and asks once more, right before it allows the call, whether the job was stopped. Plain http goes only to this machine; use https for any other. The counter's answers carry two signatures (new in 5.1.0). The guard takes the service's ML-DSA key from the store (`mldsaKey`, what `vouch vitals` prints when it starts), from the policy's `trust.keys`, or from a card whose owner the policy pins. For an older service, pass `requirePostQuantum: false` to the store. A guard that reports tries signs its reports with both keys, so its identity needs an ML-DSA key, unless the policy sets `"signing": {"hybrid": false}`. When the counter cannot be reached, every call under the card is refused. A call can use a slot and still be refused, when its answer comes too late or the job was stopped in between, so a limit is never passed.
- When the owner's key has an ML-DSA part, the card, the yes and the stop carry two signatures, Ed25519 and ML-DSA-44, and the guard checks both.

### A helper with wrapped tools (new in 5.1.0)

Wrap your own functions once with `VouchTools.SignTools`, and give it the helper. Each call is signed under the card the helper holds, and says exactly which arguments it is for:

```csharp
AgentIdentity helper = agent.Helper(new[] { "crm_lookup" }, new HelperOptions { ParentCredential = card });
var tools = VouchTools.SignTools(helper, new Dictionary<string, Func<string, string, Task<string>>>
{
    ["crm_lookup"] = (arguments, credential) => LookUp(arguments),   // your function
}, new SignToolsOptions { Guard = gate });
string customer = await tools["crm_lookup"]("""{"customer_id":"C1"}""");
```

`helper.CallAsync(session, "crm_lookup", arguments)` does the same for a tool on a guarded MCP server.

A call the card does not allow, or outside the helper's own grant, is not signed and does not run. Each call carries both signatures, Ed25519 and ML-DSA. A helper's do too: its grant names its ML-DSA key. `PostQuantum = false` signs with Ed25519 alone. A grant you pass in (`ParentCredential`) is used first, then the one the helper holds, then the one `VOUCH_GRANT` names. With `Guard`, the guard checks and counts each call before the function runs. Leave it out when the tool's server has a guard of its own, or the call is counted twice. A tool with a guard inside another one with a guard: the same guard checks and counts the call once, and two different guards both check it, so the tool runs only when both say yes. Guards that share a job store count the call once, and guards with a store each count it in each.

A card counted at a vitals service (`countedAt.vitals`) needs a live session. Start it at that service, and each MCP call under the card sends its job pass and session proof by itself, and so does a wrapped tool with a `Guard`: `helper.StartHeartbeatsAt("http://127.0.0.1:8088")`. `JobPass` and `SessionProof` give the two for a call you send yourself. New in 5.1.0.

The tool runs with exactly the arguments that were signed. When a server lists what a tool takes, a call with an argument the tool does not take is refused. When the card's line goes by an argument, a tool that takes any argument gets only the ones it lists. One that lists none gets the ones that line names. A function you give a `Guard` here is such a tool. A lead keeps the job card it made a helper under, and signs everything under it. A call outside the card does not run. To sign an ordinary call, load the lead again and use that one: it holds no card. A replica's tools sign under the replica's grant, and a call outside that grant does not run. Handing on a part of the card (`Delegate`) gives back the whole chain, for the other agent to sign with. When a call the guard counted then fails, the error or the log says that it still counts.

## Every decision is recorded (new in 5.0.0)

A guard writes one line for each decision, allowed or refused, before its answer goes back. The file is `vouch-audit.jsonl` next to your policy file, or in the working directory when the rules are written in code. Each line holds the time, the agent's DID, the tool or action, what it acts on, the decision, the reason for a refusal, the credential's id and the policy's id. It never holds the call's arguments or the credential. Read it with `vouch history <DID>`.

```csharp
using System;
using VouchProtocol.Core;

var policy = Policy.Load();
var gate = new Guard(policy);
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

## Heartbeats and live passes (new in 5.0.0)

An agent can show every minute that it is still running and still itself. A vitals service checks each heartbeat and answers with a short-lived live pass, which the agent sends with its calls.

```csharp
using System;
using System.Text.Json.Nodes;
using VouchProtocol.Core;

var me = AgentIdentity.Create();
var service = new Vitals(AgentIdentity.Create());
service.TrustAgent(me.AgentLine());                          // its line, from its owner

JsonObject pass = service.Check(me.Heartbeat(service.Did));   // one heartbeat, one live pass

me.StopHeartbeats();
me.StartHeartbeats(service, every: 60, onProblem: Console.WriteLine);
Console.WriteLine(me.LivePass?["validUntil"]);                // send me.LivePass with each call
me.StopHeartbeats();
```

- Heartbeats and live passes carry two signatures, Ed25519 and ML-DSA (new in 5.1.0), and a check asks for both.
- The vitals service needs each agent's ML-DSA key before its first heartbeat: `service.TrustAgent(agentLine)`, or the `agentKeys` argument of `new Vitals`. Take the line from the agent's owner, never from a heartbeat.
- An agent or service with no ML-DSA key is refused. Add one with `vouch init --add-post-quantum-key`.
- A guard or other checker needs the service's key too: `LivePass.Verify(pass, vitalsDid, vitalsMldsaKey: key)`, or a pin in the policy's `trust.keys`.
- For an older peer, opt out on both sides: `postQuantum: false` to sign with one signature, `requirePostQuantum: false` to check one.
- `Check` gives the signed live pass, or throws `HeartbeatRefused`. Its message says why in plain words, and `Reasons` holds the codes.
- For a vitals service on another server, call `StartHeartbeats(did, send)`. `send` delivers the heartbeat and gives back the service's answer.
- `me.Heartbeat(did)` makes one heartbeat for you to send yourself. `me.Heartbeat(did, retry: true)` makes the last one again after a lost answer.
- An agent cannot be its own vitals service.
- `HeartbeatSession` and `CanaryChain` are there when you want to drive the steps yourself.

## The caller's workload (new in 5.0.0)

The guard can read the caller's SPIFFE ID from its TLS client certificate. An ID your code passes in then does not count.

```csharp
var gate = new Guard(policy, new GuardOptions {
    Spiffe = bindings,  // which workload each agent runs as
    PeerCertificate = new PeerCertificate(new Dictionary<string, string> { ["example.org"] = caPem }),
});
gate.Check(credential, new Call("read", resource) { PeerCertificate = chain });  // DER, leaf first
```

Certificates may use ECDSA P-256 or P-384 with SHA-256 or SHA-384, RSA (PKCS #1 v1.5 or PSS) of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, and ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9881). An ML-DSA certificate marked for encryption is refused too. Anything else, such as Ed25519, P-521, SHA-1 or a smaller RSA key, is refused by name.

`Guard.CallResource(argumentsJson, "reports/{path}")` gives what a call must name as its resource.

## Trust data (new in 5.0.0)

`StatusList`, `Attenuation`, `LivePass`, `RootOfTrust`, `DidKey`, `Multikey` and `ProtocolTime` cover cancelled credential lists, the narrowing check, live passes, following an agent back to its organization, and keys and times. Each one gives the same answers as the Python SDK. Sign a status list before you publish it.

## Names shared with the other SDKs

The same thing has the same name in every Vouch Protocol SDK, and each thing has one name.

- `Vouch.VerifyWithKeys(credentialJson, options)` verifies a credential with the keys you hold. The options are `PublicKeyB64` (required), `MldsaPublicKeyB64`, `Slhdsa128PublicKeyB64`, `Now`, `ClockSkewSeconds`, `TrustedRoot` and `RequirePostQuantum`. C++, Java and Swift use the same option names.
- `TrustedRoot` says who may start a chain of grants: one DID, a list of DIDs, or a map from DID to key. With none, or with an empty list, nobody is trusted.
- `VouchFleet.VerifyDelegatedChain(credentials, options)` takes `TrustedRoot` too: a map from DID to key, or did:key DIDs, which carry their own key.
- `Vouch.AttachProof` (new in 5.0.0) adds one signature (Ed25519) to a finished credential.
- `Vouch.GenerateSlhdsa128` makes an SLH-DSA key pair.

```csharp
using VouchProtocol.Core;

string answer = Vouch.VerifyWithKeys(credentialJson, new VerifyOptions
{
    PublicKeyB64 = pub,
    TrustedRoot = "did:web:yourcompany.com",
});
```

There are three signatures: Ed25519, ML-DSA (ML-DSA-44 or ML-DSA-65; the key's length says which) and SLH-DSA. `VerifyWithKeys` always needs the Ed25519 signature. It also needs a post-quantum signature, unless `RequirePostQuantum` is false. Giving the ML-DSA key or the SLH-DSA key makes that signature required too.

## Text rules

A call that sends text holding a zero character, or half of a character pair, stops with a clear error.

## Help for errors (new in 5.0.0)

A `VouchException` has a `Help` property that says what to do next, in one or two plain sentences, or `null` when there is none. The error message is the same as before. `Vouch.HelpFor(reason)` looks up the help for a reason you already have.

When a chain of grants is refused, or a credential was already used, there is also a `Code`: one fixed word, such as `scope_exceeds_parent`, spelled the same in every language, so your program can match on it. You find it on `VouchException` and on the result of `VouchFleet.VerifyDelegatedChain`, and `Vouch.CodeFor(reason)` looks it up. It is `null` when there is none.

## Check a credential with your agent

```csharp
using System;
using VouchProtocol.Core;

var agent = AgentIdentity.Create("agent.example");
agent.Trust("did:web:partner.example", partnerPublicKeyB64, partnerMldsaPublicKeyB64);   // an issuer you accept

if (agent.Verify(credentialJson))
{
    var asked = new VouchCredentials.Credential(credentialJson);
    // Now check asked.Action, asked.Target and asked.Resource against the call.
}
```

`Verify` says yes only when all of this is true:

- The issuer is this agent, or one you named with `Trust`. A did:key counts only once you have named it.
- The signatures are good, and that issuer's keys made them: the Ed25519 one, and the post-quantum one under the ML-DSA key you gave to trust.
- The credential has started and has not ended (30 seconds of slack).
- If it comes with grants, they start at an issuer you trust and every step allows the next.
- You see it for the first time. A credential that lasts more than 12 hours can be shown again.
- It names no status list, or you handed the list over and the credential is not cancelled in it.

`Verify` does not do these things:

- **It does not compare the credential with the call you are about to run.** Read its action, target and resource, and check that they are the ones of this call.
- **It fetches nothing.** It does not look up a DID document or a status list.
- **It remembers used credentials only in this agent object.** Another server, or the same program after a restart, does not know them.

`AgentIdentity.VerifyWith(credentialJson, publicKeyB64, mldsaPublicKeyB64)` is a smaller check. It checks the signatures and the dates under the keys you give. A credential with a post-quantum proof needs the ML-DSA key. It does not look at the issuer, at used credentials or at status lists.

### Cancelled credentials (new in 5.0.0)

An issuer can cancel a credential before it ends. It writes that in a status list, a signed file on its website, and the credential names the file. `Verify` does not fetch the file. So it refuses such a credential, with the reason `status_unavailable`, unless you say one of these:

```csharp
using System;
using System.Collections.Generic;
using VouchProtocol.Core;

// You fetched the list. The URL is in credentialStatus.statusListCredential.
VerifyOutcome outcome = agent.Verify(credentialJson,
    StatusCheck.Lists(new Dictionary<string, string> { [url] = listText }));

// Or your own code checks the status.
VerifyOutcome outcome = agent.Verify(credentialJson, StatusCheck.ByCaller);

if (!outcome.Valid) Console.WriteLine(outcome.Reason);
```

Fetch a list over https, and only from the website of an issuer you trust. `Verify` then checks that the issuer signed the list and that it has not ended. A cancelled credential is refused with `revoked` or `suspended`. When a grant is the one that was cancelled, the reason starts with `delegation_`. A grant can name its own status list. Hand that one over too: its URL is in the grant's `credentialStatus.statusListCredential`.

`AgentIdentity.Load(did, seedB64, publicKeyB64)` brings back a saved identity. The public key must be the seed's, and a did:key must be that key's own. If they are not, it throws a `VouchException`. Only a did:key is compared with the key. For any other DID, such as a did:web, it checks only that the public key is the seed's. The public key is the text the seed's key gives in base64 or base64url, with or without the "=" at the end.

## Post-quantum by default

`Sign`, `Delegate` and `IssueReplica` put two proofs on each credential: one made with the Ed25519 key and one made with the ML-DSA key. `Verify` asks for both.

A DID holds only the Ed25519 key. So when you trust an issuer, give its ML-DSA key too. The issuer reads it from `MldsaPublicKeyB64`.

```csharp
server.Trust(partnerDid, partnerPublicKeyB64, partnerMldsaPublicKeyB64);
```

- `AgentIdentity.Create()` makes an ML-DSA-44 key. `AgentIdentity.Create(postQuantumSuite: "mldsa65-jcs-2024")` makes an ML-DSA-65 key instead. `Vouch.GenerateMldsa("ML-DSA-87")` makes an ML-DSA-87 key, but nothing signs or verifies with ML-DSA-87 yet.
- To sign with the Ed25519 key alone, set `PostQuantum = false` in `SignOptions`, `DelegateOptions`, `ReplicaOptions`, `CallOptions`, `SignToolsOptions` or `RootOfTrust.BuildOptions`, or pass `postQuantum: false` to `VouchFleet.EnrollDevice` and `VouchMedia.BindMediaIdentity`. An identity with no ML-DSA key, such as one loaded from an Ed25519 key alone or one whose key is held elsewhere, has to do this.
- To accept a credential with the Ed25519 proof alone, set `RequirePostQuantum = false` in `AgentVerifyOptions`, `VerifyOptions`, `VerifyDelegatedChainOptions` or `RootOfTrust.ChainOptions`. This works only while you know no ML-DSA key for that issuer. Once you know one, its proof is always needed. Pin a did:key issuer's ML-DSA key with `MldsaKeys` in those options.
- Reasoned actions and escrow receipts carry the same two proofs. To sign one, give `mldsaSecretKey` and `mldsaPublicKey` beside the seed, or `"postQuantum": false`. To check one, give the signer's ML-DSA Multikey as `mldsaPublicKey` (the escrow's as `escrowMldsaPublicKey`), or `"requirePostQuantum": false` to accept the Ed25519 proof alone.
- An ML-DSA key is written as a Multikey that starts with "u". The older "z" form is refused.

## Signed records carry both signatures (new in 5.1.0)

Budgets, reputation records, task grants, decision records, audit exports and
the other signed records carry two signatures, one made with the Ed25519 key
and one with the ML-DSA key. Signing does both, and a check asks for both. Give
the check the signer's two public keys, from a place you trust.

```csharp
using System;
using VouchProtocol.Core;

var bank = AgentIdentity.Create();
string key = Multikey.EncodeEd25519Public(Convert.FromBase64String(bank.PublicKeyB64));
string mldsaKey = Multikey.EncodeMldsaPublic(Convert.FromBase64String(bank.MldsaPublicKeyB64!));

string receipt = Reputation.BuildStateReceipt(bank, "did:web:agent.example", "order-1", "pay", "success");
Console.WriteLine(Reputation.VerifyStateReceipt(receipt, key, mldsaKey).Allowed);   // True
```

- A signer with no ML-DSA key, or with its key held elsewhere, is refused. `vouch init --add-post-quantum-key` adds a key. `postQuantum: false` (or `PostQuantum = false` in the options) signs with the Ed25519 key alone.
- To read records made with 5.0.0 or older, which carry one signature, pass `requirePostQuantum: false` to the check.

## Audit trail, history and actions that wait (new in 5.0.0)

Keep a log where a changed or missing line shows, look back at what an agent
did, pass on a permission with limits, and make a big action wait so a person
can stop it. The answers are the same as in Python.

```csharp
using System;
using VouchProtocol.Core;

var trail = new AuditTrail("audit.jsonl");
trail.Append("pay", "did:web:agent.example", "invoice-7");
Console.WriteLine(trail.Verify()); // {"ok":true, ...}
// A signed head carries two signatures: pass its signer's mldsaPublicKey with publicKey.
```

## Everything else, with examples

Each block needs `using VouchProtocol.Core;` and the usings shown at its top. A later block may use `me`, `boss` or an identity made in an earlier one. Names a block does not declare, such as `kms`, `mcpListTools`, `livePassJson` or `token`, stand for your own code or for what you received.

Version 4.4.0 has `Vouch`, `VouchAgent`, `VouchCredentials`, `VouchFleet` and `VouchRobotics`. Every other class named below is new in 5.0.0, and so are `Vouch.AttachProof`, `Vouch.HelpFor` and `Vouch.GenerateSlhdsa128`. In 4.4.0, `Vouch.AttachProof` is `Vouch.Sign`.

### Identities and signing (new in 5.0.0)

```csharp
using System;

var me = AgentIdentity.Create("agent.example");
me.Save(Environment.GetEnvironmentVariable("VOUCH_KEY_PASSPHRASE"));   // into your keystore
var again = AgentIdentity.Load(me.Did);                                // Load(): the key VOUCH_KEY names, else the only one saved

// A key that stays in a key service. You give the public key (Multikey, JWK or PEM text) and a function that signs bytes.
var held = AgentIdentity.FromBackend("did:web:held.example", kmsPublic, bytes => kms.Sign(bytes));
// The ML-DSA key is not here, so it signs with the Ed25519 key alone.
string paid = held.Sign("pay", "bank", "accounts/7", new SignOptions { PostQuantum = false });

var boss = AgentIdentity.Create();
var helper = AgentIdentity.Create();

// sign with an amount
string payment = boss.Sign("pay", "billing", "invoices/42",
    new SignOptions { Amount = 25, ValidSeconds = 60 });

// give a helper part of your permission; the helper signs under it. Its line
// holds its DID and its ML-DSA key, so nobody has to pin that key
string grant = boss.Delegate(helper.AgentLine(), "read", "crm", "customers",
    new DelegateOptions { ValidSeconds = 600 });
string underGrant = helper.Sign("read", "crm", "customers/7",
    new SignOptions { ParentCredential = grant });

// check it, naming who may start the chain
VerifyOutcome outcome = boss.VerifyWithOptions(underGrant,
    new AgentVerifyOptions { TrustedRoot = new[] { boss.Did }, ExpectedResource = "customers/7" });

// checks the shape and dates only, never the signature
VerifyOutcome shape = AgentIdentity.CheckStructureOnly(underGrant, "customers/7");

// read the fields
var c = new VouchCredentials.Credential(underGrant);
Console.WriteLine($"{c.Action} {c.Resource} by {c.Issuer}");

// sign your own JSON document
string doc = "{\"issuer\":\"" + didKey + "\",\"note\":\"hello\"}";
string created = "2026-04-26T10:00:00Z";
string proof = Vouch.BuildProof(doc, seedB64, didKey + "#key-1", created);        // the proof alone
string signedDoc = Vouch.AttachProof(doc, seedB64, didKey + "#key-1", created);   // the document with its proof
```

### Signing an agent card

```csharp
using System;
using VouchProtocol.Core;

// The card exactly as you will serve it. Every address in it must be the agent's own.
var billing = AgentIdentity.Create("agents.example.com");
string signed = billing.SignAgentCard("{\"name\":\"Billing agent\",\"url\":\"https://agents.example.com/a2a\"}");
Console.WriteLine(signed);
```

### Signing tool calls (new in 5.0.0)

```csharp
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

// MCP: you supply the two functions that talk to your MCP client.
// The server's guard publishes what to sign for each tool.
var session = new McpSession(mcpListTools, mcpCallTool);
string result = await me.CallAsync(session, "read", "{\"id\":\"7\"}", new CallOptions { Target = "crm" });
// mcpCallTool gets r.Name, r.Arguments and r.Meta. The signed credential is in r.Meta.

// Local tools: each call is signed before your function runs.
var tools = new Dictionary<string, Func<string, string, Task<string>>>
{
    ["pay"] = (arguments, credential) => Task.FromResult("paid " + arguments),
};
var pay = VouchTools.SignTools(me, tools, new SignToolsOptions
{
    Target = "billing", Resource = "invoices/{invoice}", Amount = "cost",
})["pay"];
await pay("{\"invoice\":\"42\",\"cost\":10}");
```

### More guard checks (new in 5.0.0)

```csharp
using System;

var boss = AgentIdentity.Create();   // the caller
var rules = new Rules(target: "crm", issuers: boss.Did)
    .TrustKey(boss)                                // both public keys of the caller
    .Allow("read_customer", resource: "customers/**");
var registry = new RevocationRegistry();           // DIDs you revoked
registry.Revoke("did:web:gone.example");

var gate = new Guard(rules, new GuardOptions
{
    ReplayStore = new MemoryReplayStore(),         // share one store between servers
    RevocationRegistry = registry.IsRevoked,
    // grant epochs from this authority, pinned by both of its keys
    AuthorityEpochs = new AuthorityEpochs("{\"" + authority.Did + "\":{\"ed25519\":\"" + authority.PublicKeyB64 + "\",\"mldsa\":\""
        + Multikey.EncodeMldsaPublic(Convert.FromBase64String(authority.MldsaPublicKeyB64!)) + "\"}}"),
    LastPulse = did => DateTimeOffset.UtcNow,      // when this agent last checked in
    AuthoritySource = (did, livePass) => "{}",     // what you know about its authority
    OnSpan = span => Console.WriteLine(span),      // one span per decision
});

Decision d = gate.Check(boss.Sign("read_customer", "crm", "customers/7"),
    new Call("read_customer", "customers/7"));
if (!d.Allowed) Console.WriteLine($"{d.Reason} {d.Help}");

// the words are fixed, so you can match on them
if (gate.Check(null, new Call("read_customer", "customers/7")).Reason == GuardReason.NoCredential)
    Console.WriteLine("ask the caller to sign");

// the rules on their own, with no credential
Policy policy = rules.ToPolicy();
Console.WriteLine(policy.CheckRules(boss.Did, "read_customer", "crm", "customers/7", new string[0]));

// help text for any reason you hold
Console.WriteLine(Vouch.HelpFor(GuardReason.AlreadyUsed));

// only accept a call that comes from the workload the agent is bound to (`vouch bind` writes the file)
var meshGate = new Guard(new Rules(target: "crm", issuers: bound.Did).TrustKey(bound).Allow("read_customer", resource: "customers/**"),
    new GuardOptions { Spiffe = SpiffeBindings.FromFile(bindingsFile) });
Decision fromMesh = meshGate.Check(boundCredential, new Call("read_customer", "customers/7")
{
    PeerSpiffeId = "spiffe://example.org/ns/prod/sa/agent",     // from your mTLS connection
});

// a tool call an OpenAI model asked for
string toolCall = "{\"id\":\"call_1\",\"type\":\"function\",\"function\":"
    + "{\"name\":\"read_customer\",\"arguments\":\"{\\\"id\\\":\\\"7\\\"}\"}}";
Decision ai = g2.CheckOpenAIToolCall(toolCall, credential, "customers/{id}");

// Hasura auth webhook: give it the request's headers, send back status and body
var hook = new HasuraWebhook(g3, "graphql/orders");
HasuraResponse reply = hook.Authenticate(new[] { ("Vouch-Credential", hcred) });
Console.WriteLine($"{reply.Status} {reply.Body}");

// an A2A agent card that carries its own credential
Decision card = g2.CheckAgentCard(signedCard);
```

### Fleets, status lists and proofs

```csharp
using System;
using System.Collections.Generic;
using System.Text.Json;

// enroll devices, take one away
var devices = new VouchFleet.DeviceRegistry();
string deviceGrant = VouchFleet.EnrollDevice(root, device.Did, "read", "sensors", "line-1");
devices.Enroll(device.Did, deviceGrant);
string reading = device.Sign("read", "sensors", "line-1/temp",
    new SignOptions { ParentCredential = deviceGrant });
// Both carry two proofs; a did:key names only its Ed25519 key, so the
// ML-DSA keys are pinned.
VouchFleet.ChainResult chain = VouchFleet.VerifyDelegatedChain(
    new[] { deviceGrant, reading },
    new VerifyDelegatedChainOptions
    {
        TrustedRoot = new Dictionary<string, string> { [root.Did] = root.PublicKeyB64 },
        MldsaKeys = new Dictionary<string, string>
        {
            [root.Did] = root.MldsaPublicKeyB64!,
            [device.Did] = device.MldsaPublicKeyB64!,
        },
    });
devices.Revoke(device.Did);

// does each link stay inside the one before it? A link is who, to whom, what and until when.
string window = "\"validFrom\":\"2026-04-26T09:00:00Z\",\"validUntil\":\"2026-04-26T12:00:00Z\"}";
string what = "\"intent\":{\"action\":\"read\",\"target\":\"crm\",\"resource\":\"customers\"},";
string first = "{\"issuer\":\"did:web:root\",\"subject\":\"did:web:a\"," + what + window;
string second = "{\"issuer\":\"did:web:a\",\"subject\":\"did:web:b\"," + what + window;
Attenuation.Verdict verdict = Attenuation.ValidateChain(new[] { first, second },
    new Attenuation.Options { NowIso = "2026-04-26T10:00:00Z" });

// publish a status list, then check a credential against it
string listUrl = "https://issuer.example/status/1";
var list = new StatusList(listUrl);
long slot = list.AllocateIndex();
list.Revoke(slot);
string unsigned = StatusList.BuildStatusListCredential(issuer, list, 3600);
string signedList = Vouch.AttachProof(unsigned, seed, issuer + "#key-1",
    ProtocolTime.FormatProtocolTime(DateTimeOffset.UtcNow));
string entry = StatusList.BuildStatusListEntry(listUrl, slot);     // goes in credentialStatus
bool cancelled = Vouch.VerifyStatus(entry, signedList);

// the full check of one credential: statusListsJson maps each list's URL to the list you fetched
string answer = Vouch.CheckCredentialStatus(credentialJson, statusListsJson, null, null,
    "2026-01-15T00:00:00Z", 0);       // {"reason":"status_ok",...}

// a live pass, checked with both keys of the service that issued it
LivePass.Check live = LivePass.Verify(livePassJson, vitalsKey,
    at: ProtocolTime.ParseProtocolTime(now),       // leave `at` out to use the clock
    vitalsMldsaKey: vitalsMldsaKey);

// proof that one key signed two different things for the same step
string equivocation = Vouch.VerifyEquivocationProof(proofJson, agentKey, agentMldsaKey);

// an authority state: the signed record of what a DID may do now, from an authority you trust.
// trustedAuthoritiesJson names both keys: {DID: {"ed25519": base64 or null, "mldsa": Multikey}}
string request = "{\"trustedAuthorities\":" + trustedAuthoritiesJson
    + ",\"nowIso\":\"" + nowIso + "\",\"clockSkewSeconds\":30}";
string state = Vouch.VerifyAuthorityStateBound(stateJson, request);     // {"valid":true,"passport":{...}}

// follow an agent back to its organization and a root you trust
string recognized = RootOfTrust.BuildRecognizedIssuer(rootKey, org.Did);
string identity = RootOfTrust.BuildAgentIdentityCredential(org, agent.Did, "{\"owner\":\"Acme\"}");
// each link carries two proofs; pin the ML-DSA keys of the root and the organization
RootOfTrust.ChainResult trusted = RootOfTrust.VerifyIdentityChain(identity, recognized, rootKey.Did,
    new RootOfTrust.ChainOptions
    {
        MldsaKeys = new Dictionary<string, string>
        {
            [rootKey.Did] = rootKey.MldsaPublicKeyB64!,
            [org.Did] = org.MldsaPublicKeyB64!,
        },
    });

// check a did:webvh log you downloaded
string resolved = Vouch.VerifyDidWebvhLog("{\"did\":\"" + webvhDid + "\",\"log\":"
    + JsonSerializer.Serialize(logText) + ",\"now\":\"2026-11-30T00:00:00Z\"}");

string didFromKey = DidKey.DidKeyFromEd25519Public(publicBytes);
string multikey = Multikey.EncodeEd25519Public(publicBytes);
string canonical = Vouch.Canonicalize("{\"b\":2,\"a\":1}");       // {"a":1,"b":2}
DateTimeOffset when = ProtocolTime.ParseProtocolTime("2026-04-26T10:00:00Z");
```

### Records and reasons (new in 5.0.0)

```csharp
// Accountability and Reasoning take JSON and give JSON. A record carries two signatures.
var pq = System.Text.Json.Nodes.JsonNode.Parse(Vouch.GenerateMldsa())!;  // the signer's ML-DSA key pair
string mldsaKeys = "\"mldsaSecretKey\":\"" + (string)pq["secret_b64"]! + "\",\"mldsaPublicKey\":\"" + (string)pq["public_b64"]! + "\"";
string signer = "{\"did\":\"" + did + "\",\"verificationMethod\":\"" + did + "#key-1\","
    + "\"created\":\"2026-01-01T00:00:00Z\",\"seed\":\"" + seed + "\"," + mldsaKeys + "}";

// promise an outcome now, prove it later
string committed = Accountability.CommitOutcome("{\"signer\":" + signer
    + ",\"claim\":{\"price\":10},\"settlement\":{\"method\":\"oracle\",\"resolutionCriteria\":\"close\"}}");

// pass on a permission with a limit
string built = Reasoning.BuildCapability("{\"signer\":" + signer
    + ",\"to\":\"did:web:helper.example\",\"attenuation\":\"{\\\"action\\\":[\\\"pay\\\"]}\","
    + "\"caveats\":[\"{\\\"id\\\":\\\"c1\\\",\\\"type\\\":\\\"value_ceiling\\\","
    + "\\\"params\\\":{\\\"field\\\":\\\"amount\\\",\\\"max\\\":100}}\"],"
    + "\"validFrom\":\"2026-01-01T00:00:00Z\",\"now\":\"2026-01-01T00:00:00Z\"}");

// link is the "document" of the answer above, as a JSON string
string request = "{\"chain\":[" + link + "],\"context\":\"{\\\"action\\\":\\\"pay\\\",\\\"amount\\\":50}\","
    + "\"rootIssuer\":\"" + did + "\",\"now\":\"2026-01-01T00:10:00Z\"}";
string pin = "{\"ed25519\":\"" + multikey + "\",\"mldsa\":\"" + (string)pq["multikey"]! + "\"}";
string allowed = Reasoning.VerifyCapability(request, issuer => pin, id => false);  // both keys, revoked

// sign an action together with the reason for it
string intent = "{\"action\":\"pay\",\"target\":\"account:9911\"}";
string anchor = Vouch.ReasoningRules("{\"fn\":\"evidenceAnchor\",\"claim\":\"the owner asked\","
    + "\"reference\":\"urn:msg:42\",\"evidence\":{\"text\":\"pay it\"},\"anchorType\":\"record\"}");
string why = Vouch.ReasoningRules("{\"fn\":\"buildJustification\",\"intent\":" + intent
    + ",\"anchors\":[" + anchor + "]}");
string reasoned = Reasoning.SignReasonedAction("{" + mldsaKeys + ",\"seed\":\"" + seed + "\",\"issuerDid\":\"" + did
    + "\",\"verificationMethod\":\"" + did + "#key-1\",\"intent\":" + intent + ",\"justification\":" + why
    + ",\"validFrom\":\"2026-07-01T12:00:00Z\",\"credentialId\":\"urn:uuid:1\"}");

// announce a big action first, so someone can veto it while it waits
string announced = Reasoning.CommitIntent("{\"signer\":{\"did\":\"" + did + "\",\"verificationMethod\":\""
    + did + "#key-1\",\"created\":\"2026-07-01T12:00:00Z\",\"seed\":\"" + seed + "\"," + mldsaKeys + "},\"intent\":" + intent
    + ",\"reversibilityClass\":\"irreversible-financial\",\"minSeconds\":600,"
    + "\"vetoAuthorities\":[\"did:web:boss.example\"],\"opensAt\":\"2026-07-01T12:00:00Z\"}");
```

### Backup, group and post-quantum keys

```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

// split a key into 3 shares; any 2 bring it back
string split = Vouch.RecoverySplitIdentity(seed, 2, 3);        // JSON array of shares
string back = Vouch.RecoveryRecoverIdentity(split, didKey);    // pass 2 or more shares

// FROST: any 2 of 3 holders sign together; nobody ever holds the whole key
JsonNode group = JsonNode.Parse(Vouch.ThresholdGenerateKey(2, 3))!;
JsonNode[] signers = group["shares"]!.AsArray().Take(2).Select(s => s!).ToArray();
string message = Convert.ToBase64String(Encoding.UTF8.GetBytes("pay invoice 42"));

var commitments = new Dictionary<string, string>();
var nonces = new Dictionary<string, string>();
foreach (JsonNode share in signers)                             // on each signer's machine
{
    JsonNode mine = JsonNode.Parse(Vouch.ThresholdCommit(share.ToJsonString()))!;
    string id = (string)share["identifier"]!;
    nonces[id] = (string)mine["nonces"]!;                       // stays with that signer
    commitments[id] = (string)mine["commitments"]!;             // sent to the others
}
string all = JsonSerializer.Serialize(commitments);
var parts = signers.ToDictionary(
    share => (string)share["identifier"]!,
    share => Vouch.ThresholdSignShare(message, share.ToJsonString(), nonces[(string)share["identifier"]!], all));
string signature = Vouch.ThresholdAggregate(message, all, JsonSerializer.Serialize(parts),
    group["group_public_key"]!.ToJsonString());                 // one ordinary Ed25519 signature

// post-quantum: Ed25519 and ML-DSA-44 as two separate proofs
string mldsa = Vouch.GenerateMldsa();
using var keys = JsonDocument.Parse(mldsa);
string mldsaSecret = keys.RootElement.GetProperty("secret_b64").GetString()!;
string mldsaPublic = keys.RootElement.GetProperty("public_b64").GetString()!;
string dual = Vouch.SignDual("{\"issuer\":\"" + didKey + "\",\"note\":\"hello\"}", seed,
    mldsaSecret, mldsaPublic, didKey + "#key-1", didKey + "#key-2", "2026-04-26T10:00:00Z");
bool both = Vouch.VerifyDual(dual, publicB64, mldsaPublic);

// SLH-DSA-SHA2-128s (in 4.4.0 the first call is Vouch.Slhdsa128Generate)
string slh = Vouch.GenerateSlhdsa128();                          // {secretKey, publicKey, publicKeyMultibase}
using var slhKeys = JsonDocument.Parse(slh);
string sig = Vouch.Slhdsa128Sign(slhKeys.RootElement.GetProperty("secretKey").GetString()!, "aGVsbG8=");
```

### Sidecar and safe fetching (new in 5.0.0)

```csharp
// the sidecar holds the key; your app asks it to sign
var sidecar = new SidecarClient("http://127.0.0.1:8877", token);
string signed = await sidecar.SignAsync("{\"action\":\"read\",\"target\":\"crm\",\"resource\":\"customers/7\"}");

// fetch a status list or DID document over https, with private addresses refused
string listJson = await VouchFetch.SafeFetchJsonAsync("https://vouch-protocol.org/.well-known/did.json");
```

### Robots, media and delivery

`VouchMedia` and `VouchTransport` are new in 5.0.0.

```csharp
using System.Text.Json.Nodes;

// robot credentials carry two proofs: the Ed25519 proof and an ML-DSA-44 proof
var mldsa = JsonNode.Parse(Vouch.GenerateMldsa())!;   // {secret_b64, public_b64, multikey}
string signer = ",\"mldsaSecretKey\":\"" + mldsa["secret_b64"] + "\",\"mldsaPublicKey\":\"" + mldsa["public_b64"] + "\"}";

// a robot's identity. attestation is its secure chip's signature over the robot's key.
string parameters = "{\"robotDid\":\"" + did + "\",\"make\":\"Acme\",\"model\":\"AR-7\",\"serial\":\"SN-1\","
    + "\"rootKind\":\"TPM\",\"rootPublicMultibase\":\"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\","
    + "\"attestation\":\"" + attestation + "\",\"validFrom\":\"2026-01-01T00:00:00Z\"" + signer;
string robot = VouchRobotics.MintRobotIdentity(seed, parameters);

// check an identity a robot shows you, with its ML-DSA key pinned; "null" means no
string subject = VouchRobotics.VerifyRobotIdentity(robotCredential, robotKey, "did:web:robot.example.com",
    "{\"mldsaKeys\":{\"did:web:robot.example.com\":\"" + robotMldsaMultikey + "\"}}");

// what the robot may do, and one action checked against it
string scope = VouchRobotics.BuildPhysicalScopeCredential(seed, "{\"issuerDid\":\"" + did + "\",\"subjectDid\":\"did:web:r\","
    + "\"maxSpeedMps\":1.5,\"allowedZones\":[\"cell-3\"],\"validFrom\":\"2026-01-01T00:00:00Z\"" + signer);
string verdict = VouchRobotics.CheckSignedPhysicalAction(scope, "{\"speedMps\":0.2,\"zone\":\"cell-3\"}",
    publicB64, did, postQuantumJson: "{\"mldsaKeys\":{\"" + did + "\":\"" + mldsa["multikey"] + "\"}}");   // {"ok":true,...}
// a credential with the Ed25519 proof alone passes only with "{\"requirePostQuantum\":false}"

// sign a file, then check it
string record = (string)VouchMedia.SignImageNative(file, seedBytes, new JsonObject
{
    ["did"] = did, ["displayName"] = "Ana",
    ["mldsaSecretKey"] = (string)mldsa["secret_b64"]!, ["mldsaPublicKey"] = (string)mldsa["public_b64"]!,
})["record"]!;
bool valid = (bool)VouchMedia.VerifyImageNative(file, record,
    new JsonObject { ["mldsaPublicKey"] = (string)mldsa["multikey"]! })["valid"]!;   // true

// wrap a message, then try each way of delivering it in turn
string wire = (string)VouchTransport.BuildEnvelope(new JsonObject
{
    ["from"] = did, ["to"] = "did:web:b.example", ["payload"] = "{\"hello\":1}",
})["wire"]!;
// Http is your class: ITransport has Name, CanRoute, ResolveAsync and SendAsync
DeliveryResult sent = await new TransportManager(new Http()).DispatchAsync(wire);
```

### Why a credential was refused (new in 5.0.0)

`Vouch.VerifyDecision` answers in JSON. `reason` says which check failed. `windowTime` is the signed end or start time of a credential that is out of date. `revokedEntry` is what your own revoked list names. `cause`, when present, says more: for an out of date credential it confirms that the signature holds, and for a grant or status list it says which proof was the problem.

```csharp
using System;
using System.Text.Json.Nodes;
using VouchProtocol.Core;

var bot = AgentIdentity.Create();
string old = bot.Sign("read", "crm", "customers/7", new SignOptions { ValidSeconds = 60 });

var ask = new JsonObject
{
    ["credential"] = old,
    ["publicKey"] = bot.Did.Substring("did:key:".Length),
    ["now"] = ProtocolTime.FormatProtocolTime(DateTimeOffset.UtcNow.AddHours(1)),
};
JsonNode late = JsonNode.Parse(Vouch.VerifyDecision(ask.ToJsonString()))!;
Console.WriteLine($"{late["reason"]} {late["windowTime"]}");

ask["now"] = ProtocolTime.FormatProtocolTime(DateTimeOffset.UtcNow);
ask["revokedList"] = "{\"version\":1,\"revoked\":[{\"did\":\"" + bot.Did + "\",\"at\":\"2026-01-01T00:00:00Z\"}]}";
JsonNode stopped = JsonNode.Parse(Vouch.VerifyDecision(ask.ToJsonString()))!;
Console.WriteLine($"{stopped["reason"]} {stopped["revokedEntry"]}");
```

### Limit how long a grant lasts, and leave things out (new in 5.0.0)

`maxGrantLifetime` refuses a grant that lasts longer than you allow. `except` cuts a part out of one rule. In `vouch-policy.json` they are `credential.maxGrantLifetime` and a rule's `except` list.

```csharp
using System;
using System.Text.Json.Nodes;
using VouchProtocol.Core;

var boss = AgentIdentity.Create();
var helper = AgentIdentity.Create();

var limited = new Rules(target: "crm", trustedRoot: boss.Did,
        sections: new JsonObject { ["credential"] = new JsonObject { ["maxGrantLifetime"] = "1h" } })
    .TrustKey(boss)
    .Allow("read", resource: "customers/**", except: new[] { "customers/vip/**" });
var door = new Guard(limited);

string shortGrant = boss.Delegate(helper.AgentLine(), "read", "crm", "customers",
    new DelegateOptions { ValidSeconds = 600 });

foreach (string name in new[] { "customers/7", "customers/vip/1" })
{
    string call = helper.Sign("read", "crm", name, new SignOptions { ParentCredential = shortGrant });
    Decision answer = door.Check(call, new Call("read", name));
    Console.WriteLine($"{name}: {answer.Allowed} {answer.Reason}");   // yes, then no
}
```

### Gemini Robotics tool calls (new in 5.0.0)

A guard checks each robot tool call that Gemini Robotics-ER 2 asks for before the tool runs: it must fit the robot's signed grant, work area and limits. A refused call never reaches the hardware, and the model gets the reason in plain words.

```csharp
using System;
using System.Text.Json.Nodes;
using VouchProtocol.Core;

// Fresh key pairs, for trying it out: an Ed25519 one and an ML-DSA-44 one.
static (byte[] Seed, string Public, byte[] MldsaSecret, byte[] MldsaPublic, JsonObject Pin) NewKey()
{
    var k = JsonNode.Parse(Vouch.GenerateEd25519())!;
    var m = JsonNode.Parse(Vouch.GenerateMldsa())!;
    byte[] mldsaPublic = Convert.FromBase64String((string)m["public_b64"]!);
    // The pin others trust this key holder by: both public keys.
    var pin = new JsonObject { ["ed25519"] = (string)k["public_b64"]!, ["mldsa"] = Multikey.EncodeMldsaPublic(mldsaPublic) };
    return (Convert.FromBase64String((string)k["seed_b64"]!), (string)k["public_b64"]!,
        Convert.FromBase64String((string)m["secret_b64"]!), mldsaPublic, pin);
}

var operatorKey = NewKey();
var robotKey = NewKey();
const string operatorDid = "did:web:operator.example", robotDid = "did:web:robot.example";

// The operator signs what this robot may do, once.
var grant = RobotTools.IssueRobotGrant(operatorDid, operatorKey.Seed, new RobotGrantOptions
{
    Robot = robotDid,
    MldsaSecretKey = operatorKey.MldsaSecret,
    MldsaPublicKey = operatorKey.MldsaPublic,
    Tools = new[] { "move_arm" },
    Area = new JsonObject { ["type"] = "box", ["minM"] = new JsonArray(0, 0, 0), ["maxM"] = new JsonArray(1, 1, 1) },
    Limits = new JsonObject { ["maxForceN"] = 20, ["maxSpeedMps"] = 0.5 },
    Valid = TimeSpan.FromHours(1),
});

var moveArm = new RobotTool(
    new JsonObject
    {
        ["name"] = "move_arm",
        ["parameters"] = new JsonObject { ["x"] = "number", ["y"] = "number", ["z"] = "number", ["speed_mps"] = "number" },
        ["robotTool"] = new JsonObject { ["force"] = 0 },
    },
    _ => "moved");

using var tools = new RobotTools(new[] { moveArm }, robotDid, robotKey.Seed, grant,
    new JsonObject { [operatorDid] = operatorKey.Pin },
    new RobotToolsOptions
    {
        MldsaSecretKey = robotKey.MldsaSecret,
        MldsaPublicKey = robotKey.MldsaPublic,
        NearHumans = () => false,
        OnRecord = line => Console.WriteLine(line),   // the record sink
    });

var arguments = new JsonObject { ["x"] = 0.2, ["y"] = 0.3, ["z"] = 0.1, ["speed_mps"] = 0.2 };
Console.WriteLine(tools.Call("move_arm", arguments).ToJsonString());   // {"output":"moved"}
```

- Every grant, signed call, approval and hand-over carries two proofs, Ed25519 and ML-DSA-44, and both must hold. So each entry in the trust map, `Approvers`, `Peers` and `StopAuthorities` is a pin: `{"ed25519": key, "mldsa": Multikey}`.
- The robot, the operator (`RobotGrantOptions`) and a peer sending a message (`RobotPeerMessage`) each give their ML-DSA key pair.
- `PostQuantum = false` is the opt-out, and it is logged: the robot signs with Ed25519 alone, and a signer pinned by its Ed25519 key alone is accepted. A pinned ML-DSA key still needs its proof.
- An emergency stop counts with its Ed25519 proof alone.
- The record sink is `OnRecord`. It gets each decision line before the tool runs. If it throws, the call is refused.
- `Declarations()` gives the Gemini function declarations to hand to the model.
- `Dispose()` (here through `using`) clears the robot's seed and ML-DSA secret key. Calls after that throw.
- Give `CheckMotorCommand` the robot's pin in `MotorCommand.RobotKey`. Its ML-DSA key is not in its DID, so this is needed for a did:key robot too.

The full guide, with approvals, stops, image points and hand-off tools, is [Gemini Robotics-ER 2 with Vouch Protocol](https://github.com/vouch-protocol/vouch/blob/main/docs/integrations/gemini-robotics.md).

## Interop

The xUnit suite includes a cross-implementation test: .NET verifies the shared
`eddsa-jcs-2022` vector and reproduces its exact `proofValue` through the native
core. A proof built here verifies in every other Vouch SDK.

## Budgets, pacing, reputation and task limits

New in 5.0.0. Give an agent a spending budget, keep its total across a restart, hold a training run to an agreed pace, score an agent from signed receipts, and limit each tool call of a task. The names match Python's, and so do the refusal words.

Start with `BudgetVerifier`, `FileLimitStore`, `PaceKeeper`, `ReputationEngine`, `Governor.CompileTask`, `TaskGrantGuard`, `IssuingEpochs`. The guide is at https://vouch-protocol.org/help/#limits-every-language

`FileLimitStore` keeps totals over a restart on Linux, macOS and Windows. The file and its folder have to be yours alone. On Windows the store reads who owns them and who may change them, and it makes a new file for your user only. If other users could change them, it refuses and shows the command that fixes it.

Also new in 5.0.0: a signed list of an operator's devices. Start with `Pacing.EnrollCensusDevice` and `Pacing.BuildCensus`.

The rest of the pacing profile is there too (new in 5.0.0): proven ordering, the pipeline bound, sequential delays, sealed concerns, registered steps, redlines, disclosure rounds, oversight, compute custody and proof of restraint. There is one `Pacing` method for each rule. Start with `Pacing.ProvePosition` or `Pacing.RegisterConcern`.
