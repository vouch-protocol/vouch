# Vouch Protocol JVM SDK (Kotlin + Java)

The JVM SDK for the Vouch Protocol (#33). It calls the canonical Rust core
(`vouch-core`) through JNA, so Android, Kotlin, and Java apps verify credentials
with the exact same bytes as every other Vouch SDK. Apache-2.0.

Android needs its own build: the jar on Maven Central has no Android libraries.

**Reference:** the public classes and methods of this package, with their doc comments, are in the [.NET, JVM and Swift reference](https://vouch-protocol.org/reference/sdks/). The policy file, refusal reasons and the other languages are in the [developer reference](https://vouch-protocol.org/reference/).

Two entry points over the same native core:

- **Java**: `com.vouchprotocol.core.Vouch` (a thin JNA wrapper over the cbindgen
  C ABI, no Kotlin runtime required).
- **Kotlin**: the generated UniFFI binding `vouch_core.kt` (bundled), for Kotlin
  callers who want native types.

## What you get

- JCS canonicalization, Ed25519, did:key/multikey
- Data Integrity proofs (`eddsa-jcs-2022`): sign + verify, with validity-window checks
- Post-quantum by default: each credential carries an Ed25519 proof and an ML-DSA proof (ML-DSA-44, or ML-DSA-65), and each check asks for both. Proof sets with SLH-DSA-SHA2-128s too, and SLH-DSA keygen, sign and verify (the earlier composite proof is refused)
- BitstringStatusList revocation checks
- `AgentIdentity.verify` decides on the Rust core. It accepts the agent's own credentials and those of issuers named with `agent.trust(did, publicKeyB64, mldsaPublicKeyB64)`; a did:key is accepted only once named, and a short-lived credential is accepted once
- `AgentIdentity` holds an identity and signs with it. Every Vouch Protocol SDK uses this name. (It is new in 5.0.0; in 4.4.0 the class is `VouchAgent`.)
- `AgentIdentity.load()` opens the identity `vouch init` saved. `AgentIdentity.fromBackend` signs with a key held in a key service.
- `Guard` decides whether a call may run, from the same `vouch-policy.json` that every other SDK reads, or from `Rules` written in Java
- The core's JSON entry points: the verifier's decision, issuance, replay identity, authority state, reasoned actions, and the robotics entry point (`call` / `callLimited`), whose log and history checks take the host's limits (64 MiB and 1,000,000 items by default, up to 1 GiB and 50,000,000)
- Robotics (`VouchRobotics`): verify a robot credential (classical or post-quantum, auto-detected), mint and verify identity, regulatory conformance, passport, and physical action checks
  The black-box head, perception segment and robot credential checks take the moment to check at (`nowIso`; leave it out for the host clock), and a robot credential from a did:key issuer needs a key or a trusted set to verify.
  Robot credentials carry two proofs by default, the Ed25519 proof and an ML-DSA-44 proof beside it. A builder's params give the signer's `mldsaSecretKey` and `mldsaPublicKey`, or `"postQuantum": false` for the Ed25519 proof alone. Each robot check has a form with a last `postQuantumJson` argument, `{"mldsaKeys": {DID: ML-DSA Multikey}, "requirePostQuantum": bool}`; null, and the form without it, keep the default rule, which asks for both proofs. `proofReference` gives the reference one record makes to another signed record.

## Install

The Java SDK is on Maven Central. It needs Java 21 or later. With Gradle:

```kotlin
// build.gradle.kts
repositories { mavenCentral() }
dependencies { implementation("io.github.vouch-protocol:vouch-core:5.1.1") }
```

With Maven:

```xml
<dependency>
  <groupId>io.github.vouch-protocol</groupId>
  <artifactId>vouch-core</artifactId>
  <version>5.1.1</version>
</dependency>
```

The native library is inside the jar for Linux (x86-64 and arm64), macOS (Intel and Apple silicon) and Windows (x86-64), so you build nothing. On Linux it needs glibc 2.34 or newer on x86-64, and 2.39 or newer on arm64. Alpine Linux is not covered.

## Build

You only need this if you are changing the SDK itself.

```
./build-native.sh     # builds the host native lib + refreshes the Kotlin binding
gradle test           # runs the JUnit suite against the native core
```

`build-native.sh` also prints the cargo-ndk commands to cross-compile the
per-ABI Android `.so` files into `src/main/jniLibs/`.

The host native library is bundled under `src/main/resources/<jna-platform>/`
(e.g. `linux-x86-64/`), so JNA loads it from the jar with no extra setup.

## Sign, verify and delegate (new in 5.0.0)

```java
import com.vouchprotocol.core.*;

public class Delegate {
    public static void main(String[] args) {
        AgentIdentity boss = AgentIdentity.create((String) null);     // you
        AgentIdentity helper = AgentIdentity.create((String) null);   // the agent you give work to

        // sign one action, then verify it
        String signed = boss.sign("read", "crm", "customers/7");
        System.out.println(boss.verify(signed));   // true

        // give the helper part of your permission; the helper signs under it. Its line
        // holds its DID and its ML-DSA key, so nobody has to pin that key
        String grant = boss.delegate(helper.agentLine(), "read", "crm", "customers");
        String underGrant = helper.sign("read", "crm", "customers/7",
            new AgentIdentity.SignOptions().parentCredential(grant));

        // check it, naming who may start the chain
        VerifyOutcome outcome = boss.verifyWithOptions(underGrant,
            new AgentIdentity.AgentVerifyOptions().trustedRoot(boss.did()).expectedResource("customers/7"));
        System.out.println(outcome.valid() ? "yes" : outcome.reason());
    }
}
```

## Sign with your own Ed25519 key

This is the low-level call, with one signature. `AgentIdentity` above signs with
both keys, which is what a guard asks for.

```java
import com.vouchprotocol.core.Vouch;

public class SignAndVerify {
    // reads one text value; use your JSON library in real code
    static String field(String json, String name) {
        return json.replaceAll(".*\"" + name + "\":\"([^\"]*)\".*", "$1");
    }

    public static void main(String[] args) {
        String kp = Vouch.generateEd25519();   // JSON {seed_b64, public_b64, multikey, did_key}
        String did = field(kp, "did_key");
        String publicB64 = field(kp, "public_b64");

        String credentialJson = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\",\"https://vouch-protocol.com/contexts/v1\"],\"type\":[\"VerifiableCredential\",\"VouchCredential\"],"
            + "\"issuer\":\"" + did + "\",\"validFrom\":\"2026-04-26T09:00:00Z\",\"validUntil\":\"2026-04-26T12:00:00Z\","
            + "\"credentialSubject\":{\"vouchVersion\":\"1.0\",\"id\":\"" + did + "\","
            + "\"intent\":{\"action\":\"read\",\"target\":\"crm\",\"resource\":\"customers/7\"}}}";
        String signed = Vouch.attachProof(credentialJson, field(kp, "seed_b64"), did + "#key-1", "2026-04-26T10:00:00Z");
        boolean ok = Vouch.verifyProof(signed, publicB64);
        System.out.println(ok);   // true
    }
}
```

Binary values are base64 strings; credentials and proofs are JSON strings.

## Guard a call (Java, new in 5.0.0)

Your server hands the guard the credential that came with a call. The guard checks who signed it, that it is for exactly this call, that the rules allow it, and that it was not used before.

```java
import com.vouchprotocol.core.*;

public class GuardACall {
    public static void main(String[] args) {
        AgentIdentity agent = AgentIdentity.create((String) null);   // the caller
        // The caller signs with two proofs, Ed25519 and ML-DSA. A did:key names only
        // the Ed25519 key, so the rules pin the caller's ML-DSA key with trustKey.
        Guard gate = new Guard(new Rules().target("crm").issuers(agent.did())
            .trustKey(agent)
            .allow("read_customer", "customers/**"));
        // to keep the rules in vouch-policy.json instead: new Guard(Policy.load())

        String credential = agent.sign("read_customer", "crm", "customers/7");   // signs this one call
        String row = gate.run(credential, new Call("read_customer", "customers/7"), () -> "customer 7");
        System.out.println(row);
    }
}
```

`run` calls your function only when the guard says yes. Otherwise it throws `RefusedException`, and its `help()` says what the caller can do next. Use `check` to get the `Decision` itself. For an MCP server, `checkToolCall(paramsJson, "customers/{id}")` takes the `params` of a `tools/call`, and the tool should run with the `arguments()` of its decision.

`trustKey(did, ed25519Multikey, mldsaMultikey)` pins a DID's keys, or `trustKey(identity)` for an identity you hold. The guard needs a did:key signer's ML-DSA key pinned to check its post-quantum proof. A DID's keys are pinned once. To accept callers who hold a grant from you, name yourself with `trustedRoot(boss.did())` and pin your own keys. A grant made with `helper.agentLine()` names the helper's keys, so they need no pin.

A guard remembers used credentials in memory. If you run several servers, give them one store that they share: `new Guard(policy, new Guard.Options().replayStore(...))`. Anything that goes wrong is a no.

The guard also takes a revocation registry, authority epochs, SPIFFE bindings and a span hook, and checks agent cards (`checkAgentCard`), OpenAI tool calls (`checkOpenAIToolCall`) and Hasura requests (`HasuraWebhook`). A card that lists the Vouch Protocol A2A extension (`Guard.A2A_EXTENSION_URI`) has its credential in that entry: see [the guide](https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md).

### Where revocations are kept, and trace spans

`RevocationRegistry` keeps the DIDs you revoke in memory, so they are gone after a restart. To keep them in Redis or a database, or to share them between servers, write your own `RevocationStore` (three methods: ask, revoke, reinstate) and give it to the registry.

`Telemetry.enable(hook)` gives your tracer one span for each `AgentIdentity` sign and verify, with the same names and fields as the Python SDK. A guard gives its own spans to its span option.

## Job cards (new in 5.0.0)

You give your agent one job. A job card says what it, and every helper it makes, may do freely, may do only so many times, and must ask you about first. You sign it once, and the guard counts every call in one place.

```java
import com.vouchprotocol.core.*;

AgentIdentity owner = AgentIdentity.create((String) null);
AgentIdentity agent = AgentIdentity.create((String) null);
MemoryJobStore store = new MemoryJobStore();

String card = owner.jobCard("Look up 20 customers", new AgentIdentity.JobCardOptions()
        .to(agent.agentLine())
        .tools("[{\"name\":\"crm_lookup\",\"arguments\":[\"customer_id\"]}]")
        .target("acme-dev")
        .store(store)
        .approve((screen, body) -> { System.out.println(screen); return true; }));   // only true signs

Guard gate = new Guard(Policy.load(), new Guard.Options().jobStore(store));     // the same store
```

- `approve` gets the card's screen and its body. Without `approve` nothing is signed, and a "no" signs nothing either.
- `MemoryJobStore` counts in this process. `FileJobStore` counts in a folder (`~/.vouch/jobs/<store>`) that every guard on the computer shares. Both are a `JobStore`.
- The agent signs each call under the card for `Job.callResource(cardId, argumentsJson)`. `Job.rule(fn, requestJson)` runs any of the core's job rules.
- A guard with no `jobStore` counts in the folder the card names. Without a store or that folder, every call under a card is refused.
- Sign your yes to a waiting call with `owner.signJobApproval(card, request)` and keep it with `store.approve(n, approval, card, null)`. `owner.signJobStop(card)` signs a stop of that card, for `store.stop(stop, card, null)`.
- Guards on several servers count one card at the vitals service it names (`vouch vitals --counter`): `new Guard.Options().jobStore(new VitalsJobStore("http://127.0.0.1:8088", vitalsDid, storeId, new RecordChecking().mldsaPublicKey(vitalsMldsaKey)))`. The service's answers have two signatures (new in 5.1.0), and `vouch vitals` prints the second key when it starts. A guard whose policy pins that key in `trust.keys` needs none here. In that call, `storeId` is the card's `countedAt.store`, or the vitals DID when the card names `countedAt.vitals`. The guard sends each signed call to the vitals service, which checks it again, counts it and signs its answer. The guard believes only that service's answer to that very call, and asks once more, right before it allows the call, whether the job was stopped. Plain http goes only to this machine; use https for any other. When the counter cannot be reached, every call under the card is refused. A call can use a slot and still be refused, when its answer comes too late or the job was stopped in between, so a limit is never passed.
- When the owner's key has an ML-DSA part, the card, the yes and the stop carry two signatures, Ed25519 and ML-DSA-44, and the guard checks both.

Helpers and calls take one line each. The agent makes a helper for some of the card's tools, the helper signs a call, and the tool's server checks it:

```java
AgentIdentity helper = agent.helper(List.of("crm_lookup"),
        new AgentIdentity.HelperOptions().parentCredential(card));      // once; helpers remember their card
String request = helper.signCall("crm_lookup", "{\"customer_id\":\"C1\"}");
Decision d = gate.checkCall(request);                                  // run the tool with d.arguments()
```

- A helper's grant and its calls carry both signatures, Ed25519 and ML-DSA. A helper gets both keys when it is made, and its grant names them. The job card names the lead's keys when you make it for `agent.agentLine()`. So a guard has to know one thing: the owner's two keys, in `trust.keys`. A card for a DID alone, or a helper made with 5.0.0, names no second key: when the guard pins the owner with both keys, it checks that agent's Ed25519 signature, and the log names the agent. When the owner is not pinned this way, the guard refuses the call. To take one signature for every call, set `requirePostQuantum` to false in the policy's `credential`, make the card for the DID alone, and use `.postQuantum(false)` on `HelperOptions` and `SignCallOptions`.

- A helper may do only what the agent may, and only the tools named. Its calls count against the card's limits with the whole family's. A helper makes helpers of its own the same way, with no card given.
- The agent keeps the card you gave it once, so its next `helper` and `signCall` need no card.
- A live pass or anything else that came with the call goes in `gate.checkCall(request, new Guard.CheckCallOptions().livePass(pass))`.
- Under `vouch job` the agent finds its card by itself (`VOUCH_GRANT`), so `agent.helper(List.of("crm_lookup"))` is enough.
- `signCall` refuses a tool that is not on the card or not in the helper's grant, before anything is signed. `checkCall` refuses a request whose arguments were changed after signing, and never throws.
- `issueReplica` gives back the copy as an `AgentIdentity` (the entry's key) with its grant (the value). The copy remembers its grant, so it signs with no parent credential.

### A helper with wrapped tools (new in 5.1.0)

Wrap your own functions once with `VouchTools.signTools`, and give it the helper. Each call is signed under the card the helper holds, and says exactly which arguments it is for:

```java
Map<String, Function<String, String>> tools = VouchTools.signTools(helper,
        Map.of("crm_lookup", (arguments, credential) -> lookUp(arguments)),   // your function
        new VouchTools.SignToolsOptions().guard(gate));
String customer = tools.get("crm_lookup").apply("{\"customer_id\":\"C1\"}");
```

`helper.call(session, "crm_lookup", arguments)` does the same for a tool on a guarded MCP server.

A call the card does not allow, or outside the helper's own grant, is not signed and does not run. Each call carries both signatures, Ed25519 and ML-DSA. A helper's do too: its grant names its ML-DSA key. `.postQuantum(false)` signs with Ed25519 alone. A grant you pass in (`parentCredential`) is used first, then the one the helper holds, then the one `VOUCH_GRANT` names. With `guard`, the guard checks and counts each call before the function runs. Leave it out when the tool's server has a guard of its own, or the call is counted twice. A tool with a guard inside another one with a guard: the same guard checks and counts the call once, and two different guards both check it, so the tool runs only when both say yes. Guards that share a job store count the call once, and guards with a store each count it in each. This holds for a call made on the same thread. A tool that calls another one on a new thread makes a new call, which is counted again.

A card counted at a vitals service (`countedAt.vitals`) needs a live session. Start it at that service, and each MCP call under the card sends its job pass and session proof by itself, and so does a wrapped tool with a `guard`: `helper.startHeartbeatsAt("http://127.0.0.1:8088")`. `jobPass` and `sessionProof` give the two for a call you send yourself. New in 5.1.0.

The tool runs with exactly the arguments that were signed. When a server lists what a tool takes, a call with an argument the tool does not take is refused. When the card's line goes by an argument, a tool that takes any argument gets only the ones it lists. One that lists none gets the ones that line names. A function you give a `guard` here is such a tool. A lead keeps the job card it made a helper under, and signs everything under it. A call outside the card does not run. To sign an ordinary call, load the lead again and use that one: it holds no card. A replica's tools sign under the replica's grant, and a call outside that grant does not run. Handing on a part of the card (`delegate`) gives back the whole chain, for the other agent to sign with. When a call the guard counted then fails, the error or the log says that it still counts.

## Check an HTTP request (new in 5.1.0)

This runs on your server, before the handler. The request must bring a credential in the `Vouch-Credential` header that names this action and this exact request. It gives the same answers as the Python and TypeScript guards, and the refusal to send back (401, 403, 413 or 503).

```java
HttpCall call = new HttpCall("POST", "https", target).header("Host", host)
        .header("Vouch-Credential", credential).body(max -> in.readNBytes(max + 1));
HttpDecision d = new HttpGuard(gate).check(call, new HttpRoute("charge"));
if (!d.allowed()) respond(d.status(), d.contentType(), d.body());
```

Add every header line the request has. Give the handler `d.requestBody()`, the bytes that were checked.

To hold a spending cap to what a request spends, name the amount and say where it is:

```java
// POST /pay/5: the path says it.
new HttpRoute("pay").amount("path:total").param("total", "5");
// POST /charge with {"total": 5}: the JSON body says it.
new HttpRoute("charge").amount("body:total");
```

A few things to know:

- Many servers stop a header at 8 KB, and a credential can be larger. So a request with a JSON body can carry it there, as `{"vouchProtocol": {"credential": {...}}, ...}`, with `livePass` and `sessionProof` beside it (new in 5.1.0). The credential then names the URL and `#sha256:` with the SHA-256 of the other members in canonical form (RFC 8785). A request that uses the body and a header is refused. On a route with its own `resource` or with `bindBody` off, the signature does not cover the body, so the guard does not look in it, and `lookedInBody()` in the answer is false: use nothing from `vouchProtocol` there. Set `.bodyCredential(true)` to take a credential from the body there too. The guard then refuses a body it cannot read whole as JSON.
- `target` is the whole path the client asked for. In a servlet, take it from `getRequestURI()`. A router that takes a prefix off, such as `/admin`, still counts: a credential for `/x` does not open `/admin/x`.
- `path:total` is a path parameter you gave with `param`, and `body:total` is a member of the JSON body. Write the place your handler reads. Plain `total` works too, and the guard then looks in the path, then in the JSON body, or in the query on a `GET`. When it reads the amount outside the path, it logs once what to write. For the query, write `query:total`, and read it from `getQueryString()`. `getParameter` looks into a form too. A request that also says the amount somewhere else, or under a name such as `Total`, `[total]` or `order.total`, is refused.
- Beside an amount in the URL, a body the guard cannot look into, such as an upload, is refused. Call `bodyHasNoAmount(true)` when the handler never takes the amount from the body.
- On a route with an amount, the query and a form may each have at most 500 parts, and a `GET` has no body. Some servers read no further than that.
- In Spring, take a path parameter with `@PathVariable`. When Spring fills an object from the request (`@ModelAttribute`), a query or form field called `id` comes before the path. So when `resource` names `{id}`, the guard reads the fields of the query, a form or an upload. It refuses a request whose `id` there differs from the path's, or with a field name it cannot read. A photo or another file in the upload is fine, as long as the whole upload fits in `credential.maxBytes` of your policy. When the handler reads the path only, call `pathOnly(true)`. The guard then does not look into them for this, and a larger upload is fine too.
- Give `body` for every request, also for a `GET`. A body that cannot be read is refused.
- A resource such as `files/{path...}` could not work. `resource` throws an `IllegalArgumentException`.

To read the caller's workload from its mTLS client certificate, build the guard with a `PeerCertificate` (below) and call `call.peerCertificate(chain)` with the chain your TLS layer verified.

## Stop an agent from code (new in 5.0.0)

Something went wrong with an agent, and you want it out now. A guard can stop it for you, and let it in again later.

```java
import com.vouchprotocol.core.*;

Guard gate = new Guard(Policy.load());
String bad = AgentIdentity.create((String) null).did();   // the DID of the agent to stop
RevokeResult done = gate.revoke(bad);   // refused from its next call on
System.out.println(done.message());
gate.unrevoke(bad);                     // let it in again
```

- `revoke` takes an agent's DID or a grant's JSON text. Text is always read that way, never as a file's name. Give a grant's file as a `Path`: `gate.revoke(Path.of("grant.json"))`. Stopping an agent also stops every grant under it.
- The change goes to your server's revoked list, the same file the terminal command `vouch revoke` changes. Every guard reads it again for each call, so the change counts at once, in every process.
- `gate.revoked()` lists who is stopped. A script with no guard calls `Revoking.revoke(what, "vouch-policy.json")`, `Revoking.unrevoke` and `Revoking.revoked`.
- The guard needs its policy in a file, or a list named in `checks.revokedList`. A policy written only in code has no list, so it throws `PolicyException`.
- Status-list slots, on the computer that gave a grant, stay with the terminal command `vouch revoke` there.

## Every decision is recorded (new in 5.0.0)

A guard writes one line for each decision, allowed or refused, before its answer goes back. The file is `vouch-audit.jsonl` next to your policy file, or in the working directory when the rules are written in code. Each line holds the time, the agent's DID, the tool or action, what it acts on, the decision, the reason for a refusal, the credential's id and the policy's id. It never holds the call's arguments or the credential. Read it with `vouch history <DID>`.

```java
import com.vouchprotocol.core.*;

Policy policy = Policy.load();
Guard gate = new Guard(policy);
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

## Heartbeats (Java)

An agent proves every interval that it is still running and still itself. A vitals service answers with a short-lived live pass the agent sends with each call.

```java
AgentIdentity agent = AgentIdentity.create((String) null);
// The service runs apart from the agent. It is told the agent's second key beforehand.
Vitals vitals = new Vitals(AgentIdentity.create((String) null), new Vitals.Options().agentKeys(agent));

// One heartbeat at a time
String livePass = vitals.check(agent.heartbeat(vitals.did()));

// Or on a timer, every 60 seconds
agent.startHeartbeats(vitals, 60, problem -> System.err.println(problem));
String latest = agent.livePass();    // null when there is no valid pass
agent.stopHeartbeats();
```

A heartbeat and a live pass each have two signatures, Ed25519 and ML-DSA (new in 5.1.0), and a check asks for both. The service takes the agent's ML-DSA key from you: `agentKeys` or `trustAgent`, with the identity, the line `agent.agentLine()` prints, or the DID and the key. It never takes it from a heartbeat. A guard checks a live pass with both of the service's keys, pinned in its policy's `trust.keys`. To work with an older version, sign with one signature (`agent.heartbeat(to, false, false)`, `new Vitals.Options().postQuantum(false)`) and accept one (`requirePostQuantum(false)`).

`check` throws `HeartbeatRefused` when the service says no; its message says why. A vitals service never gives a live pass to a heartbeat from its own DID or key. For a service somewhere else, call `agent.startHeartbeats(did, send)` with your own function that sends the heartbeat and gives back the answer, both as JSON. `HeartbeatSession` and `CanaryChain` are there when you want to run the steps yourself.

## The caller's workload (new in 5.0.0)

The guard can read the caller's SPIFFE ID from its TLS client certificate. An ID your code passes in then does not count.

```java
Guard gate = new Guard(policy, new Guard.Options()
        .spiffe(bindings)  // which workload each agent runs as
        .peerCertificate(new PeerCertificate(Map.of("example.org", caPem))));
gate.check(credential, new Call("read", resource).peerCertificate(chain));  // DER, leaf first
```

Certificates may use ECDSA P-256 or P-384 with SHA-256 or SHA-384, RSA (PKCS #1 v1.5 or PSS) of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, and ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9881). An ML-DSA certificate marked for encryption is refused too. Anything else, such as Ed25519, P-521, SHA-1 or a smaller RSA key, is refused by name.

`Guard.callResource(argumentsJson, "reports/{path}")` gives what a call must name as its resource.

## Check a credential with your agent

```java
import com.vouchprotocol.core.*;

AgentIdentity agent = AgentIdentity.create("agent.example");
agent.trust("did:web:partner.example", partnerPublicKeyB64, partnerMldsaPublicKeyB64);   // an issuer you accept

if (agent.verify(credentialJson)) {
    VouchCredentials.Credential asked = new VouchCredentials.Credential(credentialJson);
    // Now check asked.action(), asked.target() and asked.resource() against the call.
}
```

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

`AgentIdentity.verifyWith(credentialJson, publicKeyB64, mldsaPublicKeyB64)` is a smaller check. It checks the signatures and the dates under the keys you give. A credential with a post-quantum proof needs the ML-DSA key. It does not look at the issuer, at used credentials or at status lists.

### Cancelled credentials (new in 5.0.0)

An issuer can cancel a credential before it ends. It writes that in a status list, a signed file on its website, and the credential names the file. `verify` does not fetch the file. So it refuses such a credential, with the reason `status_unavailable`, unless you say one of these:

```java
import com.vouchprotocol.core.*;
import java.util.Map;

// You fetched the list. The URL is in credentialStatus.statusListCredential.
VerifyOutcome outcome = agent.verify(credentialJson, StatusCheck.lists(Map.of(url, listText)));

// Or your own code checks the status.
VerifyOutcome outcome = agent.verify(credentialJson, StatusCheck.byCaller());

if (!outcome.valid()) System.out.println(outcome.reason());
```

Fetch a list over https, and only from the website of an issuer you trust. `verify` then checks that the issuer signed the list and that it has not ended. A cancelled credential is refused with `revoked` or `suspended`. When a grant is the one that was cancelled, the reason starts with `delegation_`. A grant can name its own status list. Hand that one over too: its URL is in the grant's `credentialStatus.statusListCredential`.

`AgentIdentity.load(did, seedB64, publicKeyB64)` brings back a saved identity. The public key must be the seed's, and a did:key must be that key's own. If they are not, it throws a `AgentIdentityException`. Only a did:key is compared with the key. For any other DID, such as a did:web, it checks only that the public key is the seed's. The public key is the text the seed's key gives in base64 or base64url, with or without the "=" at the end.

## Post-quantum by default

`sign`, `delegate` and `issueReplica` put two proofs on each credential: one made with the Ed25519 key and one made with the ML-DSA key. `verify` asks for both.

A DID holds only the Ed25519 key. So when you trust an issuer, give its ML-DSA key too. The issuer reads it with `mldsaPublicKeyB64()`.

```java
server.trust(partnerDid, partnerPublicKeyB64, partnerMldsaPublicKeyB64);
```

- `AgentIdentity.create(null)` makes an ML-DSA-44 key. `AgentIdentity.create(null, 300, "mldsa65-jcs-2024")` makes an ML-DSA-65 key instead. `Vouch.generateMldsa("ML-DSA-87")` makes an ML-DSA-87 key, but nothing signs or verifies with ML-DSA-87 yet.
- To sign with the Ed25519 key alone, use `postQuantum(false)` on `SignOptions`, `DelegateOptions`, `ReplicaOptions` or `VouchTools.SignToolsOptions`, pass `false` as the last argument of `call`, `VouchFleet.enrollDevice` and `VouchMedia.bindMediaIdentity`, or set `postQuantum = false` in `RootOfTrust.BuildOptions`. An identity with no ML-DSA key, such as one loaded from an Ed25519 key alone or one whose key is held elsewhere, has to do this.
- To accept a credential with the Ed25519 proof alone, use `requirePostQuantum(false)` on `AgentVerifyOptions` or `VerifyOptions`, pass `false` as the last argument of the longest `VouchFleet.verifyDelegatedChain`, or set `requirePostQuantum = false` in `RootOfTrust.ChainOptions`. This works only while you know no ML-DSA key for that issuer. Once you know one, its proof is always needed. Pin a did:key issuer's ML-DSA key with the `mldsaKeys` map of those calls.
- Reasoned actions and escrow receipts carry the same two proofs. To sign one, give `mldsaSecretKey` and `mldsaPublicKey` beside the seed, or `"postQuantum": false`. To check one, give the signer's ML-DSA Multikey as `mldsaPublicKey` (the escrow's as `escrowMldsaPublicKey`), or `"requirePostQuantum": false` to accept the Ed25519 proof alone.
- An ML-DSA key is written as a Multikey that starts with "u". The older "z" form is refused.

## Signed records carry both signatures (new in 5.1.0)

Budgets, reputation receipts, governor records, authority states, audit heads and the other signed records carry two signatures, Ed25519 and ML-DSA, and a check asks for both. A signer with no ML-DSA key is refused: `vouch init --add-post-quantum-key` adds one. A check takes the signer's ML-DSA key from you.

```java
import com.vouchprotocol.core.*;
import java.util.Base64;

public class Receipt {
    public static void main(String[] args) {
        AgentIdentity bank = AgentIdentity.create((String) null);   // holds both keys
        String receipt = Reputation.buildStateReceipt(bank, "did:web:agent.example", "order-1", "pay", "success", true);

        // the bank's two public keys, which you got from the bank
        String ed25519 = Multikey.encodeEd25519Public(Base64.getDecoder().decode(bank.publicKeyB64()));
        String mldsa = Multikey.encodeMldsaPublic(Base64.getDecoder().decode(bank.mldsaPublicKeyB64()));
        RecordCheck check = Reputation.verifyStateReceipt(receipt, ed25519, new RecordChecking().mldsaPublicKey(mldsa));
        System.out.println(check.allowed());   // true
    }
}
```

To read a record made with 5.0.0 or older, which has one signature, pass `new RecordChecking().requirePostQuantum(false)` (in JSON requests, `"requirePostQuantum": false`).

## Audit trail, history and actions that wait (new in 5.0.0)

Keep a log where a changed or missing line shows, look back at what an agent
did, pass on a permission with limits, and make a big action wait so a person
can stop it. The answers are the same as in Python.

```java
import com.vouchprotocol.core.*;

AuditTrail trail = new AuditTrail("audit.jsonl");
trail.append("pay", "did:web:agent.example", "invoice-7", null, null, null);
System.out.println(trail.verify()); // {"ok":true, ...}
```

## Use (Kotlin / UniFFI)

With 5.1.1, Kotlin code that uses the generated binding sets `uniffi.component.vouch_core.libraryOverride` to `vouch_core_uniffi` before its first call. The next release finds it by itself. The Java API needs nothing.

```kotlin
import uniffi.vouch_core.*

// needed with 5.1.1, before the first call
System.setProperty("uniffi.component.vouch_core.libraryOverride", "vouch_core_uniffi")

val kp = generateEd25519()
val signed = sign(credentialJson, kp.seed, "${kp.didKey}#key-1", "2026-04-26T10:00:00Z")
val ok = verifyProof(signed, kp.publicKey)     // ByteArray keys, native types
```

## Trust data (new in 5.0.0)

`StatusList`, `Attenuation`, `LivePass`, `RootOfTrust`, `DidKey`, `Multikey` and `ProtocolTime` cover cancelled credential lists, the narrowing check, live passes, following an agent back to its organization, and keys and times. Each one gives the same answers as the Python SDK. Sign a status list before you publish it.

## Names shared with the other SDKs

The same thing has the same name in every Vouch Protocol SDK, and each thing has one name.

- `Vouch.verifyWithKeys(credentialJson, options)` verifies a credential with the keys you hold. The options are `publicKeyB64` (required), `mldsaPublicKeyB64`, `slhdsa128PublicKeyB64`, `now`, `clockSkewSeconds`, `trustedRoot` and `requirePostQuantum`. C++, .NET and Swift use the same option names.
- `trustedRoot` says who may start a chain of grants: one DID, a list of DIDs, or a map from DID to key. With none, or with an empty list, nobody is trusted.
- `VouchFleet.verifyDelegatedChain(credentials, trustedRoot)` takes its trusted root by position, as a map from DID to key. Its longest form also takes `mldsaKeys` (DID to ML-DSA key, base64) and `requirePostQuantum`.
- `Vouch.attachProof` (new in 5.0.0) adds one signature (Ed25519) to a finished credential.
- `Vouch.generateSlhdsa128` makes an SLH-DSA key pair.

```java
String answer = Vouch.verifyWithKeys(credentialJson,
    new VerifyOptions().publicKeyB64(publicB64).trustedRoot("did:web:yourcompany.com"));
```

There are three signatures: Ed25519, ML-DSA (ML-DSA-44 or ML-DSA-65; the key's length says which) and SLH-DSA. `verifyWithKeys` always needs the Ed25519 signature. It also needs a post-quantum signature, unless `requirePostQuantum` is false. Giving the ML-DSA key or the SLH-DSA key makes that signature required too.

## Text rules

A call that sends text holding a zero character, or half of a character pair, stops with a clear error. Text goes to the core as UTF-8 on every computer. A credential or answer is read as JSON only: a key named twice in one object is refused.

## Help for errors (new in 5.0.0)

A `Vouch.VouchException` has a `help()` method that says what to do next, in one or two plain sentences, or `null` when there is none. The error message is the same as before. `Vouch.helpFor(reason, detail)` looks up the help for a reason you already have.

When a chain of grants is refused, or a credential was already used, there is also a code: one fixed word, such as `scope_exceeds_parent`, spelled the same in every language, so your program can match on it. You find it in `code()` on `Vouch.VouchException` and in `code` on the result of `VouchFleet.verifyDelegatedChain`, and `Vouch.codeFor(reason, detail)` looks it up. It is `null` when there is none.

## Everything else, with examples

Each block needs `import com.vouchprotocol.core.*;` and the imports shown at its top. A later block may use `me`, `boss` or an identity made in an earlier one. Names a block does not declare, such as `keyService`, `mcpListTools`, `livePassJson` or `token`, stand for your own code or for what you received. `field` reads one text value from a JSON answer. `object` reads JSON text into a `Map` and `json` writes it back, with the JSON library you already use.

Version 4.4.0 has `Vouch`, `VouchAgent`, `VouchCredentials`, `VouchFleet` and `VouchRobotics`. Every other class named below is new in 5.0.0, and so are `Vouch.attachProof`, `Vouch.helpFor` and `Vouch.generateSlhdsa128`. In 4.4.0, `Vouch.attachProof` is `Vouch.sign`.

### Identities and signing (new in 5.0.0)

```java
AgentIdentity me = AgentIdentity.create("agent.example");
me.save(System.getenv("VOUCH_KEY_PASSPHRASE"));          // into your keystore
AgentIdentity again = AgentIdentity.load(me.did());      // load(): the key VOUCH_KEY names, else the only one saved

// A key that stays in a key service. You give the public key (Multikey, JWK or PEM text) and a function that signs bytes.
AgentIdentity held = AgentIdentity.fromBackend("did:web:held.example", kmsPublic, keyService);
// The ML-DSA key is not here, so it signs with the Ed25519 key alone.
String paid = held.sign("pay", "bank", "accounts/7", new AgentIdentity.SignOptions().postQuantum(false));

AgentIdentity boss = AgentIdentity.create((String) null);
AgentIdentity helper = AgentIdentity.create((String) null);

// sign with an amount
String payment = boss.sign("pay", "billing", "invoices/42",
    new AgentIdentity.SignOptions().amount(25).validSeconds(60));

// give a helper part of your permission; the helper signs under it. Its line
// holds its DID and its ML-DSA key, so nobody has to pin that key
String grant = boss.delegate(helper.agentLine(), "read", "crm", "customers",
    new AgentIdentity.DelegateOptions().validSeconds(600));
String underGrant = helper.sign("read", "crm", "customers/7",
    new AgentIdentity.SignOptions().parentCredential(grant));

// check it, naming who may start the chain
VerifyOutcome outcome = boss.verifyWithOptions(underGrant,
    new AgentIdentity.AgentVerifyOptions().trustedRoot(boss.did()).expectedResource("customers/7"));

// checks the shape and dates only, never the signature
VerifyOutcome shape = AgentIdentity.checkStructureOnly(underGrant, "customers/7");

// read the fields
VouchCredentials.Credential c = new VouchCredentials.Credential(underGrant);
System.out.println(c.action() + " " + c.resource() + " by " + c.issuer());

// sign your own JSON document
String doc = "{\"issuer\":\"" + didKey + "\",\"note\":\"hello\"}";
String created = "2026-04-26T10:00:00Z";
String proof = Vouch.buildProof(doc, seedB64, didKey + "#key-1", created);        // the proof alone
String signedDoc = Vouch.attachProof(doc, seedB64, didKey + "#key-1", created);   // the document with its proof
```

### Signing an agent card

```java
import com.vouchprotocol.core.AgentIdentity;

// The card exactly as you will serve it. Every address in it must be the agent's own.
AgentIdentity billing = AgentIdentity.create("agents.example.com");
String signed = billing.signAgentCard("{\"name\":\"Billing agent\",\"url\":\"https://agents.example.com/a2a\"}");
System.out.println(signed);
```

### Signing tool calls (new in 5.0.0)

```java
import java.util.*;
import java.util.function.*;

// MCP: you supply the two functions that talk to your MCP client.
// The server's guard publishes what to sign for each tool.
McpSession session = new McpSession(mcpListTools, mcpCallTool);
String result = me.call(session, "read", "{\"id\":\"7\"}", "crm", null);
// mcpCallTool gets r.name, r.arguments and r.meta. The signed credential is in r.meta.

// Local tools: each call is signed before your function runs.
Map<String, BiFunction<String, String, String>> tools = new LinkedHashMap<>();
tools.put("pay", (arguments, credential) -> "paid " + arguments);
Function<String, String> pay = VouchTools.signTools(me, tools, new VouchTools.SignToolsOptions()
    .target("billing").resource("invoices/{invoice}").amount("cost")).get("pay");
pay.apply("{\"invoice\":\"42\",\"cost\":10}");
```

### More guard checks (new in 5.0.0)

```java
import java.time.Instant;
import java.util.*;

AgentIdentity boss = AgentIdentity.create((String) null);   // the caller
Rules rules = new Rules().target("crm").issuers(boss.did())
    .trustKey(boss)                                        // both public keys of the caller
    .allow("read_customer", "customers/**");
RevocationRegistry registry = new RevocationRegistry();    // DIDs you revoked
registry.revoke("did:web:gone.example");

Guard.Options options = new Guard.Options()
    .replayStore(new MemoryReplayStore())            // share one store between servers
    .revocationRegistry(registry)
    .authorityEpochs(new AuthorityEpochs(authority.did()))   // grant epochs from this authority
    .lastPulse(did -> Instant.now())                 // when this agent last checked in
    .authoritySource((did, livePass) -> "{}")        // what you know about its authority
    .onSpan(span -> System.out.println(span));       // one span per decision
Guard gate = new Guard(rules, options);

Decision d = gate.check(boss.sign("read_customer", "crm", "customers/7"),
    new Call("read_customer", "customers/7"));
if (!d.allowed()) System.out.println(d.reason() + " " + d.help());

// the words are fixed, so you can match on them
if (GuardReason.NO_CREDENTIAL.equals(gate.check(null, new Call("read_customer", "customers/7")).reason())) {
    System.out.println("ask the caller to sign");
}

// the rules on their own, with no credential
Policy policy = rules.policy();
System.out.println(policy.checkRules(boss.did(), "read_customer", "crm", "customers/7", List.of()).allow());

// help text for any reason you hold
System.out.println(Vouch.helpFor(GuardReason.ALREADY_USED, null));

// only accept a call that comes from the workload the agent is bound to (`vouch bind` writes the file)
Guard meshGate = new Guard(new Rules().target("crm").issuers(bound.did()).trustKey(bound).allow("read_customer", "customers/**"),
    new Guard.Options().spiffe(SpiffeBindings.fromFile(bindingsFile).trustDomains("example.org")));
Decision fromMesh = meshGate.check(boundCredential, new Call("read_customer", "customers/7")
    .peerSpiffeId("spiffe://example.org/ns/prod/sa/agent"));     // from your mTLS connection

// a tool call an OpenAI model asked for
String toolCall = "{\"id\":\"call_1\",\"type\":\"function\",\"function\":"
    + "{\"name\":\"read_customer\",\"arguments\":\"{\\\"id\\\":\\\"7\\\"}\"}}";
Decision ai = g2.checkOpenAIToolCall(toolCall, credential, "customers/{id}", null);

// Hasura auth webhook: give it the request's headers, send back status and body
HasuraWebhook hook = new HasuraWebhook(g3, "graphql/orders", null);
HasuraWebhook.Response reply = hook.authenticate(Map.of("Vouch-Credential", List.of(hcred)));
System.out.println(reply.status() + " " + reply.body());

// an A2A agent card that carries its own credential
Decision card = g2.checkAgentCard(signedCard);
```

### Fleets, status lists and proofs

```java
import java.time.Instant;
import java.util.*;

// enroll devices, take one away
VouchFleet.DeviceRegistry devices = new VouchFleet.DeviceRegistry();
String deviceGrant = VouchFleet.enrollDevice(root, device.did(), "read", "sensors", "line-1");
devices.enroll(device.did(), deviceGrant);
String reading = device.sign("read", "sensors", "line-1/temp",
    new AgentIdentity.SignOptions().parentCredential(deviceGrant));
// both carry two proofs; a did:key names only its Ed25519 key, so the ML-DSA keys are pinned
VouchFleet.ChainResult chain = VouchFleet.verifyDelegatedChain(
    List.of(deviceGrant, reading), Map.of(root.did(), root.publicKeyB64()), null, 30, null, null, null, true, null,
    Map.of(root.did(), root.mldsaPublicKeyB64(), device.did(), device.mldsaPublicKeyB64()), true);
devices.revoke(device.did());

// does each link stay inside the one before it? A link is who, to whom, what and until when.
String window = "\"validFrom\":\"2026-04-26T09:00:00Z\",\"validUntil\":\"2026-04-26T12:00:00Z\"}";
String what = "\"intent\":{\"action\":\"read\",\"target\":\"crm\",\"resource\":\"customers\"},";
String first = "{\"issuer\":\"did:web:root\",\"subject\":\"did:web:a\"," + what + window;
String second = "{\"issuer\":\"did:web:a\",\"subject\":\"did:web:b\"," + what + window;
Attenuation.Options narrow = new Attenuation.Options();
narrow.nowIso = "2026-04-26T10:00:00Z";
Attenuation.Verdict verdict = Attenuation.validateChain(List.of(first, second), narrow);

// publish a status list, then check a credential against it
String listUrl = "https://issuer.example/status/1";
StatusList list = new StatusList(listUrl);
long slot = list.allocateIndex();
list.revoke(slot);
String unsigned = StatusList.buildStatusListCredential(issuer, list, 3600, Instant.now(), null);
String signedList = Vouch.attachProof(unsigned, seed, issuer + "#key-1", ProtocolTime.formatProtocolTime(Instant.now()));
String entry = StatusList.buildStatusListEntry(listUrl, slot);     // goes in credentialStatus
boolean cancelled = Vouch.verifyStatus(entry, signedList);

// the full check of one credential: statusListsJson maps each list's URL to the list you fetched
String answer = Vouch.checkCredentialStatus(credentialJson, statusListsJson, null, null,
    "2026-01-15T00:00:00Z", 0);       // {"reason":"status_ok",...}

// a live pass, checked with the key of the service that issued it
LivePass.Options at = new LivePass.Options();
at.at = ProtocolTime.parseProtocolTime(now);       // leave it out to use the clock
at.mldsaPublicKey = vitalsMldsaKey;                // the service's second key, "u..."
LivePass.Check live = LivePass.verify(livePassJson, vitalsKey, at);

// proof that one key signed two different things for the same step
String equivocation = Vouch.verifyEquivocationProof(proofJson, agentKey,
    new RecordChecking().mldsaPublicKey(agentMldsaKey));

// an authority state: the signed record of what a DID may do now, from an authority you trust
String request = "{\"trustedAuthorities\":" + trustedAuthoritiesJson
    + ",\"nowIso\":\"" + nowIso + "\",\"clockSkewSeconds\":30}";
String state = Vouch.verifyAuthorityStateBound(stateJson, request);     // {"valid":true,"passport":{...}}

// follow an agent back to its organization and a root you trust
String recognized = RootOfTrust.buildRecognizedIssuer(rootKey, org.did(), null, null);
String identity = RootOfTrust.buildAgentIdentityCredential(org, agent.did(), "{\"owner\":\"Acme\"}", null);
// each link carries two proofs; pin the ML-DSA keys of the root and the organization
RootOfTrust.ChainOptions pins = new RootOfTrust.ChainOptions();
pins.mldsaKeys = Map.of(rootKey.did(), rootKey.mldsaPublicKeyB64(), org.did(), org.mldsaPublicKeyB64());
RootOfTrust.ChainResult trusted = RootOfTrust.verifyIdentityChain(identity, recognized, rootKey.did(), pins);

// check a did:webvh log you downloaded
String resolved = Vouch.verifyDidWebvhLog("{\"did\":\"" + webvhDid + "\",\"log\":"
    + json(logText) + ",\"now\":\"2026-11-30T00:00:00Z\"}");

String didFromKey = DidKey.didKeyFromEd25519Public(publicBytes);
String multikey = Multikey.encodeEd25519Public(publicBytes);
String canonical = Vouch.canonicalize("{\"b\":2,\"a\":1}");       // {"a":1,"b":2}
Instant when = ProtocolTime.parseProtocolTime("2026-04-26T10:00:00Z");
```

### Records and reasons (new in 5.0.0)

```java
// Accountability and Reasoning take JSON and give JSON.
// A record is signed with both keys, so the signer holds an ML-DSA key pair too.
Map<String, Object> pq = object(Vouch.generateMldsa());      // the signer's ML-DSA key pair
String mldsa = "\"mldsaSecretKey\":\"" + pq.get("secret_b64") + "\",\"mldsaPublicKey\":\"" + pq.get("public_b64") + "\",";
String signer = "{" + mldsa + "\"did\":\"" + did + "\",\"verificationMethod\":\"" + did + "#key-1\","
    + "\"created\":\"2026-01-01T00:00:00Z\",\"seed\":\"" + seed + "\"}";

// promise an outcome now, prove it later
String committed = Accountability.commitOutcome("{\"signer\":" + signer
    + ",\"claim\":{\"price\":10},\"settlement\":{\"method\":\"oracle\",\"resolutionCriteria\":\"close\"}}");

// pass on a permission with a limit
String built = Reasoning.buildCapability("{\"signer\":" + signer
    + ",\"to\":\"did:web:helper.example\",\"attenuation\":\"{\\\"action\\\":[\\\"pay\\\"]}\","
    + "\"caveats\":[\"{\\\"id\\\":\\\"c1\\\",\\\"type\\\":\\\"value_ceiling\\\","
    + "\\\"params\\\":{\\\"field\\\":\\\"amount\\\",\\\"max\\\":100}}\"],"
    + "\"validFrom\":\"2026-01-01T00:00:00Z\",\"now\":\"2026-01-01T00:00:00Z\"}");

// link is the "document" of the answer above, as a JSON string
String request = "{\"chain\":[" + link + "],\"context\":\"{\\\"action\\\":\\\"pay\\\",\\\"amount\\\":50}\","
    + "\"rootIssuer\":\"" + did + "\",\"now\":\"2026-01-01T00:10:00Z\"}";
// a check takes both of the issuer's keys from you, never from the record
String keys = "{\"ed25519\":\"" + multikey + "\",\"mldsa\":\"" + pq.get("multikey") + "\"}";
String allowed = Reasoning.verifyCapability(request, issuer -> keys, id -> false);  // keys, revoked

// sign an action together with the reason for it
String intent = "{\"action\":\"pay\",\"target\":\"account:9911\"}";
String anchor = Vouch.reasoningRules("{\"fn\":\"evidenceAnchor\",\"claim\":\"the owner asked\","
    + "\"reference\":\"urn:msg:42\",\"evidence\":{\"text\":\"pay it\"},\"anchorType\":\"record\"}");
String why = Vouch.reasoningRules("{\"fn\":\"buildJustification\",\"intent\":" + intent
    + ",\"anchors\":[" + anchor + "]}");
String reasoned = Reasoning.signReasonedAction("{" + mldsa + "\"seed\":\"" + seed + "\",\"issuerDid\":\"" + did
    + "\",\"verificationMethod\":\"" + did + "#key-1\",\"intent\":" + intent + ",\"justification\":" + why
    + ",\"validFrom\":\"2026-07-01T12:00:00Z\",\"credentialId\":\"urn:uuid:1\"}");

// announce a big action first, so someone can veto it while it waits
String announced = Reasoning.commitIntent("{\"signer\":" + signer + ",\"intent\":" + intent
    + ",\"reversibilityClass\":\"irreversible-financial\",\"minSeconds\":600,"
    + "\"vetoAuthorities\":[\"did:web:boss.example\"],\"opensAt\":\"2026-07-01T12:00:00Z\"}");
```

### Backup, group and post-quantum keys

```java
import java.util.*;

// split a key into 3 shares; any 2 bring it back
String split = Vouch.recoverySplitIdentity(seed, 2, 3);        // JSON array of shares
String back = Vouch.recoveryRecoverIdentity(split, didKey);    // pass 2 or more shares

// FROST: any 2 of 3 holders sign together; nobody ever holds the whole key
Map<String, Object> group = object(Vouch.thresholdGenerateKey(2, 3));
List<?> shares = (List<?>) group.get("shares");
String message = Base64.getEncoder().encodeToString("pay invoice 42".getBytes());

Map<String, String> commitments = new LinkedHashMap<>();
Map<String, Object> round1 = new LinkedHashMap<>();
for (Object share : shares.subList(0, 2)) {                     // on each signer's machine
    Map<String, Object> mine = object(Vouch.thresholdCommit(json(share)));
    String id = (String) ((Map<?, ?>) share).get("identifier");
    round1.put(id, mine.get("nonces"));                         // stays with that signer
    commitments.put(id, (String) mine.get("commitments"));      // sent to the others
}
Map<String, String> parts = new LinkedHashMap<>();
for (Object share : shares.subList(0, 2)) {
    String id = (String) ((Map<?, ?>) share).get("identifier");
    parts.put(id, Vouch.thresholdSignShare(message, json(share), (String) round1.get(id), json(commitments)));
}
String signature = Vouch.thresholdAggregate(message, json(commitments), json(parts),
    json(group.get("group_public_key")));                       // one ordinary Ed25519 signature

// post-quantum: Ed25519 and ML-DSA-44 as two separate proofs
String mldsa = Vouch.generateMldsa();
String dual = Vouch.signDual("{\"issuer\":\"" + didKey + "\",\"note\":\"hello\"}", seed,
    field(mldsa, "secret_b64"), field(mldsa, "public_b64"), didKey + "#key-1", didKey + "#key-2",
    "2026-04-26T10:00:00Z");
boolean both = Vouch.verifyDual(dual, publicB64, field(mldsa, "public_b64"));

// SLH-DSA-SHA2-128s (in 4.4.0 the first call is Vouch.slhdsa128Generate)
String slh = Vouch.generateSlhdsa128();                          // {secretKey, publicKey, publicKeyMultibase}
String sig = Vouch.slhdsa128Sign("{\"secretKey\":\"" + field(slh, "secretKey") + "\",\"message\":\"aGVsbG8=\"}");
```

### Sidecar and safe fetching (new in 5.0.0)

```java
// the sidecar holds the key; your app asks it to sign
SidecarClient sidecar = new SidecarClient("http://127.0.0.1:8877", token, 5, null);
String signed = sidecar.sign("{\"action\":\"read\",\"target\":\"crm\",\"resource\":\"customers/7\"}");

// fetch a status list or DID document over https, with private addresses refused
String listJson = VouchFetch.safeFetchJson("https://vouch-protocol.org/.well-known/did.json");
```

### Robots, media and delivery

`VouchMedia` and `VouchTransport` are new in 5.0.0.

```java
import java.util.*;

// robot credentials carry two proofs: the Ed25519 proof and an ML-DSA-44 proof.
// Vouch.generateMldsa() gives {secret_b64, public_b64, multikey}; read it with your JSON library.
String signer = ",\"mldsaSecretKey\":\"" + mldsaSecret + "\",\"mldsaPublicKey\":\"" + mldsaPublic + "\"}";

// a robot's identity. attestation is its secure chip's signature over the robot's key.
String params = "{\"robotDid\":\"" + did + "\",\"make\":\"Acme\",\"model\":\"AR-7\",\"serial\":\"SN-1\","
    + "\"rootKind\":\"TPM\",\"rootPublicMultibase\":\"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\","
    + "\"attestation\":\"" + attestation + "\",\"validFrom\":\"2026-01-01T00:00:00Z\"" + signer;
String robot = VouchRobotics.mintRobotIdentity(seed, params);

// check an identity a robot shows you, with its ML-DSA key pinned; "null" means no
String subject = VouchRobotics.verifyRobotIdentity(robotCredential, robotKey, "did:web:robot.example.com",
    "{\"mldsaKeys\":{\"did:web:robot.example.com\":\"" + robotMldsaMultikey + "\"}}");

// what the robot may do, and one action checked against it
String scope = VouchRobotics.buildPhysicalScopeCredential(seed, "{\"issuerDid\":\"" + did + "\",\"subjectDid\":\"did:web:r\","
    + "\"maxSpeedMps\":1.5,\"allowedZones\":[\"cell-3\"],\"validFrom\":\"2026-01-01T00:00:00Z\"" + signer);
String verdict = VouchRobotics.checkSignedPhysicalAction(scope, "{\"speedMps\":0.2,\"zone\":\"cell-3\"}",
    publicB64, did, null, "{\"mldsaKeys\":{\"" + did + "\":\"" + mldsaMultikey + "\"}}");      // {"ok":true,...}
// a credential with the Ed25519 proof alone passes only with "{\"requirePostQuantum\":false}"

// sign a file, then check it
String record = (String) VouchMedia.signImageNative(file, seedBytes,
    Map.of("did", did, "displayName", "Ana")).get("record");
Object valid = VouchMedia.verifyImageNative(file, record).get("valid");   // true

// wrap a message, then try each way of delivering it in turn
String wire = (String) VouchTransport.buildEnvelope(Map.of(
    "from", did, "to", "did:web:b.example", "payload", "{\"hello\":1}")).get("wire");
VouchTransport.Transport http = new VouchTransport.Transport() {
    public String name() { return "http"; }
    public boolean canRoute(String to) { return true; }
    public String resolve(String to) { return "https://b.example/inbox"; }
    public String send(String message, String where) { return "ok"; }   // your HTTP post
};
VouchTransport.DeliveryResult sent = new VouchTransport.TransportManager(List.of(http)).dispatch(wire);
```

### Why a credential was refused (new in 5.0.0)

`Vouch.verifyDecision` answers in JSON. `reason` says which check failed. `windowTime` is the signed end or start time of a credential that is out of date. `revokedEntry` is what your own revoked list names. `cause`, when present, says more: for an out of date credential it confirms that the signature holds, and for a grant or status list it says which proof was the problem.

```java
import com.vouchprotocol.core.*;
import java.time.Instant;
import java.util.*;

AgentIdentity bot = AgentIdentity.create((String) null);
String old = bot.sign("read", "crm", "customers/7", new AgentIdentity.SignOptions().validSeconds(60));

Map<String, Object> ask = new LinkedHashMap<>();
ask.put("credential", old);
ask.put("publicKey", bot.did().substring("did:key:".length()));
ask.put("now", ProtocolTime.formatProtocolTime(Instant.now().plusSeconds(3600)));
String late = Vouch.verifyDecision(json(ask));       // "reason" and "windowTime"

ask.put("now", ProtocolTime.formatProtocolTime(Instant.now()));
ask.put("revokedList", "{\"version\":1,\"revoked\":[{\"did\":\"" + bot.did() + "\",\"at\":\"2026-01-01T00:00:00Z\"}]}");
String stopped = Vouch.verifyDecision(json(ask));    // "reason" and "revokedEntry"
System.out.println(late + "\n" + stopped);
```

### Limit how long a grant lasts, and leave things out (new in 5.0.0)

`maxGrantLifetime` refuses a grant that lasts longer than you allow. `except` cuts a part out of one rule. In `vouch-policy.json` they are `credential.maxGrantLifetime` and a rule's `except` list.

```java
import com.vouchprotocol.core.*;
import java.util.*;

AgentIdentity boss = AgentIdentity.create((String) null);
AgentIdentity helper = AgentIdentity.create((String) null);

Rules limited = new Rules().target("crm").trustedRoot(boss.did())
    .section("credential", Map.of("maxGrantLifetime", "1h"))
    .trustKey(boss)
    .allow("read", "customers/**", new Rules.Allow().except("customers/vip/**"));
Guard door = new Guard(limited);

String shortGrant = boss.delegate(helper.agentLine(), "read", "crm", "customers",
    new AgentIdentity.DelegateOptions().validSeconds(600));

for (String name : List.of("customers/7", "customers/vip/1")) {
    String call = helper.sign("read", "crm", name, new AgentIdentity.SignOptions().parentCredential(shortGrant));
    Decision answer = door.check(call, new Call("read", name));
    System.out.println(name + ": " + answer.allowed() + " " + answer.reason());   // yes, then no
}
```

### Gemini Robotics tool calls (new in 5.0.0)

A guard checks each robot tool call that Gemini Robotics-ER 2 asks for before the tool runs: it must fit the robot's signed grant, work area and limits. A refused call never reaches the hardware, and the model gets the reason in plain words.

```java
import com.vouchprotocol.core.*;
import java.time.Duration;
import java.util.*;

public class GuardARobot {
    // The keys come from your own key store: each party's 32-byte Ed25519 seed and
    // ML-DSA-44 key pair, and the operator's Ed25519 public key in base64.
    static void moveTheArm(String operatorDid, byte[] operatorSeed, String operatorPublicKey,
                           byte[] operatorMldsaSecret, byte[] operatorMldsaPublic,
                           String robotDid, byte[] robotSeed,
                           byte[] robotMldsaSecret, byte[] robotMldsaPublic) {
        // The operator signs what this robot may do, once.
        Map<String, Object> grant = RobotTools.issueRobotGrant(operatorDid, operatorSeed, new RobotGrantOptions()
            .robot(robotDid)
            .mldsaSecretKey(operatorMldsaSecret)
            .mldsaPublicKey(operatorMldsaPublic)
            .tools(List.of("move_arm"))
            .area(Map.of("type", "box", "minM", List.of(0, 0, 0), "maxM", List.of(1, 1, 1)))
            .limits(Map.of("maxForceN", 20, "maxSpeedMps", 0.5))
            .valid(Duration.ofHours(1)));

        RobotTool moveArm = new RobotTool(Map.of(
            "name", "move_arm",
            "parameters", Map.of("x", "number", "y", "number", "z", "number", "speed_mps", "number"),
            "robotTool", Map.of("force", 0)),
            call -> "moved");

        // The pin the robot trusts the operator by: both public keys.
        Map<String, Object> operatorPin = Map.of("ed25519", operatorPublicKey,
            "mldsa", Multikey.encodeMldsaPublic(operatorMldsaPublic));

        RobotToolsOptions options = new RobotToolsOptions()
            .mldsaSecretKey(robotMldsaSecret)
            .mldsaPublicKey(robotMldsaPublic)
            .nearHumans(() -> false)
            .onRecord(line -> System.out.println(line));   // the record sink

        try (RobotTools tools = new RobotTools(List.of(moveArm), robotDid, robotSeed, grant,
                Map.of(operatorDid, operatorPin), options)) {
            Map<String, Object> response =
                tools.call("move_arm", Map.of("x", 0.2, "y", 0.3, "z", 0.1, "speed_mps", 0.2));
            System.out.println(response);   // {output=moved}
        }
    }
}
```

- Every grant, signed call, approval and hand-over carries two proofs, Ed25519 and ML-DSA-44, and both must hold. So each entry in the trust map, `approvers`, `peers` and `stopAuthorities` is a pin: `{"ed25519": key, "mldsa": Multikey}`.
- The robot, the operator (`RobotGrantOptions`) and a peer sending a message (`robotPeerMessage`) each give their ML-DSA key pair.
- `postQuantum(false)` is the opt-out, and it is logged: the robot signs with Ed25519 alone, and a signer pinned by its Ed25519 key alone is accepted. A pinned ML-DSA key still needs its proof.
- An emergency stop counts with its Ed25519 proof alone.
- The record sink is `onRecord`. It gets each decision line before the tool runs. If it throws, the call is refused.
- `declarations()` gives the Gemini function declarations to hand to the model.
- `close()` (here through try-with-resources) wipes the guard's copy of the robot's seed and ML-DSA secret key. Calls after that throw.
- Give `checkMotorCommand` the robot's pin with `MotorCommand.robotKey(...)`. Its ML-DSA key is not in its DID, so this is needed for a did:key robot too.

The full guide, with approvals, stops, image points and hand-off tools, is [Gemini Robotics-ER 2 with Vouch Protocol](https://github.com/vouch-protocol/vouch/blob/main/docs/integrations/gemini-robotics.md).

## Verified

A standalone smoke test (`VouchSmoke`) and the JUnit suite confirm cross-impl
interop: the JVM verifies the shared `eddsa-jcs-2022` vector and reproduces its
exact `proofValue` through the native core. To run the smoke directly:

```
javac -cp lib/jna-5.14.0.jar -d build/classes src/main/java/com/vouchprotocol/core/Vouch.java src/test/java/com/vouchprotocol/core/VouchSmoke.java
java -cp build/classes:lib/jna-5.14.0.jar -Djna.library.path=$(pwd)/lib com.vouchprotocol.core.VouchSmoke
```

## Budgets, pacing, reputation and task limits

New in 5.0.0. Give an agent a spending budget, keep its total across a restart, hold a training run to an agreed pace, score an agent from signed receipts, and limit each tool call of a task. The names match Python's, and so do the refusal words.

Start with `BudgetVerifier`, `FileLimitStore`, `PaceKeeper`, `ReputationEngine`, `Governor.compileTask`, `TaskGrantGuard`, `IssuingEpochs`. The guide is at https://vouch-protocol.org/help/#limits-every-language

`FileLimitStore` keeps totals over a restart on Linux, macOS and Windows. The file and its folder have to be yours alone. On Windows the store reads who owns them and who may change them, and it makes a new file for your user only. If other users could change them, it refuses and shows the command that fixes it.

Also new in 5.0.0: a signed list of an operator's devices. Start with `Pacing.enrollCensusDevice` and `Pacing.buildCensus`.

Also new in 5.0.0: the other pacing rules, one class for each part, such as `PacingOrdering.provePosition`, `PacingPrereg.decideStepAdmission`, `PacingCustody.admitWorkload` and `PacingRestraint.attestRestraint`. Records go in and come out as JSON text.
