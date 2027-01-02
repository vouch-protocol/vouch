# @vouch-protocol-official/sdk

Official TypeScript SDK for the [Vouch Protocol](https://vouch-protocol.org).

The open standards-aligned standard for cryptographic identity and provenance of AI agents. Works in both **Browser** and **Node.js**.

**Reference:** every export of this package is in the [TypeScript API reference](https://vouch-protocol.org/reference/typescript/), and the policy file, sidecar API and refusal reasons are in the [developer reference](https://vouch-protocol.org/reference/).

## Installation

Use Node 20 or newer.

```bash
npm install @vouch-protocol-official/sdk
```

The SDK runs the protocol's rules on the Vouch Protocol Rust core, the same code every other Vouch Protocol SDK uses. The core comes as `@vouch-protocol-official/core-wasm`, a regular dependency that npm installs with the SDK. The verifier's decision, signing, delegation and grant chains, authority state and live passes all run there. The TypeScript side fetches DID documents and status lists, keeps the replay store and your keys, and gives you the TypeScript API.

In Node the core loads itself the first time you use the SDK, so there is nothing to set up. In a browser or an edge runtime, load it once before anything else. Serve `vouch_core_wasm_bg.wasm` from `@vouch-protocol-official/core-wasm` with your app and hand its bytes to `initCore`:

```typescript
import { initCore } from '@vouch-protocol-official/sdk';

const bytes = await (await fetch('/vouch_core_wasm_bg.wasm')).arrayBuffer();
initCore(bytes);
```

`initCore` also takes a compiled `WebAssembly.Module`, and calling it a second time does nothing.

## What is in the package

This package exports these complementary APIs:

1. **Cryptographic SDK** (v1.0+): issue and verify Verifiable Credentials with Data Integrity proofs (`eddsa-jcs-2022`), Multikey verification methods, and a post-quantum proof set by default (`eddsa-jcs-2022` with `mldsa44-jcs-2024` or `mldsa65-jcs-2024`, and `slhdsa128-jcs-2024` when the signer holds that key). Use for direct cryptographic agent identity.
2. **Guard**: one engine that decides whether a call may run, from a policy file, with adapters for handlers and HTTP requests.
3. **Sidecar client and launcher**: a client for the local signing sidecar, and `vouch-sidecar-ts`, which starts it. Use when the key should stay out of the agent's process.

## Quick Start: Cryptographic SDK (v1.0+)

This example uses top-level `await`, so save it as `try-vouch.mts`, or as `try-vouch.ts` in a package whose `package.json` has `"type": "module"`. In a CommonJS project, put the code inside an `async function main()` instead.

```typescript
import { Signer, Verifier, generateIdentity } from '@vouch-protocol-official/sdk';

// Generate a fresh agent identity: an Ed25519 key and an ML-DSA key
const keys = await generateIdentity('agent.example.org');

// Issue a Verifiable Credential bound to a specific intent. It carries two
// proofs by default: Ed25519 and ML-DSA (post-quantum).
const signer = Signer.fromKeypair(keys);

const credential = await signer.sign({
  intent: {
    action: 'read_database',
    target: 'users_table',
    resource: 'https://api.example.org/v1/users',
  },
});

// Verify on the receiving side, with both public keys of the agent
const result = await Verifier.verify(credential, keys.publicKeyJwk, 30, {
  mldsaPublicKey: signer.publicKeyMLDSA(),
});
if (result.valid) {
  console.log('Verified agent:', result.passport!.issuer);
  console.log('Authorized intent:', result.passport!.intent);
}
```

A verifier accepts each credential once, so verifying the same credential a second time returns `valid: false` with the reason "this credential was already used". To check one again in a demo, pass `replayStore: false` in the options: `verify(credential, key, { replayStore: false })`.

## Delegate and guard a call

One agent can hand another a smaller permission. A guard then lets a call run only when the permission covers it.

Every credential here carries two signatures, Ed25519 and ML-DSA. A did:key name holds only the Ed25519 key. So tell the guard both keys of the one at the start of the chain, with `trustKey`. Each grant names the keys of the agent it is for, when you give `delegate` that agent's `agentLine`. A company with fifty agents gives a server its own two keys, once.

(`AgentIdentity` and `Rules` are new in 6.0.0, `agentLine` in 6.1.0)

```typescript
import { AgentIdentity, Guard, Rules } from '@vouch-protocol-official/sdk';

// Two agents, kept in memory only for this example
const boss = await AgentIdentity.create(undefined, { persist: false });
const helper = await AgentIdentity.create(undefined, { persist: false });

// Delegate: the boss hands the helper a smaller permission
const grant = await boss.delegate({ action: 'read', target: 'files', resource: 'reports', to: helper.agentLine });
const credential = await helper.sign({
  action: 'read', target: 'files', resource: 'reports/q3', parentCredential: grant,
});

// Guard: only calls that start from the boss and match a rule may run
const rules = new Rules({ target: 'files', trustedRoot: boss.did })
  .trustKey(boss.did, await boss.signer.getPublicKeyMultikey(), boss.signer.publicKeyMLDSAMultikey())
  .allow('read', { resource: 'reports/**' });
const guard = new Guard(rules, { audit: false }); // leave this out to keep a record of every decision
const decision = await guard.check(credential, { action: 'read', resource: 'reports/q3' });
console.log(decision.allowed); // true
```

`decision.passport.keyNamedBy` says who named the caller's second key, when the guard has it from a grant alone. An agent that your policy names itself needs a key you pinned, or one that the company's own grant names.

### Why a check failed

A failed check says which check it was in `reason`. When the signature holds and only the time is wrong, `windowTime` gives the signed time.

(`windowTime` and `AgentIdentity` are new in 6.0.0)

```typescript
import { AgentIdentity, verify } from '@vouch-protocol-official/sdk';

const agent = await AgentIdentity.create(undefined, { persist: false });
const credential = await agent.sign({
  action: 'read', target: 'files', resource: 'reports/q3', validSeconds: 60,
});

// Check it as if an hour had passed
const later = new Date(Date.now() + 3600_000);
const result = await verify(credential, agent.publicKeyJwk, {
  now: later,
  mldsaPublicKey: agent.signer.publicKeyMLDSA(), // the second public key
});

console.log(result.valid); // false
console.log(result.reason); // which check failed
console.log(result.windowTime); // the signed end time
console.log(result.cause); // more detail for your log, when there is any
console.log(result.revokedEntry); // set when your own revoked list refused it
```

### Grant limits and exceptions

A policy can cap how long a grant may last. An `except` list leaves resources out of a rule. Rules written in code take the same limit: `new Rules({ credential: { maxGrantLifetime: '1h' } })`.

(`credential.maxGrantLifetime`, `except`, `AgentIdentity` and `Rules` are new in 6.0.0, `agentLine` in 6.1.0)

```typescript
import { AgentIdentity, Guard, policyFromObject } from '@vouch-protocol-official/sdk';

const boss = await AgentIdentity.create(undefined, { persist: false });
const helper = await AgentIdentity.create(undefined, { persist: false });

// Both public keys of an agent, the way a policy file writes them
const keysOf = async (agent: AgentIdentity) => ({
  ed25519: await agent.signer.getPublicKeyMultikey(),
  mldsa: agent.signer.publicKeyMLDSAMultikey(),
});

const guard = new Guard(policyFromObject({
  version: 1,
  target: 'files',
  trust: {
    roots: [boss.did],
    keys: { [boss.did]: await keysOf(boss) }, // the grant names the helper's
  },
  credential: { maxGrantLifetime: '1h' }, // no grant may last longer than this
  rules: [{
    did: '*',
    allow: [{ action: 'read', resource: 'reports/**', except: ['reports/private/**'] }],
  }],
}), { audit: false });

const grant = await boss.delegate({
  action: 'read', target: 'files', resource: 'reports', to: helper.agentLine, validSeconds: 600,
});
for (const resource of ['reports/q3', 'reports/private/pay']) {
  const credential = await helper.sign({ action: 'read', target: 'files', resource, parentCredential: grant });
  const decision = await guard.check(credential, { action: 'read', resource });
  console.log(resource, decision.allowed, decision.reason);
}

const long = await boss.delegate({
  action: 'read', target: 'files', resource: 'reports', to: helper.agentLine, validSeconds: 7200,
});
const credential = await helper.sign({ action: 'read', target: 'files', resource: 'reports/q3', parentCredential: long });
console.log((await guard.check(credential, { action: 'read', resource: 'reports/q3' })).reason);
```

## Verifying credentials

A verdict of valid always means a signature was checked.

```typescript
import { verify } from '@vouch-protocol-official/sdk';

// With no key, a did:web issuer's keys are read from its DID document (only
// keys listed under assertionMethod).
const r = await verify(credential, undefined, { trustedRoot: issuerDid });

// Offline, or for a did:key issuer: give both public keys you already hold.
// A did:key name holds only the first one.
const r2 = await verify(credential, issuerPublicKey, { mldsaPublicKey: issuerMldsaKey });

// A credential that carries a delegation chain needs the chain's trusted
// starting point. A bare domain means its did:web.
const r3 = await verify(credential, issuerPublicKey, {
  mldsaPublicKey: issuerMldsaKey,
  trustedRoot: 'yourcompany.com',
});
```

What the verifier checks, in order:

1. The credential's shape: the VC 2.0 context first, the `VerifiableCredential` and `VouchCredential` types, an issuer DID, a supported `vouchVersion`, a non-empty `intent.resource`, and the validity window. Every proof must be made for `assertionMethod` by a verification method of the issuer, and a proof's `created` and `expires`, when present, are checked too.
2. For a delegation chain: a chain larger than 1 MiB is refused, the trusted starting points must be known, the links must run unbroken from a trusted root to the issuer, and every grant must be bound to the grant before it (`delegation_parent_mismatch` otherwise), all before any key is looked up or any document fetched. There is no fixed depth limit; pass `maxDepth` to set one.
3. The delegation chain, from the trusted root down: every grant's signature, linkage and window, and that no step is broader than the one before it. Each DID in the chain, and the issuer at the end of it, is looked up only after the grant that names it has verified, so a DID no trusted party named is never fetched. A credential whose chain and own proof are both broken reports the chain's reason.
4. The issuer's key, then the signature. When no key can be found the answer is "no key to check the signature with". For a did:key issuer, any key you pass (directly, in trusted roots or from a resolver) must be the key the DID encodes, and a key you pinned that cannot be used is refused rather than replaced. The Ed25519 proof is always needed, and a post-quantum proof set needs every proof in it to verify: the ML-DSA proof and the SLH-DSA proof too, when it carries them. An Ed25519 proof alone is refused by default. With `requirePostQuantum: false` it is accepted, unless you pass `mldsaPublicKey` or `slhdsa128PublicKey` or the issuer's DID document publishes a post-quantum key.
5. `credentialStatus`, when present, on the credential and on every grant. The status list is fetched over https with a deadline and a size limit, its signature and issuer are checked, and any failure refuses the credential (`revoked`, `suspended` or `status_unavailable`). Pass `checkStatus: false` to turn this off.
6. Replay. Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice; long-lived ones such as badges are meant to be shown many times. A second presentation of a credential valid for 12 hours or less is refused with "this credential was already used"; `maxReplayWindowSeconds` changes the 12 hours. `verify()` keeps one in-memory store and each `Verifier` keeps its own; if you run more than one server, give them one shared store (`replayStore`, for example Redis), or pass `replayStore: false` to turn this off.

DID documents and status lists are fetched over https from public addresses only: an address that is private, loopback or link-local, and `localhost`, is refused, and on Node every address a name resolves to is checked and the connection goes to a checked one. One verification spends at most 20 seconds fetching (`maxFetchMs`).

The refusal reason is in `result.reason`. A bad `clockSkewSeconds` (anything outside 0 to 120) or a `now` that is not a valid time throws, because it is a setting to fix rather than a credential to refuse.

When a chain of grants is refused, or a credential was already used, the result also has a `code`. It is one fixed word, spelled the same in every language of Vouch Protocol, so your program can match on it:

```typescript
const again = await verify(credential, issuerPublicKey, { mldsaPublicKey: issuerMldsaKey });
if (again.code === 'nonce_replay') console.log('This credential was already used. Ask for a new one.');
```

`scope_exceeds_parent`, for example, means that a grant gives more than the grant above it. `REFUSAL_CODES` lists every code, and `codeFor(reason, detail)` gives the code of a reason you already have. When there is no `code`, match on `reason`. The result of `verifyDelegatedChain` has a `code` too, and so do the errors `SidecarError` and `AiSdkSigningRefused`.

Trusted roots come from the call (`trustedRoot`: one DID, a list of DIDs, or a map of DIDs to their keys) and nowhere else: the verifier reads no environment variable and no saved list. An empty list trusts nobody. A guard reads them from `trust.roots` in its policy file. With none given, a chained credential is refused with "the chain's starting point is not trusted".

With trusted roots named, a credential from an issuer outside them needs a delegation chain back to a root, and one without a chain is refused with `delegation_chain_required`. That way leaving the chain off never steps outside a grant. A host that applies its own chain rule can pass `chainRequiredOutsideRoots: false`; the guard does this, because it has its own chain rule. A verified result also carries `issuerKey`, the key the proof was checked against.

A did:key issuer is accepted only once you name it (as above, or by passing its key). Otherwise the answer is "the issuer is a did:key that was not pinned or listed" (`REASON_UNPINNED_DID_KEY`). Code that decides issuer trust itself passes `requirePinnedDidKey: false`.

## Signing Vercel AI SDK tools

`signAiSdkTools` signs each tool you hand to `generateText` or `streamText` (AI SDK 5 and later, an optional peer dependency):

```typescript
import { AgentIdentity, signAiSdkTools } from '@vouch-protocol-official/sdk';

const agent = await AgentIdentity.create();
const tools = signAiSdkTools({ getWeather }, { signer: agent, target: 'weather-api' });
```

`AgentIdentity` holds an identity and signs with it.

The grant does not have to be in the code. Start your program with `VOUCH_GRANT=grant.json`, and `agent.sign`, `sign`, `signAiSdkTools` and `signMastraTools` sign every call under the grant in that file. A call it does not cover does not run.

A call that cannot be signed answers the model with the reason, or throws with `onRefused: 'throw'`. `company.delegate({ ..., maxSpend: 100 })` caps what one call may spend, and `amount` then names what each call spends. The tool runs only with the credential the signer made for that very call, and gets it as `vouchCredential` in its call options. It also gets one copy of its input that cannot be changed: the one the call was signed from. The input must be plain JSON values: one that holds a class instance, a URL, a `Date`, a `Map` or `Set`, or a typed array is refused, and the tool does not run. A tool that changes its input should change a copy of it.

## Signing Mastra tools

`signMastraTools` signs the record of tools (made with `createTool`) you give a Mastra Agent. It takes the same options as `signAiSdkTools`, and `@mastra/core` is an optional peer dependency:

```typescript
import { AgentIdentity, signMastraTools } from '@vouch-protocol-official/sdk';

const me = await AgentIdentity.create();
const tools = signMastraTools({ readDay }, { signer: me, parentCredential: grant, resource: 'calendar:{user}/{day}' });
```

Each tool keeps its class, so Mastra still treats it as a Mastra tool. The tool runs only with the credential the signer made for that very call, and its context carries that credential as `vouchCredential`. The default target is `mastra:tool`.

## Traces with OpenTelemetry

`enableTelemetry(tracer)` adds spans for sign, delegate, verify, guard and live pass checks, with the same names as the Python SDK and the Go sidecar. The SDK imports nothing from OpenTelemetry; it uses the tracer you hand it:

```typescript
import { trace } from '@opentelemetry/api';
import { enableTelemetry } from '@vouch-protocol-official/sdk';

enableTelemetry(trace.getTracer('my-service'));
```

A span never carries the call's arguments, the resource, keys or proof values. A refused call's issuer is left off, unless it is exactly one of the DIDs you name with `recordRefusedIssuers`. `disableTelemetry()` turns it off. The span and attribute names are in [docs/observability/opentelemetry.md](https://github.com/vouch-protocol/vouch/blob/main/docs/observability/opentelemetry.md).

## Keys from `VOUCH_KEY`

`parseKeySpec`, `keySpec`, `loadPrivateKey`, `readKeyFile`, `keyFileText` and `signerFromVouchKey` read `VOUCH_KEY` and a key file the same way the Python SDK and the sidecar do, including the file's ML-DSA key (the `Signer` option `mldsaKey`).

## Heartbeats and a vitals service

An agent sends a signed heartbeat every interval. A vitals service checks it and gives back a live pass. A refusal says why in plain words, the same words as every other Vouch Protocol SDK.

```typescript
import { AgentIdentity, Vitals } from '@vouch-protocol-official/sdk';

// agentKeys: the service checks both of the agent's signatures, with keys you give it
const vitals = new Vitals(vitalsIdentity, { agentKeys: [agent] });
const livePass = await vitals.check(await agent.heartbeat({ to: vitals.did }));

// Or keep a fresh pass on a timer:
await agent.startHeartbeats(vitals, { every: 60 });
agent.livePass; // the latest pass
agent.stopHeartbeats();
```

A heartbeat and a live pass carry two signatures, Ed25519 and ML-DSA (new in 6.1.0). To name an agent later, use `vitals.trustAgent(agent.agentLine)`. If one side still runs an older version, say `postQuantum: false` when the newer side signs, and `requirePostQuantum: false` when it checks.

A vitals service never gives a pass to a heartbeat from its own DID or key, so an agent cannot vouch for itself. `HeartbeatSession` is the step-by-step form, and `CanaryChain` the chain of secrets that links one heartbeat to the next.

## Checking a live pass

A heartbeat vitals service gives a live agent a short-lived LivePass. `verifyLivePass` checks that vitals services you trust issued it (one, or M of N with `threshold`), that it is inside its window, and that the agent did not issue it to itself. `evaluateTrust` then tells you whether its trust, which decays from the moment it was issued, still reaches what an action needs.

```typescript
import { verifyLivePass, evaluateTrust } from '@vouch-protocol-official/sdk';

// a did:key holds only its Ed25519 key, so give the ML-DSA key the service prints when it starts
const services = { 'did:key:z6Mk...vitals': { ed25519: null, mldsa: vitalsMldsaKey } };
const verdict = verifyLivePass(live_pass, services, {
  threshold: 1,
  subjectKey: agentMultikey, // the key the agent's credential verified under
});

if (verdict.ok) {
  const { trust, passed } = evaluateTrust(live_pass, 0.5);
  console.log(trust, passed);
} else {
  console.log('refused:', verdict.reason); // for example live_pass_expired
}
```

The vitals services are a map of `{DID: {ed25519, mldsa}}`. The `ed25519` key is a Multikey, a JWK, or `null` for a did:key. A list of DIDs, or a map with the Ed25519 key alone, works with `requirePostQuantum: false`, for passes with one signature. A setting that cannot be used (a bad threshold, clock skew or key) throws a `TypeError`, because it is a setting to fix rather than a live pass to refuse. The guard runs these checks itself, together with the authority state check, for every tier that asks for a session.

`Verifier.checkStructureOnly(credential)` checks shape and dates without any signature. It never says who made a credential, so use it to reject junk early, never to trust one.

Times everywhere follow one strict grammar, `YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)`, with real calendar days and up to nine fraction digits compared at full precision. Keys and signatures are checked strictly as well: an Ed25519 key or signature point that is not canonical or has small order is refused, and ML-DSA keys use the registered multicodecs (`mldsa-44-pub` 0x1210, `mldsa-65-pub` 0x1211), written in base64url.

## Guarding a tool handler

One guard engine, `Guard`, decides every call. It reads a policy (who may call, how long a credential may live, and what each caller may do) and answers with a decision. Handlers, HTTP requests and MCP servers are thin layers over it, and they are the same checks the Python guard runs.

```typescript
import { Guard, policyFromObject, requireGuard } from '@vouch-protocol-official/sdk';

const policy = policyFromObject({
  version: 1,
  target: 'files',
  trust: {
    issuers: ['did:key:z6Mk...'],
    // The caller's two public keys. A did:web caller needs none of this.
    keys: { 'did:key:z6Mk...': { ed25519: 'z6Mk...', mldsa: 'u...' } },
  },
  rules: [{ did: 'did:key:z6Mk...', allow: [{ action: 'writeFile', resource: '**' }] }],
});

const guard = new Guard(policy);
// or: new Guard() reads ./vouch-policy.json, or the file VOUCH_POLICY names (Node only)

const writeFile = requireGuard(
  guard,
  async function writeFile(args: { path: string }) { return `wrote ${args.path}`; },
  { action: 'writeFile' },
);
await writeFile({ path: '/x', credential: signed });   // a refusal throws Refused
```

Add `resource: 'reports/{path}'` to those options to say what a call acts on, filled in from its arguments. A grant for `reports` then covers the handler, and a rule can match `reports/**`. The signature covers only what the template names, so name every argument that matters. Without it, a credential is for exactly one set of arguments.

The credential comes in the handler's `credential` argument (removed before the handler runs). Each credential must name exactly this call, come from a trusted issuer and live no longer than `credential.maxLifetime` (1 hour by default), and it is accepted once. A refusal throws `Refused`, and its `decision.reason` is one of the fixed reasons.

The answer a caller gets (`refusalPayload`, `refusalResponse`) has a `code` when its reason and detail have one, such as `nonce_replay` for a credential that was already used. For your own log, `decision.code` holds the exact code.

For HTTP, `checkRequest(guard, request, { action })` takes a web-standard `Request`, reads the `Vouch-Credential` header, or `vouchProtocol.credential` in a JSON body (for a credential larger than a header may be), binds POST, PUT and PATCH bodies (and a DELETE body) by default, with a resource of `METHOD url#sha256:<hex>` (`bindBody: false` gives `METHOD url`). With `bindBody: false` or `resource`, the signature does not cover the body, so the guard does not look in it, and `decision.lookedInBody` is false: use nothing from `vouchProtocol` there. `bodyCredential: true` takes a credential from the body there too, and the guard then refuses a body it cannot read whole as JSON. With `resource: 'reports/{name}'` and `params` (the route's path parameters: `c.req.param()` in Hono, `req.params` in Express) a grant for `reports` covers the route. `amount: 'body:total'` holds a spending cap in the caller's grant to what the request spends, here `total` in the JSON body. Write the place your handler reads: `body:total`, `path:total` (from `params`) or `query:total`. A plain `total` works too: it is read from `params`, or else from the JSON body, or from the query on a GET, and the guard logs once what to write. For an amount in the path: `checkRequest(guard, request, { action: 'pay', amount: 'path:total', params: c.req.param() })`. On a route with an amount, the query and a form may each have at most 500 fields, and a GET has no body. A request that also says it somewhere else, or under a name such as `Total`, `[total]` or `order.total`, is refused. So is one that comes with an upload, or whose body something read before the guard, when the amount is in the URL. Set `bodyHasNoAmount: true` when the handler never takes the amount from the body. `refusalResponse(decision, action)` gives the matching 401, 403, 413 or 503. `requireAll(guard, handlers)` guards a list with one replay store. For MCP servers use `@vouch-protocol-official/mcp-guard` (`guardServer`, `McpServer`). A guard throws when it is built with a policy that cannot protect anything, and the policy file's sections are described in the main README.

### Job cards (new in 6.0.0)

You give your agent one job. A job card says what the agent, and every helper it makes, may do freely, may do only so many times, and must ask you about first. You sign it once, and the guard counts every call in one place.

```ts
import { AgentIdentity, Guard, MemoryJobStore, callMcpTool } from '@vouch-protocol-official/sdk';

const store = new MemoryJobStore();
const card = await owner.jobCard('Look up 20 customers', {
  to: agent, tools: [{ name: 'crm_lookup', arguments: ['customer_id'] }], target: 'acme-dev', store,
  approve: (screen) => { console.log(screen); return true; },
});
const guard = new Guard(policy, { jobStore: store }); // the same store

// The agent calls the tool under the card. Each call signs its own arguments.
await callMcpTool(agent, client, 'crm_lookup', { customer_id: 'C1' }, { parentCredential: card });
```

- `callMcpTool` signs a call under a card for you. To sign one by hand, use `jobCallResource(cardId, arguments)` as the resource.
- `store.read()` shows the counts and the calls that wait for you. Sign your yes to one of them with `owner.signJobApproval(card, request)` and keep it with `store.approve(n, approval, card)`. `owner.signJobStop(card)` signs a stop of that card, for `store.stop(stop, card)`.
- `jobCardText`, `jobCardFromText` and `showJobCard` give the card's text and the screen the owner reads.
- When the owner's key has an ML-DSA part, the card, the yes and the stop carry two signatures, Ed25519 and ML-DSA-44, and the guard checks both.
- `agent.helper(...)` and `agent.signCall(...)` sign with both keys, Ed25519 and ML-DSA. A helper gets both when it is made, and its grant names them. The card names the lead's keys when you make it `to: agent`. So a guard has to know one thing: the owner's two keys, in `trust.keys`: `"<owner DID>": {"ed25519": "z6Mk...", "mldsa": "u..."}`. A card for a DID alone, or a helper made with an older version, names no second key: the guard refuses its calls, and its log says what to make again. To take one signature instead, set `requirePostQuantum` to false in the policy's `credential`, make the card for the DID alone, and give `postQuantum: false` to both.
- From 6.1.0, pass a helper as the `signer` of `signTools`, `signAiSdkTools` or `signMastraTools`, or call `callMcpTool(helper, ...)`, and each call is signed under the card the helper holds. Give the tool wrappers `guard` too, and it checks and counts each call before the tool runs: `signTools({ crm_lookup }, { signer: helper, guard })`. Leave `guard` out when the tool's server has a guard of its own. A tool that does not say which arguments it takes, such as a plain function in `signTools`, gets only the ones the card's line names; list the others in the `inputSchema` of `signAiSdkTools`. A lead that made helpers signs under its card, and a call outside it is refused. To sign an ordinary call on purpose, pass `signer: lead.signer`.
- When a guard refuses a credential because it trusts a did:key with no ML-DSA key pinned, its log line says so and shows the pin to add. The caller is told no more than before.

### Stop an agent from code (new in SDK 6.0.0)

Sometimes you need to stop one agent right away. Or one grant it was given. You can do it from your own code, the same way `vouch revoke` does it in the terminal:

```typescript
import { Guard, revoke } from '@vouch-protocol-official/sdk';

const guard = new Guard('vouch-policy.json');
const done = guard.revoke('did:key:z6Mk...');   // stop this agent
console.log(done.message);                      // what happened, and how to undo it
guard.unrevoke('did:key:z6Mk...');              // let it in again
guard.revoked();                                // who is stopped now
guard.revoke({ file: 'grant.json' });           // stop one grant, from its file

// In a script with no guard:
revoke('did:key:z6Mk...', { policy: 'vouch-policy.json' });
```

The change goes to the server's revoked list, the file next to the policy (or the one `checks.revokedList` names). Every guard reads that file again for each call, so the agent is refused from its next call on, in every process. To stop one grant, pass the grant itself, or its file as `{ file: path }`. Plain text is always a DID, never a file name. A grant must carry its giver's signature, so a copy someone changed is refused. The signature is checked with the keys your policy pins, so pin both of the giver's keys in `trust.keys`.

This works in Node only, because it changes a file. A guard whose policy was written in code has no file, so it needs `checks.revokedList` to name one. Two changes at the same moment never lose each other, in any language: each one holds a small lock file (`.vouch-revoked.lock`) in the folder while it works, the same one `vouch revoke` uses.

Status-list slots, which the computer that gave a grant publishes, stay with the terminal command `vouch revoke` on that computer.

### Every decision is recorded (new in SDK 6.0.0)

A guard writes one line for each decision, allowed or refused, before the answer goes back. The file is `vouch-audit.jsonl`, next to your policy file. With rules written in code and no policy file, it is in the current folder. When the guard starts, it says where, once:

```
Vouch Protocol records every decision in /srv/app/vouch-audit.jsonl. To change it, set "audit" in the policy file. To read it: vouch history <DID>.
```

Each line holds the time, the agent's DID, the action or tool, what it acts on, the decision, the reason for a refusal, the credential's id and the policy's id (a fingerprint of the policy). It never holds a call's arguments, a request body or a secret. Each line is linked to the one before it, so a changed or missing line shows. Read it with `vouch history <DID>`, or with `AuditTrail.read(guard.auditPath)`.

Change it in the policy file, or in code, where code wins:

```typescript
new Guard(policy, { audit: false });                                    // record nothing
new Guard(policy, { audit: 'logs/audit.jsonl' });                       // this file, next to the policy
const guard = new Guard(policy, { audit: { file: 'logs/audit.jsonl', required: true } });
console.log(guard.auditPath);                                           // the file, or null when off
```

The policy file takes the same: `"audit": false`, `"audit": {"file": "logs/audit.jsonl"}`, or `"audit": {"required": true}`.

If the default file cannot be written, for example in a read-only container, the guard keeps working and warns once (with `console.warn`). If a file you named cannot be written, the guard does not start. With `required: true`, a call whose line could not be written is refused with the reason `audit not written`. A required trail also waits until each line is saved to disk before the answer goes back, which is slower. Without `required`, the guard hands each line to the system, which saves it to disk soon after. Where there is no file system (a browser or an edge runtime), nothing is recorded, and naming a file there is an error.

Every guard in one program shares one writer for each file. Programs in any language can share one trail: each write holds the same lock file, `vouch-audit.jsonl.lock`. A trail of any size opens: it is read and checked a part at a time.

### The SPIFFE bridge

If your workloads already have SPIFFE identities, `SpiffeBindings` ties each agent to the workload it runs as. The agent signs a binding with `issueBinding`, which carries two proofs, Ed25519 and ML-DSA (give it `mldsaSecretKey`, or `postQuantum: false` for Ed25519 alone). The server gives the guard its bindings (`new Guard(policy, { spiffe })`, as a list or as the name of the file that `vouch bind` writes), and the guard allows a call only when the mTLS peer is the workload the verified issuer is bound to. Add `peerCertificate: { socket: req.socket, peer: new PeerSpiffe({ bundles }) }` to `checkRequest` and the guard reads the peer from the client certificate Node.js verified. It reads it only when `socket.authorized` is true, never from a header, and it needs exactly one `spiffe://` URI SAN on a non-CA certificate that chains to the trust bundle of the domain the ID names. `examples/spiffe-peer-guard.ts` runs the whole flow, and `docs/spiffe-bridge.md` in the repository explains it.

### More things a guard can check

- `checkAgentCard(guard, card)` checks the signed credential on an A2A Agent Card, and that every address in the card belongs to who signed it. A card that lists `A2A_EXTENSION_URI` in `capabilities.extensions` has its credential in that entry ([the guide](https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md)).
- `agent.signAgentCard(card)` signs a card of your own:

  ```ts
  import { AgentIdentity } from '@vouch-protocol-official/sdk';

  const agent = await AgentIdentity.create('agents.example.com', { persist: false });
  const card = await agent.signAgentCard({ name: 'Billing agent', url: 'https://agents.example.com/a2a' });
  // Serve it as it is at /.well-known/agent-card.json
  ```

- `checkToolCall(guard, toolCall, credential)` checks one tool call in the shape the OpenAI API gives it.
- `new HasuraWebhook(guard, { resource }).authenticate(headers)` gives a Hasura role to a request whose credential passes.
- `new Guard(policy, { revocationRegistry: new RevocationRegistry() })` refuses a DID that your own list, or the list its domain publishes, says is revoked.
- A call's `amount` can be a function. The guard asks it only after every other check passed.

## More features, with examples

Each block here runs on its own. Save it as a `.mts` file and run it.

### Keys held elsewhere, DIDs and saved tools

`Signer.fromBackend` signs with a key that stays in a key service. You give it the DID, the public key and a function that signs. A key held this way makes one signature, Ed25519. So you ask for `postQuantum: false` when you sign, and the checker says `requirePostQuantum: false`. `signTools` signs every call your functions make. `ed25519KeyFromDidKey` reads the key inside a did:key.

(`signTools` is new in 6.0.0)

```typescript
import * as crypto from 'node:crypto';
import { Signer, encodeEd25519Public, ed25519KeyFromDidKey, signTools, verify } from '@vouch-protocol-official/sdk';

// Stands in for your key service.
// A new key made from 32 random bytes, safe to export on Node 20.
const privateKey = crypto.createPrivateKey({
  key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), crypto.randomBytes(32)]),
  format: 'der',
  type: 'pkcs8',
});
const pair = { privateKey, publicKey: crypto.createPublicKey(privateKey) };
const raw = Buffer.from((pair.publicKey.export({ format: 'jwk' }) as { x: string }).x, 'base64url');
const did = `did:key:${encodeEd25519Public(raw)}`;

const signer = Signer.fromBackend(did, encodeEd25519Public(raw), (data) => crypto.sign(null, data, pair.privateKey));
const credential = await signer.sign({
  intent: { action: 'read', target: 'reports-api', resource: 'reports/q3' },
  postQuantum: false,
});
console.log((await verify(credential, encodeEd25519Public(raw), { requirePostQuantum: false })).valid); // true
console.log(ed25519KeyFromDidKey(did).asymmetricKeyType); // ed25519

const tools = signTools(
  { search: async (args: { q: string }) => `results for ${args.q}` },
  { signer, postQuantum: false },
);
console.log(await tools.search({ q: 'vouch' }));
```

### Guard extras, fetching and spans

`callResource` works out what a call must name as its resource. `REASONS` lists the fixed words a guard can give for a no. A live pass travels in an MCP call under `LIVE_PASS_META_KEY`. `safeFetchJson` fetches a document from the web and refuses private addresses.

(`LIVE_PASS_META_KEY` is new in 6.0.0)

```typescript
import {
  callResource, REASONS, LIVE_PASS_META_KEY, safeFetchJson,
  parseProtocolTime, enableTelemetry, disableTelemetry, Signer, generateIdentity,
} from '@vouch-protocol-official/sdk';

console.log(callResource({ number: '42' }, 'invoice/{number}')); // invoice/42
console.log(REASONS.includes('no matching rule')); // true
console.log(LIVE_PASS_META_KEY);
console.log(parseProtocolTime('2026-01-02T03:04:05Z').getUTCHours()); // 3

const refused = await safeFetchJson('https://127.0.0.1/did.json').catch((e: Error) => e.message);
console.log(typeof refused); // string: the address is private

// Hand in your OpenTelemetry tracer. This one only prints the span names.
enableTelemetry({
  startActiveSpan: (name: string, run: (span: any) => any) => {
    console.log(name);
    return run({ setAttribute() {}, setStatus() {}, recordException() {}, end() {} });
  },
} as never);
const keys = await generateIdentity('agent.example.org');
const signer = Signer.fromKeypair(keys);
await signer.sign({ intent: { action: 'read', target: 'reports-api', resource: 'reports/q3' } }); // prints vouch.sign
disableTelemetry();
```

### Cancelled credentials, fleets and authority

A `StatusList` holds one bit per credential. A `DeviceRegistry` keeps the devices you enrolled. An authority signs a statement with an epoch, and `AuthorityEpochs` keeps the highest one it has seen, so every permission given before that moment stops.

```typescript
import {
  StatusList, DeviceRegistry, AuthorityEpochs, signAuthorityState, verifyAuthorityState, generateDidKeyIdentity,
} from '@vouch-protocol-official/sdk';
import * as crypto from 'node:crypto';

const list = new StatusList({ statusListId: 'https://status.example.com/lists/1' });
const index = list.allocateIndex();
list.revoke(index);
console.log(list.isSet(index)); // true

const fleet = new DeviceRegistry();
fleet.enroll('did:web:sensor-1.example');
fleet.revoke('did:web:sensor-1.example');
console.log(fleet.activeDevices()); // []

const authority = await generateDidKeyIdentity();
const privateKey = crypto.createPrivateKey({ key: JSON.parse(authority.privateKeyJwk), format: 'jwk' });
const state = signAuthorityState(
  { issuerDid: authority.did!, authorityEpoch: 2, credentialId: 'urn:uuid:state-1', validFrom: new Date(), subjectDid: 'did:web:agent.example' },
  { privateKey, verificationMethod: `${authority.did}#${authority.did!.slice('did:key:'.length)}`,
    mldsaSecretKey: authority.additionalKeys[0].privateKey }, // the state carries two signatures
);
const mldsa = authority.additionalKeys[0].publicKey; // the authority's second public key
const now = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
console.log(verifyAuthorityState(state, authority.publicKeyJwk, now, 30, { mldsaPublicKey: mldsa }).proofValid); // true

const epochs = new AuthorityEpochs({ [authority.did!]: { ed25519: null, mldsa } }); // a did:key holds its Ed25519 key
console.log(epochs.publish(state)); // 2
```

### Proof that one key signed two versions of a session

A vitals service gives you this proof when a key was copied. Check it with the agent's two public keys: its did:key names the first, and `mldsaPublicKey` is the second. For heartbeats made with 6.0.0 or older, say `requirePostQuantum: false` in its place. Here `equivocation-proof.json` holds `{ "proof": ..., "agentKey": "did:key:...", "mldsaPublicKey": "u..." }`.

```typescript
import * as fs from 'node:fs';
import { verifyEquivocationProof } from '@vouch-protocol-official/sdk';

const { proof, agentKey, mldsaPublicKey } = JSON.parse(fs.readFileSync('equivocation-proof.json', 'utf8'));
console.log(verifyEquivocationProof(proof, agentKey, { mldsaPublicKey }));
```

### Records, outcomes and waiting

Say what you expect before an action, and sign what came of it after. A reasoned action seals the reason into the credential. A big action can wait, so a person can stop it.

(`commitOutcome`, `signReasonedAction` and `commitIntent` are new in 6.0.0)

Every signed record carries two signatures, Ed25519 and ML-DSA (new in 6.1.0): budgets, reputation receipts, decision records, outcomes, audit heads and the rest. So a signer gives its ML-DSA key pair, and a check needs both public keys (`mldsaPublicKey`). To sign with one, say `postQuantum: false`. To read a record made with 6.0.0 or older, say `requirePostQuantum: false`.

```typescript
import { generateDidKeyIdentity, decodeMultikey, commitOutcome, signReasonedAction, commitIntent } from '@vouch-protocol-official/sdk';

const keys = await generateDidKeyIdentity();
const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
const verificationMethod = `${keys.did}#${keys.did!.slice('did:key:'.length)}`;
const mldsa = keys.additionalKeys[0];
const second = { mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: decodeMultikey(mldsa.publicKey).rawKey };
const signer = { did: keys.did!, verificationMethod, seed, created: '2026-01-01T00:00:00Z', ...second };

const commit = commitOutcome({ signer, claim: { price: 10 }, settlement: { method: 'oracle', resolutionCriteria: 'close' } });
console.log(Object.keys(commit));

const intent = { action: 'pay', target: 'account:9911' };
const reasoned = signReasonedAction({
  seed, issuerDid: keys.did!, verificationMethod, intent,
  ...second,
  justification: { intent, evidenceAnchors: [], commitmentLevel: 1 },
  validFrom: '2026-01-01T00:00:00Z', credentialId: 'urn:uuid:1',
});
console.log(Object.keys(reasoned));

const waiting = commitIntent({
  signer, intent: { action: 'transfer_funds', target: 'acct:vendor-1' },
  reversibilityClass: 'irreversible-financial', minSeconds: 3600, opensAt: '2026-01-01T00:00:00Z',
});
console.log(Object.keys(waiting));
```

### Recovery, group signing and a second signature

`splitIdentity` cuts an identity into shares, and enough of them bring it back. With threshold signing, two of three members together make one normal Ed25519 signature. `signDual` adds an ML-DSA-44 signature next to the Ed25519 one.

```typescript
import * as crypto from 'node:crypto';
import {
  generateDidKeyIdentity, splitIdentity, recoverIdentity,
  thresholdGenerateKey, thresholdCommit, thresholdSignShare, thresholdAggregate,
  generateMLDSAKeyPair, signDual, verifyDualProof,
} from '@vouch-protocol-official/sdk';

const keys = await generateDidKeyIdentity();
const shares = splitIdentity(keys, { threshold: 2, shares: 3 });
console.log(recoverIdentity(shares.slice(0, 2)).did === keys.did); // true

const group = await thresholdGenerateKey(2, 3);
const [a, b] = group.shares;
const message = new TextEncoder().encode('release the build');
const [ra, rb] = [await thresholdCommit(a), await thresholdCommit(b)];
const commitments = { [a.identifier]: ra.commitments, [b.identifier]: rb.commitments };
const parts = {
  [a.identifier]: await thresholdSignShare(message, a, ra.nonces, commitments),
  [b.identifier]: await thresholdSignShare(message, b, rb.nonces, commitments),
};
console.log((await thresholdAggregate(message, commitments, parts, group.groupPublicKey)).length); // 64

// A new key made from 32 random bytes, safe to export on Node 20.
const privateKey = crypto.createPrivateKey({
  key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), crypto.randomBytes(32)]),
  format: 'der',
  type: 'pkcs8',
});
const pair = { privateKey, publicKey: crypto.createPublicKey(privateKey) };
const pq = generateMLDSAKeyPair();
const signed = signDual(
  { '@context': ['https://www.w3.org/ns/credentials/v2'], id: 'urn:uuid:2', type: ['VerifiableCredential'], issuer: keys.did },
  { ed25519PrivateKey: pair.privateKey, ed25519VerificationMethod: `${keys.did}#key-1`,
    mldsaSecretKey: pq.secretKey, mldsaVerificationMethod: `${keys.did}#key-2` },
);
console.log(verifyDualProof(signed, pair.publicKey, pq.publicKey)); // true
```

### Checking a did:webvh history

`verifyDidWebvhLog` checks every entry of a did:webvh log and gives you the current DID document. Here `webvh.json` holds `{ "did": "did:webvh:...", "log": "<the text of did.jsonl>" }`.

```typescript
import * as fs from 'node:fs';
import { verifyDidWebvhLog } from '@vouch-protocol-official/sdk';

const { did, log } = JSON.parse(fs.readFileSync('webvh.json', 'utf8'));
console.log(verifyDidWebvhLog(did, Buffer.from(log)).document.id === did);
```

### Robots, signed media and messages

(`signImageNative`, `verifyImageNative`, `buildEnvelope` and `TransportManager` are new in 6.0.0)

Robot credentials carry two proofs by default: an Ed25519 proof (`eddsa-jcs-2022`) and an ML-DSA proof (`mldsa44-jcs-2024`, under the signer's `#key-2`). So every robot builder needs a `Signer` that holds its ML-DSA key, such as `Signer.fromKeypair(await generateIdentity(...))`. A `Signer` with the Ed25519 key alone is refused, with words that say how to add the key. Pass `postQuantum: false` to sign with the Ed25519 key alone.

Every robot check requires the ML-DSA proof by default. Give it the ML-DSA keys you know in `mldsaKeys`, as `{ [did]: key }` (raw bytes or a "u" Multikey), because a DID names only its Ed25519 key. A credential with the Ed25519 proof alone is refused. `requirePostQuantum: false` lets the Ed25519 proof decide, but only for an issuer whose ML-DSA key you did not give: a known key always needs its proof, so a proof set cut down to its Ed25519 proof is still refused.

One record can point at another: a wear attestation's `prevProof`, a consent token in consent evidence, a handover in its acknowledgement. `proofReference(record)` gives that pointer. For one proof it is the proof's value. For the two proofs it is a hash over both, so changing or dropping either one breaks the link.

```typescript
import { buildRobotHeartbeat, verifyRobotHeartbeat, MotionCollector, Signer, generateIdentity } from '@vouch-protocol-official/sdk';

const robot = Signer.fromKeypair(await generateIdentity('arm-7.example.com'));
const beat = await buildRobotHeartbeat(robot, {
  sessionId: 'shift-1',
  intervalIndex: 0,
  intervalSeconds: 5,
  motionDigest: new MotionCollector({ maxSpeedMps: 1 }).digest(),
});
const keys = { [robot.getDid()]: await robot.getPublicKeyMultikey() };
const mldsaKeys = { [robot.getDid()]: robot.publicKeyMLDSA() };
console.log(verifyRobotHeartbeat(beat, keys, { mldsaKeys }).ok); // true
console.log(verifyRobotHeartbeat(beat, keys).ok); // false: no ML-DSA key known
```

```typescript
import * as crypto from 'node:crypto';
import {
  Signer, generateDidKeyIdentity, mintRobotIdentity, SoftwareRootOfTrust,
  signImageNative, verifyImageNative, buildEnvelope, TransportManager,
} from '@vouch-protocol-official/sdk';

const keys = await generateDidKeyIdentity();
const robot = Signer.fromKeypair(keys); // holds the Ed25519 and the ML-DSA key
const identity = await mintRobotIdentity(robot, new SoftwareRootOfTrust(), {
  make: 'Acme', model: 'Arm-7', serial: 'SN-1',
});
console.log((identity.type as string[]).length > 0); // true
console.log((identity.proof as unknown[]).length); // 2: Ed25519 and ML-DSA

const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url');
const photo = new TextEncoder().encode('pretend these are image bytes');
const signed = signImageNative(photo, seed, { did: keys.did!, displayName: 'Camera' });
console.log(verifyImageNative(photo, signed.record).valid); // true

const { wire } = buildEnvelope({ from: 'did:web:a.example.com', to: 'did:web:b.example.com', payload: '{"hello":1}' });
const http = { name: 'http', canRoute: () => true, resolve: () => 'https://b.example.com/inbox', send: () => 'ok' };
console.log((await new TransportManager([http]).dispatch(wire)).transport); // http
```

## Sidecar client

```typescript
import { SidecarClient } from '@vouch-protocol-official/sdk';

const sidecar = new SidecarClient();     // http://127.0.0.1:8877
const credential = await sidecar.sign({
  action: 'read_database',
  target: 'users_table',
  resource: 'https://api.example.org/v1/users',
});
```

The client reads its token from the `token` option, then `VOUCH_SIDECAR_TOKEN`, then (in Node.js) the file `~/.vouch/sidecar-token` the sidecar writes when browser origins are allowed. Over plain http it sends the token only to a nearby sidecar: this machine (127.0.0.1, ::1 or localhost), a private address such as 10.0.0.5, or a one-word service name such as `vouch-sidecar`. Give a sidecar anywhere else an https address. The saved file goes to this machine only. Pass `token: ''` to send none. It follows no redirect, and it does not use an answer larger than 4 MiB. In Node.js it uses no proxy from the environment (such as `http_proxy`), and it skips a proxy the app set for Node's global agents or for `fetch`. The wait counts for the whole call, from the name lookup to the end of the answer, and `timeoutSeconds: Infinity` means no time limit. An answer that stops before its end is not used. `sign` takes `validSeconds`, `parentCredential` (a grant, or a grant chain, root first), `reputationScore`, `credentialStatus` and `postQuantum`. By default the credential carries a proof set: Ed25519 and ML-DSA, and SLH-DSA too when the sidecar's identity has that key. `postQuantum: false` asks for the Ed25519 signature alone. The client waits `timeoutSeconds` for an answer (10 by default). A refusal throws `SidecarError` with the status and the reason. `delegationLinks(parentCredential, intent, agentDid)` builds the same delegation links the sidecar does, for a keyless agent.

## Hybrid Post-Quantum Profile

Vouch Protocol is post-quantum by default. `sign` and `delegate` put a proof set on each credential: separate Data Integrity proofs over the same canonical bytes, one for each signature. That is an `eddsa-jcs-2022` proof (Ed25519) and an ML-DSA proof of the key's level: `mldsa44-jcs-2024` (ML-DSA-44, the default) or `mldsa65-jcs-2024` (ML-DSA-65, which hashes with SHA-384 as the W3C draft says). A `Signer` given `slhdsa128SecretKey` adds an `slhdsa128-jcs-2024` proof (SLH-DSA, FIPS 205) as a third, and `postQuantumSuites` chooses the post-quantum proofs by name. Each proof verifies on its own, and a verifier accepts the credential only when every proof in the set does. `attachProofSet` adds the same proofs to a credential you built yourself.

Every verifier requires the post-quantum proof by default. `requirePostQuantum: false` accepts a credential with the Ed25519 proof alone, unless the issuer's ML-DSA key is known (given, looked up, pinned in the policy file, or published in its DID document): a known key always asks for its proof. `postQuantum: false` signs with the Ed25519 proof alone.

`mldsa87-jcs-2024` is refused for now: the W3C draft does not define it yet. The earlier composite `hybrid-eddsa-mldsa44-jcs-2026` proof is refused by every verifier.

```typescript
import { AgentIdentity, verify } from '@vouch-protocol-official/sdk';

// A new identity holds an ML-DSA-44 key from the start.
// Pass { postQuantumSuite: 'mldsa65-jcs-2024' } for ML-DSA-65.
const agent = await AgentIdentity.create(undefined, { persist: false });
const credential = await agent.sign({
  intent: {
    action: 'read_database',
    target: 'users_table',
    resource: 'https://api.example.org/v1/users',
  },
});

// A did:key carries only the Ed25519 key, so hand the verifier the ML-DSA key
// too. A did:web DID lists it in its DID document, and the verifier finds it there.
const result = await verify(credential, agent.publicKeyJwk, {
  mldsaPublicKey: agent.signer.publicKeyMLDSA(),
});
```

Without the ML-DSA key the answer is not valid, with the reason "missing ML-DSA key". A signer never makes up a key on the spot, since no verifier could know it. A `Signer` with no ML-DSA key refuses to sign by default and says how to add one: `vouch init --add-post-quantum-key`, or sign with `postQuantum: false`. Give a `Signer` its saved key with `mldsaKey`, or open the identity: `const agent = await AgentIdentity.fromStore(did, store)`, then `agent.sign(...)`. `Signer.fromKeypair(await store.load(did))` uses the saved keys too.

ML-DSA and SLH-DSA public keys are written in base64url (`u...`), as the W3C draft writes them. A key written in base58btc (`z...`) is refused with "ML-DSA and SLH-DSA keys are now written in base64url (u), as in the W3C draft". The Python SDK takes the same key as `mldsa_public_key=`.

See the full implementation guide at [docs/hybrid-pq-implementation-guide.md](https://github.com/vouch-protocol/vouch/blob/main/docs/hybrid-pq-implementation-guide.md).

## Audit trail, history and actions that wait

Keep a log where a changed or missing line shows, look back at what an agent
did, pass on a permission with limits, and make a big action wait so a person
can stop it. The answers are the same as in Python.

```ts
import { AuditTrail, checkExecution, verifyCapability } from '@vouch-protocol-official/sdk';

const trail = new AuditTrail('audit.jsonl');
trail.append({ action: 'pay', actor: 'did:web:agent.example', resource: 'invoice-7' });
console.log(trail.verify().ok); // true
```

Writers take turns: each append holds a lock file next to the trail,
`audit.jsonl.lock`, and removes it when done. Python and every other SDK take
the same file, so writers in different languages can share one trail. A lock
left by another computer stops the writer at once and says which program holds
it. Containers that share a computer name but not process numbers cannot tell
whose lock it is, so give each trail one writer process, or keep its writers in
one container.
Node has no system file lock to fall back on, so two Node programs that write
the same trail should share one writer process.

`VERSION` is the version of this package, the same as in its `package.json`.

## Saved identities

`EncryptedFileKeyStore` keeps identities in `~/.vouch/keys`, in the same files `vouch init` writes. An identity made by `vouch init` opens here, and one saved here opens in `vouch init`, `vouch sidecar` and the Go sidecar. Each file holds the Ed25519 key and, when the identity has one, its ML-DSA key (ML-DSA-44 or ML-DSA-65) in the `#key-2` slot. With a passphrase, both private keys are sealed with scrypt and ChaCha20-Poly1305.

```typescript
import { EncryptedFileKeyStore, WrongPasswordError } from '@vouch-protocol-official/sdk';

const store = new EncryptedFileKeyStore({ password: process.env.VOUCH_KEY_PASSPHRASE });
const identity = await store.load('did:web:agent.example.com');
identity.additionalKeys; // [{ id: '#key-2', alg: 'ML-DSA-44', publicKey, privateKey }]
```

The store creates new identity files and never replaces or changes one that is already saved. Saving an identity that is already saved changes nothing, and `AgentIdentity.create('agent.example', { password })` keeps and loads the identity it saved on an earlier run, as `vouch init` keeps an existing identity. To add a post-quantum key to a saved identity, run `vouch init --did <your DID> --add-post-quantum-key`.

The store reads identity files by the same rules as the Python and Go readers: a regular file of at most 1 MiB, holding UTF-8 JSON whose stated public key matches its private key. The JSON must be strict: no repeated member names, no NaN or Infinity, no number longer than 4300 digits, and no nesting deeper than 64 levels.

Identities saved by earlier releases of this store still open here. To use one with `vouch init` or a sidecar, convert it once; the key and the passphrase stay the same:

```typescript
await new EncryptedFileKeyStore({ password: process.env.VOUCH_KEY_PASSPHRASE }).migrate('did:web:agent.example.com');
```

The store tells the cases apart with typed errors: `IdentityLockedError` (a passphrase is needed), `WrongPasswordError` (the passphrase is wrong, or one was given for an identity that is not locked), `IdentityDamagedError` (the file was changed or is broken; nothing is replaced on its own) and `IdentityNotFoundError`. Saving a different identity under a name already in use throws `IdentityExistsError`.

A few more methods answer without opening a key:

- `identities()` lists the saved identities, each with its `did`, whether it is `locked`, its `layout` (`current`, or `earlier` for files from earlier releases of this store) and its `file`.
- `isLocked(did)` says whether an identity is locked with a passphrase.
- `getPublicKey(did)` gives the saved public key JWK, or `null` when the store does not hold that identity in the current layout.
- `filename(did)` gives the file an identity is saved under.

`ensurePostQuantumKey(did)` loads an identity and throws when it has no saved post-quantum key, with the `vouch init --did <your DID> --add-post-quantum-key` advice. `delete(did)` removes the file saved under that name, a damaged one included, and refuses a folder or a readable file that names another DID. A loaded identity carries `additionalKeys` (such as its ML-DSA key in `#key-2`) and `otherKeys` (rows of key types this release does not know, kept so that saving the identity again carries them through).

## Signing sidecar

The signing sidecar is one Go program, `vouch-sidecar`. It holds the agent's signing key in its own process, so the model that asks for signatures never has the key. This package ships `vouch-sidecar-ts`, a launcher that finds the Go binary and runs it with the flags you give, forwards Ctrl-C and `SIGTERM`, and exits with its status.

```bash
npx vouch-sidecar-ts --policy vouch-policy.json        # the identity `vouch init` saved
npx vouch-sidecar-ts --policy vouch-policy.json --key ./agent-key.json
npx vouch-sidecar-ts --policy vouch-policy.json --did did:web:localhost --key ephemeral   # a throwaway key for local testing
```

The launcher looks for the binary at `VOUCH_SIDECAR_BIN`, then `vouch-sidecar` on the PATH, then the download cache `~/.vouch/bin`, then `$GOBIN`, `$GOPATH/bin` and `~/go/bin`. With none found it downloads the ready-made binary for your platform from the sidecar's GitHub release and keeps it in `~/.vouch/bin`. This package carries the SHA-256 of each binary for the sidecar version it uses, and the download must match that hash and the release's `SHA256SUMS`; for another version (`VOUCH_SIDECAR_VERSION`) it must match `SHA256SUMS`. A binary that does not match is deleted and never run. `VOUCH_SIDECAR_RELEASES` points at a mirror (https only), and `VOUCH_SIDECAR_NO_DOWNLOAD=1` turns the download off: the launcher then prints how to get a binary and exits with 127. Other ways to get the binary:

```bash
# a sidecar-v* release: vouch-sidecar-<os>-<arch> and SHA256SUMS, from
#   https://github.com/vouch-protocol/vouch/releases
docker run ghcr.io/vouch-protocol/sidecar:latest        # the container image
cd go-sidecar && bash build-native.sh && go build ./cmd/vouch-sidecar   # from source: Rust, Go and a C compiler
```

The sidecar will not start without a policy file (`--policy`, or `VOUCH_POLICY`, or `./vouch-policy.json`; `vouch policy init --signer --action ACTION` writes one). The policy's `rules` say what the sidecar may sign for its own DID (a `"*"` rule is for the callers `trust` accepts, and counts for the sidecar when it is one of them or signs under a grant that starts at a root), its `signing` section sets the validity window (5 minutes by default; a longer limit, up to 12 hours, is set with `maxValidity`), the post-quantum proof and consent, and its `network` section sets the browser origins and host names it answers. Which key it signs with:

- By default, the identity `vouch init` saved in `~/.vouch/keys`: the only one there, or the one you name with `--did` (or `VOUCH_DID`).
- `--key` (or `VOUCH_KEY`) names a Multikey key file, `kms:aws:<key>`, `kms:gcp:<key version>`, the key itself, or `ephemeral`. A key file from an earlier release is converted once with `vouch keys convert`.
- A locked identity opens with `VOUCH_KEY_PASSPHRASE`.

### Endpoints

| Endpoint | What it returns |
| --- | --- |
| `POST /sign` | a Verifiable Credential for the intent, with an `eddsa-jcs-2022` proof |
| `POST /sign/hybrid` | the same, with the post-quantum proof set |
| `POST /sign/content` | a signature over page content, for a web page or a browser extension (only with `signing.consent` on) |
| `GET /health` | readiness, the DID, the key source, the validity settings and the last signature time |
| `GET /did` | the DID and its verification method |
| `GET /pubkey` | the public keys as Multikeys |
| `GET /.well-known/did.json` | the DID document for the signing key |

A signing request names the intent, and may say how long the credential should last:

```bash
curl -s http://127.0.0.1:8877/sign -H 'Content-Type: application/json' \
  -d '{"intent": {"action": "read.file", "target": "report", "resource": "https://api.example.com/r/1"}, "validSeconds": 120}'
```

`reputationScore`, `parentCredential` and `credentialStatus` may be added too. `validSeconds` must be a whole number above zero when given, and leaving it out means the default. A request with a field the sidecar does not know is a `400` that names the field, and so is a request that holds a number beyond plus or minus 9007199254740991 (2^53-1), text that is not valid Unicode, objects or lists nested more than 64 levels deep, or an object that repeats a member name. The sidecar builds the credential itself, and its dates always come from its own clock.

### Settings that keep it safe

- It listens on `127.0.0.1` and answers only requests that name a local host (or the hosts `network.allowedHosts` lists), which stops a web page from reaching it through a host name pointed at your machine.
- To listen on another address (`--host`, or `VOUCH_SIDECAR_HOST`), set `VOUCH_SIDECAR_TOKEN`. The signing endpoints then need `Authorization: Bearer <token>`.
- Browser origins are listed in `network.allowedOrigins`. A request from any other origin is a `403`, and every browser request needs the token.
- Request bodies are limited to 1 MiB.
- Logs are JSON lines on standard output. They name the action and the credential ID, and never carry a key, the token or the request body. `--verbose` logs every request.

### Post-quantum signing

`signing.hybrid` (on by default) signs with the identity's saved ML-DSA key from its `#key-2` slot, so the same key signs on every run and the published DID document stays true. When the identity has no saved post-quantum key, the sidecar does not start, and the message says to run `vouch init --did <your DID> --add-post-quantum-key`, which keeps your key and adds the post-quantum one.

## What's exported

- `Signer`, `Verifier`, `generateIdentity`, credential issuance and verification (v1.0+)
- `buildVouchCredential`, `VouchCredential`, `Intent`, `DelegationLink`, credential construction primitives
- `canonicalize`, `canonicalizeToString`, RFC 8785 JCS canonicalization
- `encodeEd25519Public`, `encodeMLDSAPublic`, `decodeMultikey`, `multikeyAlgorithm`, Multikey verification methods
- `verify`, `verifyDelegationChain`, `MemoryReplayStore`, `normalizeRoot`, verification with delegation chains, trusted roots and replay protection
- `verifyLivePass`, `evaluateTrust`, LivePass checks (one vitals service or M of N) and decayed trust, with the types `TrustedVitals`, `VerifyLivePassOptions`, `LivePassVerdict` and `SessionTrustEvaluation`
- `initCore`, loads the Rust core from `.wasm` bytes in a browser or edge runtime (Node loads it on first use)
- `grantDigest`, `grantChain`, `GrantDigestError`, flat delegation chains: a sub-grant names the grant it was made under by digest (`parentGrantDigest`), and its delegatee is handed the grant chain (a list of grants, root first) to pass as `parentCredential`
- `verifyStatus`, `verifyCredentialStatus`, `decodeBitstring`, BitstringStatusList checks
- `parseProtocolTimeNs`, `windowState`, `checkClockSkew`, the one protocol time grammar
- `buildProof`, `verifyProof`, `eddsa-jcs-2022` Data Integrity primitives (write a whole number past 64 bits, such as an amount in wei, as text)
- `buildProofSet`, `signProofSet`, `verifyProofSet`, `buildDualProof`, `verifyDualProof`, `generateMLDSAKeyPair`, `generateSLHDSA128KeyPair`, `slhdsa128Sign`, `slhdsa128Verify`, post-quantum proof set primitives
- `MemoryKeyStore`, `EncryptedFileKeyStore`, `openKeystore`, saved identities, with the errors `IdentityError`, `IdentityLockedError`, `WrongPasswordError`, `IdentityDamagedError`, `IdentityExistsError` and `IdentityNotFoundError`
- `splitIdentity`, `recoverIdentity`, `splitSecret`, `combineShares`, recovery shares, and `RECOVERY_SHARE_PREFIX` (`vouch-recovery-2:`, the text every share starts with)
- `Guard`, `policyFromObject`, `loadPolicy`, `requireGuard`, `requireAll`, `checkRequest`, `refusalResponse`, `Refused`, the guard engine and its adapters
- `helpFor`, `helpForMessage`, `helpForGroup`, `codeFor`, `REFUSAL_CODES`, what to do next after a refusal, and its fixed code
- `SidecarClient`, `SidecarError`, `delegationLinks`, the sidecar client
- `attestDecision`, `attestDecisionsFromLog`, signed records of Amnesia decisions, imported from `@vouch-protocol-official/sdk/integrations/amnesia`

## License

Apache-2.0. See [LICENSE](https://github.com/vouch-protocol/vouch/blob/main/LICENSE) in the monorepo.

## Documentation

- specification draft: https://vouch-protocol.com/specs/SPEC/
- Hybrid Post-Quantum Implementation Guide: https://github.com/vouch-protocol/vouch/blob/main/docs/hybrid-pq-implementation-guide.md
- Defensive Prior Art Disclosures (CC0): https://github.com/vouch-protocol/vouch/tree/main/docs/disclosures

## Repository

[github.com/vouch-protocol/vouch](https://github.com/vouch-protocol/vouch) (monorepo, this package lives under `packages/sdk-ts/`).

### Build from a copy of the repo

Most of the time this is enough:

```bash
cd packages/sdk-ts && npm install && npm run build
```

Between releases, the code here can need a WASM core newer than the one on npm. Then the build stops with a type error. This one command builds the core from the same copy and uses it:

```bash
cd packages/sdk-ts && npm run build:local
```

It needs Rust (https://rustup.rs). It adds the `wasm32-unknown-unknown` target and wasm-pack 0.13.1 when they are missing, builds `core/wasm`, puts that core in `node_modules`, and builds the SDK. It does not change `package.json`. A later `npm install` brings npm's core back, so run `npm run build:local` again after one. Add `-- --dry-run` to see the steps first.

## Budgets, pacing, reputation and task limits

New in 6.0.0. Give an agent a spending budget, keep its total across a restart, hold a training run to an agreed pace, score an agent from signed receipts, and limit each tool call of a task. The names match Python's, and so do the refusal words.

Start with `BudgetVerifier`, `FileLimitStore`, `PaceKeeper`, `ReputationEngine`, `compileTask`, `TaskGrantGuard`, `IssuingEpochs`. The guide is at https://vouch-protocol.org/help/#limits-every-language

`FileLimitStore` keeps totals over a restart on Linux, macOS and Windows (Windows is new in SDK 6.1.0). The file and its folder have to be yours alone. On Windows it reads who owns them and who may change them, through Windows PowerShell, and it makes a new file for your user only. If other users could change them, it refuses and shows the command that fixes it.

Also new in 6.0.0: a signed list of an operator's devices. Start with `enrollCensusDevice` and `buildCensus`.

Also new in 6.0.0: the rest of the pacing checks, from proven ordering to proof of restraint. Start with `provePosition`, `checkPipelineStep`, `checkAdvancement`, `registerConcern`, `decideStepAdmission`, `checkRedlineOrdering`, `collectDisclosureRound`, `authorizeOversightStep`, `admitWorkload`, `attestRestraint`.
