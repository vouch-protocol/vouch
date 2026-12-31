# TypeScript SDK Reference

The TypeScript SDK lets you sign and verify Vouch Protocol credentials from Node
or the browser. It's `@vouch-protocol-official/sdk` on npm.

The credentials it makes are byte-identical to the ones the Python and Go SDKs
make, so any of them can check the others' work.

## Install

```bash
npm install @vouch-protocol-official/sdk
# Post-quantum (ML-DSA-44) support is included.
```

**What runs where.** The SDK runs the protocol's rules on the Rust core, the same
code every other Vouch Protocol SDK uses. The core comes as
`@vouch-protocol-official/core-wasm`, which npm installs with the SDK.

- On the core: the verifier's decision, signing, delegation and grant chains,
  authority state and the guard's session checks.
- On the TypeScript side: fetching DID documents and status lists, the replay
  store, the keys, and the TypeScript API you call.

In Node, the core loads itself the first time you use the SDK. In a browser or an
edge runtime, load it once with `initCore` before anything else (see Browser
specifics below).

## Identity

An identity is a key pair plus a DID (a name that points to the public key). You
make one, then build a `Signer` from it.

The examples use top-level `await`. Save them as a `.mts` file, or as a `.ts`
file in a package whose `package.json` has `"type": "module"`.

```ts
import { Signer, generateIdentity } from '@vouch-protocol-official/sdk';

// Generate
const keys = await generateIdentity('agent.example.com');

// Sign-ready (constructor takes the private key JWK and the DID)
const signer = new Signer({
    privateKey: keys.privateKeyJwk,
    did: keys.did!,
});

// To reload an existing identity, read its stored privateKeyJwk and did
// and construct a Signer the same way:
const reloaded = new Signer({
    privateKey: storedPrivateKeyJwk,
    did: 'did:web:agent.example.com',
});
```

## Credential issuance

Signing turns an intent (what the agent wants to do) into a signed credential.

```ts
// sign takes an options object whose required field is `intent`.
const signed = await signer.sign({
    intent: {
        action: 'submit_claim',
        target: 'claim:HC-001',
        resource: 'https://insurance.example.com/claims/HC-001',
    },
    validSeconds: 300,
    reputationScore: 85,
});
// `signed` is a full Verifiable Credential dict with a Data Integrity proof.
```

## Post-quantum

Signatures that hold up against future quantum computers are on by default.
`sign` gives the credential the usual Ed25519 proof and an ML-DSA-44 proof, and
an SLH-DSA proof too when the signer holds that key. Verifiers expect both.

```ts
// A new AgentIdentity holds both keys.
import { AgentIdentity, verify } from '@vouch-protocol-official/sdk';

const agent = await AgentIdentity.create('agent.example.com');
const signed = await agent.signer.sign({
    intent: {
        action: 'submit_claim',
        target: 'claim:HC-001',
        resource: 'https://insurance.example.com/claims/HC-001',
    },
});
// signed.proof is an array of proofs over the same document: one
// 'eddsa-jcs-2022' and one 'mldsa44-jcs-2024'

// The verifier needs the ML-DSA-44 key too. A did:web DID lists it in its
// DID document; for a local check, pass it.
const checked = await verify(signed, agent.signer.getPublicKeyJwk(), {
    mldsaPublicKey: agent.signer.publicKeyMLDSA(),
});
```

Pass `postQuantum: false` to sign with Ed25519 alone, and
`requirePostQuantum: false` to accept that.

## Verification

Verifying checks that a credential is real, current and hasn't been used before.

```ts
import { Verifier } from '@vouch-protocol-official/sdk';

// verify returns { valid, passport, reason }. Pass the issuer's public key,
// or leave it out to find the key from the issuer's did:key, did:web or did:webvh.
const result = await Verifier.verify(signed, keys.publicKeyJwk);

if (result.valid) {
    console.log('OK', result.passport);
} else {
    console.log('Rejected', result.reason);
}
```

**What the verifier always does.**

- It never says "valid" without checking the proof. With no key and no way to
  find one, it answers "no key to check the signature with".
- It checks `credentialStatus` by default (`checkStatus: false` turns that off).
- A credential carrying a delegation chain needs `trustedRoot`: one DID, a list
  of DIDs, or a map from DID to key. A library verifier reads only what it's given.
- It accepts each credential once.

**Single use.** Vouch Protocol remembers every short-lived credential it accepts
until it expires, so it can never be used twice. If you run more than one server,
give them one shared store.

- `replayStore: false` turns that off for one check.
- `replayStore` takes a shared store of your own (anything with `checkAndMark`).
- Single use covers credentials valid for 12 hours or less. A longer-lived one,
  such as a badge, isn't remembered (`maxReplayWindowSeconds` moves that line).

**Trusted roots.** When you name `trustedRoot`, a credential from an issuer
outside those roots needs a delegation chain back to one of them. So leaving the
chain off never steps outside a grant.

A host that applies its own chain rule can turn this off with
`chainRequiredOutsideRoots: false`. The guard does that, because it has its own
chain rule.

A verified result also carries `issuerKey`, the key the proof checked against.

## Heartbeats and a vitals service

An agent sends a signed heartbeat every interval, and a vitals service answers
with a live pass. Both sides run in TypeScript, on the same rules as Python:

```typescript
import { AgentIdentity, Vitals } from '@vouch-protocol-official/sdk';

const vitals = new Vitals(vitalsIdentity);
const livePass = await vitals.check(await agent.heartbeat({ to: vitals.did }));

await agent.startHeartbeats(vitals, { every: 60 }); // agent.livePass stays fresh
agent.stopHeartbeats();
```

`vitals.check` throws `HeartbeatRefused`, whose message says why in the same
words as Python. A vitals service refuses a heartbeat from its own DID or key.
`HeartbeatSession` is the step-by-step form, and `CanaryChain` the chain of
secrets that links one heartbeat to the next.

## Live passes

A heartbeat vitals service gives a live agent a short-lived LivePass: a signed
note that says "this agent checked in just now". To check one yourself, name the
vitals services you trust and, for a quorum, how many must have signed:

```ts
import { verifyLivePass, evaluateTrust } from '@vouch-protocol-official/sdk';

const verdict = verifyLivePass(live_pass, ['did:key:z6Mk...vitals'], {
    threshold: 1,
    subjectKey: agentMultikey, // the key the agent's credential verified under
});

if (verdict.ok) {
    // Trust decays from the moment the live pass was issued.
    const trust = evaluateTrust(live_pass, 0.5);
    console.log(trust.trust, trust.passed);
} else {
    console.log('Refused', verdict.reason); // e.g. live_pass_expired
}
```

The vitals services can also be a map of `{DID: key}` (a Multikey, a JWK, or `null`
for a did:key).

The guard runs these checks itself for every tier that asks for a session, along
with the authority state check.

## BitstringStatusList

A status list is how you revoke a credential after you've issued it. It's a long
row of bits published at a URL. Each credential gets one position, and flipping
its bit revokes it.

```ts
import * as crypto from 'crypto';
import {
    StatusList,
    buildProof,
    buildStatusListCredential,
    buildStatusListEntry,
} from '@vouch-protocol-official/sdk';

const list = new StatusList({
    statusListId: 'https://issuer.example/status/1',
});

const idx = list.allocateIndex();
const entry = buildStatusListEntry({
    statusListCredential: 'https://issuer.example/status/1',
    statusListIndex: idx,
});

// Revoke
list.revoke(idx);

// Publish: the list must be signed by the credential's issuer, for assertionMethod.
const statusCredential = buildStatusListCredential({
    issuerDid: 'did:web:issuer.example',
    statusList: list,
});
statusCredential.proof = buildProof(statusCredential as unknown as Record<string, unknown>, {
    privateKey: crypto.createPrivateKey({ key: JSON.parse(keys.privateKeyJwk), format: 'jwk' }),
    verificationMethod: 'did:web:issuer.example#key-1',
});
```

A verifier then:

1. fetches the list (https only, no redirects, a size cap and a deadline)
2. checks its proof
3. checks that its issuer is the credential's issuer
4. checks that it's current
5. reads the bit

A list it can't fetch or check refuses the credential with `status_unavailable`.

## Persistence (issuer)

Save the list's state so revocations survive a restart.

```ts
// Serialize StatusList state (includes encoded bitstring + nextIndex)
const state = list.toStateDict();
await redis.set(`status:${list.statusListId}`, JSON.stringify(state));

// On restart
const restored = StatusList.fromStateDict(JSON.parse(await redis.get(...)));
```

## Guards

A guard decides whether a call may run. Build a `Guard` from a policy file. It's
the same engine and the same `vouch-policy.json` the Python guards use.


```ts
import { AgentIdentity, Guard, policyFromObject, requireGuard, callResource } from '@vouch-protocol-official/sdk';

const agent = await AgentIdentity.create(undefined, { persist: false });
const guard = new Guard(policyFromObject({
  version: 1,
  target: 'ledger',
  trust: {
    issuers: [agent.did],
    // A did:key name holds one key of the two, so pin both.
    keys: {
      [agent.did]: {
        ed25519: agent.did.replace('did:key:', ''),   // a did:key is its Ed25519 key
        mldsa: agent.signer.publicKeyMLDSAMultikey(),
      },
    },
  },
  rules: [{ did: agent.did, allow: [{ action: 'transfer', resource: '**' }] }],
}));

const transfer = requireGuard(
  guard,
  async ({ amount, to }: { amount: number; to: string }) => `sent ${amount} to ${to}`,
  { action: 'transfer' },
);

const credential = await agent.sign({
  intent: { action: 'transfer', target: 'ledger', resource: callResource({ amount: 10, to: 'bob' }) },
  validSeconds: 60,
});
console.log(await transfer({ amount: 10, to: 'bob', credential }));
```

`AgentIdentity` holds an identity and signs with it. In TypeScript, import `AgentIdentity` from `@vouch-protocol-official/sdk`.

`new Guard()` with nothing in it finds the policy by itself: the file
`VOUCH_POLICY` names, then `./vouch-policy.json`. `loadPolicy()` reads the same
file, or one you name. Both read `.yaml` and `.yml` too.

`resource: 'accounts/{to}'` in the options of `requireGuard` says what a call
acts on, filled in from its arguments. A grant for `accounts` then covers it.
Name every argument that matters: the signature covers only what the template
names.

`checkRequest(guard, request, { action: 'read', resource: 'reports/{name}',
params: c.req.param() })` does the same for a web route. `params` is the route's
path parameters (`c.req.param()` in Hono, `req.params` in Express).

Add `amount: 'body:total'` when the request spends something, here `total` in the
JSON body. The guard then holds a spending cap in the caller's grant to it. Write
the place your handler reads: `body:total`, `path:total` (from `params`) or
`query:total`. A plain `total` works too: it is read from `params`, or else from
the JSON body, or from the query on a GET, and the guard logs once what to write.
A request that also says it somewhere else, or under a name such as `Total`, `[total]` or `order.total`, is refused.
Call `checkRequest` before anything else reads the body, such as a validator.
Beside an amount in the URL, a body that was read already, or an upload, is
refused. Set `bodyHasNoAmount: true` when the handler never takes the amount from
the body.

The SDK also has `requireAll`, `checkRequest` for a web-standard `Request`,
`httpResource`, `Refused`, and the types `Policy` and `Decision`. A refused
result has a `code` when a chain of grants is the problem or the credential was
already used. `REFUSAL_CODES` lists the codes, and `codeFor(reason, detail)`
gives the code of a reason you already have.

Every guard:

- keeps a credential to one hour by default
- binds it to the exact call
- accepts it once
- always applies the rules

For an MCP server, `@vouch-protocol-official/mcp-guard` is a thin adapter over
`Guard` (`McpServer`, `guardServer`, `VouchRefusedError`). Over HTTP, make a
server and a transport for each request, with one guard for them all. The MCP
SDK allows one connection for each server, and a transport without a session
serves one request.

## SPIFFE bridge

Use this if your services already use SPIFFE IDs (workload names checked through
mutual TLS). The bridge ties an agent DID to the SPIFFE ID of the workload it
runs as, with no new dependency.

It doesn't fetch an SVID from the Workload API (no maintained Node.js library
exists). Node.js checks the client certificate during TLS.

```ts
import { Guard, PeerSpiffe, SpiffeBindings, issueBinding, checkRequest } from '@vouch-protocol-official/sdk';

const binding = issueBinding({ did, verificationMethod: `${did}#key-1`, privateKey }, 'spiffe://example.org/ns/prod/sa/agent');
const guard = new Guard(policy, { spiffe: new SpiffeBindings([binding], { trustDomains: ['example.org'] }) });

// on an https server made with requestCert: true and the trust bundle as ca
const decision = await checkRequest(guard, request, {
  action: 'read',
  peerCertificate: { socket: req.socket, peer: new PeerSpiffe({ bundles: { 'example.org': [exampleOrgCa] } }) },
});
```

**Files in place of values.** `new SpiffeBindings('bindings.json')` reads the file
that `vouch bind` writes, again at every call. One binding that doesn't verify
stops only itself, and the log names it. For an agent at a domain (a did:web),
the binding is checked with the key its call was checked with. A bundle can be the path of a PEM
file: `{ 'example.org': 'workspaces-ca.pem' }`.

**How `peerCertificate` reads the peer.** It's off unless given. On an MCP server it's for `@vouch-protocol-official/mcp-guard` on `@modelcontextprotocol/sdk` 1.x, where each request comes with its TLS connection. The `/server` entry refuses it. The guard needs
`spiffe` as well: with a reader and no bindings there is nothing to check, so
that is an error that shows what to add.

- It reads the certificate only when `socket.authorized` is true, never from a
  header.
- It needs exactly one `spiffe://` URI SAN on a non-CA leaf whose key usage
  allows `digitalSignature`.
- The leaf must chain, through the intermediates the peer sent, to an authority
  in the bundle of the trust domain its own ID names. (`PeerSpiffe` won't build
  without a bundle.) So another domain's CA can't mint its IDs.
- Every signer on the way follows the rules Python and Go apply: a CA, within its
  path length and name constraints, with no unread critical extension.
- Certificates may use ECDSA P-256 or P-384 with SHA-256 or SHA-384, RSA (PKCS #1 v1.5 or PSS) of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, or ML-DSA-44, -65 or -87; anything else, such as Ed25519, P-521 or SHA-1, is refused with `svid_untrusted` and a detail that names it.

Anything else gives no peer, and the guard refuses with `untrusted issuer` and
`no SPIFFE ID from the mTLS peer`.

**Other ways in.** Without `checkRequest`, pass `peerSpiffeId` on the call, or use
`peerSpiffeIdFromSocket` and `peerSpiffeIdFromCertificate` (both take
`{ bundles }`). `verifyBinding` and `bindingDigest` are there too.

A binding made in TypeScript is byte for byte the one Python and Go make
(`test-vectors/spiffe/binding.json`). The runnable example is
`packages/sdk-ts/examples/spiffe-peer-guard.ts`.

## Sidecar client (talk to a sidecar)

If you run the Go sidecar (`vouch-sidecar`), the TS SDK has a client:

```ts
import { SidecarClient } from '@vouch-protocol-official/sdk';

const sidecar = new SidecarClient();   // http://127.0.0.1:8877, or VOUCH_SIDECAR_URL
const signed = await sidecar.sign(
    { action: '...', target: '...', resource: '...' },
    { validSeconds: 300 },
);
```

This keeps signing keys out of the TS / Node process entirely.

- The token comes from `VOUCH_SIDECAR_TOKEN`, or from `~/.vouch/sidecar-token` in
  Node.
- Over plain http the token goes only to a nearby sidecar: this machine, a
  private address such as `10.0.0.5`, or a one-word service name such as
  `vouch-sidecar`. To send it to any other host, give that sidecar an https
  address.
- To act under a grant, pass it as `parentCredential`. Or set `VOUCH_GRANT` to
  the grant's file where the sidecar runs, and leave it out here.
- `npx vouch-sidecar-ts` finds and starts the Go binary for you (see
  `reference/sidecar.md`).

## Browser specifics

Load the core once before you use the SDK. Serve the `.wasm` file from
`@vouch-protocol-official/core-wasm` (`vouch_core_wasm_bg.wasm`) with your app,
and hand its bytes to `initCore`:

```ts
import { initCore } from '@vouch-protocol-official/sdk';

const bytes = await (await fetch('/vouch_core_wasm_bg.wasm')).arrayBuffer();
initCore(bytes);
```

`initCore` also takes a compiled `WebAssembly.Module`. Calling it again does
nothing. In Node you can skip it.

In the browser, build the `Signer` from a private key JWK you load out of
IndexedDB (optionally WebAuthn-gated). For server-side key custody, keep the key
in a sidecar and use the sidecar client above.

## Naming the issuers you trust (did:key)

Anyone can make a did:key in a moment, so a verifier won't trust one until you
say so.

A verifier given no key source accepts a did:key issuer only once you name it.
A signed call carries two signatures, and a did:key name holds only the Ed25519
key, so pass both: `verify(credential, publicKeyJwk, { mldsaPublicKey })`. A
did:web agent needs neither, because its web document lists both.
Otherwise it answers "the issuer is a did:key that was not pinned or listed"
(`REASON_UNPINNED_DID_KEY`).

Code that decides issuer trust itself passes `requirePinnedDidKey: false`.

## Vercel AI SDK

`signAiSdkTools(tools, options)` signs each tool in the record you pass to
`generateText` or `streamText` (AI SDK 5 and later, an optional peer
dependency):

```typescript
import { AgentIdentity, signAiSdkTools } from '@vouch-protocol-official/sdk';

const agent = await AgentIdentity.create();
const tools = signAiSdkTools({ getWeather }, { signer: agent, target: 'weather-api' });
```

- A call that can't be signed answers the model with the reason, or throws with
  `onRefused: 'throw'`.
- The tool runs only with the credential the signer made for that very call. A
  signer that gives back nothing, a credential for other arguments, or one it
  gave before (even to a call running at the same time) is refused the same way.
- The tool gets its credential as `vouchCredential` in its call options.
- The tool gets one copy of its input that cannot be changed: the one the call
  was signed from. The input must be plain JSON values: one that holds a class
  instance, a URL, a `Date`, a `Map` or `Set`, or a typed array is refused, and
  the tool does not run. A tool that changes its input should change a copy of
  it.
- `amount` signs what a call spends.

## Mastra

`signMastraTools(tools, options)` signs the record of Mastra tools (made with
`createTool`) you give an Agent.

- Each tool keeps its class, so Mastra still treats it as a Mastra tool.
- The tool runs only with the credential the signer made for that very call,
  checked the way `signAiSdkTools` checks it.
- Its context carries `vouchCredential`.
- The options are those of `signAiSdkTools`, and the default target is
  `mastra:tool`.
- `@mastra/core` is an optional peer dependency.

```typescript
import { AgentIdentity, signMastraTools } from '@vouch-protocol-official/sdk';

const me = await AgentIdentity.create();
const tools = signMastraTools({ readDay }, { signer: me, parentCredential: grant, resource: 'calendar:{user}/{day}' });
```

## Traces (OpenTelemetry)

Use this to see signing and checking in your tracing tool.

`enableTelemetry(tracer, options?)` turns on spans for `sign`, `delegate`,
`verify`, `guard` and `live_pass.verify`. It uses the same span and attribute names
as Python and the Go sidecar. The SDK imports nothing from OpenTelemetry. It uses
the tracer you hand it.

```typescript
import { trace } from '@opentelemetry/api';
import { enableTelemetry } from '@vouch-protocol-official/sdk';

enableTelemetry(trace.getTracer('my-service'), {
  recordRefusedIssuers: ['did:web:partner.example.com'],  // optional, off by default
});
```

A span never carries call arguments, the resource, keys or proof values. A refused
call's issuer is left off, unless it's exactly one of the `recordRefusedIssuers`
DIDs. `disableTelemetry()` turns it off and forgets the list.

On a refused call, the trace shows no text the caller chose: the action is
`<action>`, and the credential and session ids stay off. A credential id or
session id goes on a span only as plain printable text of up to 160
characters. The guard's log line for a refused call shows a short digest of
the issuer, the tool name and the resource, as in Python, and mcp-guard does
the same. An issuer your policy names is shown as written.

## Keys, replicas and the intent recheck

- `parseKeySpec`, `keySpec`, `loadPrivateKey`, `readKeyFile`, `keyFileText`
  and `signerFromVouchKey` read `VOUCH_KEY` and a key file the same way the
  Python SDK and the sidecar do. That includes the file's ML-DSA-44 key (the
  `Signer` option `mldsaKey`).
- `openKeystore` opens the saved identities (it was `resolveDefaultStore`).
- `issueReplicaIdentity` gives each running copy of an agent its own DID under
  one grant.
- `checkIntentFreshness` runs the event-triggered intent recheck on the Rust
  core.
- The `Guard` option `log` is `true` by default. `false` turns the log line off,
  and a function receives each line and decision.

## Modules quick-map

| Module | Purpose |
|---|---|
| `core` | Loads the Rust core (`initCore`) |
| `signer` | Credential issuance (Signer class) |
| `verifier` | Verification (Verifier class) |
| `vc` | `buildVouchCredential` |
| `data-integrity` | eddsa-jcs-2022 proof |
| `data-integrity-hybrid` | the post-quantum proof set (eddsa-jcs-2022 + mldsa44-jcs-2024) |
| `multikey` | Multikey encode / decode |
| `jcs` | RFC 8785 canonicalization |
| `status-list` | BitstringStatusList (issuer + verifier) |
| `live-pass` | `verifyLivePass`, `evaluateTrust` |
| `guard` | The guard engine: `Guard`, `requireGuard`, `requireAll`, `checkRequest` |
| `policy` | The policy file reader and rule matcher |
| `vouch-client` | `SidecarClient`, the client for the sidecar |
| `spiffe` | The SPIFFE bridge: `SpiffeBindings`, `issueBinding`, `verifyBinding`, `peerSpiffeIdFromSocket` |
| `telemetry` | `enableTelemetry`, `disableTelemetry` (OpenTelemetry spans) |
| `integrations/ai-sdk`, `integrations/mastra` | `signAiSdkTools`, `signMastraTools` |
| `types` | TypeScript types |
