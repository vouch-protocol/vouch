# TypeScript SDK Reference

`@vouch-protocol-official/sdk` on npm. Works in Node and browser. Produces
byte-identical credentials with the Python and Go SDKs.

## Install

```bash
npm install @vouch-protocol-official/sdk
# Post-quantum (ML-DSA-44) support is included.
```

The SDK runs the protocol's rules on the Rust core, the same code every other
Vouch Protocol SDK uses. The core comes as `@vouch-protocol-official/core-wasm`,
which npm installs with the SDK. The verifier's decision, signing, delegation
and grant chains, authority state and the guard's session checks all run there.
The TypeScript side fetches DID documents and status lists, keeps the replay
store and the keys, and gives you the TypeScript API.

In Node the core loads itself the first time you use the SDK. In a browser or
an edge runtime, load it once with `initCore` before anything else (see
Browser specifics below).

## Identity

The examples use top-level `await`: save them as a `.mts` file, or as a `.ts`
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

```ts
// The Signer manages its own ML-DSA-44 keypair. Call signHybrid
// with the same options shape as sign.
const signedHybrid = await signer.signHybrid({
    intent: {
        action: 'submit_claim',
        target: 'claim:HC-001',
        resource: 'https://insurance.example.com/claims/HC-001',
    },
});
// signedHybrid.proof is an array of two proofs, one 'eddsa-jcs-2022'
// and one 'mldsa44-jcs-2024', over the same document

// The verifier needs the ML-DSA-44 key too. A did:web DID lists it in its
// DID document; for a local check, pass it.
import { verify } from '@vouch-protocol-official/sdk';
const checked = await verify(signedHybrid, keys.publicKeyJwk, {
    mldsa44PublicKey: signer.publicKeyMLDSA44(),
});
```

## Verification

```ts
import { Verifier } from '@vouch-protocol-official/sdk';

// verify returns { isValid, passport, error }. Pass the issuer's public key,
// or leave it out to find the key from the issuer's did:key, did:web or did:webvh.
const result = await Verifier.verify(signed, keys.publicKeyJwk);

if (result.isValid) {
    console.log('OK', result.passport);
} else {
    console.log('Rejected', result.error);
}
```

A verifier never says "valid" without checking the proof: with no key and no
way to find one, it answers "no key to check the signature with". It also
checks `credentialStatus` by default (`checkStatus: false` turns that off), a
credential carrying a delegation chain needs `trustedRoots` (a library verifier
reads only what it is given), and it accepts each credential once. Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice. If you run more than one server, give them one shared store.
`replayStore: false` turns that off for one check, and `replayStore` takes a
shared store of your own (anything with `checkAndMark`). Single use covers
credentials valid for 12 hours or less; a longer-lived one, such as a badge,
is not remembered (`maxReplayWindowSeconds` moves that line).

When you name `trustedRoots`, a credential from an issuer outside those roots
needs a delegation chain back to one of them, so leaving the chain off never
steps outside a grant. A host that applies its own chain rule can turn this off
with `chainRequiredOutsideRoots: false`. The guard does that, because it has its
own chain rule. A verified result also carries `issuerKey`, the key the proof
checked against.

## Session vouchers

A heartbeat validator gives a live agent a short-lived SessionVoucher. To check
one yourself, name the validators you trust and, for a quorum, how many must
have signed:

```ts
import { verifySessionVoucher, evaluateTrust } from '@vouch-protocol-official/sdk';

const verdict = verifySessionVoucher(voucher, ['did:key:z6Mk...validator'], {
    threshold: 1,
    subjectKey: agentMultikey, // the key the agent's credential verified under
});

if (verdict.ok) {
    // Trust decays from the moment the voucher was issued.
    const trust = evaluateTrust(voucher, 0.5);
    console.log(trust.trust, trust.passed);
} else {
    console.log('Refused', verdict.reason); // e.g. voucher_expired
}
```

The validators can also be a map of `{DID: key}` (a Multikey, a JWK, or `null`
for a did:key). The guard runs these checks itself for every tier that asks for
a session, along with the authority state check.

## BitstringStatusList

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

A verifier fetches the list (https only, no redirects, a size cap and a
deadline), checks its proof, that its issuer is the credential's issuer and
that it is current, and then reads the bit. A list it cannot fetch or check
refuses the credential with `status_unavailable`.

## Persistence (issuer)

```ts
// Serialize StatusList state (includes encoded bitstring + nextIndex)
const state = list.toStateDict();
await redis.set(`status:${list.statusListId}`, JSON.stringify(state));

// On restart
const restored = StatusList.fromStateDict(JSON.parse(await redis.get(...)));
```

## Guards

To decide whether a call may run, build a `Guard` from a policy file. It is the
same engine and the same `vouch-policy.json` the Python guards use.

```ts
import { Agent, Guard, policyFromObject, requireGuard, callResource } from '@vouch-protocol-official/sdk';

const agent = await Agent.create(undefined, { persist: false });
const guard = new Guard(policyFromObject({
  version: 1,
  target: 'ledger',
  trust: { issuers: [agent.did] },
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

`loadPolicy()` reads `vouch-policy.json` (a path you pass, then `VOUCH_POLICY`,
then `./vouch-policy.json`; `.yaml` and `.yml` too). The SDK also has
`requireAll`, `checkRequest` for a web-standard `Request`, `httpResource`,
`Refused`, and the types `Policy` and `Decision`. Every guard keeps a credential
to one hour by default, binds it to the exact call, accepts it once, and always
applies the rules. For an MCP server, `@vouch-protocol-official/mcp-guard` is a
thin adapter over `Guard` (`McpServer`, `guardServer`, `VouchRefusedError`).

## SPIFFE bridge

The SDK ties an agent DID to the SPIFFE ID of the workload it runs as, with no
new dependency. It does not fetch an SVID from the Workload API (no maintained
Node.js library exists); Node.js checks the client certificate during TLS.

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

`peerCertificate` is off unless given. It reads the certificate only when
`socket.authorized` is true, never from a header, and it needs exactly one
`spiffe://` URI SAN on a non-CA leaf whose key usage allows `digitalSignature`.
The leaf must chain, through the intermediates the peer sent, to an authority in
the bundle of the trust domain its own ID names (`PeerSpiffe` will not build
without a bundle), so another domain's CA cannot mint its IDs. Every signer on
the way follows the rules Python and Go apply: a CA, within its path length and
name constraints, with no unread critical extension. Anything else
gives no peer, and the guard refuses with `untrusted issuer` and `no SPIFFE ID
from the mTLS peer`. Without `checkRequest`, pass `peerSpiffeId` on the call, or
use `peerSpiffeIdFromSocket` and `peerSpiffeIdFromCertificate` (both take `{ bundles }`). `verifyBinding`
and `bindingDigest` are there too. A binding made in TypeScript is byte for byte
the one Python and Go make (`test-vectors/spiffe/binding.json`). The runnable
example is `packages/sdk-ts/examples/spiffe-peer-guard.ts`.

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

This keeps signing keys out of the TS / Node process entirely. The token comes
from `VOUCH_SIDECAR_TOKEN`, or from `~/.vouch/sidecar-token` in Node. To act
under a grant, pass it as `parentCredential`. `npx vouch-sidecar-ts` finds and
starts the Go binary for you (see `reference/sidecar.md`).

## Browser specifics

Load the core once before you use the SDK. Serve the `.wasm` file from
`@vouch-protocol-official/core-wasm` (`vouch_core_wasm_bg.wasm`) with your app
and hand its bytes to `initCore`:

```ts
import { initCore } from '@vouch-protocol-official/sdk';

const bytes = await (await fetch('/vouch_core_wasm_bg.wasm')).arrayBuffer();
initCore(bytes);
```

`initCore` also takes a compiled `WebAssembly.Module`. Calling it again does
nothing. In Node you can skip it.

In the browser, construct the `Signer` from a private key JWK you load out
of IndexedDB (optionally WebAuthn-gated). For server-side key custody, keep
the key in a sidecar and use the daemon client below.

## Naming the issuers you trust (did:key)

A verifier given no key source accepts a did:key issuer only once you name
it: `verify(credential, undefined, { trustedRoots: [issuerDid] })`, or pass
its key. Otherwise it answers "the issuer is a did:key that was not pinned or
listed" (`REASON_UNPINNED_DID_KEY`). Code that decides issuer trust itself
passes `requirePinnedDidKey: false`.

## Vercel AI SDK

`signAiSdkTools(tools, options)` signs each tool of the record you pass to
`generateText` or `streamText` (AI SDK 5 and later, an optional peer
dependency):

```typescript
import { Agent, signAiSdkTools } from '@vouch-protocol-official/sdk';

const agent = await Agent.create();
const tools = signAiSdkTools({ getWeather }, { signer: agent, target: 'weather-api' });
```

A call that cannot be signed answers the model with the reason, or throws
with `onRefused: 'throw'`. The tool gets its credential as `vouchCredential`
in its call options. `amount` signs what a call spends.

## Mastra

`signMastraTools(tools, options)` signs the record of Mastra tools (made with
`createTool`) you give an Agent. Each tool keeps its class, so Mastra still
treats it as a Mastra tool, and its context carries `vouchCredential`. The
options are those of `signAiSdkTools`, and the default target is
`mastra:tool`. `@mastra/core` is an optional peer dependency.

```typescript
import { Agent as VouchAgent, signMastraTools } from '@vouch-protocol-official/sdk';

const me = await VouchAgent.create();
const tools = signMastraTools({ readDay }, { signer: me, parent: grant, resource: 'calendar:{user}/{day}' });
```

## Traces (OpenTelemetry)

`enableTelemetry(tracer, options?)` turns on spans for `sign`, `delegate`,
`verify`, `guard` and `voucher.verify`, with the same span and attribute
names as Python and the Go sidecar. The SDK imports nothing from
OpenTelemetry: it uses the tracer you hand it.

```typescript
import { trace } from '@opentelemetry/api';
import { enableTelemetry } from '@vouch-protocol-official/sdk';

enableTelemetry(trace.getTracer('my-service'), {
  recordRefusedIssuers: ['did:web:partner.example.com'],  // optional, off by default
});
```

A span never carries call arguments, the resource, keys or proof values, and
a refused call's issuer is left off unless it is exactly one of the
`recordRefusedIssuers` DIDs. `disableTelemetry()` turns it off and forgets the
list.

## Keys, replicas and the intent recheck

- `parseKeySpec`, `keySpec`, `loadPrivateKey`, `readKeyFile`, `keyFileText`
  and `signerFromVouchKey` read `VOUCH_KEY` and a key file the same way the
  Python SDK and the sidecar do, including the file's ML-DSA-44 key (the
  `Signer` option `mldsa44Key`).
- `openKeystore` opens the saved identities (it was `resolveDefaultStore`).
- `issueReplicaIdentity` gives each running copy of an agent its own DID
  under one grant, and `checkIntentFreshness` runs the event-triggered intent
  recheck on the Rust core.
- The `Guard` option `log` is `true` by default; `false` turns the log line
  off, and a function receives each line and decision.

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
| `session-voucher` | `verifySessionVoucher`, `evaluateTrust` |
| `guard` | The guard engine: `Guard`, `requireGuard`, `requireAll`, `checkRequest` |
| `policy` | The policy file reader and rule matcher |
| `vouch-client` | `SidecarClient`, the client for the sidecar |
| `spiffe` | The SPIFFE bridge: `SpiffeBindings`, `issueBinding`, `verifyBinding`, `peerSpiffeIdFromSocket` |
| `telemetry` | `enableTelemetry`, `disableTelemetry` (OpenTelemetry spans) |
| `integrations/ai-sdk`, `integrations/mastra` | `signAiSdkTools`, `signMastraTools` |
| `types` | TypeScript types |
