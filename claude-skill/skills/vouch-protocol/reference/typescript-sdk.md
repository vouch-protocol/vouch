# TypeScript SDK Reference

`@vouch-protocol-official/sdk` on npm. Works in Node and browser. Produces
byte-identical credentials with the Python and Go SDKs.

## Install

```bash
npm install @vouch-protocol-official/sdk
# Post-quantum (ML-DSA-44) support is included.
```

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

In the browser, construct the `Signer` from a private key JWK you load out
of IndexedDB (optionally WebAuthn-gated). For server-side key custody, keep
the key in a sidecar and use the daemon client below.

## Modules quick-map

| Module | Purpose |
|---|---|
| `signer` | Credential issuance (Signer class) |
| `verifier` | Verification (Verifier class) |
| `vc` | `buildVouchCredential` |
| `data-integrity` | eddsa-jcs-2022 proof |
| `data-integrity-hybrid` | the post-quantum proof set (eddsa-jcs-2022 + mldsa44-jcs-2024) |
| `multikey` | Multikey encode / decode |
| `jcs` | RFC 8785 canonicalization |
| `status-list` | BitstringStatusList (issuer + verifier) |
| `guard` | The guard engine: `Guard`, `requireGuard`, `requireAll`, `checkRequest` |
| `policy` | The policy file reader and rule matcher |
| `vouch-client` | `SidecarClient`, the client for the sidecar |
| `types` | TypeScript types |
