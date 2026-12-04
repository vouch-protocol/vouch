# TypeScript SDK Examples

Examples for the Vouch Protocol TypeScript SDK, `@vouch-protocol-official/sdk`.

```bash
npm install @vouch-protocol-official/sdk
```

## Sign through the sidecar

The agent asks the local signing sidecar to sign, and the sidecar holds the key. Start it first with `vouch sidecar --policy vouch-policy.json` (see the main README for the policy), or `npx vouch-sidecar-ts --policy vouch-policy.json`.

```typescript
import { SidecarClient, SidecarError } from '@vouch-protocol-official/sdk';

const sidecar = new SidecarClient();            // http://127.0.0.1:8877

try {
  const credential = await sidecar.sign({
    action: 'read_database',
    target: 'users_table',
    resource: 'https://api.example.org/v1/users',
  });
  console.log(credential.issuer);
} catch (error) {
  if (error instanceof SidecarError) console.error(error.status, error.message);   // a refusal says why
  else throw error;
}
```

## Check a call on the receiving side

```typescript
import { Guard, policyFromObject } from '@vouch-protocol-official/sdk';

const guard = new Guard(policyFromObject({
  version: 1,
  target: 'payments',
  trust: { issuers: ['did:key:z6Mk...'] },
  rules: [{ did: 'did:key:z6Mk...', allow: [{ action: 'transfer', resource: '**' }] }],
}));

const decision = await guard.check(credential, { action: 'transfer', resource: 'invoice/42' });
console.log(decision.allowed, decision.reason);
```

## The files in this folder

- `basic-connect.ts`: check that the sidecar is running and read its DID.
- `basic-sign.ts`: sign an intent, with a short life, under a grant, and with the post-quantum proof set.
- `sign-blob.ts`: vouch for a file by hashing it and signing an intent that names the hash, and sign text on a sidecar started with `--consent`.
- `error-handling.ts`: tell `SidecarError` statuses apart, retry, fall back, and handle a guard's `Refused`.

They type-check against `packages/sdk-ts`. Run one with any TypeScript runner after pointing `@vouch-protocol-official/sdk` at the package.

`browser-basic.html` and `react-component.tsx` were written for the signing daemon that earlier releases shipped, and for a client class that no longer exists. They are kept as outlines of the flow (sign in a browser page), and each needs its calls changed to `SidecarClient` as shown above before it runs. In a browser page, the sidecar's policy must list the page's origin under `network.allowedOrigins`, and every browser request sends the sidecar's token.
