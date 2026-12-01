# @vouch-protocol-official/sdk

Official TypeScript SDK for the [Vouch Protocol](https://vouch-protocol.org).

The open standards-aligned standard for cryptographic identity and provenance of AI agents. Works in both **Browser** and **Node.js**.

## Installation

```bash
npm install @vouch-protocol-official/sdk
```

## Two surfaces in one package

This package exports two complementary APIs:

1. **Cryptographic SDK** (v1.0+): issue and verify Verifiable Credentials with Data Integrity proofs (`eddsa-jcs-2022`), Multikey verification methods, and an optional hybrid post-quantum profile (`hybrid-eddsa-mldsa44-jcs-2026`). Use for direct cryptographic agent identity.
2. **Daemon Client**: a client library for delegating signing operations to a locally-running Vouch Bridge Daemon. Use when key material is centrally managed.

## Quick Start: Cryptographic SDK (v1.0+)

This example uses top-level `await`, so save it as `try-vouch.mts`, or as `try-vouch.ts` in a package whose `package.json` has `"type": "module"`. In a CommonJS project, put the code inside an `async function main()` instead.

```typescript
import { Signer, Verifier, generateIdentity } from '@vouch-protocol-official/sdk';

// Generate a fresh agent identity
const keys = await generateIdentity('agent.example.org');

// Issue a Verifiable Credential bound to a specific intent
const signer = new Signer({
  privateKey: keys.privateKeyJwk,
  did: keys.did!,
});

const credential = await signer.sign({
  intent: {
    action: 'read_database',
    target: 'users_table',
    resource: 'https://api.example.org/v1/users',
  },
});

// Verify on the receiving side
const result = await Verifier.verify(credential, keys.publicKeyJwk);
if (result.isValid) {
  console.log('Verified agent:', result.passport!.iss);
  console.log('Authorized intent:', result.passport!.intent);
}
```

A verifier accepts each credential once, so verifying the same credential a second time returns `isValid: false` with the reason "this credential was already used". To check one again in a demo, pass `replayStore: false` in the options: `verify(credential, key, { replayStore: false })`.

## Verifying credentials

A verdict of valid always means a signature was checked.

```typescript
import { verify } from '@vouch-protocol-official/sdk';

// With no key, the issuer's key is found from its DID: a did:key offline, a
// did:web from its DID document (only a key listed under assertionMethod).
const r = await verify(credential);

// Offline, with a key you already hold.
const r2 = await verify(credential, issuerPublicKey);

// A credential that carries a delegation chain needs the chain's trusted
// starting point. A bare domain means its did:web.
const r3 = await verify(credential, issuerPublicKey, { trustedRoots: ['yourcompany.com'] });
```

What the verifier checks, in order:

1. The credential's shape: the VC 2.0 context first, the `VerifiableCredential` and `VouchCredential` types, an issuer DID, a supported `vouchVersion`, a non-empty `intent.resource`, and the validity window. Every proof must be made for `assertionMethod` by a verification method of the issuer, and a proof's `created` and `expires`, when present, are checked too.
2. For a delegation chain: a chain larger than 1 MiB is refused, the trusted starting points must be known, the links must run unbroken from a trusted root to the issuer, and every grant must be bound to the grant before it (`delegation_parent_mismatch` otherwise), all before any key is looked up or any document fetched. There is no fixed depth limit; pass `maxDepth` to set one.
3. The issuer's key, then the signature. When no key can be found the answer is "no key to check the signature with". For a did:key issuer, any key you pass (directly, in trusted roots or from a resolver) must be the key the DID encodes, and a key you pinned that cannot be used is refused rather than replaced. A post-quantum proof set needs both proofs; when you pass `mldsa44PublicKey` or `requirePostQuantum`, or the issuer's DID document publishes an ML-DSA-44 key, a classical proof alone is refused.
4. The delegation chain: every grant's signature, linkage and window, and that no step is broader than the one before it.
5. `credentialStatus`, when present, on the credential and on every grant. The status list is fetched over https with a deadline and a size limit, its signature and issuer are checked, and any failure refuses the credential (`revoked`, `suspended` or `status_unavailable`). Pass `checkStatus: false` to turn this off.
6. Replay. Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice; long-lived ones such as badges are meant to be shown many times. A second presentation of a credential valid for 12 hours or less is refused with "this credential was already used"; `maxReplayWindowSeconds` changes the 12 hours. `verify()` keeps one in-memory store and each `Verifier` keeps its own; if you run more than one server, give them one shared store (`replayStore`, for example Redis), or pass `replayStore: false` to turn this off.

DID documents and status lists are fetched over https from public addresses only: an address that is private, loopback or link-local, and `localhost`, is refused, and on Node every address a name resolves to is checked and the connection goes to a checked one. One verification spends at most 20 seconds fetching (`maxFetchMs`).

The refusal reason is in `result.error`. A bad `clockSkewSeconds` (anything outside 0 to 120) or a `now` that is not a valid time throws, because it is a setting to fix rather than a credential to refuse.

Trusted roots can come from three places, in this order: the call, then the `VOUCH_TRUSTED_ROOTS` environment variable (comma separated), then the list saved with `vouch trust yourcompany.com` in `~/.vouch/trusted_roots`. The last two are read on Node only. With none anywhere, a chained credential is refused with "the chain's starting point is not trusted: run `vouch trust yourcompany.com`".

`Verifier.checkStructureOnly(credential)` checks shape and dates without any signature. It never says who made a credential, so use it to reject junk early, never to trust one.

Times everywhere follow one strict grammar, `YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)`, with real calendar days and up to nine fraction digits compared at full precision. Keys and signatures are checked strictly as well: an Ed25519 key or signature point that is not canonical or has small order is refused, and ML-DSA-44 keys use the registered multicodec `mldsa-44-pub` (0x1210). Saved identities written with the earlier code keep loading and are written back with the registered one.

## Quick Start: Daemon Client

```typescript
import { VouchClient } from '@vouch-protocol-official/sdk';

const client = new VouchClient();

if (await client.connect()) {
  const result = await client.sign('Hello, World!', { origin: 'my-app' });
  console.log('Signature:', result.signature);
  console.log('DID:', result.did);
}
```

## Hybrid Post-Quantum Profile

The optional `hybrid-eddsa-mldsa44-jcs-2026` profile signs a credential with two separate Data Integrity proofs, an `eddsa-jcs-2022` proof (Ed25519) and an `mldsa44-jcs-2024` proof (ML-DSA-44), over the same canonical bytes. Each proof verifies on its own, and a verifier accepts the credential only when both do. Aligns with NIST CNSA 2.0 / NSM-10 migration timelines.

```typescript
import { Signer, verify, generateIdentity } from '@vouch-protocol-official/sdk';

const keys = await generateIdentity('agent.example.org');
const signer = new Signer({ privateKey: keys.privateKeyJwk, did: keys.did! });

// The signer makes its ML-DSA-44 key the first time it signs under the profile.
const credential = await signer.signHybrid({
  intent: {
    action: 'read_database',
    target: 'users_table',
    resource: 'https://api.example.org/v1/users',
  },
});

// A did:key carries only the Ed25519 key, so hand the verifier the ML-DSA-44 key
// too. A did:web DID lists it in its DID document, and the verifier finds it there.
const result = await verify(credential, keys.publicKeyJwk, {
  mldsa44PublicKey: signer.publicKeyMLDSA44(),
});
```

Without the ML-DSA-44 key the answer is not valid, with the reason "missing ML-DSA-44 key". Each `Signer` makes a new ML-DSA-44 key, so keep the same `Signer` (or publish its key) for as long as verifiers need to check what it signed. The Python SDK takes the same key as `mldsa44_public_key=`.

See the full implementation guide at [docs/hybrid-pq-implementation-guide.md](https://github.com/vouch-protocol/vouch/blob/main/docs/hybrid-pq-implementation-guide.md).

## Saved identities

`EncryptedFileKeyStore` keeps identities in `~/.vouch/keys`, in the same files `vouch init` writes. An identity made by `vouch init` opens here, and one saved here opens in `vouch init`, `vouch sidecar` and the Go sidecar. Each file holds the Ed25519 key and, when the identity has one, its ML-DSA-44 key in the `#key-2` slot. With a passphrase, both private keys are sealed with scrypt and ChaCha20-Poly1305.

```typescript
import { EncryptedFileKeyStore, WrongPasswordError } from '@vouch-protocol-official/sdk';

const store = new EncryptedFileKeyStore({ password: process.env.VOUCH_KEY_PASSPHRASE });
const identity = await store.load('did:web:agent.example.com');
identity.additionalKeys; // [{ id: '#key-2', alg: 'ML-DSA-44', publicKey, privateKey }]
```

The store creates new identity files and never replaces or changes one that is already saved. Saving an identity that is already saved changes nothing, and `Agent.create('agent.example', { password })` keeps and loads the identity it saved on an earlier run, as `vouch init` keeps an existing identity. To add a post-quantum key to a saved identity, run `vouch init --did <your DID> --add-post-quantum-key`.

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

`ensurePostQuantumKey(did)` loads an identity and throws when it has no saved post-quantum key, with the `vouch init --did <your DID> --add-post-quantum-key` advice. `delete(did)` removes the file saved under that name, a damaged one included, and refuses a folder or a readable file that names another DID. A loaded identity carries `additionalKeys` (such as its ML-DSA-44 key in `#key-2`) and `otherKeys` (rows of key types this release does not know, kept so that saving the identity again carries them through).

## Signing sidecar

The package includes `vouch-sidecar-ts`, a small local HTTP server that holds the agent's signing key in its own process, so the model that asks for signatures never has the key. It answers the same requests as the Python sidecar (`vouch sidecar`) and the Go sidecar, so a tool wrapper written for one works with all three. The three give the same answer to the same signing request: all three sign `credentialStatus` on `/sign/hybrid`, and all three answer a missing post-quantum key with `409` and the same advice.

After `npm install @vouch-protocol-official/sdk`:

```bash
npx vouch-sidecar-ts                                   # the identity `vouch init` saved
npx vouch-sidecar-ts --allowlist vouch-allowlist.json  # sign only the actions it lists
npx vouch-sidecar-ts --default-validity 10m --max-validity 2h
npx vouch-sidecar-ts --hybrid                          # the post-quantum proof set
npx vouch-sidecar-ts --did did:web:localhost --dev     # a throwaway key for local testing
```

### Which key it signs with

- By default, the identity `vouch init` saved in `~/.vouch/keys`: the only one there, or the one you name with `--did` (or `VOUCH_DID`).
- A locked identity opens with `VOUCH_KEY_PASSPHRASE`, or with a passphrase prompt (nothing is shown as you type) when the sidecar runs in a terminal.
- `--key <file>` uses a private Ed25519 JWK file or an identity file instead. A locked identity file passed with `--key` is refused: keep it in the keystore. The path may be a link, as in a Kubernetes Secret mount: the sidecar follows it and checks the file it points to.
- `VOUCH_ED25519_SEED` (64 hex characters) uses a key from the environment, together with `--did`.
- `--dev` uses a random key that lasts for this run only.

With none of these, the sidecar does not start. It never makes up a lasting key. A DID that is a did:key must be the did:key of the key the sidecar signs with. Secrets read from the environment are removed from it as soon as they are read.

Identities in `~/.vouch/keys` are read as the Python and Go sidecars read them. One saved by an earlier release of the TypeScript store is pointed at `EncryptedFileKeyStore.migrate` instead. `VOUCH_PRIVATE_KEY` (read by the Python sidecar) and `--kms` / `VOUCH_SIDECAR_KMS` (in the Python and Go sidecars) stop it with a message that says what to use here.

### Endpoints

| Endpoint | What it returns |
| --- | --- |
| `POST /sign` | a Verifiable Credential for the intent, with an `eddsa-jcs-2022` proof |
| `POST /sign/hybrid` | the same, with the post-quantum proof set |
| `GET /health` | readiness, the DID, the key source, the validity settings and the last signature time |
| `GET /did` | the DID and its verification method |
| `GET /pubkey` | the public keys as Multikeys |
| `GET /.well-known/did.json` | the DID document for the signing key |

A signing request names the intent, and may say how long the credential should last:

```bash
curl -s http://127.0.0.1:8877/sign -H 'Content-Type: application/json' \
  -d '{"intent": {"action": "read.file", "target": "report", "resource": "https://api.example.com/r/1"}, "validSeconds": 120}'
```

`reputationScore`, `delegationChain` and `credentialStatus` may be added too. The sidecar builds the credential itself, and its dates always come from the sidecar's own clock.

All three refuse, with a `400` answer, a request that holds a number beyond plus or minus 9007199254740991 (2^53-1), text that is not valid Unicode, objects or lists nested more than 64 levels deep, or an object that repeats a member name, so every sidecar signs exactly what was sent. The body must be strict JSON, so NaN and Infinity are refused too. The nesting depth is checked first, and after that the first problem in the body decides the answer, with the same words from all three sidecars.

Requests follow a few HTTP rules too:

- A path must be exactly one of the paths in the table. `//sign`, `/./sign` and `/%73ign` get `404`, never a redirect, and a full URL in place of the path gets `400`.
- A request sends one Host header and at most one Content-Type, Content-Length and Authorization header, and sends its body with a Content-Length header. A signing request sends `Content-Type: application/json`.
- A body sent with Transfer-Encoding is refused, and so is a body shorter than its Content-Length. A Content-Length above the 1 MiB limit gets `413` before anything is read.

### Settings that keep it safe

- It listens on `127.0.0.1` and answers only requests that name a local host, which stops a web page from reaching it through a host name pointed at your machine.
- To listen on another address (`--host`, or `VOUCH_SIDECAR_HOST`), set `VOUCH_SIDECAR_TOKEN`. The signing endpoints then need `Authorization: Bearer <token>`.
- A caller gets `--default-validity` (5 minutes) when it names no validity, and can ask for at most `--max-validity` (1 hour). Both can also be set with `VOUCH_SIDECAR_DEFAULT_VALIDITY` and `VOUCH_SIDECAR_MAX_VALIDITY`.
- `--allowlist` reads the `vouch-allowlist.json` that `vouch onboard` writes, and signs only the actions it names.
- Request bodies are limited to 1 MiB.
- Logs are JSON lines on standard output. They name the action and the credential ID, and never carry a key, the token or the request body. `--verbose` logs every request.
- `Ctrl-C` or `SIGTERM` stops it cleanly, after the requests in flight finish.

### Post-quantum signing

`--hybrid` signs with the identity's saved ML-DSA-44 key from its `#key-2` slot, so the same key signs on every run and the published DID document stays true. With `--dev`, a post-quantum key is made for the run.

When the identity has no saved post-quantum key, `--hybrid` does not start and `/sign/hybrid` answers `409`, and both say to run `vouch init --did <your DID> --add-post-quantum-key`, which keeps your key and adds the post-quantum one.

## What's exported

- `Signer`, `Verifier`, `generateIdentity`, credential issuance and verification (v1.0+)
- `buildVouchCredential`, `VouchCredential`, `Intent`, `DelegationLink`, credential construction primitives
- `canonicalize`, `canonicalizeToString`, RFC 8785 JCS canonicalization
- `encodeEd25519Public`, `encodeMLDSA44Public`, `decodeMultikey`, `multikeyAlgorithm`, Multikey verification methods
- `verify`, `verifyDelegationChain`, `MemoryReplayStore`, `normalizeRoot`, `defaultTrustedRoots`, verification with delegation chains, trusted roots and replay protection
- `grantDigest`, `grantChain`, `GrantDigestError`, flat delegation chains: a sub-grant names the grant it was made under by digest (`parentGrantDigest`), and its delegatee is handed the grant chain (a list of grants, root first) to pass as `parentCredential`
- `verifyStatus`, `verifyCredentialStatus`, `decodeBitstring`, BitstringStatusList checks
- `parseProtocolTimeNs`, `windowState`, `checkClockSkew`, the one protocol time grammar
- `buildProof`, `verifyProof`, `eddsa-jcs-2022` Data Integrity primitives
- `buildHybridProof`, `verifyHybridProof`, `generateMLDSA44KeyPair`, hybrid post-quantum primitives
- `MemoryKeyStore`, `EncryptedFileKeyStore`, `resolveDefaultStore`, saved identities, with the errors `IdentityError`, `IdentityLockedError`, `WrongPasswordError`, `IdentityDamagedError`, `IdentityExistsError` and `IdentityNotFoundError`
- `splitIdentity`, `recoverIdentity`, `splitSecret`, `combineShares`, recovery shares, and `RECOVERY_SHARE_PREFIX` (`vouch-recovery-2:`, the text every share starts with)
- `VouchClient` and the daemon client error types, daemon-delegation client

## License

Apache-2.0. See [LICENSE](https://github.com/vouch-protocol/vouch/blob/main/LICENSE) in the monorepo.

## Documentation

- specification draft: https://vouch-protocol.com/specs/SPEC/
- Hybrid Post-Quantum Implementation Guide: https://github.com/vouch-protocol/vouch/blob/main/docs/hybrid-pq-implementation-guide.md
- Defensive Prior Art Disclosures (CC0): https://github.com/vouch-protocol/vouch/tree/main/docs/disclosures

## Repository

[github.com/vouch-protocol/vouch](https://github.com/vouch-protocol/vouch) (monorepo, this package lives under `packages/sdk-ts/`).
