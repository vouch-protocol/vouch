# @vouch-protocol-official/core-wasm

The canonical Vouch Protocol core, compiled to WebAssembly for browsers and
Node.js. It is a thin wrapper over one byte-exact Rust crate (`vouch-core`), the
same core that powers the native and mobile SDKs, so every platform produces and
verifies identical bytes. No JCS or proof logic is re-implemented per language.

Apache-2.0. Part of the Vouch Protocol (https://vouch-protocol.org).

## What it does

- **JCS canonicalization** (RFC 8785)
- **Ed25519** keygen, sign, verify
- **did:key** and **multikey** (Ed25519, ML-DSA-44, SLH-DSA-SHA2-128s) encode/decode
- **Data Integrity proofs**, cryptosuite `eddsa-jcs-2022` (build/verify)
- **Vouch credentials** build and verify (with validity-window checks)
- **Delegation** time-bound chain validation
- **Post-quantum**: ML-DSA-44 (FIPS 204), SLH-DSA-SHA2-128s (FIPS 205) and
  proof sets (one Ed25519 proof with an ML-DSA-44 proof, an SLH-DSA proof, or
  both, each an independent proof). The earlier composite
  `hybrid-eddsa-mldsa44-jcs-2026` proof is refused by every verifier as of
  4.0; issue such credentials again as a proof set
- **Revocation**: BitstringStatusList status checks
- **Pacing**: the checks that keep AI development at an agreed pace, such as
  a wait anyone can check before a step up in capability, safety thresholds
  committed before testing, and enough human review behind each step. Call
  `limitsRules` with the rule's name, for example
  `core.limitsRules(JSON.stringify({ fn: 'pacing.fuse.verify', seed, steps, proof }))`.
  New in 5.1.0: a pacing record can carry two signatures. Sign it with
  `signDual`, and give the check each signer's ML-DSA key as
  `mldsaKeys: { [did]: multikey }`. With no such key, a record with one signature
  is checked as before. To refuse those, say `requirePostQuantum: true`

## Install

```
npm install @vouch-protocol-official/core-wasm
```

## Usage (browser)

The package is built with the `web` target, so you initialize the WASM module
once, then call the functions. Binary values (keys, messages, signatures) are
base64 strings; credentials and proofs are JSON strings.

```js
import init, * as core from '@vouch-protocol-official/core-wasm';

await init(); // fetches the .wasm next to the module

const kp = JSON.parse(core.generateEd25519());
const signed = core.attachProof(
  JSON.stringify(myCredential),
  kp.seed_b64,
  kp.did_key + '#key-1',
  '2026-04-26T10:00:00Z'
);
const ok = core.verifyProof(signed, kp.public_b64); // true
```

## Usage (Node.js, ESM)

Two Node-specific notes:

1. Pass the wasm bytes to `init` (no fetch in Node):

   ```js
   import init, * as core from '@vouch-protocol-official/core-wasm';
   import { readFileSync } from 'fs';
   import { createRequire } from 'module';
   const require = createRequire(import.meta.url);
   const wasmPath = require.resolve('@vouch-protocol-official/core-wasm/vouch_core_wasm_bg.wasm');
   await init({ module_or_path: readFileSync(wasmPath) });
   ```

   Save it as an `.mjs` file, or as a `.js` file in a package whose
   `package.json` has `"type": "module"`, since it uses `import` and top-level
   `await`.

2. Key generation and ML-DSA signing need a CSPRNG. Browsers expose it natively;
   under Node ESM you must make Web Crypto global before calling those functions
   (verification and deterministic signing do not need this):

   ```js
   import { webcrypto } from 'node:crypto';
   if (!globalThis.crypto) globalThis.crypto = webcrypto;
   ```

## Next.js / bundlers

This is a WASM module. With the App Router, call `init()` in a client component
(or a server action) before using the API, and ensure your bundler serves the
`.wasm` asset. With Webpack set `experiments.asyncWebAssembly = true`; with
Turbopack and Vite the default wasm handling works.

## API

All functions return strings (JSON or base64) or booleans, and throw on bad
input. Highlights:

- `canonicalize(json) -> string`
- `generateEd25519() -> {seed_b64, public_b64, multikey, did_key}` (JSON)
- `ed25519Sign(seed_b64, message_b64) -> string`, `ed25519Verify(public_b64, message_b64, signature_b64) -> bool`
- `encodeEd25519Multikey(public_b64) -> string`, `decodeMultikey(mk) -> {algorithm, raw_b64}`
- `generateMldsa() -> {secret_b64, public_b64}` (JSON) and `encodeMldsaMultikey(public_b64) -> string`: an ML-DSA key pair for a robot builder's `mldsaSecretKey` and `mldsaPublicKey`, and its public key as a check's `mldsaKeys` takes it
- `didKeyFromEd25519(public_b64) -> string`, `ed25519FromDidKey(did) -> string`
- `buildProof(credentialJson, seed_b64, verificationMethod, createdIso) -> proofJson`
- `attachProof(credentialJson, seed_b64, verificationMethod, created) -> string`, `verifyProof(credentialJson, public_b64) -> bool`
- `verify(credentialJson, public_b64, nowIso, clockSkewSeconds) -> {proofValid, timeValid, valid}`
- `verifyWithKeys(credentialJson, ed25519_b64, mldsa_b64?, nowIso, clockSkewSeconds, trustedRootJson, requirePostQuantum, slhdsa128_b64?)`: the same verdict, for every proof shape, with the trusted root a delegation chain must start from (a JSON array of DIDs, or a JSON object of DID to base64 Ed25519 key)
- `verifyChainTimeBound(chainJson, nowIso, clockSkewSeconds) -> bool`
- `generateMldsa(level?) -> {secret_b64, public_b64}` (level "ML-DSA-44", the default, or "ML-DSA-65"), `mldsaSign(...)`, `mldsaVerify(...)`
- `signDual(...)`, `verifyDual(...)`, `verifyProofSet(credentialJson, ed25519_b64, mldsa_b64?, slhdsa128_b64?) -> bool`
- `generateSlhdsa128()`, `slhdsa128PublicKey(requestJson)`, `slhdsa128Sign(requestJson)`, `slhdsa128Verify(requestJson)` (JSON in, JSON out)
- `verifyStatus(credentialStatusJson, statusListCredentialJson) -> bool`
- `statusListRules(requestJson)`: the status list rules (`keysNeeded`, `validate`, `bit`, `decode`)
- `roboticsCall(name, requestJson)` and `roboticsCallLimited(name, requestJson, maxInputBytes, maxItems)`: every robotics check and builder, JSON in and out; the log and history checks read up to 64 MiB and 1,000,000 items by default, at most 256 MiB here
- `verifyDelegatedChain`, `presentedChainProblem`, `fleetRevocationCandidates` and the `recovery*` functions
- `helpFor(reason, detail?) -> string | undefined`: what to do next after a refusal, in one or two plain sentences
- `codeFor(reason, detail?) -> string | undefined`: one fixed word for a refused chain of grants or a credential used again, such as `scope_exceeds_parent`, spelled the same in every language
- `version() -> string`

## Interop

Output is verified byte-for-byte against shared cross-language vectors in
`test-vectors/` (JCS, eddsa-jcs-2022, hybrid ML-DSA, BitstringStatusList). A
proof built here verifies in the TypeScript, Python, and Go SDKs and vice versa.
