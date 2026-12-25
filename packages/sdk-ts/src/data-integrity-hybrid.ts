/**
 * Post-quantum credentials as a Data Integrity proof set (TypeScript).
 *
 * The credential carries a `proof` ARRAY of independent proofs: exactly one
 * `eddsa-jcs-2022` proof, and one proof for each post-quantum suite the
 * issuer signs with, `mldsa44-jcs-2024` (ML-DSA-44, FIPS 204) and/or
 * `slhdsa128-jcs-2024` (SLH-DSA-SHA2-128s, FIPS 205). Each proof is computed
 * over the same unsecured document with only its own proof configuration,
 * and each verifies on its own, so a verifier that understands only some of
 * the cryptosuites can still check those proofs. The Ed25519 proof is always
 * required. See PAD-040 §3.3a for the proof-set carrier embodiment.
 *
 * One pre-alignment identifier is accepted on verification: `mldsa44-jcs-2026`
 * (its proofValue is base64url, "u", like the current one). The v1.6.x
 * composite proof (`hybrid-eddsa-mldsa44-jcs-2026`, one proofValue holding
 * both signatures) is refused by every verifier as of 4.0, and nothing here
 * builds or reads it. Issue such credentials again as a proof set.
 *
 * The proof set's rules (signing inputs, proof shapes, proofValue encodings,
 * verification of every member, the suite count) run in the Rust core
 * (`proofRules`), the reference's rules. ML-DSA-44 signing and key generation
 * use `@noble/post-quantum`; SLH-DSA signing runs on the core.
 */

import * as crypto from 'crypto';
import { createRequire } from 'node:module';

import { core, coreJson } from './core';
import {
  attachSignature,
  buildProof,
  ed25519RawPublicKey,
  prepareProof,
  CRYPTOSUITE_ID as EDDSA_CRYPTOSUITE_ID,
} from './data-integrity';
import { proofCall, proofVerdict } from './proof-rules';
import type { DataIntegrityProof } from './data-integrity';

// @noble/post-quantum is a dependency of this package. It is loaded lazily on
// first use (not at module load) so that importing the SDK never requires it
// to be installed, and so the package imports cleanly under ESM. We pin to
// ^0.4 because that line ships a CJS build resolvable via `createRequire`.
//
// API note: the 0.4.x signature is `sign(secretKey, msg)` and
// `verify(publicKey, msg, sig)`. The 0.6.x line moved to `sign(msg, secretKey)`
// and `verify(sig, msg, publicKey)`. We follow 0.4.x here. Wire format
// (raw signature bytes) is identical across versions.
export interface MlDsa44 {
  keygen(seed?: Uint8Array): { secretKey: Uint8Array; publicKey: Uint8Array };
  sign(secretKey: Uint8Array, msg: Uint8Array): Uint8Array;
  verify(publicKey: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean;
}

let _mlDsa44: MlDsa44 | undefined;

/**
 * Lazily resolve the ML-DSA-44 implementation from the optional
 * `@noble/post-quantum` peer dependency. Uses `createRequire` so it works in
 * both the CJS and ESM builds (esbuild rewrites a bare `require()` into a
 * throwing shim in ESM output, and empties `import.meta` in CJS output, so the
 * CJS build anchors on `__filename` instead). Throws a clear, actionable error
 * if the optional dependency is not installed.
 */
export function getMlDsa44(): MlDsa44 {
  if (_mlDsa44) return _mlDsa44;
  let mod: { ml_dsa44?: MlDsa44; default?: { ml_dsa44?: MlDsa44 } };
  try {
    const req = createRequire(
      typeof __filename === 'string' ? __filename : import.meta.url
    );
    mod = req('@noble/post-quantum/ml-dsa');
  } catch (err) {
    throw new Error(
      'The hybrid post-quantum profile requires the optional peer dependency ' +
      '"@noble/post-quantum" (^0.4). Install it with `npm install @noble/post-quantum` ' +
      'to use hybrid Ed25519 + ML-DSA-44 proofs. Original error: ' +
      (err instanceof Error ? err.message : String(err))
    );
  }
  const impl = mod.ml_dsa44 ?? mod.default?.ml_dsa44;
  if (!impl) {
    throw new Error('@noble/post-quantum/ml-dsa did not export `ml_dsa44`.');
  }
  _mlDsa44 = impl;
  return _mlDsa44;
}

/** True when the optional `@noble/post-quantum` package can be loaded. */
export function postQuantumAvailable(): boolean {
  try {
    getMlDsa44();
    return true;
  } catch {
    return false;
  }
}

/** The W3C Quantum-Resistant Cryptosuites identifier for ML-DSA-44 over JCS. */
export const MLDSA44_CRYPTOSUITE_ID = 'mldsa44-jcs-2024';
/** Pre-alignment ML-DSA identifier, accepted on verification only. */
export const MLDSA44_LEGACY_CRYPTOSUITE_ID = 'mldsa44-jcs-2026';
/**
 * The W3C Quantum-Resistant Cryptosuites identifier for SLH-DSA-SHA2-128s
 * (FIPS 205) over JCS.
 */
export const SLHDSA128_CRYPTOSUITE_ID = 'slhdsa128-jcs-2024';
export { EDDSA_CRYPTOSUITE_ID };

/** The cryptosuites a proof set can carry, in the order they are written. */
export const PROOF_SET_SUITES = [
  EDDSA_CRYPTOSUITE_ID,
  MLDSA44_CRYPTOSUITE_ID,
  SLHDSA128_CRYPTOSUITE_ID,
] as const;

/**
 * Why a proof whose cryptosuite no verifier accepts is refused. The v1.6.x
 * composite `hybrid-eddsa-mldsa44-jcs-2026` proof gets this answer.
 */
export const REASON_UNSUPPORTED_CRYPTOSUITE = 'a proof uses an unsupported cryptosuite';
/**
 * Why a credential whose proofs lack a cryptosuite the verifier requires is
 * refused.
 */
export const REASON_REQUIRED_SUITE_MISSING =
  "the credential's proofs do not include a required cryptosuite";


export interface HybridKeyPair {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}

/**
 * Generate a fresh ML-DSA-44 keypair via @noble/post-quantum.
 */
export function generateMLDSA44KeyPair(seed?: Uint8Array): HybridKeyPair {
  const ml_dsa44 = getMlDsa44();
  const { secretKey, publicKey } = ml_dsa44.keygen(seed);
  return { secretKey, publicKey };
}

// ---------------------------------------------------------------------------
// SLH-DSA-SHA2-128s, on the Rust core
// ---------------------------------------------------------------------------

function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64');
}

/**
 * Generate a fresh SLH-DSA-SHA2-128s keypair: a 32-byte public key and a
 * 64-byte secret key (which holds the public key, its last 32 bytes).
 *
 * @example
 * ```ts
 * import { generateSLHDSA128KeyPair } from '@vouch-protocol-official/sdk';
 *
 * const { publicKey, secretKey } = generateSLHDSA128KeyPair();
 * console.log(publicKey.length, secretKey.length); // 32 64
 * ```
 */
export function generateSLHDSA128KeyPair(): HybridKeyPair {
  const made = JSON.parse(core().slhdsa128Generate()) as { publicKey: string; secretKey: string };
  return {
    publicKey: new Uint8Array(Buffer.from(made.publicKey, 'base64')),
    secretKey: new Uint8Array(Buffer.from(made.secretKey, 'base64')),
  };
}

/**
 * The 32-byte public key of an SLH-DSA-SHA2-128s secret key. Throws when the
 * secret key is not 64 bytes or does not hold the public key that belongs to
 * it.
 *
 * @example
 * ```ts
 * import { generateSLHDSA128KeyPair, slhdsa128PublicKey } from '@vouch-protocol-official/sdk';
 *
 * const pair = generateSLHDSA128KeyPair();
 * const again = slhdsa128PublicKey(pair.secretKey);
 * console.log(Buffer.from(again).equals(Buffer.from(pair.publicKey))); // true
 * ```
 */
export function slhdsa128PublicKey(secretKey: Uint8Array): Uint8Array {
  const answer = coreJson<{ publicKey: string }>(core().slhdsa128PublicKey, {
    secretKey: b64(secretKey),
  });
  return new Uint8Array(Buffer.from(answer.publicKey, 'base64'));
}

/**
 * Sign `message` with SLH-DSA-SHA2-128s (pure, empty context, hedged).
 * Returns the 7856-byte signature.
 *
 * @example
 * ```ts
 * import { generateSLHDSA128KeyPair, slhdsa128Sign } from '@vouch-protocol-official/sdk';
 *
 * const pair = generateSLHDSA128KeyPair();
 * const signature = slhdsa128Sign(pair.secretKey, new TextEncoder().encode('hello'));
 * console.log(signature.length); // 7856
 * ```
 */
export function slhdsa128Sign(secretKey: Uint8Array, message: Uint8Array): Uint8Array {
  const answer = coreJson<{ signature: string }>(core().slhdsa128Sign, {
    secretKey: b64(secretKey),
    message: b64(message),
  });
  return new Uint8Array(Buffer.from(answer.signature, 'base64'));
}

/**
 * True when `signature` is the SLH-DSA-SHA2-128s signature of `message`
 * under `publicKey`. A key or a signature of the wrong length is false.
 *
 * @example
 * ```ts
 * import { generateSLHDSA128KeyPair, slhdsa128Sign, slhdsa128Verify } from '@vouch-protocol-official/sdk';
 *
 * const pair = generateSLHDSA128KeyPair();
 * const message = new TextEncoder().encode('hello');
 * const signature = slhdsa128Sign(pair.secretKey, message);
 * console.log(slhdsa128Verify(pair.publicKey, message, signature)); // true
 * ```
 */
export function slhdsa128Verify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  const answer = coreJson<{ valid: boolean }>(core().slhdsa128Verify, {
    publicKey: b64(publicKey),
    message: b64(message),
    signature: b64(signature),
  });
  return answer.valid === true;
}

/** Strip any `proof` member, yielding the unsecured document. */
function stripProof(credential: Record<string, unknown>): Record<string, unknown> {
  const base: Record<string, unknown> = { ...credential };
  delete base.proof;
  return base;
}

const B64URL = /^[A-Za-z0-9_-]*$/;

/**
 * Decode unpadded base64url strictly: only the base64url alphabet, no padding,
 * no whitespace, a length that is not 1 mod 4, and zero unused trailing bits,
 * so each byte string has exactly one spelling. (Node's own decoder skips
 * characters it does not know and ignores the trailing bits.)
 */
export function decodeBase64UrlStrict(s: string): Uint8Array {
  if (typeof s !== 'string' || !B64URL.test(s) || s.length % 4 === 1) {
    throw new Error('not strict base64url without padding');
  }
  const out = new Uint8Array(Buffer.from(s, 'base64url'));
  if (Buffer.from(out).toString('base64url') !== s) {
    throw new Error('base64url has non-zero trailing bits');
  }
  return out;
}

/** A proofValue of `cryptosuite` decoded in the core (the reference's rules). */
function decodeProofValue(cryptosuite: string, proofValue: unknown): Uint8Array {
  const out = proofCall<{ signature: string }>({
    op: 'decodeProofValue',
    cryptosuite,
    proofValue: proofValue === undefined ? null : proofValue,
  });
  return new Uint8Array(Buffer.from(out.signature, 'base64'));
}

/**
 * Decode an SLH-DSA-SHA2-128s proofValue to exactly 7856 bytes: multibase
 * base64url without padding ("u"), read strictly (in the core).
 */
export function decodeSlhDsaProofValue(proofValue: unknown): Uint8Array {
  return decodeProofValue(SLHDSA128_CRYPTOSUITE_ID, proofValue);
}

/**
 * Decode an ML-DSA-44 proofValue to exactly 2420 bytes: multibase base64url
 * without padding ("u"), read strictly (in the core).
 */
export function decodeMlDsaProofValue(proofValue: unknown): Uint8Array {
  return decodeProofValue(MLDSA44_CRYPTOSUITE_ID, proofValue);
}

export interface BuildProofSetOptions {
  ed25519PrivateKey: crypto.KeyObject;
  /** verificationMethod for the Ed25519 proof (conventionally #key-1). */
  ed25519VerificationMethod: string;
  /** The ML-DSA-44 secret key: adds an `mldsa44-jcs-2024` proof. */
  mldsa44SecretKey?: Uint8Array;
  /** The SLH-DSA-SHA2-128s secret key: adds an `slhdsa128-jcs-2024` proof. */
  slhdsa128SecretKey?: Uint8Array;
  /**
   * verificationMethod for the ML-DSA-44 proof. When omitted it is derived
   * from the Ed25519 identifier by {@link hybridVerificationMethodPair} (the
   * #key-2 slot on the same DID).
   */
  mldsa44VerificationMethod?: string;
  /**
   * verificationMethod for the SLH-DSA proof. When omitted it is the #key-3
   * slot on the same DID ({@link slhdsa128VerificationMethodFor}).
   */
  slhdsa128VerificationMethod?: string;
  proofPurpose?: string;
  created?: Date;
}

export interface BuildDualProofOptions extends BuildProofSetOptions {
  mldsa44SecretKey: Uint8Array;
}

/**
 * Build a proof set: an ARRAY of independent Data Integrity proofs over the
 * same unsecured document, the `eddsa-jcs-2022` proof first, then an
 * `mldsa44-jcs-2024` proof and an `slhdsa128-jcs-2024` proof for each
 * post-quantum key given. Each proof stands alone and every one must verify.
 * A post-quantum proofValue is the multibase base64url-nopad ("u") encoding
 * specified by the Quantum-Resistant Cryptosuites; the classical suite keeps
 * base58btc ("z"). Throws when no post-quantum key is given.
 *
 * @example
 * ```ts
 * import * as crypto from 'node:crypto';
 * import { buildVouchCredential, generateSLHDSA128KeyPair, buildProofSet } from '@vouch-protocol-official/sdk';
 *
 * const ed = crypto.generateKeyPairSync('ed25519');
 * const slh = generateSLHDSA128KeyPair();
 * const credential = buildVouchCredential({
 *   issuerDid: 'did:web:agent.example.com',
 *   intent: { action: 'read', target: 'reports', resource: 'https://api.example.com/reports/1' },
 * }) as unknown as Record<string, unknown>;
 * const options = {
 *   ed25519PrivateKey: ed.privateKey,
 *   ed25519VerificationMethod: 'did:web:agent.example.com#key-1',
 *   slhdsa128SecretKey: slh.secretKey,
 * };
 * const proofs = buildProofSet(credential, options);
 * console.log(proofs.map((p) => p.cryptosuite)); // [ 'eddsa-jcs-2022', 'slhdsa128-jcs-2024' ]
 * ```
 */
export function buildProofSet(
  credential: Record<string, unknown>,
  opts: BuildProofSetOptions
): DataIntegrityProof[] {
  if (!opts.mldsa44SecretKey && !opts.slhdsa128SecretKey) {
    throw new Error('a proof set needs at least one post-quantum key');
  }
  const base = stripProof(credential);
  const created = opts.created ?? new Date();
  const proofPurpose = opts.proofPurpose ?? 'assertionMethod';
  const paired = pairedMethods(opts.ed25519VerificationMethod);

  const proofs: DataIntegrityProof[] = [
    buildProof(base, {
      privateKey: opts.ed25519PrivateKey,
      verificationMethod: opts.ed25519VerificationMethod,
      proofPurpose,
      created,
    }),
  ];
  if (opts.mldsa44SecretKey) {
    const { proof, signingInput } = prepareProof(base, {
      cryptosuite: MLDSA44_CRYPTOSUITE_ID,
      verificationMethod: opts.mldsa44VerificationMethod ?? paired.mldsa44,
      proofPurpose,
      created,
    });
    proofs.push(attachSignature(proof, getMlDsa44().sign(opts.mldsa44SecretKey, signingInput)));
  }
  if (opts.slhdsa128SecretKey) {
    const { proof, signingInput } = prepareProof(base, {
      cryptosuite: SLHDSA128_CRYPTOSUITE_ID,
      verificationMethod: opts.slhdsa128VerificationMethod ?? paired.slhdsa128,
      proofPurpose,
      created,
    });
    proofs.push(attachSignature(proof, slhdsa128Sign(opts.slhdsa128SecretKey, signingInput)));
  }
  return proofs;
}

/**
 * Build a proof set ({@link buildProofSet}) and attach it to the credential
 * under `proof`, replacing any existing proof.
 *
 * @example
 * ```ts
 * import * as crypto from 'node:crypto';
 * import { buildVouchCredential, generateSLHDSA128KeyPair, signProofSet } from '@vouch-protocol-official/sdk';
 *
 * const ed = crypto.generateKeyPairSync('ed25519');
 * const slh = generateSLHDSA128KeyPair();
 * const credential = buildVouchCredential({
 *   issuerDid: 'did:web:agent.example.com',
 *   intent: { action: 'read', target: 'reports', resource: 'https://api.example.com/reports/1' },
 * }) as unknown as Record<string, unknown>;
 * const options = {
 *   ed25519PrivateKey: ed.privateKey,
 *   ed25519VerificationMethod: 'did:web:agent.example.com#key-1',
 *   slhdsa128SecretKey: slh.secretKey,
 * };
 * const signed = signProofSet(credential, options);
 * console.log(Array.isArray(signed.proof)); // true
 * ```
 */
export function signProofSet(
  credential: Record<string, unknown>,
  opts: BuildProofSetOptions
): Record<string, unknown> {
  return { ...stripProof(credential), proof: buildProofSet(credential, opts) };
}

/**
 * Build a dual proof: an ARRAY of two independent Data Integrity proofs,
 * `eddsa-jcs-2022` and `mldsa44-jcs-2024`, over the same unsecured document.
 * Each proof stands alone and both must verify. A signer that also passes an
 * SLH-DSA key gets a third proof ({@link buildProofSet}).
 */
export function buildDualProof(
  credential: Record<string, unknown>,
  opts: BuildDualProofOptions
): DataIntegrityProof[] {
  if (!opts.mldsa44SecretKey) {
    throw new Error('a dual proof needs the ML-DSA-44 secret key');
  }
  return buildProofSet(credential, opts);
}

/**
 * Build a dual proof and attach it to the credential under `proof`, replacing
 * any existing proof.
 */
export function signDual(
  credential: Record<string, unknown>,
  opts: BuildDualProofOptions
): Record<string, unknown> {
  return { ...stripProof(credential), proof: buildDualProof(credential, opts) };
}

/**
 * True if `proof` is a proof set carrying an ML-DSA-44 proof (either the
 * specified `mldsa44-jcs-2024` identifier or the pre-alignment one).
 */
export function isMlDsaCryptosuite(cryptosuite: unknown): boolean {
  return (
    cryptosuite === MLDSA44_CRYPTOSUITE_ID ||
    cryptosuite === MLDSA44_LEGACY_CRYPTOSUITE_ID
  );
}

/** Raw bytes as base64 for the core, or null when not given. */
function keyB64(key: Uint8Array | undefined): string | undefined {
  if (key === undefined) return undefined;
  if (!(key instanceof Uint8Array)) throw new Error('a post-quantum public key must be bytes');
  return Buffer.from(key).toString('base64');
}

/** The Ed25519 key for the core: all-zero bytes (refused as weak) when not Ed25519. */
function edB64(key: crypto.KeyObject): string {
  return Buffer.from(ed25519RawPublicKey(key) ?? new Uint8Array(32)).toString('base64');
}

export interface ProofSetKeys {
  mldsa44PublicKey?: Uint8Array;
  slhdsa128PublicKey?: Uint8Array;
}

/**
 * Verify a proof set with the issuer's keys: the Ed25519 proof and every
 * post-quantum proof in the array MUST validate. Returns true only when the
 * array is a proof set and every proof in it verified. A post-quantum proof
 * whose key is not given fails the set.
 *
 * The rules run in the core, in the reference's order:
 *
 * - `proof` must be an array (else throws).
 * - The array must be a proof set: exactly one `eddsa-jcs-2022` proof, at
 *   least one post-quantum proof, and at most one proof of each post-quantum
 *   suite. A member of any other cryptosuite (the v1.6.x composite
 *   included), a missing or second `eddsa-jcs-2022` proof, or two proofs of
 *   one post-quantum suite makes the answer false.
 * - The `eddsa-jcs-2022` member must verify with the Ed25519 key, the
 *   ML-DSA-44 member (exact `DataIntegrityProof` type, exact cryptosuite,
 *   proofValue of exactly 2420 bytes) with the ML-DSA-44 key, and the
 *   SLH-DSA member (proofValue of exactly 7856 bytes) with the SLH-DSA key.
 *   One failing member fails the whole set; a malformed member throws.
 *
 * A proof set speaks for the credential's `issuer`, which is a DID: every proof
 * in it has `proofPurpose` `assertionMethod` and a `verificationMethod` that
 * names a key of the issuer (the naming rule of {@link proofNamesIssuer}), as
 * in {@link Verifier.verify}. Anything else makes the answer false. For a document
 * that someone other than its issuer signed, check its Ed25519 proof with
 * {@link verifyProof}.
 *
 * @example
 * ```ts
 * import * as crypto from 'node:crypto';
 * import { buildVouchCredential, generateSLHDSA128KeyPair, signProofSet, verifyProofSet } from '@vouch-protocol-official/sdk';
 *
 * const ed = crypto.generateKeyPairSync('ed25519');
 * const slh = generateSLHDSA128KeyPair();
 * const credential = buildVouchCredential({
 *   issuerDid: 'did:web:agent.example.com',
 *   intent: { action: 'read', target: 'reports', resource: 'https://api.example.com/reports/1' },
 * }) as unknown as Record<string, unknown>;
 * const options = {
 *   ed25519PrivateKey: ed.privateKey,
 *   ed25519VerificationMethod: 'did:web:agent.example.com#key-1',
 *   slhdsa128SecretKey: slh.secretKey,
 * };
 * const signed = signProofSet(credential, options);
 * console.log(verifyProofSet(signed, ed.publicKey, { slhdsa128PublicKey: slh.publicKey })); // true
 * ```
 */
export function verifyProofSet(
  credential: Record<string, unknown>,
  ed25519PublicKey: crypto.KeyObject,
  keys: ProofSetKeys
): boolean {
  return proofVerdict({
    op: 'verifySet',
    document: credential,
    ed25519Key: edB64(ed25519PublicKey),
    mldsa44Key: keyB64(keys.mldsa44PublicKey),
    slhdsa128Key: keyB64(keys.slhdsa128PublicKey),
  });
}

/**
 * Verify a dual proof: both the Ed25519 and the ML-DSA-44 proof in the array
 * MUST validate, and both name a key of the credential's issuer. Returns true
 * only if the array is a proof set of those two proofs and both validate. Accepts the pre-alignment
 * `mldsa44-jcs-2026` identifier and the pre-alignment signing input; the
 * ML-DSA proofValue must be base64url ("u"). A set that also carries an
 * SLH-DSA proof fails here, because this call has no key to check it with;
 * use {@link verifyProofSet} for one. The rules are those of
 * {@link verifyProofSet}.
 */
export function verifyDualProof(
  credential: Record<string, unknown>,
  ed25519PublicKey: crypto.KeyObject,
  mldsa44PublicKey: Uint8Array
): boolean {
  return proofVerdict({
    op: 'verifySet',
    dual: true,
    document: credential,
    ed25519Key: edB64(ed25519PublicKey),
    mldsa44Key: keyB64(mldsa44PublicKey),
  });
}

/**
 * The cryptosuites of a credential's proof as a verifier counts them: one
 * `eddsa-jcs-2022` proof object is that one suite; a proof set (exactly one
 * `eddsa-jcs-2022` proof, at least one post-quantum proof, at most one of
 * each) is its members' suites, in the order of {@link PROOF_SET_SUITES};
 * anything else is none.
 *
 * @example
 * ```ts
 * import * as crypto from 'node:crypto';
 * import { buildVouchCredential, generateSLHDSA128KeyPair, proofSuites, signProofSet } from '@vouch-protocol-official/sdk';
 *
 * const ed = crypto.generateKeyPairSync('ed25519');
 * const slh = generateSLHDSA128KeyPair();
 * const credential = buildVouchCredential({
 *   issuerDid: 'did:web:agent.example.com',
 *   intent: { action: 'read', target: 'reports', resource: 'https://api.example.com/reports/1' },
 * }) as unknown as Record<string, unknown>;
 * const options = {
 *   ed25519PrivateKey: ed.privateKey,
 *   ed25519VerificationMethod: 'did:web:agent.example.com#key-1',
 *   slhdsa128SecretKey: slh.secretKey,
 * };
 * console.log(proofSuites(signProofSet(credential, options))); // [ 'eddsa-jcs-2022', 'slhdsa128-jcs-2024' ]
 * ```
 */
export function proofSuites(credential: Record<string, unknown>): string[] {
  return proofCall<{ suites: string[] }>({ op: 'proofSuites', document: credential }).suites;
}

/** The ML-DSA-44 and SLH-DSA verificationMethods paired with an Ed25519 one. */
function pairedMethods(verificationMethod: string): { mldsa44: string; slhdsa128: string } {
  return proofCall<{ mldsa44: string; slhdsa128: string }>({ op: 'pairedMethods', verificationMethod });
}

/**
 * The SLH-DSA verificationMethod that pairs with an Ed25519 one: the #key-3
 * slot of the same DID.
 *
 * @example
 * ```ts
 * import { slhdsa128VerificationMethodFor } from '@vouch-protocol-official/sdk';
 *
 * console.log(slhdsa128VerificationMethodFor('did:web:agent.example.com#key-1'));
 * ```
 */
export function slhdsa128VerificationMethodFor(verificationMethod: string): string {
  return pairedMethods(verificationMethod).slhdsa128;
}

/**
 * Derive the (#key-1, #key-2) verificationMethod pair from a single
 * verificationMethod identifier. The convention is that the proof's
 * verificationMethod points at the Ed25519 key (#key-1) and the
 * ML-DSA-44 key sits at the parallel slot (#key-2) on the same DID.
 */
export function hybridVerificationMethodPair(
  verificationMethod: string
): { ed25519: string; mldsa44: string } {
  return { ed25519: verificationMethod, mldsa44: pairedMethods(verificationMethod).mldsa44 };
}
