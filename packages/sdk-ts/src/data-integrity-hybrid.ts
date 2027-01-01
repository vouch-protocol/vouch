/**
 * Post-quantum credentials as a Data Integrity proof set (TypeScript).
 *
 * The credential carries a `proof` ARRAY of independent proofs: exactly one
 * `eddsa-jcs-2022` proof, and one proof for each post-quantum suite the
 * issuer signs with: one ML-DSA proof (FIPS 204) of the key's level,
 * `mldsa44-jcs-2024` (the default) or `mldsa65-jcs-2024`, and/or
 * `slhdsa128-jcs-2024` (SLH-DSA-SHA2-128s, FIPS 205). `mldsa87-jcs-2024` is
 * built but switched off: the W3C draft does not define it yet, so it is
 * refused with {@link REASON_SUITE_NOT_DEFINED}. Each proof is computed
 * over the same unsecured document with only its own proof configuration,
 * and each verifies on its own, so a verifier that understands only some of
 * the cryptosuites can still check those proofs. The Ed25519 proof is always
 * required. See PAD-040 §3.3a for the proof-set carrier embodiment.
 *
 * The pre-alignment identifier `mldsa44-jcs-2026` and the pre-alignment
 * signing input are refused since 5.0. The v1.6.x
 * composite proof (`hybrid-eddsa-mldsa44-jcs-2026`, one proofValue holding
 * both signatures) is refused by every verifier as of 4.0, and nothing here
 * builds or reads it. Issue such credentials again as a proof set.
 *
 * The proof set's rules (signing inputs, proof shapes, proofValue encodings,
 * verification of every member, the suite count) run in the Rust core
 * (`proofRules`), the reference's rules. The core also picks each suite's
 * hash, in one place: SHA-256 for `mldsa44-jcs-2024`, SHA-384 for
 * `mldsa65-jcs-2024` (as the W3C draft says), SHA-512 for `mldsa87-jcs-2024`.
 * ML-DSA signing and key generation use `@noble/post-quantum` at the key's
 * level; SLH-DSA signing runs on the core.
 */

import * as crypto from 'crypto';
import { packageRequire } from './node-builtin';

import { core, coreJson } from './core';
import {
  attachSignature,
  buildProof,
  ed25519RawPublicKey,
  prepareProof,
  CRYPTOSUITE_ID as EDDSA_CRYPTOSUITE_ID,
} from './data-integrity';
import { proofCall, proofVerdict } from './proof-rules';
import { MLDSA_RENAMED, refuseRenamed } from './renamed';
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
export interface MlDsa {
  keygen(seed?: Uint8Array): { secretKey: Uint8Array; publicKey: Uint8Array };
  sign(secretKey: Uint8Array, msg: Uint8Array): Uint8Array;
  verify(publicKey: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean;
}

/** An ML-DSA level (FIPS 204): 44 is the default, 65 an option, 87 switched off. */
export type MlDsaLevel = 44 | 65 | 87;

const mlDsaByLevel = new Map<MlDsaLevel, MlDsa>();

/**
 * Lazily resolve the ML-DSA implementation of `level` from the
 * `@noble/post-quantum` dependency, with the package's own require
 * (`packageRequire`), so it loads the same way in the CJS and ESM builds.
 * Throws a clear, actionable error if the package is not installed.
 */
export function getMlDsa(level: MlDsaLevel = 44): MlDsa {
  const cached = mlDsaByLevel.get(level);
  if (cached) return cached;
  type Exports = Partial<Record<string, MlDsa>>;
  let mod: Exports & { default?: Exports };
  try {
    mod = packageRequire()('@noble/post-quantum/ml-dsa');
  } catch (err) {
    throw new Error(
      'Post-quantum signing needs the package "@noble/post-quantum" (^0.4). ' +
      'Install it with `npm install @noble/post-quantum`. Original error: ' +
      (err instanceof Error ? err.message : String(err))
    );
  }
  const name = `ml_dsa${level}`;
  const impl = mod[name] ?? mod.default?.[name];
  if (!impl) {
    throw new Error(`@noble/post-quantum/ml-dsa did not export \`${name}\`.`);
  }
  mlDsaByLevel.set(level, impl);
  return impl;
}

/** True when the `@noble/post-quantum` package can be loaded. */
export function postQuantumAvailable(): boolean {
  try {
    getMlDsa(44);
    return true;
  } catch {
    return false;
  }
}

/** The W3C Quantum-Resistant Cryptosuites identifier for ML-DSA-44 over JCS. */
export const MLDSA44_CRYPTOSUITE_ID = 'mldsa44-jcs-2024';
/** ML-DSA-65 over JCS, with SHA-384, as the W3C draft defines it. */
export const MLDSA65_CRYPTOSUITE_ID = 'mldsa65-jcs-2024';
/**
 * ML-DSA-87 over JCS, with SHA-512. Built, but switched off until the W3C
 * draft defines it: the core refuses it with {@link REASON_SUITE_NOT_DEFINED}.
 */
export const MLDSA87_CRYPTOSUITE_ID = 'mldsa87-jcs-2024';
/**
 * The W3C Quantum-Resistant Cryptosuites identifier for SLH-DSA-SHA2-128s
 * (FIPS 205) over JCS.
 */
export const SLHDSA128_CRYPTOSUITE_ID = 'slhdsa128-jcs-2024';
export { EDDSA_CRYPTOSUITE_ID };

/** The ML-DSA suite of each level. */
export const MLDSA_SUITE_OF_LEVEL: Readonly<Record<MlDsaLevel, string>> = {
  44: MLDSA44_CRYPTOSUITE_ID,
  65: MLDSA65_CRYPTOSUITE_ID,
  87: MLDSA87_CRYPTOSUITE_ID,
};

/** The public key, secret key and signature sizes of each ML-DSA level, in bytes (FIPS 204). */
export const MLDSA_SIZES: Readonly<Record<MlDsaLevel, { publicKey: number; secretKey: number; signature: number }>> = {
  44: { publicKey: 1312, secretKey: 2560, signature: 2420 },
  65: { publicKey: 1952, secretKey: 4032, signature: 3309 },
  87: { publicKey: 2592, secretKey: 4896, signature: 4627 },
};

const MLDSA_LEVELS: readonly MlDsaLevel[] = [44, 65, 87];

/** The cryptosuites a proof set can carry, in the order they are written. */
export const PROOF_SET_SUITES = [
  EDDSA_CRYPTOSUITE_ID,
  MLDSA44_CRYPTOSUITE_ID,
  MLDSA65_CRYPTOSUITE_ID,
  MLDSA87_CRYPTOSUITE_ID,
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
/**
 * Why ML-DSA-87 is refused while it is switched off (the Rust core's
 * `hybrid::REASON_SUITE_NOT_DEFINED`).
 */
export const REASON_SUITE_NOT_DEFINED =
  'a proof uses mldsa87-jcs-2024, which the W3C draft does not define yet';
/** Why an ML-DSA public key of no level's length is refused. */
export const REASON_NOT_MLDSA_PUBLIC_KEY =
  'the ML-DSA public key given is not a usable ML-DSA key';

let mldsa87Switch: boolean | undefined;

/**
 * Whether this build of the Rust core makes and checks ML-DSA-87 proofs. A
 * release build does not: the W3C draft does not define `mldsa87-jcs-2024`
 * yet. The core decides, in one place.
 */
export function mldsa87On(): boolean {
  if (mldsa87Switch === undefined) {
    try {
      proofCall({ op: 'decodeProofValue', cryptosuite: MLDSA87_CRYPTOSUITE_ID, proofValue: 'u' });
      mldsa87Switch = true;
    } catch (error) {
      mldsa87Switch = (error instanceof Error ? error.message : String(error)) !== REASON_SUITE_NOT_DEFINED;
    }
  }
  return mldsa87Switch;
}

/**
 * The ML-DSA level a suite names: 44 (`mldsa44-jcs-2024`), 65
 * (`mldsa65-jcs-2024`) or 87 (`mldsa87-jcs-2024`, while it is switched on).
 *
 * @throws Error `suite` is not an ML-DSA suite, or it is `mldsa87-jcs-2024`
 *   while switched off ({@link REASON_SUITE_NOT_DEFINED}).
 */
export function mldsaLevelOfSuite(suite: unknown): MlDsaLevel {
  const level = MLDSA_LEVELS.find((l) => MLDSA_SUITE_OF_LEVEL[l] === suite);
  if (level === undefined) {
    throw new Error(`the ML-DSA suite is ${MLDSA44_CRYPTOSUITE_ID} (the default) or ${MLDSA65_CRYPTOSUITE_ID}`);
  }
  if (level === 87 && !mldsa87On()) throw new Error(REASON_SUITE_NOT_DEFINED);
  return level;
}

/** The ML-DSA level of a raw public key, by its length, or undefined. */
export function mldsaLevelOfPublic(publicKey: unknown): MlDsaLevel | undefined {
  if (!(publicKey instanceof Uint8Array)) return undefined;
  return MLDSA_LEVELS.find((l) => MLDSA_SIZES[l].publicKey === publicKey.length);
}

/**
 * The ML-DSA level of a raw secret key, by its length.
 *
 * @throws Error the length is no level's.
 */
export function mldsaLevelOfSecret(secretKey: unknown): MlDsaLevel {
  const level =
    secretKey instanceof Uint8Array
      ? MLDSA_LEVELS.find((l) => MLDSA_SIZES[l].secretKey === secretKey.length)
      : undefined;
  if (level === undefined) {
    throw new Error('the ML-DSA secret key is not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key');
  }
  return level;
}

/**
 * The ML-DSA suite a raw public key signs with, by its length.
 *
 * @throws Error the length is no level's.
 *
 * @example
 * ```ts
 * import { generateMLDSAKeyPair, mldsaSuiteOfPublic } from '@vouch-protocol-official/sdk';
 *
 * console.log(mldsaSuiteOfPublic(generateMLDSAKeyPair(44).publicKey)); // mldsa44-jcs-2024
 * console.log(mldsaSuiteOfPublic(generateMLDSAKeyPair(65).publicKey)); // mldsa65-jcs-2024
 * ```
 */
export function mldsaSuiteOfPublic(publicKey: unknown): string {
  const level = mldsaLevelOfPublic(publicKey);
  if (level === undefined) throw new Error(REASON_NOT_MLDSA_PUBLIC_KEY);
  return MLDSA_SUITE_OF_LEVEL[level];
}

export interface HybridKeyPair {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
}

/**
 * Generate a fresh ML-DSA keypair of `level` via @noble/post-quantum: 44 (the
 * default, a 1312-byte public key and a 2560-byte secret key) or 65 (1952 and
 * 4032 bytes). 87 is refused while it is switched off, with
 * {@link REASON_SUITE_NOT_DEFINED}.
 *
 * @example
 * ```ts
 * import { generateMLDSAKeyPair } from '@vouch-protocol-official/sdk';
 *
 * const { publicKey } = generateMLDSAKeyPair(65);
 * console.log(publicKey.length); // 1952
 * ```
 */
export function generateMLDSAKeyPair(level: MlDsaLevel = 44, seed?: Uint8Array): HybridKeyPair {
  if (!MLDSA_LEVELS.includes(level)) throw new Error('the ML-DSA level is 44 (the default) or 65');
  mldsaLevelOfSuite(MLDSA_SUITE_OF_LEVEL[level]);
  const { secretKey, publicKey } = getMlDsa(level).keygen(seed);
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
  const made = JSON.parse(core().generateSlhdsa128()) as { publicKey: string; secretKey: string };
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
 * Decode an ML-DSA proofValue of `cryptosuite` (default `mldsa44-jcs-2024`)
 * to exactly that level's signature length (2420 bytes for ML-DSA-44, 3309
 * for ML-DSA-65): multibase base64url without padding ("u"), read strictly
 * (in the core).
 */
export function decodeMlDsaProofValue(
  proofValue: unknown,
  cryptosuite: string = MLDSA44_CRYPTOSUITE_ID,
): Uint8Array {
  return decodeProofValue(cryptosuite, proofValue);
}

export interface BuildProofSetOptions {
  ed25519PrivateKey: crypto.KeyObject;
  /** verificationMethod for the Ed25519 proof (conventionally #key-1). */
  ed25519VerificationMethod: string;
  /**
   * The ML-DSA secret key: adds an ML-DSA proof of the key's level
   * (`mldsa44-jcs-2024` or `mldsa65-jcs-2024`).
   */
  mldsaSecretKey?: Uint8Array;
  /** The SLH-DSA-SHA2-128s secret key: adds an `slhdsa128-jcs-2024` proof. */
  slhdsa128SecretKey?: Uint8Array;
  /**
   * verificationMethod for the ML-DSA proof. When omitted it is derived
   * from the Ed25519 identifier by {@link hybridVerificationMethodPair} (the
   * #key-2 slot on the same DID).
   */
  mldsaVerificationMethod?: string;
  /**
   * verificationMethod for the SLH-DSA proof. When omitted it is the #key-3
   * slot on the same DID ({@link slhdsa128VerificationMethodFor}).
   */
  slhdsa128VerificationMethod?: string;
  proofPurpose?: string;
  created?: Date;
}

export interface BuildDualProofOptions extends BuildProofSetOptions {
  mldsaSecretKey: Uint8Array;
}

/**
 * Build a proof set: an ARRAY of independent Data Integrity proofs over the
 * same unsecured document, the `eddsa-jcs-2022` proof first, then an
 * ML-DSA proof of the key's level and an `slhdsa128-jcs-2024` proof for each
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
 * // A new key made from 32 random bytes, safe to export on Node 20.
 * const edKey = crypto.createPrivateKey({
 *   key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), crypto.randomBytes(32)]),
 *   format: 'der',
 *   type: 'pkcs8',
 * });
 * const ed = { privateKey: edKey, publicKey: crypto.createPublicKey(edKey) };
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
  refuseRenamed(opts, MLDSA_RENAMED);
  if (!opts.mldsaSecretKey && !opts.slhdsa128SecretKey) {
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
  if (opts.mldsaSecretKey) {
    // The level comes from the key; the core makes the signing input with
    // the suite's own hash (SHA-256 for 44, SHA-384 for 65, SHA-512 for 87).
    const level = mldsaLevelOfSecret(opts.mldsaSecretKey);
    const { proof, signingInput } = prepareProof(base, {
      cryptosuite: MLDSA_SUITE_OF_LEVEL[level],
      verificationMethod: opts.mldsaVerificationMethod ?? paired.mldsa,
      proofPurpose,
      created,
    });
    const signature = getMlDsa(level).sign(opts.mldsaSecretKey, signingInput);
    if (signature.length !== MLDSA_SIZES[level].signature) {
      throw new Error(`unexpected ML-DSA-${level} signature size ${signature.length}`);
    }
    proofs.push(attachSignature(proof, signature));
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
 * // A new key made from 32 random bytes, safe to export on Node 20.
 * const edKey = crypto.createPrivateKey({
 *   key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), crypto.randomBytes(32)]),
 *   format: 'der',
 *   type: 'pkcs8',
 * });
 * const ed = { privateKey: edKey, publicKey: crypto.createPublicKey(edKey) };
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
 * `eddsa-jcs-2022` and an ML-DSA proof of the key's level, over the same unsecured document.
 * Each proof stands alone and both must verify. A signer that also passes an
 * SLH-DSA key gets a third proof ({@link buildProofSet}).
 */
export function buildDualProof(
  credential: Record<string, unknown>,
  opts: BuildDualProofOptions
): DataIntegrityProof[] {
  if (!opts.mldsaSecretKey) {
    throw new Error('a dual proof needs the ML-DSA secret key');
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
 * True if `cryptosuite` names an ML-DSA proof of any level
 * (`mldsa44-jcs-2024`, `mldsa65-jcs-2024`, `mldsa87-jcs-2024`). Whether a
 * verifier accepts the level is
 * the core's decision.
 */
export function isMlDsaCryptosuite(cryptosuite: unknown): boolean {
  return (
    cryptosuite === MLDSA44_CRYPTOSUITE_ID ||
    cryptosuite === MLDSA65_CRYPTOSUITE_ID ||
    cryptosuite === MLDSA87_CRYPTOSUITE_ID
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
  mldsaPublicKey?: Uint8Array;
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
 *   ML-DSA member (exact `DataIntegrityProof` type, exact cryptosuite,
 *   proofValue of exactly the level's signature length) with the ML-DSA key
 *   of the same level, and the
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
 * // A new key made from 32 random bytes, safe to export on Node 20.
 * const edKey = crypto.createPrivateKey({
 *   key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), crypto.randomBytes(32)]),
 *   format: 'der',
 *   type: 'pkcs8',
 * });
 * const ed = { privateKey: edKey, publicKey: crypto.createPublicKey(edKey) };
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
  refuseRenamed(keys, MLDSA_RENAMED);
  return proofVerdict({
    op: 'verifySet',
    document: credential,
    ed25519Key: edB64(ed25519PublicKey),
    mldsaKey: keyB64(keys.mldsaPublicKey),
    slhdsa128Key: keyB64(keys.slhdsa128PublicKey),
  });
}

/**
 * Verify a dual proof: both the Ed25519 and the ML-DSA proof in the array
 * MUST validate, and both name a key of the credential's issuer. Returns true
 * only if the array is a proof set of those two proofs and both validate. The
 * ML-DSA proofValue must be base64url ("u"). A set that also carries an
 * SLH-DSA proof fails here, because this call has no key to check it with;
 * use {@link verifyProofSet} for one. The rules are those of
 * {@link verifyProofSet}.
 */
export function verifyDualProof(
  credential: Record<string, unknown>,
  ed25519PublicKey: crypto.KeyObject,
  mldsaPublicKey: Uint8Array
): boolean {
  return proofVerdict({
    op: 'verifySet',
    dual: true,
    document: credential,
    ed25519Key: edB64(ed25519PublicKey),
    mldsaKey: keyB64(mldsaPublicKey),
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
 * // A new key made from 32 random bytes, safe to export on Node 20.
 * const edKey = crypto.createPrivateKey({
 *   key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), crypto.randomBytes(32)]),
 *   format: 'der',
 *   type: 'pkcs8',
 * });
 * const ed = { privateKey: edKey, publicKey: crypto.createPublicKey(edKey) };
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

/** The ML-DSA and SLH-DSA verificationMethods paired with an Ed25519 one. */
function pairedMethods(verificationMethod: string): { mldsa: string; slhdsa128: string } {
  return proofCall<{ mldsa: string; slhdsa128: string }>({ op: 'pairedMethods', verificationMethod });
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
 * ML-DSA key (of any level) sits at the parallel slot (#key-2) on the same DID.
 */
export function hybridVerificationMethodPair(
  verificationMethod: string
): { ed25519: string; mldsa: string } {
  return { ed25519: verificationMethod, mldsa: pairedMethods(verificationMethod).mldsa };
}
