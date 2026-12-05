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
 * SLH-DSA runs on the Rust core (core-wasm); ML-DSA-44 uses
 * `@noble/post-quantum`.
 *
 * Mirrors core/vouch-core/src/hybrid.rs, go-sidecar/signer and the Python
 * counterpart. The wire format is identical across implementations so that
 * a credential signed by one can be verified by another.
 */

import * as crypto from 'crypto';
import { createRequire } from 'node:module';

import { core, coreJson } from './core';
import {
  buildProof,
  checkProofContext,
  verifyProof,
  hashData,
  legacyProofDigest,
  CRYPTOSUITE_ID as EDDSA_CRYPTOSUITE_ID,
  PROOF_TYPE,
} from './data-integrity';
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

const MLDSA44_SIG_SIZE = 2420;
const MLDSA44_PUBLIC_KEY_SIZE = 1312;
const SLHDSA128_SIG_SIZE = 7856;
const SLHDSA128_PUBLIC_KEY_SIZE = 32;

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

/** Multibase base64url-nopad ("u") encoding, per the PQ cryptosuites. */
function mb64u(bytes: Uint8Array): string {
  return 'u' + Buffer.from(bytes).toString('base64url');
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

/**
 * Decode an SLH-DSA-SHA2-128s proofValue to exactly 7856 bytes: multibase
 * base64url without padding ("u"), read strictly.
 */
export function decodeSlhDsaProofValue(proofValue: unknown): Uint8Array {
  if (typeof proofValue !== 'string' || proofValue.length === 0) {
    throw new Error('slh-dsa proof missing proofValue');
  }
  if (!proofValue.startsWith('u')) {
    throw new Error('an SLH-DSA proofValue must be multibase base64url (u)');
  }
  // Nothing longer than a signature is decoded.
  if (proofValue.length > 1 + Math.ceil(SLHDSA128_SIG_SIZE / 3) * 4) {
    throw new Error(`SLH-DSA proofValue must decode to ${SLHDSA128_SIG_SIZE} bytes`);
  }
  const sig = decodeBase64UrlStrict(proofValue.slice(1));
  if (sig.length !== SLHDSA128_SIG_SIZE) {
    throw new Error(`SLH-DSA proofValue must decode to ${SLHDSA128_SIG_SIZE} bytes, got ${sig.length}`);
  }
  return sig;
}

/**
 * Decode an ML-DSA-44 proofValue to exactly 2420 bytes: multibase base64url
 * without padding ("u"), read strictly.
 */
export function decodeMlDsaProofValue(proofValue: unknown): Uint8Array {
  if (typeof proofValue !== 'string' || proofValue.length === 0) {
    throw new Error('ml-dsa proof missing proofValue');
  }
  if (!proofValue.startsWith('u')) {
    throw new Error('an ML-DSA-44 proofValue must be multibase base64url (u)');
  }
  const sig = decodeBase64UrlStrict(proofValue.slice(1));
  if (sig.length !== MLDSA44_SIG_SIZE) {
    throw new Error(`ML-DSA-44 proofValue must decode to ${MLDSA44_SIG_SIZE} bytes, got ${sig.length}`);
  }
  return sig;
}

function checkMlDsaPublicKey(key: Uint8Array): void {
  if (!(key instanceof Uint8Array) || key.length !== MLDSA44_PUBLIC_KEY_SIZE) {
    throw new Error(`ML-DSA-44 public key must be ${MLDSA44_PUBLIC_KEY_SIZE} bytes`);
  }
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

  const proofs: DataIntegrityProof[] = [
    buildProof(base, {
      privateKey: opts.ed25519PrivateKey,
      verificationMethod: opts.ed25519VerificationMethod,
      proofPurpose,
      created,
    }),
  ];
  const unsigned = (cryptosuite: string, verificationMethod: string): DataIntegrityProof => ({
    type: PROOF_TYPE,
    cryptosuite,
    created: formatIso8601(created),
    verificationMethod,
    proofPurpose,
  });

  if (opts.mldsa44SecretKey) {
    const mlProof = unsigned(
      MLDSA44_CRYPTOSUITE_ID,
      opts.mldsa44VerificationMethod ??
        hybridVerificationMethodPair(opts.ed25519VerificationMethod).mldsa44,
    );
    const signingInput = hashData(base, mlProof as unknown as Record<string, unknown>);
    const mlSig = getMlDsa44().sign(opts.mldsa44SecretKey, signingInput);
    if (mlSig.length !== MLDSA44_SIG_SIZE) {
      throw new Error(`unexpected ML-DSA-44 sig size ${mlSig.length}`);
    }
    mlProof.proofValue = mb64u(mlSig);
    proofs.push(mlProof);
  }

  if (opts.slhdsa128SecretKey) {
    const slhProof = unsigned(
      SLHDSA128_CRYPTOSUITE_ID,
      opts.slhdsa128VerificationMethod ??
        slhdsa128VerificationMethodFor(opts.ed25519VerificationMethod),
    );
    const signingInput = hashData(base, slhProof as unknown as Record<string, unknown>);
    const slhSig = slhdsa128Sign(opts.slhdsa128SecretKey, signingInput);
    if (slhSig.length !== SLHDSA128_SIG_SIZE) {
      throw new Error(`unexpected SLH-DSA sig size ${slhSig.length}`);
    }
    slhProof.proofValue = mb64u(slhSig);
    proofs.push(slhProof);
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

function checkSlhDsaPublicKey(key: Uint8Array): void {
  if (!(key instanceof Uint8Array) || key.length !== SLHDSA128_PUBLIC_KEY_SIZE) {
    throw new Error(`SLH-DSA-SHA2-128s public key must be ${SLHDSA128_PUBLIC_KEY_SIZE} bytes`);
  }
}

interface SeenSuites {
  eddsa: boolean;
  mldsa44: boolean;
  slhdsa128: boolean;
}

/**
 * Check every recognized member of a proof set. Returns which suites
 * verified, or null when a member did not verify or its key is not known.
 */
function verifyMembers(
  credential: Record<string, unknown>,
  ed25519PublicKey: crypto.KeyObject,
  mldsa44PublicKey: Uint8Array | undefined,
  slhdsa128PublicKey: Uint8Array | undefined,
): SeenSuites | null {
  const proofs = (credential as { proof?: unknown }).proof;
  if (!Array.isArray(proofs)) {
    throw new Error('dual proof requires a proof array');
  }
  for (const entry of proofs) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error('dual proof requires a proof array of proof objects');
    }
  }
  if (mldsa44PublicKey !== undefined) checkMlDsaPublicKey(mldsa44PublicKey);
  if (slhdsa128PublicKey !== undefined) checkSlhDsaPublicKey(slhdsa128PublicKey);
  const base = stripProof(credential);

  // The array must be a proof set and nothing else: exactly one
  // eddsa-jcs-2022 proof, at least one post-quantum proof, at most one of
  // each post-quantum suite, and no member of any other suite (the v1.6.x
  // composite included). Anything else is refused before a signature is
  // checked, so no member is ever left out of the answer.
  if (proofSuites(credential).length < 2) return null;

  const seen: SeenSuites = { eddsa: false, mldsa44: false, slhdsa128: false };
  for (const entry of proofs as DataIntegrityProof[]) {
    const cryptosuite = entry.cryptosuite;
    if (cryptosuite === EDDSA_CRYPTOSUITE_ID) {
      if (!verifyProof({ ...base, proof: entry }, ed25519PublicKey)) return null;
      seen.eddsa = true;
    } else if (isMlDsaCryptosuite(cryptosuite)) {
      // A post-quantum member with no key to check it with fails the set: a
      // proof this verifier knows is never skipped.
      if (mldsa44PublicKey === undefined) return null;
      if (entry.type !== PROOF_TYPE) {
        throw new Error(`Unexpected proof type: ${String(entry.type)}`);
      }
      const sig = decodeMlDsaProofValue(entry.proofValue);
      checkProofContext(base, entry as unknown as Record<string, unknown>);
      const unsigned: Partial<DataIntegrityProof> = { ...entry };
      delete unsigned.proofValue;
      const unsignedProof = unsigned as unknown as Record<string, unknown>;

      const ml = getMlDsa44();
      const ok =
        ml.verify(mldsa44PublicKey, hashData(base, unsignedProof), sig) ||
        ml.verify(mldsa44PublicKey, legacyProofDigest(base, unsignedProof), sig);
      if (!ok) return null;
      seen.mldsa44 = true;
    } else if (cryptosuite === SLHDSA128_CRYPTOSUITE_ID) {
      if (slhdsa128PublicKey === undefined) return null;
      if (entry.type !== PROOF_TYPE) {
        throw new Error(`Unexpected proof type: ${String(entry.type)}`);
      }
      const sig = decodeSlhDsaProofValue(entry.proofValue);
      checkProofContext(base, entry as unknown as Record<string, unknown>);
      const unsigned: Partial<DataIntegrityProof> = { ...entry };
      delete unsigned.proofValue;
      const signingInput = hashData(base, unsigned as unknown as Record<string, unknown>);
      if (!slhdsa128Verify(slhdsa128PublicKey, signingInput, sig)) return null;
      seen.slhdsa128 = true;
    }
  }
  return seen;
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
 * The rules, in order:
 *
 * - `proof` must be an array of proof objects; a member that is not an
 *   object makes the set malformed (throws).
 * - The `eddsa-jcs-2022` member must verify with the Ed25519 key, the
 *   ML-DSA-44 member (exact `DataIntegrityProof` type, exact cryptosuite,
 *   proofValue of exactly 2420 bytes) with the ML-DSA-44 key, and the
 *   SLH-DSA member (proofValue of exactly 7856 bytes) with the SLH-DSA key.
 *   One failing member fails the whole set.
 * - The array must be a proof set: exactly one `eddsa-jcs-2022` proof, at
 *   least one post-quantum proof, and at most one proof of each post-quantum
 *   suite. A member of any other cryptosuite (the v1.6.x composite
 *   included), a missing or second `eddsa-jcs-2022` proof, or two proofs of
 *   one post-quantum suite makes the answer false.
 *
 * Binding each member to the issuer (proofPurpose and verificationMethod) is
 * the caller's job; {@link Verifier.verify} does it for every member.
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
  const seen = verifyMembers(
    credential,
    ed25519PublicKey,
    keys.mldsa44PublicKey,
    keys.slhdsa128PublicKey,
  );
  return seen !== null && seen.eddsa && (seen.mldsa44 || seen.slhdsa128);
}

/**
 * Verify a dual proof: both the Ed25519 and the ML-DSA-44 proof in the array
 * MUST validate. Returns true only if the array is a proof set of those two
 * proofs and both validate. Accepts the pre-alignment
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
  checkMlDsaPublicKey(mldsa44PublicKey);
  const seen = verifyMembers(credential, ed25519PublicKey, mldsa44PublicKey, undefined);
  return seen !== null && seen.eddsa && seen.mldsa44;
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
  const proof = (credential as { proof?: unknown }).proof;
  if (proof && typeof proof === 'object' && !Array.isArray(proof)) {
    return (proof as DataIntegrityProof).cryptosuite === EDDSA_CRYPTOSUITE_ID
      ? [EDDSA_CRYPTOSUITE_ID]
      : [];
  }
  if (!Array.isArray(proof)) return [];
  const found: string[] = [];
  for (const member of proof) {
    let suite: unknown =
      member && typeof member === 'object' ? (member as DataIntegrityProof).cryptosuite : undefined;
    if (suite === MLDSA44_LEGACY_CRYPTOSUITE_ID) suite = MLDSA44_CRYPTOSUITE_ID;
    if (typeof suite !== 'string' || !(PROOF_SET_SUITES as readonly string[]).includes(suite)) {
      return [];
    }
    if (found.includes(suite)) return [];
    found.push(suite);
  }
  if (!found.includes(EDDSA_CRYPTOSUITE_ID) || found.length < 2) return [];
  return PROOF_SET_SUITES.filter((suite) => found.includes(suite));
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
  if (verificationMethod.endsWith('#key-1')) {
    return verificationMethod.slice(0, -'#key-1'.length) + '#key-3';
  }
  const hashIdx = verificationMethod.indexOf('#');
  if (hashIdx >= 0) return verificationMethod.slice(0, hashIdx) + '#key-3';
  return verificationMethod + '#key-3';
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
  if (verificationMethod.endsWith('#key-1')) {
    const base = verificationMethod.slice(0, -'#key-1'.length);
    return { ed25519: verificationMethod, mldsa44: base + '#key-2' };
  }
  const hashIdx = verificationMethod.indexOf('#');
  if (hashIdx >= 0) {
    return {
      ed25519: verificationMethod,
      mldsa44: verificationMethod.slice(0, hashIdx) + '#key-2',
    };
  }
  return {
    ed25519: verificationMethod,
    mldsa44: verificationMethod + '#key-2',
  };
}

function formatIso8601(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}
