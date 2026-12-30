/**
 * Post-quantum signing for robot credentials (TypeScript).
 *
 * Mirrors `vouch/robotics/pq.py` and the robotics section of the Rust core. A
 * robot fielded today lives for ten to twenty years, longer than classical
 * Ed25519 is expected to stay safe, so a robot identity signed now could be
 * forged once a quantum computer arrives. This module makes the post-quantum
 * proof set (an `eddsa-jcs-2022` proof alongside an `mldsa44-jcs-2024` proof)
 * the recommended default for robot credentials, so they stay unforgeable
 * across the robot's whole service life.
 *
 *   - signRobotPostQuantum: attach a post-quantum proof set to a robot credential.
 *   - verifyRobotCredential: verify a robot credential whether it carries a
 *     classical proof or a proof set, auto-detected from the proof, so a
 *     fleet can move to PQ gradually without breaking the classical
 *     credentials already in the field. The earlier composite proof
 *     (`hybrid-eddsa-mldsa44-jcs-2026`) is refused by every verifier as of
 *     4.0; issue such credentials again as a proof set (migrateToPostQuantum).
 *   - migrateToPostQuantum: re-sign a fielded robot's classical credential under PQ.
 *
 * This is the open layer: post-quantum signing, backward-compatible
 * verification, and a software re-signing migration path. Managed PQ key
 * custody and fleet-wide PQ migration orchestration are out of scope for the
 * open layer.
 */

import * as crypto from 'crypto';

import { CRYPTOSUITE_ID as CLASSICAL_CRYPTOSUITE_ID, signerVerificationMethod } from '../data-integrity';
import { MLDSA44_CRYPTOSUITE_ID, hybridVerificationMethodPair, mldsaSuiteOfPublic } from '../data-integrity-hybrid';
import { decode as decodeMultikey } from '../multikey';
import type { Signer } from '../signer';

import { RoboticsError } from './identity';
import { b64, keyArgs, nowArg, rbool, rcall } from './core-bridge';
import { requiresPostQuantum } from '../pq-defaults';
import { type Keys, issuerId, rawOf } from './verify';

export const CLASSICAL_CRYPTOSUITE = CLASSICAL_CRYPTOSUITE_ID;
/** The post-quantum member of the proof set robot credentials now carry. */
export const PQ_CRYPTOSUITE = MLDSA44_CRYPTOSUITE_ID;

/**
 * Coerce an Ed25519 public key into a Node KeyObject. Accepts a KeyObject as-is,
 * a JWK object, or a JWK JSON string. Returns null if it cannot be resolved.
 */
function coerceEd25519Public(
  publicKey: crypto.KeyObject | Record<string, unknown> | string
): crypto.KeyObject | null {
  if (publicKey instanceof crypto.KeyObject) {
    return publicKey;
  }
  try {
    const jwk =
      typeof publicKey === 'string'
        ? (JSON.parse(publicKey) as crypto.JsonWebKey)
        : (publicKey as crypto.JsonWebKey);
    return crypto.createPublicKey({ key: jwk, format: 'jwk' });
  } catch {
    return null;
  }
}

/**
 * Coerce an ML-DSA public key (any level) into raw bytes. Accepts raw bytes or
 * a Multikey ("u", base64url) string. Throws RoboticsError on a non-ML-DSA multikey or an
 * unsupported input type.
 */
function coerceMldsaPublic(publicKey: Uint8Array | string): Uint8Array {
  if (publicKey instanceof Uint8Array) {
    return publicKey;
  }
  if (typeof publicKey === 'string') {
    const { algorithm, rawKey } = decodeMultikey(publicKey);
    const alg = algorithm.toLowerCase();
    if (!alg.includes('mldsa') && !alg.includes('ml-dsa')) {
      throw new RoboticsError(`expected an ML-DSA multikey, got ${algorithm}`);
    }
    return rawKey;
  }
  throw new RoboticsError('ML-DSA public key must be raw bytes or a Multikey string');
}

/**
 * The Ed25519 and ML-DSA verification method slots for a robot credential:
 * the issuer's Ed25519 method (`did:key:<mb>#<mb>` for a did:key,
 * `{issuer}#key-1` otherwise) and `{issuer}#key-2`, the convention the core and
 * every SDK derive for the two members of a post-quantum proof set. Falls back
 * to the signer's own slots when the credential carries no issuer.
 */
function pqVerificationMethods(
  credential: Record<string, unknown>,
  signer: Signer
): { ed25519: string; mldsa: string } {
  const issuer = credential.issuer;
  if (typeof issuer === 'string' && issuer.length > 0) {
    return { ed25519: signerVerificationMethod(issuer), mldsa: `${issuer}#key-2` };
  }
  const vm = signer.verificationMethodId();
  return { ed25519: vm, mldsa: hybridVerificationMethodPair(vm).mldsa };
}

/**
 * Attach a post-quantum proof SET (an `eddsa-jcs-2022` proof plus an ML-DSA
 * proof of the signer's key level, `mldsa44-jcs-2024` or `mldsa65-jcs-2024`)
 * to a pre-built robot `credential`. Any existing
 * proof is replaced. It is a different call from `Signer.signPostQuantum`,
 * which makes a new credential.
 */
export async function signRobotPostQuantum(
  credential: Record<string, unknown>,
  signer: Signer
): Promise<Record<string, unknown>> {
  const body: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(credential)) {
    if (k !== 'proof') body[k] = v;
  }
  const vms = pqVerificationMethods(body, signer);
  // A robot credential's proof set is the Ed25519 and ML-DSA pair; the
  // ML-DSA proof's level follows the signer's key.
  let mldsaSuite: string;
  try {
    mldsaSuite = mldsaSuiteOfPublic(signer.publicKeyMLDSA());
  } catch (e) {
    throw new RoboticsError(`PQ signing requires a Signer with an ML-DSA key: ${(e as Error).message}`);
  }
  return signer.attachProofSet(body, {
    ed25519VerificationMethod: vms.ed25519,
    mldsaVerificationMethod: vms.mldsa,
    suites: [mldsaSuite],
  });
}

/** True when the credential carries a post-quantum proof (decided by the core). */
export function isPostQuantum(credential: Record<string, unknown>): boolean {
  try {
    return rcall<boolean>('is_pq', { credential });
  } catch {
    return false;
  }
}

/**
 * Verify a post-quantum credential under an Ed25519 key and an ML-DSA key:
 * both proofs of the proof set must verify. One proof object is refused, the
 * earlier composite proof included. The core verifies.
 */
export function verifyRobotPostQuantum(
  credential: Record<string, unknown>,
  ed25519PublicKey: crypto.KeyObject | Record<string, unknown> | string,
  mldsaPublicKey: Uint8Array | string
): boolean {
  const resolvedEd = coerceEd25519Public(ed25519PublicKey);
  if (resolvedEd === null) return false;
  let resolvedMl: Uint8Array;
  try {
    resolvedMl = coerceMldsaPublic(mldsaPublicKey);
  } catch {
    return false;
  }
  const raw = rawOf(resolvedEd);
  if (!raw) return false;
  return rbool('verify_pq', { credential, ed25519Public: b64(raw), mldsaPublic: b64(resolvedMl) });
}

export interface VerifyRobotCredentialOptions {
  /** Raw bytes, a Multikey string, or a `{did: key}` map whose issuer entry is used. */
  mldsaPublicKey?: Uint8Array | string | Record<string, Uint8Array | string>;
  /** When given, it must be listed in the credential's type. */
  expectedType?: string;
  now?: Date | string;
  /**
   * Refuse a classical (Ed25519-only) credential. True by default since 5.0;
   * a fleet still migrating passes false. An ML-DSA key given requires the
   * post-quantum proof either way.
   */
  requirePostQuantum?: boolean;
}

/**
 * The robot credential check: a post-quantum one needs both keys. Since 5.0
 * a classical credential is refused unless `requirePostQuantum` is false;
 * then it verifies under its issuer's Ed25519 key (and is still refused when
 * an ML-DSA key is supplied). Every proof is bound to the issuer and present
 * bounds hold at `now`. The rules run in the core.
 */
export function verifyRobotCredential(
  credential: Record<string, unknown>,
  edKeys: Keys,
  opts: VerifyRobotCredentialOptions = {}
): boolean {
  if (credential === null || typeof credential !== 'object' || Array.isArray(credential)) return false;
  const issuer = issuerId(credential.issuer);
  const k = keyArgs(credential, edKeys);
  if (!k) return false;
  let ml: Uint8Array | undefined;
  const source = opts.mldsaPublicKey;
  if (source !== undefined) {
    let picked: Uint8Array | string | undefined;
    if (source instanceof Uint8Array || typeof source === 'string') picked = source;
    else if (source && issuer !== null && Object.prototype.hasOwnProperty.call(source, issuer)) {
      // A {did: key} map (as Python accepts) contributes its issuer's entry.
      picked = source[issuer];
    }
    if (picked === undefined) return false;
    try {
      ml = coerceMldsaPublic(picked);
    } catch {
      return false;
    }
  }
  if (opts.expectedType !== undefined) {
    const t = credential.type;
    const types = typeof t === 'string' ? [t] : Array.isArray(t) ? t : [];
    if (!types.includes(opts.expectedType)) return false;
  }
  return rbool('verify_robot_credential', {
    credential,
    ed25519Public: k.publicKey,
    mldsaPublic: ml !== undefined ? b64(ml) : undefined,
    issuerDid: k.issuerDid,
    now: nowArg(opts.now),
    requirePostQuantum: requiresPostQuantum(opts.requirePostQuantum),
  });
}

/**
 * Re-sign a fielded robot's classical `credential` under the post-quantum
 * proof set, preserving its body. The signer holds the robot's current key.
 */
export async function migrateToPostQuantum(
  credential: Record<string, unknown>,
  signer: Signer
): Promise<Record<string, unknown>> {
  return signRobotPostQuantum(credential, signer);
}
