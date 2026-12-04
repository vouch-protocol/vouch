/**
 * Strict Ed25519 checks, matching the Rust core's `verify_strict`.
 *
 * Ed25519 has a few encodings that decode but mean nothing safe:
 *
 * - A point whose y coordinate is not reduced (y >= p). The same point then has
 *   two encodings, so one key can hide behind two different strings.
 * - A point of small order (the eight points in the curve's torsion subgroup).
 *   A public key like that can "verify" signatures nobody made, and a
 *   signature whose R is one of them is malleable.
 *
 * The rules run in the Rust core (`proofRules`), with the reference's refusal
 * texts.
 */

import { b64, ruleCall } from './core';

/** Why the strict rules refuse `raw` as an Ed25519 public key, or null. */
function keyProblem(raw: Uint8Array): string | null {
  return ruleCall<{ problem: string | null }>('proofRules', {
    op: 'ed25519KeyProblem',
    publicKey: b64(raw),
  }).problem;
}

/**
 * True when `bytes` is not a safe Ed25519 point encoding: the wrong length, a
 * y coordinate that is not reduced (y >= p), the x = 0 encoding with the sign
 * bit set, a value that is not on the curve, or a point of small order.
 */
export function isWeakEd25519Point(bytes: Uint8Array): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) return true;
  return keyProblem(bytes) !== null;
}

/**
 * Throw unless `raw` is a 32-byte Ed25519 public key that is canonical, on the
 * curve and not of small order. The message is the reference's.
 */
export function checkEd25519PublicKey(raw: Uint8Array): void {
  if (!(raw instanceof Uint8Array) || raw.length !== 32) {
    throw new Error('Ed25519 public key must be 32 bytes');
  }
  const problem = keyProblem(raw);
  if (problem !== null) throw new Error(problem);
}

/**
 * True when a 64-byte Ed25519 signature has an R that is a point on the curve,
 * canonical and not of small order, and an S below the group order L.
 */
export function isStrictEd25519Signature(sig: Uint8Array): boolean {
  if (!(sig instanceof Uint8Array) || sig.length !== 64) return false;
  if (isWeakEd25519Point(sig.subarray(0, 32))) return false;
  return (
    ruleCall<{ problem: string | null }>('proofRules', {
      op: 'ed25519SignatureProblem',
      signature: b64(sig),
    }).problem === null
  );
}
