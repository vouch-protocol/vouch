/**
 * Check that an ML-DSA-44 private key belongs to a public key (FIPS 204).
 *
 * A saved ML-DSA-44 key pair is two byte strings: a 1312-byte public key and a
 * 2560-byte private key. This answers one question about them, the same way
 * every time: is this exactly the private key that key generation makes for
 * this public key? The check runs in the Rust core (`proofRules`
 * `mldsa44KeysMatch`), the reference's rule: it recomputes the public key and
 * t0 from the private key's own parts and compares byte for byte. The core
 * wipes its copy of the private key.
 */

import { b64 } from './core';
import { proofCall } from './proof-rules';

const K_ROWS = 4; // k
const L_COLS = 4; // l

export const MLDSA44_PUBLIC_KEY_BYTES = 32 + K_ROWS * 320;
export const MLDSA44_SECRET_KEY_BYTES = 32 + 32 + 64 + (L_COLS + K_ROWS) * 96 + K_ROWS * 416;

/**
 * Whether `secretKey` is the ML-DSA-44 private key of `publicKey`.
 *
 * Both are the raw FIPS 204 encodings. Returns false for any length, range or
 * value that key generation could not have produced; never throws for bad
 * bytes.
 */
export function mldsa44KeysMatch(publicKey: unknown, secretKey: unknown): boolean {
  if (!(publicKey instanceof Uint8Array) || !(secretKey instanceof Uint8Array)) return false;
  if (publicKey.length !== MLDSA44_PUBLIC_KEY_BYTES || secretKey.length !== MLDSA44_SECRET_KEY_BYTES) {
    return false;
  }
  return (
    proofCall<{ match: boolean }>({
      op: 'mldsa44KeysMatch',
      publicKey: b64(publicKey),
      secretKey: b64(secretKey),
    }).match === true
  );
}
