/**
 * Check that an ML-DSA private key belongs to a public key (FIPS 204).
 *
 * A saved ML-DSA key pair is two byte strings: a public key and a private key
 * of one level (ML-DSA-44: 1312 and 2560 bytes; ML-DSA-65: 1952 and 4032;
 * ML-DSA-87: 2592 and 4896). This answers one question about them, the same
 * way every time: is this exactly the private key that key generation makes
 * for this public key? The check runs in the Rust core (`proofRules`
 * `mldsaKeysMatch`), the reference's rule: it recomputes the public key and
 * t0 from the private key's own parts and compares byte for byte. The core
 * wipes its copy of the private key.
 */

import { b64 } from './core';
import { MLDSA_SIZES } from './data-integrity-hybrid';
import { proofCall } from './proof-rules';

/**
 * Whether `secretKey` is the ML-DSA private key of `publicKey`, at the level
 * the public key's length names.
 *
 * Both are the raw FIPS 204 encodings. Returns false for any length, range or
 * value that key generation could not have produced; never throws for bad
 * bytes.
 */
export function mldsaKeysMatch(publicKey: unknown, secretKey: unknown): boolean {
  if (!(publicKey instanceof Uint8Array) || !(secretKey instanceof Uint8Array)) return false;
  const sizes = Object.values(MLDSA_SIZES).find((s) => s.publicKey === publicKey.length);
  if (sizes === undefined || secretKey.length !== sizes.secretKey) return false;
  return (
    proofCall<{ match: boolean }>({
      op: 'mldsaKeysMatch',
      publicKey: b64(publicKey),
      secretKey: b64(secretKey),
    }).match === true
  );
}
