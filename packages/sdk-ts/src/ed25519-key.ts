/**
 * New Ed25519 keys that are safe to export on Node 20.
 *
 * On Node 20, a key from `crypto.generateKeyPairSync` (or `generateKeyPair`)
 * shares a lock with the job that made it. Exporting the key as a JWK holds
 * that lock. If the garbage collector frees the job at that moment, the job
 * waits for the same lock and the process stops for good.
 *
 * An Ed25519 private key is 32 random bytes. Reading those bytes in with
 * `crypto.createPrivateKey` gives a key that shares nothing with a job, so
 * exporting it never waits.
 */

import * as crypto from 'crypto';

// Node reads a raw Ed25519 seed wrapped in this fixed PKCS#8 prefix.
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/** A new Ed25519 private key, made from 32 random bytes. */
export function newEd25519PrivateKey(): crypto.KeyObject {
  const seed = crypto.randomBytes(32);
  try {
    return crypto.createPrivateKey({
      key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
      format: 'der',
      type: 'pkcs8',
    });
  } finally {
    seed.fill(0);
  }
}

/**
 * A new Ed25519 key pair, shaped like `crypto.generateKeyPairSync('ed25519')`
 * gives it, made as {@link newEd25519PrivateKey} makes its key.
 */
export function newEd25519KeyPair(): { publicKey: crypto.KeyObject; privateKey: crypto.KeyObject } {
  const privateKey = newEd25519PrivateKey();
  return { publicKey: crypto.createPublicKey(privateKey), privateKey };
}
