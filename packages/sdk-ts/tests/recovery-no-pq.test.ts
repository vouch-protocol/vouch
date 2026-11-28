/**
 * Without the optional @noble/post-quantum package, a backup holding an
 * ML-DSA-44 key is not made (it could not be shown to recover), while an
 * existing backup still recovers and its key is still checked against its
 * public half (the rho and tr comparison needs no package).
 */

import * as crypto from 'crypto';

import { describe, expect, test, vi } from 'vitest';

vi.mock('../src/data-integrity-hybrid', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/data-integrity-hybrid')>()),
  postQuantumAvailable: () => false,
}));

import { generateMLDSA44KeyPair } from '../src/data-integrity-hybrid';
import { canonicalize } from '../src/jcs';
import { encodeMLDSA44Public } from '../src/multikey';
import { recoverIdentity, SHARE_PREFIX, splitIdentity, splitSecret } from '../src/recovery';

const seed = crypto.randomBytes(32);
const jwk = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d: seed.toString('base64url') });
// The mock leaves key generation itself working.
const pq = generateMLDSA44KeyPair();
const publicKey = encodeMLDSA44Public(pq.publicKey);

function craft(secretKey: Uint8Array): string[] {
  const body = Buffer.from(
    canonicalize({
      v: 2,
      seed: seed.toString('base64'),
      keys: [{ id: '#key-2', alg: 'ML-DSA-44', public_key: publicKey, private_key: Buffer.from(secretKey).toString('base64') }],
    })
  );
  const data = Buffer.concat([crypto.createHash('sha256').update(body).digest(), body]);
  return splitSecret(new Uint8Array(data), { threshold: 2, shares: 2 }).map(
    (p) => SHARE_PREFIX + Buffer.concat([Buffer.alloc(8, 7), Buffer.from([2]), Buffer.from(p)]).toString('base64')
  );
}

describe('without @noble/post-quantum', () => {
  test('a backup with an ML-DSA-44 key is refused, so no backup is made that cannot be checked', () => {
    expect(() =>
      splitIdentity(
        { privateKeyJwk: jwk, additionalKeys: [{ id: '#key-2', alg: 'ML-DSA-44', publicKey, privateKey: pq.secretKey }] },
        { threshold: 2, shares: 2 }
      )
    ).toThrow(
      'checking the ML-DSA-44 key needs @noble/post-quantum; install it before making a backup, ' +
      'so the backup is known to recover'
    );
    // An identity with the Ed25519 key only is backed up as usual.
    expect(splitIdentity(jwk, { threshold: 2, shares: 2 })).toHaveLength(2);
  });

  test('an existing backup still recovers its ML-DSA-44 key', () => {
    const back = recoverIdentity(craft(pq.secretKey));
    expect(Buffer.from(back.additionalKeys[0].privateKey)).toEqual(Buffer.from(pq.secretKey));
  });

  test('a changed rho or tr is still caught', () => {
    for (const at of [5, 100]) {
      const changed = new Uint8Array(pq.secretKey);
      changed[at] ^= 0x01;
      expect(() => recoverIdentity(craft(changed))).toThrow(
        'the recovered backup cannot be read: saved ML-DSA-44 public key does not match its private key'
      );
    }
  });
});
