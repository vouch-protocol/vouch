/**
 * Identity recovery shares against the shared vector written by the Python
 * reference (test-vectors/recovery/vector.json), plus round trips that carry
 * the ML-DSA-44 key.
 */

import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, test } from 'vitest';

import { SHARE_PREFIX, recoverIdentity, splitIdentity, type RecoveryKey } from '../src/recovery';

interface Case {
  name: string;
  input: { shares: string[]; did: string };
  expected: {
    error?: boolean;
    did?: string | null;
    seed?: string;
    public_key?: string;
    keys?: Array<{ id: string; alg: string; public_key: string; private_key: string }>;
  };
}

const vector = JSON.parse(
  fs.readFileSync(path.join(process.cwd(), '..', '..', 'test-vectors', 'recovery', 'vector.json'), 'utf8')
) as { cases: Case[] };

const b64url = (s: string): string => Buffer.from(s, 'base64').toString('base64url');

// The message vouch.recovery raises for each failing case
// (tests/fixtures/recovery/make_python_errors.py).
const pythonErrors = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'fixtures', 'recovery', 'python-errors.json'), 'utf8')
) as Record<string, string>;

describe('recovery vector', () => {
  for (const c of vector.cases) {
    test(c.name, () => {
      const did = c.input.did || undefined;
      if (c.expected.error) {
        expect(() => recoverIdentity(c.input.shares, { did })).toThrow();
        // The same words as the Python reference. Where Python adds its own
        // codec's detail after "it is not valid JSON text:", the words up to
        // there match.
        let message = '';
        try {
          recoverIdentity(c.input.shares, { did });
        } catch (e) {
          message = (e as Error).message;
        }
        const want = pythonErrors[c.name];
        expect(want, `no Python message recorded for "${c.name}"`).toBeDefined();
        const cut = want.indexOf('it is not valid JSON text:');
        if (cut >= 0) {
          const head = want.slice(0, cut + 'it is not valid JSON text:'.length);
          expect(message.startsWith(head)).toBe(true);
        } else {
          expect(message).toBe(want);
        }
        return;
      }
      const got = recoverIdentity(c.input.shares, { did });
      expect(typeof c.expected.did).toBe('string');
      expect(got.did).toBe(c.expected.did);
      expect(JSON.parse(got.privateKeyJwk).d).toBe(b64url(c.expected.seed!));
      expect(JSON.parse(got.publicKeyJwk).x).toBe(b64url(c.expected.public_key!));
      expect(
        got.additionalKeys.map((k) => ({
          id: k.id,
          alg: k.alg,
          public_key: k.publicKey,
          private_key: Buffer.from(k.privateKey).toString('base64'),
        }))
      ).toEqual(c.expected.keys);
    });
  }
});

describe('recovery with the post-quantum key', () => {
  const full = vector.cases[0].expected;
  const seed = Buffer.from(full.seed!, 'base64');
  const jwk = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d: seed.toString('base64url'), x: b64url(full.public_key!) });
  const key: RecoveryKey = {
    id: full.keys![0].id,
    alg: full.keys![0].alg,
    publicKey: full.keys![0].public_key,
    privateKey: new Uint8Array(Buffer.from(full.keys![0].private_key, 'base64')),
  };

  test('round trip keeps the DID and the ML-DSA-44 key', () => {
    const shares = splitIdentity({ privateKeyJwk: jwk, did: full.did, additionalKeys: [key] }, { threshold: 2, shares: 3 });
    expect(shares.every((s) => s.startsWith(SHARE_PREFIX))).toBe(true);
    const back = recoverIdentity([shares[2], shares[0]]);
    expect(back.did).toBe(full.did);
    expect(back.additionalKeys[0].publicKey).toBe(key.publicKey);
    expect(Buffer.from(back.additionalKeys[0].privateKey).equals(Buffer.from(key.privateKey))).toBe(true);
    expect(() => recoverIdentity(shares.slice(0, 2), { did: 'did:web:other.example' })).toThrow(/are for/);
    expect(() => recoverIdentity(shares.slice(0, 1))).toThrow(/needs 2 shares/);
  });

  test('a key whose halves do not match is refused', () => {
    const damaged = new Uint8Array(key.privateKey);
    damaged[100] ^= 0xff;
    expect(() =>
      splitIdentity({ privateKeyJwk: jwk, additionalKeys: [{ ...key, privateKey: damaged }] }, { threshold: 2, shares: 2 })
    ).toThrow();
  });

  test('a damaged share is caught', () => {
    const shares = splitIdentity(jwk, { threshold: 2, shares: 2 });
    const raw = Buffer.from(shares[1].slice(SHARE_PREFIX.length), 'base64');
    raw[raw.length - 1] ^= 1;
    expect(() => recoverIdentity([shares[0], SHARE_PREFIX + raw.toString('base64')])).toThrow(/damaged or altered/);
  });
});
