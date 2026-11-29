/**
 * Shared vectors every language runs:
 *
 * - test-vectors/proof-set: a post-quantum proof set (exactly one
 *   eddsa-jcs-2022 and one mldsa44 member), verified with both keys supplied.
 * - test-vectors/ed25519-strict: public-key encodings, signatures and did:key
 *   credentials under the strict Ed25519 rules of the Rust core.
 */
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import { verifyEd25519Strict } from '../src/data-integrity';
import { isWeakEd25519Point } from '../src/ed25519-strict';
import { decode, ED25519_PUB_PREFIX, b58encode } from '../src/multikey';
import { Verifier } from '../src/verifier';

const VECTORS = path.join(__dirname, '..', '..', '..', 'test-vectors');
const read = (name: string) => JSON.parse(fs.readFileSync(path.join(VECTORS, name, 'vector.json'), 'utf8'));
const hex = (h: string) => new Uint8Array(Buffer.from(h, 'hex'));

describe('proof-set vector', () => {
  const v = read('proof-set');
  for (const c of v.cases) {
    it(`${c.name}: ${c.note}`, async () => {
      const r = await Verifier.verify(c.credential, v.publicKey, 30, {
        now: v.now,
        mldsa44PublicKey: v.mldsa44PublicKey,
        allowDidResolution: false,
        checkStatus: false,
        // Several cases share their proofs (a reordered set), so replay is off.
        replayStore: false,
      });
      expect(r.isValid, r.error).toBe(c.valid);
    });
  }
});

describe('ed25519-strict vector', () => {
  const v = read('ed25519-strict');

  it('uses the curve constants', () => {
    expect(BigInt(v.p)).toBe(2n ** 255n - 19n);
    expect(BigInt(v.l)).toBe(2n ** 252n + 27742317777372353535851937790883648493n);
  });

  for (const k of v.publicKeys) {
    it(`public key ${k.name}`, () => {
      const raw = hex(k.hex);
      expect(isWeakEd25519Point(raw)).toBe(!k.valid);
      const mk = 'z' + b58encode(new Uint8Array([...ED25519_PUB_PREFIX, ...raw]));
      if (k.valid) expect(decode(mk).algorithm).toBe('Ed25519');
      else expect(() => decode(mk)).toThrow();
    });
  }

  for (const s of v.signatures) {
    it(`signature ${s.name}`, () => {
      expect(verifyEd25519Strict(hex(s.publicKey), hex(s.message), hex(s.signature))).toBe(s.valid);
    });
  }

  for (const c of v.credentials) {
    it(`credential ${c.name}`, async () => {
      const r = await Verifier.verify(c.credential, undefined, 30, {
        now: c.now,
        allowDidResolution: false,
        checkStatus: false,
        replayStore: false,
      });
      expect(r.isValid).toBe(c.valid);
    });
  }
});
