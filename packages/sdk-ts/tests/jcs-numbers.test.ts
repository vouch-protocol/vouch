/**
 * JCS number and text writing, beyond the shared vectors: every double is
 * written as ECMAScript's Number::toString writes it, integers given exactly
 * (as bigints) are written exactly within 64 bits and refused when no double
 * holds them, and text that is not valid Unicode is refused.
 */

import * as crypto from 'crypto';

import { describe, expect, it, test } from 'vitest';

import { buildProof, hashData } from '../src/data-integrity';
import { buildDualProof } from '../src/data-integrity-hybrid';
import { buildProofPortable } from '../src/data-integrity-portable';
import { canonicalize, canonicalizeToString } from '../src/jcs';

describe('JCS numbers', () => {
  test('integer-valued doubles above 2^53 use the shortest digits', () => {
    expect(canonicalizeToString(1.8017545327810408e16)).toBe('18017545327810410');
    expect(canonicalizeToString(1e21)).toBe('1e+21');
    expect(canonicalizeToString(-0)).toBe('0');
    // A sweep across the range where toFixed and ECMAScript disagree. The
    // seed is fixed so a failure names the same number every run.
    let state = 0x2545f491;
    const next = () => {
      state ^= state << 13;
      state ^= state >>> 17;
      state ^= state << 5;
      return (state >>> 0) / 2 ** 32;
    };
    for (let i = 0; i < 20000; i++) {
      const n = Math.floor(2 ** 53 * (1 + next() * 100000));
      expect(canonicalizeToString(n)).toBe(JSON.stringify(n));
      expect(canonicalizeToString(-n)).toBe(JSON.stringify(-n));
    }
  });

  test('integers given exactly are written exactly within 64 bits', () => {
    const two = BigInt(2);
    expect(canonicalizeToString(two ** BigInt(53) + BigInt(1))).toBe('9007199254740993');
    expect(canonicalizeToString(two ** BigInt(64) - BigInt(1))).toBe('18446744073709551615');
    expect(canonicalizeToString(-(two ** BigInt(63)))).toBe('-9223372036854775808');
    // Beyond 64 bits, the nearest double in ECMAScript form.
    expect(canonicalizeToString(two ** BigInt(64) + BigInt(1))).toBe('18446744073709552000');
    expect(canonicalizeToString(-(two ** BigInt(63)) - BigInt(1))).toBe('-9223372036854776000');
    expect(canonicalizeToString(BigInt('999999999999999999999'))).toBe('1e+21');
    expect(canonicalizeToString({ n: BigInt(7) })).toBe('{"n":7}');
  });

  it('refuses an integer too large for any double, as Python does', () => {
    const two = BigInt(2);
    const ten = BigInt(10);
    for (const n of [
      ten ** BigInt(400),
      -(ten ** BigInt(400)),
      // Exactly halfway between the largest double and 2^1024: it rounds up, to Infinity.
      two ** BigInt(1024) - two ** BigInt(970),
      two ** BigInt(1024),
    ]) {
      expect(() => canonicalizeToString({ n })).toThrow(new RangeError('JCS: the number is too large to write'));
    }
    // Just below halfway, it is the largest double.
    expect(canonicalizeToString(two ** BigInt(1024) - two ** BigInt(970) - BigInt(1))).toBe('1.7976931348623157e+308');
    expect(canonicalizeToString(-(two ** BigInt(1024) - two ** BigInt(971)))).toBe('-1.7976931348623157e+308');
  });
});

describe('JCS text', () => {
  const NOT_UNICODE = new RangeError('JCS: the text is not valid Unicode: it holds a lone surrogate');

  it('refuses a lone surrogate in a string or a member name, anywhere', () => {
    for (const value of [
      '\ud800',
      'a\udfffb',
      '\ude00\ud83d',
      { s: '\ud800' },
      { ['\udfff']: 1 },
      { a: [1, { b: 'x\udbff' }] },
      [['\udc00']],
    ]) {
      expect(() => canonicalizeToString(value)).toThrow(NOT_UNICODE);
      expect(() => canonicalize(value)).toThrow(NOT_UNICODE);
    }
    // Pairs are text like any other.
    expect(canonicalizeToString({ '😀': '𠀀' })).toBe('{"😀":"𠀀"}');
  });

  it('so no proof is made over such text, by any builder', () => {
    const seed = new Uint8Array(32).fill(7);
    const privateKey = crypto.createPrivateKey({
      key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seed)]),
      format: 'der',
      type: 'pkcs8',
    });
    const credential = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential'],
      issuer: 'did:example:x',
      credentialSubject: { note: '\ud800' },
    };
    const created = new Date('2026-01-01T00:00:00Z');
    const vm = 'did:example:x#key-1';
    expect(() => buildProof(credential, { privateKey, verificationMethod: vm, created })).toThrow(NOT_UNICODE);
    expect(() => buildProofPortable(credential, { rawPrivateKey: seed, verificationMethod: vm, created })).toThrow(
      NOT_UNICODE
    );
    expect(() => hashData(credential, { type: 'DataIntegrityProof' })).toThrow(NOT_UNICODE);
    expect(() =>
      buildDualProof(credential, {
        ed25519PrivateKey: privateKey,
        mldsa44SecretKey: new Uint8Array(2560),
        ed25519VerificationMethod: vm,
        mldsa44VerificationMethod: 'did:example:x#key-2',
        created,
      })
    ).toThrow(NOT_UNICODE);
    // A lone surrogate in the proof options is refused the same way.
    expect(() =>
      buildProof({ ...credential, credentialSubject: {} }, { privateKey, verificationMethod: 'did:example:x#\udc00', created })
    ).toThrow(NOT_UNICODE);
  });
});
