/**
 * JCS number writing, beyond the shared vectors: every double is written as
 * ECMAScript's Number::toString writes it, and integers given exactly (as
 * bigints) are written exactly within 64 bits.
 */

import { describe, expect, test } from 'vitest';

import { canonicalizeToString } from '../src/jcs';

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
});
