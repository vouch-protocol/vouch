/**
 * The protocol time grammar (src/timefmt.ts) against the shared vector at
 * test-vectors/time/vector.json, which every language runs.
 */
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import {
  checkClockSkew,
  compareProtocolTimes,
  parseProtocolTimeNs,
  ProtocolTimeError,
  resolveNowNs,
  windowState,
} from '../src/timefmt';

const VECTOR = path.join(__dirname, '..', '..', '..', 'test-vectors', 'time', 'vector.json');
const v = JSON.parse(fs.readFileSync(VECTOR, 'utf8'));

function floorDiv(a: bigint, b: bigint): bigint {
  const q = a / b;
  return a % b !== 0n && a < 0n !== b < 0n ? q - 1n : q;
}

describe('time vector: parse', () => {
  for (const c of v.parse) {
    it(`${JSON.stringify(c.input)} (${c.note})`, () => {
      if (c.valid) {
        const ns = parseProtocolTimeNs(c.input);
        const secs = floorDiv(ns, 1_000_000_000n);
        expect(secs).toBe(BigInt(c.epoch_seconds));
        expect(ns - secs * 1_000_000_000n).toBe(BigInt(c.nanos));
      } else {
        expect(() => parseProtocolTimeNs(c.input)).toThrow(ProtocolTimeError);
      }
    });
  }
  it('refuses every non-string value', () => {
    for (const x of v.non_string) expect(() => parseProtocolTimeNs(x)).toThrow(ProtocolTimeError);
  });
});

describe('time vector: compare at full precision', () => {
  for (const c of v.compare) {
    it(c.note, () => expect(compareProtocolTimes(c.a, c.b)).toBe(c.expected));
  }
});

describe('time vector: windows', () => {
  for (const c of v.window) {
    it(c.note, () => {
      expect(windowState(c.now, c.validFrom, c.validUntil, c.clockSkewSeconds)).toBe(c.expected);
    });
  }
});

describe('time vector: clock skew', () => {
  for (const c of v.clock_skew) {
    it(JSON.stringify(c.input), () => {
      if (c.valid) expect(checkClockSkew(c.input)).toBe(c.input);
      else expect(() => checkClockSkew(c.input)).toThrow(ProtocolTimeError);
    });
  }
  it('refuses a fractional skew', () => {
    expect(() => checkClockSkew(1.5)).toThrow(ProtocolTimeError);
  });
});

describe('now values', () => {
  it('refuses an invalid Date and a string with no offset', () => {
    expect(() => resolveNowNs(new Date('nonsense'))).toThrow(ProtocolTimeError);
    expect(() => resolveNowNs('2026-04-26T10:00:00')).toThrow(ProtocolTimeError);
    expect(() => resolveNowNs(42 as unknown as string)).toThrow(ProtocolTimeError);
  });
  it('accepts a Date and an offset string', () => {
    expect(resolveNowNs(new Date('2026-04-26T10:00:00Z'))).toBe(1777197600n * 1_000_000_000n);
    expect(resolveNowNs('2026-04-26T12:00:00+02:00')).toBe(1777197600n * 1_000_000_000n);
  });
});
