/**
 * The WASM core takes only a real boolean for a flag and a real whole number
 * for a count, a tier or an epoch, as the native SDKs do. Anything else is
 * refused with the native SDK's words, never coerced into another value.
 */

import { describe, expect, it } from 'vitest';

import { core } from '../src/core';

const refusal = (f: () => unknown): string | null => {
  try {
    f();
    return null;
  } catch (e) {
    return String((e as Error)?.message ?? e);
  }
};

describe('WASM core argument types', () => {
  it('evaluateAuthorityFreshness refuses a co-sign that is not true, false or null', () => {
    const fresh = (cosign: unknown) =>
      JSON.parse(core().evaluateAuthorityFreshness('critical', 9, 9, null, cosign as never));
    expect(fresh(true).allow).toBe(true);
    expect(fresh(false).allow).toBe(false);
    expect(fresh(null).allow).toBe(false);
    for (const junk of ['false', 'no', {}, [], 0, 1]) {
      expect(refusal(() => fresh(junk))).toBe('liveCosignOk must be true, false or null');
    }
  });

  it('evaluateAuthorityFreshness refuses an epoch that is not a whole number', () => {
    for (const junk of ['', [], false, '9', NaN, 2 ** 53]) {
      expect(refusal(() => core().evaluateAuthorityFreshness('critical', junk as never, 9, null, true))).toBe(
        'livePassEpoch must be a whole number from 0 to 2^53-1'
      );
      expect(refusal(() => core().evaluateAuthorityFreshness('critical', 9, junk as never, null, true))).toBe(
        'lastSeenEpoch must be a whole number from 0 to 2^53-1'
      );
    }
  });

  it('reasoningVerifyIntentFreshness refuses a tier that is not a whole number', () => {
    const check = (tier: unknown) =>
      core().reasoningVerifyIntentFreshness('{}', tier as never, '2026-01-01T00:00:00Z');
    for (const junk of ['critical', 'high', undefined, NaN, 2 ** 53]) {
      expect(refusal(() => check(junk))).toBe('tier must be a whole number');
    }
    expect(check(0) ?? null).toBeNull();
    expect(check(4)).toBe('intent_seal_missing:tier=4');
    expect(check(2 ** 32)).toBe('intent_seal_missing:tier=4294967296');
  });

  it('roboticsVerifyRobotCredential refuses requirePostQuantum that is not a boolean', () => {
    for (const junk of [0, '', NaN]) {
      expect(
        refusal(() => core().roboticsVerifyRobotCredential('{}', 'AAAA', undefined, undefined, undefined, junk as never))
      ).toBe('requirePostQuantum must be true or false');
    }
  });

  it('signAuthorityState refuses postQuantum that is not a boolean', () => {
    const seed = Buffer.alloc(32, 1).toString('base64');
    const sign = (flag: unknown) =>
      core().signAuthorityState(
        'did:key:z6MkExample',
        'urn:uuid:1',
        1,
        'active',
        '2026-01-01T00:00:00Z',
        '2026-01-02T00:00:00Z',
        undefined,
        seed,
        'did:key:z6MkExample#key',
        '2026-01-01T00:00:00Z',
        undefined,
        undefined,
        flag as never
      );
    for (const junk of [0, '']) {
      expect(refusal(() => sign(junk))).toBe('postQuantum must be true or false');
    }
  });

  it('thresholdGenerateKey and the recovery splits refuse counts that wrap or are not numbers', () => {
    expect(JSON.parse(core().thresholdGenerateKey(2, 3)).shares).toHaveLength(3);
    expect(refusal(() => core().thresholdGenerateKey(70000, 3))).toBe(
      'require 2 <= min_signers <= max_signers, got min=70000 max=3'
    );
    expect(refusal(() => core().thresholdGenerateKey('2' as never, 3))).toBe('minSigners must be a whole number');
    expect(refusal(() => core().thresholdGenerateKey(2, '3' as never))).toBe('maxSigners must be a whole number');
    const secret = Buffer.from('a secret of thirty-two bytes!!!!').toString('base64');
    expect(JSON.parse(core().recoverySplitSecret(secret, 2, 3))).toHaveLength(3);
    expect(refusal(() => core().recoverySplitSecret(secret, 2 ** 32 + 2, 3))).toBe(
      'require 2 <= threshold <= shares <= 255'
    );
    expect(refusal(() => core().recoverySplitSecret(secret, 70000, 3))).toBe('require 2 <= threshold <= shares <= 255');
    expect(refusal(() => core().recoverySplitSecret(secret, '2' as never, 3))).toBe('threshold must be a whole number');
    expect(refusal(() => core().recoverySplitSecret(secret, 2, '3' as never))).toBe('shares must be a whole number');
  });
});
