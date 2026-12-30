/**
 * The SDK keeps a used credential until validUntil plus 120 seconds even on a
 * core that answers with a shorter time (validUntil plus the caller's own
 * skew, as cores before this rule did). The core is wrapped here to answer
 * that way; the SDK must still keep the entry for the largest skew.
 */

import { vi } from 'vitest';

const LARGEST_SKEW = 120;

function shortenReplay(answer: string, request: string): string {
  const parsed = JSON.parse(answer) as Record<string, unknown>;
  const skew = (JSON.parse(request) as { clockSkewSeconds?: number }).clockSkewSeconds ?? 30;
  const replay = (parsed.replay ?? parsed) as { expiresAt?: number };
  if (typeof replay.expiresAt === 'number') replay.expiresAt = replay.expiresAt - LARGEST_SKEW + skew;
  return JSON.stringify(parsed);
}

vi.mock('@vouch-protocol-official/core-wasm', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@vouch-protocol-official/core-wasm')>();
  return {
    ...actual,
    replayIdentity: (request: string) => shortenReplay(actual.replayIdentity(request), request),
    verifyDecision: (request: string) => shortenReplay(actual.verifyDecision(request), request),
  };
});

import { AgentIdentity, Guard, MemoryReplayStore, Verifier, parseProtocolTimeNs, policyFromObject } from '../src';
import { REASON_REPLAYED, keepUntilMs, rememberOnce, replayIdentity } from '../src/verifier';

const TARGET = 'files';
const CALL = { action: 'read', resource: 'reports/q3' };

function guard(did: string, skew: number, store: MemoryReplayStore, at: number): Guard {
  const policy = policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { issuers: [did] },
      checks: { revocation: false },
      credential: { clockSkew: `${skew}s` },
      rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
    },
    { env: {} },
  );
  return new Guard(policy, { replayStore: store, now: () => new Date(at), log: false });
}

function ms(value: unknown): number {
  return Number(parseProtocolTimeNs(String(value)) / 1_000_000n);
}

async function signed() {
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const credential = await agent.sign({
    intent: { action: 'read', target: TARGET, resource: 'reports/q3' },
    validSeconds: 60,
  });
  return { agent, credential, from: ms(credential.validFrom), until: ms(credential.validUntil) };
}

describe('an older core that answers with the caller\'s own skew', () => {
  test('the wrapped core really answers with the shorter time', async () => {
    const { credential, from, until } = await signed();
    const r = replayIdentity(credential as never, BigInt(from) * 1_000_000n, 0);
    expect(r.expiresAt).toBe(until / 1000);
    expect(keepUntilMs(r, credential as never)).toBe(until + LARGEST_SKEW * 1000 + 1);
  });

  test.each([1, 30, 120])('a guard keeps it for the largest skew (%i s after the end)', async (late) => {
    const { agent, credential, from, until } = await signed();
    const store = new MemoryReplayStore();
    expect((await guard(agent.did, 0, store, from + 1000).check(credential, CALL)).allowed).toBe(true);
    const again = await guard(agent.did, 120, store, until + late * 1000).check(credential, CALL);
    expect([again.allowed, again.reason]).toEqual([false, 'credential already used']);
  });

  test('a verifier keeps it for the largest skew', async () => {
    const { agent, credential, from, until } = await signed();
    const replayStore = new MemoryReplayStore();
    const roots = { trustedRoot: [agent.did], replayStore };
    expect((await Verifier.verify(credential, undefined, 0, { ...roots, now: new Date(from) })).valid).toBe(true);
    const again = await Verifier.verify(credential, undefined, 120, { ...roots, now: new Date(until + 100_000) });
    expect([again.valid, again.reason]).toEqual([false, REASON_REPLAYED]);
  });

  test('rememberOnce keeps it for the largest skew', async () => {
    const { agent, credential, until } = await signed();
    const replayStore = new MemoryReplayStore();
    expect(await rememberOnce(replayStore, credential as never, agent.did, 0)).toBeNull();
    const later = await Verifier.verify(credential, undefined, 120, {
      trustedRoot: [agent.did],
      replayStore,
      now: new Date(until + 110_000),
    });
    expect([later.valid, later.reason]).toEqual([false, REASON_REPLAYED]);
  });

  test('a credential with an unreadable end is never marked', () => {
    const replay = { key: 'k'.repeat(64), expiresAt: 1_800_000_000, singleUse: true };
    for (const validUntil of [undefined, 42, 'tomorrow', '2026-01-01T00:00:00']) {
      expect(() => keepUntilMs(replay, { validUntil } as never)).toThrow();
    }
    expect(() => keepUntilMs({ ...replay, expiresAt: Number.NaN }, { validUntil: '2026-01-01T00:00:00Z' })).toThrow();
  });

  test('a later core answer is never cut short', () => {
    const replay = { key: 'k'.repeat(64), expiresAt: Date.parse('2026-01-01T01:00:00Z') / 1000, singleUse: true };
    expect(keepUntilMs(replay, { validUntil: '2026-01-01T00:00:00Z' })).toBe(Date.parse('2026-01-01T01:00:00Z') + 1);
  });
});
