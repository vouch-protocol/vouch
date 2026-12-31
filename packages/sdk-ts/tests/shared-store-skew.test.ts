/**
 * Guards and verifiers that share one replay store, each with its own clock
 * skew. A credential used at one of them stays used at every other one, for
 * as long as any of them could still accept it: the store keeps it until
 * validUntil plus the largest clock skew a verifier may allow (120 seconds),
 * whatever skew the one that marked it uses.
 * (tests/test_shared_store_skew.py is the reference.)
 */

import {
  AgentIdentity,
  Guard,
  MAX_CLOCK_SKEW_SECONDS,
  MemoryReplayStore,
  Verifier,
  parseProtocolTimeNs,
  policyFromObject,
  replayExpiryMs,
} from '../src';
import { REASON_REPLAYED, rememberOnce, replayIdentity } from '../src/verifier';

const TARGET = 'files';
const ALL = [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }];
const CALL = { action: 'read', resource: 'reports/q3' };

function guard(did: string, skew: number, store: MemoryReplayStore, at: number): Guard {
  const policy = policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { issuers: [did] },
      checks: { revocation: false },
      credential: { clockSkew: `${skew}s` },
      rules: ALL,
    },
    { env: {} },
  );
  return new Guard(policy, { replayStore: store, now: () => new Date(at), log: false });
}

function ms(value: unknown): number {
  return Number(parseProtocolTimeNs(String(value)) / 1_000_000n);
}

async function signed(validSeconds = 60) {
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const credential = await agent.sign({ intent: { action: 'read', target: TARGET, resource: 'reports/q3' }, validSeconds });
  return { agent, credential, from: ms(credential.validFrom), until: ms(credential.validUntil) };
}

describe('one store, two clock skews', () => {
  test.each([1, 30, 119, 120])('used at a strict guard, still used %i s after the end at a lenient one', async (late) => {
    const { agent, credential, from, until } = await signed();
    const store = new MemoryReplayStore();
    expect((await guard(agent.did, 0, store, from + 1000).check(credential, CALL)).allowed).toBe(true);
    const refused = await guard(agent.did, 120, store, until + late * 1000).check(credential, CALL);
    expect([refused.allowed, refused.reason]).toEqual([false, 'credential already used']);
  });

  test('the order of the guards does not matter', async () => {
    const { agent, credential, from, until } = await signed();
    const store = new MemoryReplayStore();
    expect((await guard(agent.did, 120, store, until + 90_000).check(credential, CALL)).allowed).toBe(true);
    for (const skew of [0, 30, 120]) {
      const d = await guard(agent.did, skew, store, from + 1000).check(credential, CALL);
      expect(d.reason).toBe('credential already used');
    }
  });

  test('past the largest skew every guard refuses it as expired', async () => {
    const { agent, credential, from, until } = await signed();
    const store = new MemoryReplayStore();
    expect((await guard(agent.did, 0, store, from).check(credential, CALL)).allowed).toBe(true);
    const d = await guard(agent.did, 120, store, until + 121_000).check(credential, CALL);
    expect(d.allowed).toBe(false);
    expect(d.reason).not.toBe('credential already used');
  });

  test('verifiers that share a store agree across skews', async () => {
    const { agent, credential, from, until } = await signed();
    const replayStore = new MemoryReplayStore();
    const roots = { trustedRoot: [agent.did], replayStore };
    expect((await Verifier.verify(credential, undefined, 0, { ...roots, now: new Date(from) })).valid).toBe(true);
    const again = await Verifier.verify(credential, undefined, 120, { ...roots, now: new Date(until + 60_000) });
    expect([again.valid, again.reason]).toEqual([false, REASON_REPLAYED]);
  });

  test('rememberOnce keeps the credential for the largest skew', async () => {
    const { agent, credential, until } = await signed();
    const replayStore = new MemoryReplayStore();
    expect(await rememberOnce(replayStore, credential as never, agent.did, 0)).toBeNull();
    const later = await Verifier.verify(credential, undefined, 120, {
      trustedRoot: [agent.did],
      replayStore,
      now: new Date(until + 100_000),
    });
    expect([later.valid, later.reason]).toEqual([false, REASON_REPLAYED]);
  });

  test.each([0, 1, 30, 119, 120])('the keep-until time is the same for skew %i', async (skew) => {
    const { credential, from, until } = await signed();
    const r = replayIdentity(credential as never, BigInt(from) * 1_000_000n, skew);
    expect(r.expiresAt).toBe(until / 1000 + MAX_CLOCK_SKEW_SECONDS);
    expect(r.key).toBe(replayIdentity(credential as never, BigInt(from) * 1_000_000n, 0).key);
  });

  test.each([-1, 121, 1.5, Number.NaN])('a skew of %s is still refused', async (skew) => {
    const { credential, from } = await signed();
    expect(() => replayIdentity(credential as never, BigInt(from) * 1_000_000n, skew)).toThrow();
  });

  test('replayExpiryMs keeps for the largest skew', () => {
    const until = Date.parse('2026-01-01T00:00:00Z');
    for (const skew of [0, 30, 120]) {
      expect(replayExpiryMs('2026-01-01T00:00:00Z', skew)).toBe(until + 120_000 + 1);
    }
    expect(() => replayExpiryMs('2026-01-01T00:00:00Z', 121)).toThrow();
    expect(() => replayExpiryMs('2026-01-01T00:00:00', 30)).toThrow();
  });

  test('a tampered or a stranger\'s credential is still refused at both', async () => {
    const { agent, credential, from } = await signed();
    const store = new MemoryReplayStore();
    const strict = guard(agent.did, 0, store, from);
    const lenient = guard(agent.did, 120, store, from);
    const tampered = JSON.parse(JSON.stringify(credential));
    tampered.credentialSubject.intent.resource = 'reports/q4';
    expect((await strict.check(tampered, { action: 'read', resource: 'reports/q4' })).allowed).toBe(false);
    expect((await strict.check(credential, CALL)).allowed).toBe(true);
    expect((await lenient.check(credential, CALL)).reason).toBe('credential already used');
    const stranger = await signed();
    expect((await lenient.check(stranger.credential, CALL)).allowed).toBe(false);
  });
});
