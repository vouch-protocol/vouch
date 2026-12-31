/**
 * A policy that names a vitals service asks for a live pass on every tier,
 * unless a tier writes "requireSession": false.
 */

import { vi } from 'vitest';

import { AgentIdentity, Guard, MemoryReplayStore, policyFromObject } from '../src';
import { defaultTier, tierOf } from '../src/policy';

const TARGET = 'bank';
const CALL = { action: 'pay', resource: 'accounts/7' };
const LINE = 'but these tiers take calls with no live pass';

async function start(vitals: boolean | undefined, tiers: Record<string, unknown> = {}) {
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const service = await AgentIdentity.create(undefined, { persist: false });
  const policy = policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { issuers: [agent.did] },
      checks: { revocation: false },
      rules: [{ did: '*', allow: [{ ...CALL }] }],
      ...(vitals === undefined ? {} : { heartbeat: { vitals: vitals ? [service.did] : [] } }),
      freshness: { tiers },
    },
    { env: {} },
  );
  const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
  const guard = new Guard(policy, { replayStore: new MemoryReplayStore(), log: false, audit: false });
  const lines = warn.mock.calls.map((c) => String(c[0])).filter((line) => line.includes(LINE));
  warn.mockRestore();
  const pay = async (tier: string) => guard.check(await agent.sign({ ...CALL, target: TARGET }), { ...CALL, tier });
  return { policy, pay, lines, agent };
}

describe('live passes when a vitals service is named', () => {
  test.each(['routine', 'sensitive', 'critical'])('nothing written: %s refuses a call with no live pass', async (tier) => {
    const { pay, lines } = await start(true);
    const decision = await pay(tier);
    expect([decision.allowed, decision.reason]).toEqual([false, 'no live session']);
    expect(lines).toEqual([]);
  });

  test('another setting of a tier does not drop the live pass', async () => {
    const { pay } = await start(true, { routine: { trustThreshold: 0.1 } });
    expect((await pay('routine')).reason).toBe('no live session');
  });

  test('a tier written false takes the call, and the start names it', async () => {
    const off = { requireSession: false };
    const { pay, lines } = await start(true, { routine: off, sensitive: off });
    expect((await pay('routine')).allowed).toBe(true);
    expect((await pay('critical')).reason).toBe('no live session');
    expect(lines).toHaveLength(1);
    expect(lines[0].endsWith('"requireSession": false: routine, sensitive')).toBe(true);
  });

  test.each([undefined, false])('no vitals service changes nothing (%s)', async (vitals) => {
    const { policy, pay, lines } = await start(vitals);
    expect(['routine', 'sensitive', 'critical'].map((t) => tierOf(policy, t).requireSession)).toEqual([false, false, false]);
    expect((await pay('routine')).allowed).toBe(true);
    expect(lines).toEqual([]);
  });

  test('a live pass asked for with no vitals service still stops the start', async () => {
    await expect(start(false, { routine: { requireSession: true } })).rejects.toThrow(
      'requires a session but heartbeat.vitals is empty',
    );
  });

  test('a policy built in code with no tiers still asks for a live pass', async () => {
    const { policy } = await start(true);
    const bare = { ...policy, freshness: { ...policy.freshness, tiers: new Map() } };
    for (const tier of ['routine', 'sensitive', 'critical']) expect(tierOf(bare, tier).requireSession).toBe(true);
    const plain = { ...bare, heartbeat: { ...bare.heartbeat, vitals: [] } };
    expect(tierOf(plain, 'routine').requireSession).toBe(false);
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    new Guard(bare, { replayStore: new MemoryReplayStore(), log: false, audit: false });
    const said = warn.mock.calls.map((c) => String(c[0])).filter((line) => line.includes(LINE));
    warn.mockRestore();
    expect(said).toEqual([]);
  });

  test('a policy built in code from the default tiers still asks for a live pass', async () => {
    const { policy } = await start(true);
    const tiers = new Map(['routine', 'sensitive', 'critical'].map((name) => [name, defaultTier(name)]));
    const built = { ...policy, freshness: { ...policy.freshness, tiers } };
    for (const tier of ['routine', 'sensitive', 'critical']) expect(tierOf(built, tier).requireSession).toBe(true);
    // Only an explicit false turns it off.
    tiers.set('routine', { ...defaultTier('routine'), requireSession: false });
    expect(tierOf(built, 'routine').requireSession).toBe(false);
    expect(tierOf(built, 'sensitive').requireSession).toBe(true);
  });

  test.each(['routine', 'sensitive', 'critical'])(
    'a file with no vitals service and one added in code: %s refuses a call with no live pass',
    async (tier) => {
      const { policy, pay, agent } = await start(undefined);
      // Nothing written in the file: nothing said, so the guard decides.
      expect([...policy.freshness.tiers.values()].map((t) => t.requireSession)).toEqual([undefined, undefined, undefined]);
      expect((await pay(tier)).allowed).toBe(true);
      const service = await AgentIdentity.create(undefined, { persist: false });
      const added = { ...policy, heartbeat: { ...policy.heartbeat, vitals: [service.did] } };
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
      const guard = new Guard(added, { replayStore: new MemoryReplayStore(), log: false, audit: false });
      const said = warn.mock.calls.map((c) => String(c[0])).filter((line) => line.includes(LINE));
      warn.mockRestore();
      expect(said).toEqual([]);
      const decision = await guard.check(await agent.sign({ ...CALL, target: TARGET }), { ...CALL, tier });
      expect([decision.allowed, decision.reason]).toEqual([false, 'no live session']);
    },
  );
});
