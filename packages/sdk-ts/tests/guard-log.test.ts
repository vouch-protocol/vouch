/**
 * The guard's one line per decision goes to stderr by default, nowhere with
 * `log: false`, and to a host's function with `log: fn`. The decision itself
 * never changes.
 */

import { vi } from 'vitest';

import { Agent, Guard, MemoryReplayStore, PolicyError, policyFromObject } from '../src';
import type { Decision, GuardOptions } from '../src';

const ALL = [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }];

async function setup(log?: GuardOptions['log']) {
  const agent = await Agent.create(undefined, { persist: false });
  const policy = policyFromObject(
    { version: 1, target: 'files', trust: { issuers: [agent.did] }, checks: { revocation: false }, rules: ALL },
    { env: {} },
  );
  const options: GuardOptions = { replayStore: new MemoryReplayStore() };
  if (log !== undefined) options.log = log;
  const guard = new Guard(policy, options);
  const credential = await agent.sign({ action: 'read', target: 'files', resource: 'a' });
  return { guard, credential };
}

describe('guard logging', () => {
  afterEach(() => vi.restoreAllMocks());

  test('by default one line goes to stderr', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const { guard, credential } = await setup();
    const d = await guard.check(credential, { action: 'read', resource: 'a' });
    expect(d.allowed).toBe(true);
    expect(spy).toHaveBeenCalledTimes(1);
    expect(String(spy.mock.calls[0][0])).toMatch(/^ALLOW /);
  });

  test('log: false writes nothing and decides the same', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const { guard, credential } = await setup(false);
    expect((await guard.check(credential, { action: 'read', resource: 'a' })).allowed).toBe(true);
    const again = await guard.check(credential, { action: 'read', resource: 'a' });
    expect(again.allowed).toBe(false);
    expect(again.reason).toBe('credential already used');
    expect((await guard.check(undefined, { action: 'read', resource: 'a' })).allowed).toBe(false);
    expect(spy).not.toHaveBeenCalled();
  });

  test('a function gets the line and the decision instead of stderr', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const seen: Array<[string, Decision]> = [];
    const { guard, credential } = await setup((line, decision) => seen.push([line, decision]));
    await guard.check(credential, { action: 'read', resource: 'a' });
    await guard.check('{not json', { action: 'read', resource: 'a' });
    expect(spy).not.toHaveBeenCalled();
    expect(seen.map(([line]) => line.slice(0, 5))).toEqual(['ALLOW', 'DENY ']);
    expect(seen[1][1].allowed).toBe(false);
  });

  test('a throwing log function does not change the decision', async () => {
    const { guard, credential } = await setup(() => {
      throw new Error('logger down');
    });
    const d = await guard.check(credential, { action: 'read', resource: 'a' });
    expect(d.allowed).toBe(true);
  });

  test.each(['yes', 1, null, {}])('log: %p is a policy error', async (bad) => {
    await expect(setup(bad as unknown as GuardOptions['log'])).rejects.toThrow(PolicyError);
  });
});
