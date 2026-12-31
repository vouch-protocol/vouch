/**
 * credential.maxGrantLifetime: the shared vectors (Python and Go read the same
 * file), the loader's bounds, and the guard at call time.
 */

import * as fs from 'fs';
import * as path from 'path';

import { AgentIdentity, Guard, MemoryReplayStore, PolicyError, grantChain, grantTooLong, policyFromObject } from '../index';
import { DETAIL_GRANT_LIFETIME } from '../guard/engine';
import { type Policy } from './index';

const REPO = path.resolve(__dirname, '..', '..', '..', '..');
const VECTORS = JSON.parse(
  fs.readFileSync(path.join(REPO, 'test-vectors', 'grant-lifetime', 'cases.json'), 'utf8'),
) as { cases: { name: string; limit: string | null; windows: [unknown, unknown][]; expect: number | null }[] };
const UNIT: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400 };
const DAY = 86400;
const TARGET = 'files';
const ALL = [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }];
const INTENT = { action: 'read', target: TARGET, resource: 'reports' };
const CALL = { action: 'read', resource: 'reports' };

function seconds(limit: string): number {
  return Number(limit.slice(0, -1)) * UNIT[limit.slice(-1)];
}

describe('the shared grant lifetime vectors', () => {
  it.each(VECTORS.cases.map((c) => [c.name, c] as const))('%s', (_name, c) => {
    const limit = c.limit === null ? undefined : seconds(c.limit);
    expect(grantTooLong(c.windows, limit) ?? null).toBe(c.expect);
  });
});

describe('the policy option', () => {
  it('is optional and reads as seconds', () => {
    expect(policyFromObject({ version: 1 }, { env: {} }).credential.maxGrantLifetime).toBeUndefined();
    const p = policyFromObject({ version: 1, credential: { maxGrantLifetime: '30d' } }, { env: {} });
    expect(p.credential.maxGrantLifetime).toBe(30 * DAY);
  });

  it.each(['59s', '401d'])('refuses %s at load time', (value) => {
    expect(() => policyFromObject({ version: 1, credential: { maxGrantLifetime: value } }, { env: {} })).toThrow(
      /maxGrantLifetime: must be between 1m and 400d/,
    );
  });

  it.each([59, 400 * DAY + 1, Infinity, NaN])('a guard refuses a hand-built policy with %s', (value) => {
    const p = policyFromObject({ version: 1, target: TARGET, trust: { roots: ['did:web:example.com'] }, rules: ALL }, { env: {} });
    const bad: Policy = { ...p, credential: { ...p.credential, maxGrantLifetime: value } };
    expect(() => new Guard(bad, { replayStore: new MemoryReplayStore() })).toThrow(PolicyError);
  });
});

/** A call signed at the end of a chain of grants, root first, each lasting the seconds given. */
async function chain(...grantSeconds: number[]): Promise<{ root: string; leaf: Record<string, unknown> }> {
  const root = await AgentIdentity.create(undefined, { persist: false });
  let holder = root;
  let grants: Record<string, unknown>[] | undefined;
  for (const validSeconds of grantSeconds) {
    const next = await AgentIdentity.create(undefined, { persist: false });
    const grant = (await holder.delegate({
      ...INTENT,
      to: next.did,
      validSeconds,
      ...(grants ? { parentCredential: grants } : {}),
    } as never)) as unknown as Record<string, unknown>;
    grants = grants ? grantChain(grants, grant) : [grant];
    holder = next;
  }
  const parentCredential = grants && grants.length === 1 ? grants[0] : grants;
  const leaf = (await holder.sign({ ...INTENT, parentCredential, validSeconds: 60 } as never)) as unknown as Record<string, unknown>;
  return { root: root.did, leaf };
}

function guard(root: string, limit?: string, store?: MemoryReplayStore): Guard {
  const policy = policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { roots: [root] },
      checks: { revocation: false },
      credential: limit ? { maxGrantLifetime: limit } : {},
      rules: ALL,
    },
    { env: {} },
  );
  return new Guard(policy, { replayStore: store ?? new MemoryReplayStore() });
}

describe('the guard, at call time', () => {
  it('refuses a long grant and does not use the call up', async () => {
    const { root, leaf } = await chain(30 * DAY);
    const store = new MemoryReplayStore();
    const d = await guard(root, '7d', store).check(leaf, CALL);
    expect([d.allowed, d.reason, d.detail]).toEqual([false, 'credential did not verify', DETAIL_GRANT_LIFETIME]);
    expect((await guard(root, '30d', store).check(leaf, CALL)).allowed).toBe(true);
  });

  it('accepts a long grant without the option', async () => {
    const { root, leaf } = await chain(30 * DAY);
    expect((await guard(root).check(leaf, CALL)).allowed).toBe(true);
  });

  it('refuses a short last grant under long ones', async () => {
    const { root, leaf } = await chain(30 * DAY, 30 * DAY, 3600);
    expect(((leaf.credentialSubject as Record<string, unknown[]>).delegationChain).length).toBe(3);
    expect((await guard(root, '7d').check(leaf, CALL)).detail).toBe(DETAIL_GRANT_LIFETIME);
  });

  it('accepts a grant exactly at the limit, and refuses one second more', async () => {
    const exact = await chain(3600);
    expect((await guard(exact.root, '1h').check(exact.leaf, CALL)).allowed).toBe(true);
    const over = await chain(3601);
    expect((await guard(over.root, '1h').check(over.leaf, CALL)).detail).toBe(DETAIL_GRANT_LIFETIME);
  });

  it.each(['2099-01-01T00:00:00Z', 'remove', 'shorter'])('a tampered grant end (%s) fails its signature first', async (how) => {
    const { root, leaf } = await chain(3 * DAY);
    const forged = JSON.parse(JSON.stringify(leaf));
    const grant = forged.credentialSubject.delegationChain[0].parentCredential;
    if (how === 'remove') delete grant.validUntil;
    else if (how === 'shorter') grant.validUntil = grant.validFrom;
    else grant.validUntil = how;
    const d = await guard(root, '7d').check(forged, CALL);
    expect(d.allowed).toBe(false);
    expect(d.reason).toBe('credential did not verify');
    expect(d.detail).not.toBe(DETAIL_GRANT_LIFETIME);
  });
});
