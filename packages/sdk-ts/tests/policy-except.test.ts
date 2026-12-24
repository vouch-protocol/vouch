/**
 * An allow entry's `except` list: a fence that no other rule opens. The shared
 * vectors (test-vectors/policy-rules) decide the rules themselves; these tests
 * try to walk around a fence through the guard, with a real delegation chain.
 * vouch/policy/rules.py is the reference.
 */

import {
  Agent,
  Guard,
  MemoryReplayStore,
  PolicyError,
  REASON_RESOURCE_OUTSIDE_SCOPE,
  loadPolicyRules,
  policyFromObject,
  refusalPayload,
} from '../src';
import type { Decision } from '../src';

const TARGET = 'files';
const READ = { action: 'read', target: TARGET, resource: 'reports/**' };

function fenced(did: string, id = 'root-fence') {
  return { did, allow: [{ ...READ, id, except: ['reports/private/**'] }] };
}

function readAll(did: string, id = 'open', resource = 'reports/**') {
  return { did, allow: [{ ...READ, id, resource }] };
}

function guardFor(trust: Record<string, unknown>, rules: unknown[], lines: Array<[string, Decision]> = []) {
  const policy = policyFromObject(
    { version: 1, target: TARGET, trust, checks: { revocation: false }, rules },
    { env: {} },
  );
  return new Guard(policy, { replayStore: new MemoryReplayStore(), log: (line, d) => lines.push([line, d]) });
}

function intent(resource: string) {
  return { action: 'read', target: TARGET, resource };
}

async function world() {
  const root = await Agent.create(undefined, { persist: false });
  const helper = await Agent.create(undefined, { persist: false });
  const grant = await root.delegate({ ...intent('reports'), to: helper.did } as never);
  return { root, helper, grant };
}

describe('a fence at the guard', () => {
  test("the root's fence holds for a helper whose own rules are broader", async () => {
    const { root, helper, grant } = await world();
    const lines: Array<[string, Decision]> = [];
    const g = guardFor({ roots: [root.did] }, [fenced(root.did), readAll(helper.did, 'helper')], lines);
    const inside = await helper.sign({ ...intent('reports/private/q3'), parentCredential: grant } as never);
    const d = await g.check(inside, { action: 'read', resource: 'reports/private/q3' });
    expect([d.allowed, d.reason, d.detail]).toEqual([false, REASON_RESOURCE_OUTSIDE_SCOPE, undefined]);
    // Only the server's log names the entry that fenced it.
    expect(lines[0][0]).toContain('root-fence');
    expect(JSON.stringify(refusalPayload(d, 'read'))).not.toContain('root-fence');
    const beside = await helper.sign({ ...intent('reports/public/q3'), parentCredential: grant } as never);
    const ok = await g.check(beside, { action: 'read', resource: 'reports/public/q3' });
    expect([ok.allowed, ok.ruleId]).toEqual([true, 'helper']);
  });

  test('a fence in the middle of a two-grant chain holds', async () => {
    const root = await Agent.create(undefined, { persist: false });
    const alice = await Agent.create(undefined, { persist: false });
    const helper = await Agent.create(undefined, { persist: false });
    const g1 = await root.delegate({ ...intent('reports'), to: alice.did } as never);
    const handed: unknown = await alice.delegate({ ...intent('reports'), to: helper.did, parentCredential: g1 } as never);
    // The sub-grant, or the whole chain to hand on.
    const chain = Array.isArray(handed) ? handed : [g1, handed];
    const g = guardFor({ roots: [root.did] }, [readAll(root.did, 'root'), fenced(alice.did, 'alice'), readAll(helper.did)]);
    const inside = await helper.sign({ ...intent('reports/private/x'), parentCredential: chain } as never);
    expect((await g.check(inside, { action: 'read', resource: 'reports/private/x' })).reason).toBe(
      REASON_RESOURCE_OUTSIDE_SCOPE,
    );
    const beside = await helper.sign({ ...intent('reports/public/x'), parentCredential: chain } as never);
    expect((await g.check(beside, { action: 'read', resource: 'reports/public/x' })).allowed).toBe(true);
  });

  test('a trusted root does not walk past a fence for everyone', async () => {
    const root = await Agent.create(undefined, { persist: false });
    const everyone = { did: '*', allow: [{ id: 'vault', action: '*', target: '*', resource: '**', except: ['vault/**'] }] };
    const g = guardFor({ roots: [root.did] }, [everyone, readAll(root.did, 'root', '**')]);
    const d = await g.check(await root.sign(intent('vault/keys')), { action: 'read', resource: 'vault/keys' });
    expect([d.allowed, d.reason]).toEqual([false, REASON_RESOURCE_OUTSIDE_SCOPE]);
    expect((await g.check(await root.sign(intent('public/x')), { action: 'read', resource: 'public/x' })).allowed).toBe(true);
  });

  test('a fenced refusal reads exactly like any refusal outside scope', async () => {
    const { root, helper, grant } = await world();
    const g = guardFor({ roots: [root.did] }, [fenced(root.did), readAll(helper.did, 'helper', 'reports/public/**')]);
    const fencedOff = await g.check(
      await helper.sign({ ...intent('reports/private/q3'), parentCredential: grant } as never),
      { action: 'read', resource: 'reports/private/q3' },
    );
    const notAllowed = await g.check(
      await helper.sign({ ...intent('reports/eu/q3'), parentCredential: grant } as never),
      { action: 'read', resource: 'reports/eu/q3' },
    );
    expect(notAllowed.reason).toBe(REASON_RESOURCE_OUTSIDE_SCOPE);
    expect(refusalPayload(fencedOff, 'read')).toEqual(refusalPayload(notAllowed, 'read'));
  });

  test('a resource hidden by an encoding is refused under a fence', async () => {
    const { root, helper, grant } = await world();
    const g = guardFor({ roots: [root.did] }, [fenced(root.did), readAll(helper.did, 'helper')]);
    const hidden = await helper.sign({ ...intent('reports/%70rivate/q3'), parentCredential: grant } as never);
    expect((await g.check(hidden, { action: 'read', resource: 'reports/%70rivate/q3' })).reason).toBe(
      REASON_RESOURCE_OUTSIDE_SCOPE,
    );
  });
});

describe('the rules on their own', () => {
  test('the decision names the fence for the log, and nothing else does', () => {
    const rules = loadPolicyRules([fenced('did:web:a.example')], TARGET);
    const d = rules.check('did:web:a.example', 'read', TARGET, 'reports/private/x');
    expect([d.allow, d.reason, d.ruleId, d.fence]).toEqual([false, REASON_RESOURCE_OUTSIDE_SCOPE, undefined, 'root-fence']);
  });

  test('a * or the caller in the chain counts once', () => {
    const rules = loadPolicyRules([fenced('did:web:a.example'), readAll('*', 'everyone', '**')], TARGET);
    for (const chain of [['*'], ['did:web:a.example'], ['did:web:a.example', '*', 'did:web:a.example']]) {
      expect(rules.check('did:web:a.example', 'read', TARGET, 'reports/private/x', chain).allow).toBe(false);
    }
    // A "*" in a chain names no block of its own; a DID in it does.
    expect(rules.check('did:web:b.example', 'read', TARGET, 'reports/private/x', ['*']).allow).toBe(true);
    expect(rules.check('did:web:b.example', 'read', TARGET, 'reports/private/x', ['did:web:a.example']).allow).toBe(false);
    expect(rules.check('did:web:b.example', 'read', TARGET, 'reports/private/x').allow).toBe(true);
  });

  test('64 long excepts against a long name answer at once', () => {
    const many = Array.from({ length: 64 }, (_, i) => [...Array(31).fill('a/**'), `b${i}`].join('/'));
    const rules = loadPolicyRules([{ did: '*', allow: [{ action: 'read', resource: '**', except: many }] }], TARGET);
    const name = Array(4000).fill('a').join('/');
    const started = Date.now();
    expect(rules.check('did:web:a.example', 'read', TARGET, name).allow).toBe(true);
    expect(rules.check('did:web:a.example', 'read', TARGET, `${name}/b7`).allow).toBe(false);
    expect(Date.now() - started).toBeLessThan(5000);
  });

  test('an except counts its characters as Python does', () => {
    // 4096 characters outside the 16-bit range: the length holds, and only the
    // plain-text check refuses it. One more, and the length refuses it first.
    const astral = 'reports/' + '\u{1F600}'.repeat(4088);
    const problem = (except: string[]) => {
      try {
        policyFromObject(
          { version: 1, target: TARGET, trust: { issuers: ['did:web:a.example'] }, rules: [{ did: '*', allow: [{ ...READ, except }] }] },
          { env: {} },
        );
        return '';
      } catch (error) {
        expect(error).toBeInstanceOf(PolicyError);
        return (error as Error).message;
      }
    };
    expect(problem([astral])).toContain('must be written plain');
    expect(problem([astral + 'x'])).toContain('must be at most 4096 characters');
  });
});
