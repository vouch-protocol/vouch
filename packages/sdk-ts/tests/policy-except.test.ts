/**
 * An allow entry's `except` list: a fence that no other rule opens. The shared
 * vectors (test-vectors/policy-rules) decide the rules themselves; these tests
 * try to walk around a fence through the guard, with a real delegation chain.
 * vouch/policy/rules.py is the reference.
 */

import {
  AgentIdentity,
  Guard,
  MemoryReplayStore,
  PolicyError,
  REASON_RESOURCE_OUTSIDE_SCOPE,
  RuleSet,
  loadPolicyRules,
  policyFromObject,
  refusalPayload,
} from '../src';
import { STRICT_FORM, normalizeExcept, strictProblem } from '../src/policy/rules';
import type { Decision } from '../src';

const TARGET = 'files';
const real = RuleSet.prototype.check;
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
  const root = await AgentIdentity.create(undefined, { persist: false });
  const helper = await AgentIdentity.create(undefined, { persist: false });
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
    const root = await AgentIdentity.create(undefined, { persist: false });
    const alice = await AgentIdentity.create(undefined, { persist: false });
    const helper = await AgentIdentity.create(undefined, { persist: false });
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
    const root = await AgentIdentity.create(undefined, { persist: false });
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

  test.each([
    'GET https://admin.corp.example.:443/x',
    'GET https://admin.corp.example.:8443/x',
    'GET https://admin.corp.example:8443/x',
    'GET https://[0:0:0:0:0:ffff:a9fe:a9fe]/latest',
    'GET https://169.254.169.254/latest',
  ])('a fenced host is refused however it is written: %s', async (resource) => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const entry = {
      action: 'read',
      resource: 'GET https://*:*/**',
      except: ['GET https://admin.corp.example/**', 'GET https://169.254.169.254/**'],
    };
    const g = guardFor({ issuers: [agent.did] }, [{ did: agent.did, allow: [entry] }]);
    const d = await g.check(await agent.sign(intent(resource)), { action: 'read', resource });
    expect([d.allowed, d.reason]).toEqual([false, REASON_RESOURCE_OUTSIDE_SCOPE]);
    const beside = 'GET https://www.corp.example/x';
    expect((await g.check(await agent.sign(intent(beside)), { action: 'read', resource: beside })).allowed).toBe(true);
  });

  test('the rules ask for a chain once it is verified', async () => {
    // A chain a credential only claims costs nothing: its blocks are read once
    // the chain is verified.
    const { root, helper, grant } = await world();
    const asked: Array<readonly string[] | undefined> = [];
    const watched = vi.spyOn(RuleSet.prototype, 'check').mockImplementation(function (this: RuleSet, ...args) {
      asked.push(args[4]);
      return real.apply(this, args);
    });
    try {
      const g = guardFor({ roots: [root.did] }, [fenced(root.did), readAll(helper.did, 'helper')]);
      const resource = 'reports/private/q3';
      const signed = (await helper.sign({ ...intent(resource), parentCredential: grant } as never)) as Record<string, any>;
      const forged = { ...signed, proof: { ...signed.proof, proofValue: `z${'1'.repeat(87)}` } };
      const refused = await g.check(forged, { action: 'read', resource });
      expect(refused.allowed).toBe(false);
      expect(refused.reason).not.toBe(REASON_RESOURCE_OUTSIDE_SCOPE);
      expect(asked).toEqual([[]]);
      expect((await g.check(signed, { action: 'read', resource })).reason).toBe(REASON_RESOURCE_OUTSIDE_SCOPE);
      expect(asked[1]).toEqual([]);
      expect(asked[2]).toContain(root.did);
    } finally {
      watched.mockRestore();
    }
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
    expect(rules.check('did:web:b.example', 'read', TARGET, 'reports/private/x', []).allow).toBe(true);
  });

  test('without a chain the excepts of every block hold', () => {
    // Code that does not know the caller's chain is not told that a fence in
    // some other block is open: only an empty chain says there is none.
    const rules = loadPolicyRules([fenced('did:web:a.example'), readAll('did:web:b.example', 'b', '**')], TARGET);
    const b = ['did:web:b.example', 'read', TARGET] as const;
    expect(rules.check(...b, 'reports/private/x', []).allow).toBe(true);
    const d = rules.check(...b, 'reports/private/x');
    expect([d.allow, d.fence]).toEqual([false, 'root-fence']);
    expect(rules.check(...b, 'reports/public/x').allow).toBe(true);
    expect(rules.fenceHit(...b, 'reports/private/x')?.ruleId ?? null).toBe('root-fence');
    expect(rules.fenceHit(...b, 'reports/private/x', [])?.ruleId ?? null).toBeNull();
    expect(rules.fenceHit(...b, 'reports')?.ruleId ?? null).toBeNull();
    expect(rules.fenceHit(...b, 'reports', undefined, { under: true })?.ruleId ?? null).toBe('root-fence');
  });

  test.each([
    ['reports/q3.txt', true],
    ['/etc/hosts', true],
    ['reports/v1.2.3/notes_final-2.txt', true],
    ['api.example/items', true],
    ['https://api.example/items?page=2&q=%2A', true],
    ['GET https://api.example/items', true],
    ['POST https://api.example/charge#sha256:' + '0'.repeat(64), true],
    ['https://api.example', true],
    ['https://api.example/', true],
    ['reports/my file (1).txt', false],
    ['slack/#general', false],
    ['C:/reports/q3.txt', false],
    ['ssh://git@github.com/org', false],
    ['http://api.example/x', false],
    ['https://api.example:8443/x', false],
    ['https://169.254.169.254/x', false],
    ['https://localhost/x', false],
    ['https://API.example/x', false],
    ['https://api.example/x/', false],
    ['https://api.example/x?a=b+c', false],
    ['https://api.example/x#sha256:' + '0'.repeat(64), false],
    ['', false],
    ['/', false],
    ['reports//x', false],
    ['reports/', false],
    ['-f/etc/passwd', false],
    ['reports/private./x', false],
    ['reports/%70rivate', false],
    ['reports/*', false],
    ['local://reports/private/x', false],
    ['u@localhost:/etc/shadow', false],
    ['reports/caf\u00e9', false],
  ])('strictProblem(%j) is null: %s', (written, strict) => {
    expect(strictProblem(written)).toBe(strict ? null : STRICT_FORM);
  });

  test('a web guard call may name any host on http', () => {
    expect(strictProblem('GET http://localhost:8000/admin', true)).toBeNull();
    expect(strictProblem('GET http://[::1]:8000/a?b=1', true)).toBeNull();
    expect(strictProblem('GET http://localhost:8000/admin')).toBe(STRICT_FORM);
    expect(strictProblem('GET http://u@h/admin', true)).toBe(STRICT_FORM);
    expect(strictProblem('GET ftp://h.example/admin', true)).toBe(STRICT_FORM);
  });

  test.each([
    ['reports/*/pay*', true],
    ['* https://*.example:*/x/**', true],
    ['file:///etc/**', true],
    ['ssh://db.example:22/**', true],
    ['http://169.254.169.254/**', true],
    ['reports/*.', false],
    ['ssh://git@h.example/org', false],
    ['ssh://127.1/**', false],
    ['127.0.0.1:8080/admin', false],
    ['C:/secret', false],
    ['slack/#private', false],
    ['reports/my file', false],
  ])('the except %j loads only in a strict form: %s', (written, loads) => {
    if (loads) normalizeExcept(written, null);
    else expect(() => normalizeExcept(written, null)).toThrow(/must be a path whose parts hold only/);
  });

  test("a scheme named like an object's own word has no port of its own", () => {
    const entry = { action: 'read', resource: 'constructor://h:*/**', except: ['constructor://h:5/x'] };
    const rules = loadPolicyRules([{ did: '*', allow: [entry] }], TARGET);
    expect(rules.check('did:web:a.example', 'read', TARGET, 'constructor://h/x').allow).toBe(false);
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
    // strict form refuses it. One more, and the length refuses it first.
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
    expect(problem([astral])).toContain('must be a path whose parts hold only');
    expect(problem([astral + 'x'])).toContain('must be at most 4096 characters');
  });
});

describe('what the log says, and rules made by hand', () => {
  test('the log tells a covered call from one that is not in a strict form', async () => {
    const root = await AgentIdentity.create(undefined, { persist: false });
    const lines: Array<[string, Decision]> = [];
    const g = guardFor({ roots: [root.did] }, [fenced(root.did)], lines);
    const odd = await root.sign(intent('reports/$x/q3') as never);
    const refused = await g.check(odd, { action: 'read', resource: 'reports/$x/q3' });
    expect(refused.allowed).toBe(false);
    expect(lines[0][0]).toContain('not in a strict form, which the except in rule root-fence needs');
    // The log says which forms are allowed. The caller is told only what any
    // refusal says.
    expect(lines[0][0]).toContain(`needs: ${STRICT_FORM}`);
    expect(refused.detail ?? '').not.toContain('strict');
    const covered = await root.sign(intent('reports/private/q3') as never);
    expect((await g.check(covered, { action: 'read', resource: 'reports/private/q3' })).allowed).toBe(false);
    expect(lines[1][0]).toContain('an except in rule root-fence');
    expect(lines[1][0]).not.toContain('strict form');
  });

  test('a rule set made by hand holds its excepts', () => {
    const me = 'did:web:me.example';
    const later = new RuleSet();
    later.byDid.set(me, [{ ...READ, id: 'mine', except: ['reports/private'] }]);
    expect(later.check(me, 'read', TARGET, 'reports/private/x').allow).toBe(false);
    expect(later.check(me, 'read', TARGET, 'reports/public/x').allow).toBe(true);
    for (const written of ['/reports/private', 'reports/private/']) {
      const made = new RuleSet(new Map([[me, [{ ...READ, id: 'mine', except: [written] }]]]));
      expect(made.check(me, 'read', TARGET, 'reports/private/x').allow).toBe(false);
    }
    // One that does not load refuses every call it could reach.
    const bad = new RuleSet(new Map([[me, [{ ...READ, id: 'bad', except: ['reports/%70rivate'] }]]]));
    expect(bad.check(me, 'read', TARGET, 'reports/public/x').allow).toBe(false);
  });

  test("with no chain the caller's block is named first, then the rest by DID", () => {
    const z = 'did:web:z.example';
    const a = 'did:web:a.example';
    const b = 'did:web:b.example';
    const entry = (id: string, except?: string[]) => ({ id, action: 'read', target: TARGET, resource: '**', ...(except ? { except } : {}) });
    const rules = loadPolicyRules([
      { did: z, allow: [entry('z-fence', ['r/p'])] },
      { did: a, allow: [entry('a-fence', ['r/p'])] },
      { did: b, allow: [entry('b-open')] },
    ]);
    expect(rules.check(a, 'read', TARGET, 'r/p').fence).toBe('a-fence');
    expect(rules.fenceHit(b, 'read', TARGET, 'r/p/x')?.ruleId ?? null).toBe('a-fence');
    expect(rules.fenceHit(b, 'read', TARGET, 'r/p/x', [])?.ruleId ?? null).toBeNull();
  });

  test('an except in a block whose DID has an upper-case domain does not load', () => {
    const block = { did: 'did:web:Corp.example', allow: [{ ...READ, except: ['reports/p'] }] };
    expect(() => policyFromObject({ version: 1, rules: [block] }, { env: {} })).toThrow(/write did:web:corp\.example/);
    expect(() => policyFromObject({ version: 1, rules: [{ ...block, allow: [READ] }] }, { env: {} })).not.toThrow();
  });
});

describe('a rule changed after a check, and a chain given as one string', () => {
  test('an except added to a rule after a check holds from the next check', () => {
    const me = 'did:web:me.example';
    const rule = { action: 'read', target: 't', resource: '**', id: 'e', except: ['vault'] };
    const rules = new RuleSet(new Map([[me, [rule]]]));
    expect(rules.check(me, 'read', 't', 'reports/private/x', []).allow).toBe(true);
    rule.except.push('reports/private');
    expect(rules.check(me, 'read', 't', 'reports/private/x', []).allow).toBe(false);
    rule.except = ['other'];
    expect(rules.check(me, 'read', 't', 'reports/private/x', []).allow).toBe(true);
    expect(rules.check(me, 'read', 't', 'other/x', []).allow).toBe(false);
    const loaded = loadPolicyRules([{ did: me, allow: [{ action: 'read', target: 't', resource: '**', except: ['vault'] }] }]);
    expect(loaded.check(me, 'read', 't', 'reports/x', []).allow).toBe(true);
    loaded.byDid.get(me)![0].except!.push('reports');
    expect(loaded.check(me, 'read', 't', 'reports/x', []).allow).toBe(false);
  });

  test('a chain given as one string is refused', () => {
    const a = 'did:web:a.example';
    const h = 'did:web:h.example';
    const rules = loadPolicyRules([fenced(a, 'a-fence'), readAll(h, 'h', '**')]);
    expect(rules.check(h, 'read', TARGET, 'reports/private/x', [a]).fence).toBe('a-fence');
    expect(() => rules.check(h, 'read', TARGET, 'reports/private/x', a as never)).toThrow(TypeError);
    expect(() => rules.fenceHit(h, 'read', TARGET, 'reports/private/x', a as never)).toThrow(TypeError);
  });

  test('the flags come in an options object', () => {
    const a = 'did:web:a.example';
    const rules = loadPolicyRules([fenced(a, 'a-fence')]);
    expect(rules.fenceHit(a, 'read', TARGET, 'reports', [], { under: true })?.ruleId).toBe('a-fence');
    expect(rules.fenceHit(a, 'read', TARGET, 'reports', [])).toBeNull();
    for (const options of [true, false, null, 'under', ['under']]) {
      expect(() => rules.fenceHit(a, 'read', TARGET, 'reports', [], options as never)).toThrow(TypeError);
      expect(() => rules.check(a, 'read', TARGET, 'reports', [], options as never)).toThrow(TypeError);
    }
  });

  test('a block DID no caller can present does not load, through either loader', () => {
    for (const did of ['did:web:me.example ', 'did:web:me.example\t', 'did:WEB:me.example', 'did:web:me..example']) {
      const blocks = [{ did, allow: [{ action: 'read', target: 't', resource: '**', except: ['reports/private'] }] }];
      expect(() => loadPolicyRules(blocks)).toThrow(/no caller's DID matches it/);
    }
  });

  test('a web guard call is fenced on every host', () => {
    const rules = loadPolicyRules([
      { did: '*', allow: [{ id: 'web', action: '*', target: '*', resource: '**', except: ['https://api.example:8443/a/private'] }] },
    ]);
    for (const host of ['api.example:8443', 'evil.example:8443', '10.0.0.5', 'evil.example']) {
      const url = `GET https://${host}/a/private/x`;
      // Without anyHost only a host name with no port is in the https form.
      expect(rules.check('did:web:x.example', 'call', TARGET, url).allow).toBe(host === 'evil.example');
      expect(rules.check('did:web:x.example', 'call', TARGET, url, undefined, { anyHost: true }).fence).toBe('web');
      expect(rules.check('did:web:x.example', 'call', TARGET, `GET https://${host}/a/public/x`, undefined, { anyHost: true }).allow).toBe(true);
    }
  });

  test("a web guard path call keeps its first part as a host", () => {
    const rules = loadPolicyRules([
      { did: '*', allow: [{ id: 'web', action: '*', target: '*', resource: '**', except: ['169.254.169.254', 'GET https://api.example/admin/**'] }] },
    ]);
    for (const path of ['reports/public', 'x/admin/y']) {
      expect(rules.check('did:web:x.example', 'call', TARGET, path, undefined, { anyHost: true }).allow).toBe(true);
    }
    for (const path of ['169.254.169.254/x', 'api.example/admin/y']) {
      expect(rules.check('did:web:x.example', 'call', TARGET, path, undefined, { anyHost: true }).fence).toBe('web');
    }
  });
});
