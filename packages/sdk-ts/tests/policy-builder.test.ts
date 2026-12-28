/**
 * `Rules`: allow rules written in code, checked exactly as the policy file is.
 *
 * One code path: `Rules` writes the policy document and reads it with the
 * loader the file goes through. So the shared decision vectors give the same
 * answers, every loader error vector fails the same way where `Rules` can write
 * it, and nothing is allowed by default. Mirrors tests/test_policy_builder.py.
 */

import * as fs from 'fs';
import * as path from 'path';
import { afterEach, describe, expect, it } from 'vitest';

import { Agent } from '../src/agent';
import { Guard } from '../src/guard/engine';
import { PolicyError, policyFromObject, resolvePolicy } from '../src/policy';
import { Rules, type RuleOptions, type RulesOptions } from '../src/policy/builder';
import { MemoryReplayStore } from '../src/replay';

const ROOT = path.resolve(__dirname, '../../..');
const DID = 'did:key:z6MkfNgp2mX1VXAdG8p2bfSamJrFyBFb4CTxzp2bHEdpctXz';
const read = (...at: string[]) => JSON.parse(fs.readFileSync(path.join(ROOT, ...at), 'utf-8'));

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => v !== null && typeof v === 'object' && !Array.isArray(v);
const decide = (rules: Rules, did: string, action: string, target: string, resource: string, chain?: string[]) =>
  policyFromObject(rules.toJSON(), { env: {} }).rules.check(did, action, target, resource, chain);
const thrown = (make: () => unknown): Error => {
  try {
    make();
  } catch (error) {
    return error as Error;
  }
  throw new Error('nothing was thrown');
};

/** `blocks` written with Rules, or undefined when Rules cannot write them. `empty`: leave a block with no rule out. */
function build(rules: Rules, blocks: unknown, empty: boolean): Rules | undefined {
  if (!Array.isArray(blocks)) return undefined;
  let made = rules;
  const entries: [unknown, Obj][] = [];
  for (const block of blocks) {
    if (!isObj(block) || !('did' in block) || Object.keys(block).some((k) => k !== 'did' && k !== 'allow')) return undefined;
    if (!Array.isArray(block.allow) || (block.allow.length === 0 && !empty)) return undefined;
    for (const entry of block.allow) {
      if (!isObj(entry)) return undefined;
      entries.push([block.did, entry]);
    }
  }
  for (const [did, { action, ...entry }] of entries) {
    made = made.allow(action as string, { ...entry, did } as unknown as RuleOptions);
  }
  return made;
}

describe('the shared vectors, through Rules', () => {
  it('gives the shared decisions', () => {
    const shared = read('test-vectors', 'policy-rules', 'cases.json');
    const standard = read('test-vectors', 'policy-rules', shared.default_rules);
    let ran = 0;
    for (const c of shared.cases) {
      const document = c.rules ?? standard;
      if (!isObj(document) || document.version !== 2 || (document.deny_default ?? true) !== true) continue;
      let built: Rules | undefined;
      try {
        built = build(new Rules(), document.rules ?? [], true);
      } catch (error) {
        expect(error, c.name).toBeInstanceOf(PolicyError);
        expect(c.expect.allow, c.name).toBe(false);
        continue;
      }
      if (!built) continue;
      ran += 1;
      // A case without a chain is about a caller with none, as in the vectors' own runner.
      const got = decide(built, c.did ?? shared.did, c.action, c.target, c.resource, c.chain ?? []);
      expect([got.allow, got.reason], c.name).toEqual([c.expect.allow, c.expect.reason]);
    }
    expect(ran).toBeGreaterThan(60);
  });

  it('fails as the file fails, and never otherwise', () => {
    let ran = 0;
    for (const c of read('tests', 'policy_files', 'error_vectors.json').cases) {
      const document = c.document;
      if (!isObj(document) || c.text !== undefined || !('version' in document)) continue;
      const { rules: blocks, ...top } = document;
      const want = c.errors.map((line: string) => line.slice(line.indexOf(': ') + 2));
      let got: string[] = [];
      try {
        const base = new Rules(top as RulesOptions);
        if ('rules' in document && build(base, blocks, false) === undefined) continue;
      } catch (error) {
        expect(error, c.name).toBeInstanceOf(PolicyError);
        got = (error as Error).message.split('\n');
      }
      ran += 1;
      expect(got.length > 0, `${c.name}: ${got}`).toBe(want.length > 0);
      for (const line of got) {
        expect(line.startsWith('<rules>: '), c.name).toBe(true);
        expect(want, c.name).toContain(line.slice('<rules>: '.length));
      }
    }
    expect(ran).toBeGreaterThan(70);
  });
});

describe('the document', () => {
  it('is the one a person would write', () => {
    const rules = new Rules({ target: 'crm', trustedRoot: DID })
      .allow('read_customer', { resource: 'customers/**' })
      .allow('send_email', { resource: 'mail/**', tier: 'sensitive', id: 'mail' })
      .allow('audit', { resource: '**', did: DID, target: 'logs' });
    const want = {
      version: 1,
      target: 'crm',
      trust: { roots: [DID] },
      rules: [
        {
          did: '*',
          allow: [
            { action: 'read_customer', resource: 'customers/**' },
            { action: 'send_email', resource: 'mail/**', tier: 'sensitive', id: 'mail' },
          ],
        },
        { did: DID, allow: [{ action: 'audit', resource: '**', target: 'logs' }] },
      ],
    };
    expect(JSON.parse(JSON.stringify(rules))).toEqual(want);
    expect({ ...policyFromObject(want, { source: '<rules>' }) }).toEqual({ ...rules });
  });

  it('never changes', () => {
    const credential = { maxLifetime: '1h' as unknown };
    const base = new Rules({ target: 'crm', issuers: [DID], credential });
    credential.maxLifetime = 3600;
    const more = base.allow('read', { resource: 'reports/**' });
    const [one, two] = [more.allow('write', { resource: 'a/**' }), more.allow('write', { resource: 'b/**' })];
    (more.toJSON() as { rules: { allow: Obj[] }[] }).rules[0].allow[0].resource = '**';
    expect(decide(base, DID, 'read', 'crm', 'reports/x').allow).toBe(false);
    expect(decide(more, DID, 'read', 'crm', 'reports/x').allow).toBe(true);
    expect(decide(more, DID, 'read', 'crm', 'secrets/x').allow).toBe(false);
    expect(decide(one, DID, 'write', 'crm', 'b/x').allow).toBe(false);
    expect(decide(two, DID, 'write', 'crm', 'b/x').allow).toBe(true);
    expect(() => Object.assign(more, { rules: two.rules })).toThrow(TypeError);
    expect(() => (more.trust.issuers = ['did:web:evil.example'])).toThrow(TypeError);
  });

  it('reads any script as the file reads it', () => {
    const rules = new Rules({ target: 'crm' }).allow('lire', { resource: 'clients/café/**' });
    expect(decide(rules, DID, 'lire', 'crm', 'clients/café/1').allow).toBe(true);
  });
});

describe('nothing is allowed by default', () => {
  it('allows nothing with no rule', () => {
    for (const empty of [new Rules(), new Rules({ target: 'crm', issuers: [DID] })]) {
      expect(empty.rules.check(DID, 'read', 'crm', 'anything')).toMatchObject({ allow: false, reason: 'unknown did' });
    }
  });

  it('starts no guard that protects nothing', () => {
    expect(() => new Guard(new Rules({ target: 'crm', issuers: [DID] }))).toThrow(/no rules/);
    expect(() => new Guard(new Rules({ target: 'crm' }).allow('read', { resource: '**' }))).toThrow(/trusts nobody/);
    expect(() => new Guard(new Rules({ target: 'crm', trustedRoot: [] }).allow('read', { resource: '**' }))).toThrow(
      /trusts nobody/,
    );
  });
});

describe('a mistake', () => {
  const base = new Rules({ target: 'crm' });
  it.each<[string, Obj, string]>([
    ['no resource', {}, '/rules/0/allow/0/resource: must be a non-empty string'],
    ['a resource with no value', { resource: undefined }, '/rules/0/allow/0/resource: must be a non-empty string'],
    ['an empty resource', { resource: '' }, '/rules/0/allow/0/resource: must be a non-empty string'],
    ['a key with a typo', { resourse: '**' }, '/rules/0/allow/0: unknown key "resourse"'],
    ['a climb', { resource: 'a/../b' }, '/rules/0/allow/0/resource: pattern is not a valid resource'],
    ['too many parts', { resource: 'x/'.repeat(65) }, 'pattern has more than 64 segments'],
    ['a tier', { resource: '**', tier: 'high' }, '/rules/0/allow/0/tier: must be one of'],
    ['an id', { resource: '**', id: 3 }, '/rules/0/allow/0/id: must be a string'],
    ['a caller', { resource: '**', did: 'x' }, '/rules/0/did: must be a DID or "*"'],
    ['a caller with no value', { resource: '**', did: undefined }, '/rules/0/did: must be a DID or "*"'],
    ['a target', { resource: '**', target: '' }, '/rules/0/allow/0/target'],
  ])('in a rule (%s) gives the message of the file', (_name, options, message) => {
    const error = thrown(() => base.allow('read', options as unknown as RuleOptions));
    expect(error).toBeInstanceOf(PolicyError);
    expect(error.message).toContain(message);
    expect(error.message.startsWith('<rules>: ')).toBe(true);
  });

  it('names the rule it is in', () => {
    const one = base.allow('a', { resource: '**' });
    expect(() => one.allow('b', { resource: '' })).toThrow('<rules>: /rules/0/allow/1/resource: must be');
    expect(() => new Rules().allow('read', { resource: '**' })).toThrow('has no target and the policy has no top-level target');
    expect(() => base.allow('read', { action: 'x', resource: '**' } as unknown as RuleOptions)).toThrow(TypeError);
    expect(() => base.allow('read', undefined as unknown as RuleOptions)).toThrow(PolicyError);
  });

  it.each<[Obj, string]>([
    [{ issuers: 'did:key:z6Mk' }, '/trust/issuers: must be a list'],
    [{ issuers: ['bogus'] }, '/trust/issuers/0: is not a DID'],
    [{ trustedRoot: 'not a did' }, '/trust/roots/0: is not a DID or a domain name'],
    [{ trustedRoot: 5 }, '/trust/roots: must be a list'],
    [{ trustedRoot: null }, '/trust/roots: must be a list'],
    [{ trust: 'x', trustedRoot: DID }, '/trust: must be an object'],
    [{ target: '' }, '/target: must be a non-empty string'],
    [{ resourse: 1 }, 'unknown key "resourse"'],
    [{ version: 2 }, '/version: unsupported version 2'],
    [{ credential: { maxLifetime: 3600 } }, '/credential/maxLifetime: must be a duration'],
  ])('in the rest of the policy %j gives the message of the file', (top, message) => {
    const error = thrown(() => new Rules(top as RulesOptions));
    expect(error).toBeInstanceOf(PolicyError);
    expect(error.message).toContain(message);
  });

  it('is a trusted root given twice', () => {
    const both = /name the trusted root once, as trustedRoot or trustedRoots, not both/;
    expect(() => new Rules({ trustedRoot: DID, trustedRoots: [DID] })).toThrow(both);
    expect(() => new Rules({ trustedRoot: [], trustedRoots: DID })).toThrow(both);
    expect(() => new Rules({ trustedRoot: DID, trust: { roots: [DID] } })).toThrow('trust.roots is given twice');
    expect(() => new Rules({ issuers: [DID], trust: { issuers: [] } })).toThrow('trust.issuers is given twice');
    expect(() => new Rules({ rules: [] } as unknown as RulesOptions)).toThrow('add rules with .allow(...)');
  });
});

describe('the trusted root', () => {
  it.each<[string, RulesOptions]>([
    ['one DID', { trustedRoot: DID }],
    ['a list', { trustedRoot: [DID] }],
    ['the other name', { trustedRoots: [DID] }],
    ['the other name, one DID', { trustedRoots: DID }],
    ['in trust', { trust: { roots: [DID] } }],
    ['beside the rest of trust', { trustedRoot: DID, trust: { acceptDelegates: true } }],
    ['one of them with no value', { trustedRoot: DID, trustedRoots: undefined }],
  ])('is read as %s', (_name, options) => {
    expect(new Rules(options).trust.roots).toEqual([DID]);
  });
});

describe('a value no file can hold', () => {
  const loop: Obj = {};
  loop.loop = loop;
  it.each<[string, unknown]>([
    ['NaN', { a: Number.NaN }],
    ['infinity', { a: [Number.POSITIVE_INFINITY] }],
    ['a set', new Set([1])],
    ['a map', new Map([['a', 1]])],
    ['a date', new Date(0)],
    ['a function', () => 1],
    ['a bigint', { a: 1n }],
    ['nothing in a list', [undefined]],
    ['itself', loop],
    ['half a character', { a: '\ud800' }],
    ['half a character in a key', { '\udfff': 1 }],
  ])('%s is refused', (_name, value) => {
    expect(() => new Rules({ target: 'crm', checks: value as object })).toThrow(/^<rules>: (holds|nested)/);
    expect(() => new Rules({ target: 'crm' }).allow('read', { resource: '**', x: value } as unknown as RuleOptions)).toThrow(
      /^<rules>: (holds|nested)/,
    );
  });

  it('half a character is refused in every place', () => {
    const half = /half of a Unicode character/;
    expect(() => new Rules({ target: 'crm\ud800' })).toThrow(half);
    expect(() => new Rules({ target: 'crm' }).allow('read\udfff', { resource: '**' })).toThrow(half);
    expect(() => new Rules({ target: 'crm' }).allow('read', { resource: 'customers/\ud83d' })).toThrow(half);
  });
});

describe('in place of a policy', () => {
  afterEach(() => {
    delete process.env.VOUCH_REPLAY_STORE;
  });

  it('is a policy already', () => {
    const rules = new Rules({ target: 'crm', issuers: [DID] }).allow('read', { resource: '**' });
    expect(resolvePolicy(rules)).toBe(rules);
  });

  it('reads the replay store the environment names, as a file does', () => {
    process.env.VOUCH_REPLAY_STORE = 'redis://store';
    expect(new Rules().network.replayStore).toBe('redis://store');
    process.env.VOUCH_REPLAY_STORE = 'nonsense';
    expect(() => new Rules()).toThrow('/network/replayStore');
  });

  it('runs a guard, for a grant from the trusted root', async () => {
    const [boss, helper, stranger] = await Promise.all([1, 2, 3].map(() => Agent.create(undefined, { persist: false })));
    const rules = new Rules({ target: 'crm', trustedRoot: boss.did, checks: { revocation: false } }).allow('read', {
      resource: 'customers/**',
    });
    const guard = new Guard(rules, { replayStore: new MemoryReplayStore() });
    const ask = { action: 'read', target: 'crm', resource: 'customers/7' };
    const grant = async (from: Agent, resource: string) =>
      (await from.delegate({ action: 'read', target: 'crm', resource, to: helper.did })) as never;
    const under = async (from: Agent, resource = 'customers') =>
      helper.sign({ ...ask, parentCredential: await grant(from, resource) });
    const good = await under(boss);
    const call = { action: 'read', resource: 'customers/7' };
    expect((await guard.check(good, call)).allowed).toBe(true);
    expect((await guard.check(good, call)).reason).toBe('credential already used');
    expect((await guard.check(await helper.sign(ask), call)).allowed).toBe(false);
    expect((await guard.check(await under(stranger), call)).allowed).toBe(false);
    const other = { action: 'read', resource: 'staff/7' };
    const outside = await boss.sign({ ...ask, resource: 'staff/7' });
    expect((await guard.check(outside, other)).reason).toBe('resource outside scope');
  });
});

describe('except', () => {
  const base = new Rules({ target: 'crm', trustedRoot: DID });

  it('carves a path out of what the rule allows', () => {
    const rules = base.allow('*', { resource: 'reports/**', except: ['reports/private/**'] });
    expect(decide(rules, DID, 'read', 'crm', 'reports/q3.txt').allow).toBe(true);
    expect(decide(rules, DID, 'read', 'crm', 'reports/private/pay.txt').allow).toBe(false);
  });

  it('is never opened by another rule, before or after', () => {
    const after = base
      .allow('*', { resource: 'reports/**', except: ['reports/private/**'] })
      .allow('read', { resource: 'reports/**' });
    const before = base
      .allow('read', { resource: 'reports/**' })
      .allow('*', { resource: 'reports/**', except: ['reports/private/**'] });
    for (const rules of [after, before]) {
      expect(decide(rules, DID, 'read', 'crm', 'reports/private/pay.txt').allow).toBe(false);
      expect(decide(rules, DID, 'read', 'crm', 'Reports/Private/pay.txt').allow).toBe(false);
    }
  });

  it('keeps what it was given, whatever happens to the list later', () => {
    const given = ['reports/private/**'];
    const rules = base.allow('*', { resource: 'reports/**', except: given });
    given[0] = 'reports/other/**';
    expect(decide(rules, DID, 'read', 'crm', 'reports/private/pay.txt').allow).toBe(false);
  });

  const many = Array.from({ length: 65 }, (_, i) => `reports/p${i}`);
  it.each([
    ['reports/**', []],
    ['reports/**', ['']],
    ['reports/**', ['reports/a?b']],
    ['reports/**', 'reports/private/**'],
    ['reports/**', [7]],
    ['reports/**', many],
    ['reports/**', ['reports/**']],
    ['reports/**', ['reports']],
    ['reports/q3/**', ['reports/**']],
    ['reports/**', ['mail/**']],
  ])('refuses %j except %j', (resource, except) => {
    const error = thrown(() => base.allow('read', { resource, except: except as unknown as string[] }));
    expect(error).toBeInstanceOf(PolicyError);
    expect(error.message).toContain('<rules>: /rules/0/allow/0/except');
  });
});
