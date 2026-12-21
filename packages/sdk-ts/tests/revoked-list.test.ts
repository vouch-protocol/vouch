/**
 * A server's own revoked list (`vouch revoke`). The core decides what a list
 * refuses (test-vectors/revoked-list); here, that every case gives the same
 * answer through this SDK, and that a guard reads the file again for each call
 * and never leaves it out.
 */

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

import { Agent, Guard, MemoryReplayStore, PolicyError, Verifier, loadPolicy, policyFromObject } from '../src/index';
import { core } from '../src/core';

type Obj = Record<string, any>;

const VECTOR = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'revoked-list', 'vector.json'), 'utf8'),
) as Obj;

describe('the shared cases', () => {
  test.each(VECTOR.cases.map((c: Obj) => [c.name, c]))('%s', async (_name, given) => {
    const c = given as Obj;
    const result = await Verifier.verify(VECTOR.credential, undefined, 30, {
      trustedRoots: VECTOR.trustedRoots,
      keyResolver: (did: string) => VECTOR.resolvedKeys[did] ?? null,
      now: new Date(VECTOR.now),
      replayStore: false,
      checkStatus: false,
      allowDidResolution: false,
      revokedList: c.revokedList,
    });
    expect({ valid: result.isValid, reason: result.error ?? null, entry: result.revokedEntry ?? null }).toEqual(c.expect);
  });
});

const digest = (grant: unknown): string => JSON.parse(core().grantChainRules(JSON.stringify({ fn: 'contentDigest', grant }))).ok;

let folder: string;
let list: string;
let company: Agent;
let agent: Agent;
let helper: Agent;
let grant: Obj;
let errors: string[];

const intent = { action: 'read', target: 'files', resource: 'reports/q3' };
const call = { action: 'read', resource: 'reports/q3' };
const AGENT = [false, 'credential revoked', 'this server revoked the agent, or one above it'];
const GRANT = [false, 'grant revoked', 'this server revoked it'];
const UNUSABLE = [false, 'revocation status unavailable', "this server's revoked list cannot be used"];

const write = (...revoked: Obj[]) => fs.writeFileSync(list, JSON.stringify({ version: 1, revoked }), { mode: 0o600 });

function document(checks?: Obj): Obj {
  return {
    version: 1,
    target: 'files',
    trust: { roots: [company.did] },
    ...(checks && { checks }),
    rules: [{ did: '*', allow: [{ action: 'read', resource: 'reports/**' }] }],
  };
}

function policyFile(checks?: Obj): string {
  const file = path.join(folder, 'vouch-policy.json');
  fs.writeFileSync(file, JSON.stringify(document(checks)), { mode: 0o600 });
  return file;
}

const guardOf = (policy: ConstructorParameters<typeof Guard>[0]) =>
  new Guard(policy, { replayStore: new MemoryReplayStore(), log: false });

async function ask(guard: Guard, by = agent, held: Obj | Obj[] = grant) {
  const parent = Array.isArray(held) ? { parentChain: held } : { parentCredential: held };
  const d = await guard.check(await by.sign({ intent, ...parent } as never), call);
  return [d.allowed, d.reason, d.detail];
}

beforeEach(async () => {
  folder = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'revoked-')));
  list = path.join(folder, 'vouch-revoked.json');
  errors = [];
  vi.spyOn(console, 'error').mockImplementation((line: string) => void errors.push(String(line)));
  [company, agent, helper] = await Promise.all([0, 1, 2].map(() => Agent.create(undefined, { persist: false })));
  grant = await company.delegate({ to: agent.did, action: 'read', target: 'files', resource: 'reports' } as never);
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(folder, { recursive: true, force: true });
});

describe('a guard', () => {
  test('refuses a revoked agent, a revoked giver and a revoked grant from the next call on', async () => {
    const guard = guardOf(policyFile());
    expect((await ask(guard))[0]).toBe(true);
    write({ did: agent.did });
    expect(await ask(guard)).toEqual(AGENT);
    write({ did: company.did });
    expect(await ask(guard)).toEqual(AGENT);
    write({ grant: digest(grant) });
    expect(await ask(guard)).toEqual(GRANT);
    const second = await company.delegate({ to: agent.did, action: 'read', target: 'files', resource: 'reports' } as never);
    expect((await ask(guard, agent, second))[0]).toBe(true);
    write({ did: helper.did });
    expect((await ask(guard))[0]).toBe(true);
    write();
    expect((await ask(guard))[0]).toBe(true);
  });

  test('a refused call is not used up', async () => {
    const guard = guardOf(policyFile());
    const signed = await agent.sign({ intent, parentCredential: grant } as never);
    write({ did: agent.did });
    expect((await guard.check(signed, call)).reason).toBe('credential revoked');
    write();
    expect((await guard.check(signed, call)).allowed).toBe(true);
    expect((await guard.check(signed, call)).reason).toBe('credential already used');
  });

  test('a list that is gone refuses every call, and says so once', async () => {
    const guard = guardOf(policyFile());
    write();
    expect((await ask(guard))[0]).toBe(true);
    fs.rmSync(list);
    for (let i = 0; i < 3; i += 1) expect(await ask(guard)).toEqual(UNUSABLE);
    expect(errors.filter((line) => line.includes('is gone') && line.includes(list))).toHaveLength(1);
    // The policy may name it before anybody read it.
    const named = policyFile({ revokedList: 'ours.json' });
    expect(() => guardOf(named)).toThrow(/is gone/);
    list = path.join(folder, 'ours.json');
    write({ did: agent.did });
    expect(await ask(guardOf(named))).toEqual(AGENT);
  });

  test.skipIf(process.platform === 'win32')('a list that cannot be used refuses every call and stops a start', async () => {
    const file = policyFile();
    const guard = guardOf(file);
    const broken: Array<() => void> = [
      () => fs.writeFileSync(list, 'x', { mode: 0o600 }),
      () => fs.writeFileSync(list, '{"version":1,"revoked":[{"tool":"x"}]}', { mode: 0o600 }),
      () => fs.writeFileSync(list, `{"version":1,"revoked":[]}${' '.repeat(2 ** 20)}`, { mode: 0o600 }),
      () => fs.writeFileSync(list, Buffer.from([0xff, 0xfe])),
      () => fs.mkdirSync(list),
      () => fs.symlinkSync('nowhere', list),
      () => {
        write();
        fs.chmodSync(list, 0o666);
      },
    ];
    for (const breakIt of broken) {
      fs.rmSync(list, { recursive: true, force: true });
      breakIt();
      expect(await ask(guard), breakIt.toString()).toEqual(UNUSABLE);
      expect(() => guardOf(file), breakIt.toString()).toThrow(PolicyError);
    }
  });

  test('a policy built in code has no list unless it names one, and a linked policy uses the real folder', async () => {
    const file = policyFile();
    write({ did: agent.did });
    expect((await ask(guardOf(policyFromObject(document()))))[0]).toBe(true);
    expect(await ask(guardOf(policyFromObject(document({ revokedList: list }))))).toEqual(AGENT);
    const away = path.join(folder, 'away');
    fs.mkdirSync(away);
    fs.symlinkSync(file, path.join(away, 'vouch-policy.json'));
    expect(await ask(guardOf(loadPolicy(path.join(away, 'vouch-policy.json'))))).toEqual(AGENT);
    expect(guardOf(file).describe()).toContain('revoked=1');
  });
});
