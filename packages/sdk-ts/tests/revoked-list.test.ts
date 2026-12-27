/**
 * A server's own revoked list (`vouch revoke`). The core decides what a list
 * refuses (test-vectors/revoked-list); here, that every case gives the same
 * answer through this SDK, and that a guard reads the file again for each call
 * and never leaves it out.
 */

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

import { AgentIdentity, Guard, MemoryReplayStore, PolicyError, Verifier, buildProof, loadPolicy, policyFromObject } from '../src/index';
import { core } from '../src/core';
import { RevokedList } from '../src/policy/revoked';

type Obj = Record<string, any>;

const VECTOR = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'revoked-list', 'vector.json'), 'utf8'),
) as Obj;

describe('the shared cases', () => {
  test.each(VECTOR.cases.map((c: Obj) => [c.name, c]))('%s', async (_name, given) => {
    const c = given as Obj;
    const result = await Verifier.verify(VECTOR.credential, undefined, 30, {
      trustedRoot: VECTOR.trustedRoots,
      keyResolver: (did: string) => VECTOR.resolvedKeys[did] ?? null,
      now: new Date(VECTOR.now),
      replayStore: false,
      checkStatus: false,
      allowDidResolution: false,
      revokedList: c.revokedList,
    });
    expect({ valid: result.valid, reason: result.reason ?? null, entry: result.revokedEntry ?? null }).toEqual(c.expect);
  });
});

const digest = (grant: unknown): string => JSON.parse(core().grantChainRules(JSON.stringify({ fn: 'contentDigest', grant }))).ok;

let folder: string;
let list: string;
let company: AgentIdentity;
let agent: AgentIdentity;
let helper: AgentIdentity;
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
  [company, agent, helper] = await Promise.all([0, 1, 2].map(() => AgentIdentity.create(undefined, { persist: false })));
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

  test('takes no live pass from a vitals service that was revoked', async () => {
    const vitalsServices = await Promise.all([0, 1].map(() => AgentIdentity.create(undefined, { persist: false, allowKeyExport: true })));
    const file = path.join(folder, 'vouch-policy.json');
    const policy = {
      ...document(),
      heartbeat: { vitals: vitalsServices.map((v) => v.did) },
      freshness: { tiers: { sensitive: { requireSession: true } } },
    };
    fs.writeFileSync(file, JSON.stringify(policy), { mode: 0o600 });
    const guard = guardOf(file);
    const by = async (vitals: AgentIdentity) => {
      const from = new Date(Date.now() - 1000);
      const at = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
      const livePass: Obj = {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        type: ['VerifiableCredential', 'LivePass'],
        issuer: vitals.did,
        validFrom: at(from.getTime()),
        validUntil: at(from.getTime() + 300_000),
        credentialSubject: { id: agent.did, initialTrust: 1.0, decayLambda: 0.0001 },
      };
      const jwk = JSON.parse(vitals.privateKeyJwk()) as crypto.JsonWebKey;
      const privateKey = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
      livePass.proof = buildProof(livePass, { privateKey, verificationMethod: `${vitals.did}#key-1`, created: from });
      const signed = await agent.sign({ intent, parentCredential: grant } as never);
      return guard.check(signed, { ...call, tier: 'sensitive', livePass: livePass });
    };
    expect((await by(vitalsServices[0])).allowed).toBe(true);
    write({ did: vitalsServices[0].did });
    expect((await by(vitalsServices[0])).reason).toBe('no live session');
    expect((await by(vitalsServices[1])).allowed).toBe(true);
    write();
    expect((await by(vitalsServices[0])).allowed).toBe(true);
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
    expect((await guard.check(await agent.sign({ intent, parentCredential: grant } as never), call)).note).toContain(
      `revoked_list:${list}: the revoked list is not there`,
    );
    expect(errors.filter((line) => line.includes('is not there') && line.includes(list))).toHaveLength(1);
    // The policy may name it before anybody read it.
    const named = policyFile({ revokedList: 'ours.json' });
    expect(() => guardOf(named)).toThrow(/is not there.*vouch revoke --new-list/);
    list = path.join(folder, 'ours.json');
    write({ did: agent.did });
    expect(await ask(guardOf(named))).toEqual(AGENT);
  });

  test.skipIf(process.platform === 'win32')('a link that leads to another folder lets nobody in again', async () => {
    const real = path.dirname(policyFile());
    const [first, second, current] = ['1', '2', 'current'].map((name) => path.join(real, name));
    for (const release of [first, second]) {
      fs.mkdirSync(release);
      fs.copyFileSync(path.join(real, 'vouch-policy.json'), path.join(release, 'vouch-policy.json'));
      fs.chmodSync(path.join(release, 'vouch-policy.json'), 0o600);
    }
    fs.symlinkSync(first, current);
    const guard = guardOf(path.join(current, 'vouch-policy.json'));
    list = path.join(first, 'vouch-revoked.json');
    write({ did: agent.did });
    expect(await ask(guard)).toEqual(AGENT);
    fs.rmSync(current);
    fs.symlinkSync(second, current);
    expect(await ask(guard)).toEqual(UNUSABLE);
  });

  test('a policy keeps its whole path, so a program may go to another folder', () => {
    const file = policyFile();
    const named = path.relative(process.cwd(), file);
    expect(loadPolicy(named)).toMatchObject({ source: named, file });
    expect(Object.isFrozen(loadPolicy(named))).toBe(true);
  });

  test('says when the list beside the policy stops somebody the named one lets in', () => {
    write({ did: agent.did });
    const beside = list;
    const file = policyFile({ revokedList: 'ours.json' });
    list = path.join(folder, 'ours.json');
    write();
    guardOf(file);
    expect(errors.join()).toContain(`${beside} stops one agent or grant that this server lets in`);
    expect(errors.join()).toContain('vouch revoke --new-list');
    errors.length = 0;
    write({ did: agent.did }, { did: 'did:web:other.example' });
    guardOf(file);
    expect(errors).toEqual([]);
    fs.writeFileSync(beside, '{}');
    guardOf(file);
    expect(errors.join()).toContain('the policy names another list, but');
  });

  test('says when a container has the file and not its folder', () => {
    const file = policyFile();
    const mounts = path.join(folder, 'mountinfo');
    const line = (at: string) => `36 35 98:0 /a ${at} rw,noatime master:1 - ext4 /dev/sda1 rw\n`;
    const start = (named?: string) => {
      errors.length = 0;
      RevokedList.of({ ...loadPolicy(file), checks: { ...loadPolicy(file).checks, revokedList: named } })!.atStart(mounts);
      return errors.join();
    };
    fs.writeFileSync(mounts, `${line('/')}${line(folder)}junk\n`);
    expect(start()).toBe('');
    fs.writeFileSync(mounts, line(fs.realpathSync(file)));
    expect(start()).toContain(`${fs.realpathSync(file)} is mounted by itself`);
    // A list with a place of its own is not beside the policy.
    fs.mkdirSync(path.join(folder, 'our lists'));
    list = path.join(fs.realpathSync(folder), 'our lists', 'ours.json');
    write();
    expect(start(list)).toBe('');
    fs.writeFileSync(mounts, line(list.replace(' ', '\\040')));
    expect(start(list)).toContain('our lists/ours.json is mounted by itself');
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
      errors.length = 0;
      breakIt();
      expect(await ask(guard), breakIt.toString()).toEqual(UNUSABLE);
      expect(await ask(guard), breakIt.toString()).toEqual(UNUSABLE);
      // The log names the file.
      expect(errors, breakIt.toString()).toEqual([expect.stringContaining(list)]);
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
