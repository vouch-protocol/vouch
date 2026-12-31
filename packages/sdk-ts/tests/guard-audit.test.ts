/**
 * Audit by default (new in SDK 6.0.0): every guard records each decision, allowed
 * or refused, in `vouch-audit.jsonl` next to its policy file, before the
 * answer goes back. The entries and places are in test-vectors/guard-audit,
 * the same in every SDK.
 */

import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { afterAll, afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

import {
  AgentIdentity,
  AuditTrail,
  Guard,
  MemoryReplayStore,
  PolicyError,
  REASON_AUDIT_NOT_WRITTEN,
  Rules,
  checkAgentCard,
  checkRequest,
  policyFromObject,
  requireGuard,
} from '../src/index';
import { shortResource } from '../src/guard/engine';
import { trailFileIo } from '../src/trail-lock';
import { core, coreJson, ruleCall } from '../src/core';

type Obj = Record<string, any>;

const SDK = path.join(__dirname, '..');
const VECTOR = JSON.parse(
  fs.readFileSync(path.join(SDK, '..', '..', 'test-vectors', 'guard-audit', 'vector.json'), 'utf8'),
) as Obj;
const VITE_NODE = path.join(SDK, 'node_modules', '.bin', 'vite-node');
const ROOT = typeof process.geteuid === 'function' && process.geteuid() === 0;

const folders: string[] = [];

function newFolder(): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-audit-')));
  folders.push(dir);
  return dir;
}

function write(file: string, text: string, mode = 0o600): void {
  fs.writeFileSync(file, text, { mode });
  fs.chmodSync(file, mode); // past the umask
}

/** The entries of a trail, each line parsed. */
function entries(file: string): Obj[] {
  return fs
    .readFileSync(file, 'utf8')
    .split('\n')
    .filter((line) => line !== '')
    .map((line) => JSON.parse(line) as Obj);
}

const startedIn = process.cwd();

afterEach(() => {
  vi.restoreAllMocks();
  process.chdir(startedIn);
});

afterAll(() => {
  for (const dir of folders) {
    try {
      fs.chmodSync(dir, 0o755);
    } catch {
      // gone
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

let agent: AgentIdentity;
let dir: string;
let policyFile: string;
let infos: string[];
let warnings: string[];

const intent = { action: 'read', target: 'files', resource: 'reports/q3' };
const call = { action: 'read', resource: 'reports/q3' };

function policyDoc(extra: Obj = {}): Obj {
  return {
    version: 1,
    target: 'files',
    trust: { issuers: [agent.did] },
    rules: [{ did: agent.did, allow: [{ action: 'read', resource: 'reports/**' }, { action: 'pay', resource: '**' }] }],
    ...extra,
  };
}

function writePolicy(extra: Obj = {}, file = policyFile): void {
  write(file, `${JSON.stringify(policyDoc(extra), null, 2)}\n`);
}

const guardOf = (policy: ConstructorParameters<typeof Guard>[0] = policyFile, options: Obj = {}) =>
  new Guard(policy, { replayStore: new MemoryReplayStore(), log: false, ...options });

async function ask(guard: Guard, credential?: unknown): Promise<string> {
  const d = await guard.check(credential === undefined ? await agent.sign({ intent } as never) : credential, call);
  return d.allowed ? 'allowed' : String(d.reason);
}

beforeEach(async () => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  infos = [];
  warnings = [];
  vi.spyOn(console, 'info').mockImplementation((text: unknown) => void infos.push(String(text)));
  vi.spyOn(console, 'warn').mockImplementation((text: unknown) => void warnings.push(String(text)));
  agent = await AgentIdentity.create(undefined, { persist: false });
  warnings.length = 0;
  dir = newFolder();
  policyFile = path.join(dir, 'vouch-policy.json');
  writePolicy();
});

describe('by default', () => {
  test('records each decision next to the policy file, and says where once', async () => {
    const guard = guardOf();
    const trail = path.join(dir, 'vouch-audit.jsonl');
    expect(guard.auditPath).toBe(trail);
    expect(infos).toEqual([
      `Vouch Protocol records every decision in ${trail}. To change it, set "audit" in the policy file. ` +
        'To read it: vouch history <DID>.',
    ]);
    expect((fs.statSync(trail).mode & 0o777).toString(8)).toBe('600');
    expect(await ask(guard)).toBe('allowed');
    expect(await ask(guard, 'not a credential')).toBe('credential not readable');
    expect(await ask(guard, undefined as never)).toBe('allowed');
    const got = entries(trail);
    expect(got).toHaveLength(3);
    expect(got[0]).toMatchObject({
      seq: 0,
      action: 'read',
      actor: agent.did,
      resource: 'reports/q3',
      decision: 'allowed',
      metadata: { verified: true },
    });
    expect(got[0].metadata.policyId).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(got[0].metadata.credentialId).toEqual(expect.any(String));
    expect(got[1]).toMatchObject({ decision: 'denied', metadata: { verified: false, reason: 'credential not readable' } });
    expect(AuditTrail.read(trail).ok).toBe(true);
    // A second guard on the same file says nothing again, and writes on.
    const again = guardOf();
    expect(infos).toHaveLength(1);
    expect(await ask(again)).toBe('allowed');
    expect(entries(trail)).toHaveLength(4);
    expect(warnings).toEqual([]);
  });

  test('records rules written in code in the current folder', async () => {
    const here = newFolder();
    process.chdir(here);
    const guard = guardOf(new Rules({ target: 'files', issuers: [agent.did] }).allow('read', { resource: 'reports/**' }));
    expect(guard.auditPath).toBe(path.join(here, 'vouch-audit.jsonl'));
    expect(await ask(guard)).toBe('allowed');
    expect(entries(path.join(here, 'vouch-audit.jsonl'))).toHaveLength(1);
  });

  test('records a busy refusal and a refusal made before the guard was asked', async () => {
    const said: string[] = [];
    const guard = guardOf(policyFile, { log: (line: string) => void said.push(line) });
    const request = new Request('https://files.example/reports/q3', {
      headers: { 'Vouch-Credential': 'x'.repeat(300_000) },
    });
    const decision = await checkRequest(guard, request, { action: 'read', resource: 'reports/q3' });
    expect(decision.reason).toBe('credential not readable');
    const got = entries(path.join(dir, 'vouch-audit.jsonl'));
    expect(got).toHaveLength(1);
    expect(got[0]).toMatchObject({ action: 'read', resource: 'GET /reports/q3', decision: 'denied' });
    // One log line for it, as for every decision.
    expect(said).toHaveLength(1);
    expect(said[0]).toMatch(/^DENY .*credential not readable/);
  });

  test('records an agent card refused before the guard was asked, on one log line', async () => {
    const said: string[] = [];
    const guard = guardOf(policyFile, { log: (line: string) => void said.push(line) });
    const decision = await checkAgentCard(guard, 'not a card');
    expect(decision).toMatchObject({ allowed: false, reason: 'credential not readable' });
    const got = entries(path.join(dir, 'vouch-audit.jsonl'));
    expect(got).toHaveLength(1);
    expect(got[0]).toMatchObject({ action: 'operate', resource: 'a2a:agent-card', decision: 'denied' });
    expect(said).toHaveLength(1);
  });
});

describe('what an entry holds', () => {
  test('never the arguments of a call, nor the text of a credential', async () => {
    const guard = guardOf();
    const pay = requireGuard(guard, async (args: { card: string }) => args.card, { action: 'pay' });
    await expect(pay({ card: '4111-SECRET-CARD', credential: '{"secret": "hunter2-SECRET"}' })).rejects.toThrow();
    const signed = await agent.sign({ intent: { ...intent, resource: 'reports/SECRET-PATH' } } as never);
    expect(await ask(guard, JSON.stringify({ ...(signed as Obj), padding: 'hunter3-SECRET' }))).not.toBe('allowed');
    const text = fs.readFileSync(path.join(dir, 'vouch-audit.jsonl'), 'utf8');
    expect(entries(path.join(dir, 'vouch-audit.jsonl'))).toHaveLength(2);
    expect(text).not.toContain('SECRET');
    expect(text).not.toContain('hunter');
  });
});

describe('turned off', () => {
  test('in the policy, or in code, writes nothing', async () => {
    writePolicy({ audit: false });
    const off = guardOf();
    expect(off.auditPath).toBeNull();
    expect(await ask(off)).toBe('allowed');
    writePolicy();
    const offInCode = guardOf(policyFile, { audit: false });
    expect(offInCode.auditPath).toBeNull();
    expect(await ask(offInCode)).toBe('allowed');
    expect(fs.readdirSync(dir)).toEqual(['vouch-policy.json']);
    expect(infos).toEqual([]);
  });

  test('code wins over the policy', async () => {
    writePolicy({ audit: false });
    const guard = guardOf(policyFile, { audit: 'logs/decisions.jsonl' });
    expect(guard.auditPath).toBe(path.join(dir, 'logs', 'decisions.jsonl'));
    expect((fs.statSync(path.join(dir, 'logs')).mode & 0o777).toString(8)).toBe('700');
    expect(await ask(guard)).toBe('allowed');
    expect(entries(path.join(dir, 'logs', 'decisions.jsonl'))).toHaveLength(1);
  });

  test('a setting it cannot use is refused', () => {
    for (const audit of [7, [], { other: 1 }, { file: '' }, 'a\nb', { required: 'yes' }]) {
      expect(() => guardOf(policyFile, { audit })).toThrow(PolicyError);
    }
  });
});

describe.skipIf(ROOT)('a place it cannot write', () => {
  test('by default warns once and keeps serving', async () => {
    fs.chmodSync(dir, 0o500);
    const guard = guardOf();
    const trail = path.join(dir, 'vouch-audit.jsonl');
    expect(guard.auditPath).toBe(trail);
    expect(warnings).toEqual([
      `Vouch Protocol cannot record decisions in ${trail} (permission denied). Name a folder it can write with ` +
        '"audit": {"file": "..."} in the policy file, or turn recording off with "audit": false.',
    ]);
    expect(await ask(guard)).toBe('allowed');
    expect(await ask(guardOf())).toBe('allowed');
    expect(warnings).toHaveLength(1);
    expect(fs.existsSync(trail)).toBe(false);
  });

  test('stops the start when the file was named', () => {
    const shut = path.join(dir, 'shut');
    fs.mkdirSync(shut, { mode: 0o500 });
    writePolicy({ audit: { file: 'shut/audit.jsonl' } });
    expect(() => guardOf()).toThrow(/cannot record decisions in .*shut\/audit\.jsonl \(permission denied\)/);
    writePolicy();
    expect(() => guardOf(policyFile, { audit: path.join(shut, 'a.jsonl') })).toThrow(PolicyError);
  });

  test('refuses each call when an entry is required, until it can write again', async () => {
    fs.chmodSync(dir, 0o500);
    const guard = guardOf(policyFile, { audit: { required: true } });
    const d = await guard.check(await agent.sign({ intent } as never), call);
    expect(d).toMatchObject({ allowed: false, reason: REASON_AUDIT_NOT_WRITTEN });
    expect(d.detail).toBeUndefined();
    expect(d.help).toContain('audit trail');
    expect(d.passport).toBeUndefined();
    fs.chmodSync(dir, 0o700);
    expect(await ask(guard)).toBe('allowed');
    expect(entries(path.join(dir, 'vouch-audit.jsonl'))).toHaveLength(1);
    // A file it may only read refuses again.
    fs.chmodSync(path.join(dir, 'vouch-audit.jsonl'), 0o400);
    expect(await ask(guard)).toBe(REASON_AUDIT_NOT_WRITTEN);
    fs.chmodSync(path.join(dir, 'vouch-audit.jsonl'), 0o600);
    expect(await ask(guard)).toBe('allowed');
    expect(entries(path.join(dir, 'vouch-audit.jsonl'))).toHaveLength(2);
  });

  test.skipIf(process.platform === 'win32')('a folder other users can write to is refused, as the core does', async () => {
    const open = path.join(dir, 'open');
    fs.mkdirSync(open);
    fs.chmodSync(open, 0o777);
    const openPolicy = path.join(open, 'vouch-policy.json');
    writePolicy({}, openPolicy);
    // The default place: a warning, and nothing written.
    const guard = guardOf(openPolicy);
    expect(warnings.join('\n')).toContain('other users can write to its folder');
    expect(await ask(guard)).toBe('allowed');
    expect(fs.existsSync(path.join(open, 'vouch-audit.jsonl'))).toBe(false);
    // A file named on purpose: the guard does not start.
    expect(() => guardOf(policyFile, { audit: path.join(open, 'named.jsonl') })).toThrow(/other users can write to its folder/);
    // Required: each call is refused.
    const required = guardOf(openPolicy, { audit: { required: true } });
    expect(await ask(required)).toBe(REASON_AUDIT_NOT_WRITTEN);
    expect(fs.readdirSync(open)).toEqual(['vouch-policy.json']);
    // A sticky folder, as /tmp is, is fine.
    fs.chmodSync(open, 0o1777);
    expect(await ask(guardOf(openPolicy, { audit: path.join(open, 'sticky.jsonl') }))).toBe('allowed');
    fs.chmodSync(open, 0o700);
  });

  test.skipIf(ROOT)('a call refused for its entry leaves the credential unused', async () => {
    fs.chmodSync(dir, 0o500);
    const guard = guardOf(policyFile, { audit: { required: true } });
    const credential = await agent.sign({ intent } as never);
    expect(await ask(guard, credential)).toBe(REASON_AUDIT_NOT_WRITTEN);
    fs.chmodSync(dir, 0o700);
    // Sent again once the entry can be written, it goes through, and only once.
    expect(await ask(guard, credential)).toBe('allowed');
    expect(await ask(guard, credential)).toBe('credential already used');
    expect(entries(path.join(dir, 'vouch-audit.jsonl')).map((e) => e.decision)).toEqual(['allowed', 'denied']);
  });

  test.skipIf(ROOT)('a required entry not written is one refusal, with its note, on one log line', async () => {
    const said: string[] = [];
    fs.chmodSync(dir, 0o500);
    const guard = guardOf(policyFile, { audit: { required: true }, log: (line: string) => void said.push(line) });
    const d = await guard.check(await agent.sign({ intent } as never), call);
    expect(d).toMatchObject({ allowed: false, reason: 'audit not written', note: 'audit_not_written' });
    const early = await checkRequest(guard, new Request('https://files.example/reports/q3', {
      headers: { 'Vouch-Credential': 'x'.repeat(300_000) },
    }), { action: 'read', resource: 'reports/q3' });
    expect(early).toMatchObject({ allowed: false, reason: 'audit not written', note: 'audit_not_written' });
    expect(said).toHaveLength(2);
    for (const line of said) expect(line).toMatch(/^DENY .*audit not written \[audit_not_written\]$/);
    fs.chmodSync(dir, 0o700);
  });
});

describe('what an entry shows', () => {
  test('a resource as the shared vector says', () => {
    const vector = JSON.parse(fs.readFileSync(path.join(SDK, '..', '..', 'test-vectors', 'guard-audit', 'vector.json'), 'utf8')) as {
      shown: { resource: string; shown: boolean }[];
    };
    expect(vector.shown.length).toBeGreaterThanOrEqual(10);
    for (const c of vector.shown) expect([c.resource, shortResource(c.resource) !== undefined]).toEqual([c.resource, c.shown]);
  });
});

describe('a file planted at the trail', () => {
  test('a link is never followed', async () => {
    const target = path.join(dir, 'elsewhere.txt');
    write(target, '');
    fs.symlinkSync(target, path.join(dir, 'vouch-audit.jsonl'));
    const guard = guardOf();
    expect(warnings[0]).toContain('cannot record decisions');
    expect(await ask(guard)).toBe('allowed');
    expect(() => guardOf(policyFile, { audit: path.join(dir, 'vouch-audit.jsonl') })).toThrow(PolicyError);
    const strict = guardOf(policyFile, { audit: { required: true } });
    expect(await ask(strict)).toBe(REASON_AUDIT_NOT_WRITTEN);
    expect(fs.readFileSync(target, 'utf8')).toBe('');
  });

  test.skipIf(process.platform === 'win32')('one other users can write is refused when named', async () => {
    const planted = path.join(dir, 'planted.jsonl');
    write(planted, '', 0o620);
    expect(() => guardOf(policyFile, { audit: planted })).toThrow(/other users/);
    expect(fs.readFileSync(planted, 'utf8')).toBe('');
  });
});

describe('two writers at once', () => {
  test('two guards in one process lose nothing', async () => {
    const one = guardOf();
    const two = guardOf();
    await Promise.all(Array.from({ length: 20 }, (_, i) => ask(i % 2 ? one : two, 'not a credential')));
    const trail = path.join(dir, 'vouch-audit.jsonl');
    expect(entries(trail)).toHaveLength(20);
    expect(AuditTrail.read(trail).state.count).toBe(20);
  });

  test.skipIf(!fs.existsSync(VITE_NODE))('two programs lose nothing', async () => {
    const trail = path.join(dir, 'shared.jsonl');
    const run = (name: string) => {
      const script = path.join(dir, `guard-${name}.ts`);
      fs.writeFileSync(
        script,
        `import { Guard, MemoryReplayStore } from ${JSON.stringify(path.join(SDK, 'src', 'index.ts'))};\n` +
          `const policy = { version: 1, target: 'files', trust: { issuers: ['did:web:a.example'] }, rules: [{ did: 'did:web:a.example', allow: [{ action: '*', resource: '**' }] }] };\n` +
          `const guard = new Guard(policy, { replayStore: new MemoryReplayStore(), log: false, audit: ${JSON.stringify(trail)} });\n` +
          `(async () => { for (let i = 0; i < 15; i++) await guard.check(undefined, { action: '${name}' + i, resource: 'r' }); })();\n`,
      );
      return new Promise<number>((resolve) => {
        const child = spawn(VITE_NODE, [script], { stdio: ['ignore', 'ignore', 'inherit'] });
        child.once('exit', (code) => resolve(code ?? 1));
      });
    };
    expect(await Promise.all([run('a'), run('b')])).toEqual([0, 0]);
    expect(entries(trail)).toHaveLength(30);
    expect(AuditTrail.read(trail).state.count).toBe(30);
  }, 120_000);
});

describe('the shared vector', () => {
  test.each(VECTOR.entries.map((c: Obj) => [c.name, c]))('entry: %s', (_name, c: Obj) => {
    const got = coreJson<Obj>(core().guardAudit, {
      fn: 'entry',
      now: c.now,
      policyId: c.policyId,
      call: c.call,
      decision: c.decision,
    });
    expect(got.entry).toEqual(c.entry);
    const file = path.join(newFolder(), 'audit.jsonl');
    new AuditTrail(file).append(got.entry);
    expect(fs.readFileSync(file, 'utf8')).toBe(`${c.line}\n`);
  });

  test.each(VECTOR.places.map((c: Obj) => [c.name, c]))('place: %s', (_name, c: Obj) => {
    const got = coreJson<Obj>(core().guardAudit, {
      fn: 'place',
      policy: c.policy,
      policyFile: c.policyFile,
      folder: c.folder,
      given: c.given,
    });
    expect({ path: got.path, required: got.required, named: got.named, policyId: got.policyId }).toEqual({
      path: c.path,
      required: c.required,
      named: c.named,
      policyId: c.policyId,
    });
  });

  test('a guard sends the core the policy as it was written', async () => {
    const doc = policyDoc();
    const id = coreJson<Obj>(core().guardAudit, { fn: 'place', policy: JSON.stringify(doc), folder: '/x', given: null }).policyId;
    expect(id).toMatch(/^sha256:/);
    process.chdir(newFolder());
    for (const guard of [guardOf(policyFromObject(doc)), guardOf(doc), guardOf(policyFile)]) {
      expect(await ask(guard)).toBe('allowed');
      const got = entries(guard.auditPath as string);
      expect(got[got.length - 1].metadata.policyId).toBe(id);
    }
    // A policy with an audit setting has an id of its own.
    expect(
      coreJson<Obj>(core().guardAudit, { fn: 'place', policy: JSON.stringify(policyDoc({ audit: true })), folder: '/x', given: null })
        .policyId,
    ).not.toBe(id);
  });
});

describe('another reader', () => {
  test("the core's trail reader takes a trail this writer wrote", async () => {
    const guard = guardOf();
    for (let i = 0; i < 3; i++) await ask(guard);
    await ask(guard, 'not a credential');
    const text = fs.readFileSync(path.join(dir, 'vouch-audit.jsonl'), 'utf8');
    const read = ruleCall<Obj>('accountabilityRules', { fn: 'trailRead', text });
    expect(read.ok).toBe(true);
    expect(read.state.count).toBe(4);
  });
});

describe('the policy file', () => {
  const problems = (audit: unknown): string => {
    try {
      policyFromObject({ version: 1, audit });
      return '';
    } catch (error) {
      return (error as Error).message;
    }
  };

  test('takes false, true, or a file and whether it is required', () => {
    expect(policyFromObject({ version: 1 }).audit).toEqual({ on: true, required: false, written: false });
    expect(policyFromObject({ version: 1, audit: false }).audit).toEqual({ on: false, required: false, written: true });
    expect(policyFromObject({ version: 1, audit: true }).audit).toEqual({ on: true, required: false, written: true });
    expect(policyFromObject({ version: 1, audit: { file: 'a.jsonl', required: true } }).audit).toEqual({
      on: true,
      file: 'a.jsonl',
      required: true,
      written: true,
    });
  });

  test('refuses anything else, with the place of the problem', () => {
    expect(problems(7)).toBe('<memory>: /audit: must be false, true, or an object with "file" and "required"');
    expect(problems('yes')).toBe('<memory>: /audit: must be false, true, or an object with "file" and "required"');
    expect(problems({ file: '' })).toBe('<memory>: /audit/file: must be a non-empty string');
    expect(problems({ file: 3 })).toBe('<memory>: /audit/file: must be a non-empty string');
    expect(problems({ file: 'a\u0007b' })).toBe(
      '<memory>: /audit/file: must be at most 4096 characters, with no control characters',
    );
    expect(problems({ file: 'x'.repeat(4097) })).toBe(
      '<memory>: /audit/file: must be at most 4096 characters, with no control characters',
    );
    expect(problems({ file: '\u{1F600}'.repeat(4096) })).toBe('');
    expect(problems({ required: 1 })).toBe('<memory>: /audit/required: must be a boolean');
    expect(problems({ other: 1 })).toBe('<memory>: /audit: unknown key "other"');
  });
});

describe('a trail on by default', () => {
  /** Counts the times the whole file is checked while `body` runs. */
  function wholeReads(body: () => void): number {
    const saved = trailFileIo.scanned;
    let count = 0;
    trailFileIo.scanned = (whole: boolean) => {
      if (whole) count += 1;
      saved(whole);
    };
    try {
      body();
    } finally {
      trailFileIo.scanned = saved;
    }
    return count;
  }

  /** A trail file with `count` entries in a good chain, each with `pad` letters in it. */
  function chained(file: string, count: number, pad = 0): void {
    const fd = fs.openSync(file, 'w', 0o600);
    try {
      let state: Obj | null = null;
      const metadata = pad > 0 ? { pad: 'x'.repeat(pad) } : undefined;
      for (let i = 0; i < count; i++) {
        const entry: Obj = { timestamp: '2026-12-27T00:00:00Z', action: `a${i}`, ...(metadata ? { metadata } : {}) };
        const got = ruleCall<Obj>('accountabilityRules', { fn: 'trailAppend', state, entry });
        fs.writeSync(fd, `${got.line}\n`);
        state = got.state;
      }
    } finally {
      fs.closeSync(fd);
    }
  }

  test('appends without reading the whole file while nobody else wrote', () => {
    const file = path.join(newFolder(), 'audit.jsonl');
    const trail = new AuditTrail(file);
    trail.append({ action: 'first' });
    expect(wholeReads(() => {
      for (let i = 0; i < 5; i++) trail.append({ action: `a${i}` });
    })).toBe(0);
    // Opened again: the file as read counts as left as it was.
    const reopened = new AuditTrail(file);
    expect(wholeReads(() => reopened.append({ action: 'b' }))).toBe(0);
    expect(AuditTrail.read(file).state.count).toBe(7);
  });

  test("takes in another writer's entries between two of its own, without reading it all", () => {
    const file = path.join(newFolder(), 'audit.jsonl');
    write(file, '');
    const first = new AuditTrail(file);
    const second = new AuditTrail(file);
    expect(wholeReads(() => {
      first.append({ action: 'a' });
      second.append({ action: 'b' });
      second.append({ action: 'c' });
      first.append({ action: 'd' });
      second.append({ action: 'e' });
    })).toBe(0);
    const read = AuditTrail.read(file);
    expect(read.ok).toBe(true);
    expect(read.state).toEqual(second.state());
    expect(entries(file).map((e) => [e.seq, e.action])).toEqual([
      [0, 'a'],
      [1, 'b'],
      [2, 'c'],
      [3, 'd'],
      [4, 'e'],
    ]);
  });

  test('reads it all when it does not know the file, and keeps one chain', () => {
    const file = path.join(newFolder(), 'audit.jsonl');
    const first = new AuditTrail(file);
    const second = new AuditTrail(file);
    first.append({ action: 'a' });
    // Opened before the file was there: read from the start.
    expect(wholeReads(() => second.append({ action: 'b' }))).toBe(1);
    expect(wholeReads(() => first.append({ action: 'c' }))).toBe(0);
    expect(wholeReads(() => first.append({ action: 'd' }))).toBe(0);
    const read = AuditTrail.read(file);
    expect(read.ok).toBe(true);
    expect(read.state.count).toBe(4);
  });

  test('reads it all, and refuses, when its last line changed or the file got shorter', () => {
    const folder = newFolder();
    const file = path.join(folder, 'audit.jsonl');
    // A good chain that is not this writer's: its first line is another one,
    // so its last line is another one too.
    const other = path.join(folder, 'other.jsonl');
    const forged = new AuditTrail(other);
    forged.append({ action: 'A' });
    forged.append({ action: 'b' });
    const writer = (): AuditTrail => {
      fs.rmSync(file, { force: true });
      const trail = new AuditTrail(file);
      trail.append({ action: 'a' });
      trail.append({ action: 'b' });
      return trail;
    };
    let trail = writer();
    fs.writeFileSync(file, fs.readFileSync(other));
    expect(wholeReads(() => expect(() => trail.append({ action: 'x' })).toThrow(/does not verify: head_mismatch/))).toBe(1);
    // Cut back to its first line: shorter, so read again, and refused.
    trail = writer();
    const kept = fs.readFileSync(file);
    fs.writeFileSync(file, kept.subarray(0, kept.indexOf(0x0a) + 1));
    expect(wholeReads(() => expect(() => trail.append({ action: 'x' })).toThrow(/does not verify: truncated/))).toBe(1);
    // Put back as it was, it takes the next entry.
    fs.writeFileSync(file, kept);
    trail.append({ action: 'c' });
    expect(AuditTrail.read(file).state.count).toBe(3);
  });

  test('opens a trail of any size, a part at a time, and takes an entry', async () => {
    const folder = newFolder();
    const file = path.join(folder, 'big.jsonl');
    // About 70 MiB: past the 64 MiB a whole read takes.
    chained(file, 700, 100_000);
    expect(fs.statSync(file).size).toBeGreaterThan(64 * 1024 * 1024);
    const trail = new AuditTrail(file);
    expect(trail.state().count).toBe(700);
    expect(wholeReads(() => trail.append({ action: 'more' }))).toBe(0);
    expect(trail.state().count).toBe(701);
    // A guard that records there opens it too, and writes on.
    const guard = guardOf(policyFile, { audit: file });
    expect(warnings).toEqual([]);
    expect(await ask(guard, 'not a credential')).toBe('credential not readable');
    // Opened again, the chain holds every entry.
    expect(new AuditTrail(file).state().count).toBe(702);
    fs.rmSync(file);
  }, 60_000);

  test('refuses a broken chain, a line that is not an entry, and a line too long, past the first part', () => {
    const folder = newFolder();
    const file = path.join(folder, 'big.jsonl');
    chained(file, 200, 100_000);
    const text = fs.readFileSync(file, 'utf8');
    const lines = text.split('\n');
    // An entry deep in the file changed: the chain breaks there.
    const broken = [...lines];
    broken[150] = broken[150].replace('"action": "a150"', '"action": "b150"');
    fs.writeFileSync(file, broken.join('\n'));
    expect(() => new AuditTrail(file)).toThrow(/does not verify: chain_broken_at_seq:150/);
    // A line that does not parse, numbered from the file's first line.
    const garbled = [...lines];
    garbled[150] = 'not an entry';
    fs.writeFileSync(file, garbled.join('\n'));
    expect(() => new AuditTrail(file)).toThrow(/does not verify: line_malformed:151/);
    // A last line with no end: open reads it as a line, an append refuses it.
    fs.writeFileSync(file, `${text}{"seq": 200`);
    expect(() => new AuditTrail(file)).toThrow(/does not verify: line_malformed:201/);
    fs.rmSync(file);
  }, 60_000);

  test('a guard syncs each entry to disk only when the trail is required', async () => {
    const saved = trailFileIo.sync;
    let syncs = 0;
    trailFileIo.sync = (fd: number) => {
      syncs += 1;
      saved(fd);
    };
    try {
      const plain = guardOf(policyFile, { audit: path.join(dir, 'plain.jsonl') });
      await ask(plain);
      await ask(plain, 'not a credential');
      expect(entries(path.join(dir, 'plain.jsonl'))).toHaveLength(2);
      expect(syncs).toBe(0);
      const strict = guardOf(policyFile, { audit: { file: path.join(dir, 'strict.jsonl'), required: true } });
      await ask(strict);
      await ask(strict, 'not a credential');
      expect(entries(path.join(dir, 'strict.jsonl'))).toHaveLength(2);
      expect(syncs).toBe(2);
      // The trail itself syncs each entry, as before.
      new AuditTrail(path.join(dir, 'own.jsonl')).append({ action: 'a' });
      expect(syncs).toBe(3);
    } finally {
      trailFileIo.sync = saved;
    }
  });

  test('still refuses a changed line, a half written tail and a second link', () => {
    const file = path.join(newFolder(), 'audit.jsonl');
    const trail = new AuditTrail(file);
    trail.append({ action: 'a' });
    trail.append({ action: 'b' });
    // The same size, one letter changed.
    const text = fs.readFileSync(file, 'utf8');
    fs.writeFileSync(file, text.replace('"action": "b"', '"action": "c"'));
    expect(() => trail.append({ action: 'x' })).toThrow(/does not verify/);
    fs.writeFileSync(file, text);
    trail.append({ action: 'c' });
    fs.appendFileSync(file, '{"seq": 3');
    expect(() => trail.append({ action: 'x' })).toThrow('half written');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace(/\{"seq": 3$/, ''));
    trail.append({ action: 'd' });
    fs.linkSync(file, `${file}.second`);
    expect(() => trail.append({ action: 'x' })).toThrow('not a plain file of its own');
    fs.rmSync(`${file}.second`);
    trail.append({ action: 'e' });
    expect(AuditTrail.read(file).state.count).toBe(5);
  });

  test('reads it all and refuses an earlier line edited in place', () => {
    const file = path.join(newFolder(), 'audit.jsonl');
    const trail = new AuditTrail(file);
    for (const action of ['a1', 'a2', 'a3']) trail.append({ action });
    const edited = fs.readFileSync(file, 'utf8').replace('"a1"', '"a9"');
    fs.writeFileSync(file, edited);
    // Times a whole second back, so the change shows within one clock tick too.
    fs.utimesSync(file, new Date(Date.now() - 1000), new Date(Date.now() - 1000));
    expect(() => trail.append({ action: 'x' })).toThrow(/does not verify/);
    expect(fs.readFileSync(file, 'utf8')).toBe(edited);
  });

  test('refuses an edit made within one clock tick of its last write', () => {
    const file = path.join(newFolder(), 'audit.jsonl');
    const trail = new AuditTrail(file);
    for (const action of ['a1', 'a2', 'a3']) trail.append({ action });
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('"a1"', '"a9"'));
    // As if the edit came within the tick: the times this writer saw are the file's.
    const now = fs.statSync(file, { bigint: true });
    const seen = (trail as unknown as { seen: { mtimeNs: bigint; ctimeNs: bigint } }).seen;
    seen.mtimeNs = now.mtimeNs;
    seen.ctimeNs = now.ctimeNs;
    expect(() => trail.append({ action: 'x' })).toThrow(/does not verify/);
  });

  test('refuses a chain another writer did not keep', () => {
    const file = path.join(newFolder(), 'audit.jsonl');
    const trail = new AuditTrail(file);
    trail.append({ action: 'a' });
    const other = path.join(path.dirname(file), 'other.jsonl');
    new AuditTrail(other).append({ action: 'z' });
    fs.copyFileSync(other, file);
    expect(() => trail.append({ action: 'x' })).toThrow(/does not verify/);
  });
});

describe('with no files', () => {
  test('records nothing, and a file named on purpose is an error', () => {
    const saved = process.cwd;
    (process as { cwd: unknown }).cwd = undefined;
    try {
      const rules = new Rules({ target: 'files', issuers: [agent.did] }).allow('read', { resource: 'reports/**' });
      expect(guardOf(rules).auditPath).toBeNull();
      expect(() => guardOf(rules, { audit: 'logs/audit.jsonl' })).toThrow(PolicyError);
      expect(() => guardOf(rules, { audit: { required: true } })).toThrow(PolicyError);
      expect(guardOf(rules, { audit: false }).auditPath).toBeNull();
    } finally {
      process.cwd = saved;
    }
  });
});
