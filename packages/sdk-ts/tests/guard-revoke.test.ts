/**
 * Stopping an agent or a grant from code: guard.revoke, guard.unrevoke and
 * guard.revoked, and revoke, unrevoke and revoked for a script with no guard.
 * The list's bytes are in test-vectors/revoked-list-edit, the same in every
 * SDK.
 */

import { spawn, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { afterAll, afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

import { Agent, Guard, MemoryReplayStore, PolicyError, revoke, revoked, unrevoke } from '../src/index';
import { IN_MEMORY, revokedListFile } from '../src/guard/revoking';

type Obj = Record<string, any>;

const SDK = path.join(__dirname, '..');
const VECTOR = JSON.parse(
  fs.readFileSync(path.join(SDK, '..', '..', 'test-vectors', 'revoked-list-edit', 'vector.json'), 'utf8'),
) as Obj;

const IN_MEMORY_TEXT =
  "This guard's policy is in memory, so it has no revoked list. Give the policy as a file, or name a list with " +
  'checks.revokedList.';

const folders: string[] = [];

function newFolder(): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-revoke-')));
  folders.push(dir);
  return dir;
}

function write(file: string, text: string, mode = 0o600): void {
  fs.writeFileSync(file, text, { mode });
  fs.chmodSync(file, mode); // past the umask
}

const readOrNull = (file: string): string | null => {
  try {
    return fs.readFileSync(file, 'utf8');
  } catch {
    return null;
  }
};

afterEach(() => {
  vi.restoreAllMocks();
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

/** The case's folder, as test-vectors/revoked-list-edit/README.md says. */
function setUp(c: Obj): { policy: string; list: string } {
  const dir = newFolder();
  const policy = path.join(dir, 'vouch-policy.json');
  write(policy, c.policy);
  const list = path.join(dir, 'vouch-revoked.json');
  if (c.listLink === 'nowhere') {
    fs.symlinkSync(path.join(dir, 'gone.json'), list);
  } else if (c.listLink === 'file') {
    write(path.join(dir, 'real-list.json'), c.list);
    fs.symlinkSync('real-list.json', list);
  } else if (typeof c.list === 'string') {
    write(list, c.list, parseInt(c.listMode ?? '0600', 8));
  }
  return { policy, list };
}

describe('the shared vector', () => {
  const words: Record<string, string> = {
    gone: 'is not there',
    link: 'leads nowhere',
    others: 'can be changed by other users',
  };

  test('has its cases', () => expect(VECTOR.cases.length).toBeGreaterThanOrEqual(15));

  test.each(VECTOR.cases.map((c: Obj) => [c.name, c]))('%s', (_name, given) => {
    const c = given as Obj;
    const { policy, list } = setUp(c);
    const answer = revokedListFile({
      fn: c.undo ? 'unrevoke' : 'revoke',
      policy,
      what: c.what,
      new: c.new,
      now: VECTOR.now,
    });
    if (c.expect.error !== null) {
      expect(String(answer.error)).toContain(words[c.expect.error]);
    } else {
      expect(answer.error).toBeUndefined();
      expect(answer.changed).toBe(c.expect.changed);
      expect(answer.entry).toEqual(c.entry);
      expect(Object.keys(answer.entry as Obj)).toEqual(Object.keys(c.entry));
    }
    expect(readOrNull(list)).toBe(c.expect.list);
    expect(readOrNull(policy)).toBe(c.expect.policy);
  });
});

// -- a guard -----------------------------------------------------------------

let agent: Agent;
let dir: string;
let policyFile: string;

const intent = { action: 'read', target: 'files', resource: 'reports/q3' };
const call = { action: 'read', resource: 'reports/q3' };

function writePolicy(checks?: Obj): void {
  const doc = {
    version: 1,
    target: 'files',
    trust: { issuers: [agent.did] },
    ...(checks && { checks }),
    rules: [{ did: agent.did, allow: [{ action: 'read', resource: 'reports/**' }] }],
  };
  write(policyFile, `${JSON.stringify(doc, null, 2)}\n`);
}

const guardOf = (policy: ConstructorParameters<typeof Guard>[0] = policyFile) =>
  new Guard(policy, { replayStore: new MemoryReplayStore(), log: false });

async function ask(guard: Guard): Promise<string> {
  const d = await guard.check(await agent.sign({ intent } as never), call);
  return d.allowed ? 'allowed' : String(d.reason);
}

const emptyList = '{"version": 1, "revoked": []}\n';

beforeEach(async () => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  agent = await Agent.create(undefined, { persist: false });
  dir = newFolder();
  policyFile = path.join(dir, 'vouch-policy.json');
  writePolicy();
});

describe('a guard', () => {
  test('stops an agent from its next call, and lets it in again', async () => {
    const guard = guardOf();
    expect(await ask(guard)).toBe('allowed');
    const done = guard.revoke(agent.did);
    expect(done).toMatchObject({ stopped: agent.did, changed: true, undo: `guard.unrevoke(${JSON.stringify(agent.did)})` });
    expect(done.path).toBe(path.join(dir, 'vouch-revoked.json'));
    expect(done.message.startsWith(`Revoked: ${agent.did}`)).toBe(true);
    expect(done.entry.did).toBe(agent.did);
    expect(Object.isFrozen(done) && Object.isFrozen(done.entry)).toBe(true);
    expect(await ask(guard)).toBe('credential revoked');
    // A guard made afterwards, as in a second process, refuses too.
    expect(await ask(guardOf())).toBe('credential revoked');
    // The first list made the policy name it.
    expect(fs.readFileSync(policyFile, 'utf8')).toContain('"revokedList": "vouch-revoked.json"');
    expect(guard.revoked().map((e) => e.did)).toEqual([agent.did]);
    const again = guard.unrevoke(agent.did);
    expect(again).toMatchObject({ changed: true, undo: `guard.revoke(${JSON.stringify(agent.did)})` });
    expect(await ask(guard)).toBe('allowed');
    expect(guard.unrevoke(agent.did).changed).toBe(false);
  });

  test('a script with no guard does the same', async () => {
    const guard = guardOf();
    const done = revoke(agent.did, { policy: policyFile });
    expect(done.undo).toBe(`unrevoke(${JSON.stringify(agent.did)}, { policy: ${JSON.stringify(policyFile)} })`);
    expect(await ask(guard)).toBe('credential revoked');
    expect(revoked({ policy: policyFile })).toHaveLength(1);
    expect(unrevoke(agent.did, { policy: policyFile }).changed).toBe(true);
    expect(await ask(guard)).toBe('allowed');
    expect(() => revoked({ policy: '' })).toThrow(PolicyError);
  });

  test('stops a grant by its object, its text, its file or (to undo) its digest', async () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const guard = guardOf();
    const other = await Agent.create(undefined, { persist: false });
    const grant = await agent.delegate({ to: other.did, action: 'read', target: 'files', resource: 'reports' } as never);
    const byObject = guard.revoke(grant as never);
    const digest = byObject.entry.grant;
    expect(byObject.changed).toBe(true);
    expect(digest.startsWith('uEi')).toBe(true);
    expect(byObject.stopped.startsWith('the grant from ')).toBe(true);
    const byText = guard.revoke(`  ${JSON.stringify(grant)}`);
    expect([byText.changed, byText.entry.grant]).toEqual([false, digest]);
    const file = path.join(dir, 'grant.json');
    write(file, JSON.stringify(grant));
    const byFile = guard.revoke(file);
    expect([byFile.changed, byFile.entry.grant]).toEqual([false, digest]);
    expect(guard.unrevoke(digest).changed).toBe(true);
    expect(() => guard.revoke('{not json')).toThrow(/not JSON/);
  });

  test('a policy in memory has no list', () => {
    const doc = {
      version: 1,
      target: 'files',
      trust: { issuers: [agent.did] },
      rules: [{ did: agent.did, allow: [{ action: 'read', resource: 'reports/**' }] }],
    };
    const guard = guardOf(doc);
    expect(IN_MEMORY).toBe(IN_MEMORY_TEXT);
    for (const attempt of [() => guard.revoke(agent.did), () => guard.unrevoke(agent.did), () => guard.revoked()]) {
      let error: unknown;
      try {
        attempt();
      } catch (e) {
        error = e;
      }
      expect(error).toBeInstanceOf(PolicyError);
      expect((error as Error).message).toBe(IN_MEMORY_TEXT);
    }
  });

  test('a policy in memory that names a list changes that list', async () => {
    const list = path.join(dir, 'stopped.json');
    write(list, emptyList);
    const guard = guardOf({
      version: 1,
      target: 'files',
      trust: { issuers: [agent.did] },
      checks: { revokedList: list },
      rules: [{ did: agent.did, allow: [{ action: 'read', resource: 'reports/**' }] }],
    });
    const done = guard.revoke(agent.did);
    expect([done.changed, done.path]).toEqual([true, list]);
    expect(await ask(guard)).toBe('credential revoked');
  });
});

describe('what cannot be done changes nothing', () => {
  beforeEach(() => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
  });

  test.each([
    ['', 'not a DID or a domain name'],
    ['   ', 'not a DID or a domain name'],
    ['did:key:zNotAKey', 'is not a whole did:key'],
    ['did:FOO:x', 'cannot go on the revoked list'],
    [42, "give an agent's DID"],
    [{ issuer: 'did:key:a' }, 'that grant holds no grant'],
  ])('%j', (what, words) => {
    const guard = guardOf();
    expect(() => guard.revoke(what as never)).toThrow(words as string);
    expect(readOrNull(path.join(dir, 'vouch-revoked.json'))).toBe(emptyList);
  });

  test('a file that holds no grant', () => {
    const notes = path.join(dir, 'notes.json');
    write(notes, '{"hello": 1}');
    expect(() => guardOf().revoke(notes)).toThrow(/notes\.json holds no grant$/);
    expect(readOrNull(path.join(dir, 'vouch-revoked.json'))).toBe(emptyList);
  });

  test('taking off what is not on the list is no error', () => {
    const done = guardOf().unrevoke('did:web:nobody.example');
    expect(done.changed).toBe(false);
    expect(done.message.startsWith('Not on the list')).toBe(true);
    expect(readOrNull(path.join(dir, 'vouch-revoked.json'))).toBe(emptyList);
  });
});

describe('the files around the list', () => {
  test('a link that leads nowhere is refused', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    fs.symlinkSync(path.join(dir, 'gone.json'), path.join(dir, 'vouch-revoked.json'));
    expect(() => revoke('did:web:agent.example', { policy: policyFile })).toThrow(/leads nowhere/);
    expect(() => revoked({ policy: policyFile })).toThrow(/leads nowhere/);
  });

  test('a policy with no list yet is made to name it', () => {
    const done = revoke('did:web:agent.example', { policy: policyFile });
    expect(done.changed).toBe(true);
    expect(done.message).toContain('This made a new revoked list');
    expect(JSON.parse(fs.readFileSync(policyFile, 'utf8')).checks).toEqual({ revokedList: 'vouch-revoked.json' });
  });

  test.skipIf(process.getuid?.() === 0)('a folder this user may not change', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    fs.chmodSync(dir, 0o555);
    try {
      expect(() => revoke('did:web:agent.example', { policy: policyFile })).toThrow(
        new PolicyError(`cannot change ${dir}: Permission denied`),
      );
    } finally {
      fs.chmodSync(dir, 0o755);
    }
    expect(readOrNull(path.join(dir, 'vouch-revoked.json'))).toBe(emptyList);
  });
});

// -- two processes at once -------------------------------------------------------

const WRITER = `
const fs = require('fs');
const sdk = require(process.argv[1]);
const [policy, start, prefix, count] = process.argv.slice(2);
while (!fs.existsSync(start)) {}
for (let n = 0; n < Number(count); n++) sdk.revoke('did:web:' + prefix + n + '.example', { policy });
`;

describe('two processes at once', () => {
  test('lose no entry', () => {
    const out = newFolder();
    const build = spawnSync(
      path.join(SDK, 'node_modules', '.bin', 'tsup'),
      ['src/guard/revoking.ts', '--format', 'cjs', '--out-dir', out, '--silent'],
      { cwd: SDK, encoding: 'utf8' },
    );
    expect(build.status, `${build.stderr}${build.stdout}`).toBe(0);
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const start = path.join(dir, 'start');
    const env = { ...process.env, NODE_PATH: path.join(SDK, 'node_modules') };
    const count = 20;
    const runs = ['a', 'b'].map(
      (prefix) =>
        new Promise<[number | null, string]>((done) => {
          const child = spawn(process.execPath, ['-e', WRITER, path.join(out, 'revoking.js'), policyFile, start, prefix, String(count)], { env });
          let said = '';
          child.stderr.on('data', (chunk) => (said += String(chunk)));
          child.on('close', (code) => done([code, said]));
        }),
    );
    // Both are waiting for the same moment.
    setTimeout(() => write(start, ''), 500);
    return Promise.all(runs).then((ends) => {
      for (const [code, said] of ends) expect([code, said]).toEqual([0, '']);
      const names = revoked({ policy: policyFile }).map((entry) => entry.did);
      expect(names).toHaveLength(2 * count);
      for (const prefix of ['a', 'b']) {
        for (let n = 0; n < count; n++) expect(names).toContain(`did:web:${prefix}${n}.example`);
      }
      // The lock that kept them apart is gone.
      expect(fs.existsSync(path.join(dir, '.vouch-revoked.lock'))).toBe(false);
    });
  }, 120_000);

  test('a lock left by a program that is gone is taken over', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const gone = spawnSync(process.execPath, ['-e', '']).pid;
    const lock = path.join(dir, '.vouch-revoked.lock');
    write(lock, `${gone}\n`);
    const before = new Date(Date.now() - 5_000);
    fs.utimesSync(lock, before, before);
    expect(revoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
    expect(fs.existsSync(lock)).toBe(false);
  });
});
