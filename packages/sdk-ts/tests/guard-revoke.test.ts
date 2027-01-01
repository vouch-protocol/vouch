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

import { AgentIdentity, Guard, MemoryReplayStore, PolicyError, revoke, revoked, unrevoke } from '../src/index';
import { IN_MEMORY, revokedListFile } from '../src/guard/revoking';
import { nodeBuiltin } from '../src/node-builtin';

/** The file system as the SDK loads it, which a test can watch. */
const nodeFs = nodeBuiltin('node:fs') as typeof import('node:fs');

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

afterEach(async () => {
  vi.restoreAllMocks();
  // Many tests here wait for a lock without letting go of the thread, some for
  // 20 seconds. One turn of the event loop after each lets the worker read
  // Vitest's replies, so a minute of such tests in a row never starves it.
  await new Promise((resolve) => setImmediate(resolve));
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
  for (const name of [c.grantFile, c.textFile]) {
    if (typeof name === 'string') write(path.join(dir, name), JSON.stringify(c.grant));
  }
  return { policy, list };
}

describe('the shared vector', () => {
  const words: Record<string, string> = {
    gone: 'is not there',
    link: 'leads nowhere',
    others: 'can be changed by other users',
    folder: 'other users can change files in this folder',
    unconfirmed: 'could not be confirmed as its issuer signed it',
    text: 'as a path',
  };

  test('has its cases', () => expect(VECTOR.cases.length).toBeGreaterThanOrEqual(20));

  test.each(VECTOR.cases.map((c: Obj) => [c.name, c]))('%s', (_name, given) => {
    const c = given as Obj;
    const { policy, list } = setUp(c);
    const dir = path.dirname(policy);
    const sent =
      typeof c.grantFile === 'string'
        ? { grantFile: path.join(dir, c.grantFile) }
        : { what: typeof c.textFile === 'string' ? path.join(dir, c.textFile) : c.what };
    if (typeof c.folderMode === 'string') fs.chmodSync(dir, parseInt(c.folderMode, 8));
    let answer: Obj;
    try {
      answer = revokedListFile({ fn: c.undo ? 'unrevoke' : 'revoke', policy, ...sent, new: c.new, now: VECTOR.now });
    } finally {
      fs.chmodSync(dir, 0o700);
    }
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

let agent: AgentIdentity;
let dir: string;
let policyFile: string;

const intent = { action: 'read', target: 'files', resource: 'reports/q3' };
const call = { action: 'read', resource: 'reports/q3' };

function writePolicy(checks?: Obj): void {
  const doc = {
    version: 1,
    target: 'files',
    trust: { issuers: [agent.did] },
    // The agents here sign with the Ed25519 proof alone (see
    // tests/pq-defaults-helper.ts), so the file opts out of the post-quantum
    // proof: the core reads the file with its own defaults.
    credential: { requirePostQuantum: false },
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
  agent = await AgentIdentity.create(undefined, { persist: false });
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
    const other = await AgentIdentity.create(undefined, { persist: false });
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
    const byFile = guard.revoke({ file });
    expect([byFile.changed, byFile.entry.grant]).toEqual([false, digest]);
    expect(guard.unrevoke(digest).changed).toBe(true);
    expect(() => guard.revoke('{not json')).toThrow(/not JSON/);
    const list = path.join(dir, 'vouch-revoked.json');
    const before = readOrNull(list);
    // A file's path given as text is no file.
    expect(() => guard.revoke(file)).toThrow(/as a path/);
    // A grant changed after it was signed is another grant.
    const changed = { ...(grant as Obj), validUntil: '2099-01-01T00:00:00Z' };
    expect(() => guard.revoke(changed)).toThrow(
      /^nothing was revoked, because that grant could not be confirmed as its issuer signed it \(.+\)\n {3}To stop the agent it names: guard\.revoke\(/s,
    );
    write(file, JSON.stringify(changed));
    expect(() => guard.revoke({ file })).toThrow(`the grant in ${file} could not be confirmed as its issuer signed it`);
    expect(() => revoke({ file }, { policy: policyFile })).toThrow(/could not be confirmed/);
    expect(readOrNull(list)).toBe(before);
  });

  test('text is never a file, even one named like the DID', async () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const guard = guardOf();
    const other = await AgentIdentity.create(undefined, { persist: false });
    const grant = await other.delegate({ to: agent.did, action: 'read', target: 'files', resource: 'reports' } as never);
    const was = process.cwd();
    process.chdir(dir);
    try {
      write(path.join(dir, agent.did), JSON.stringify(grant));
      const done = guard.revoke(agent.did);
      expect([done.changed, done.entry.did, done.entry.grant]).toEqual([true, agent.did, undefined]);
    } finally {
      process.chdir(was);
    }
    expect(await ask(guard)).toBe('credential revoked');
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
    ['example.com', 'as a path'],
    [{ file: 42 }, 'that grant holds no grant'],
  ])('%j', (what, words) => {
    const guard = guardOf();
    expect(() => guard.revoke(what as never)).toThrow(words as string);
    expect(readOrNull(path.join(dir, 'vouch-revoked.json'))).toBe(emptyList);
  });

  test('a file that holds no grant', () => {
    const notes = path.join(dir, 'notes.json');
    write(notes, '{"hello": 1}');
    expect(() => guardOf().revoke({ file: notes })).toThrow(/notes\.json holds no grant$/);
    expect(() => guardOf().revoke(notes)).toThrow(/as a path/);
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

// The build runs beside the test, so the test worker keeps answering Vitest
// while tsup works.
const buildRevoking = (out: string) =>
  new Promise<[number | null, string]>((done) => {
    const child = spawn(
      path.join(SDK, 'node_modules', '.bin', 'tsup'),
      ['src/guard/revoking.ts', '--format', 'cjs', '--out-dir', out, '--silent'],
      { cwd: SDK },
    );
    let said = '';
    child.stdout.on('data', (chunk) => (said += String(chunk)));
    child.stderr.on('data', (chunk) => (said += String(chunk)));
    child.on('close', (code) => done([code, said]));
  });

const WRITER = `
const fs = require('fs');
const sdk = require(process.argv[1]);
const [policy, start, prefix, count] = process.argv.slice(2);
while (!fs.existsSync(start)) {}
for (let n = 0; n < Number(count); n++) sdk.revoke('did:web:' + prefix + n + '.example', { policy });
`;

describe('two processes at once', () => {
  test('lose no entry', async () => {
    const out = newFolder();
    const [built, buildSaid] = await buildRevoking(out);
    expect(built, buildSaid).toBe(0);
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

  /** The id this computer got when it started, as the lock file holds it. */
  const boot = (): string => {
    if (process.platform === 'darwin') {
      return spawnSync('/usr/sbin/sysctl', ['-n', 'kern.bootsessionuuid'], { encoding: 'utf8' }).stdout.trim();
    }
    return (readOrNull('/proc/sys/kernel/random/boot_id') ?? '').trim();
  };
  /** This program's `host/boot/namespace`, as the lock file holds it. */
  const place = (): string => {
    let space = '';
    try {
      space = String(fs.statSync('/proc/self/ns/pid', { bigint: true }).ino);
    } catch {
      // none here
    }
    return `${os.hostname()}/${boot()}/${space}`;
  };
  const aged = (file: string, ms: number): void => {
    const then = new Date(Date.now() - ms);
    fs.utimesSync(file, then, then);
  };

  test('a lock left by a program on this computer that is gone is taken over', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const gone = spawnSync(process.execPath, ['-e', '']).pid;
    const lock = path.join(dir, '.vouch-revoked.lock');
    write(lock, `${gone}@${place()}/1/none/0\n`);
    aged(lock, 5_000);
    const started = Date.now();
    expect(revoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(fs.readdirSync(dir).filter((name) => name.startsWith('.vouch-revoked.lock'))).toEqual([]);
  });

  test.skipIf(process.platform === 'win32')('a lock is never taken over in its first two seconds', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const gone = spawnSync(process.execPath, ['-e', '']).pid;
    write(path.join(dir, '.vouch-revoked.lock'), `${gone}@${place()}/1/none/0\n`);
    const started = Date.now();
    expect(revoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
    expect(Date.now() - started).toBeGreaterThanOrEqual(1_500);
  }, 30_000);

  test.skipIf(process.platform === 'win32')('a lock dated a moment after now is young too', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const gone = spawnSync(process.execPath, ['-e', '']).pid;
    const lock = path.join(dir, '.vouch-revoked.lock');
    write(lock, `${gone}@${place()}/1/none/0\n`);
    // A file's time keeps a fraction of a millisecond that Date.now() drops.
    const soon = new Date(Date.now() + 500);
    fs.utimesSync(lock, soon, soon);
    const started = Date.now();
    expect(revoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
    expect(Date.now() - started).toBeGreaterThanOrEqual(1_500);
  }, 30_000);

  /** When this program started, as the lock file holds it. */
  const start = (): string => fs.readFileSync('/proc/self/stat', 'latin1').split(') ').pop()!.split(' ')[19];

  test.skipIf(process.platform !== 'linux')('a lock of a later program with the same number is taken over', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const lock = path.join(dir, '.vouch-revoked.lock');
    write(lock, `${process.pid}@${place()}/1/none/0\n`);
    aged(lock, 5_000);
    const started = Date.now();
    expect(revoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
    expect(Date.now() - started).toBeLessThan(1_000);
  });

  /** What a refused change says while `lock` holds `text`, made `ms` ago. */
  const refusedBy = (lock: string, text: string, ms: number): string => {
    write(lock, text);
    aged(lock, ms);
    let said = '';
    try {
      revoke('did:web:agent.example', { policy: policyFile });
    } catch (error) {
      said = String(error);
    }
    expect(said).toContain(`folder ${dir} locked`);
    expect(readOrNull(lock)).toBe(text);
    return said;
  };

  test('a lock nobody here can ask about stays, and its file is named', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const lock = path.join(dir, '.vouch-revoked.lock');
    const [host, , space] = place().split('/');
    for (const text of [
      `7@another-computer/another-boot/${space}/1/none/0\n`,
      `7@${host}/${boot()}/1/1/none/0\n`, // a container on a file system without flock
    ]) {
      const said = refusedBy(lock, text, 3 * 86_400_000);
      expect(said).toContain(`If the program that made ${lock} has ended`);
      expect(said).toMatch(/delete that file$/);
    }
  }, 60_000);

  test('a lock Node made in another container goes after a minute', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const lock = path.join(dir, '.vouch-revoked.lock');
    const text = '7@another-name/another-boot/1/1/node/0\n';
    expect(refusedBy(lock, text, 20_000)).toMatch(/goes away by itself a minute after it was made$/);
    aged(lock, 61_000);
    expect(revoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
    expect(fs.existsSync(lock)).toBe(false);
  }, 60_000);

  test.skipIf(process.platform !== 'linux')('a lock from before this computer started is taken over', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const lock = path.join(dir, '.vouch-revoked.lock');
    // At once on a disk of this computer. In a folder on none, another computer
    // with this name may share it, so it waits as for a lock Node made.
    const onDisk = ((fs.statSync(dir, { bigint: true }).dev >> 8n) & 0xfffn) !== 0n;
    write(lock, `7@${os.hostname()}/another-boot/1/1/flock/0\n`);
    aged(lock, onDisk ? 5_000 : 61_000);
    const started = Date.now();
    expect(revoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(fs.existsSync(lock)).toBe(false);
  });

  const flock = ['/usr/bin/flock', '/bin/flock'].find((file) => fs.existsSync(file));

  test.skipIf(process.platform !== 'linux' || flock === undefined)(
    'a lock made with flock in another container stays while its program runs, and no longer',
    async () => {
      writePolicy({ revokedList: 'vouch-revoked.json' });
      write(path.join(dir, 'vouch-revoked.json'), emptyList);
      const lock = path.join(dir, '.vouch-revoked.lock');
      const text = `7@another-name/${boot()}/1/1/flock/0\n`;
      const holder = spawn(flock as string, ['-o', dir, '-c', 'echo held; exec cat'], { stdio: ['pipe', 'pipe', 'ignore'] });
      try {
        await new Promise((resolve) => holder.stdout.once('data', resolve));
        expect(refusedBy(lock, text, 3_600_000)).toMatch(/when it is done$/);
      } finally {
        holder.kill('SIGKILL');
        await new Promise((resolve) => holder.once('exit', resolve));
        holder.stdin.end();
      }
      aged(lock, 5_000);
      expect(revoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
      expect(fs.existsSync(lock)).toBe(false);
    },
    60_000,
  );

  test.skipIf(process.platform !== 'linux')('without the flock command, such a lock goes after a minute', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const lock = path.join(dir, '.vouch-revoked.lock');
    const text = `7@another-name/${boot()}/1/1/flock/0\n`;
    const real = nodeFs.existsSync.bind(nodeFs);
    const spy = vi
      .spyOn(nodeFs, 'existsSync')
      .mockImplementation((file) => !String(file).endsWith('/flock') && real(file));
    try {
      expect(refusedBy(lock, text, 20_000)).toMatch(/goes away by itself a minute after it was made$/);
      aged(lock, 61_000);
      expect(revoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
    } finally {
      spy.mockRestore();
    }
  }, 60_000);

  test('access denied on the lock file is waited out, then refused; any other error refuses', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const real = nodeFs.openSync.bind(nodeFs);
    const failing = (code: string, times: number) => {
      let left = times;
      return vi.spyOn(nodeFs, 'openSync').mockImplementation(((file: string, ...rest: unknown[]) => {
        if (String(file).endsWith('.vouch-revoked.lock') && left-- > 0) {
          throw Object.assign(new Error(code), { code });
        }
        return (real as (...a: unknown[]) => number)(file, ...rest);
      }) as typeof nodeFs.openSync);
    };
    // As on Windows while a lock file is let go: a few refusals, then it is free.
    for (const code of ['EPERM', 'EACCES', 'EBUSY']) {
      const spy = failing(code, 3);
      expect(revoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
      expect(unrevoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
      spy.mockRestore();
    }
    let spy = failing('EPERM', Number.MAX_SAFE_INTEGER);
    const started = Date.now();
    expect(() => revoke('did:web:agent.example', { policy: policyFile })).toThrow(`folder ${dir} locked`);
    expect(Date.now() - started).toBeGreaterThanOrEqual(9_000);
    spy.mockRestore();
    spy = failing('EIO', 1);
    expect(() => revoke('did:web:agent.example', { policy: policyFile })).toThrow(
      `cannot change ${dir}: Input/output error`,
    );
    spy.mockRestore();
    expect(JSON.parse(readOrNull(path.join(dir, 'vouch-revoked.json')) ?? '').revoked).toEqual([]);
  }, 60_000);

  test('a lock more than a minute old that names no program is taken over', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const lock = path.join(dir, '.vouch-revoked.lock');
    write(lock, '');
    const before = new Date(Date.now() - 61_000);
    fs.utimesSync(lock, before, before);
    expect(revoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
    expect(fs.existsSync(lock)).toBe(false);
  });

  test.skipIf(process.platform !== 'linux')('a lock whose program runs is waited for, however old it is', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const lock = path.join(dir, '.vouch-revoked.lock');
    const text = `${process.pid}@${place()}/${start()}/none/0\n`;
    write(lock, text);
    aged(lock, 3_600_000);
    // It runs, so there is no file to delete.
    expect(() => revoke('did:web:agent.example', { policy: policyFile })).toThrow(/when it is done$/);
    expect(readOrNull(lock)).toBe(text);
  }, 60_000);

  test('a young lock held by another program is waited for, then refused', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const lock = path.join(dir, '.vouch-revoked.lock');
    // Our own process: it is running. And an empty one, being written.
    for (const text of [`${process.pid}@${place()}//none/0\n`, '']) {
      write(lock, text);
      const started = Date.now();
      expect(() => revoke('did:web:agent.example', { policy: policyFile })).toThrow(
        `another program keeps the folder ${dir} locked. Nothing was changed. Try again when it is done`,
      );
      expect(Date.now() - started).toBeGreaterThanOrEqual(9_000);
      expect(readOrNull(lock)).toBe(text);
      expect(readOrNull(path.join(dir, 'vouch-revoked.json'))).toBe(emptyList);
    }
  }, 60_000);

  test('a list in another folder is locked there too, and both locks are let go', () => {
    const lists = newFolder();
    writePolicy({ revokedList: path.join(lists, 'vouch-revoked.json') });
    write(path.join(lists, 'vouch-revoked.json'), emptyList);
    write(path.join(lists, '.vouch-revoked.lock'), `${process.pid}@${os.hostname()}\n`);
    expect(() => revoke('did:web:agent.example', { policy: policyFile })).toThrow(`folder ${lists} locked`);
    expect(fs.existsSync(path.join(dir, '.vouch-revoked.lock'))).toBe(false);
    fs.unlinkSync(path.join(lists, '.vouch-revoked.lock'));
    expect(revoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
    expect(fs.existsSync(path.join(lists, '.vouch-revoked.lock'))).toBe(false);
  }, 60_000);

  test('a change whose lock is another one by now writes nothing', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    const list = path.join(dir, 'vouch-revoked.json');
    write(list, emptyList);
    const lock = path.join(dir, '.vouch-revoked.lock');
    const real = nodeFs.fsyncSync.bind(nodeFs);
    // While the new list is written, the lock becomes another change's, which
    // then holds it for as long as this one waits.
    const spy = vi.spyOn(nodeFs, 'fsyncSync').mockImplementation((fd) => {
      write(lock, `7@another-name/another-boot/1/1/node/0\n`);
      return real(fd);
    });
    expect(() => revoke('did:web:agent.example', { policy: policyFile })).toThrow(`folder ${dir} locked`);
    spy.mockRestore();
    expect(readOrNull(list)).toBe(emptyList);
    fs.unlinkSync(lock);
    // Every time, until the time to wait is over.
    let clock = Date.now();
    vi.spyOn(Date, 'now').mockImplementation(() => (clock += 1_000));
    const each = vi.spyOn(nodeFs, 'fsyncSync').mockImplementation((fd) => {
      write(lock, 'another@change\n');
      aged(lock, 600_000);
      return real(fd);
    });
    expect(() => revoke('did:web:agent.example', { policy: policyFile })).toThrow(
      `another program took over the lock ${lock} before ${list} was changed, so it was not changed. Try again`,
    );
    expect(each.mock.calls.length).toBeGreaterThan(1);
    vi.restoreAllMocks();
    expect(readOrNull(list)).toBe(emptyList);
    expect(readOrNull(lock)).toBe('another@change\n');
    expect(fs.readdirSync(dir).filter((name) => name.endsWith('.tmp'))).toEqual([]);
  }, 60_000);

  test('a change that lost its lock starts again', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    const list = path.join(dir, 'vouch-revoked.json');
    write(list, emptyList);
    const lock = path.join(dir, '.vouch-revoked.lock');
    const real = nodeFs.renameSync.bind(nodeFs);
    let turns = 0;
    vi.spyOn(nodeFs, 'renameSync').mockImplementation((from, to) => {
      turns += 1;
      if (turns === 1) {
        // Another change came between the look at the lock and this rename.
        fs.unlinkSync(lock);
        fs.unlinkSync(String(from));
        write(list, `{"version": 1, "revoked": [{"did": "did:web:other.example"}]}`);
      }
      return real(from, to);
    });
    expect(revoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
    vi.restoreAllMocks();
    expect(turns).toBe(2);
    expect(revoked({ policy: policyFile }).map((entry) => entry.did)).toEqual([
      'did:web:other.example',
      'did:web:agent.example',
    ]);
    expect(fs.readdirSync(dir).sort()).toEqual(['vouch-policy.json', 'vouch-revoked.json']);
  });

  test('a lock that cannot be written is not left behind', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const spy = vi.spyOn(nodeFs, 'writeSync').mockImplementation(() => {
      throw Object.assign(new Error('full'), { code: 'ENOSPC' });
    });
    expect(() => revoke('did:web:agent.example', { policy: policyFile })).toThrow(`cannot change ${dir}`);
    spy.mockRestore();
    expect(fs.existsSync(path.join(dir, '.vouch-revoked.lock'))).toBe(false);
  });
});

describe('the list and the folder around it', () => {
  test.skipIf(process.platform === 'win32')('a folder other users may change is refused before the list is read', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    fs.chmodSync(dir, 0o777);
    try {
      expect(() => revoke('did:web:agent.example', { policy: policyFile })).toThrow(
        new PolicyError(
          `${dir}: other users can change files in this folder, so the revoked list in it cannot be trusted. ` +
            `To fix it, run: chmod go-w ${dir}`,
        ),
      );
    } finally {
      fs.chmodSync(dir, 0o700);
    }
    expect(readOrNull(path.join(dir, 'vouch-revoked.json'))).toBe(emptyList);
  });

  test.skipIf(process.platform === 'win32')('every new file of another change is cleared, and nothing else', () => {
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const names = {
      left: 'vouch-revoked.json.0123456789abcdef.tmp',
      link: 'vouch-revoked.json.0123456789abcde0.tmp',
      upper: 'vouch-revoked.json.FEDCBA9876543211.tmp',
      short: 'vouch-revoked.json.0123.tmp',
      other: 'notes.json.0123456789abcdef.tmp',
    };
    for (const name of Object.values(names)) {
      if (name === names.link) fs.symlinkSync(path.join(dir, names.other), path.join(dir, name));
      else write(path.join(dir, name), 'x');
    }
    fs.mkdirSync(path.join(dir, 'vouch-revoked.json.0123456789abcde1.tmp'));
    expect(revoke('did:web:agent.example', { policy: policyFile }).changed).toBe(true);
    const kept = fs.readdirSync(dir);
    expect(kept).not.toContain(names.left);
    for (const name of [names.link, names.upper, names.short, names.other]) expect(kept).toContain(name);
    expect(kept).toContain('vouch-revoked.json.0123456789abcde1.tmp');
  });

  test('undo takes the entry off the list next to the policy that is no longer read', () => {
    const lists = newFolder();
    const beside = path.join(dir, 'vouch-revoked.json');
    writePolicy({ revokedList: path.join(lists, 'shared.json') });
    write(path.join(lists, 'shared.json'), emptyList);
    write(beside, emptyList);
    revoke('did:web:agent.example', { policy: policyFile });
    revokedListFile({ fn: 'revoke', list: beside, what: 'did:web:agent.example' });
    const done = unrevoke('did:web:agent.example', { policy: policyFile });
    expect(done.changed).toBe(true);
    expect(done.message.endsWith(`\n   Taken off ${beside} too, which this server does not read any more.`)).toBe(true);
    const entries = (file: string) => JSON.parse(readOrNull(file) ?? 'null').revoked;
    expect(entries(beside)).toEqual([]);
    // Only there.
    revokedListFile({ fn: 'revoke', list: beside, what: 'did:web:agent.example' });
    const again = unrevoke('did:web:agent.example', { policy: policyFile });
    expect(again.changed).toBe(false);
    expect(again.message.endsWith(`\n   Taken off ${beside}, which this server does not read.`)).toBe(true);
    expect(entries(beside)).toEqual([]);
    // Not there: nothing said.
    expect(unrevoke('did:web:agent.example', { policy: policyFile }).message).not.toContain('Taken off');
  });

  test('the policy is read again before it is rewritten, so an edit made meanwhile stays', () => {
    const real = nodeFs.openSync.bind(nodeFs);
    let edited = false;
    vi.spyOn(nodeFs, 'openSync').mockImplementation(((file: string, ...rest: unknown[]) => {
      // As the policy's new text is being written, somebody edits it by hand.
      if (!edited && /vouch-policy\.json\.[0-9a-f]{16}\.tmp$/.test(String(file))) {
        edited = true;
        const doc = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
        doc.target = 'edited';
        write(policyFile, `${JSON.stringify(doc, null, 2)}\n`);
      }
      return (real as (...args: unknown[]) => number)(file, ...rest);
    }) as never);
    const done = revoke('did:web:agent.example', { policy: policyFile });
    expect([done.changed, done.message.includes('Note:'), edited]).toEqual([true, false, true]);
    const doc = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
    expect([doc.target, doc.checks]).toEqual(['edited', { revokedList: 'vouch-revoked.json' }]);
  });
});

// -- Node and Python at once -----------------------------------------------------

const PYTHON = '/home/rampy/venvvouch/bin/python';
const REPO = path.join(SDK, '..', '..');
const PY_WRITER = `
import os, sys
from vouch.policy import revoke
policy, start, prefix, count = sys.argv[1:]
while not os.path.exists(start):
    pass
for n in range(int(count)):
    revoke(f"did:web:{prefix}{n}.example", policy=policy)
`;

describe('Node and Python at once', () => {
  const why = !fs.existsSync(PYTHON)
    ? `no Python with Vouch Protocol at ${PYTHON}`
    : spawnSync(PYTHON, ['-c', 'import vouch.policy'], { env: { ...process.env, PYTHONPATH: REPO } }).status !== 0
      ? `${PYTHON} cannot import vouch.policy from ${REPO}`
      : '';

  test.skipIf(why !== '')(`lose no entry${why === '' ? '' : ` (skipped: ${why})`}`, async () => {
    const out = newFolder();
    const [built, buildSaid] = await buildRevoking(out);
    expect(built, buildSaid).toBe(0);
    writePolicy({ revokedList: 'vouch-revoked.json' });
    write(path.join(dir, 'vouch-revoked.json'), emptyList);
    const start = path.join(dir, 'start');
    const home = newFolder();
    const env: Record<string, string> = {};
    for (const [key, value] of Object.entries(process.env)) {
      if (value !== undefined && !key.startsWith('VOUCH_')) env[key] = value;
    }
    Object.assign(env, { HOME: home, PYTHONPATH: REPO, NODE_PATH: path.join(SDK, 'node_modules') });
    const count = 15;
    const run = (command: string, args: string[]) =>
      new Promise<[number | null, string]>((done) => {
        const child = spawn(command, args, { env, cwd: home });
        let said = '';
        child.stderr.on('data', (chunk) => (said += String(chunk)));
        child.on('close', (code) => done([code, said]));
      });
    const runs = [
      run(process.execPath, ['-e', WRITER, path.join(out, 'revoking.js'), policyFile, start, 'n1-', String(count)]),
      run(process.execPath, ['-e', WRITER, path.join(out, 'revoking.js'), policyFile, start, 'n2-', String(count)]),
      run(PYTHON, ['-c', PY_WRITER, policyFile, start, 'p1-', String(count)]),
      run(PYTHON, ['-c', PY_WRITER, policyFile, start, 'p2-', String(count)]),
    ];
    // All four are waiting for the same moment. Python takes longer to start.
    setTimeout(() => write(start, ''), 4_000);
    return Promise.all(runs).then((ends) => {
      for (const [code, said] of ends) expect([code, said]).toEqual([0, '']);
      const names = revoked({ policy: policyFile }).map((entry) => entry.did);
      expect(names).toHaveLength(4 * count);
      for (const prefix of ['n1-', 'n2-', 'p1-', 'p2-']) {
        for (let n = 0; n < count; n++) expect(names).toContain(`did:web:${prefix}${n}.example`);
      }
      expect(fs.readdirSync(dir).filter((name) => name.startsWith('.vouch-revoked.lock'))).toEqual([]);
    });
  }, 180_000);
});
