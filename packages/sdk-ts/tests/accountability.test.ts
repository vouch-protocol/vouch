// The audit trail, outcomes, history, limits on a permission and actions that
// wait, against the shared vectors and with damaged input.

import { spawn, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it, vi } from 'vitest';

import {
  AuditTrail,
  attestOutcome,
  buildCapability,
  buildHistory,
  checkExecution,
  checkReasonedAction,
  commitOutcome,
  renderTable,
  signReasonedAction,
  verifyAttestation,
  verifyCapability,
  verifyCommitment,
  verifyExport,
  verifyJustification,
} from '../src';
import { nameAfter } from '../src/paths';
import { makeLock, releaseLock, takeTrailLock, takeTrailTurn, trailLockIo, trailFileIo } from '../src/trail-lock';
import { withRealDefaults } from './pq-defaults-helper';

const DID = 'did:web:agent.example';
const KEY = '1UIH2hlJd9z0atv+wrwudbUtWopCGE/t/cAAJPDj6No=';
const MULTIKEY = 'z6MktojHN9D8obak7C9wjpTzCRrdE5zC6cxt5ANUFnQskgbs';
const OTHER_KEY = 'iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=';
const SIGNER = {
  did: DID,
  verificationMethod: `${DID}#key-1`,
  created: '2026-01-01T00:00:00Z',
  seed: 'FRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRU=',
};

const VECTORS = path.resolve(__dirname, '../../../test-vectors');
const vectors = (name: string) => JSON.parse(fs.readFileSync(path.join(VECTORS, name), 'utf8'));
const documentOf = (answer: any): string =>
  typeof answer.document === 'string' ? answer.document : JSON.stringify(answer.document);
const tmp = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'trail-')), 'audit.jsonl');

const SRC = path.resolve(__dirname, '..', 'src', 'accountability.ts');
const VITE_NODE = path.resolve(__dirname, '..', 'node_modules', '.bin', 'vite-node');

/** Another Node program that appends `count` entries to the trail at `file`. */
function nodeWriter(file: string, name: string, count: number): Promise<number> {
  const script = path.join(path.dirname(file), `writer-${name}.ts`);
  fs.writeFileSync(
    script,
    `import { AuditTrail } from ${JSON.stringify(SRC)};\n` +
      `const trail = new AuditTrail(${JSON.stringify(file)});\n` +
      `for (let i = 0; i < ${count}; i++) trail.append({ action: ${JSON.stringify(name)} + i });\n`,
  );
  return new Promise<number>((resolve) => {
    const child = spawn(VITE_NODE, [script], { stdio: 'inherit' });
    child.once('exit', (code) => resolve(code ?? 1));
  });
}

const python = process.env.VOUCH_PYTHON ?? 'python3';
const pythonEnv = { ...process.env, PYTHONPATH: path.resolve(__dirname, '..', '..', '..') };
const pythonReady =
  spawnSync(python, ['-c', 'import vouch.accountability.audit_trail'], { env: pythonEnv, stdio: 'ignore' })
    .status === 0;

describe('history', () => {
  const folder = path.join(VECTORS, 'agent-history') + '/';
  const vector = vectors('agent-history/vector.json');
  const names: Record<string, string> = {
    audit_trails: 'auditTrails', audit_heads: 'auditHeads', audit_head_key: 'auditHeadKey',
    flight_recorders: 'flightRecorders', vitals_dirs: 'vitalsDirs', live_passes: 'livePasses', log_public_key: 'logPublicKey',
  };

  it.each(vector.cases.map((c: any) => [c.name, c]))('matches the shared vector: %s', (_name, c: any) => {
    const params: Record<string, unknown> = { did: vector.did };
    for (const [arg, value] of Object.entries(c.args)) {
      const paths = !['keys', 'audit_head_key', 'log_public_key'].includes(arg);
      params[names[arg] ?? arg] = paths ? (value as string[]).map((p) => folder + p) : value;
    }
    const got = JSON.parse(JSON.stringify(buildHistory(params)).split(folder).join(''));
    expect(got).toEqual(c.answer);
    expect(renderTable({ did: got.did, records: got.records }).table).toBe(c.table);
  });

  it('refuses a bad request', () => {
    expect(() => buildHistory({ did: 'nobody' })).toThrow();
    expect(() => buildHistory({ did: 'did:key:z', fn: 'open' })).toThrow();
  });
});

describe('waiting and reasons', () => {
  it('gives the reference reason for every deliberation case', async () => {
    // The vector's cases are checked with the real post-quantum default, as
    // the core reads a request that leaves requirePostQuantum out.
    await withRealDefaults(async () => {
      for (const c of vectors('deliberation/vector.json').cases) {
        const { fn: _fn, ...request } = c.request;
        expect(checkExecution(request).reason, c.name).toBe(c.expected);
      }
    });
  });

  it('checks a justification as the reference does', async () => {
    const vector = vectors('justification/vector.json');
    for (const c of vector.verify) {
      const answer = await verifyJustification(
        {
          justification: c.justification,
          credential: c.credential,
          publicKey: vector.public_key_b64,
          mldsaPublicKey: vector.mldsa_public_multikey,
          requirePostQuantum: true,
        },
        (ref) => {
          const record = c.records?.[ref] ?? null;
          return record === null ? null : typeof record === 'string' ? { text: record } : { json: record };
        },
      );
      expect(answer.reason, c.name).toBe(c.expected_reason);
    }
  });

  it('a justification whose evidence cannot be fetched is refused', async () => {
    const vector = vectors('justification/vector.json');
    const good = vector.verify.find((c: any) => c.expected_reason === null);
    const params = {
      justification: good.justification,
      credential: good.credential,
      publicKey: vector.public_key_b64,
      mldsaPublicKey: vector.mldsa_public_multikey,
    };
    expect((await verifyJustification(params)).reason).toBe('evidence_unresolved');
    const down = await verifyJustification(params, () => {
      throw new Error('down');
    });
    expect(down.reason).toBe('evidence_unresolved');
    expect((await verifyJustification({ ...params, publicKey: OTHER_KEY })).reason).toBe('invalid_proof');
  });

  it('signs and checks a reasoned action', () => {
    const vector = vectors('justification/vector.json');
    const good = vector.verify.find((c: any) => c.expected_reason === null);
    const credential = signReasonedAction({
      seed: SIGNER.seed,
      issuerDid: DID,
      verificationMethod: `${DID}#key-1`,
      intent: good.justification.intent,
      justification: good.justification,
      validFrom: '2026-01-01T00:00:00Z',
      credentialId: 'urn:uuid:1',
    });
    expect(checkReasonedAction({ credential, publicKey: KEY })).toBeNull();
    expect(checkReasonedAction({ credential, publicKey: OTHER_KEY })).toBe('invalid_proof');
    expect(checkReasonedAction({ credential: { ...credential, id: 'urn:uuid:2' }, publicKey: KEY })).toBe('invalid_proof');
  });
});

describe('audit trail', () => {
  it('matches the shared hashes and shows every change', () => {
    const file = tmp();
    const trail = new AuditTrail(file);
    for (const e of vectors('audit-trail/vectors.json').entries) {
      const got = trail.append({
        action: e.action, actor: e.actor, resource: e.resource, decision: e.decision, timestamp: e.timestamp,
      });
      expect(got.entryHash).toBe(e.entry_hash);
    }
    const before = fs.readFileSync(file, 'utf8');
    for (const n of [1e20, 2 ** 64, Infinity]) {
      expect(() => trail.append({ action: 'x', metadata: { n } })).toThrow();
    }
    expect(fs.readFileSync(file, 'utf8')).toBe(before);

    const head = documentOf(trail.signedHead(SIGNER));
    expect(trail.verify(head, KEY).ok).toBe(true);
    expect(trail.verify(head, OTHER_KEY).ok).toBe(false);
    expect(new AuditTrail(file, head, KEY).provenCount).toBe(2);

    const exported = documentOf(trail.signedExport(SIGNER));
    expect(verifyExport({ document: exported, publicKey: KEY }).ok).toBe(true);
    expect(verifyExport({ document: exported, publicKey: OTHER_KEY }).ok).toBe(false);
    expect(verifyExport({ document: exported.replace('read_file', 'rm_file'), publicKey: KEY }).ok).toBe(false);

    fs.writeFileSync(file, before.replace('read_file', 'rm_file'));
    expect(AuditTrail.read(file).ok).toBe(false);
    expect(() => new AuditTrail(file)).toThrow();
    expect(() => trail.append({ action: 'x' })).toThrow();
    fs.writeFileSync(file, before.slice(0, before.indexOf('\n') + 1));
    expect(AuditTrail.read(file, head, KEY).ok).toBe(false);
    expect(() => trail.append({ action: 'x' })).toThrow();
    fs.writeFileSync(file, before.slice(0, -5));
    expect(() => trail.append({ action: 'x' })).toThrow();
  });

  it('does not follow a link', () => {
    const file = tmp();
    new AuditTrail(file).append({ action: 'x' });
    const link = `${file}.link`;
    fs.symlinkSync(file, link);
    expect(() => new AuditTrail(link)).toThrow();
  });
});

describe('audit trail, one writer at a time', () => {
  it('lets two writers take turns and keeps one chain', () => {
    const file = tmp();
    const first = new AuditTrail(file);
    const second = new AuditTrail(file);
    first.append({ action: 'a' });
    second.append({ action: 'b' });
    first.append({ action: 'c' });
    second.append({ action: 'd' });
    const read = AuditTrail.read(file);
    expect(read.ok).toBe(true);
    expect(read.state.count).toBe(4);
    expect(fs.existsSync(`${file}.lock`)).toBe(false);
  });

  it('waits while another program holds the lock, then writes', () => {
    const file = tmp();
    const trail = new AuditTrail(file);
    trail.append({ action: 'a' });
    const holder = `
      const fs = require('fs'), os = require('os');
      const lock = process.argv[1] + '.lock';
      fs.writeFileSync(lock, process.pid + '@' + os.hostname(), { flag: 'wx' });
      process.stdout.write('held\\n');
      setTimeout(() => fs.rmSync(lock), 400);
    `;
    const child = spawn(process.execPath, ['-e', holder, file], { stdio: ['ignore', 'pipe', 'inherit'] });
    return new Promise<void>((resolve, reject) => {
      child.stdout.once('data', () => {
        try {
          const started = Date.now();
          trail.append({ action: 'b' });
          expect(Date.now() - started).toBeGreaterThanOrEqual(200);
          expect(AuditTrail.read(file).state.count).toBe(2);
          resolve();
        } catch (error) {
          reject(error);
        }
      });
      child.once('error', reject);
      child.once('exit', (code) => reject(new Error(`the lock holder ended early with ${code}`)));
    }).finally(() => child.kill());
  });

  it('refuses after the wait while the lock stays held, and writes nothing', () => {
    const file = tmp();
    const trail = new AuditTrail(file);
    trail.append({ action: 'a' });
    const before = fs.readFileSync(file, 'utf8');
    fs.writeFileSync(`${file}.lock`, `${process.pid}@${os.hostname()}`);
    trail.lockWaitMs = 150;
    expect(() => trail.append({ action: 'b' })).toThrow('the audit trail stays locked by another program');
    expect(fs.readFileSync(file, 'utf8')).toBe(before);
    fs.rmSync(`${file}.lock`);
    trail.append({ action: 'b' });
    expect(AuditTrail.read(file).state.count).toBe(2);
  });

  it('refuses at once a lock of another computer, naming it', () => {
    const file = tmp();
    fs.writeFileSync(`${file}.lock`, '4242@another-host.example');
    const started = Date.now();
    expect(() => new AuditTrail(file).append({ action: 'a' })).toThrow(
      `the audit trail is locked by program 4242 on another-host.example. If that program has surely ended, delete ${file}.lock`,
    );
    expect(Date.now() - started).toBeLessThan(1000);
    expect(fs.existsSync(file)).toBe(false);
    expect(fs.readFileSync(`${file}.lock`, 'utf8')).toBe('4242@another-host.example');
  });

  it('lets go only of its own lock', () => {
    const file = tmp();
    const release = takeTrailLock(file);
    const other = `${process.ppid}@${os.hostname()}`;
    fs.writeFileSync(`${file}.lock`, other);
    release();
    expect(fs.readFileSync(`${file}.lock`, 'utf8')).toBe(other);
    fs.rmSync(`${file}.lock`);
    takeTrailLock(file)();
    expect(fs.existsSync(`${file}.lock`)).toBe(false);
  });

  it('clears a lock with no owner only when it is a minute old', () => {
    const file = tmp();
    const lock = `${file}.lock`;
    fs.writeFileSync(lock, '');
    expect(() => takeTrailLock(file, 100)).toThrow('stays locked');
    const old = new Date(Date.now() - 61_000);
    fs.utimesSync(lock, old, old);
    takeTrailLock(file)();
    expect(fs.existsSync(lock)).toBe(false);
  });

  it('leaves no part-made lock file behind', () => {
    const file = tmp();
    const trail = new AuditTrail(file);
    for (let i = 0; i < 3; i++) trail.append({ action: `a${i}` });
    expect(fs.readdirSync(path.dirname(file))).toEqual(['audit.jsonl']);
  });

  /** Runs `body` with some of the lock's file operations swapped. */
  function withIo(swap: Partial<typeof trailLockIo>, body: () => void): void {
    const saved = { ...trailLockIo };
    Object.assign(trailLockIo, swap);
    try {
      body();
    } finally {
      Object.assign(trailLockIo, saved);
    }
  }
  const failing = (code: string) => () => {
    throw Object.assign(new Error(code), { code });
  };

  it('still takes a lock in a folder without links', () => {
    const file = tmp();
    const lock = `${file}.lock`;
    withIo({ link: failing('EPERM') as typeof fs.linkSync }, () => {
      expect(makeLock(lock, '1@x')).toBe(true);
      expect(fs.readFileSync(lock, 'utf8')).toBe('1@x');
      expect(makeLock(lock, '2@x')).toBe(false);
    });
    expect(fs.readdirSync(path.dirname(file))).toEqual(['audit.jsonl.lock']);
  });

  it('waits, without an error, while a lock being deleted refuses access', () => {
    const file = tmp();
    const lock = `${file}.lock`;
    fs.writeFileSync(lock, '1@x');
    withIo({ link: failing('EPERM') as typeof fs.linkSync }, () => {
      expect(makeLock(lock, '2@x')).toBe(false);
    });
    expect(fs.readdirSync(path.dirname(file))).toEqual(['audit.jsonl.lock']);
  });

  it('leaves no part file behind when writing it fails', () => {
    const file = tmp();
    const failWrite = ((target: fs.PathOrFileDescriptor, data: string, options: fs.WriteFileOptions) => {
      fs.writeFileSync(target, '', options);
      throw Object.assign(new Error('no space'), { code: 'ENOSPC' });
    }) as typeof fs.writeFileSync;
    withIo({ writeFile: failWrite }, () => {
      expect(() => makeLock(`${file}.lock`, '1@x')).toThrow('no space');
    });
    expect(fs.readdirSync(path.dirname(file))).toEqual([]);
  });

  it('waits, then refuses, when a stale lock cannot be moved', () => {
    const file = tmp();
    const ended = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))']);
    fs.writeFileSync(`${file}.lock`, `${ended.stdout.toString()}@${os.hostname()}`);
    const started = Date.now();
    withIo({ rename: failing('EPERM') as typeof fs.renameSync }, () => {
      expect(() => takeTrailLock(file, 300)).toThrow(`If no program is writing it, delete ${file}.lock`);
    });
    expect(Date.now() - started).toBeGreaterThanOrEqual(250);
  });

  (typeof process.getuid === 'function' && process.getuid() !== 0 ? it : it.skip)(
    'refuses at once a lock this user cannot read, naming it',
    () => {
      const file = tmp();
      const lock = `${file}.lock`;
      fs.writeFileSync(lock, '1@x');
      fs.chmodSync(lock, 0o000);
      const old = new Date(Date.now() - 120_000);
      fs.utimesSync(lock, old, old);
      try {
        expect(() => takeTrailLock(file)).toThrow(
          `the audit trail's lock file ${lock} cannot be read, so another program may hold it. ` +
            `If no program is writing the trail, delete ${lock}`,
        );
        expect(fs.existsSync(lock)).toBe(true);
      } finally {
        fs.chmodSync(lock, 0o600);
      }
    },
  );

  it('clears leftover part files of its own once they are a minute old', () => {
    const file = tmp();
    const folder = path.dirname(file);
    const old = new Date(Date.now() - 61_000);
    for (const name of ['audit.jsonl.lock.new.1.aa', 'audit.jsonl.lock.stale.1.bb', 'audit.jsonl.lock.new.2.cc']) {
      fs.writeFileSync(path.join(folder, name), '1@x');
    }
    fs.utimesSync(path.join(folder, 'audit.jsonl.lock.new.1.aa'), old, old);
    fs.utimesSync(path.join(folder, 'audit.jsonl.lock.stale.1.bb'), old, old);
    takeTrailTurn(file)?.end();
    expect(fs.readdirSync(folder)).toEqual(['audit.jsonl.lock.new.2.cc']);
  });

  (process.platform === 'win32' ? it.skip : it)('refuses a pipe in the lock\'s place without waiting on it', () => {
    const file = tmp();
    const lock = `${file}.lock`;
    expect(spawnSync('mkfifo', [lock]).status).toBe(0);
    const started = Date.now();
    expect(() => takeTrailLock(file)).toThrow(
      `the audit trail's lock file ${lock} cannot be read, so another program may hold it.`,
    );
    expect(Date.now() - started).toBeLessThan(5_000);
  });

  it('refuses at once when its part file cannot be made, in the core\'s words', () => {
    const file = tmp();
    fs.writeFileSync(`${file}.lock`, '1@x');
    withIo({ writeFile: failing('EACCES') as typeof fs.writeFileSync }, () => {
      expect(() => makeLock(`${file}.lock`, '2@x')).toThrow(
        `could not make the lock file of the trail file ${file} (permission denied)`,
      );
    });
  });

  it('clears only leftovers named the way writers name them', () => {
    const file = tmp();
    const folder = path.dirname(file);
    const old = new Date(Date.now() - 61_000);
    const kept = ['audit.jsonl.lock.new.important', 'audit.jsonl.lock.stale.1.XYZ', 'audit.jsonl.lock.new.1.ab.c'];
    for (const name of [...kept, 'audit.jsonl.lock.new.12.0af']) {
      fs.writeFileSync(path.join(folder, name), '1@x');
      fs.utimesSync(path.join(folder, name), old, old);
    }
    takeTrailTurn(file)?.end();
    expect(fs.readdirSync(folder).sort()).toEqual([...kept].sort());
  });

  (process.platform === 'win32' ? it.skip : it)('a turn that was not ended gives the trail a new file', () => {
    const file = tmp();
    const trail = new AuditTrail(file);
    trail.append({ action: 'a' });
    fs.chmodSync(file, 0o640);
    const slow = fs.openSync(file, 'a');
    fs.writeFileSync(`${file}.lock.turn.7.aa`, '');
    trail.append({ action: 'b' });
    expect(fs.fstatSync(slow).ino).not.toBe(fs.statSync(file).ino);
    expect(fs.statSync(file).mode & 0o777).toBe(0o640);
    fs.writeSync(slow, 'late\n');
    fs.closeSync(slow);
    trail.append({ action: 'c' });
    expect(AuditTrail.read(file).state.count).toBe(3);
    expect(fs.readdirSync(path.dirname(file))).toEqual(['audit.jsonl']);
  });

  (process.platform === 'win32' ? it.skip : it)('a trail opened while a copy is made takes what the copy holds', () => {
    const file = tmp();
    const writer = new AuditTrail(file);
    writer.append({ action: 'a' });
    const copied = fs.readFileSync(file);
    writer.append({ action: 'late' });
    const copy = `${file}.lock.copy.7.aa`;
    fs.writeFileSync(copy, copied, { mode: 0o600 });
    const real = trailFileIo.scanned;
    let reads = 0;
    trailFileIo.scanned = () => {
      reads += 1;
      if (reads === 3) fs.renameSync(copy, file);
    };
    let trail: AuditTrail;
    try {
      trail = new AuditTrail(file);
    } finally {
      trailFileIo.scanned = real;
    }
    trail.append({ action: 'b' });
    const lines = (AuditTrail.read(file).text as string).trim().split('\n');
    expect(lines.map((line) => JSON.parse(line).action)).toEqual(['a', 'b']);
  });

  (process.platform === 'win32' ? describe.skip : describe)('a copy that took seconds', () => {
    /** A trail opened with a line that a copy, still not in place, lacks. */
    function opened(end = '') {
      const file = tmp();
      const writer = new AuditTrail(file);
      writer.append({ action: 'a' });
      const first = fs.readFileSync(file);
      writer.append({ action: 'b' });
      const copied = fs.readFileSync(file);
      writer.append({ action: 'late' });
      const copy = `${file}.lock.copy.7.aa`;
      fs.writeFileSync(copy, copied, { mode: 0o600 });
      fs.appendFileSync(file, end);
      const trail = new AuditTrail(file);
      expect(trail.state().count).toBe(3);
      return { file, copy, trail, first };
    }
    const actions = (file: string) =>
      (AuditTrail.read(file).text as string).trim().split('\n').map((line) => JSON.parse(line).action);

    it('the writer goes on', () => {
      const { file, copy, trail } = opened();
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2000);
      fs.renameSync(copy, file);
      trail.append({ action: 'c' });
      trail.append({ action: 'd' });
      expect(actions(file)).toEqual(['a', 'b', 'c', 'd']);
    });

    it('empty lines at the end do not count', () => {
      const { file, copy, trail } = opened('\n\n');
      fs.renameSync(copy, file);
      trail.append({ action: 'c' });
      expect(actions(file)).toEqual(['a', 'b', 'c']);
    });

    it.each(['changed', 'missing', 'after the first append'])('a fork is refused: %s', (fork) => {
      const { file, copy, trail, first } = opened();
      const copied = fs.readFileSync(copy);
      if (fork === 'after the first append') {
        fs.renameSync(copy, file);
        trail.append({ action: 'c' });
        fs.writeFileSync(file, copied);
      } else {
        const other = `${file}.other`;
        fs.writeFileSync(other, first, { mode: 0o600 });
        if (fork === 'changed') new AuditTrail(other).append({ action: 'other' });
        fs.rmSync(copy);
        fs.renameSync(other, file);
      }
      const before = fs.readFileSync(file);
      expect(() => trail.append({ action: 'e' })).toThrow(/does not verify.*open the trail again/);
      expect(fs.readFileSync(file).equals(before)).toBe(true);
    });
  });

  it('a lock that was taken away does not come back', () => {
    const file = tmp();
    const ended = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))']);
    fs.writeFileSync(`${file}.lock`, `${ended.stdout.toString()}@${os.hostname()}`);
    const live = `${process.ppid}@${os.hostname()}`;
    const rename = ((from: fs.PathLike, to: fs.PathLike) => {
      // Another writer cleared it and took the lock just before.
      fs.writeFileSync(from, live);
      fs.renameSync(from, to);
    }) as typeof fs.renameSync;
    withIo({ rename }, () => takeTrailTurn(file)?.end());
    expect(fs.readdirSync(path.dirname(file))).toEqual([]);
  });

  it('the case of a name does not count on a Mac and on Windows', () => {
    const real = Object.getOwnPropertyDescriptor(process, 'platform')!;
    try {
      for (const [value, end] of [['darwin', '.AB'], ['win32', '.AB'], ['linux', undefined]]) {
        Object.defineProperty(process, 'platform', { ...real, value });
        expect(nameAfter('Limits.json.AB', 'limits.JSON')).toBe(end);
        expect(nameAfter('limits.json.ab', 'limits.json')).toBe('.ab');
        expect(nameAfter('limits.jso', 'limits.json')).toBe(undefined);
      }
    } finally {
      Object.defineProperty(process, 'platform', real);
    }
  });

  it('a release tries again, then names the lock it could not delete', () => {
    const file = tmp();
    const lock = `${file}.lock`;
    let failures = 2;
    const busyRm = ((p: fs.PathLike, options?: fs.RmOptions) => {
      if (failures > 0) {
        failures -= 1;
        throw Object.assign(new Error('in use'), { code: 'EPERM' });
      }
      fs.rmSync(p, options);
    }) as typeof fs.rmSync;
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      withIo({ rm: busyRm }, () => {
        fs.writeFileSync(lock, 'me');
        releaseLock(lock, 'me');
        expect(fs.existsSync(lock)).toBe(false);
        expect(warn).not.toHaveBeenCalled();
        failures = Number.MAX_SAFE_INTEGER;
        fs.writeFileSync(lock, 'me');
        releaseLock(lock, 'me');
        expect(fs.existsSync(lock)).toBe(true);
      });
      expect(warn.mock.calls[0][0]).toContain(`the audit trail's lock file ${lock} could not be deleted`);
    } finally {
      warn.mockRestore();
    }
  }, 30_000);

  it('three writers racing for a lock left by an ended program keep one chain', async () => {
    const file = tmp();
    new AuditTrail(file).append({ action: 'first' });
    const ended = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))']);
    fs.writeFileSync(`${file}.lock`, `${ended.stdout.toString()}@${os.hostname()}`);
    const runs = ['a', 'b', 'c'].map((name) => nodeWriter(file, name, 15));
    expect(await Promise.all(runs)).toEqual([0, 0, 0]);
    const read = AuditTrail.read(file);
    expect(read.ok).toBe(true);
    expect(read.state.count).toBe(46);
    expect(fs.existsSync(`${file}.lock`)).toBe(false);
  }, 120_000);

  (pythonReady ? it : it.skip)('a Python writer and a Node writer take turns on one trail', async () => {
    const file = tmp();
    const script =
      'import sys\n' +
      'from vouch.accountability.audit_trail import AuditTrail\n' +
      'trail = AuditTrail(sys.argv[1])\n' +
      'print("ready", flush=True)\n' +
      'for i in range(40):\n' +
      '    trail.append(action="py%d" % i)\n';
    const child = spawn(python, ['-c', script, file], { env: pythonEnv, stdio: ['ignore', 'pipe', 'inherit'] });
    const done = new Promise<number>((resolve) => child.once('exit', (code) => resolve(code ?? 1)));
    await new Promise<void>((resolve) => child.stdout.once('data', () => resolve()));
    const trail = new AuditTrail(file);
    for (let i = 0; i < 40; i++) trail.append({ action: `node${i}` });
    expect(await done).toBe(0);
    const read = AuditTrail.read(file);
    expect(read.ok).toBe(true);
    expect(read.state.count).toBe(80);
  }, 120_000);

  it('clears a lock left by a program that has ended', () => {
    const file = tmp();
    const ended = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))']);
    fs.writeFileSync(`${file}.lock`, `${ended.stdout.toString()}@${os.hostname()}`);
    new AuditTrail(file).append({ action: 'a' });
    expect(AuditTrail.read(file).state.count).toBe(1);
    expect(fs.existsSync(`${file}.lock`)).toBe(false);
  });
});

describe('outcomes and limits', () => {
  it('commits and attests an outcome', () => {
    const commit = commitOutcome({
      signer: SIGNER, claim: { price: 10 }, settlement: { method: 'oracle', resolutionCriteria: 'close' },
    });
    const commitment = documentOf(commit);
    expect(verifyCommitment({ commitment, publicKey: KEY }).ok).toBe(true);
    expect(verifyCommitment({ commitment, publicKey: OTHER_KEY }).ok).toBe(false);
    expect(verifyCommitment({ commitment: commitment.replace('oracle', 'friend'), publicKey: KEY }).ok).toBe(false);

    const attestation = documentOf(
      attestOutcome({ signer: SIGNER, commitment, outcome: { price: 11 }, secret: commit.secret }),
    );
    const check = (text: string) =>
      verifyAttestation({ attestation: text, publicKey: KEY, commitment, committerPublicKey: KEY }).ok;
    expect(check(attestation)).toBe(true);
    expect(check(attestation.replace('11', '12'))).toBe(false);
    expect(() => attestOutcome({ signer: SIGNER, commitment, outcome: {}, claim: { price: 99 } })).toThrow();
  });

  it('a limited permission holds its limits', async () => {
    const link = documentOf(
      buildCapability({
        signer: SIGNER,
        to: 'did:web:helper.example',
        attenuation: { action: ['pay'] },
        caveats: [{ id: 'c1', type: 'value_ceiling', params: { field: 'amount', max: 100 } }],
        validFrom: '2026-01-01T00:00:00Z',
        now: '2026-01-01T00:00:00Z',
      }),
    );
    const ask = (text: string, amount: number) => ({
      chain: [text], context: { action: 'pay', amount }, rootIssuer: DID, now: '2026-01-01T00:10:00Z',
    });
    const key = () => MULTIKEY;
    expect((await verifyCapability(ask(link, 50), key)).ok).toBe(true);
    expect((await verifyCapability(ask(link, 101), key)).ok).toBe(false);
    expect((await verifyCapability(ask(link, 50))).ok).toBe(false);
    expect((await verifyCapability(ask(link.replace('helper.example', 'thief.example'), 50), key)).ok).toBe(false);
    expect((await verifyCapability(ask(link, 50), key, () => true)).reason).toBe('capability_revoked');
    const down = await verifyCapability(ask(link, 50), key, () => {
      throw new Error('down');
    });
    expect(down.ok).toBe(false);
  });
});
