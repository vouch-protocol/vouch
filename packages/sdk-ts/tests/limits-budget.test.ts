import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';

import { describe, expect, it, vi } from 'vitest';

import {
  BudgetVerifier,
  FileLimitStore,
  LimitRefusedError,
  LimitStore,
  MemoryLimitStore,
  Signer,
  buildBudgetCredential,
  generateDidKeyIdentity,
  verifyMandateWithinBudget,
} from '../src';

const vector = JSON.parse(
  readFileSync(new URL('../../../test-vectors/limits/budget.json', import.meta.url), 'utf8')
);

const AGENT = 'did:example:agent';

async function budget(daily: string) {
  const identity = await generateDidKeyIdentity();
  const boss = new Signer({ privateKey: identity.privateKeyJwk, did: identity.did! });
  const credential = await buildBudgetCredential(boss, { subjectDid: AGENT, currency: 'USD', daily });
  const publicKey = await boss.getPublicKeyMultikey();
  return { boss, credential, publicKey };
}

const pay = { currency: 'USD' };
const file = () => join(mkdtempSync(join(tmpdir(), 'limits-')), 'limits.json');

describe('budgets', () => {
  it('holds the shared vectors', async () => {
    for (const scenario of vector.scenarios) {
      const store = new MemoryLimitStore();
      const verifiers = new Map<string, BudgetVerifier>();
      for (const [at, step] of scenario.steps.entries()) {
        const credential = step.credential ?? 0;
        const which = `${credential}/${step.verifier ?? 0}`;
        let verifier = verifiers.get(which);
        if (!verifier) {
          verifier = new BudgetVerifier(scenario.credentials[credential], {
            publicKey: scenario.publicKey,
            agentDid: vector.agentDid,
            store,
          });
          verifiers.set(which, verifier);
        }
        const { amount, counterparty, currency, scope, now } = step;
        const options = { counterparty, currency, scope, now };
        let got: { allowed: boolean; reasons: string[] };
        if (step.op === 'spend') got = await verifier.checkAndRecord(amount, options);
        else if (step.op === 'check') got = await verifier.checkPayment(amount, options);
        else {
          try {
            if (step.op === 'record') await verifier.recordPayment(amount, options);
            else await verifier.resetTotals({ now });
            got = { allowed: true, reasons: [] };
          } catch (error) {
            if (!(error instanceof LimitRefusedError)) throw error;
            got = { allowed: false, reasons: error.reasons };
          }
        }
        const name = `${scenario.name}, step ${at}`;
        expect(got.allowed, `${name}: ${got.reasons}`).toBe(step.allowed);
        if (step.reasons) expect(got.reasons, name).toEqual(step.reasons);
      }
    }
  });

  it('refuses an overspend and counts a replayed payment again', async () => {
    const { credential, publicKey } = await budget('100');
    const verifier = new BudgetVerifier(credential, { publicKey, agentDid: AGENT, store: new MemoryLimitStore() });
    expect((await verifier.checkAndRecord('101', pay)).reasons).toEqual(['over_daily']);
    expect((await verifier.checkAndRecord(60n, pay)).allowed).toBe(true);
    expect((await verifier.checkAndRecord('60', pay)).reasons).toEqual(['over_daily']);
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, -1, '1e3']) {
      expect((await verifier.checkAndRecord(bad, pay)).allowed).toBe(false);
    }
  });

  it('keeps a total in a file across a restart, and refuses a broken or open file', async () => {
    const { credential, publicKey } = await budget('100');
    const path = file();
    const open = () =>
      new BudgetVerifier(credential, { publicKey, agentDid: AGENT, store: new FileLimitStore(path) });
    expect((await open().checkAndRecord('60', pay)).allowed).toBe(true);
    expect((await open().checkAndRecord('60', pay)).reasons).toEqual(['over_daily']);

    if (process.platform !== 'win32') {
      chmodSync(path, 0o666);
      expect((await open().checkAndRecord('1', pay)).reasons).toEqual(['limit_store_unavailable']);
      chmodSync(path, 0o600);
    }
    writeFileSync(path, 'not a limit file');
    expect((await open().checkAndRecord('1', pay)).reasons).toEqual(['limit_store_unavailable']);
    await expect(open().recordPayment('1')).rejects.toBeInstanceOf(LimitRefusedError);
    expect(() => new FileLimitStore('limits.json')).toThrow(/full path/);
  });

  // What the core refuses is never written, so the file stays one every language reads.
  it('never writes a record the other languages could not read', () => {
    const path = file();
    const store = new FileLimitStore(path);
    expect(store.swap('c', null, '300', null)).toBe(true);
    for (const [key, text] of [
      ['note', 'x\ud800'],
      ['\udc00', 'x'],
      ['', 'x'],
      ['k', ''],
    ]) {
      expect(() => store.swap(key, null, text, null)).toThrow(/non-empty string|lone surrogate/);
    }
    expect(store.read('c')).toBe('300');
    expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual({ c: '300', 'vouch:file': expect.any(String) });
  });

  it('refuses an amount too large for the core, and never throws', async () => {
    const { credential, publicKey } = await budget('100');
    const verifier = new BudgetVerifier(credential, { publicKey, agentDid: AGENT });
    for (const amount of [-1e30, 1e30, 1e20, -1e19, 1e300, Number.MAX_VALUE, 2 ** 64]) {
      const answer = await verifier.checkAndRecord(amount, pay);
      expect(answer.allowed).toBe(false);
      expect(answer.reasons).toEqual(['amount_invalid']);
    }
    expect((await verifier.checkAndRecord(100, pay)).allowed).toBe(true);
  });

  const record = (n: number, spent: string) => JSON.stringify({ format: 1, key: 'k', n, spent });

  it('refuses a file that lost a count or went back', () => {
    const path = file();
    const put = (text: string) => {
      writeFileSync(`${path}.put`, text, { mode: 0o600 });
      renameSync(`${path}.put`, path);
    };
    const store = new FileLimitStore(path);
    expect(store.swap('k', null, record(1, '60'))).toBe(true);
    const earlier = readFileSync(path, 'utf8');
    expect(store.swap('k', record(1, '60'), record(2, '100'))).toBe(true);
    const right = readFileSync(path, 'utf8');
    const id = JSON.parse(right)['vouch:file'];
    const other = new FileLimitStore(join(dirname(path), 'other.json'));
    expect(other.swap('k', null, record(9, '0'))).toBe(true);
    for (const [text, why] of [
      ['{}', /replaced/],
      [readFileSync(other.path, 'utf8'), /replaced/],
      [earlier, /went back/],
      [JSON.stringify({ 'vouch:file': id }), /missing/],
      [JSON.stringify({ 'vouch:file': id, k: record(2, '0') }), /went back/],
    ] as const) {
      put(text);
      expect(() => new FileLimitStore(path).read('k')).toThrow(why);
      expect(() => store.swap('k', null, record(1, '0'))).toThrow(why);
      expect(readFileSync(path, 'utf8')).toBe(text);
    }
    put(right);
    expect(store.read('k')).toBe(record(2, '100'));
    // Another program moved the count on.
    put(JSON.stringify({ 'vouch:file': id, k: record(7, '100') }));
    expect(store.swap('k', record(7, '100'), record(8, '100'))).toBe(true);
  });

  it('clears the new files of other writers, and nothing else', () => {
    const path = file();
    const hex = '0123456789abcdef';
    // The second is the name that version 5.0.0 gave.
    const left = [`${path}.${process.pid}.${hex}.new`, `${path}.${hex}.new`];
    const kept = [`${path}.2147483646.${hex}.new.txt`, `${path}.x.${hex}.new`, `${path}.FEDCBA9876543210.new`];
    for (const name of [...left, ...kept]) writeFileSync(name, '');
    expect(new FileLimitStore(path).swap('k', null, 'one')).toBe(true);
    for (const name of left) expect(existsSync(name)).toBe(false);
    expect(readdirSync(dirname(path)).sort()).toEqual([path, ...kept].map((name) => basename(name)).sort());
  });

  it('writes nothing once its lock is another one', () => {
    const path = file();
    const store = new FileLimitStore(path, { waitSeconds: 0.2 });
    expect(store.swap('k', null, 'one')).toBe(true);
    const lock = join(dirname(path), '.vouch-revoked.lock');
    const fs = process.getBuiltinModule('node:fs');
    const real = fs.fsyncSync.bind(fs);
    const spy = vi.spyOn(fs, 'fsyncSync').mockImplementation((fd) => {
      writeFileSync(lock, 'another@change\n');
      return real(fd);
    });
    try {
      // On a slow machine the wait can be over before it looks at the lock again.
      expect(() => store.swap('k', 'one', 'two')).toThrow(
        /(locked\. Nothing was changed|took over the lock .* so it was not changed)\. Try again/,
      );
    } finally {
      spy.mockRestore();
    }
    expect(store.read('k')).toBe('one');
    expect(readFileSync(lock, 'utf8')).toBe('another@change\n');
    expect(readdirSync(dirname(path)).sort()).toEqual(['.vouch-revoked.lock', 'limits.json']);
  });

  it('names an SQLite database and says what to do', () => {
    const path = file();
    const database = Buffer.concat([Buffer.from('SQLite format 3\0'), Buffer.alloc(100, 0xff)]);
    writeFileSync(path, database, { mode: 0o600 });
    const store = new FileLimitStore(path);
    expect(() => store.read('k')).toThrow(/is an SQLite database.*starts again at zero/);
    expect(() => store.swap('k', null, 'one')).toThrow(/is an SQLite database/);
    expect(readFileSync(path)).toEqual(database);
  });

  it('says a folder in the place of the file is not a file, as the core says', () => {
    const folder = dirname(file());
    mkdirSync(join(folder, 'limits.json'));
    expect(() => new FileLimitStore(join(folder, 'limits.json')).read('k')).toThrow(/the limit file is not a file/);
  });

  // Another program holds the folder: a change waits as long as it was told,
  // then fails and writes nothing.
  it('waits for a held file as long as it is told', () => {
    const path = file();
    for (const bad of [-1, 86_401, Number.NaN, '10' as unknown as number]) {
      expect(() => new FileLimitStore(path, { waitSeconds: bad })).toThrow(/waitSeconds/);
    }
    const quick = new FileLimitStore(path, { waitSeconds: 0.2 });
    expect(quick.waitSeconds).toBe(0.2);
    expect(quick.swap('k', null, 'one', null)).toBe(true);
    const held = join(dirname(path), '.vouch-revoked.lock');
    writeFileSync(held, 'held');
    const started = Date.now();
    expect(() => quick.swap('k', 'one', 'two', null)).toThrow(/locked/);
    expect(Date.now() - started).toBeLessThan(5_000);
    rmSync(held);
    expect(quick.swap('k', 'one', 'two', null)).toBe(true);
  });

  it.skipIf(process.platform === 'win32')(
    'refuses a limit file in a folder other users may change, or one that is no file',
    async () => {
      const { credential, publicKey } = await budget('100');
      const folder = mkdtempSync(join(tmpdir(), 'limits-'));
      const path = join(folder, 'limits.json');
      const open = () => new BudgetVerifier(credential, { publicKey, agentDid: AGENT, store: new FileLimitStore(path) });
      expect((await open().checkAndRecord('60', pay)).allowed).toBe(true);
      // Another user could take the file away, and the total would start at zero.
      chmodSync(folder, 0o777);
      try {
        expect((await open().checkAndRecord('60', pay)).reasons).toEqual(['limit_store_unavailable']);
        expect(() => new FileLimitStore(path).read('k')).toThrow(/folder/);
      } finally {
        chmodSync(folder, 0o700);
      }
      // A pipe in its place would make every read wait for good.
      const pipe = join(folder, 'pipe.json');
      execFileSync('mkfifo', [pipe]);
      expect(() => new FileLimitStore(pipe).read('k')).toThrow(/not a file/);
    },
  );

  it.skipIf(process.platform === 'win32')(
    'refuses a file that went away, and a folder higher up that others may change',
    async () => {
      const { credential, publicKey } = await budget('100');
      const top = mkdtempSync(join(tmpdir(), 'limits-'));
      const folder = join(top, 'mine');
      mkdirSync(folder, { mode: 0o700 });
      const path = join(folder, 'limits.json');
      const open = () => new BudgetVerifier(credential, { publicKey, agentDid: AGENT, store: new FileLimitStore(path) });
      expect((await open().checkAndRecord('60', pay)).allowed).toBe(true);
      chmodSync(top, 0o777);
      try {
        expect(() => new FileLimitStore(path).read('k')).toThrow(/above the limit file/);
      } finally {
        chmodSync(top, 0o700);
      }
      rmSync(path);
      expect((await open().checkAndRecord('60', pay)).reasons).toEqual(['limit_store_unavailable']);
      expect(existsSync(path)).toBe(false);
    },
  );

  it.skipIf(process.platform === 'win32')(
    'refuses a link or another folder put in place of the one it used',
    async () => {
      const top = mkdtempSync(join(tmpdir(), 'limits-'));
      const folder = join(top, 'mine');
      mkdirSync(folder, { mode: 0o700 });
      const path = join(folder, 'limits.json');
      expect(new FileLimitStore(path).swap('k', null, 'one')).toBe(true);
      const aside = join(folder, 'aside');
      renameSync(path, aside);
      symlinkSync(aside, path);
      expect(() => new FileLimitStore(path).read('k')).toThrow();
      rmSync(path);
      renameSync(aside, path);
      expect(new FileLimitStore(path).read('k')).toBe('one');
      renameSync(folder, join(top, 'old'));
      mkdirSync(folder, { mode: 0o700 });
      copyFileSync(join(top, 'old', 'limits.json'), path);
      expect(() => new FileLimitStore(path).read('k')).toThrow(/not the one this program used/);
      expect(() => new FileLimitStore(path).swap('k', 'one', 'two')).toThrow(/not the one this program used/);
    },
  );

  it.skipIf(process.platform === 'win32')(
    'refuses a link under a folder others may change',
    () => {
      const top = mkdtempSync(join(tmpdir(), 'limits-'));
      const [safe, open] = [join(top, 'safe'), join(top, 'open')];
      const mine = join(open, 'mine');
      mkdirSync(safe, { mode: 0o700 });
      mkdirSync(mine, { mode: 0o700, recursive: true });
      chmodSync(open, 0o700);
      const path = join(mine, 'limits.json');
      symlinkSync(join(safe, 'limits.json'), path);
      expect(new FileLimitStore(path).swap('k', null, 'one')).toBe(true);
      // Whoever may rename mine could put another folder there, with a link to a file not there yet.
      chmodSync(open, 0o777);
      try {
        expect(() => new FileLimitStore(path).read('k')).toThrow(/above the limit file/);
        // With the sticky bit only the owner may rename it, as in /tmp.
        chmodSync(open, 0o1777);
        expect(new FileLimitStore(path).read('k')).toBe('one');
      } finally {
        chmodSync(open, 0o700);
      }
    },
  );

  it('refuses when the store throws or does not say true', async () => {
    const { credential, publicKey } = await budget('100');
    const down: LimitStore = {
      read: () => {
        throw new Error('down');
      },
      swap: () => true,
    };
    const vague: LimitStore = { read: () => null, swap: () => 'yes' as unknown as boolean };
    const busy: LimitStore = { read: () => null, swap: () => false };
    for (const [store, reason] of [
      [down, 'limit_store_unavailable'],
      [vague, 'limit_store_unavailable'],
      [busy, 'limit_store_busy'],
    ] as const) {
      const verifier = new BudgetVerifier(credential, { publicKey, agentDid: AGENT, store });
      expect((await verifier.checkAndRecord('1', pay)).reasons).toEqual([reason]);
    }
  });

  it('never lets two spends at once pass the limit together', async () => {
    const { credential, publicKey } = await budget('100');
    for (const store of [new MemoryLimitStore(), new FileLimitStore(file())]) {
      const open = () => new BudgetVerifier(credential, { publicKey, agentDid: AGENT, store });
      const verdicts = await Promise.all([open().checkAndRecord('60', pay), open().checkAndRecord('60', pay)]);
      expect(verdicts.filter((v) => v.allowed)).toHaveLength(1);
    }
  });

  it('never drops a live record when the memory store is full', () => {
    const store = new MemoryLimitStore({ maxRecords: 1 });
    expect(store.swap('a', null, 'one', new Date(Date.now() + 60_000))).toBe(true);
    expect(() => store.swap('b', null, 'two', null)).toThrow(/full/);
    expect(store.read('a')).toBe('one');
  });

  it('checks an outside mandate against the limits', async () => {
    const { credential, publicKey } = await budget('100');
    const options = { budgetPublicKey: publicKey, agentDid: AGENT };
    expect(verifyMandateWithinBudget(credential, { amount: '40', currency: 'USD' }, options).allowed).toBe(true);
    expect(verifyMandateWithinBudget(credential, { amount: '140', currency: 'USD' }, options).allowed).toBe(false);
  });
});
