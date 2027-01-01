/**
 * Several Node programs share one job counter folder and race for the same
 * card's line. Exactly the card's limit runs: never more, and never fewer,
 * even when a program stops in the middle of a take and the call is sent
 * again.
 */

import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { AgentIdentity } from '../src/index';
import { checkJobCall, issueJobCard, jobCallResource, newJobIds } from '../src/job';
import { FileJobStore } from '../src/job-file';

const SDK = path.join(__dirname, '..');
const PROGRAMS = 6;
const EACH = 8;
const LIMIT = 20;

let home: string;
const saved = { VOUCH_DIR: process.env.VOUCH_DIR };

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-job-procs-'));
  fs.chmodSync(home, 0o700);
  process.env.VOUCH_DIR = path.join(home, '.vouch');
});

afterEach(() => {
  if (saved.VOUCH_DIR === undefined) delete process.env.VOUCH_DIR;
  else process.env.VOUCH_DIR = saved.VOUCH_DIR;
  fs.rmSync(home, { recursive: true, force: true });
});

/** Run a program to its end, without blocking this worker. */
const run = (command: string, args: string[], opts: { cwd?: string; env?: NodeJS.ProcessEnv } = {}) =>
  new Promise<[number | null, string, string]>((done) => {
    const child = spawn(command, args, opts);
    let out = '';
    let err = '';
    child.stdout.on('data', (chunk) => (out += String(chunk)));
    child.stderr.on('data', (chunk) => (err += String(chunk)));
    child.on('close', (code) => done([code, out, err]));
  });

// Each program waits for the start file, then takes its calls one by one.
// With "crash", it ends the moment it first makes a file in creds/, as a
// program that is killed in the middle of a take. With "after-credential", it
// ends once the credential is kept, right before the new count is written.
const TAKER = `
const fs = require('fs');
const { FileJobStore } = require(process.argv[1]);
const [storeId, folder, calls, start, crash] = process.argv.slice(2);
if (crash === 'crash') {
  const nodeFs = process.getBuiltinModule('node:fs');
  const open = nodeFs.openSync.bind(nodeFs);
  nodeFs.openSync = (file, ...rest) => {
    if (String(file).includes('/creds/')) process.exit(3);
    return open(file, ...rest);
  };
}
if (crash === 'after-credential') {
  const nodeFs = process.getBuiltinModule('node:fs');
  const open = nodeFs.openSync.bind(nodeFs);
  nodeFs.openSync = (file, ...rest) => {
    if (/[\\/]lines[\\/][0-9a-f]{64}[\\/]count\\.[0-9a-f]{16}\\.tmp$/.test(String(file))) process.exit(4);
    return open(file, ...rest);
  };
}
const store = new FileJobStore(storeId, { folder });
const mine = JSON.parse(fs.readFileSync(calls, 'utf8'));
while (!fs.existsSync(start)) {}
const answers = mine.map(({ check, args }) => store.take(check, args).answer);
process.stdout.write(JSON.stringify(answers));
`;

/** The SDK's folder store, built beside the test so this worker keeps answering Vitest. */
async function buildStore(): Promise<string> {
  const out = fs.mkdtempSync(path.join(home, 'build-'));
  const [built, , said] = await run(
    path.join(SDK, 'node_modules', '.bin', 'tsup'),
    ['src/job-file.ts', '--format', 'cjs', '--out-dir', out, '--silent'],
    { cwd: SDK },
  );
  expect(built, said).toBe(0);
  return path.join(out, 'job-file.js');
}

/**
 * A card with one line of `LIMIT` calls (of different customers, with
 * `different`), and `programs` files of `each` signed calls under it.
 */
async function callsUnderCard(programs: number, each: number, different = false) {
  const owner = await AgentIdentity.create(undefined, { persist: false });
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const store = new FileJobStore(newJobIds().storeId, { create: true });
  const body = { title: 'Look up 20 customers', endsIn: 3600, lines: [{ action: 'crm_lookup', max: LIMIT, ...(different ? { different: 'customer_id' } : {}) }] };
  const card = await issueJobCard(owner, agent.did, body as never, { storeId: store.storeId, target: 'acme-dev' });
  const cardId = String((card.credentialSubject as { intent: { resource: string } }).intent.resource).slice(4);
  const files: string[] = [];
  for (let p = 0; p < programs; p++) {
    const calls = [];
    for (let n = 0; n < each; n++) {
      const args = { customer_id: `C${p}-${n}` };
      const resource = jobCallResource(cardId, args);
      const credential = await agent.sign({ intent: { action: 'crm_lookup', target: 'acme-dev', resource }, parentCredential: card });
      const check = checkJobCall({
        credential,
        call: { action: 'crm_lookup', target: 'acme-dev', resource, arguments: args },
        storeId: store.storeId,
      });
      expect(check.kind).toBe('limited');
      calls.push({ check, args });
    }
    const file = path.join(home, `calls-${p}.json`);
    fs.writeFileSync(file, JSON.stringify(calls));
    files.push(file);
  }
  return { store, files };
}

/** Start one program for each file at the same moment; their exit codes and answers. */
async function takeAtOnce(bundle: string, store: FileJobStore, files: string[], crash = '') {
  const start = path.join(home, `start-${Date.now()}-${Math.random()}`);
  const env = { ...process.env, NODE_PATH: path.join(SDK, 'node_modules') };
  const runs = files.map((file) =>
    run(process.execPath, ['-e', TAKER, bundle, store.storeId, store.folder, file, start, crash], { env }),
  );
  setTimeout(() => fs.writeFileSync(start, ''), 300);
  return Promise.all(runs);
}

describe.runIf(process.platform !== 'win32')('programs that share one job counter', () => {
  it.each([false, true])('run exactly the limit, never more and never fewer (different: %s)', async (different) => {
    const bundle = await buildStore();
    const { store, files } = await callsUnderCard(PROGRAMS, EACH, different);
    const answers: string[] = [];
    for (const [code, said, err] of await takeAtOnce(bundle, store, files)) {
      expect([code, err]).toEqual([0, '']);
      answers.push(...(JSON.parse(said) as string[]));
    }
    expect(answers).toHaveLength(PROGRAMS * EACH);
    // Every call past the limit is refused as full, never as used already.
    expect(answers.filter((a) => a !== 'allowed' && a !== 'full')).toEqual([]);
    expect(answers.filter((a) => a === 'allowed')).toHaveLength(LIMIT);
    expect(store.read().lines.map((l) => [l.n, l.values])).toEqual([[LIMIT, different ? LIMIT : 0]]);
  }, 120_000);

  it('count a call once when its program stopped in the middle of the take and it is sent again', async () => {
    const bundle = await buildStore();
    const { store, files } = await callsUnderCard(PROGRAMS, 1);
    // Each program ends in the middle of its take, holding its lock.
    for (const [code] of await takeAtOnce(bundle, store, files, 'crash')) expect(code).toBe(3);
    // The same calls again, from new programs: each runs once and counts once.
    const answers: string[] = [];
    for (const [code, said, err] of await takeAtOnce(bundle, store, files)) {
      expect([code, err]).toEqual([0, '']);
      answers.push(...(JSON.parse(said) as string[]));
    }
    expect(answers).toEqual(Array(PROGRAMS).fill('allowed'));
    expect(store.read().lines.map((l) => l.n)).toEqual([PROGRAMS]);
  }, 120_000);

  it('count nothing when a program stopped after keeping the credential, and a new call takes the slot', async () => {
    const bundle = await buildStore();
    const { store, files } = await callsUnderCard(2 * PROGRAMS, 1);
    const [stopped, fresh] = [files.slice(0, PROGRAMS), files.slice(PROGRAMS)];
    // Each program ends after its credential is kept, before its count.
    for (const [code] of await takeAtOnce(bundle, store, stopped, 'after-credential')) expect(code).toBe(4);
    const kept = fs.readdirSync(path.join(store.folder, 'creds'));
    expect(kept).toHaveLength(PROGRAMS);
    expect(store.read().lines.map((l) => l.n)).toEqual([]);
    // The same calls again: refused as used, and nothing is counted.
    const again: string[] = [];
    for (const [code, said, err] of await takeAtOnce(bundle, store, stopped)) {
      expect([code, err]).toEqual([0, '']);
      again.push(...(JSON.parse(said) as string[]));
    }
    expect(again).toEqual(Array(PROGRAMS).fill('already_used'));
    expect(store.read().lines.map((l) => l.n)).toEqual([]);
    // New calls take the slots: each runs once and counts once.
    const answers: string[] = [];
    for (const [code, said, err] of await takeAtOnce(bundle, store, fresh)) {
      expect([code, err]).toEqual([0, '']);
      answers.push(...(JSON.parse(said) as string[]));
    }
    expect(answers).toEqual(Array(PROGRAMS).fill('allowed'));
    expect(store.read().lines.map((l) => l.n)).toEqual([PROGRAMS]);
  }, 120_000);
});
