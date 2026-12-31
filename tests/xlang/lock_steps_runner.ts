/**
 * The TypeScript leg of tests/test_lock_steps.py: makes one change for each
 * line it reads, and answers `ok` or `error <why>`.
 *
 *   vite-node tests/xlang/lock_steps_runner.ts <kind> <folder>
 *
 * A line is a name that no other change has. `kind` is what is changed in the
 * folder: `limits` (the limit file), `job` (the job counter), `revoked` (the
 * revoked list) or `trail` (the audit trail). With `worker <kind>` it makes one change in a worker thread
 * and ends that thread before the change is done.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import * as readline from 'readline';
import { Worker, isMainThread, parentPort } from 'worker_threads';

import { revoke } from '../../packages/sdk-ts/src/index';
import { AuditTrail } from '../../packages/sdk-ts/src/accountability';
import { type JobCheck } from '../../packages/sdk-ts/src/job';
import { FileJobStore } from '../../packages/sdk-ts/src/job-file';
import { FileLimitStore } from '../../packages/sdk-ts/src/limits/store';

const STORE = 'st_BuPEdV5hhjcrq5ANjSgY8a';
const args = process.argv.slice(2).filter((a) => a !== '--');

/** A call that counts one new customer on a line with room for many. */
function jobCheck(name: string): JobCheck {
  const file = path.join(__dirname, '../../test-vectors/job/counter.json');
  const { check } = JSON.parse(fs.readFileSync(file, 'utf8')).steps[0];
  const digest = crypto.createHash('sha256').update(name).digest('hex');
  return { ...check, credentialKey: digest, takes: [{ ...check.takes[0], limit: 1_000_000, valueDigest: digest }] };
}

/** The change that adds a name, once. */
function changer(kind: string, folder: string): (name: string) => void {
  if (kind === 'limits') {
    const store = new FileLimitStore(path.join(folder, 'limits.json'));
    return (name) => {
      for (;;) {
        const old = store.read('k');
        if (store.swap('k', old, old === null ? name : `${old},${name}`)) return;
      }
    };
  }
  if (kind === 'job') {
    const store = new FileJobStore(STORE, { folder: path.join(folder, STORE), create: true });
    return (name) => {
      const got = store.take(jobCheck(name), {}, '2026-12-28T12:05:00Z');
      if (got.answer !== 'allowed') throw new Error(JSON.stringify(got));
    };
  }
  if (kind === 'trail') {
    const trail = new AuditTrail(path.join(folder, 'audit.jsonl'));
    return (name) => {
      trail.append({ action: name });
    };
  }
  if (kind !== 'revoked') throw new Error(`no such kind: ${kind}`);
  const policy = path.join(folder, 'vouch-policy.json');
  return (name) => {
    revoke(`did:web:${name}.example`, { policy });
  };
}

async function main(): Promise<void> {
  if (args[0] === 'worker') {
    const [, kind, folder] = args;
    if (!isMainThread) {
      const add = changer(kind, folder);
      const real = process.getBuiltinModule('node:fs');
      // The new file is there, and the lock is held: stand still.
      real.renameSync = () => {
        parentPort?.postMessage('here');
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);
      };
      add('ended');
      return;
    }
    // vite-node, which runs this file, in the thread too.
    const worker = new Worker(process.argv[1], { argv: [__filename, ...args] });
    await new Promise((resolve, reject) => {
      worker.once('message', resolve);
      worker.once('error', reject);
    });
    await worker.terminate();
    console.log('ended');
    // This program goes on, so its number is still in use.
    process.stdin.resume();
    return;
  }
  const add = changer(args[0], args[1]);
  console.log('ready');
  for await (const line of readline.createInterface({ input: process.stdin })) {
    try {
      add(line.trim());
      console.log('ok');
    } catch (error) {
      console.log(`error ${String((error as Error).message).split(/\s+/).join(' ')}`);
    }
  }
}

void main();
