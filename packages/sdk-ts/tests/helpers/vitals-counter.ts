/**
 * A Python vitals service counting one job store, for tests that put
 * TypeScript guards (and a Python guard) on one card. See vitals_counter.py.
 */
import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as readline from 'node:readline';

const REPO = path.resolve(__dirname, '..', '..', '..', '..');
const SCRIPT = path.join(__dirname, 'vitals_counter.py');
export const PYTHON = process.env.VOUCH_PYTHON ?? 'python3';

function pythonEnv(home: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, PYTHONPATH: REPO, HOME: home, VOUCH_DIR: path.join(home, '.vouch') };
  for (const name of ['VOUCH_KEY', 'VOUCH_DID', 'VOUCH_GRANT', 'VOUCH_POLICY']) delete env[name];
  return env;
}

/** True when this machine's Python can run a vitals counter (vouch with its vitals extra). */
export const pythonVitalsReady =
  spawnSync(PYTHON, ['-c', 'import uvicorn, vouch.servers.vitals.count, vouch.job.vitals'], {
    env: pythonEnv(os.tmpdir()),
    stdio: 'ignore',
  }).status === 0;

export interface PythonVitals {
  url: string;
  vitals: string;
  storeId: string;
  /** The service's ML-DSA key, or null when it signs with one key. */
  mldsa: string | null;
  /** Send one command and read its answer. */
  send(command: Record<string, unknown>): Promise<Record<string, unknown>>;
  close(): Promise<void>;
}

/**
 * Start a Python vitals service that trusts `owner` and counts one store in
 * memory. With `bothSignatures` it asks for both on every call, and `owner` is
 * the owner's agent line.
 */
export async function startPythonVitals(owner: string, bothSignatures = false): Promise<PythonVitals> {
  if (pythonVitalsMissing !== undefined) throw new Error(pythonVitalsMissing);
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-vitals-home-'));
  const child: ChildProcessWithoutNullStreams = spawn(PYTHON, [SCRIPT, owner, ...(bothSignatures ? ['--both-signatures'] : [])], { env: pythonEnv(home) });
  let stderr = '';
  child.stderr.on('data', (chunk) => {
    stderr += String(chunk);
  });
  const lines = readline.createInterface({ input: child.stdout });
  const waiting: ((line: string) => void)[] = [];
  const ready: string[] = [];
  lines.on('line', (line) => {
    const next = waiting.shift();
    if (next) next(line);
    else ready.push(line);
  });
  const readLine = () =>
    new Promise<string>((resolve, reject) => {
      const held = ready.shift();
      if (held !== undefined) return resolve(held);
      const timer = setTimeout(() => reject(new Error(`the Python vitals service said nothing: ${stderr}`)), 60_000);
      waiting.push((line) => {
        clearTimeout(timer);
        resolve(line);
      });
    });
  const started = JSON.parse(await readLine()) as { url: string; vitals: string; storeId: string; mldsa: string | null };
  let queue: Promise<unknown> = Promise.resolve();
  const send = (command: Record<string, unknown>) => {
    const next = queue.then(async () => {
      child.stdin.write(`${JSON.stringify(command)}\n`);
      return JSON.parse(await readLine()) as Record<string, unknown>;
    });
    queue = next.catch(() => undefined);
    return next;
  };
  const close = async () => {
    child.stdin.end();
    await new Promise<void>((resolve) => {
      if (child.exitCode !== null) return resolve();
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        resolve();
      }, 15_000);
      child.once('exit', () => {
        clearTimeout(timer);
        resolve();
      });
    });
    fs.rmSync(home, { recursive: true, force: true });
  };
  return { ...started, send, close };
}

/**
 * On CI the Python counter must be there (the workflow installs
 * `pip install -e ".[vitals]"`), so the tests that need it fail there
 * instead of skipping. Elsewhere they skip when it is missing.
 */
export const mustHavePythonVitals = process.env.CI === 'true';
export const skipPythonVitals = !pythonVitalsReady && !mustHavePythonVitals;
/** Why the tests that need the Python counter cannot run, or undefined when they can. */
export const pythonVitalsMissing = pythonVitalsReady
  ? undefined
  : `${PYTHON} cannot run a vitals counter: install the Python package with pip install -e ".[vitals]", or set VOUCH_PYTHON`;
