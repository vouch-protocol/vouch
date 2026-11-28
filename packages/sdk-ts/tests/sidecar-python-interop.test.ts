/**
 * The TypeScript sidecar and the Python sidecar (`vouch sidecar`), run as
 * separate processes on the same saved identity, publish the same keys and
 * DID document, and each verifies the credentials the other signs.
 *
 * Both run against a temporary HOME holding one identity locked with a
 * passphrase (a copy of the Python fixture), once plainly and once with
 * --hybrid. Skipped when the Python package and pqcrypto cannot be imported,
 * unless VOUCH_REQUIRE_PYTHON_INTEROP is set (as in CI), which makes a missing
 * Python a failure.
 */

import { spawn, spawnSync, type ChildProcess } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { verifyDualProof } from '../src/data-integrity-hybrid';
import { verifyProofPortable } from '../src/data-integrity-portable';
import { decode as decodeMultikey } from '../src/multikey';
import { main } from '../src/sidecar/run';

const REPO = path.resolve(__dirname, '..', '..', '..');
const FIXTURES = path.join(__dirname, 'fixtures', 'keystore');
const IDENTITY = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'python-identity.json'), 'utf8')) as {
  passphrase: string;
  main: { did: string };
};
const DID = IDENTITY.main.did;
const INTENT = { action: 'read.file', target: 'report', resource: 'https://api.example.com/r/1' };

const python = process.env.VOUCH_PYTHON ?? 'python3';
const pythonEnv = { ...process.env, PYTHONPATH: REPO };
const ready =
  spawnSync(python, ['-c', 'import vouch.sidecar, pqcrypto.sign.ml_dsa_44'], {
    env: pythonEnv,
    stdio: 'ignore',
  }).status === 0;

describe.runIf(!ready && Boolean(process.env.VOUCH_REQUIRE_PYTHON_INTEROP))('the Python interop test', () => {
  it('has the Python package it needs', () => {
    throw new Error(
      `VOUCH_REQUIRE_PYTHON_INTEROP is set, but "${python} -c 'import vouch.sidecar, pqcrypto.sign.ml_dsa_44'" ` +
      'fails: install the Python package (pip install -e . from the repository root)'
    );
  });
});

interface Running {
  base: string;
  stop: () => Promise<void>;
  /** The JSON log lines written so far. */
  log: () => string[];
}

/** Send raw request bytes and read the whole answer. */
function rawRequest(base: string, text: string): Promise<string> {
  const port = Number(new URL(base).port);
  return new Promise((resolve) => {
    const socket = net.connect(port, '127.0.0.1');
    let answer = '';
    const finish = () => {
      socket.destroy();
      resolve(answer);
    };
    socket.on('data', (d) => (answer += d.toString('utf8')));
    socket.on('end', finish);
    socket.on('error', finish);
    socket.setTimeout(5000, finish);
    socket.write(text);
  });
}

/** The status line and body of a raw answer. */
function statusAndBody(answer: string): [string, string] {
  const [head, ...rest] = answer.split('\r\n\r\n');
  return [head.split('\r\n')[0].replace(/^HTTP\/1\.[01] /, ''), rest.join('\r\n\r\n')];
}

let home: string;
const running: Running[] = [];

async function startPython(hybrid: boolean): Promise<Running> {
  const child: ChildProcess = spawn(
    python,
    ['-m', 'vouch.cli', 'sidecar', '--port', '0', ...(hybrid ? ['--hybrid'] : [])],
    {
      env: { ...pythonEnv, HOME: home, VOUCH_KEY_PASSPHRASE: IDENTITY.passphrase },
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );
  let out = '';
  let all = '';
  let err = '';
  child.stderr!.on('data', (d: Buffer) => (err += d.toString()));
  const port = await new Promise<number>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Python sidecar did not start: ${err}`)), 30_000);
    child.stdout!.on('data', (d: Buffer) => {
      out += d.toString();
      all += d.toString();
      const m = /"address": "127\.0\.0\.1:(\d+)"/.exec(out);
      if (m) {
        clearTimeout(timer);
        resolve(Number(m[1]));
      }
    });
    child.on('exit', (code) => reject(new Error(`Python sidecar exited ${code}: ${err}`)));
  });
  return {
    base: `http://127.0.0.1:${port}`,
    log: () => all.split('\n').filter(Boolean),
    stop: () =>
      new Promise<void>((resolve) => {
        child.on('exit', () => resolve());
        child.kill('SIGINT');
      }),
  };
}

async function startTypeScript(hybrid: boolean): Promise<Running> {
  const lines: string[] = [];
  let stop!: () => void;
  const stopSignal = new Promise<void>((resolve) => (stop = resolve));
  let port = 0;
  const done = main(['--port', '0', ...(hybrid ? ['--hybrid'] : [])], {
    env: { VOUCH_KEY_PASSPHRASE: IDENTITY.passphrase },
    keystoreDir: path.join(home, '.vouch', 'keys'),
    log: (line) => lines.push(line),
    stderr: (t) => {
      throw new Error(t);
    },
    stopSignal,
    onListening: (_s, p) => (port = p),
  });
  while (port === 0) await new Promise((r) => setTimeout(r, 10));
  return {
    base: `http://127.0.0.1:${port}`,
    log: () => lines,
    stop: async () => {
      stop();
      await done;
    },
  };
}

async function text(base: string, p: string): Promise<string> {
  const res = await fetch(base + p);
  expect(res.status).toBe(200);
  return res.text();
}

async function signAt(base: string, p: string): Promise<Record<string, unknown>> {
  const res = await fetch(base + p, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ intent: INTENT, validSeconds: 120 }),
  });
  expect(res.status).toBe(200);
  return (await res.json()) as Record<string, unknown>;
}

/** Ask Python to verify a credential against the given Multikeys. */
function pythonVerifies(credential: unknown, ed: string, pq?: string): boolean {
  const script = `
import json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from vouch import data_integrity, data_integrity_hybrid, multikey
job = json.load(sys.stdin)
ed = Ed25519PublicKey.from_public_bytes(multikey.decode(job["ed"])[1])
cred = job["credential"]
if isinstance(cred.get("proof"), list):
    ok = data_integrity_hybrid.verify_dual(cred, ed25519_public_key=ed, mldsa44_public_key=multikey.decode(job["pq"])[1])
else:
    ok = data_integrity.verify_proof(cred, ed)
print("ok" if ok else "bad")
`;
  const result = spawnSync(python, ['-c', script], {
    env: pythonEnv,
    input: JSON.stringify({ credential, ed, pq }),
  });
  if (result.status !== 0) throw new Error(result.stderr.toString());
  return result.stdout.toString().trim() === 'ok';
}

function edKey(multikey: string): crypto.KeyObject {
  const raw = Buffer.from(decodeMultikey(multikey).rawKey);
  return crypto.createPublicKey({
    key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]),
    format: 'der',
    type: 'spki',
  });
}

describe.skipIf(!ready)('the TypeScript and Python sidecars on one identity', () => {
  const pairs: Record<string, { py: Running; ts: Running }> = {};

  beforeAll(async () => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-interop-'));
    const keys = path.join(home, '.vouch', 'keys');
    fs.mkdirSync(keys, { recursive: true, mode: 0o700 });
    fs.copyFileSync(path.join(FIXTURES, 'python-locked.json'), path.join(keys, 'did-web-python.example.json'));
    for (const hybrid of [false, true]) {
      const pair = { py: await startPython(hybrid), ts: await startTypeScript(hybrid) };
      running.push(pair.py, pair.ts);
      pairs[hybrid ? 'hybrid' : 'plain'] = pair;
    }
  }, 90_000);

  afterAll(async () => {
    for (const r of running) await r.stop();
    if (home) fs.rmSync(home, { recursive: true, force: true });
  });

  for (const mode of ['plain', 'hybrid']) {
    it(`${mode}: /did, /pubkey, /.well-known/did.json and /health are the same bytes`, async () => {
      const { py, ts } = pairs[mode];
      for (const p of ['/did', '/pubkey', '/.well-known/did.json', '/health']) {
        expect([p, await text(ts.base, p)]).toEqual([p, await text(py.base, p)]);
      }
      const doc = JSON.parse(await text(ts.base, '/.well-known/did.json'));
      expect(doc.id).toBe(DID);
      expect(doc.verificationMethod).toHaveLength(mode === 'hybrid' ? 2 : 1);
    });
  }

  it('refuse the same malformed requests with the same answers', async () => {
    const { py, ts } = pairs.plain;
    const host = 'Host: 127.0.0.1\r\n';
    const requests = [
      `GET /health HTTP/1.1\r\n${host}Host: evil.example\r\nConnection: close\r\n\r\n`,
      `GET http://127.0.0.1/health HTTP/1.1\r\n${host}Connection: close\r\n\r\n`,
      `GET //127.0.0.1/health HTTP/1.1\r\n${host}Connection: close\r\n\r\n`,
      `POST /sign HTTP/1.1\r\n${host}Content-Type: application/json\r\nContent-Length: 2000000\r\nConnection: close\r\n\r\n{`,
      `GET /health HTTP/1.1\r\nHost: [::1]evil.example\r\nConnection: close\r\n\r\n`,
    ];
    for (const text of requests) {
      const [pyStatus, pyBody] = statusAndBody(await rawRequest(py.base, text));
      const [tsStatus, tsBody] = statusAndBody(await rawRequest(ts.base, text));
      expect([text.split('\r\n')[0], tsStatus.slice(0, 3), tsBody]).toEqual([text.split('\r\n')[0], pyStatus.slice(0, 3), pyBody]);
    }
    // And log the refusals made before answering the same way (time aside).
    await new Promise((r) => setTimeout(r, 200));
    const refused = (r: Running) =>
      r
        .log()
        .map((l) => JSON.parse(l))
        .filter((l) => l.msg === 'refused' && 'path' in l)
        .map(({ time: _time, ...rest }) => rest);
    expect(refused(ts).length).toBeGreaterThanOrEqual(3);
    expect(refused(ts)).toEqual(refused(py));
  });

  it('each verifies the classical credentials the other signs', async () => {
    const { py, ts } = pairs.plain;
    const keys = JSON.parse(await text(ts.base, '/pubkey'));
    const fromPython = await signAt(py.base, '/sign');
    const fromTypeScript = await signAt(ts.base, '/sign');
    for (const credential of [fromPython, fromTypeScript]) {
      expect((credential.proof as { cryptosuite: string }).cryptosuite).toBe('eddsa-jcs-2022');
      expect(verifyProofPortable(credential, decodeMultikey(keys.publicKeyMultibase).rawKey)).toBe(true);
      expect(pythonVerifies(credential, keys.publicKeyMultibase)).toBe(true);
    }
    // The same shape, apart from the id and the dates.
    const shape = (c: Record<string, unknown>) => ({
      ...c,
      id: undefined,
      validFrom: undefined,
      validUntil: undefined,
      proof: { ...(c.proof as object), created: undefined, proofValue: undefined },
    });
    expect(shape(fromTypeScript)).toEqual(shape(fromPython));
    // A changed credential fails in both.
    const changed = structuredClone(fromTypeScript) as { credentialSubject: { intent: { action: string } } };
    changed.credentialSubject.intent.action = 'delete.file';
    expect(pythonVerifies(changed, keys.publicKeyMultibase)).toBe(false);
  });

  it('each verifies the post-quantum credentials the other signs, with the saved key', async () => {
    for (const [mode, endpoint] of [
      ['plain', '/sign/hybrid'],
      ['hybrid', '/sign'],
    ] as const) {
      const { py, ts } = pairs[mode];
      const keys = JSON.parse(await text(ts.base, '/pubkey'));
      const pq = keys.mldsa44.publicKeyMultibase as string;
      const fromPython = await signAt(py.base, endpoint);
      const fromTypeScript = await signAt(ts.base, endpoint);
      for (const credential of [fromPython, fromTypeScript]) {
        const proofs = credential.proof as { cryptosuite: string; verificationMethod: string }[];
        expect(proofs.map((p) => p.cryptosuite)).toEqual(['eddsa-jcs-2022', 'mldsa44-jcs-2024']);
        expect(proofs[1].verificationMethod).toBe(`${DID}#key-2`);
        expect(verifyDualProof(credential, edKey(keys.publicKeyMultibase), decodeMultikey(pq).rawKey)).toBe(true);
        expect(pythonVerifies(credential, keys.publicKeyMultibase, pq)).toBe(true);
      }
    }
  }, 30_000);
});
