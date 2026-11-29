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
function rawRequest(base: string, text: string | Buffer, opts: { thenEnd?: boolean } = {}): Promise<string> {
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
    // With thenEnd the client stops sending once the text is out.
    socket.write(text, () => {
      if (opts.thenEnd) socket.end();
    });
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
      // Host forms.
      ...['[::1%25lo]', '[::1]]', '[[::1]]', '[::1]:', '[::1]:123456', '[::1]:+80', '[::1', 'localhost:', 'localhost:65536',
        'localhost:65535', '[::1]:8877', '::1', 'localhost:00080', 'localhost:80:80'].map(
        (h) => `GET /health HTTP/1.1\r\nHost: ${h}\r\nConnection: close\r\n\r\n`
      ),
      // No Host, repeated headers, Transfer-Encoding, Content-Length, in that order.
      'GET /health HTTP/1.1\r\nConnection: close\r\n\r\n',
      'GET /health HTTP/1.0\r\n\r\n',
      `POST /sign HTTP/1.1\r\n${host}Content-Type: application/json\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}`,
      `POST /sign HTTP/1.1\r\n${host}Content-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}`,
      `POST /sign HTTP/1.1\r\n${host}Content-Type: application/json\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}`,
      `POST /sign HTTP/1.1\r\n${host}Content-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n`,
      `POST /sign HTTP/1.1\r\n${host}Content-Type: application/json\r\nTransfer-Encoding: identity\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}`,
      `POST /sign HTTP/1.1\r\n${host}Content-Type: application/json\r\nContent-Length: abc\r\nConnection: close\r\n\r\n`,
      `POST /sign HTTP/1.1\r\n${host}Content-Type: application/json\r\nContent-Length: -1\r\nConnection: close\r\n\r\n`,
      `POST /sign HTTP/1.1\r\n${host}Content-Type: application/json\r\nContent-Length: 00000000000000002\r\nConnection: close\r\n\r\n`,
      'POST http://x/sign HTTP/1.1\r\nContent-Type: a\r\nContent-Type: b\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n',
      `POST http://x/sign HTTP/1.1\r\n${host}Content-Type: a\r\nContent-Type: b\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n`,
      `POST http://x/sign HTTP/1.1\r\n${host}Content-Length: abc\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n`,
      `POST http://x/sign HTTP/1.1\r\n${host}Content-Length: 99999999\r\nConnection: close\r\n\r\n`,
      // Paths are compared as sent.
      ...['//sign', '/./sign', '/%73ign', '/sign/', '/sign#x', '/SIGN'].map((target) => {
        const body = JSON.stringify({ intent: INTENT });
        return `POST ${target} HTTP/1.1\r\n${host}Content-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`;
      }),
      ...['/health?x=1', '//health', '/%68ealth'].map((target) => `GET ${target} HTTP/1.1\r\n${host}Connection: close\r\n\r\n`),
      // Header values without the spaces and tabs around them.
      'POST /sign HTTP/1.1\r\nHost:  127.0.0.1 \t\r\nContent-Type: \t application/json \r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]',
      // The body: depth first, then the parse in document order, then Unicode, then the shape.
      ...[
        '[' + '['.repeat(70) + ' NaN',
        '{"a": 1, "a": ' + '['.repeat(70),
        '{"a": "\\ud800", "a": 1}',
        '{"a": 1e400, "a": 1}',
        '["\\ud800"]',
        '"\\udfff"',
        '{"intent": {"action": "a", "target": "t", "resource": "r"}, "x": "\\ud800"}',
      ].map((body) => {
        const bytes = Buffer.byteLength(body);
        return `POST /sign HTTP/1.1\r\n${host}Content-Type: application/json\r\nContent-Length: ${bytes}\r\nConnection: close\r\n\r\n${body}`;
      }),
      // Every method Node reads reaches the handler, and HEAD gets the headers only.
      ...['OPTIONS', 'TRACE', 'PROPFIND', 'PURGE', 'M-SEARCH', 'DELETE', 'HEAD'].flatMap((method) =>
        ['/health', '/sign', '/sign/hybrid', '/nowhere'].map(
          (target) => `${method} ${target} HTTP/1.1\r\n${host}Content-Length: 0\r\nConnection: close\r\n\r\n`
        )
      ),
      // CONNECT, in authority form and with a path.
      ...['127.0.0.1:443', '/sign', '/health', '/nowhere'].map(
        (target) => `CONNECT ${target} HTTP/1.1\r\n${host}Connection: close\r\n\r\n`
      ),
      // Content-Type: only spaces and tabs are taken off.
      `POST /sign HTTP/1.1\r\n${host}Content-Type:  \tapplication/json\t \r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]`,
    ];
    // A body shorter than its Content-Length, the client then stopping.
    const body = JSON.stringify({ intent: INTENT });
    for (const [text, thenEnd] of [
      [`POST /sign HTTP/1.1\r\n${host}Content-Type: application/json\r\nContent-Length: ${body.length + 9}\r\n\r\n${body}`, true],
      [`POST /sign HTTP/1.1\r\n${host}Content-Type: application/json\r\nContent-Length: 10\r\n\r\n`, true],
      // A no-break space around the media type (one byte, 0xA0, as sent).
      [Buffer.concat([Buffer.from(`POST /sign HTTP/1.1\r\n${host}Content-Type: `), Buffer.from([0xa0]), Buffer.from(`application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`)]), false],
    ] as const) {
      const [pyStatus, pyBody] = statusAndBody(await rawRequest(py.base, text, { thenEnd }));
      const [tsStatus, tsBody] = statusAndBody(await rawRequest(ts.base, text, { thenEnd }));
      const name = text.toString('latin1').split('\r\n').slice(0, 4).join(' / ');
      expect([name, tsStatus.slice(0, 3), tsBody]).toEqual([name, pyStatus.slice(0, 3), pyBody]);
      expect([name, pyStatus]).toEqual([name, expect.stringMatching(/^[1-5][0-9][0-9] /)]);
    }
    for (const text of requests) {
      const [pyStatus, pyBody] = statusAndBody(await rawRequest(py.base, text));
      const [tsStatus, tsBody] = statusAndBody(await rawRequest(ts.base, text));
      expect([text.split('\r\n')[0], tsStatus.slice(0, 3), tsBody]).toEqual([text.split('\r\n')[0], pyStatus.slice(0, 3), pyBody]);
      // Every request gets an answer, not a closed connection, and only HEAD
      // answers have no body.
      expect([text, pyStatus]).toEqual([text, expect.stringMatching(/^[1-5][0-9][0-9] /)]);
      expect([text, pyBody]).toEqual([text, text.startsWith('HEAD ') ? '' : expect.stringMatching(/./)]);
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

describe.skipIf(!ready)('the TypeScript and Python sidecars on the same key files and allow-lists', () => {
  const unlocked = fs.readFileSync(path.join(FIXTURES, 'python-unlocked.json'), 'utf8');
  const jwkText = (
    JSON.parse(fs.readFileSync(path.join(FIXTURES, 'python-identity.json'), 'utf8')) as {
      main: { private_key_jwk: string };
    }
  ).main.private_key_jwk;
  const jwk = JSON.parse(jwkText) as Record<string, string>;
  const identity = JSON.parse(unlocked) as Record<string, unknown>;
  const { public_key: _pk, ...noPublic } = identity;
  const { public_key: _pk1, keys: _keys, v: _v, ...versionOne } = identity;
  const deep = (n: number) => '['.repeat(n) + ']'.repeat(n);
  const long = '7'.repeat(4301);

  /** Ask Python the same question for each file: the DID it signs as, or why not. */
  function pythonAnswers(cases: { kind: 'key' | 'allow'; path: string; did: string }[]): string[] {
    const script = `
import json, sys
from vouch.sidecar import SidecarError, _identity_from_key_file, load_allowlist
out = []
for c in json.load(sys.stdin):
    try:
        if c["kind"] == "key":
            out.append("ok:" + _identity_from_key_file(c["path"], c["did"] or None).did)
        else:
            out.append("ok:" + ",".join(sorted(load_allowlist(c["path"], c["did"]))))
    except SidecarError as e:
        out.append("error:" + str(e))
print(json.dumps(out))
`;
    const result = spawnSync(python, ['-c', script], { env: pythonEnv, input: JSON.stringify(cases) });
    if (result.status !== 0) throw new Error(result.stderr.toString());
    return JSON.parse(result.stdout.toString()) as string[];
  }

  it('give the same answer for every key file', async () => {
    const { resolveIdentity } = await import('../src/sidecar/identity');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-keyfiles-'));
    try {
      const files: Record<string, string | object> = {
        'jwk.json': jwk,
        'x-padded.json': { ...jwk, x: jwk.x + '=' },
        'x-number.json': { ...jwk, x: 7 },
        'x-empty.json': { ...jwk, x: '' },
        'x-missing.json': { kty: 'OKP', crv: 'Ed25519', d: jwk.d },
        'd-padded.json': { ...jwk, d: jwk.d + '=' },
        'identity.json': unlocked,
        'no-public.json': noPublic,
        'public-empty.json': { ...identity, public_key: '' },
        'public-number.json': { ...identity, public_key: 7 },
        'id-number.json': { ...versionOne, id: 5 },
        'private-deep.json': { private_key: deep(65) },
        'private-long.json': { private_key: `{"n": ${long}}` },
        'private-nan.json': { private_key: '{"n": NaN}' },
        'private-number.json': { private_key: 5 },
        'private-list.json': { private_key: deep(64) },
        'file-deep.json': `{"x": ${deep(64)}}`,
        'file-long.json': `{"x": ${long}}`,
        'file-repeat.json': '{"kty": "OKP", "kty": "OKP"}',
        'file-nan.json': '{"x": NaN}',
      };
      for (const [name, content] of Object.entries(files)) {
        fs.writeFileSync(path.join(dir, name), typeof content === 'string' ? content : JSON.stringify(content), { mode: 0o600 });
      }
      // Links: a Secret volume, one that leads nowhere, a loop, one to a folder.
      fs.mkdirSync(path.join(dir, '..2026_11_28'));
      fs.copyFileSync(path.join(dir, 'identity.json'), path.join(dir, '..2026_11_28', 'key.json'));
      fs.symlinkSync('..2026_11_28', path.join(dir, '..data'));
      fs.symlinkSync(path.join('..data', 'key.json'), path.join(dir, 'secret.json'));
      fs.symlinkSync(path.join(dir, 'missing.json'), path.join(dir, 'dangling.json'));
      fs.symlinkSync(path.join(dir, 'loop.json'), path.join(dir, 'loop.json'));
      fs.symlinkSync(path.join(dir, '..2026_11_28'), path.join(dir, 'folder.json'));
      fs.symlinkSync(path.join(dir, 'loop-b.json'), path.join(dir, 'loop-a.json'));
      fs.symlinkSync(path.join(dir, 'loop-a.json'), path.join(dir, 'loop-b.json'));
      // ".." after a link: sublink leads to real/sub, so sublink/.. is real,
      // where a different identity is saved.
      fs.mkdirSync(path.join(dir, 'real', 'sub'), { recursive: true });
      fs.writeFileSync(
        path.join(dir, 'real', 'identity.json'),
        JSON.stringify({ ...versionOne, public_key: identity.public_key, id: 'did:web:far.example' })
      );
      fs.symlinkSync(path.join(dir, 'real', 'sub'), path.join(dir, 'sublink'));
      const names = [
        ...Object.keys(files),
        'secret.json',
        'dangling.json',
        'loop.json',
        'loop-a.json',
        'folder.json',
        'folder.json/',
        '..2026_11_28',
        'none.json',
        'sublink/../identity.json',
        'real/sub/../../identity.json',
        'identity.json/',
        'identity.json//',
        'secret.json/',
      ];
      // The path is passed as written: joined by hand, so ".." and "/" stay.
      const cases = names.flatMap((name) =>
        ['', 'did:web:python.example'].map((did) => ({ kind: 'key' as const, path: `${dir}/${name}`, did }))
      );
      const ours: string[] = [];
      for (const c of cases) {
        try {
          ours.push('ok:' + (await resolveIdentity({ keyPath: c.path, did: c.did })).did);
        } catch (e) {
          ours.push('error:' + (e as Error).message);
        }
      }
      const theirs = pythonAnswers(cases);
      const named = (c: { path: string }) => c.path.slice(dir.length + 1);
      expect(cases.map((c, i) => [named(c), c.did, ours[i]])).toEqual(cases.map((c, i) => [named(c), c.did, theirs[i]]));
      // Both kinds of answer are in the set, and ".." after a link found the far identity.
      expect(ours.filter((a) => a.startsWith('ok:')).length).toBeGreaterThanOrEqual(6);
      expect(ours[cases.findIndex((c) => named(c) === 'sublink/../identity.json')]).toBe('ok:did:web:far.example');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);

  it('give the same answer for every allow-list', async () => {
    const { loadAllowlist } = await import('../src/sidecar/server');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-allowlists-'));
    try {
      const ok = '"actions": [{"name": "read.file"}]';
      const lists: Record<string, string | Buffer> = {
        'plain.json': `{${ok}}`,
        'issuer.json': `{"issuer": "did:web:python.example", ${ok}}`,
        'other-issuer.json': `{"issuer": "did:web:other", ${ok}}`,
        'deep.json': `{${ok}, "x": ${deep(64)}}`,
        'deep-ok.json': `{${ok}, "x": ${deep(63)}}`,
        'deep-broken.json': '[' + '['.repeat(70) + ' NaN',
        'long.json': `{${ok}, "n": ${long}}`,
        'long-ok.json': `{${ok}, "n": ${'7'.repeat(4300)}}`,
        'nan.json': `{${ok}, "n": NaN}`,
        'infinity.json': `{${ok}, "n": -Infinity}`,
        'bom.json': `﻿{${ok}}`,
        'not-utf8.json': Buffer.from([0x7b, 0xff, 0x7d]),
        'deep-not-utf8.json': Buffer.concat([Buffer.from('['.repeat(70)), Buffer.from([0xff])]),
        'list.json': '[]',
        'names.json': '{"actions": [{"Name": "a"}, {"name": 5}, ["name", "b"], {"name": "c"}, null, {"name": ""}]}',
        'actions-object.json': '{"actions": {"name": "a"}}',
        'empty.json': '{}',
        'repeat.json': '{"actions": [{"name": "a"}], "actions": [{"name": "b"}]}',
        'issuer-null.json': `{"issuer": null, ${ok}}`,
        'issuer-empty.json': `{"issuer": "", ${ok}}`,
        'issuer-false.json': `{"issuer": false, ${ok}}`,
        'issuer-number.json': `{"issuer": 1.5, ${ok}}`,
        'issuer-object.json': `{"issuer": {"id": "did:web:python.example"}, ${ok}}`,
        'broken.json': '{',
      };
      for (const [name, content] of Object.entries(lists)) fs.writeFileSync(path.join(dir, name), content);
      const cases = [...Object.keys(lists), 'none.json'].map((name) => ({
        kind: 'allow' as const,
        path: path.join(dir, name),
        did: 'did:web:python.example',
      }));
      const ours = cases.map((c) => {
        try {
          return 'ok:' + [...loadAllowlist(c.path, c.did)].sort().join(',');
        } catch (e) {
          return 'error:' + (e as Error).message;
        }
      });
      const theirs = pythonAnswers(cases);
      expect(cases.map((c, i) => [path.basename(c.path), ours[i]])).toEqual(
        cases.map((c, i) => [path.basename(c.path), theirs[i]])
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
