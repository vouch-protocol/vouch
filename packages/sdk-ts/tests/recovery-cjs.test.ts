/**
 * The CommonJS build (what `require('@vouch-protocol-official/sdk')` loads)
 * finds the optional @noble/post-quantum package, so a post-quantum identity
 * can be backed up and recovered through it, with its key fully checked.
 *
 * The package is bundled with tsup into a temporary folder and driven from a
 * separate Node process.
 */

import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { afterAll, beforeAll, describe, expect, test } from 'vitest';

const SDK = path.join(__dirname, '..');
let outDir: string;

const SCRIPT = `
const crypto = require('crypto');
const sdk = require(process.argv[1]);
const jwk = JSON.stringify(crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }));
const pq = sdk.generateMLDSA44KeyPair();
const key = { id: '#key-2', alg: 'ML-DSA-44', publicKey: sdk.encodeMLDSA44Public(pq.publicKey), privateKey: pq.secretKey };
const shares = sdk.splitIdentity({ privateKeyJwk: jwk, did: 'did:web:cjs.example', additionalKeys: [key] }, { threshold: 2, shares: 3 });
const back = sdk.recoverIdentity([shares[2], shares[0]]);
// A key whose rho and tr still match but whose s1 does not: only the probe
// signature, which needs the ML-DSA package, can catch it.
const changed = new Uint8Array(pq.secretKey);
changed[200] ^= 0x02;
let probe = '';
try {
  sdk.splitIdentity({ privateKeyJwk: jwk, additionalKeys: [{ ...key, privateKey: changed }] }, { threshold: 2, shares: 2 });
} catch (e) {
  probe = e.message;
}
console.log(JSON.stringify({
  prefix: shares.every((s) => s.startsWith(sdk.RECOVERY_SHARE_PREFIX)),
  did: back.did,
  seed: JSON.parse(back.privateKeyJwk).d === JSON.parse(jwk).d,
  pq: Buffer.from(back.additionalKeys[0].privateKey).equals(Buffer.from(pq.secretKey)),
  probe,
}));
`;

beforeAll(() => {
  outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-cjs-'));
  const build = spawnSync(
    path.join(SDK, 'node_modules', '.bin', 'tsup'),
    ['src/index.ts', '--format', 'cjs', '--out-dir', outDir, '--silent'],
    { cwd: SDK, encoding: 'utf8' }
  );
  if (build.status !== 0) throw new Error(`tsup failed: ${build.stderr}${build.stdout}`);
}, 120_000);

afterAll(() => {
  if (outDir) fs.rmSync(outDir, { recursive: true, force: true });
});

describe('the CommonJS build', () => {
  test('splits and recovers a post-quantum identity, checking its key', () => {
    const bundle = path.join(outDir, 'index.js');
    expect(fs.existsSync(bundle)).toBe(true);
    const run = spawnSync(process.execPath, ['-e', SCRIPT, bundle], {
      encoding: 'utf8',
      // The bundle lives outside the package, so point Node at its packages.
      env: { ...process.env, NODE_PATH: path.join(SDK, 'node_modules') },
    });
    expect(run.stderr).toBe('');
    expect(run.status).toBe(0);
    const result = JSON.parse(run.stdout);
    expect(result).toMatchObject({ prefix: true, did: 'did:web:cjs.example', seed: true, pq: true });
    expect(result.probe).toMatch(/^saved ML-DSA-44 (private key is damaged|public key does not match its private key)$/);
  });
});
