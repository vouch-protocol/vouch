/**
 * Without the optional @noble/post-quantum package, a post-quantum request is
 * answered 501 with the Python sidecar's words (adapted to this package), and
 * an unexpected failure while signing is a bare 500 that names the error
 * without describing it.
 */

import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it, vi } from 'vitest';

vi.mock('../src/data-integrity-hybrid', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/data-integrity-hybrid')>()),
  postQuantumAvailable: () => false,
}));

let failSigning = false;
vi.mock('../src/data-integrity-portable', async (importOriginal) => {
  const real = await importOriginal<typeof import('../src/data-integrity-portable')>();
  return {
    ...real,
    buildProofPortable: (...args: Parameters<typeof real.buildProofPortable>) => {
      if (failSigning) throw new TypeError('/home/someone/secret/path: detail that must not leak');
      return real.buildProofPortable(...args);
    },
  };
});

import { decode as decodeMultikey } from '../src/multikey';
import { Sidecar } from '../src/sidecar/server';

const row = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'fixtures', 'keystore', 'python-unlocked.json'), 'utf8')
).keys[0] as { public_key: string; private_key: string };

function sidecar(log: string[] = []): Sidecar {
  return new Sidecar({
    did: 'did:web:sidecar.example',
    seed: new Uint8Array(32).fill(7),
    mldsa44: {
      publicKey: decodeMultikey(row.public_key).rawKey,
      secretKey: new Uint8Array(Buffer.from(row.private_key, 'base64')),
    },
    log: (line) => log.push(line),
  });
}

const HEADERS = { host: '127.0.0.1', 'content-type': 'application/json' };
const BODY = Buffer.from(JSON.stringify({ intent: { action: 'a', target: 't', resource: 'r' } }));

describe('without @noble/post-quantum', () => {
  it('answers a post-quantum request 501, with no install path or internal detail', () => {
    const log: string[] = [];
    const response = sidecar(log).handle('POST', '/sign/hybrid', HEADERS, BODY);
    expect(response.status).toBe(501);
    expect(response.body.toString('utf8')).toBe(
      'post-quantum signing needs the @noble/post-quantum package on the sidecar\n'
    );
    expect(JSON.parse(log[0])).toMatchObject({ msg: 'refused', status: 501 });
  });

  it('still signs the classical form', () => {
    expect(sidecar().handle('POST', '/sign', HEADERS, BODY).status).toBe(200);
  });

  it('answers an unexpected signing failure 500 with the error name only', () => {
    failSigning = true;
    try {
      const log: string[] = [];
      const response = sidecar(log).handle('POST', '/sign', HEADERS, BODY);
      expect(response.status).toBe(500);
      expect(response.body.toString('utf8')).toBe('internal error: TypeError\n');
      expect(log.join('\n')).not.toContain('secret');
    } finally {
      failSigning = false;
    }
  });
});
