import { readFileSync } from 'node:fs';
import { type AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

import * as ed25519 from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { createSidecarServer } from '../src/sidecar/server';
import { buildProofPortable, verifyProofPortable } from '../src/data-integrity-portable';

// @noble/ed25519 v3 sync APIs need sha512 wired in (same as the SDK does).
(ed25519 as { hashes: { sha512?: (m: Uint8Array) => Uint8Array } }).hashes.sha512 = sha512;

const __dirname = dirname(fileURLToPath(import.meta.url));
const VECTOR_PATH = resolve(
  __dirname,
  '../../../test-vectors/data-integrity-eddsa-jcs-2022/vector.json'
);

interface InteropVector {
  ed25519: { seed_b64: string };
  verificationMethod: string;
  created: string;
  unsigned_credential: Record<string, unknown>;
  proofValue: string;
}

const vector: InteropVector = JSON.parse(readFileSync(VECTOR_PATH, 'utf8'));
const seed = new Uint8Array(Buffer.from(vector.ed25519.seed_b64, 'base64'));
const publicKey = ed25519.getPublicKey(seed);
const DID = 'did:web:test.example.com';

let server: ReturnType<typeof createSidecarServer>;
let baseUrl: string;

beforeAll(async () => {
  server = createSidecarServer({ did: DID, seed });
  await new Promise<void>((res) => server.listen(0, '127.0.0.1', res));
  const { port } = server.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${port}`;
});

afterAll(async () => {
  await new Promise<void>((res, rej) =>
    server.close((err) => (err ? rej(err) : res()))
  );
});

async function postSign(body: unknown): Promise<Response> {
  return fetch(`${baseUrl}/sign`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

describe('TS sidecar eddsa-jcs-2022 interop', () => {
  it('signs with the primitive that reproduces the shared vector proofValue EXACTLY', () => {
    const proof = buildProofPortable(vector.unsigned_credential, {
      rawPrivateKey: seed,
      verificationMethod: vector.verificationMethod,
      created: new Date(vector.created),
    });
    expect(proof.proofValue).toBe(vector.proofValue);
  });

  it('round-trips an intent-built credential that verifies', async () => {
    const resp = await postSign({
      intent: {
        action: 'read_database',
        target: 'users_table',
        resource: 'https://api.example.com/v1/users',
      },
    });
    expect(resp.status).toBe(200);
    expect(resp.headers.get('content-type')).toContain('application/json');
    const signed = (await resp.json()) as Record<string, unknown>;
    const proof = signed.proof as { type: string; cryptosuite: string };
    expect(proof.type).toBe('DataIntegrityProof');
    expect(proof.cryptosuite).toBe('eddsa-jcs-2022');
    expect(signed.issuer).toBe(DID);
    expect(verifyProofPortable(signed, publicKey)).toBe(true);
  });

  it('builds the credential itself: a caller-built credential is not signed', async () => {
    const resp = await postSign({
      credential: vector.unsigned_credential,
      created: vector.created,
    });
    expect(resp.status).toBe(400);
    expect(await resp.text()).toBe('the request needs an intent with action, target and resource\n');
  });

  it('uses its own clock: caller-chosen dates are not read', async () => {
    const before = Date.now() - 2000;
    const resp = await postSign({
      intent: { action: 'a', target: 't', resource: 'r' },
      validFrom: '2020-01-01T00:00:00Z',
      created: '2020-01-01T00:00:00Z',
    });
    const signed = (await resp.json()) as { validFrom: string; proof: { created: string } };
    expect(Date.parse(signed.validFrom)).toBeGreaterThanOrEqual(before);
    expect(signed.proof.created).toBe(signed.validFrom);
  });

  it('/health reports operational', async () => {
    const resp = await fetch(`${baseUrl}/health`);
    expect(resp.status).toBe(200);
    const body = (await resp.json()) as Record<string, unknown>;
    expect(body).toEqual({
      status: 'operational',
      ready: true,
      mode: 'standard',
      did: DID,
      key: 'keystore',
      hybrid: false,
      postQuantumKey: 'none',
      defaultValiditySeconds: 300,
      maxValiditySeconds: 3600,
      lastSignedAt: expect.any(String),
    });
  });
});
