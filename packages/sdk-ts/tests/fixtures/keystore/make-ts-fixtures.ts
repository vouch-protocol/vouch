/**
 * Write identity files with the TypeScript keystore, for the Python test that
 * opens them with KeyManager (tests/test_keys_ts_interop.py at the repository
 * root).
 *
 * Run from packages/sdk-ts:
 *
 *   npx vite-node tests/fixtures/keystore/make-ts-fixtures.ts
 *
 * It writes ts-unlocked.json and ts-locked.json (one identity, saved both
 * ways, with an ML-DSA-44 key in "#key-2"), ts-locked-unicode.json (a locked
 * identity whose DID holds characters outside ASCII), and ts-identity.json
 * (the values a reader must get back).
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { generateMLDSA44KeyPair } from '../../../src/data-integrity-hybrid';
import { EncryptedFileKeyStore, type StoredIdentity } from '../../../src/keystore';
import { encodeMLDSA44Public } from '../../../src/multikey';
import { generateIdentity } from '../../../src/signer';

const HERE = path.dirname(new URL(import.meta.url).pathname);
const PASSPHRASE = 'typescript fixture passphrase';
const DID = 'did:web:typescript.example';
const UNICODE_DID = 'did:web:café.example:\u{1f600}: :\u007f';

async function identity(did: string): Promise<StoredIdentity> {
  const keys = await generateIdentity();
  const pq = generateMLDSA44KeyPair();
  return {
    did,
    privateKeyJwk: keys.privateKeyJwk,
    publicKeyJwk: keys.publicKeyJwk,
    additionalKeys: [
      {
        id: '#key-2',
        alg: 'ML-DSA-44',
        publicKey: encodeMLDSA44Public(pq.publicKey),
        privateKey: pq.secretKey,
      },
    ],
  };
}

async function save(id: StoredIdentity, password: string | undefined, name: string): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-ts-fixture-'));
  const store = new EncryptedFileKeyStore({ keyDir: dir, password });
  await store.save(id);
  fs.copyFileSync(store.filename(id.did), path.join(HERE, name));
  fs.rmSync(dir, { recursive: true });
}

function summary(id: StoredIdentity): Record<string, string> {
  const jwk = JSON.parse(id.privateKeyJwk) as { d: string };
  const pq = id.additionalKeys![0];
  return {
    did: id.did,
    private_key_jwk: id.privateKeyJwk,
    public_key_jwk: id.publicKeyJwk,
    ed25519_seed_hex: Buffer.from(jwk.d, 'base64url').toString('hex'),
    mldsa44_public_key: pq.publicKey,
    mldsa44_private_key_sha256: crypto.createHash('sha256').update(pq.privateKey).digest('hex'),
  };
}

async function main(): Promise<void> {
  const main = await identity(DID);
  await save(main, undefined, 'ts-unlocked.json');
  await save(main, PASSPHRASE, 'ts-locked.json');
  const unicode = await identity(UNICODE_DID);
  await save(unicode, PASSPHRASE, 'ts-locked-unicode.json');
  fs.writeFileSync(
    path.join(HERE, 'ts-identity.json'),
    JSON.stringify({ passphrase: PASSPHRASE, main: summary(main), unicode: summary(unicode) }, null, 2) +
      '\n'
  );
}

void main();
