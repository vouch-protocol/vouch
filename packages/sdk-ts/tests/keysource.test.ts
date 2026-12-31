/**
 * VOUCH_KEY and the key file, read as vouch/keys/source.py and keyfile.py
 * read them. A refusal never repeats the key.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import {
  KeyFileError,
  KeySourceError,
  Signer,
  didKeyFor,
  encodeSLHDSA128Public,
  generateSLHDSA128KeyPair,
  keyFileText,
  keySpec,
  loadPrivateKey,
  parseKeySpec,
  readKeyFile,
  signerFromVouchKey,
  verifyDualProof,
} from '../src';
import { getMlDsa } from '../src/data-integrity-hybrid';

const DID = 'did:web:agent.example.com';
const SEED = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
// What vouch.keys.keyfile.dumps writes for SEED (Ed25519 only).
const PYTHON_TEXT =
  '{\n  "id": "did:web:agent.example.com",\n  "verificationMethod": [\n    {\n      "id": "did:web:agent.example.com#key-1",\n      "type": "Multikey",\n      "controller": "did:web:agent.example.com",\n      "publicKeyMultibase": "z6MkneMkZqwqRiU5mJzSG3kDwzt9P8C59N4NGTfBLfSGE7c7",\n      "secretKeyMultibase": "z3u2RHjyPwZWQHJNq3mNd4EZcbsHy4QMc5HFjriuXBzUG5Qs"\n    }\n  ]\n}\n';
const PYTHON_JWK_D = 'AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA';
const PYTHON_JWK_X = 'ebVWLo_mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ';

function tmp(name: string, text: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-keysource-'));
  const file = path.join(dir, name);
  fs.writeFileSync(file, text, { mode: 0o600 });
  return file;
}

function mldsaPair() {
  const kp = getMlDsa(44).keygen(new Uint8Array(32).fill(7));
  return { publicKey: kp.publicKey, secretKey: kp.secretKey };
}

describe('the key file', () => {
  test('writes the same text the Python SDK writes, and reads it back', () => {
    expect(keyFileText({ did: DID, ed25519Seed: SEED })).toBe(PYTHON_TEXT);
    const keys = readKeyFile(PYTHON_TEXT);
    expect(keys.did).toBe(DID);
    expect(Buffer.from(keys.ed25519Seed).toString('base64url')).toBe(PYTHON_JWK_D);
    expect(keys.mldsa).toBeUndefined();
  });

  test('carries the ML-DSA-44 key, and a signer signs the proof set with it', async () => {
    const pq = mldsaPair();
    const keys = readKeyFile(keyFileText({ did: DID, ed25519Seed: SEED, mldsa: pq }));
    expect(Buffer.from(keys.mldsa!.publicKey).equals(Buffer.from(pq.publicKey))).toBe(true);
    const file = tmp('key.json', keyFileText({ did: DID, ed25519Seed: SEED, mldsa: pq }));
    const signer = signerFromVouchKey({ VOUCH_KEY: file })!;
    expect(signer.getDid()).toBe(DID);
    expect(Buffer.from(signer.publicKeyMLDSA()).equals(Buffer.from(pq.publicKey))).toBe(true);
    const cred = await signer.attachProofSet({ '@context': ['https://www.w3.org/ns/credentials/v2'], type: ['VerifiableCredential'], issuer: DID, credentialSubject: { id: DID } });
    const { createPublicKey } = await import('crypto');
    const ed = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: PYTHON_JWK_X }, format: 'jwk' });
    expect(verifyDualProof(cred, ed, pq.publicKey)).toBe(true);
  });

  const base = () => JSON.parse(PYTHON_TEXT) as { id: string; verificationMethod: Array<Record<string, string>> };
  const cases: Array<[string, () => unknown, RegExp]> = [
    ['an older JWK file', () => ({ kty: 'OKP', crv: 'Ed25519', d: PYTHON_JWK_D, x: PYTHON_JWK_X }), /older key file/],
    ['an unknown top member', () => ({ ...base(), extra: 1 }), /unknown member 'extra'/],
    ['no DID', () => ({ ...base(), id: 'agent' }), /"id" is a DID/],
    ['no methods', () => ({ ...base(), verificationMethod: [] }), /list of Multikey/],
    ['a method member it does not know', () => { const b = base(); b.verificationMethod[0].note = 'x'; return b; }, /unknown member 'note'/],
    ['the wrong type', () => { const b = base(); b.verificationMethod[0].type = 'JsonWebKey'; return b; }, /"type" must be "Multikey"/],
    ['another controller', () => { const b = base(); b.verificationMethod[0].controller = 'did:web:evil.example'; return b; }, /controller is not/],
    ['the Ed25519 key in slot 2', () => { const b = base(); b.verificationMethod[0].id = `${DID}#key-2`; return b; }, /must be did:web:agent.example.com#key-1/],
    ['a public half that is not its own', () => { const b = base(); b.verificationMethod[0].publicKeyMultibase = 'z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'; return b; }, /does not match its secret key/],
    ['a public key where the secret goes', () => { const b = base(); b.verificationMethod[0].secretKeyMultibase = b.verificationMethod[0].publicKeyMultibase; return b; }, /carries a public key/],
    ['two Ed25519 keys', () => { const b = base(); b.verificationMethod.push({ ...b.verificationMethod[0] }); return b; }, /two Ed25519 keys/],
    ['no Ed25519 key', () => { const b = base(); b.verificationMethod[0].secretKeyMultibase = 'zQ3s'; return b; }, /secretKeyMultibase/],
  ];
  test.each(cases)('refuses %s', (_name, make, why) => {
    expect(() => readKeyFile(JSON.stringify(make()))).toThrow(why);
    expect(() => readKeyFile(JSON.stringify(make()))).toThrow(KeyFileError);
  });

  test('a key file\'s SLH-DSA key comes along too', () => {
    const slh = generateSLHDSA128KeyPair();
    const pq = mldsaPair();
    const text = keyFileText({ did: DID, ed25519Seed: SEED, mldsa: pq, slhdsa128: slh });
    expect(keyFileText(readKeyFile(text))).toBe(text);
    const signer = signerFromVouchKey({ VOUCH_KEY: text })!;
    expect(Buffer.from(signer.publicKeySLHDSA128())).toEqual(Buffer.from(slh.publicKey));
    expect(Buffer.from(signer.publicKeyMLDSA())).toEqual(Buffer.from(pq.publicKey));

    const file = () => JSON.parse(text) as { verificationMethod: Array<Record<string, string>> };
    const wrongSlot = file();
    wrongSlot.verificationMethod[2].id = `${DID}#key-2`;
    expect(() => readKeyFile(JSON.stringify(wrongSlot))).toThrow(/must be did:web:agent.example.com#key-3/);
    const twice = file();
    twice.verificationMethod.push({ ...twice.verificationMethod[2] });
    expect(() => readKeyFile(JSON.stringify(twice))).toThrow(/two SLH-DSA keys/);
    const other = file();
    other.verificationMethod[2].publicKeyMultibase = encodeSLHDSA128Public(generateSLHDSA128KeyPair().publicKey);
    expect(() => readKeyFile(JSON.stringify(other))).toThrow(/does not match its secret key/);
  });

  test('refuses repeated members and a mismatched ML-DSA-44 key', () => {
    const repeated = PYTHON_TEXT.replace('"id": "did:web:agent.example.com",', '"id": "did:web:agent.example.com", "id": "did:web:evil.example",');
    expect(() => readKeyFile(repeated)).toThrow(KeyFileError);
    const a = mldsaPair();
    const other = getMlDsa(44).keygen(new Uint8Array(32).fill(9));
    const text = keyFileText({ did: DID, ed25519Seed: SEED, mldsa: a }).replace(
      JSON.parse(keyFileText({ did: DID, ed25519Seed: SEED, mldsa: a })).verificationMethod[1].secretKeyMultibase,
      JSON.parse(keyFileText({ did: DID, ed25519Seed: SEED, mldsa: { publicKey: other.publicKey, secretKey: other.secretKey } })).verificationMethod[1].secretKeyMultibase,
    );
    expect(() => readKeyFile(text)).toThrow(/does not match its secret key/);
  });
});

describe('VOUCH_KEY', () => {
  test('the forms it takes', () => {
    expect(parseKeySpec('ephemeral')).toEqual({ kind: 'ephemeral', value: '' });
    expect(parseKeySpec('ephemeral:a.example')).toEqual({ kind: 'ephemeral', value: 'a.example' });
    expect(parseKeySpec('kms:aws:arn:aws:kms:k')).toEqual({ kind: 'kms', value: 'aws:arn:aws:kms:k' });
    expect(parseKeySpec('/some/key.json')).toEqual({ kind: 'file', value: '/some/key.json' });
    expect(parseKeySpec('~/k.json').value).toBe(path.join(os.homedir(), 'k.json'));
    expect(parseKeySpec('z3u2RHjyPwZWQHJNq3mNd4EZcbsHy4QMc5HFjriuXBzUG5Qs').kind).toBe('inline');
  });

  test.each([
    ['', /is empty/],
    ['ephemeral:', /needs a domain/],
    ['keyring:alice', /keyring:<did> was removed:/],
    ['keyring:did:web:a.example', /keyring:<did> was removed:/],
    ['kms:azure:k', /kms:aws/],
    ['{not json', /not valid JSON/],
    ['{"kty":"OKP"}', /neither a private JWK nor a key file/],
    ['zNotAKey', /not a private Ed25519 Multikey/],
  ])('refuses %p', (value, why) => {
    expect(() => parseKeySpec(value)).toThrow(why);
  });

  test.each(['a'.repeat(64), 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlq', '-----BEGIN PRIVATE KEY-----\nMC4\n-----END'])(
    'raw key material is refused without being repeated',
    (raw) => {
      let message = '';
      try {
        parseKeySpec(raw);
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message).toMatch(/looks like raw key material/);
      expect(message).not.toContain(raw.trim().slice(0, 20));
    },
  );

  test('removed settings are refused by name', () => {
    expect(() => keySpec({ VOUCH_PRIVATE_KEY: 'secret' })).toThrow(/VOUCH_PRIVATE_KEY was removed in release 4.0: use VOUCH_KEY/);
    expect(() => keySpec({ VOUCH_KEY_PASSWORD: 'x' })).toThrow(/VOUCH_KEY_PASSPHRASE/);
    expect(keySpec({})).toBeNull();
    expect(keySpec({ VOUCH_KEY: '   ' })).toBeNull();
  });

  test('a key file, a JWK file and a Multikey text file all load', () => {
    expect(loadPrivateKey({ kind: 'file', value: tmp('k.json', PYTHON_TEXT) })).toMatchObject({ did: DID });
    const jwk = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d: PYTHON_JWK_D, x: PYTHON_JWK_X });
    expect(loadPrivateKey({ kind: 'file', value: tmp('k.jwk', jwk) }).did).toBeUndefined();
    const mk = JSON.parse(PYTHON_TEXT).verificationMethod[0].secretKeyMultibase as string;
    expect(JSON.parse(loadPrivateKey({ kind: 'file', value: tmp('k.txt', mk + '\n') }).privateKeyJwk).x).toBe(PYTHON_JWK_X);
  });

  test('a missing file or a broken key file says so without echoing it', () => {
    expect(() => loadPrivateKey({ kind: 'file', value: '/nope/missing.json' })).toThrow(/cannot read the key file \(ENOENT\)/);
    const broken = PYTHON_TEXT.replace('"type": "Multikey"', '"type": "Other"');
    let message = '';
    try {
      loadPrivateKey({ kind: 'file', value: tmp('bad.json', broken) });
    } catch (error) {
      message = (error as Error).message;
      expect(error).toBeInstanceOf(KeySourceError);
    }
    expect(message).toMatch(/is not a key file/);
    expect(message).not.toContain('z3u2');
  });

  test('kms is named and refused here', () => {
    expect(() => loadPrivateKey({ kind: 'kms', value: 'aws:k' })).toThrow(/Python SDK and the sidecar/);
  });

  test('signerFromVouchKey: DID from VOUCH_DID, the key file, or the did:key', async () => {
    const file = tmp('k.json', PYTHON_TEXT);
    expect(signerFromVouchKey({ VOUCH_KEY: file })!.getDid()).toBe(DID);
    const jwk = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d: PYTHON_JWK_D, x: PYTHON_JWK_X });
    const bare = signerFromVouchKey({ VOUCH_KEY: jwk })!;
    expect(bare.getDid()).toBe(didKeyFor(jwk));
    expect(signerFromVouchKey({ VOUCH_KEY: jwk, VOUCH_DID: 'did:web:other.example' })!.getDid()).toBe('did:web:other.example');
    expect(signerFromVouchKey({})).toBeNull();
    expect(signerFromVouchKey({ VOUCH_KEY: 'ephemeral' })).toBeNull();
    const cred = await bare.sign({ intent: { action: 'read', target: 't', resource: 'r' } });
    expect(cred.issuer).toBe(didKeyFor(jwk));
  });

  test('a saved ML-DSA-44 key that does not belong together is refused by the Signer', () => {
    const a = mldsaPair();
    const b = getMlDsa(44).keygen(new Uint8Array(32).fill(3));
    const jwk = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d: PYTHON_JWK_D, x: PYTHON_JWK_X });
    expect(() => new Signer({ privateKey: jwk, did: DID, mldsaKey: { publicKey: a.publicKey, secretKey: b.secretKey } })).toThrow(/mldsaKey/);
  });
});
