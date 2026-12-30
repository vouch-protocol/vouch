/**
 * Post-quantum by default (Vouch Protocol 5.0), through the public TypeScript
 * API, with the package's real defaults.
 *
 * - `sign` and `delegate` add the ML-DSA proof; a signer with no ML-DSA key
 *   refuses and says how to add one, and `postQuantum: false` opts out.
 * - Every verifier requires the post-quantum proof; `requirePostQuantum:
 *   false` opts out, but a known ML-DSA key always asks for its proof.
 * - ML-DSA-65 signs and verifies with SHA-384 in hashData (checked here
 *   independently of the core); ML-DSA-87 is refused while it is off.
 * - ML-DSA keys are written in base64url ("u"); a "z" key is refused.
 * - The level-named option names are refused with the new name.
 *
 * The shared vector test-vectors/pq-default/vector.json is replayed case by
 * case: the TypeScript verifier must give the Python reference's verdict,
 * under the defaults and with the opt-out.
 */
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import type * as net from 'net';
import * as path from 'path';

import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { describe, expect, test } from 'vitest';

import {
  AgentIdentity,
  generateDidKeyIdentity,
  generateMLDSAKeyPair,
  MLDSA44_CRYPTOSUITE_ID,
  MLDSA65_CRYPTOSUITE_ID,
  MLDSA87_CRYPTOSUITE_ID,
  REASON_PQ_KEY_NOT_BASE64URL,
  REASON_SUITE_NOT_DEFINED,
  Signer,
  SidecarClient,
  decodeMultikey,
  encodeMLDSAPublic,
  mldsaSuiteOfPublic,
  policyFromObject,
  verify,
  verifyProofSet,
} from '../src/index';
import { canonicalizeToString } from '../src/jcs';
import { b58encode, multicodecVarint } from '../src/multikey';
import { MISSING_MLDSA_KEY } from '../src/verifier';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

useRealPostQuantumDefaults();

const REPO = path.resolve(__dirname, '..', '..', '..');
const INTENT = { action: 'read', target: 'reports', resource: 'https://api.example.com/r/1' };
const REQUIRED = 'a post-quantum proof is required';
const DOES_NOT_VERIFY = 'the signature does not verify';

type Json = Record<string, unknown>;
type Proof = Json & { cryptosuite: string; proofValue: string };

const proofsOf = (credential: Json): Proof[] => [credential.proof].flat() as Proof[];
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

/** A did:key signer holding an ML-DSA key of `level`. */
async function signerWith(level: 44 | 65): Promise<{ signer: Signer; ed: string; ml: Uint8Array }> {
  const id = await generateDidKeyIdentity();
  const ml = generateMLDSAKeyPair(level);
  const signer = new Signer({ privateKey: id.privateKeyJwk, did: id.did, mldsaKey: ml });
  return { signer, ed: id.publicKeyMultikey, ml: ml.publicKey };
}

/** A did:key signer with an Ed25519 key alone. */
async function classicalSigner(): Promise<{ signer: Signer; ed: string }> {
  const id = await generateDidKeyIdentity();
  return { signer: new Signer({ privateKey: id.privateKeyJwk, did: id.did }), ed: id.publicKeyMultikey };
}

function flipOneCharacter(text: string, at: number): string {
  const c = text[at];
  return text.slice(0, at) + (c === 'A' ? 'B' : 'A') + text.slice(at + 1);
}

/** The same raw key in base58btc ("z"), as Multikeys were written before 5.0. */
function asBase58(multikey: string): string {
  const { algorithm, rawKey } = decodeMultikey(multikey);
  const code = { 'ML-DSA-44': 0x1210, 'ML-DSA-65': 0x1211 }[algorithm]!;
  return 'z' + b58encode(new Uint8Array([...multicodecVarint(code), ...rawKey]));
}

// ---------------------------------------------------------------------------
// The shared vector
// ---------------------------------------------------------------------------

interface VectorCase {
  name: string;
  now: string;
  keys: { ed25519: string; mldsa?: string | null };
  credential: Json;
  expect: { default: Json; optOut: Json };
}

const vector = JSON.parse(
  fs.readFileSync(path.join(REPO, 'test-vectors', 'pq-default', 'vector.json'), 'utf8')
) as { cases: VectorCase[] };

async function replay(c: VectorCase, optOut: boolean): Promise<Json> {
  const options: Parameters<typeof verify>[2] = { now: c.now, replayStore: false };
  if (c.keys.mldsa !== undefined && c.keys.mldsa !== null) options.mldsaPublicKey = c.keys.mldsa;
  if (optOut) options.requirePostQuantum = false;
  try {
    const outcome = await verify(copy(c.credential), c.keys.ed25519, options);
    if (outcome.reason === MISSING_MLDSA_KEY) return { error: 'missing_mldsa_key' };
    return outcome.valid ? { valid: true } : { valid: false, reason: outcome.reason };
  } catch (e) {
    return { error: (e as Error).message };
  }
}

describe('the shared post-quantum default vector', () => {
  test('holds every case the house rules name', () => {
    const names = vector.cases.map((c) => c.name);
    for (const name of [
      'ml-dsa-proof-stripped',
      'ed25519-proof-stripped',
      'ml-dsa-proof-swapped',
      'ed25519-proof-swapped',
      'wrong-ml-dsa-key',
      'tampered-document',
      'composite-suite-in-set',
      'ed25519-only-no-ml-dsa-key',
      'ed25519-only-ml-dsa-key-known',
      'level-mismatch-65-suite-44-key',
      'level-mismatch-44-suite-65-key',
      'ml-dsa-87-suite',
      'z-ml-dsa-key',
      'good-ml-dsa-65',
    ]) {
      expect(names).toContain(name);
    }
  });

  for (const c of vector.cases) {
    test(`${c.name}: the defaults give the reference's verdict`, async () => {
      expect(await replay(c, false)).toEqual(c.expect.default);
    });
    test(`${c.name}: the opt-out gives the reference's verdict`, async () => {
      expect(await replay(c, true)).toEqual(c.expect.optOut);
    });
  }
});

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

describe('signing is post-quantum by default', () => {
  test('a new identity holds an ML-DSA-44 key, and its credentials carry two proofs', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const credential = (await agent.sign(INTENT)) as unknown as Json;
    expect(proofsOf(credential).map((p) => p.cryptosuite)).toEqual(['eddsa-jcs-2022', MLDSA44_CRYPTOSUITE_ID]);
    expect((await agent.verify(credential as never)).valid).toBe(true);
  });

  test('an identity made for ML-DSA-65 signs mldsa65-jcs-2024', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false, postQuantumSuite: MLDSA65_CRYPTOSUITE_ID });
    const credential = (await agent.sign(INTENT)) as unknown as Json;
    expect(proofsOf(credential).map((p) => p.cryptosuite)).toEqual(['eddsa-jcs-2022', MLDSA65_CRYPTOSUITE_ID]);
    expect((await agent.verify(credential as never)).valid).toBe(true);
  });

  test('an identity cannot be made for ML-DSA-87 while it is off', async () => {
    await expect(
      AgentIdentity.create(undefined, { persist: false, postQuantumSuite: MLDSA87_CRYPTOSUITE_ID })
    ).rejects.toThrow(REASON_SUITE_NOT_DEFINED);
  });

  test('a signer with no ML-DSA key refuses, says how to add one, and never makes one', async () => {
    const { signer } = await classicalSigner();
    await expect(signer.sign({ intent: INTENT })).rejects.toThrow(
      `${signer.getDid()} holds no post-quantum key, so it cannot sign with one. ` +
        'Add one with `vouch init --add-post-quantum-key`, or sign with postQuantum: false.'
    );
    expect(signer.hasMLDSAKey()).toBe(false);
  });

  test('postQuantum: false signs with the Ed25519 proof alone', async () => {
    const { signer } = await classicalSigner();
    const credential = (await signer.sign({ intent: INTENT, postQuantum: false })) as unknown as Json;
    expect(proofsOf(credential).map((p) => p.cryptosuite)).toEqual(['eddsa-jcs-2022']);
  });

  test('postQuantum must be true or false', async () => {
    const { signer } = await signerWith(44);
    await expect(signer.sign({ intent: INTENT, postQuantum: 'yes' as never })).rejects.toThrow(
      'postQuantum must be true or false'
    );
  });

  test('a delegation grant carries both proofs by default', async () => {
    const parent = await AgentIdentity.create(undefined, { persist: false });
    const child = await AgentIdentity.create(undefined, { persist: false });
    const grant = (await parent.delegate({ ...INTENT, delegatee: child.did } as never)) as unknown as Json;
    expect(proofsOf(grant).map((p) => p.cryptosuite)).toEqual(['eddsa-jcs-2022', MLDSA44_CRYPTOSUITE_ID]);
  });

  test('the sidecar client asks for both proofs by default', async () => {
    const paths: string[] = [];
    const server = http.createServer((request, response) => {
      paths.push(new URL(request.url ?? '/', 'http://127.0.0.1').pathname);
      request.resume();
      request.on('end', () => {
        response.writeHead(200, { 'content-type': 'application/json' });
        response.end('{"id":"urn:x"}');
      });
    });
    await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
    try {
      const port = (server.address() as net.AddressInfo).port;
      const client = new SidecarClient({ url: `http://127.0.0.1:${port}`, token: 'tok' });
      for (const options of [undefined, {}, { postQuantum: null as unknown as boolean }, { postQuantum: false }]) {
        await client.sign({ action: 'read' }, options);
      }
    } finally {
      await new Promise<void>((done) => server.close(() => done()));
    }
    expect(paths).toEqual(['/sign/hybrid', '/sign/hybrid', '/sign/hybrid', '/sign']);
  });
});

// ---------------------------------------------------------------------------
// Verifying
// ---------------------------------------------------------------------------

describe('verifying requires the post-quantum proof by default', () => {
  test('a good proof set verifies with both keys, at each level', async () => {
    for (const level of [44, 65] as const) {
      const { signer, ed, ml } = await signerWith(level);
      const credential = (await signer.sign({ intent: INTENT })) as unknown as Json;
      expect(proofsOf(credential)[1].cryptosuite).toBe(level === 44 ? MLDSA44_CRYPTOSUITE_ID : MLDSA65_CRYPTOSUITE_ID);
      expect(mldsaSuiteOfPublic(ml)).toBe(proofsOf(credential)[1].cryptosuite);
      const outcome = await verify(credential, ed, { mldsaPublicKey: ml, replayStore: false });
      expect([level, outcome.valid, outcome.reason ?? null]).toEqual([level, true, null]);
      // The "u" Multikey works as well as the raw bytes.
      expect((await verify(credential, ed, { mldsaPublicKey: encodeMLDSAPublic(ml), replayStore: false })).valid).toBe(true);
    }
  });

  test('a did:key issuer with no ML-DSA key given is refused with the missing-key text', async () => {
    const { signer, ed } = await signerWith(44);
    const credential = await signer.sign({ intent: INTENT });
    const outcome = await verify(credential, ed, { replayStore: false });
    expect(outcome.valid).toBe(false);
    expect(outcome.reason).toBe(MISSING_MLDSA_KEY);
    expect(MISSING_MLDSA_KEY).toBe(
      'missing ML-DSA key: this credential carries an ML-DSA post-quantum proof; ' +
        "pass options.mldsaPublicKey or publish the key in the issuer's DID document " +
        '(a did:key encodes only the Ed25519 key)'
    );
  });

  test('an Ed25519-only credential: refused by default, accepted with the opt-out when no ML-DSA key is known', async () => {
    const { signer, ed } = await classicalSigner();
    const credential = await signer.sign({ intent: INTENT, postQuantum: false });
    expect(await verify(credential, ed, { replayStore: false })).toMatchObject({ valid: false, reason: REQUIRED });
    expect((await verify(credential, ed, { replayStore: false, requirePostQuantum: false })).valid).toBe(true);
  });

  test('an Ed25519-only credential is refused even with the opt-out when the ML-DSA key is known', async () => {
    const { signer, ed, ml } = await signerWith(44);
    const credential = await signer.sign({ intent: INTENT, postQuantum: false });
    for (const requirePostQuantum of [true, false]) {
      const outcome = await verify(credential, ed, { replayStore: false, requirePostQuantum, mldsaPublicKey: ml });
      expect([requirePostQuantum, outcome.valid, outcome.reason]).toEqual([requirePostQuantum, false, REQUIRED]);
    }
  });

  test('a stripped ML-DSA proof is refused, under the defaults and the opt-out', async () => {
    const { signer, ed, ml } = await signerWith(44);
    const credential = (await signer.sign({ intent: INTENT })) as unknown as Json;
    const stripped = { ...credential, proof: proofsOf(credential)[0] };
    for (const requirePostQuantum of [true, false]) {
      const outcome = await verify(stripped, ed, { replayStore: false, requirePostQuantum, mldsaPublicKey: ml });
      expect(outcome.valid).toBe(false);
    }
    expect((await verify(stripped, ed, { replayStore: false })).reason).toBe(REQUIRED);
  });

  test('a stripped Ed25519 proof is refused', async () => {
    const { signer, ed, ml } = await signerWith(44);
    const credential = (await signer.sign({ intent: INTENT })) as unknown as Json;
    for (const proof of [[proofsOf(credential)[1]], proofsOf(credential)[1]]) {
      const outcome = await verify({ ...credential, proof }, ed, { replayStore: false, mldsaPublicKey: ml });
      expect(outcome.valid).toBe(false);
    }
  });

  test('proofs swapped between two credentials of one issuer are refused', async () => {
    const { signer, ed, ml } = await signerWith(44);
    const a = (await signer.sign({ intent: INTENT })) as unknown as Json;
    const b = (await signer.sign({ intent: { ...INTENT, resource: 'https://api.example.com/r/2' } })) as unknown as Json;
    const mlSwapped = { ...a, proof: [proofsOf(a)[0], proofsOf(b)[1]] };
    const edSwapped = { ...a, proof: [proofsOf(b)[0], proofsOf(a)[1]] };
    for (const swapped of [mlSwapped, edSwapped]) {
      expect(await verify(swapped, ed, { replayStore: false, mldsaPublicKey: ml })).toMatchObject({
        valid: false,
        reason: DOES_NOT_VERIFY,
      });
    }
  });

  test('a wrong ML-DSA key, and a tampered byte, are refused', async () => {
    const { signer, ed, ml } = await signerWith(44);
    const credential = (await signer.sign({ intent: INTENT })) as unknown as Json;
    const other = generateMLDSAKeyPair(44).publicKey;
    expect(await verify(credential, ed, { replayStore: false, mldsaPublicKey: other })).toMatchObject({
      valid: false,
      reason: DOES_NOT_VERIFY,
    });
    const tampered = copy(credential);
    const ml2 = proofsOf(tampered)[1];
    ml2.proofValue = flipOneCharacter(ml2.proofValue, 100);
    expect((await verify(tampered, ed, { replayStore: false, mldsaPublicKey: ml })).valid).toBe(false);
    const changed = copy(credential);
    (changed.credentialSubject as Json).id = 'did:example:someone-else';
    expect((await verify(changed, ed, { replayStore: false, mldsaPublicKey: ml })).valid).toBe(false);
  });

  test('the suite level must equal the key level', async () => {
    const forty = await signerWith(44);
    const sixty = await signerWith(65);
    const c44 = (await forty.signer.sign({ intent: INTENT })) as unknown as Json;
    const c65 = (await sixty.signer.sign({ intent: INTENT })) as unknown as Json;
    // A 65 suite name on a 44 proof, and a 44 suite name on a 65 proof.
    const relabel = (c: Json, suite: string): Json => {
      const out = copy(c);
      proofsOf(out)[1].cryptosuite = suite;
      return out;
    };
    expect((await verify(relabel(c44, MLDSA65_CRYPTOSUITE_ID), forty.ed, { replayStore: false, mldsaPublicKey: forty.ml })).valid).toBe(false);
    expect((await verify(relabel(c65, MLDSA44_CRYPTOSUITE_ID), sixty.ed, { replayStore: false, mldsaPublicKey: sixty.ml })).valid).toBe(false);
    // A key of the other level is never used for a proof.
    expect((await verify(c44, forty.ed, { replayStore: false, mldsaPublicKey: generateMLDSAKeyPair(65).publicKey })).valid).toBe(false);
    expect((await verify(c65, sixty.ed, { replayStore: false, mldsaPublicKey: generateMLDSAKeyPair(44).publicKey })).valid).toBe(false);
  });

  test('ML-DSA-87 is refused while it is off', async () => {
    expect(() => generateMLDSAKeyPair(87)).toThrow(REASON_SUITE_NOT_DEFINED);
    const { signer, ed, ml } = await signerWith(44);
    await expect(signer.sign({ intent: INTENT, postQuantumSuites: [MLDSA87_CRYPTOSUITE_ID] })).rejects.toThrow(
      REASON_SUITE_NOT_DEFINED
    );
    const credential = copy((await signer.sign({ intent: INTENT })) as unknown as Json);
    proofsOf(credential)[1].cryptosuite = MLDSA87_CRYPTOSUITE_ID;
    expect(await verify(credential, ed, { replayStore: false, mldsaPublicKey: ml })).toMatchObject({
      valid: false,
      reason: 'a proof uses an unsupported cryptosuite',
    });
  });

  test('requirePostQuantum must be true or false', async () => {
    const { signer, ed } = await classicalSigner();
    const credential = await signer.sign({ intent: INTENT, postQuantum: false });
    await expect(verify(credential, ed, { requirePostQuantum: 'no' as never })).rejects.toThrow(
      'requirePostQuantum must be true or false'
    );
  });
});

// ---------------------------------------------------------------------------
// ML-DSA-65 hashes with SHA-384 (the W3C draft), checked without the core
// ---------------------------------------------------------------------------

describe('hashData follows the level', () => {
  /** The W3C Data Integrity JCS hashData, built here with node's own hash. */
  function hashData(credential: Json, proof: Proof, hash: 'sha256' | 'sha384'): Uint8Array {
    const { proof: _dropped, ...document } = credential;
    const { proofValue: _value, ...config } = proof;
    const proofConfig: Json = { ...config };
    if (document['@context'] !== undefined) proofConfig['@context'] = document['@context'];
    const h = (value: Json) => crypto.createHash(hash).update(canonicalizeToString(value), 'utf8').digest();
    return new Uint8Array(Buffer.concat([h(proofConfig), h(document)]));
  }

  const signature = (proofValue: string) => new Uint8Array(Buffer.from(proofValue.slice(1), 'base64url'));

  test('mldsa44-jcs-2024 signs SHA-256 hashData', async () => {
    const { signer, ml } = await signerWith(44);
    const credential = (await signer.sign({ intent: INTENT })) as unknown as Json;
    const proof = proofsOf(credential)[1];
    expect(proof.proofValue.startsWith('u')).toBe(true);
    expect(ml_dsa44.verify(ml, hashData(credential, proof, 'sha256'), signature(proof.proofValue))).toBe(true);
    expect(ml_dsa44.verify(ml, hashData(credential, proof, 'sha384'), signature(proof.proofValue))).toBe(false);
  });

  test('mldsa65-jcs-2024 signs SHA-384 hashData', async () => {
    const { signer, ml } = await signerWith(65);
    const credential = (await signer.sign({ intent: INTENT })) as unknown as Json;
    const proof = proofsOf(credential)[1];
    expect(signature(proof.proofValue).length).toBe(3309);
    expect(ml_dsa65.verify(ml, hashData(credential, proof, 'sha384'), signature(proof.proofValue))).toBe(true);
    expect(ml_dsa65.verify(ml, hashData(credential, proof, 'sha256'), signature(proof.proofValue))).toBe(false);
  });

  test('the good ML-DSA-65 vector credential verifies with SHA-384 hashData', () => {
    const c = vector.cases.find((x) => x.name === 'good-ml-dsa-65')!;
    const proof = proofsOf(c.credential)[1];
    const key = decodeMultikey(c.keys.mldsa!).rawKey;
    expect(ml_dsa65.verify(key, hashData(c.credential, proof, 'sha384'), signature(proof.proofValue))).toBe(true);
    const ed = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(decodeMultikey(c.keys.ed25519).rawKey).toString('base64url') },
      format: 'jwk',
    });
    expect(verifyProofSet(c.credential as never, ed, { mldsaPublicKey: key })).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Keys and names
// ---------------------------------------------------------------------------

describe('ML-DSA keys are written in base64url', () => {
  test('an ML-DSA public Multikey of each level is "u" and decodes to its level', () => {
    for (const level of [44, 65] as const) {
      const pair = generateMLDSAKeyPair(level);
      const multikey = encodeMLDSAPublic(pair.publicKey);
      expect(multikey.startsWith('u')).toBe(true);
      expect(decodeMultikey(multikey).algorithm).toBe(`ML-DSA-${level}`);
    }
  });

  test('a "z" ML-DSA key is refused with the reason', async () => {
    const multikey = encodeMLDSAPublic(generateMLDSAKeyPair(44).publicKey);
    expect(() => decodeMultikey(asBase58(multikey))).toThrow(REASON_PQ_KEY_NOT_BASE64URL);
    const { signer, ed } = await signerWith(44);
    const credential = await signer.sign({ intent: INTENT });
    const outcome = await verify(credential, ed, { replayStore: false, mldsaPublicKey: asBase58(encodeMLDSAPublic(signer.publicKeyMLDSA())) });
    expect(outcome.valid).toBe(false);
  });

  test('a policy pin: any ML-DSA level in "u", a "z" key refused with the reason', () => {
    const did = 'did:web:issuer.example';
    const ed = 'z6MknRabwQqrfvQeLAhLvEPG5LmTWucAG74TGV1qgG9jqjE4';
    for (const level of [44, 65] as const) {
      const mldsa = encodeMLDSAPublic(generateMLDSAKeyPair(level).publicKey);
      const policy = policyFromObject({ version: 1, trust: { issuers: [did], keys: { [did]: { ed25519: ed, mldsa } } } });
      expect(policy.trust.keys.get(did)?.mldsa).toBe(mldsa);
    }
    const z = asBase58(encodeMLDSAPublic(generateMLDSAKeyPair(44).publicKey));
    expect(() =>
      policyFromObject({ version: 1, trust: { issuers: [did], keys: { [did]: { ed25519: ed, mldsa: z } } } })
    ).toThrow(REASON_PQ_KEY_NOT_BASE64URL);
  });

  test('a policy file requires the post-quantum proof unless it says otherwise', () => {
    expect(policyFromObject({ version: 1 }).credential.requirePostQuantum).toBe(true);
    expect(
      policyFromObject({ version: 1, credential: { requirePostQuantum: false } }).credential.requirePostQuantum
    ).toBe(false);
  });
});

describe('the level-named options were renamed', () => {
  const key = generateMLDSAKeyPair(44);

  test('a verifier option is refused with its new name', async () => {
    const { signer, ed } = await classicalSigner();
    const credential = await signer.sign({ intent: INTENT, postQuantum: false });
    for (const [old, now] of [
      ['mldsa44PublicKey', 'mldsaPublicKey'],
      ['mldsa44KeyResolver', 'mldsaKeyResolver'],
    ]) {
      await expect(verify(credential, ed, { [old]: key.publicKey } as never)).rejects.toThrow(
        `${old} was renamed: use ${now}`
      );
    }
  });

  test('a signer option is refused with its new name', async () => {
    const id = await generateDidKeyIdentity();
    expect(() => new Signer({ privateKey: id.privateKeyJwk, did: id.did, mldsa44Key: key } as never)).toThrow(
      'mldsa44Key was renamed: use mldsaKey'
    );
    const { signer } = await signerWith(44);
    await expect(
      signer.attachProofSet({ issuer: signer.getDid() }, { mldsa44VerificationMethod: 'x' } as never)
    ).rejects.toThrow('mldsa44VerificationMethod was renamed: use mldsaVerificationMethod');
  });
});
