/**
 * The post-quantum suite vectors, read by TypeScript:
 *
 *   test-vectors/slhdsa128-jcs-2024/vector.json   SLH-DSA-SHA2-128s
 *       signatures, Multikeys, credentials, and the W3C draft's own vector
 *   test-vectors/proof-set/all-suites.json        a proof set of all three
 *       proofs
 *   test-vectors/require-suites/vector.json       the requireSuites setting
 *
 * The Rust core wrote these files. Each decision case runs through the core
 * call the verifier makes, and, where the request maps onto the public API,
 * through `Verifier.verify` itself (nothing goes to the network). The
 * primitives run through the SDK's own functions.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import {
  Guard,
  MemoryReplayStore,
  PROOF_SET_SUITES,
  REASON_REQUIRED_SUITE_MISSING,
  SLHDSA128_CRYPTOSUITE_ID,
  Signer,
  Verifier,
  decodeMultikey,
  encodeSLHDSA128Public,
  generateIdentity,
  generateSLHDSA128KeyPair,
  hashData,
  policyFromObject,
  proofSuites,
  slhdsa128PublicKey,
  slhdsa128Sign,
  slhdsa128Verify,
  verifyDualProof,
  verifyProofSet,
} from '../src';
import { core } from '../src/core';
import { didWebToUrl } from '../src/did-resolve';
import { decodeSlhDsaProofValue } from '../src/data-integrity-hybrid';
import { SLHDSA128 } from '../src/multikey';
import { generateMLDSAKeyPair } from '../src/data-integrity-hybrid';
import { REASON_PQ_KEY_NOT_BASE64URL } from '../src/multikey';

type Obj = Record<string, unknown>;
interface Case {
  name: string;
  credential?: string;
  request: Obj;
  expect: { valid?: boolean; reason?: string | null; error?: string };
}

function load(rel: string): Obj {
  const file = path.resolve(__dirname, '..', '..', '..', 'test-vectors', rel);
  return JSON.parse(fs.readFileSync(file, 'utf-8')) as Obj;
}

const b64 = (s: unknown): Uint8Array => new Uint8Array(Buffer.from(s as string, 'base64'));

const SLH = load('slhdsa128-jcs-2024/vector.json');
const ALL = load('proof-set/all-suites.json');
const REQUIRE = load('require-suites/vector.json');

/** The case through the core's decision, as the verifier calls it. */
function throughCore(c: Case, request: Obj): void {
  let answer: Obj | undefined;
  let error: string | undefined;
  try {
    answer = JSON.parse(core().verifyDecision(JSON.stringify(request))) as Obj;
  } catch (e) {
    error = e instanceof Error ? e.message : String(e);
  }
  if (c.expect.error !== undefined) {
    expect(answer, `answered ${JSON.stringify(answer)}`).toBeUndefined();
    expect(error!.includes('missing_mldsa_key')).toBe(c.expect.error === 'missing_mldsa_key');
    return;
  }
  expect(error).toBeUndefined();
  expect(answer!.valid).toBe(c.expect.valid);
  expect(answer!.reason).toBe(c.expect.reason);
}

/** The case through Verifier.verify, with documents answered from the case. */
async function throughVerifier(c: Case, request: Obj): Promise<void> {
  const documents = (request.documents ?? {}) as Record<string, Obj>;
  const byUrl = new Map(Object.entries(documents).map(([did, doc]) => [didWebToUrl(did), doc]));
  const options: Obj = {
    now: request.now,
    replayStore: false,
    fetchDidDocument: async (url: string) => {
      const doc = byUrl.get(url);
      if (!doc) throw new Error('not in the case');
      return JSON.parse(JSON.stringify(doc));
    },
  };
  for (const name of ['mldsaPublicKey', 'slhdsa128PublicKey', 'requireSuites']) {
    if (request[name] !== undefined) options[name] = request[name];
  }
  let result: { valid: boolean; reason?: string } | undefined;
  let thrown: unknown;
  try {
    result = await Verifier.verify(request.credential as Obj, request.publicKey as string | undefined, 30, options);
  } catch (e) {
    thrown = e;
  }
  if (c.expect.error === 'missing_mldsa_key') {
    // This SDK answers that one as a refusal with its own text.
    expect(result!.valid).toBe(false);
    expect(result!.reason).toContain('missing ML-DSA key');
    return;
  }
  if (c.expect.error !== undefined) {
    expect(result, `answered ${JSON.stringify(result)}`).toBeUndefined();
    expect(thrown).toBeDefined();
    return;
  }
  expect(thrown).toBeUndefined();
  expect(result!.valid).toBe(c.expect.valid);
  if (c.expect.valid === false) expect(result!.reason).toBe(c.expect.reason);
}

function decisionCases(label: string, cases: Case[], requestOf: (c: Case) => Obj): void {
  describe(`${label}, through the core`, () => {
    for (const c of cases) test(c.name, () => throughCore(c, requestOf(c)));
  });
  describe(`${label}, through Verifier.verify`, () => {
    for (const c of cases) test(c.name, () => throughVerifier(c, requestOf(c)));
  });
}

// SLH-DSA key generation and signing are slow by design, so these tests get room.
const SLOW = 60_000;

describe('slhdsa128-jcs-2024 vector', () => {
  const keys = SLH.keys as Record<string, string>;
  const publicKey = b64(keys.publicKey_b64);
  const secretKey = b64(keys.secretKey_b64);

  test('the suite constants match the vector', () => {
    expect(SLH.cryptosuite).toBe(SLHDSA128_CRYPTOSUITE_ID);
    expect(SLH.sizes).toEqual({ publicKey: 32, secretKey: 64, signature: 7856 });
    expect((SLH.signatureCases as unknown[]).length).toBeGreaterThanOrEqual(10);
    expect((SLH.credentialCases as unknown[]).length).toBeGreaterThanOrEqual(10);
  });

  for (const c of SLH.signatureCases as Array<Record<string, unknown>>) {
    test(`signature: ${c.name}`, () => {
      expect(slhdsa128Verify(b64(c.publicKey_b64), b64(c.message_b64), b64(c.signature_b64))).toBe(c.valid);
    });
  }

  test('the saved key signs and its halves belong together', () => {
    expect(Buffer.from(slhdsa128PublicKey(secretKey))).toEqual(Buffer.from(publicKey));
    expect(encodeSLHDSA128Public(publicKey)).toBe(keys.publicKeyMultibase);
    const message = new TextEncoder().encode('a new message');
    const signature = slhdsa128Sign(secretKey, message);
    expect(signature.length).toBe(7856);
    expect(slhdsa128Verify(publicKey, message, signature)).toBe(true);
    expect(slhdsa128Verify(publicKey, new TextEncoder().encode('another message'), signature)).toBe(false);
    // Signing is hedged: two signatures over one message differ.
    expect(Buffer.from(slhdsa128Sign(secretKey, message)).equals(Buffer.from(signature))).toBe(false);
    // A secret key whose public half was swapped for another key's is refused.
    const spliced = new Uint8Array(secretKey);
    spliced.set(b64((SLH.otherKeys as Record<string, string>).publicKey_b64), 32);
    expect(() => slhdsa128PublicKey(spliced)).toThrow();
    expect(() => slhdsa128Sign(spliced, message)).toThrow();
    expect(() => slhdsa128PublicKey(secretKey.slice(0, 63))).toThrow();
  }, SLOW);

  test('a fresh key pair round trips', () => {
    const pair = generateSLHDSA128KeyPair();
    expect([pair.publicKey.length, pair.secretKey.length]).toEqual([32, 64]);
    const message = new Uint8Array([1, 2, 3]);
    const signature = slhdsa128Sign(pair.secretKey, message);
    expect(slhdsa128Verify(pair.publicKey, message, signature)).toBe(true);
    expect(slhdsa128Verify(publicKey, message, signature)).toBe(false);
  }, SLOW);

  for (const c of SLH.multikeyCases as Array<Record<string, unknown>>) {
    test(`multikey: ${c.name}`, () => {
      let decoded: { algorithm: string; rawKey: Uint8Array } | undefined;
      try {
        decoded = decodeMultikey(c.multikey as string);
      } catch {
        decoded = undefined;
      }
      expect(decoded !== undefined).toBe(c.valid);
      if (decoded) {
        expect(decoded.algorithm).toBe(SLHDSA128);
        expect(Buffer.from(decoded.rawKey)).toEqual(Buffer.from(publicKey));
      }
    });
  }

  test("the W3C draft's own vector verifies", () => {
    const draft = SLH.w3cDraftVector as Record<string, unknown>;
    const decoded = decodeMultikey(draft.publicKeyMultibase as string);
    expect(decoded.algorithm).toBe(SLHDSA128);
    expect(Buffer.from(decoded.rawKey).toString('hex')).toBe(draft.publicKeyHex);
    const signed = draft.signedCredential as Obj;
    const proof = { ...(signed.proof as Obj) };
    expect(proof.cryptosuite).toBe(SLHDSA128_CRYPTOSUITE_ID);
    const signature = decodeSlhDsaProofValue(proof.proofValue);
    delete proof.proofValue;
    const base: Obj = { ...signed };
    delete base.proof;
    const input = hashData(base, proof);
    expect(slhdsa128Verify(decoded.rawKey, input, signature)).toBe(true);
    const other = new Uint8Array(input);
    other[0] ^= 1;
    expect(slhdsa128Verify(decoded.rawKey, other, signature)).toBe(false);
  });
});

decisionCases('slhdsa128-jcs-2024 credential cases', SLH.credentialCases as Case[], (c) => c.request);
decisionCases('proof set of all three suites', ALL.cases as Case[], (c) => c.request);
decisionCases('requireSuites', REQUIRE.cases as Case[], (c) => ({
  ...c.request,
  credential: (REQUIRE.credentials as Record<string, Obj>)[c.credential as string],
}));

describe('proof set helpers on all three proofs', () => {
  const credential = ALL.credential as Obj;
  const raw = (name: string) => decodeMultikey(ALL[name] as string).rawKey;
  const ed = crypto.createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(raw('publicKey')).toString('base64url') },
    format: 'jwk',
  });
  const ml = raw('mldsaPublicKey');
  const slh = raw('slhdsa128PublicKey');

  test('every proof needs its key', () => {
    expect(proofSuites(credential)).toEqual(['eddsa-jcs-2022', 'mldsa44-jcs-2024', 'slhdsa128-jcs-2024']);
    expect(verifyProofSet(credential, ed, { mldsaPublicKey: ml, slhdsa128PublicKey: slh })).toBe(true);
    expect(verifyProofSet(credential, ed, { mldsaPublicKey: ml })).toBe(false);
    expect(verifyProofSet(credential, ed, { slhdsa128PublicKey: slh })).toBe(false);
    expect(verifyDualProof(credential, ed, ml)).toBe(false);
    const other = b64((SLH.otherKeys as Record<string, string>).publicKey_b64);
    expect(verifyProofSet(credential, ed, { mldsaPublicKey: ml, slhdsa128PublicKey: other })).toBe(false);
    const short = JSON.parse(JSON.stringify(credential));
    short.proof[2].proofValue = short.proof[2].proofValue.slice(0, -4);
    expect(() => verifyProofSet(short, ed, { mldsaPublicKey: ml, slhdsa128PublicKey: slh })).toThrow();
  });

  // Arrays that are and are not a proof set, through the set primitives.
  const setCases = ALL.setCases as Array<{
    name: string;
    members: string[];
    keys: string[];
    valid: boolean;
    dual: boolean;
  }>;
  test('the set cases are the full list', () => {
    expect(setCases.length).toBeGreaterThanOrEqual(20);
  });
  for (const c of setCases) {
    test(`set case: ${c.name}`, () => {
      const own = credential.proof as Obj[];
      const extra = ALL.extraProofs as Record<string, Obj>;
      const candidate = {
        ...credential,
        proof: c.members.map((m) => own.find((p) => p.cryptosuite === m) ?? extra[m]),
      };
      const keys = {
        mldsaPublicKey: c.keys.includes('mldsa44-jcs-2024') ? ml : undefined,
        slhdsa128PublicKey: c.keys.includes('slhdsa128-jcs-2024') ? slh : undefined,
      };
      expect(verifyProofSet(candidate, ed, keys)).toBe(c.valid);
      expect(verifyDualProof(candidate, ed, ml)).toBe(c.dual);
    });
  }

  test('the requireSuites reason is fixed', () => {
    expect(REQUIRE.reason).toBe(REASON_REQUIRED_SUITE_MISSING);
    expect(REQUIRE.suites).toEqual(['eddsa-jcs-2022', 'mldsa44-jcs-2024', 'slhdsa128-jcs-2024']);
    expect((REQUIRE.cases as unknown[]).length).toBeGreaterThanOrEqual(30);
  });
});

describe('a Signer with an SLH-DSA key', () => {
  const INTENT = { action: 'read', target: 'files', resource: 'https://files.example/x' };

  async function newSigner() {
    const identity = await generateIdentity('slh.example.com');
    const slh = generateSLHDSA128KeyPair();
    const signer = new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: identity.privateKeyJwk, did: identity.did!, slhdsa128SecretKey: slh.secretKey });
    return { signer, slh, did: identity.did! };
  }

  async function documentOf(signer: Signer, did: string, slots: string[]) {
    const keys: Record<string, string> = {
      'key-1': await signer.getPublicKeyMultikey(),
      'key-2': signer.publicKeyMLDSAMultikey(),
      'key-3': signer.publicKeySLHDSA128Multikey(),
    };
    return {
      '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'],
      id: did,
      verificationMethod: slots.map((slot) => ({
        id: `${did}#${slot}`,
        type: 'Multikey',
        controller: did,
        publicKeyMultibase: keys[slot],
      })),
      assertionMethod: slots.map((slot) => `${did}#${slot}`),
    };
  }

  test('signs three proofs, and a published key makes its proof required', async () => {
    const { signer, did } = await newSigner();
    const full = (await signer.signPostQuantum({ intent: INTENT })) as unknown as Obj;
    expect((full.proof as Obj[]).map((p) => p.cryptosuite)).toEqual(['eddsa-jcs-2022', 'mldsa44-jcs-2024', 'slhdsa128-jcs-2024']);
    expect((full.proof as Obj[]).map((p) => (p.verificationMethod as string).split('#')[1])).toEqual([
      'key-1',
      'key-2',
      'key-3',
    ]);
    const all = await documentOf(signer, did, ['key-1', 'key-2', 'key-3']);
    const two = await documentOf(signer, did, ['key-1', 'key-2']);
    const verify = (cred: Obj, doc: Obj, extra: Obj = {}) =>
      Verifier.verify(cred, undefined, 30, { replayStore: false, fetchDidDocument: async () => doc, ...extra });

    expect((await verify(full, all)).valid).toBe(true);
    // Stripping the SLH-DSA proof, or signing without it, is refused.
    const stripped = { ...full, proof: (full.proof as Obj[]).slice(0, 2) };
    expect((await verify(stripped, all)).reason).toBe(REASON_REQUIRED_SUITE_MISSING);
    const mlOnly = (await signer.signPostQuantum({ intent: INTENT, postQuantumSuites: ['mldsa44-jcs-2024'] })) as unknown as Obj;
    expect((await verify(mlOnly, all)).reason).toBe(REASON_REQUIRED_SUITE_MISSING);
    expect((await verify(mlOnly, two)).valid).toBe(true);
    // A set that carries it cannot be checked without the key.
    expect((await verify(full, two)).reason).toBe('no SLH-DSA key to check the post-quantum proof with');
    // requireSuites.
    expect((await verify(mlOnly, two, { requireSuites: ['mldsa44-jcs-2024'] })).valid).toBe(true);
    expect((await verify(mlOnly, two, { requireSuites: ['slhdsa128-jcs-2024'] })).reason).toBe(
      REASON_REQUIRED_SUITE_MISSING
    );
    // A tampered credential.
    const tampered = JSON.parse(JSON.stringify(full));
    tampered.credentialSubject.intent.action = 'write';
    expect((await verify(tampered, all)).reason).toBe('the signature does not verify');
  }, SLOW);

  test('the SLH-DSA key resolver and a pinned key supply the key', async () => {
    const { signer, slh, did } = await newSigner();
    const full = (await signer.signPostQuantum({ intent: INTENT })) as unknown as Obj;
    const dual = (await signer.signPostQuantum({ intent: INTENT, postQuantumSuites: ['mldsa44-jcs-2024'] })) as unknown as Obj;
    const edKey = await signer.getPublicKeyMultikey();
    const mlKey = signer.publicKeyMLDSAMultikey();
    const slhKey = signer.publicKeySLHDSA128Multikey();
    const asked: string[] = [];
    const offline = (cred: Obj, extra: Obj = {}) =>
      Verifier.verify(cred, undefined, 30, {
        replayStore: false,
        allowDidResolution: false,
        keyResolver: () => edKey,
        mldsaKeyResolver: () => mlKey,
        ...extra,
      });
    const resolver = (answer: unknown) => ({
      slhdsa128KeyResolver: (d: string) => {
        asked.push(d);
        return answer as string;
      },
    });
    expect((await offline(full, resolver(slhKey))).valid).toBe(true);
    expect(asked).toEqual([did]);
    // Raw bytes are a key too.
    expect((await offline(full, resolver(slh.publicKey))).valid).toBe(true);
    // Without the resolver the set has a proof nobody can check.
    const noKey = 'no SLH-DSA key to check the post-quantum proof with';
    expect((await offline(full)).reason).toBe(noKey);
    // Another key does not verify, and an answer that is not a key is no key.
    const other = generateSLHDSA128KeyPair().publicKey;
    expect((await offline(full, resolver(other))).reason).toBe('the signature does not verify');
    for (const junk of [new Uint8Array(31), 'zNotAKey', 7, edKey, null]) {
      expect((await offline(full, resolver(junk))).reason).toBe(noKey);
    }
    const broken = {
      slhdsa128KeyResolver: () => {
        throw new Error('down');
      },
    };
    expect((await offline(full, broken)).reason).toBe(noKey);
    // A resolved key makes its proof required, as a pinned or handed-over
    // key does: the SLH-DSA proof cannot be stripped from the credential.
    expect((await offline(dual, resolver(slhKey))).reason).toBe(REASON_REQUIRED_SUITE_MISSING);
    expect((await offline(dual, resolver(null))).valid).toBe(true);
    expect((await offline(dual, { ...resolver(slhKey), requireSuites: ['slhdsa128-jcs-2024'] })).reason).toBe(
      REASON_REQUIRED_SUITE_MISSING
    );
    expect((await offline(dual, { slhdsa128PublicKey: slhKey })).reason).toBe(REASON_REQUIRED_SUITE_MISSING);

    // A policy pins the key, and a guard reads the pin.
    const pin = (slhPin: unknown) =>
      policyFromObject(
        {
          version: 1,
          target: 'files',
          trust: { keys: { [did]: { ed25519: edKey, mldsa: mlKey, slhdsa128: slhPin } } },
          checks: { revocation: false },
          rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
        },
        { env: {} }
      );
    expect(pin(slhKey).trust.keys.get(did)?.slhdsa128).toBe(slhKey);
    // A key in base58btc ("z") is refused for its spelling.
    // So is an Ed25519 key, which is written that way.
    for (const z of ['z' + slhKey.slice(1), edKey]) {
      expect(() => pin(z)).toThrow(`/slhdsa128: ${REASON_PQ_KEY_NOT_BASE64URL}`);
    }
    for (const bad of ['u' + 'A'.repeat(46), slhKey.slice(0, -1), 7, null]) {
      expect(() => pin(bad)).toThrow(/\/slhdsa128: is not an SLH-DSA-SHA2-128s Multikey/);
    }
    const call = { action: 'read', resource: 'reports/q3' };
    const sign = (extra: Obj = {}) =>
      signer.signPostQuantum({ intent: { action: 'read', target: 'files', resource: 'reports/q3' }, ...extra });
    const guard = new Guard(pin(slhKey), { replayStore: new MemoryReplayStore() });
    expect((await guard.check(await sign(), call)).allowed).toBe(true);
    expect((await guard.check(await sign({ postQuantumSuites: ['mldsa44-jcs-2024'] }), call)).reason).toBe(
      'credential did not verify'
    );
    const wrong = new Guard(pin(encodeSLHDSA128Public(other)), { replayStore: new MemoryReplayStore() });
    expect((await wrong.check(await sign(), call)).reason).toBe('credential did not verify');
  }, SLOW);

  test('the post-quantum proofs can be chosen, and bad choices are refused', async () => {
    const { signer } = await newSigner();
    const only = (await signer.signPostQuantum({ intent: INTENT, postQuantumSuites: ['slhdsa128-jcs-2024'] })) as unknown as Obj;
    expect((only.proof as Obj[]).map((p) => p.cryptosuite)).toEqual(['eddsa-jcs-2022', 'slhdsa128-jcs-2024']);
    for (const bad of [[], ['eddsa-jcs-2022'], ['mldsa44-jcs-2024', 'mldsa44-jcs-2024'], ['x']]) {
      await expect(signer.signPostQuantum({ intent: INTENT, postQuantumSuites: bad })).rejects.toThrow();
    }
    const identity = await generateIdentity('plain.example.com');
    const plain = new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: identity.privateKeyJwk, did: identity.did! });
    expect(plain.hasSLHDSA128Key()).toBe(false);
    await expect(plain.signPostQuantum({ intent: INTENT, postQuantumSuites: ['slhdsa128-jcs-2024'] })).rejects.toThrow();
    expect(() => plain.publicKeySLHDSA128()).toThrow();
    // A secret key that does not hold its own public key is refused.
    const spliced = generateSLHDSA128KeyPair().secretKey;
    spliced.set(generateSLHDSA128KeyPair().publicKey, 32);
    expect(() => new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: identity.privateKeyJwk, did: identity.did!, slhdsa128SecretKey: spliced })).toThrow();
  }, SLOW);
});
