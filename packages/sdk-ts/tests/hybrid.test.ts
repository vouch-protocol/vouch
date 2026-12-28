/**
 * Tests for the hybrid Ed25519 + ML-DSA-44 cryptosuite (Specification §13.2).
 * Mirrors go-sidecar/signer/data_integrity_hybrid_test.go.
 */

import * as crypto from 'crypto';

import {
  Signer,
  Verifier,
  generateIdentity,
  encodeMLDSAPublic,
  decodeMultikey,
  MLDSA44_CRYPTOSUITE_ID,
  DATA_INTEGRITY_CRYPTOSUITE,
  DATA_INTEGRITY_PROOF_TYPE,
  verifyDualProof,
  generateMLDSAKeyPair,
  hybridVerificationMethodPair,
  buildVouchCredential,
  VC_CONTEXT_V2,
  VOUCH_CONTEXT_V1,
  VC_TYPE,
  VOUCH_CREDENTIAL_TYPE,
} from '../src';
import type { Intent, VouchCredential } from '../src';
import * as sdk from '../src';
import { COMPOSITE_CRYPTOSUITE, REFUSAL_REASON, buildCompositeProof } from './composite-helper';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async function newSigner(
  did = 'did:web:agent.example.com'
): Promise<{ signer: Signer; publicKeyJwk: string }> {
  const keys = await generateIdentity('agent.example.com');
  const signer = new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: keys.privateKeyJwk, did });
  return { signer, publicKeyJwk: keys.publicKeyJwk };
}

function intent(): Intent {
  return {
    action: 'read_database',
    target: 'users_table',
    resource: 'https://api.example.com/v1/users',
  };
}

function publicKeyObject(jwkStr: string): crypto.KeyObject {
  return crypto.createPublicKey({
    key: JSON.parse(jwkStr) as crypto.JsonWebKey,
    format: 'jwk',
  });
}

// ---------------------------------------------------------------------------
// Multikey for ML-DSA-44
// ---------------------------------------------------------------------------

describe('Multikey ML-DSA-44', () => {
  test('rejects wrong key length', () => {
    expect(() => encodeMLDSAPublic(new Uint8Array(1311))).toThrow();
    expect(() => encodeMLDSAPublic(new Uint8Array(1313))).toThrow();
  });

  test('roundtrips a 1312-byte key, written in base64url', () => {
    const raw = new Uint8Array(1312);
    crypto.randomFillSync(raw);
    const mk = encodeMLDSAPublic(raw);
    expect(mk.startsWith('u')).toBe(true);
    const { algorithm, rawKey } = decodeMultikey(mk);
    expect(algorithm).toBe('ML-DSA-44');
    expect(rawKey.length).toBe(1312);
  });
});

// ---------------------------------------------------------------------------
// Signer.signPostQuantum
// ---------------------------------------------------------------------------

describe('Signer.signPostQuantum', () => {
  test('produces a post-quantum proof set', async () => {
    const { signer } = await newSigner();
    const cred = await signer.signPostQuantum({ intent: intent() });

    expect(cred['@context']).toEqual([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]);
    expect(cred.type).toContain(VC_TYPE);
    expect(cred.type).toContain(VOUCH_CREDENTIAL_TYPE);

    const proofs = (cred as { proof?: Array<Record<string, unknown>> }).proof!;
    expect(Array.isArray(proofs)).toBe(true);
    expect(proofs).toHaveLength(2);

    const [ed, ml] = proofs;
    expect(ed.type).toBe(DATA_INTEGRITY_PROOF_TYPE);
    expect(ed.cryptosuite).toBe(DATA_INTEGRITY_CRYPTOSUITE);
    expect(ed.proofPurpose).toBe('assertionMethod');
    expect(ed.verificationMethod).toBe(signer.verificationMethodId());
    expect((ed.proofValue as string).startsWith('z')).toBe(true);

    expect(ml.type).toBe(DATA_INTEGRITY_PROOF_TYPE);
    expect(ml.cryptosuite).toBe(MLDSA44_CRYPTOSUITE_ID);
    expect(ml.proofPurpose).toBe('assertionMethod');
    expect(ml.verificationMethod).toBe(
      hybridVerificationMethodPair(signer.verificationMethodId()).mldsa
    );
    expect((ml.proofValue as string).startsWith('u')).toBe(true);
  });

  test('never emits the pre-alignment composite cryptosuite', async () => {
    const { signer } = await newSigner();
    const cred = await signer.signPostQuantum({ intent: intent() });
    const proofs = (cred as { proof?: Array<Record<string, unknown>> }).proof!;
    for (const p of proofs) {
      expect(p.cryptosuite).not.toBe(COMPOSITE_CRYPTOSUITE);
    }
  });

  test('exposes ML-DSA-44 public key in Multikey form', async () => {
    const { signer } = await newSigner();
    const mk = signer.publicKeyMLDSAMultikey();
    const { algorithm, rawKey } = decodeMultikey(mk);
    expect(algorithm).toBe('ML-DSA-44');
    expect(rawKey.length).toBe(1312);
  });
});

// ---------------------------------------------------------------------------
// Verification roundtrip
// ---------------------------------------------------------------------------

describe('verifyDualProof on Signer-issued credentials', () => {
  test('accepts a valid credential signed with the same signer', async () => {
    const { signer, publicKeyJwk } = await newSigner();
    const cred = await signer.signPostQuantum({ intent: intent() });

    const ed25519Pub = publicKeyObject(publicKeyJwk);
    const mldsaPub = signer.publicKeyMLDSA();

    const ok = verifyDualProof(
      cred as unknown as Record<string, unknown>,
      ed25519Pub,
      mldsaPub
    );
    expect(ok).toBe(true);
  });

  test('rejects a tampered intent.resource', async () => {
    const { signer, publicKeyJwk } = await newSigner();
    const cred = await signer.signPostQuantum({ intent: intent() });
    cred.credentialSubject.intent.resource = 'https://evil.example.com/x';

    const ed25519Pub = publicKeyObject(publicKeyJwk);
    const mldsaPub = signer.publicKeyMLDSA();

    const ok = verifyDualProof(
      cred as unknown as Record<string, unknown>,
      ed25519Pub,
      mldsaPub
    );
    expect(ok).toBe(false);
  });

  test('rejects a wrong Ed25519 public key', async () => {
    const { signer } = await newSigner();
    const other = await newSigner('did:web:other.example.com');
    const cred = await signer.signPostQuantum({ intent: intent() });

    const wrongEd = publicKeyObject(other.publicKeyJwk);
    const mldsaPub = signer.publicKeyMLDSA();

    const ok = verifyDualProof(
      cred as unknown as Record<string, unknown>,
      wrongEd,
      mldsaPub
    );
    expect(ok).toBe(false);
  });

  test('rejects a wrong ML-DSA-44 public key', async () => {
    const { signer, publicKeyJwk } = await newSigner();
    const other = await newSigner('did:web:other.example.com');
    const cred = await signer.signPostQuantum({ intent: intent() });

    const ed25519Pub = publicKeyObject(publicKeyJwk);
    const wrongMld = await other.signer.publicKeyMLDSA();

    const ok = verifyDualProof(
      cred as unknown as Record<string, unknown>,
      ed25519Pub,
      wrongMld
    );
    expect(ok).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Independence from the eddsa-jcs-2022 path
// ---------------------------------------------------------------------------

describe('Hybrid and eddsa-jcs-2022 paths coexist', () => {
  test('both paths work on the same signer', async () => {
    const { signer, publicKeyJwk } = await newSigner();

    const credEd = await signer.sign({ intent: intent() });
    const ed = await Verifier.verify(
      credEd,
      publicKeyObject(publicKeyJwk)
    );
    expect(ed.valid).toBe(true);

    const credHyb = await signer.signPostQuantum({ intent: intent() });
    const ok = verifyDualProof(
      credHyb as unknown as Record<string, unknown>,
      publicKeyObject(publicKeyJwk),
      signer.publicKeyMLDSA()
    );
    expect(ok).toBe(true);
  });

  test('single-proof eddsa-jcs-2022 verifier rejects a proof set', async () => {
    const { signer, publicKeyJwk } = await newSigner();
    const credHyb = await signer.signPostQuantum({ intent: intent() });

    // The single-proof verifier does not consume a proof set.
    const result = await Verifier.verify(
      credHyb,
      publicKeyObject(publicKeyJwk)
    );
    expect(result.valid).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Verification method pair derivation
// ---------------------------------------------------------------------------

describe('hybridVerificationMethodPair', () => {
  test('appends #key-2 when input ends with #key-1', () => {
    const pair = hybridVerificationMethodPair(
      'did:web:agent.example.com#key-1'
    );
    expect(pair.ed25519).toBe('did:web:agent.example.com#key-1');
    expect(pair.mldsa).toBe('did:web:agent.example.com#key-2');
  });

  test('replaces fragment when input ends with #abc', () => {
    const pair = hybridVerificationMethodPair(
      'did:web:agent.example.com#abc'
    );
    expect(pair.ed25519).toBe('did:web:agent.example.com#abc');
    expect(pair.mldsa).toBe('did:web:agent.example.com#key-2');
  });

  test('appends #key-2 when input has no fragment', () => {
    const pair = hybridVerificationMethodPair('did:web:agent.example.com');
    expect(pair.ed25519).toBe('did:web:agent.example.com');
    expect(pair.mldsa).toBe('did:web:agent.example.com#key-2');
  });
});

// ---------------------------------------------------------------------------
// Direct primitive (independent of Signer)
// ---------------------------------------------------------------------------

describe('the composite proof is refused', () => {
  test('a valid composite credential is refused by every verifier', async () => {
    const { privateKey: edSecret, publicKey: edPub } = crypto.generateKeyPairSync('ed25519');
    const mld = generateMLDSAKeyPair();
    const did = 'did:web:test.example.com';

    const cred = buildVouchCredential({ issuerDid: did, intent: intent() }) as unknown as Record<
      string,
      unknown
    >;
    cred.proof = buildCompositeProof(cred, {
      ed25519PrivateKey: edSecret,
      mldsaSecretKey: mld.secretKey,
      verificationMethod: `${did}#key-1`,
    });
    expect((cred.proof as Record<string, unknown>).cryptosuite).toBe(COMPOSITE_CRYPTOSUITE);

    const jwk = edPub.export({ format: 'jwk' });
    for (const keys of [{ mldsaPublicKey: mld.publicKey }, {}]) {
      const outcome = await Verifier.verify(cred, jwk as never, 30, {
        ...keys,
        allowDidResolution: false,
        checkStatus: false,
        replayStore: false,
      });
      expect(outcome.valid).toBe(false);
      expect(outcome.reason).toBe(REFUSAL_REASON);
    }
    // The proof set helpers read arrays only.
    expect(() => verifyDualProof(cred, edPub, mld.publicKey)).toThrow();
    expect(sdk.proofSuites(cred)).toEqual([]);
    expect(sdk.isPostQuantum(cred)).toBe(false);
    expect(sdk.verifyRobotPostQuantum(cred, edPub, mld.publicKey)).toBe(false);
  });

  test('a valid composite proof inside a proof set is refused', () => {
    // A composite proof with two valid signatures, placed next to a valid
    // dual pair, makes the array something other than a proof set. The set
    // primitives refuse it; they do not leave the member out.
    const { privateKey: edSecret, publicKey: edPub } = crypto.generateKeyPairSync('ed25519');
    const mld = generateMLDSAKeyPair();
    const did = 'did:web:test.example.com';
    const cred = buildVouchCredential({ issuerDid: did, intent: intent() }) as unknown as Record<
      string,
      unknown
    >;
    const opts = {
      ed25519PrivateKey: edSecret,
      mldsaSecretKey: mld.secretKey,
      verificationMethod: `${did}#key-1`,
    };
    const pair = sdk.buildDualProof(cred, {
      ed25519PrivateKey: edSecret,
      mldsaSecretKey: mld.secretKey,
      ed25519VerificationMethod: `${did}#key-1`,
    }) as unknown as Array<Record<string, unknown>>;
    const composite = buildCompositeProof(cred, opts) as unknown as Record<string, unknown>;
    const unknown = { ...pair[0], cryptosuite: 'some-unregistered-suite-2030' };
    const answers = (proof: unknown[]) => {
      const signed = { ...cred, proof };
      return [
        verifyDualProof(signed, edPub, mld.publicKey),
        sdk.verifyProofSet(signed, edPub, { mldsaPublicKey: mld.publicKey }),
      ];
    };
    expect(answers(pair)).toEqual([true, true]);
    for (const proof of [
      [...pair, composite],
      [composite, ...pair],
      [pair[0], composite],
      [composite],
      [...pair, unknown],
      [pair[0], unknown],
      [pair[0], pair[0], pair[1]],
      [pair[0], pair[1], pair[1]],
      [pair[1]],
      [pair[0]],
      [],
    ]) {
      expect(answers(proof)).toEqual([false, false]);
    }
  });

  test('the SDK has no composite emitter or reader', () => {
    for (const name of ['buildHybridProof', 'verifyHybridProof', 'HYBRID_CRYPTOSUITE_ID', 'HYBRID_CRYPTOSUITE']) {
      expect(name in sdk).toBe(false);
    }
  });
});
