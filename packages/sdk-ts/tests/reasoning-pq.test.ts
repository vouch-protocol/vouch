/**
 * Reasoned actions and escrow receipts carry two separate proofs, Ed25519 and
 * ML-DSA, and every check needs both unless told otherwise. These run with the
 * package's real defaults.
 */

import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, test } from 'vitest';

import {
  Guard,
  checkIntentFreshness,
  checkReasonedAction,
  decodeMultikey,
  encodeEd25519Public,
  generateIdentity,
  policyFromObject,
  signReasonedAction,
  verifyJustification,
} from '../src';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

useRealPostQuantumDefaults();

const VECTORS = path.resolve(__dirname, '../../../test-vectors');
const read = (name: string) => JSON.parse(fs.readFileSync(path.join(VECTORS, name), 'utf8'));
const JUSTIFIED = read('justification/vector.json');
const INTENT = read('intent-recheck/vector.json');

const AGENT = 'did:web:agent.example';
const justification = { intent: { action: 'pay', target: 'account:9911' }, evidenceAnchors: [], commitmentLevel: 1 };
const request = {
  issuerDid: AGENT,
  verificationMethod: `${AGENT}#key-1`,
  intent: justification.intent,
  justification,
  validFrom: '2026-01-01T00:00:00Z',
  credentialId: 'urn:uuid:1',
};

async function agent() {
  const keys = await generateIdentity('agent.example');
  const mldsa = keys.additionalKeys[0];
  return {
    seed: Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64'),
    publicKey: Buffer.from(JSON.parse(keys.publicKeyJwk).x, 'base64url').toString('base64'),
    mldsaSecretKey: mldsa.privateKey as Uint8Array,
    mldsaPublicKey: decodeMultikey(mldsa.publicKey).rawKey,
    mldsaMultikey: mldsa.publicKey,
  };
}

describe('signing a reasoned action', () => {
  test('makes both proofs, from raw bytes or base64', async () => {
    const a = await agent();
    const raw = { mldsaSecretKey: a.mldsaSecretKey, mldsaPublicKey: a.mldsaPublicKey };
    const text = {
      mldsaSecretKey: Buffer.from(a.mldsaSecretKey).toString('base64'),
      mldsaPublicKey: Buffer.from(a.mldsaPublicKey).toString('base64'),
    };
    for (const keys of [raw, text]) {
      const credential = signReasonedAction({ ...request, seed: a.seed, ...keys });
      expect(credential.proof.map((p: any) => p.cryptosuite)).toEqual(['eddsa-jcs-2022', 'mldsa44-jcs-2024']);
      for (const mldsaPublicKey of [a.mldsaPublicKey, a.mldsaMultikey]) {
        expect(checkReasonedAction({ credential, publicKey: a.publicKey, mldsaPublicKey })).toBeNull();
      }
    }
  });

  test('refuses with no ML-DSA key unless postQuantum is false', async () => {
    const a = await agent();
    expect(() => signReasonedAction({ ...request, seed: a.seed })).toThrow(/holds no post-quantum key/);
    expect(() => signReasonedAction({ ...request, seed: a.seed, mldsaSecretKey: a.mldsaSecretKey })).toThrow();
    const alone = signReasonedAction({ ...request, seed: a.seed, postQuantum: false });
    expect(Array.isArray(alone.proof)).toBe(false);
    expect(() => signReasonedAction({ ...request, seed: a.seed, postQuantum: 'no' as never })).toThrow(TypeError);
  });
});

describe('checking a reasoned action', () => {
  test('an Ed25519-only credential needs the opt-out and no known key', async () => {
    const a = await agent();
    const credential = signReasonedAction({ ...request, seed: a.seed, postQuantum: false });
    const params = { credential, publicKey: a.publicKey };
    expect(checkReasonedAction(params)).toBe('invalid_proof');
    expect(checkReasonedAction({ ...params, requirePostQuantum: false })).toBeNull();
    expect(checkReasonedAction({ ...params, requirePostQuantum: false, mldsaPublicKey: a.mldsaMultikey })).toBe(
      'invalid_proof',
    );
  });

  test('a stripped, missing-key or wrong-key ML-DSA proof is refused', async () => {
    const a = await agent();
    const other = await agent();
    const credential = signReasonedAction({
      ...request,
      seed: a.seed,
      mldsaSecretKey: a.mldsaSecretKey,
      mldsaPublicKey: a.mldsaPublicKey,
    });
    const params = { credential, publicKey: a.publicKey };
    const stripped = { ...credential, proof: credential.proof[0] };
    expect(checkReasonedAction({ ...params, credential: stripped, mldsaPublicKey: a.mldsaMultikey })).toBe(
      'invalid_proof',
    );
    expect(checkReasonedAction({ ...params, credential: stripped })).toBe('invalid_proof');
    expect(checkReasonedAction(params)).toBe('invalid_proof');
    expect(checkReasonedAction({ ...params, requirePostQuantum: false })).toBe('invalid_proof');
    expect(checkReasonedAction({ ...params, mldsaPublicKey: other.mldsaMultikey })).toBe('invalid_proof');
  });

  test('a justification check needs both proofs too', async () => {
    const good = JUSTIFIED.verify.find((c: any) => c.expected_reason === null);
    const params = { justification: good.justification, publicKey: JUSTIFIED.public_key_b64 };
    const resolve = (ref: string) => {
      const record = good.records[ref];
      return typeof record === 'string' ? { text: record } : { json: record };
    };
    const reason = async (extra: Record<string, unknown>) =>
      (await verifyJustification({ ...params, credential: good.credential, ...extra }, resolve)).reason;
    const stripped = { ...good.credential, proof: good.credential.proof[0] };
    const key = JUSTIFIED.mldsa_public_multikey;
    expect(await reason({ mldsaPublicKey: key })).toBeNull();
    expect(await reason({})).toBe('invalid_proof');
    expect(await reason({ credential: stripped })).toBe('invalid_proof');
    expect(await reason({ credential: stripped, requirePostQuantum: false })).toBeNull();
    expect(await reason({ credential: stripped, requirePostQuantum: false, mldsaPublicKey: key })).toBe('invalid_proof');
  });
});

describe('intent seals', () => {
  const fresh = INTENT.cases.find((c: any) => c.name === 'accept_fresh_seal_in_window');
  const receiptAlone = INTENT.cases.find((c: any) => c.name === 'reject_receipt_with_the_ed25519_proof_alone');
  const agentKey = Uint8Array.from(Buffer.from(INTENT.public_key_hex, 'hex'));
  const escrowKey = Uint8Array.from(Buffer.from(INTENT.escrow_public_key_hex, 'hex'));

  test('checkIntentFreshness needs the ML-DSA keys and both proofs', () => {
    const base = {
      lastPulse: fresh.last_pulse,
      agentPublicKey: agentKey,
      escrowPublicKey: escrowKey,
      now: new Date(fresh.now),
    };
    const keys = { agentMldsaPublicKey: INTENT.mldsa_public_key, escrowMldsaPublicKey: INTENT.escrow_mldsa_public_key };
    expect(checkIntentFreshness(fresh.credential, { ...base, ...keys })).toBeNull();
    expect(checkIntentFreshness(fresh.credential, base)).toBe('invalid_proof');
    expect(checkIntentFreshness(fresh.credential, { ...base, agentMldsaPublicKey: keys.agentMldsaPublicKey })).toBe(
      'escrow_receipt_invalid',
    );
    for (const requirePostQuantum of [true, false]) {
      expect(checkIntentFreshness(receiptAlone.credential, { ...base, ...keys, requirePostQuantum })).toBe(
        'escrow_receipt_invalid',
      );
    }
  });

  test("the guard reads the escrow's ML-DSA key from its pin", () => {
    const escrowText = encodeEd25519Public(escrowKey);
    const refusal = (mldsa: string | undefined, credential: unknown, credentialRules = {}) => {
      const policy = policyFromObject(
        {
          version: 1,
          target: 'bank',
          trust: {
            issuers: [AGENT],
            keys: { 'did:web:escrow.example': mldsa === undefined ? escrowText : { ed25519: escrowText, mldsa } },
          },
          credential: credentialRules,
          freshness: { tiers: { critical: { intentSealMaxAge: '60s' } } },
          rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
        },
        { env: {} },
      );
      const guard = new Guard(policy, { log: false, now: () => new Date(fresh.now), escrowKey });
      return (guard as any).intentRefusal('critical', credential, AGENT, undefined) as [string, string] | undefined;
    };
    const key = INTENT.escrow_mldsa_public_key;
    const off = { requirePostQuantum: false };
    expect(refusal(key, fresh.credential)).toBeUndefined();
    for (const got of [
      refusal(undefined, fresh.credential),
      refusal(INTENT.mldsa_public_key, fresh.credential),
      refusal(key, receiptAlone.credential),
      refusal(key, receiptAlone.credential, off),
      refusal(undefined, receiptAlone.credential),
    ]) {
      expect(got).toEqual(['intent not fresh', 'escrow_receipt_invalid']);
    }
    expect(refusal(undefined, receiptAlone.credential, off)).toBeUndefined();
  });
});
