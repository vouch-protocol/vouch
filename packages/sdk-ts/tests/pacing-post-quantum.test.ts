/** Pacing records with one proof, the default, and with two. */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  accumulateOversight,
  authorizeOversightStep,
  buildCensus,
  endorseEpoch,
  enrollCensusDevice,
  generateIdentity,
  MemoryLimitStore,
  oversightReceipt,
  paceEpoch,
  PaceKeeper,
  QuorumPolicy,
  Signer,
  verifyEpoch,
  verifyOversightAuthorization,
} from '../src';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

useRealPostQuantumDefaults();

const NEEDED = 'post_quantum_required';
const NO_KEY = 'mldsa_key_missing';
const TWO = { postQuantum: true };
let said: string[];

beforeEach(() => {
  said = [];
  vi.spyOn(console, 'warn').mockImplementation((line: string) => void said.push(line));
});
afterEach(() => vi.restoreAllMocks());

async function party(name: string) {
  const id = await generateIdentity(`${name}.example.com`);
  const signer = Signer.fromKeypair(id);
  const did = signer.getDid();
  return {
    did,
    signer,
    keys: { [did]: await signer.getPublicKeyMultikey() },
    mldsaKeys: { [did]: signer.publicKeyMLDSA() },
    /** The same party with its Ed25519 key alone. */
    ed25519: new Signer({ privateKey: id.privateKeyJwk, did }),
  };
}

const suites = (record: any) => record.proof.map((proof: any) => proof.cryptosuite);

describe('pacing records with two proofs', () => {
  it('signs both and checks both when asked to', async () => {
    const a = await party('alice');
    const record = paceEpoch({ epoch: 1, paceLambda: 0.001 });
    const policy = new QuorumPolicy([a.did], 1);
    const signed: any = await endorseEpoch(a.signer, record, TWO);
    expect(suites(signed)).toEqual(['eddsa-jcs-2022', 'mldsa44-jcs-2024']);
    await expect(endorseEpoch(a.ed25519, record, TWO)).rejects.toThrow(/post-quantum/);
    const check = (options?: object) => verifyEpoch(record, [signed], policy, a.keys, options);
    expect(check({ mldsaKeys: a.mldsaKeys })).toEqual([]);
    expect(check({ requirePostQuantum: false })).toEqual([]);
    const other = (await party('else')).signer.publicKeyMLDSA();
    expect(check({ mldsaKeys: { [a.did]: other } })).toContain('quorum_not_met');
    expect(said).toEqual([]);
    for (let i = 1; i < 3; i++) {
      expect(check()).toContain(NO_KEY);
      expect(said).toHaveLength(i);
      expect(said[i - 1]).toContain(`a record from ${a.did} has two signatures`);
    }
  });

  it('signs one and reads one by default', async () => {
    const a = await party('alice');
    const record = paceEpoch({ epoch: 1, paceLambda: 0.001 });
    const policy = new QuorumPolicy([a.did], 1);
    const alone: any = await endorseEpoch(a.signer, record);
    expect(alone.proof.cryptosuite).toBe('eddsa-jcs-2022');
    const check = (options?: object) => verifyEpoch(record, [alone], policy, a.keys, options);
    expect(check({ requirePostQuantum: false })).toEqual([]);
    expect(said).toEqual([]);
    expect(check()).toEqual([]);
    expect(check({})).toEqual([]);
    expect(said).toHaveLength(1); // once for each signer
    expect(said[0]).toContain(`only the Ed25519 signature of a record from ${a.did} was checked`);
    expect(check({ requirePostQuantum: true })).toContain(NEEDED);
    expect(check({ mldsaKeys: a.mldsaKeys })).toContain(NEEDED);
    expect(check({ requirePostQuantum: false, mldsaKeys: a.mldsaKeys })).toContain(NEEDED);
    expect(() => check({ requirePostQuantum: 'no' })).toThrow(TypeError);
  });

  it('holds a keeper and a census to the same rule', async () => {
    const a = await party('alice');
    const record = paceEpoch({ epoch: 1, paceLambda: 0.001 });
    const candidate = JSON.stringify({ record, endorsements: [await endorseEpoch(a.signer, record, TWO)] });
    const keep = (options: object) =>
      new PaceKeeper(new QuorumPolicy([a.did], 1), a.keys, {
        store: new MemoryLimitStore(),
        newKeeper: true,
        ...options,
      }).accept([candidate]);
    expect((await keep({ mldsaKeys: a.mldsaKeys })).allowed).toBe(true);
    expect((await keep({})).allowed).toBe(false);
    expect(said).toHaveLength(1);

    const device = { deviceDid: 'did:web:gpu.example', deviceId: 's-1', hardwareAttestation: { quote: 'q' }, ...TWO };
    const enrolled = await enrollCensusDevice(a.signer, device);
    expect(suites(enrolled)).toHaveLength(2);
    expect(buildCensus(a.did, [enrolled], a.keys, { mldsaKeys: a.mldsaKeys }).census).not.toBeNull();
    expect(buildCensus(a.did, [enrolled], a.keys).census).toBeNull();
  });

  it('holds an oversight authorization to the step it names', async () => {
    const a = await party('alice');
    const receipt = await oversightReceipt(a.signer, {
      workClass: 'human-review',
      measure: 8,
      period: '2027-01',
      artifactDigests: ['uA'],
      nonce: 'n-1',
      ...TWO,
    });
    const { accumulation, ledger } = accumulateOversight({
      receipts: [receipt],
      stepArtifacts: ['uA'],
      period: '2027-01',
      publicKeys: a.keys,
      mldsaKeys: a.mldsaKeys,
    }) as any;
    const step = { stepId: 'step-1', computeMeasure: 1, accumulation, ratio: 1, ledger, ...TWO };
    const { credential } = await authorizeOversightStep(a.signer, step);
    const check = { authorization: credential, publicKey: a.keys[a.did], mldsaKeys: a.mldsaKeys };
    expect(verifyOversightAuthorization({ ...check, expectedStep: 'step-1' })).toEqual([]);
    expect(verifyOversightAuthorization({ ...check, expectedStep: 'step-2' })).toEqual(['wrong_step']);
  });
});
