/**
 * Signed records carry two signatures, Ed25519 and ML-DSA, and every check
 * asks for both: test-vectors/record-proofs/vector.json through the package's
 * own functions, and each function that signs. These run with the package's
 * real defaults.
 */
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import * as sdk from '../src';
import { AuthorityEpochs, Signer, generateIdentity } from '../src';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

useRealPostQuantumDefaults();

type Obj = Record<string, any>;
const read = (name: string): Obj => JSON.parse(readFileSync(join(__dirname, '../../../test-vectors', name), 'utf8'));
const VECTOR = read('record-proofs/vector.json');
const { signer: SIGNER, stranger: STRANGER } = VECTOR.keys;

/** One way to check each kind of record, with the function a program calls. */
type Check = (given: { document: string; mldsa: string | null; both: unknown; request: Obj }) => unknown;
const key = SIGNER.ed25519;
const options = (g: { mldsa: string | null; both: unknown }): Obj => ({
  mldsaPublicKey: g.mldsa ?? undefined,
  requirePostQuantum: g.both ?? undefined,
});
const reputation =
  (verify: (record: any, key: any, options: any) => { allowed: boolean }): Check =>
  (g) =>
    verify(g.document, key, { ...options(g), at: g.request.at && new Date(g.request.at), audience: g.request.audience });
const without = ({ fn: _fn, ...rest }: Obj) => rest;
const accountability =
  (check: (request: any) => { ok?: unknown }): Check =>
  (g) =>
    check(without(g.request));

const CHECKS: Record<string, Check> = {
  auditExport: accountability(sdk.verifyExport),
  auditHead: (g) => {
    const path = join(mkdtempSync(join(tmpdir(), 'vouch-head-')), 'audit.jsonl');
    writeFileSync(path, g.request.text);
    return sdk.AuditTrail.read(path, g.document, key, options(g));
  },
  humanOversight: accountability(sdk.verifyOversight),
  outcomeCommitment: accountability(sdk.verifyCommitment),
  outcomeAttestation: accountability(sdk.verifyAttestation),
  treeHead: accountability(sdk.verifyTreeHead),
  budget: (g) =>
    new sdk.BudgetVerifier(g.document, {
      publicKey: key,
      agentDid: g.request.agentDid,
      store: new sdk.MemoryLimitStore(),
      ...options(g),
    }).checkPayment('5', { currency: 'USD', now: new Date(g.request.now) }),
  stateReceipt: reputation(sdk.verifyStateReceipt),
  penaltyReceipt: reputation(sdk.verifyPenaltyReceipt),
  dispute: reputation(sdk.verifyDispute),
  disputeResolution: reputation(sdk.verifyDisputeResolution),
  reputationSnapshot: reputation(sdk.verifyReputationCredential),
  reputationProof: reputation(sdk.verifyReputationProof),
  capability: (g) => {
    const { answers: _answers, ...request } = without(g.request);
    return sdk.verifyCapability(request, () => ({ ed25519: key, mldsa: g.mldsa }));
  },
  deliberationIntent: accountability(sdk.verifyIntent),
  governorDecision: (g) => sdk.verifyDecisionRecord(g.document, SIGNER.did, key, options(g)),
  inferenceProvenance: (g) => sdk.verifyInferenceProvenance(without(g.request)),
  attributionManifest: (g) => sdk.verifyAttributionManifest(without(g.request)),
  authorityState: (g) =>
    sdk.verifyAuthorityStateBound(
      g.document,
      { trustedAuthorities: { [SIGNER.did]: { ed25519: key, mldsa: g.mldsa ?? undefined } }, requirePostQuantum: g.both as any },
      g.request.now,
    ),
  toolDescriptor: (g) => sdk.checkTool(without(g.request)),
};

function filled(value: any, given: Obj): any {
  if (Array.isArray(value)) return value.map((v) => filled(v, given));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, filled(v, given)]));
  return typeof value === 'string' && value in given ? given[value] : value;
}

const saysYes = (answer: any): boolean => {
  if (answer === null || answer === undefined) return false;
  const said = answer.ok ?? answer.allowed ?? answer.valid;
  return said === undefined ? 'authorityEpoch' in answer : said === true;
};

describe('the shared vector', () => {
  const kinds = Object.entries<Obj>(VECTOR.records).filter(([kind]) => kind in CHECKS);

  it('covers every kind this package can check', () => {
    // The answer of an integration is checked by the server that asked, and a
    // conformance receipt by Python alone.
    const left = Object.keys(VECTOR.records).filter((kind) => !(kind in CHECKS));
    expect(left).toEqual(['integrationResponse', 'conformanceReceipt']);
  });

  it.each(kinds)('%s', async (kind, record) => {
    for (const c of VECTOR.cases) {
      const proof = Array.isArray(c.proof) ? c.proof.map((n: string) => record.proofs[n]) : record.proofs[c.proof];
      const document = JSON.stringify({ ...record.document, proof });
      const mldsa = c.keys === 'both' ? SIGNER.mldsa : c.keys === 'wrongMldsa' ? STRANGER.mldsa : null;
      const request = filled(record.check.request, {
        $document: document,
        $key: key,
        $keyBase64: SIGNER.ed25519Base64,
        $mldsa: mldsa,
        $both: c.requirePostQuantum,
      });
      let answer: any;
      try {
        answer = await CHECKS[kind]({ document, mldsa, both: c.requirePostQuantum, request });
      } catch (error) {
        answer = { ok: false, reason: String(error) };
      }
      expect(saysYes(answer), `${kind}: ${c.name}: ${JSON.stringify(answer)}`).toBe(c.ok);
      if (c.reason && record.check.reasons) expect(JSON.stringify(answer), c.name).toContain(c.reason);
    }
  });
});

const AGENT = 'did:web:agent.example';
const NOW = new Date('2026-12-01T09:00:00Z');

async function party(postQuantum = true) {
  const identity = await generateIdentity('boss.example', { postQuantum });
  const signer = Signer.fromKeypair(identity);
  return { signer, did: identity.did!, key: identity.publicKeyMultikey, mldsa: identity.additionalKeys[0]?.publicKey };
}

const suites = (record: any): string[] => [record.proof].flat().map((p: Obj) => p.cryptosuite);

/** The record with one signature removed, and with the second one changed. */
function broken(record: any): { one: any; swapped: any; changed: any } {
  const [ed, second] = record.proof;
  const at = second.proofValue.length - 40;
  const letter = second.proofValue[at] === 'A' ? 'B' : 'A';
  const proofValue = second.proofValue.slice(0, at) + letter + second.proofValue.slice(at + 1);
  return {
    one: { ...record, proof: ed },
    swapped: { ...record, proof: [second] },
    changed: { ...record, proof: [ed, { ...second, proofValue }] },
  };
}

const score = { version: '1.0', composite: 80, dimensions: {}, support: {}, count: 1 };
type Signs = (signer: Signer, did: string, postQuantum?: boolean) => Promise<any>;
type Reads = (record: any, who: { did: string; key: string }, options: Obj) => unknown;
const receipt = { agent: AGENT, interactionId: 'i-1', now: NOW };
const HELPERS: Record<string, [Signs, Reads]> = {
  'a budget': [
    (signer, _did, postQuantum) =>
      sdk.buildBudgetCredential(signer, { subjectDid: AGENT, currency: 'USD', daily: '100', now: NOW, postQuantum }),
    (record, who, options) =>
      new sdk.BudgetVerifier(record, {
        publicKey: who.key,
        agentDid: AGENT,
        store: new sdk.MemoryLimitStore(),
        ...options,
      }).checkPayment('5', { currency: 'USD', now: NOW }),
  ],
  'a state receipt': [
    (signer, _did, postQuantum) => sdk.buildStateReceipt(signer, { ...receipt, action: 'pay', result: 'success', postQuantum }),
    (record, who, options) => sdk.verifyStateReceipt(record, who.key, options),
  ],
  'a penalty': [
    (signer, _did, postQuantum) => sdk.buildPenaltyReceipt(signer, { ...receipt, penaltyKind: 'fraud', postQuantum }),
    (record, who, options) => sdk.verifyPenaltyReceipt(record, who.key, options),
  ],
  'a snapshot': [
    (signer, _did, postQuantum) => sdk.buildReputationCredential(signer, { agent: AGENT, score, now: NOW, postQuantum }),
    (record, who, options) => sdk.verifyReputationCredential(record, who.key, { ...options, at: NOW }),
  ],
  "a worker's epoch": [
    (signer, _did, postQuantum) => sdk.endWorkerAuthority(signer, AGENT, 1, { now: NOW, postQuantum }),
    (record, who, { mldsaPublicKey, requirePostQuantum }) => {
      const epochs = new AuthorityEpochs({ [who.did]: { ed25519: who.key, mldsa: mldsaPublicKey } }, { now: () => NOW, requirePostQuantum });
      return { ok: epochs.publish(record) === 2 };
    },
  ],
};

describe.each(Object.entries(HELPERS))('%s', (_name, [signs, reads]) => {
  const yes = (...args: Parameters<Reads>) =>
    Promise.resolve()
      .then(() => reads(...args))
      .then(saysYes, () => false);

  it('is signed with both keys, and needs both signatures', async () => {
    const boss = await party();
    const other = await party();
    const record = await signs(boss.signer, boss.did);
    expect(suites(record)).toEqual(['eddsa-jcs-2022', 'mldsa44-jcs-2024']);
    const mldsaPublicKey = boss.mldsa;
    expect(await yes(record, boss, { mldsaPublicKey })).toBe(true);
    expect(await yes(record, boss, {})).toBe(false);
    expect(await yes(record, boss, { mldsaPublicKey: other.mldsa })).toBe(false);
    const { one, swapped, changed } = broken(record);
    for (const bad of [one, swapped, changed]) expect(await yes(bad, boss, { mldsaPublicKey })).toBe(false);
  });

  it('is never signed with one key unless told to', async () => {
    const alone = await party(false);
    await expect(signs(alone.signer, alone.did)).rejects.toThrow(/vouch init .*--add-post-quantum-key/);
    const record = await signs(alone.signer, alone.did, false);
    expect(suites(record)).toEqual(['eddsa-jcs-2022']);
    expect(await yes(record, alone, {})).toBe(false);
    expect(await yes(record, alone, { requirePostQuantum: false })).toBe(true);
  });
});

describe('a robot guard', () => {
  const { robot, operator } = read('gemini-robotics/vector.json').parties;
  const guard = (own: Obj) => {
    const d = Buffer.from(robot.seed, 'base64').toString('base64url');
    const x = Buffer.from(sdk.decodeMultikey(robot.did.slice('did:key:'.length)).rawKey).toString('base64url');
    const signer = new Signer({ privateKey: JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d, x }), did: robot.did, ...own });
    return sdk.guardRobotTools([], {
      robot: signer,
      grant: read('gemini-robotics/vector.json').grants.rateTwoAnHour,
      trust: { [operator.did]: { ed25519: operator.did.slice('did:key:'.length), mldsa: new Uint8Array(Buffer.from(operator.mldsaPublicKey, 'base64')) } },
      nearHumans: () => false,
      trail: join(mkdtempSync(join(tmpdir(), 'vouch-robot-')), 'audit.jsonl'),
    } as never);
  };
  const raw = (text: string) => new Uint8Array(Buffer.from(text, 'base64'));

  it('signs its record with both keys', async () => {
    const mldsaKey = { publicKey: raw(robot.mldsaPublicKey), secretKey: raw(robot.mldsaSecretKey) };
    const record = await guard({ mldsaKey }).signedRecord();
    expect(suites(record)).toEqual(['eddsa-jcs-2022', 'mldsa44-jcs-2024']);
    const document = JSON.stringify(record);
    const publicKey = robot.did.slice('did:key:'.length);
    expect(sdk.verifyExport({ document, publicKey, mldsaPublicKey: mldsaKey.publicKey }).ok).toBe(true);
    expect(sdk.verifyExport({ document, publicKey }).ok).toBe(false);
  });
});

describe('records made with 5.0.0', () => {
  const old = read('records-5.0.0/vector.json');
  // These kinds have the same members in both files.
  const kinds = ['humanOversight', 'budget', 'stateReceipt', 'penaltyReceipt', 'reputationSnapshot', 'capability', 'authorityState'];

  it.each(kinds)('%s is read with requirePostQuantum false alone', async (kind) => {
    const { did, ed25519 } = old.keys.issuer;
    const record = old.records[kind];
    const at = new Date(Date.parse(record.validFrom ?? record.issued ?? '2026-12-01T09:00:00Z') + 60_000);
    const agentDid = record.credentialSubject?.id;
    const ask = async (requirePostQuantum?: boolean) => {
      switch (kind) {
        case 'humanOversight':
          return sdk.verifyOversight({ document: record, publicKey: ed25519, requirePostQuantum });
        case 'budget':
          return new sdk.BudgetVerifier(record, {
            publicKey: ed25519,
            agentDid,
            store: new sdk.MemoryLimitStore(),
            requirePostQuantum,
          }).checkPayment('1', { currency: record.credentialSubject.budget.currency, now: at });
        case 'stateReceipt':
          return sdk.verifyStateReceipt(record, ed25519, { requirePostQuantum });
        case 'penaltyReceipt':
          return sdk.verifyPenaltyReceipt(record, ed25519, { requirePostQuantum });
        case 'reputationSnapshot':
          return sdk.verifyReputationCredential(record, ed25519, { at, requirePostQuantum });
        case 'capability':
          return sdk.verifyCapability(
            { chain: [record], context: { action: 'refund', target: 'store', amount: 5 }, trustedRoot: did, now: at.toISOString(), requirePostQuantum },
            () => ed25519,
          );
        default:
          return sdk.verifyAuthorityStateBound(record, { publicKey: ed25519, issuerDid: did, requirePostQuantum }, at.toISOString());
      }
    };
    const read = await ask(false);
    expect(saysYes(read), JSON.stringify(read)).toBe(true);
    expect(saysYes(await ask())).toBe(false);
  });
});
