/**
 * Robot credentials with the package's real post-quantum defaults.
 *
 * Every robot builder signs with two proofs (Ed25519 and ML-DSA) by default,
 * and every robot check requires the ML-DSA proof by default. These tests run
 * with those defaults, across several credential kinds: the two proofs, the
 * refusal of a Signer with no ML-DSA key, the opt-outs, a proof set cut down
 * to its Ed25519 proof, a wrong or changed ML-DSA proof, the robot handshake
 * end to end, the reference one record keeps to another, and the Gemini
 * Robotics guard.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { describe, expect, it, vi } from 'vitest';

import {
  AgentIdentity,
  Signer,
  TrustPolicy,
  checkMotorCommand,
  currentRobotOrder,
  guardRobotTools,
  issueRobotGrant,
  buildAccept,
  buildConfirm,
  buildHandoverAck,
  buildHello,
  buildHumanHandover,
  buildKillswitchCredential,
  buildRobotHeartbeat,
  buildWearAttestation,
  generateIdentity,
  generateMLDSAKeyPair,
  proofReference,
  verifyAccept,
  verifyConfirm,
  verifyHandoverAck,
  verifyKillswitchCredential,
  verifyRobotHeartbeat,
  verifyWearChain,
} from '../src';
import { buildConsentEvidence, buildConsentToken, verifyConsentEvidence } from '../src/robotics/consent';
import { buildGeoscopedGrant, verifyGeoscopedGrant } from '../src/robotics/dtn';
import { MotionCollector } from '../src/robotics/liveness';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

useRealPostQuantumDefaults();

type Obj = Record<string, any>;

const ED = 'eddsa-jcs-2022';
const ML = 'mldsa44-jcs-2024';
const MOTION = new MotionCollector({ maxSpeedMps: 1 }).digest();

/** A robot or a person with both keys, the way a new identity is made. */
async function party(domain: string) {
  const keys = await generateIdentity(domain);
  const signer = Signer.fromKeypair(keys);
  const pub = crypto.createPublicKey({ key: JSON.parse(keys.publicKeyJwk) as crypto.JsonWebKey, format: 'jwk' });
  const did = `did:web:${domain}`;
  return { signer, pub, did, ml: signer.publicKeyMLDSA(), keys: { [did]: pub } };
}

/** The same identity with its Ed25519 key alone. */
async function classicalParty(domain: string) {
  const keys = await generateIdentity(domain, { postQuantum: false });
  const signer = new Signer({ privateKey: keys.privateKeyJwk, did: `did:web:${domain}` });
  const pub = crypto.createPublicKey({ key: JSON.parse(keys.publicKeyJwk) as crypto.JsonWebKey, format: 'jwk' });
  const did = `did:web:${domain}`;
  return { signer, pub, did, keys: { [did]: pub } };
}

const heartbeat = (signer: Signer, extra: Obj = {}) =>
  buildRobotHeartbeat(signer, { sessionId: 's-1', intervalIndex: 0, motionDigest: MOTION, intervalSeconds: 5, ...extra });

const edOnly = (cred: Obj): Obj => ({ ...cred, proof: (cred.proof as Obj[]).find((p) => p.cryptosuite === ED) });

function changeMl(cred: Obj): Obj {
  const proofs = (cred.proof as Obj[]).map((p) => {
    if (p.cryptosuite !== ML) return p;
    const v = String(p.proofValue);
    return { ...p, proofValue: v.slice(0, 10) + (v[10] === 'A' ? 'B' : 'A') + v.slice(11) };
  });
  return { ...cred, proof: proofs };
}

describe('robot builders sign with two proofs by default', () => {
  it('gives an Ed25519 proof and an ML-DSA-44 proof under #key-2', async () => {
    const r = await party('robot.example.com');
    for (const cred of [
      await heartbeat(r.signer),
      await buildKillswitchCredential(r.signer, { target: 'did:web:arm.example.com', reason: 'test' }),
    ]) {
      const proofs = cred.proof as Obj[];
      expect(Array.isArray(proofs)).toBe(true);
      expect(proofs.map((p) => p.cryptosuite).sort()).toEqual([ED, ML]);
      expect(proofs.find((p) => p.cryptosuite === ML)!.verificationMethod).toBe(`${r.did}#key-2`);
    }
  });

  it('refuses a Signer with no ML-DSA key, and signs with Ed25519 alone on postQuantum false', async () => {
    const r = await classicalParty('old-robot.example.com');
    await expect(heartbeat(r.signer)).rejects.toThrow(/post-quantum key/);
    await expect(buildKillswitchCredential(r.signer, { target: 'did:web:x', reason: 't' })).rejects.toThrow(/post-quantum key/);
    const one = await heartbeat(r.signer, { postQuantum: false });
    expect(Array.isArray(one.proof)).toBe(false);
    expect((one.proof as Obj).cryptosuite).toBe(ED);
  });
});

describe('robot checks require the ML-DSA proof by default', () => {
  it('accepts both proofs under the known ML-DSA key, and refuses without the key', async () => {
    const r = await party('robot.example.com');
    const beat = await heartbeat(r.signer);
    expect(verifyRobotHeartbeat(beat, r.keys, { mldsaKeys: { [r.did]: r.ml } }).ok).toBe(true);
    expect(verifyRobotHeartbeat(beat, r.keys, { mldsaKeys: { [r.did]: r.signer.publicKeyMLDSAMultikey() } }).ok).toBe(true);
    expect(verifyRobotHeartbeat(beat, r.keys).ok).toBe(false);
    // The opt-out with no key known lets the Ed25519 proof decide.
    expect(verifyRobotHeartbeat(beat, r.keys, { requirePostQuantum: false }).ok).toBe(true);
  });

  it('refuses an Ed25519-only credential by default and takes it with the opt-out', async () => {
    const r = await classicalParty('old-robot.example.com');
    const beat = await heartbeat(r.signer, { postQuantum: false });
    expect(verifyRobotHeartbeat(beat, r.keys).ok).toBe(false);
    expect(verifyRobotHeartbeat(beat, r.keys, { requirePostQuantum: false }).ok).toBe(true);
  });

  it('refuses a proof set cut down to its Ed25519 proof, even on the opt-out when the ML-DSA key is known', async () => {
    const r = await party('robot.example.com');
    const stop = await buildKillswitchCredential(r.signer, { target: 'did:web:arm.example.com', reason: 'test' });
    const trusted = { trustedAuthorities: new Set([r.did]) };
    expect(verifyKillswitchCredential(stop, r.keys, { ...trusted, mldsaKeys: { [r.did]: r.ml } }).ok).toBe(true);
    const cut = edOnly(stop);
    expect(verifyKillswitchCredential(cut, r.keys, trusted).ok).toBe(false);
    expect(verifyKillswitchCredential(cut, r.keys, { ...trusted, mldsaKeys: { [r.did]: r.ml } }).ok).toBe(false);
    expect(
      verifyKillswitchCredential(cut, r.keys, { ...trusted, mldsaKeys: { [r.did]: r.ml }, requirePostQuantum: false }).ok
    ).toBe(false);
  });

  it('refuses a wrong ML-DSA key and a changed ML-DSA proof', async () => {
    const r = await party('robot.example.com');
    const beat = await heartbeat(r.signer);
    const wrong = generateMLDSAKeyPair(44).publicKey;
    expect(verifyRobotHeartbeat(beat, r.keys, { mldsaKeys: { [r.did]: wrong } }).ok).toBe(false);
    expect(verifyRobotHeartbeat(beat, r.keys, { mldsaKeys: { [r.did]: wrong }, requirePostQuantum: false }).ok).toBe(false);
    const changed = changeMl(beat);
    expect(verifyRobotHeartbeat(changed, r.keys, { mldsaKeys: { [r.did]: r.ml } }).ok).toBe(false);
    expect(verifyRobotHeartbeat(changed, r.keys, { mldsaKeys: { [r.did]: r.ml }, requirePostQuantum: false }).ok).toBe(false);
  });

  it('checks a geoscoped grant with two proofs (a disconnected-edge credential)', async () => {
    const op = await party('operator.example.com');
    const grant = await buildGeoscopedGrant(op.signer, {
      holderDid: 'did:web:robot.example.com',
      grantId: 'g-1',
      region: { type: 'sphere', centerM: [0, 0, 0], radiusM: 50 },
      validSeconds: 600,
    });
    const now = new Date();
    expect(verifyGeoscopedGrant(grant, op.keys, undefined, now, { mldsaKeys: { [op.did]: op.ml } })).toBeTruthy();
    expect(verifyGeoscopedGrant(grant, op.keys, undefined, now)).toBeUndefined();
    expect(verifyGeoscopedGrant(edOnly(grant), op.keys, undefined, now, { mldsaKeys: { [op.did]: op.ml } })).toBeUndefined();
  });

  it('rejects bad rule inputs', async () => {
    const r = await party('robot.example.com');
    const beat = await heartbeat(r.signer);
    expect(() => verifyRobotHeartbeat(beat, r.keys, { requirePostQuantum: 'no' as never })).toThrow(TypeError);
    expect(() => verifyRobotHeartbeat(beat, r.keys, { mldsaKeys: { [r.did]: 'zNotMlDsa' } })).toThrow(TypeError);
    expect(() => verifyRobotHeartbeat(beat, r.keys, { mldsaKeys: { 'not-a-did': r.ml } })).toThrow(TypeError);
  });
});

describe('the robot handshake with two proofs', () => {
  it('runs hello, accept and confirm end to end', async () => {
    const a = await party('a.example.com');
    const b = await party('b.example.com');
    const policyB = new TrustPolicy({ trustedDomains: ['a.example.com'] });
    const hello = await buildHello(a.signer, { proposedScope: ['lift', 'move'], peerDid: b.did });
    expect((hello.proof as Obj[]).length).toBe(2);
    // B needs A's ML-DSA key to read the hello.
    await expect(
      buildAccept(b.signer, { hello, helloKeys: a.keys, policy: policyB, offeredScope: ['move'] })
    ).rejects.toThrow();
    const accept = await buildAccept(b.signer, {
      hello,
      helloKeys: a.keys,
      mldsaKeys: { [a.did]: a.ml },
      policy: policyB,
      offeredScope: ['move'],
    });
    const nonce = hello.nonce as string;
    expect(verifyAccept(accept, b.keys, { hello, expectedNonce: nonce }).ok).toBe(false);
    const { ok, session } = verifyAccept(accept, b.keys, { hello, expectedNonce: nonce, mldsaKeys: { [b.did]: b.ml } });
    expect(ok).toBe(true);
    expect(session!.scope).toEqual(['move']);
    const confirm = await buildConfirm(a.signer, { session: session! });
    expect(verifyConfirm(confirm, a.keys, { accept, mldsaKeys: { [a.did]: a.ml } })).toBe(true);
    expect(verifyConfirm(confirm, a.keys, { accept })).toBe(false);
    expect(verifyConfirm(edOnly(confirm), a.keys, { accept, mldsaKeys: { [a.did]: a.ml } })).toBe(false);
  });
});

describe('references between records', () => {
  it('refuses a handover acknowledgement against a handover cut down to its Ed25519 proof', async () => {
    const robot = await party('robot.example.com');
    const person = await party('person.example.com');
    const scope = { maxForceN: 20, maxSpeedNearHumansMps: 0.25 };
    const ho = await buildHumanHandover(robot.signer, { recipient: person.did, objectId: 'cup', forceN: 5, speedMps: 0.2, scope });
    const ack = await buildHandoverAck(person.signer, { handover: ho });
    expect((ack.credentialSubject as Obj).handoverRef).toBe(proofReference(ho));
    const known = { mldsaKeys: { [person.did]: person.ml } };
    expect(verifyHandoverAck(ack, person.keys, { handover: ho, ...known }).ok).toBe(true);
    expect(verifyHandoverAck(ack, person.keys, { handover: edOnly(ho), ...known }).ok).toBe(false);
    expect(verifyHandoverAck(ack, person.keys, { handover: changeMl(ho), ...known }).ok).toBe(false);
  });

  it('links a wear chain by proofReference', async () => {
    const r = await party('robot.example.com');
    const first = await buildWearAttestation(r.signer, { robotDid: r.did, wearLevel: 0.1 });
    const next = await buildWearAttestation(r.signer, { robotDid: r.did, wearLevel: 0.2, prevProof: proofReference(first) });
    const known = { mldsaKeys: { [r.did]: r.ml } };
    expect(verifyWearChain([first, next], r.keys, known).ok).toBe(true);
    const badLink = await buildWearAttestation(r.signer, {
      robotDid: r.did,
      wearLevel: 0.2,
      prevProof: (first.proof as Obj[]).find((p) => p.cryptosuite === ED)!.proofValue,
    });
    expect(verifyWearChain([first, badLink], r.keys, known).ok).toBe(false);
  });

  it('checks consent evidence and its token with both proofs', async () => {
    const robot = await party('robot.example.com');
    const person = await party('person.example.com');
    const captureHash = 'u' + Buffer.alloc(32, 7).toString('base64url');
    const token = await buildConsentToken(person.signer, { bystanderDid: person.did, captureHash, robotDid: robot.did });
    const evidence = await buildConsentEvidence(robot.signer, {
      robotDid: robot.did,
      captureHash,
      basis: 'explicit-consent',
      consentTokens: [token],
    });
    const both = { mldsaKeys: { [robot.did]: robot.ml, [person.did]: person.ml } };
    const opts = { consentTokens: [token], bystanderKeys: person.keys };
    expect(verifyConsentEvidence(evidence, robot.keys, { ...opts, ...both }).ok).toBe(true);
    expect(verifyConsentEvidence(evidence, robot.keys, { ...opts, mldsaKeys: { [robot.did]: robot.ml } }).ok).toBe(false);
    expect(verifyConsentEvidence(evidence, robot.keys, { ...opts, consentTokens: [edOnly(token)], ...both }).ok).toBe(false);
  });

  it('replays the shared proof reference vector', () => {
    const vector = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../../test-vectors/robotics/proof_reference_vector.json'), 'utf-8')
    ) as { cases: Array<{ name: string; record: unknown; expect: string | null }> };
    expect(vector.cases.length).toBeGreaterThan(10);
    for (const c of vector.cases) {
      expect(proofReference(c.record) ?? null, c.name).toBe(c.expect);
    }
  });
});

describe('the Gemini Robotics guard with two proofs', () => {
  const pin = async (signer: Signer) => ({ ed25519: await signer.getPublicKeyMultikey(), mldsa: signer.publicKeyMLDSAMultikey() });
  const cut = (credential: Record<string, any>) => ({
    ...credential,
    proof: (credential.proof as Array<Record<string, unknown>>).find((p) => p.cryptosuite === 'eddsa-jcs-2022'),
  });

  it('runs a granted call when the trust pins name both keys, and refuses it otherwise', async () => {
    const operator = await AgentIdentity.create(undefined, { persist: false });
    const robot = await AgentIdentity.create(undefined, { persist: false });
    const grant = await issueRobotGrant(operator.signer, {
      robot: robot.did,
      tools: ['run_instruction'],
      area: { type: 'box', minM: [0, 0, 0], maxM: [1, 1, 1] },
      limits: { maxForceN: 20, maxSpeedMps: 0.5 },
      validSeconds: 3600,
    });
    const trust = { [operator.did]: await pin(operator.signer) };
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'er2-pq-'));
    let order: Record<string, unknown> | undefined;
    const tool = {
      declaration: { name: 'run_instruction', parameters: { type: 'OBJECT', properties: { instruction: { type: 'STRING' } } } },
      run: () => {
        order = currentRobotOrder();
        return 'started';
      },
      robotTool: { instruction: 'instruction' },
    };
    const call = (options: Record<string, unknown>, file: string) =>
      guardRobotTools([tool as never], { robot: robot.signer, grant, trust, trail: path.join(dir, file), ...options }).call(
        'run_instruction',
        { instruction: 'wipe the table' },
      );
    expect(await call({}, 'a.jsonl')).toEqual({ output: 'started' });
    expect(((order as any).proof as unknown[]).length).toBe(2);
    const motor = { robot: robot.did, robotKey: await pin(robot.signer), trust, point: [0.5, 0.5, 0.2], forceN: 5, speedMps: 0.3, nearHumans: false };
    expect((await checkMotorCommand(order, motor)).ok).toBe(true);
    // The robot's ML-DSA key comes only from its pin.
    expect((await checkMotorCommand(order, { ...motor, robotKey: undefined })).reasons).toEqual(['order_not_verified']);
    expect((await checkMotorCommand(order, { ...motor, robotKey: await robot.signer.getPublicKeyMultikey() })).ok).toBe(false);
    expect((await checkMotorCommand(cut(order as never), motor)).ok).toBe(false);
    // An operator pinned by the Ed25519 key alone, or a grant with its ML-DSA proof cut, is refused.
    const bare = { [operator.did]: await operator.signer.getPublicKeyMultikey() };
    expect(await call({ trust: bare }, 'b.jsonl')).toHaveProperty('error');
    expect((await checkMotorCommand(order, { ...motor, trust: bare })).ok).toBe(false);
    for (const part of ['toolGrant', 'areaGrant']) {
      expect(await call({ grant: { ...grant, [part]: cut(grant[part] as never) } }, `${part}.jsonl`)).toHaveProperty('error');
    }
    const stranger = await AgentIdentity.create(undefined, { persist: false });
    const wrong = { [operator.did]: { ...(await pin(operator.signer)), mldsa: stranger.signer.publicKeyMLDSAMultikey() } };
    expect(await call({ trust: wrong }, 'c.jsonl')).toHaveProperty('error');
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('refuses a pin that names a key a robot check does not read', async () => {
    const operator = await AgentIdentity.create(undefined, { persist: false });
    const robot = await AgentIdentity.create(undefined, { persist: false });
    const grant = await issueRobotGrant(operator.signer, {
      robot: robot.did,
      tools: ['run_instruction'],
      area: { type: 'box', minM: [0, 0, 0], maxM: [1, 1, 1] },
      validSeconds: 3600,
    });
    const options = (key: unknown) => ({ robot: robot.signer, grant, trust: { [operator.did]: key }, trail: path.join(os.tmpdir(), 'unused.jsonl') });
    expect(() => guardRobotTools([], options({ mldsa: operator.signer.publicKeyMLDSAMultikey() }))).toThrow(/Ed25519/);
    expect(() => guardRobotTools([], options({ ed25519: 'z', slhdsa128: 'u' }))).toThrow(/slhdsa128/);
  });

  it('accepts an operator pinned by its Ed25519 key alone only with postQuantum: false, and logs it', async () => {
    const operator = await AgentIdentity.create(undefined, { persist: false });
    const robot = await AgentIdentity.create(undefined, { persist: false });
    const area = { type: 'box', minM: [0, 0, 0], maxM: [1, 1, 1] };
    const grant = await issueRobotGrant(operator.signer, { robot: robot.did, tools: ['run_instruction'], area, validSeconds: 3600, postQuantum: false });
    expect(Array.isArray((grant.toolGrant as Record<string, unknown>).proof)).toBe(false);
    const bare = { [operator.did]: await operator.signer.getPublicKeyMultikey() };
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'er2-pq-'));
    let order: Record<string, unknown> | undefined;
    const tool = {
      declaration: { name: 'run_instruction', parameters: { type: 'OBJECT', properties: { instruction: { type: 'STRING' } } } },
      run: () => {
        order = currentRobotOrder();
        return 'started';
      },
      robotTool: { instruction: 'instruction' },
    };
    const call = (options: Record<string, unknown>, file: string) =>
      guardRobotTools([tool as never], { robot: robot.signer, grant, trust: bare, trail: path.join(dir, file), ...options }).call(
        'run_instruction',
        { instruction: 'wipe the table' },
      );
    expect(await call({}, 'a.jsonl')).toHaveProperty('error');
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      expect(await call({ postQuantum: false }, 'b.jsonl')).toEqual({ output: 'started' });
      expect(warn.mock.calls.some((c) => String(c[0]).includes('postQuantum: false'))).toBe(true);
      expect(Array.isArray((order as Record<string, unknown>).proof)).toBe(false);
      const motor = { robot: robot.did, robotKey: await robot.signer.getPublicKeyMultikey(), trust: bare, point: [0.5, 0.5, 0.2] };
      expect((await checkMotorCommand(order, motor)).ok).toBe(false);
      expect((await checkMotorCommand(order, { ...motor, postQuantum: false })).ok).toBe(true);
      // A pinned ML-DSA key still needs its proof, with the opt-out too.
      const pinnedOperator = { [operator.did]: { ed25519: bare[operator.did], mldsa: operator.signer.publicKeyMLDSAMultikey() } };
      expect(await call({ postQuantum: false, trust: pinnedOperator }, 'c.jsonl')).toHaveProperty('error');
      expect(() => guardRobotTools([], { robot: robot.signer, grant, trust: bare, trail: path.join(dir, 'd.jsonl'), postQuantum: 'no' as never })).toThrow(
        /postQuantum/,
      );
    } finally {
      warn.mockRestore();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
