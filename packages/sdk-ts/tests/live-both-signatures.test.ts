/**
 * Live messages with both signatures, Ed25519 and ML-DSA: heartbeats, live
 * passes, job pass requests, session proofs and a counter's answers. The
 * second key always comes from a place the reader trusts already.
 */
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as readline from 'node:readline';

import { afterEach, describe, expect, it } from 'vitest';

import {
  AgentIdentity,
  Guard,
  HeartbeatRefused,
  HeartbeatSession,
  MemoryReplayStore,
  Vitals,
  VitalsJobStore,
  policyFromObject,
  verifyEquivocationProof,
  verifyLivePass,
  vitalsAt,
} from '../src/index';
import { issueJobCard, jobCallResource, newJobIds } from '../src/job';
import { POST_QUANTUM_DEFAULTS } from '../src/pq-defaults';
import { PYTHON, mustHavePythonVitals, skipPythonVitals } from './helpers/vitals-counter';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

useRealPostQuantumDefaults();

type Json = Record<string, unknown>;
const make = () => AgentIdentity.create(undefined, { persist: false });
const mldsa = (agent: AgentIdentity) => agent.signer.publicKeyMLDSAMultikey();

const running: AgentIdentity[] = [];
afterEach(() => {
  for (const agent of running.splice(0)) agent.stopHeartbeats();
});

/** An identity with no ML-DSA key. */
async function without(): Promise<AgentIdentity> {
  POST_QUANTUM_DEFAULTS.newIdentity = false;
  try {
    return await make();
  } finally {
    POST_QUANTUM_DEFAULTS.newIdentity = true;
  }
}

async function reasons(vitals: Vitals, heartbeat: unknown): Promise<string[]> {
  try {
    await vitals.check(heartbeat as Json);
  } catch (error) {
    if (error instanceof HeartbeatRefused) return error.reasons;
    throw error;
  }
  return [];
}

describe('a heartbeat', () => {
  it('has both signatures, and so does the live pass', async () => {
    const agent = await make();
    const identity = await make();
    const vitals = new Vitals(identity, { agentKeys: [agent] });
    const heartbeat = await agent.heartbeat({ to: vitals.did });
    running.push(agent);
    expect(heartbeat.proof).toHaveLength(2);
    const livePass = await vitals.check(heartbeat);
    expect(livePass.proof).toHaveLength(2);
    const key = { ed25519: null, mldsa: mldsa(identity) };
    expect(verifyLivePass(livePass, { [vitals.did]: key })).toEqual({ ok: true, reason: 'live_pass_ok' });
    // The Ed25519 key alone, one signature alone, and another ML-DSA key.
    expect(verifyLivePass(livePass, [vitals.did]).reason).toMatch(/^mldsa_key_missing/);
    const cut = { ...livePass, proof: (livePass.proof as Json[])[0] };
    expect(verifyLivePass(cut, { [vitals.did]: key }).reason).toMatch(/^post_quantum_required/);
    expect(verifyLivePass(cut, [vitals.did], { requirePostQuantum: false }).ok).toBe(true);
    expect(verifyLivePass(livePass, { [vitals.did]: { ed25519: null, mldsa: mldsa(agent) } }).ok).toBe(false);
  });

  it('is refused with one signature, or from an agent whose key nobody gave', async () => {
    const agent = await make();
    const identity = await make();
    const heartbeat = await agent.heartbeat({ to: identity.did });
    running.push(agent);
    const vitals = new Vitals(identity);
    expect(await reasons(vitals, heartbeat)).toEqual(['mldsa_key_missing']);
    vitals.trustAgent(agent.agentLine);
    const cut = { ...heartbeat, proof: (heartbeat.proof as Json[])[0] };
    expect(await reasons(vitals, cut)).toEqual(['post_quantum_required']);
    const swapped = { ...heartbeat, proof: [(heartbeat.proof as Json[])[0], { ...(heartbeat.proof as Json[])[1], proofValue: `u${'A'.repeat(3227)}` }] };
    expect(await reasons(vitals, swapped)).toEqual(['signature_invalid']);
    expect(await reasons(vitals, heartbeat)).toEqual([]);
  });

  it('is never signed quietly with one key', async () => {
    const agent = await without();
    const identity = await make();
    await expect(agent.heartbeat({ to: identity.did })).rejects.toThrow(/postQuantum: false/);
    expect(() => new Vitals(agent)).toThrow(/postQuantum: false/);
    const heartbeat = await agent.heartbeat({ to: identity.did, postQuantum: false });
    running.push(agent);
    expect(Array.isArray(heartbeat.proof)).toBe(false);
    await expect(agent.heartbeat({ to: identity.did, postQuantum: true })).rejects.toThrow(/stopHeartbeats/);
    const older = new Vitals(identity, { requirePostQuantum: false, postQuantum: false });
    expect(Array.isArray((await older.check(heartbeat)).proof)).toBe(false);
  });

  it('is refused when a member changed after signing', async () => {
    const agent = await make();
    const vitals = new Vitals(await make(), { agentKeys: { [agent.did]: { mldsa: mldsa(agent) } } });
    const heartbeat = await agent.heartbeat({ to: vitals.did });
    running.push(agent);
    expect(await reasons(vitals, { ...heartbeat, requested_ttl: 1 })).toEqual(['signature_invalid']);
  });
});

it('two openings after one session prove a copied key with both signatures alone', async () => {
  const agent = await make();
  const vitals = await make();
  const openings = await Promise.all(
    [1, 2].map(() => new HeartbeatSession(agent, vitals.did, 'urn:uuid:earlier').build()),
  );
  const evidence = (heartbeats: Json[]) => ({ type: 'VouchHeartbeatEquivocation', agent: agent.did, heartbeats });
  const mldsaPublicKey = mldsa(agent);
  const check = (heartbeats: Json[], options = {}) => verifyEquivocationProof(evidence(heartbeats), agent.did, options);
  expect(check(openings, { mldsaPublicKey })).toEqual({ valid: true, reason: 'equivocation_proven' });
  expect(check(openings).reason).toBe('mldsa_key_missing');
  expect(check(openings, { mldsaPublicKey: mldsa(vitals) }).reason).toBe('proof_signature_invalid');
  const cut = openings.map((o) => ({ ...o, proof: (o.proof as Json[])[0] }));
  expect(check(cut, { mldsaPublicKey }).reason).toBe('post_quantum_required');
  expect(check(cut, { requirePostQuantum: false }).valid).toBe(true);
  expect(() => check(openings, { mldsaPublicKey: 'not a key' })).toThrow();
});

describe('a guard with a trusted vitals service', () => {
  const policy = (vitals: string, keys: Json, more: Json = {}) =>
    policyFromObject(
      {
        version: 1,
        target: 'billing',
        trust: { issuers: [vitals], keys },
        heartbeat: { vitals: [vitals] },
        checks: { revocation: false },
        rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
        audit: false,
        ...more,
      },
      { env: {} },
    );

  it('needs its ML-DSA key, or says that one signature is enough', async () => {
    const identity = await make();
    const ed25519 = identity.did.slice('did:key:'.length);
    expect(() => new Guard(policy(identity.did, {}))).toThrow(/vouch whoami --mldsa-key.*requirePostQuantum to false/s);
    expect(() => new Guard(policy(identity.did, { [identity.did]: { ed25519, mldsa: mldsa(identity) } }))).not.toThrow();
    expect(() => new Guard(policy(identity.did, {}, { credential: { requirePostQuantum: false } }))).not.toThrow();
  });
});

/** The Python vitals service of `helpers/vitals_job_pass.py`, with both signatures. */
async function pythonVitals(owner: AgentIdentity, agent: AgentIdentity) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-live-both-home-'));
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PYTHONPATH: path.resolve(__dirname, '..', '..', '..'),
    HOME: home,
    VOUCH_DIR: path.join(home, '.vouch'),
  };
  const script = path.join(__dirname, 'helpers', 'vitals_job_pass.py');
  const child = spawn(PYTHON, [script, owner.agentLine, '--both-signatures', agent.agentLine], { env });
  let stderr = '';
  child.stderr.on('data', (chunk) => (stderr += String(chunk)));
  const line = await new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`the Python vitals service said nothing: ${stderr}`)), 60_000);
    readline.createInterface({ input: child.stdout }).once('line', (first) => {
      clearTimeout(timer);
      resolve(first);
    });
  });
  const close = () => {
    child.stdin.end();
    fs.rmSync(home, { recursive: true, force: true });
  };
  return { ...(JSON.parse(line) as { url: string; vitals: string; mldsa: string }), close };
}

describe.skipIf(skipPythonVitals && !mustHavePythonVitals)('with a Python vitals service', { timeout: 120_000 }, () => {
  it('a call under a card carries both signatures from end to end', async () => {
    const [owner, lead] = [await make(), await make()];
    const vitals = await pythonVitals(owner, lead);
    try {
      const card = async (name: string) =>
        (await issueJobCard(
          owner,
          lead.agentLine,
          { title: 'Look up customers', endsIn: 3600, vitals: name, lines: [{ action: 'crm_lookup', max: 20 }] } as never,
          { storeId: newJobIds().storeId, target: 'acme-dev' },
        )) as unknown as Json;
      const named = await card(`${vitals.vitals}=${vitals.mldsa}`);
      await lead.startHeartbeats(vitalsAt(vitals.url, vitals.vitals), { every: 30, card: named });
      running.push(lead);
      const pass = await lead.jobPass();
      expect(pass?.proof).toHaveLength(2);
      expect((pass!.credentialSubject as Json).sessionMldsaKey).toMatch(/^u/);

      const guard = (more: Json = {}, store: Json = {}) =>
        new Guard(
          policyFromObject(
            {
              version: 1,
              target: 'acme-dev',
              trust: { roots: [owner.did], keys: { [owner.did]: { ed25519: owner.did.slice(8), mldsa: mldsa(owner) }, ...more } },
              checks: { revocation: false },
              rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
              audit: false,
            },
            { env: {} },
          ),
          {
            replayStore: new MemoryReplayStore(),
            jobStore: new VitalsJobStore(vitals.url, { vitals: vitals.vitals, storeId: vitals.vitals, ...store }),
          },
        );
      let n = 0;
      const call = async (at: Guard, change: (sent: Json) => Json = (sent) => sent) => {
        const args = { customer_id: `C${n++}` };
        const cardId = String((named.credentialSubject as { intent: { resource: string } }).intent.resource).slice(4);
        const resource = jobCallResource(cardId, args);
        const credential = (await lead.sign({
          intent: { action: 'crm_lookup', target: 'acme-dev', resource },
          parentCredential: named,
        } as never)) as unknown as Json;
        const sent = { livePass: await lead.jobPass(), sessionProof: lead.sessionProof(credential) };
        return at.check(credential, { action: 'crm_lookup', resource, arguments: args, ...change(sent as Json) } as never);
      };

      // The card names the service's key, and the policy pins the card's owner.
      expect(await call(guard())).toMatchObject({ allowed: true });
      const own = guard();
      const first = (sent: Json, name: string) => ({ ...sent, [name]: (sent[name] as Json[])[0] });
      expect((await call(own, (sent) => first(sent, 'sessionProof'))).code).toBe('job_session_proof_invalid');
      expect((await call(own, (sent) => ({ ...sent, livePass: first(sent.livePass as Json, 'proof') }))).allowed).toBe(false);

      // The policy pins another key for it: the card does not stand above that.
      const wrong = { [vitals.vitals]: { ed25519: vitals.vitals.slice(8), mldsa: mldsa(lead) } };
      expect((await call(guard(wrong))).code).toBe('job_pass_wrong_vitals');
      // The store was given another key.
      expect((await call(guard({}, { mldsaKey: mldsa(lead) }))).allowed).toBe(false);
    } finally {
      vitals.close();
    }
  });
});
