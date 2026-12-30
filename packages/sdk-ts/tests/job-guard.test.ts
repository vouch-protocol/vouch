/**
 * The TypeScript guard counts calls under a job card the way the Python guard
 * does: the core's `job.guard` says each step (check, mark, late checks,
 * take, answer), and a refused call takes no slot.
 */
import { describe, expect, it } from 'vitest';

import {
  AgentIdentity,
  Guard,
  MemoryReplayStore,
  Signer,
  generateIdentity,
  policyFromObject,
  requireGuard,
} from '../src/index';
import { attachSignature, prepareProof } from '../src/data-integrity';
import { MemoryJobStore, issueJobCard, jobCallResource, jobOf, newJobIds, signJobStop } from '../src/job';
import { withRealDefaults } from './pq-defaults-helper';

const BODY = {
  title: 'Look up 2 customers',
  endsIn: 3600,
  lines: [
    { action: 'crm_lookup', different: 'customer_id', max: 2 },
    { action: 'run_tests' },
    { action: 'deploy', ask: true },
    { action: 'send_email', max: 1, where: { to: { value: 'asha@acme.com' } } },
  ],
};

/** Policy sections that replace the fixture's own, made from the owner. */
type More = (owner: AgentIdentity) => Promise<Record<string, unknown>>;

async function family(withStore = true, audit?: unknown, more?: More) {
  // The owner holds an ML-DSA key, as a new identity does by default, so its
  // card names that key and is signed with both keys.
  const owner = await withRealDefaults(() => AgentIdentity.create(undefined, { persist: false }));
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const store = new MemoryJobStore();
  const card = await issueJobCard(owner, agent.did, BODY, { storeId: store.storeId, target: 'acme-dev' });
  const cardId = String((card.credentialSubject as { intent: { resource: string } }).intent.resource).slice(4);
  const policy = policyFromObject(
    {
      version: 1,
      target: 'acme-dev',
      trust: { roots: [owner.did] },
      checks: { revocation: false },
      rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
      ...(more ? await more(owner) : {}),
    },
    { env: {} },
  );
  const guard = new Guard(policy, {
    replayStore: new MemoryReplayStore(),
    ...(withStore ? { jobStore: store } : {}),
    ...(audit !== undefined ? { audit: audit as never } : {}),
  });
  const sign = (action: string, args: Record<string, unknown>) =>
    agent.sign({
      intent: { action, target: 'acme-dev', resource: jobCallResource(cardId, args) },
      parentCredential: card,
    });
  const tool = (action: string) => requireGuard(guard, async (a: Record<string, unknown>) => a, { action });
  return { store, sign, tool, guard, owner, agent, card };
}

async function code(run: Promise<unknown>): Promise<string> {
  try {
    await run;
    return 'allowed';
  } catch (error) {
    return String((error as { decision?: { code?: string } }).decision?.code);
  }
}

describe('the guard counts calls under a job card', () => {
  it('lets two different customers through, the same one again, and stops the third', async () => {
    const { store, sign, tool } = await family();
    const lookup = tool('crm_lookup');
    for (const id of ['C1', 'C2', 'C1']) {
      const args = { customer_id: id };
      expect(await code(lookup({ ...args, credential: await sign('crm_lookup', args) }))).toBe('allowed');
    }
    const third = { customer_id: 'C3' };
    expect(await code(lookup({ ...third, credential: await sign('crm_lookup', third) }))).toBe('job_full');
    const lines = store.read().lines;
    expect(lines.map((l) => l.values)).toEqual([2]);
    expect(store.read().requests.map((r) => r.kind)).toEqual(['full']);
  });

  it('asks the owner first for an ask line, and refuses a call that is not on the card', async () => {
    const { sign, tool } = await family();
    const prod = { env: 'prod' };
    expect(await code(tool('deploy')({ ...prod, credential: await sign('deploy', prod) }))).toBe('job_ask');
    const eve = { to: 'eve@evil.example' };
    expect(await code(tool('send_email')({ ...eve, credential: await sign('send_email', eve) }))).toBe('job_outside');
  });

  it('marks a signed call used before it counts, so a replay takes no slot', async () => {
    const { store, sign, tool } = await family();
    const lookup = tool('crm_lookup');
    const args = { customer_id: 'C1' };
    const credential = await sign('crm_lookup', args);
    expect(await code(lookup({ ...args, credential }))).toBe('allowed');
    await expect(lookup({ ...args, credential })).rejects.toThrow('credential already used');
    expect(store.read().lines.map((l) => l.n)).toEqual([1]);
  });

  it('refuses arguments the credential did not sign', async () => {
    const { sign, tool } = await family();
    const credential = await sign('crm_lookup', { customer_id: 'C1' });
    const reason = await tool('crm_lookup')({ customer_id: 'C2', credential }).catch((e) => String(e));
    expect(reason).toContain('credential does not match request');
  });

  it('refuses every counted or free call when the guard has no job store', async () => {
    const { sign, tool } = await family(false);
    const args = { customer_id: 'C1' };
    expect(await code(tool('crm_lookup')({ ...args, credential: await sign('crm_lookup', args) }))).toBe(
      'job_store_unavailable',
    );
    expect(await code(tool('run_tests')({ credential: await sign('run_tests', {}) }))).toBe('job_store_unavailable');
  });

  it('stops every call once the job is stopped', async () => {
    const { store, sign, tool } = await family();
    store.stop();
    expect(await code(tool('run_tests')({ credential: await sign('run_tests', {}) }))).toBe('job_stopped');
  });
});

/** A did:key signer with an Ed25519 key and nothing else. */
async function ed25519Only(): Promise<Signer> {
  const keys = await generateIdentity();
  return new Signer({ privateKey: keys.privateKeyJwk, did: `did:key:${keys.publicKeyMultikey}` });
}

describe('an owner with an ML-DSA key', () => {
  const suites = (doc: unknown) => (doc as { proof: { cryptosuite: string }[] }).proof.map((p) => p.cryptosuite);
  const BOTH = ['eddsa-jcs-2022', 'mldsa44-jcs-2024'];

  it('signs the card, the yes and the stop twice, and the guard wants both', async () => {
    const { store, sign, tool, owner, card } = await family();
    expect(suites(card)).toEqual(BOTH);
    expect(jobOf(card)?.mldsaPublicKey).toBe(owner.signer.publicKeyMLDSAMultikey());

    const args = { customer_id: 'C1' };
    expect(await code(tool('crm_lookup')({ ...args, credential: await sign('crm_lookup', args) }))).toBe('allowed');
    expect(store.read().lines.map((l) => l.n)).toEqual([1]);

    const prod = { env: 'prod' };
    const deploy = async () => code(tool('deploy')({ ...prod, credential: await sign('deploy', prod) }));
    expect(await deploy()).toBe('job_ask');
    const request = store.read().requests[0];
    const yes = await owner.signJobApproval(card, request);
    expect(suites(yes)).toEqual(BOTH);
    store.approve(request.n, yes, card);
    expect(await deploy()).toBe('allowed');
    expect(await deploy()).toBe('job_ask');

    const stop = await owner.signJobStop(card);
    expect(suites(stop)).toEqual(BOTH);
    store.stop(stop, card);
    expect(await code(tool('run_tests')({ credential: await sign('run_tests', {}) }))).toBe('job_stopped');
  });

  it('is refused at the guard once the ML-DSA proof is taken off the card', async () => {
    const { store, sign, tool, agent } = await family();
    // The agent's own SDK refuses to sign under such a card, so the agent
    // takes the proof off the card inside a signed call and signs it again.
    const resigned = async (change: (card: any) => any) => {
      const call = JSON.parse(JSON.stringify(await sign('run_tests', {})));
      delete call.proof;
      const link = call.credentialSubject.delegationChain[0];
      link.parentCredential = change(link.parentCredential);
      const { proof, signingInput } = prepareProof(call, {
        verificationMethod: agent.signer.verificationMethodId(),
        created: new Date(String(call.validFrom)),
      });
      return { ...call, proof: attachSignature(proof, await agent.signer.signBytes(signingInput)) };
    };
    const stripped = await resigned((card) => ({ ...card, proof: card.proof[0] }));
    // The guard says it could not check the grant's signature.
    expect(await code(tool('run_tests')({ credential: stripped }))).toBe('link_signature_invalid');
    expect(store.read().members).toEqual([]);
    // The same re-signing with the card left whole passes, so the missing proof is what was refused.
    const whole = await resigned((card) => card);
    expect(await code(tool('run_tests')({ credential: whole }))).toBe('allowed');
  });

  it('with requirePostQuantumJobCards, wants the owner pinned and asks nothing more of the agent', async () => {
    const credential = { requirePostQuantumJobCards: true };
    const pinned: More = async (owner) => ({
      credential,
      trust: {
        roots: [owner.did],
        keys: { [owner.did]: { ed25519: await owner.signer.getPublicKeyMultikey(), mldsa: owner.signer.publicKeyMLDSAMultikey() } },
      },
    });
    const { store, sign, tool, owner, card } = await family(true, undefined, pinned);
    const args = { customer_id: 'C1' };
    const call = await sign('crm_lookup', args);
    // The agent's own call carries the Ed25519 proof alone.
    expect((call as { proof: { cryptosuite: string } }).proof.cryptosuite).toBe('eddsa-jcs-2022');
    expect(await code(tool('crm_lookup')({ ...args, credential: call }))).toBe('allowed');
    const prod = { env: 'prod' };
    const deploy = async () => code(tool('deploy')({ ...prod, credential: await sign('deploy', prod) }));
    expect(await deploy()).toBe('job_ask');
    const request = store.read().requests[0];
    store.approve(request.n, await owner.signJobApproval(card, request), card);
    expect(await deploy()).toBe('allowed');

    // No pin, or a pin with Ed25519 alone: the card is refused, nothing counted.
    const unpinned: More[] = [
      async (o) => ({ credential, trust: { roots: [o.did] } }),
      async (o) => ({ credential, trust: { roots: [o.did], keys: { [o.did]: { ed25519: await o.signer.getPublicKeyMultikey() } } } }),
    ];
    for (const more of unpinned) {
      const other = await family(true, undefined, more);
      expect(await code(other.tool('crm_lookup')({ ...args, credential: await other.sign('crm_lookup', args) }))).toBe('job_no_card');
      expect(other.store.read().lines).toEqual([]);
    }
  });

  it('needs that key for the yes and the stop', async () => {
    const { card } = await family();
    const bare = await ed25519Only();
    await expect(signJobStop(bare, card)).rejects.toThrow(/holds none/);
  });

  it('keeps one signature for an owner with no ML-DSA key of its own', async () => {
    const owner = await ed25519Only();
    expect(owner.hasMLDSAKey()).toBe(false);
    const card = await issueJobCard(owner, 'did:web:agent.example', BODY, { storeId: newJobIds().storeId, target: 't' });
    expect(Array.isArray(card.proof)).toBe(false);
    expect(jobOf(card)?.mldsaPublicKey).toBeUndefined();
    const stop = await signJobStop(owner, card);
    expect(Array.isArray(stop.proof)).toBe(false);
  });
});

describe('owners, entries and the package entry', () => {
  it('lets the owner sign a yes and a stop with their own identity', async () => {
    const { store, sign, tool, owner, card } = await family();
    const prod = { env: 'prod' };
    expect(await code(tool('deploy')({ ...prod, credential: await sign('deploy', prod) }))).toBe('job_ask');
    const request = store.read().requests[0];
    const yes = await owner.signJobApproval(card, request);
    store.approve(request.n, yes, card);
    expect(await code(tool('deploy')({ ...prod, credential: await sign('deploy', prod) }))).toBe('allowed');
    const stop = await owner.signJobStop(card);
    store.stop(stop, card);
    expect(await code(tool('run_tests')({ credential: await sign('run_tests', {}) }))).toBe('job_stopped');
  });

  it('refuses a yes or a stop signed by anyone but the owner', async () => {
    const { store, sign, tool, card } = await family();
    const prod = { env: 'prod' };
    await code(tool('deploy')({ ...prod, credential: await sign('deploy', prod) }));
    const stranger = await AgentIdentity.create(undefined, { persist: false });
    await expect(stranger.signJobApproval(card, store.read().requests[0])).rejects.toThrow();
    await expect(stranger.signJobStop(card)).rejects.toThrow();
  });

  it('exports what an agent needs to sign under a card from the package entry', async () => {
    const entry = (await import('../src/index')) as Record<string, unknown>;
    const names = ['jobCallResource', 'newJobIds', 'jobCardText', 'jobCardFromText', 'showJobCard'];
    for (const name of [...names, 'signJobApproval', 'signJobStop']) expect(typeof entry[name], name).toBe('function');
  });

  it('takes no slot when the audit entry the policy requires cannot be written', async () => {
    if (process.platform === 'win32' || (typeof process.geteuid === 'function' && process.geteuid() === 0)) return;
    const fs = await import('node:fs');
    const os = await import('node:os');
    const path = await import('node:path');
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-job-audit-'));
    const trail = path.join(folder, 'audit.jsonl');
    const { store, sign, tool } = await family(true, { file: trail, required: true });
    const send = tool('send_email');
    const args = { to: 'asha@acme.com' };
    const credential = await sign('send_email', args);
    fs.rmSync(trail, { force: true });
    fs.chmodSync(folder, 0o500);
    let first: string;
    try {
      first = await send({ ...args, credential }).then(
        () => 'allowed',
        (e) => String((e as { decision?: { reason?: string } }).decision?.reason),
      );
    } finally {
      fs.chmodSync(folder, 0o700);
    }
    expect(first).toBe('audit not written');
    expect(store.read().lines).toEqual([]);
    // The same credential goes through once the trail can be written.
    expect(await code(send({ ...args, credential }))).toBe('allowed');
    expect(store.read().lines.map((l) => l.n)).toEqual([1]);
  });
});
