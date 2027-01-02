/**
 * Tools signed by a helper that holds a job card (`signTools`,
 * `signAiSdkTools`, `signMastraTools`) and calls sent with `callMcpTool`:
 * each call is signed under the card the helper holds, and a guard counts it.
 * Mirrors tests/test_job_card_wrappers.py and tests/test_job_card_mcp.py.
 */
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import {
  AgentIdentity,
  AiSdkSigningRefused,
  Guard,
  MemoryJobStore,
  MemoryReplayStore,
  Vitals,
  callMcpTool,
  checkAgentCard,
  checkToolCall,
  issueReplicaIdentity,
  policyFromObject,
  signAiSdkTools,
  signMastraTools,
  signTools,
  type AiSdkSignOptions,
  type Decision,
  type VouchCredential,
} from '../src/index';
import { issueJobCard, jobCallResource, jobRule, jobTime, newJobIds, sessionProofProblem } from '../src/job';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

useRealPostQuantumDefaults();

type Obj = Record<string, unknown>;

const TARGET = 'shop';
const BODY = {
  title: 'Look up 2 customers',
  endsIn: 3600,
  lines: [
    { action: 'crm_lookup', different: 'customer_id', max: 2 },
    { action: 'send_email', max: 1, where: { to: { value: 'asha@acme.com' } } },
    { action: 'deploy', ask: true },
  ],
};

let ran: string[];
let running: AgentIdentity[];
beforeEach(() => {
  ran = [];
  running = [];
  vi.stubEnv('VOUCH_GRANT', undefined as unknown as string);
  delete process.env.VOUCH_GRANT;
});
afterEach(() => {
  for (const agent of running) agent.stopHeartbeats();
  vi.unstubAllEnvs();
});

const newAgent = () => AgentIdentity.create(undefined, { persist: false });
const proofs = (credential: unknown): number => [(credential as { proof: unknown }).proof].flat().length;
const intentOf = (credential: unknown): Obj =>
  (credential as { credentialSubject: { intent: Obj } }).credentialSubject.intent;

async function job(body: Obj = BODY) {
  const owner = await newAgent();
  const lead = await newAgent();
  const store = new MemoryJobStore();
  const card = await issueJobCard(owner, lead.agentLine, body as never, { storeId: store.storeId, target: TARGET });
  // The default policy, with only the owner's two keys pinned.
  const pin = { ed25519: await owner.signer.getPublicKeyMultikey(), mldsa: owner.signer.publicKeyMLDSAMultikey() };
  const policy = (action: string) => policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { roots: [owner.did], keys: { [owner.did]: pin } },
      checks: { revocation: false },
      rules: [{ did: '*', allow: [{ action, resource: '**' }] }],
      audit: false,
    },
    { env: {} },
  );
  const newGuard = (action = '*') => new Guard(policy(action), { jobStore: store, replayStore: new MemoryReplayStore(), log: () => undefined });
  const helper = (actions: string[] = ['crm_lookup']) => lead.helper({ actions, parentCredential: card });
  const cardId = String(intentOf(card).resource).slice(4);
  return { owner, lead, store, card, guard: newGuard(), newGuard, policy, helper, cardId };
}

const NAMES = ['crm_lookup', 'send_email', 'deploy'];
type Wrapped = (name: string, args: Obj) => Promise<unknown>;
type Wrap = (options: AiSdkSignOptions, names?: string[]) => Wrapped;

const body = (name: string) => async (args: Obj) => {
  ran.push(`${name} ${JSON.stringify(args)}`);
  if (args.customer_id === 'BREAKS') throw new Error('the tool broke');
  return `${name} done`;
};

const WRAPPERS: Record<string, Wrap> = {
  signTools: (options) => {
    const tools = signTools(Object.fromEntries(NAMES.map((n) => [n, body(n)])), options);
    return (name, args) => tools[name](args, {});
  },
  signAiSdkTools: (options) => {
    const tools = signAiSdkTools(Object.fromEntries(NAMES.map((n) => [n, { execute: body(n) }])), {
      ...options,
      onRefused: 'throw',
    });
    return (name, args) => (tools[name].execute as (a: Obj, o: Obj) => Promise<unknown>)(args, {});
  },
  signMastraTools: (options) => {
    const tools = signMastraTools(Object.fromEntries(NAMES.map((n) => [n, { id: n, execute: body(n) }])), {
      ...options,
      onRefused: 'throw',
    });
    return (name, args) => (tools[name].execute as (a: Obj, o: Obj) => Promise<unknown>)(args, {});
  },
};

/** `execute` as a tool signed again, by one of the three wrappers. */
function around(name: string, execute: (args: Obj, context?: Obj) => Promise<unknown>, options: AiSdkSignOptions) {
  const throwing = { ...options, onRefused: 'throw' as const };
  const tools: Record<string, (args: Obj, context?: Obj) => Promise<unknown>> = {
    signTools: signTools({ send_email: execute as never }, options).send_email as never,
    signAiSdkTools: signAiSdkTools({ send_email: { execute } }, throwing).send_email.execute,
    signMastraTools: signMastraTools({ send_email: { id: 'send_email', execute } }, throwing).send_email.execute,
  };
  return (args: Obj, context: Obj = {}) => tools[name](args, context);
}

/** What a call ended as: `ran`, or the code of the refusal (or its message, with no code). */
async function outcome(call: Promise<unknown>): Promise<string> {
  try {
    await call;
    return 'ran';
  } catch (error) {
    if (!(error instanceof AiSdkSigningRefused)) throw error;
    return error.code ?? error.message;
  }
}

/** What a refused call says. */
const message = (call: Promise<unknown>): Promise<string> => call.then(() => 'ran', (error: Error) => error.message);

/** Sign one call with `wrap` and return its credential. */
async function signedBy(wrap: Wrap, options: AiSdkSignOptions, name: string, args: Obj): Promise<VouchCredential> {
  const signed: VouchCredential[] = [];
  expect(await outcome(wrap({ ...options, onSigned: (c) => signed.push(c) })(name, args))).toBe('ran');
  expect(signed).toHaveLength(1);
  return signed[0];
}

describe.each(Object.entries(WRAPPERS))('%s under a job card', (_name, wrap) => {
  it('signs under the card the helper holds, and a default guard lets the call through', async () => {
    const { helper, guard, cardId } = await job();
    const args = { customer_id: 'C1' };
    const credential = await signedBy(wrap, { signer: await helper() }, 'crm_lookup', args);
    expect(intentOf(credential)).toMatchObject({
      action: 'crm_lookup',
      target: TARGET,
      resource: jobCallResource(cardId, args),
    });
    expect(proofs(credential)).toBe(2);
    const decision = await guard.checkCall({ action: 'crm_lookup', arguments: args, credential });
    expect(decision.allowed, JSON.stringify(decision)).toBe(true);
  });

  it('counts two helpers and the lead on one limit, and says job_full', async () => {
    const { lead, card, helper, guard } = await job();
    const one = wrap({ signer: await helper(), guard });
    const two = wrap({ signer: await helper(), guard });
    const own = wrap({ signer: lead, parentCredential: card, guard });
    expect(await outcome(one('crm_lookup', { customer_id: 'C1' }))).toBe('ran');
    expect(await outcome(two('crm_lookup', { customer_id: 'C2' }))).toBe('ran');
    expect(await outcome(one('crm_lookup', { customer_id: 'C3' }))).toBe('job_full');
    expect(await outcome(two('crm_lookup', { customer_id: 'C4' }))).toBe('job_full');
    expect(await outcome(own('crm_lookup', { customer_id: 'C5' }))).toBe('job_full');
    expect(ran).toEqual(['crm_lookup {"customer_id":"C1"}', 'crm_lookup {"customer_id":"C2"}']);
  });

  it('does not run a tool outside the helper, the card or the fixed arguments', async () => {
    const { helper, guard, lead, card } = await job();
    const narrow = wrap({ signer: await helper(), guard });
    expect(await outcome(narrow('deploy', { env: 'prod' }))).not.toBe('ran');
    const own = wrap({ signer: lead, parentCredential: card, guard });
    expect(await outcome(own('send_email', { to: 'eve@evil.com' }))).not.toBe('ran');
    expect(await outcome(own('send_email', { to: 'asha@acme.com' }))).toBe('ran');
    expect(ran).toEqual(['send_email {"to":"asha@acme.com"}']);
  });

  it('signs these arguments and no others', async () => {
    const { helper, guard } = await job();
    const credential = await signedBy(wrap, { signer: await helper() }, 'crm_lookup', { customer_id: 'C1' });
    const changed = await guard.checkCall({ action: 'crm_lookup', arguments: { customer_id: 'C9' }, credential });
    expect(changed.allowed).toBe(false);
  });

  it('asks the owner, runs once approved, and stops when the owner stops the job', async () => {
    const { owner, helper, guard, store, card } = await job();
    const tools = wrap({ signer: await helper(['crm_lookup', 'deploy']), guard });
    expect(await outcome(tools('deploy', { env: 'prod' }))).toBe('job_ask');
    expect(ran).toEqual([]);
    const [request] = store.read().requests;
    store.approve(request.n, await owner.signJobApproval(card, request), card);
    expect(await outcome(tools('deploy', { env: 'staging' }))).toBe('job_ask');
    expect(await outcome(tools('deploy', { env: 'prod' }))).toBe('ran');
    store.stop(await owner.signJobStop(card), card);
    expect(await outcome(tools('crm_lookup', { customer_id: 'C1' }))).toBe('job_stopped');
    expect(ran).toEqual(['deploy {"env":"prod"}']);
  });

  it('checks after onSigned, and a call that then fails stays counted', async () => {
    const { helper, guard } = await job();
    const seen: number[] = [];
    const tools = wrap({ signer: await helper(), guard, onSigned: () => seen.push(ran.length) });
    await expect(tools('crm_lookup', { customer_id: 'BREAKS' })).rejects.toThrow('the tool broke');
    expect(await outcome(tools('crm_lookup', { customer_id: 'C2' }))).toBe('ran');
    expect(await outcome(tools('crm_lookup', { customer_id: 'C3' }))).toBe('job_full');
    expect(seen).toEqual([0, 1, 2]);
    // An onSigned that fails stops the call before it is counted.
    const { helper: again, guard: other } = await job();
    const signer = await again();
    const broken = wrap({
      signer,
      guard: other,
      onSigned: () => {
        throw new Error('no record');
      },
    });
    await expect(broken('crm_lookup', { customer_id: 'C1' })).rejects.toThrow('no record');
    await expect(broken('crm_lookup', { customer_id: 'C2' })).rejects.toThrow('no record');
    const good = wrap({ signer, guard: other });
    expect(await outcome(good('crm_lookup', { customer_id: 'C3' }))).toBe('ran');
    expect(await outcome(good('crm_lookup', { customer_id: 'C4' }))).toBe('ran');
  });

  // A card is signed under the grant given or none: never under the chain an
  // identity holds, nor the one VOUCH_GRANT names, which are for calls.
  it('signs an agent card under no grant it holds', async () => {
    const mine = await job();
    const helper = await mine.helper();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-grant-'));
    try {
      const file = path.join(dir, 'grant.json');
      const grant = await mine.owner.sign({
        intent: { action: 'operate', target: 'elsewhere', resource: 'a2a:agent-card', delegatee: helper.did } as never,
      });
      fs.writeFileSync(file, JSON.stringify(grant), { mode: 0o600 });
      vi.stubEnv('VOUCH_GRANT', file);
      const signed = await helper.signAgentCard({ name: 'Billing', url: 'https://agents.acme.example/a2a' });
      const credential = JSON.stringify((signed as { vouchCredential: unknown }).vouchCredential);
      expect(credential).not.toContain('parentGrantDigest');
      expect(credential).not.toContain('delegationChain');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('takes the grant given first, then the one held, then VOUCH_GRANT', async () => {
    const mine = await job();
    const other = await job();
    const helper = await mine.helper();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-grant-'));
    try {
      const file = path.join(dir, 'grant.json');
      const grant = await other.owner.sign({
        intent: { action: 'crm_lookup', target: 'elsewhere', resource: 'db', delegatee: helper.did } as never,
      });
      fs.writeFileSync(file, JSON.stringify(grant), { mode: 0o600 });
      vi.stubEnv('VOUCH_GRANT', file);
      const held = await signedBy(wrap, { signer: helper }, 'crm_lookup', { customer_id: 'C1' });
      expect(intentOf(held).target).toBe(TARGET);
      const options = { signer: helper, parentCredential: grant, resource: 'db' };
      const given = await signedBy(wrap, options, 'crm_lookup', { customer_id: 'C1' });
      expect(intentOf(given)).toMatchObject({ target: 'elsewhere', resource: 'db' });
      expect(proofs(given)).toBe(2);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('signs one proof when told to, and both with no card', async () => {
    const { helper } = await job();
    const signer = await helper();
    const args = { customer_id: 'C1' };
    expect(proofs(await signedBy(wrap, { signer, postQuantum: false }, 'crm_lookup', args))).toBe(1);
    expect(proofs(await signedBy(wrap, { signer: await newAgent() }, 'crm_lookup', args))).toBe(2);
  });

  it("signs a lead's call under its card with both proofs, and the guard says which it checked", async () => {
    const { lead, helper, guard } = await job();
    const signer = await helper(); // the lead keeps the card from now on
    const args = { customer_id: 'C1' };
    expect(proofs(await signedBy(wrap, { signer: lead }, 'crm_lookup', args))).toBe(2);
    expect(proofs(await signedBy(wrap, { signer: lead, postQuantum: false }, 'crm_lookup', args))).toBe(1);
    expect(proofs(await signedBy(wrap, { signer }, 'crm_lookup', args))).toBe(2);
    expect(await outcome(wrap({ signer: lead, guard })('crm_lookup', args))).toBe('ran');
  });

  it('lets each agent sign its own calls with a tool they share', async () => {
    const { helper, guard } = await job();
    const [one, two] = [await helper(), await helper(['send_email'])];
    const signed: unknown[] = [];
    const onSigned = (c: VouchCredential) => signed.push(c.issuer);
    const first = wrap({ signer: one, guard, onSigned });
    const second = wrap({ signer: two, guard, onSigned });
    expect(await outcome(second('send_email', { to: 'asha@acme.com' }))).toBe('ran');
    expect(await outcome(first('send_email', { to: 'asha@acme.com' }))).not.toBe('ran');
    expect(await outcome(first('crm_lookup', { customer_id: 'C1' }))).toBe('ran');
    expect(signed).toEqual([two.did, one.did]);
  });

  it('refuses a call a lead makes outside the card it keeps, and says how to sign it on purpose', async () => {
    const { lead, helper, guard } = await job({ ...BODY, lines: [{ action: 'crm_lookup', max: 2 }] });
    const args = { to: 'asha@acme.com' };
    const before = await signedBy(wrap, { signer: lead }, 'send_email', args);
    await helper(); // the lead keeps the card from now on
    ran = [];
    const onPurpose = 'To sign an ordinary call on purpose, outside the job card, sign it with agent.signer';
    expect(await message(wrap({ signer: lead })('send_email', args))).toContain(onPurpose);
    expect(await message(wrap({ signer: lead, target: 'warehouse' })('crm_lookup', { customer_id: 'C1' }))).toContain(onPurpose);
    expect(ran).toEqual([]);
    // Said on purpose, it is the ordinary call it was before there was a card.
    const after = await signedBy(wrap, { signer: lead.signer }, 'send_email', args);
    expect(intentOf(after)).toEqual(intentOf(before));
    expect(after.credentialSubject).not.toHaveProperty('delegationChain');
    expect(proofs(after)).toBe(2);
    const own = await signedBy(wrap, { signer: lead }, 'crm_lookup', { customer_id: 'C1' });
    expect(own.credentialSubject).toHaveProperty('delegationChain');
    ran = [];
    expect(await outcome(wrap({ signer: lead.signer, guard })('send_email', args))).toContain('under none');
    // A helper has nothing but its grant, so it is told of no other way.
    expect(await message(wrap({ signer: await helper() })('send_email', args))).not.toContain('agent.signer');
    expect(ran).toEqual([]);
  });

  it('signs a call of a replica under its grant, and refuses one outside it', async () => {
    const parent = await newAgent();
    const { replica, grant } = await issueReplicaIdentity(parent, { action: 'read', target: 'calendar', resource: 'cal:alice' });
    const options = { signer: replica, action: 'read', resource: 'cal:{user}' };
    const signed = await signedBy(wrap, options, 'crm_lookup', { user: 'alice' });
    expect(signed.issuer).toBe(replica.did);
    expect(signed.credentialSubject.delegationChain).toMatchObject([{ parentCredential: grant }]);
    ran = [];
    for (const [args, more] of [[{ user: 'bob' }, {}], [{ user: 'alice' }, { action: 'write' }], [{ user: 'alice' }, { target: 'mail' }]]) {
      expect(await outcome(wrap({ ...options, ...more })('crm_lookup', args))).not.toBe('ran');
    }
    expect(ran).toEqual([]);
  });

  it.each(Object.entries(WRAPPERS))('keeps the guard of a tool signed by %s inside it, and counts each call once', async (_inner, inner) => {
    const { helper, guard } = await job();
    const signer = await helper(['send_email']);
    const inside = inner({ signer, guard });
    const around = { signer, guard: undefined };
    const execute = (args: Obj) => inside('send_email', args);
    // Something around it signs each call again, and knows of no guard.
    const tools: Record<string, (args: Obj) => Promise<unknown>> = {
      signTools: signTools({ send_email: execute }, around).send_email,
      signAiSdkTools: signAiSdkTools({ send_email: { execute } }, { ...around, onRefused: 'throw' }).send_email.execute,
      signMastraTools: signMastraTools({ send_email: { id: 'send_email', execute } }, { ...around, onRefused: 'throw' }).send_email.execute,
    };
    const args = { to: 'asha@acme.com' };
    expect(await outcome(tools[_name](args))).toBe('ran');
    expect(await outcome(tools[_name](args))).toBe('job_full');
    expect(await outcome(tools[_name](args))).toBe('job_full');
    expect(ran).toHaveLength(1);
  });

  it.each(['the same guard', 'another guard'])('checks a tool signed inside with both guards, and counts one call: %s', async (which) => {
    const { helper, guard, newGuard, store } = await job();
    const signer = await helper(['send_email']);
    const inside = signTools({ send_email: body('send_email') }, { signer, guard });
    const outer = which === 'the same guard' ? guard : newGuard();
    const call = around(_name, inside.send_email, { signer, guard: outer });
    const args = { to: 'asha@acme.com' };
    expect(await outcome(call(args))).toBe('ran');
    expect(store.read().lines[0].n).toBe(1);
    expect(await outcome(call(args))).toBe('job_full');
    expect(ran).toHaveLength(1);
  });

  it.each(['the inner', 'the outer'])('runs nothing when %s guard refuses', async (which) => {
    const { helper, guard, newGuard, store } = await job();
    const signer = await helper(['send_email']);
    const no = newGuard('something_else');
    const inside = signTools({ send_email: body('send_email') }, { signer, guard: which === 'the inner' ? no : guard });
    const call = around(_name, inside.send_email, { signer, guard: which === 'the inner' ? newGuard() : no });
    const refused = await call({ to: 'asha@acme.com' }).catch((e: Error) => e);
    expect(refused).toBeInstanceOf(AiSdkSigningRefused);
    expect(ran).toEqual([]);
    expect((refused as Error).message.includes('the call still counts')).toBe(which === 'the inner');
    expect(store.read().lines[0]?.n ?? 0).toBe(which === 'the inner' ? 1 : 0);
  });

  it('counts again what the tool around it passes on more than once, or changed', async () => {
    const { helper, guard, newGuard, store } = await job();
    const signer = await helper(['crm_lookup']);
    const inside = signTools({ crm_lookup: body('crm_lookup') }, { signer, guard });
    const twice = async (args: Obj, context: Obj) => {
      await inside.crm_lookup(args, context);
      return inside.crm_lookup({ customer_id: 'C2' }, context);
    };
    const { crm_lookup: call } = signTools({ crm_lookup: twice }, { signer, guard: newGuard() });
    expect(await outcome(call({ customer_id: 'C1' }, {}))).toBe('ran');
    expect(store.read().lines[0].n).toBe(2);
    expect(await outcome(call({ customer_id: 'C3' }, {}))).toBe('job_full');
  });

  it('checks each call of a tool that calls itself, also with the same arguments', async () => {
    const { helper, guard, store } = await job();
    const args = { to: 'asha@acme.com' };
    const itself = async (_given: Obj, context?: Obj): Promise<unknown> => {
      ran.push('ran');
      return ran.length < 9 ? call(args, context) : 'done';
    };
    const signed = around(_name, itself, { signer: await helper(['send_email']), guard });
    const call: (given: Obj, context?: Obj) => Promise<unknown> = signed;
    expect(await outcome(call(args))).toBe('job_full');
    expect(store.read().lines[0].n).toBe(1);
    expect(ran).toHaveLength(1);
  });

  it.each(['inside', 'outside'])('counts at each of two counters with one store id: %s', async (where) => {
    const { helper, guard, store, policy } = await job();
    const signer = await helper(['send_email']);
    const other = new MemoryJobStore(store.storeId);
    const second = new Guard(policy('*'), { jobStore: other, replayStore: new MemoryReplayStore(), log: () => undefined });
    const [inner, outer] = where === 'inside' ? [second, guard] : [guard, second];
    const inside = signTools({ send_email: body('send_email') }, { signer, guard: inner });
    const { send_email: call } = signTools({ send_email: inside.send_email }, { signer, guard: outer });
    const args = { to: 'asha@acme.com' };
    expect(await outcome(call(args, {}))).toBe('ran');
    expect([store, other].map((one) => one.read().lines[0]?.n)).toEqual([1, 1]);
    // Each is full now, also for a call that comes to it alone.
    expect(await outcome(inside.send_email(args, {}))).toBe('job_full');
    expect(ran).toHaveLength(1);
  });

  it('refuses a call counted outside when the job is stopped before the tool inside runs', async () => {
    const { helper, guard, newGuard, store } = await job();
    const signer = await helper(['send_email']);
    const inside = signTools({ send_email: body('send_email') }, { signer, guard });
    const later = async (args: Obj, context: Obj) => {
      store.stop();
      return inside.send_email(args, context);
    };
    const { send_email: call } = signTools({ send_email: later }, { signer, guard: newGuard() });
    expect(await outcome(call({ to: 'asha@acme.com' }, {}))).toBe('job_stopped');
    expect(ran).toEqual([]);
  });

  it('refuses when the guard gives no clear answer', async () => {
    const { helper } = await job();
    const signer = await helper();
    for (const answer of [undefined, null, true, 'yes', {}, { allowed: 'yes' }, { allowed: 1 }]) {
      const guard = { checkCall: async () => answer } as never;
      expect(await outcome(wrap({ signer, guard })('crm_lookup', { customer_id: 'C1' }))).toContain('the guard gave no decision');
    }
    expect(ran).toEqual([]);
  });

  it('says that a call which fails after the guard counted it still counts', async () => {
    const { helper, guard } = await job();
    const signer = await helper();
    const warned = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const said = 'crm_lookup was let through under its job card before it failed, so the call still counts.';
    try {
      const failing = { customer_id: 'BREAKS' };
      const error = await wrap({ signer, guard })('crm_lookup', failing).catch((e: unknown) => e);
      expect(error).toMatchObject({ message: 'the tool broke', vouchNote: said });
      expect(warned).toHaveBeenCalledWith(`Vouch Protocol: ${said}`);
      const plain = await wrap({ signer })('crm_lookup', failing).catch((e: unknown) => e);
      expect(plain).not.toHaveProperty('vouchNote');
    } finally {
      warned.mockRestore();
    }
  });

  it('refuses a guard that is not one, and a call the guard cannot check for lack of a card', async () => {
    const { guard } = await job();
    expect(() => wrap({ signer: undefined as never, guard })).toThrow(TypeError);
    const signer = await newAgent();
    expect(() => wrap({ signer, guard: {} as never })).toThrow('guard must be a Guard');
    expect(await outcome(wrap({ signer, guard })('crm_lookup', { customer_id: 'C1' }))).toContain('under none');
    expect(ran).toEqual([]);
  });
});

describe('an argument the tool may not read', () => {
  const object = { type: 'object', properties: { cents: {}, amount: {} } };
  const listed = { cents: z.number(), amount: z.number() };
  const both = { cents: 1, amount: 99999 };
  const standard = (output: () => unknown) => ({ '~standard': { jsonSchema: { output } } });
  const CLOSED = 'the call has an argument this tool does not take';
  const OPEN = 'this tool takes any argument, and the call has one that the tool does not list';

  it.each<[string, unknown, Obj, string]>([
    ['a JSON Schema that lists both', { jsonSchema: object }, both, 'ran'],
    ['one that comes later', { jsonSchema: Promise.resolve(object) }, both, 'ran'],
    ['one a function gives', () => ({ jsonSchema: object }), both, 'ran'],
    ['a plain JSON Schema', object, both, 'ran'],
    ['another validator', standard(() => object), both, 'ran'],
    ['a Zod object that lists both', z.object(listed), both, 'ran'],
    ['one that keeps others and lists both', z.object(listed).passthrough(), both, 'ran'],
    ['a list without the counted one', { jsonSchema: { type: 'object', properties: { amount: {} } } }, both, CLOSED],
    ['a schema that names nothing', { jsonSchema: { type: 'object' } }, both, CLOSED],
    ['the same, for the counted one alone', { jsonSchema: { type: 'object' } }, { cents: 1 }, CLOSED],
    ['a Zod object that names nothing', z.object({}), both, CLOSED],
    ['a strict Zod object', z.object({ amount: z.number() }).strict(), both, CLOSED],
    ['more properties: true', { jsonSchema: { ...object, properties: { cents: {} }, additionalProperties: true } }, both, OPEN],
    ['more properties: {}', { jsonSchema: { type: 'object', properties: { amount: {} }, additionalProperties: {} } }, both, OPEN],
    ['anyOf', { jsonSchema: { type: 'object', anyOf: [object] } }, both, OPEN],
    ['a loose Zod object', z.object({ amount: z.number() }).passthrough(), both, OPEN],
    ['the same, for the counted one alone', z.object({ amount: z.number() }).passthrough(), { cents: 1 }, OPEN],
    ['a loose Zod object that names nothing', z.object({}).passthrough(), { cents: 1 }, 'ran'],
    ['a Zod object with a catchall', z.object({ amount: z.number() }).catchall(z.any()), both, OPEN],
    ['a validator that gives no schema', { '~standard': {} }, both, OPEN],
    ['no schema', undefined, both, OPEN],
    ['no schema, and only the counted one', undefined, { cents: 1 }, 'ran'],
  ])('%s', async (_name, inputSchema, args, said) => {
    const { helper, guard } = await job({ ...BODY, lines: [{ action: 'pay', total: { argument: 'cents', max: 500 } }] });
    const options = { signer: await helper(['pay']), guard, onRefused: 'throw' as const };
    for (const sign of [signAiSdkTools, signMastraTools]) {
      ran = [];
      const { pay } = sign({ pay: { inputSchema, execute: body('pay') } }, options);
      expect(await message((pay.execute as unknown as (a: Obj) => Promise<unknown>)(args))).toContain(said);
      expect(ran).toHaveLength(said === 'ran' ? 1 : 0);
    }
  });

  it('is let through by a line that goes by no argument', async () => {
    const { helper, guard } = await job({ ...BODY, lines: [{ action: 'pay', max: 1 }] });
    const { pay } = signTools({ pay: body('pay') }, { signer: await helper(['pay']), guard });
    expect(await pay(both)).toBe('pay done');
  });

  it('reads the tools the frameworks make', async () => {
    const { helper, guard } = await job({ ...BODY, lines: [{ action: 'pay', total: { argument: 'cents', max: 500 } }] });
    const options = { signer: await helper(['pay']), guard, onRefused: 'throw' as const };
    const { tool, jsonSchema } = await import('ai');
    const { createTool } = await import('@mastra/core/tools');
    for (const [schema, args, said] of [
      [z.object(listed), both, 'ran'],
      [z.object({ amount: z.number() }), both, CLOSED],
      [z.object({ amount: z.number() }).passthrough(), both, OPEN],
    ] as const) {
      const made = signAiSdkTools({ pay: tool({ inputSchema: schema as never, execute: body('pay') as never }) }, options);
      expect(await message((made.pay.execute as unknown as (a: Obj, o: Obj) => Promise<unknown>)(args, {}))).toContain(said);
      const own = createTool({ id: 'pay', description: 'Pay.', inputSchema: schema as never, execute: body('pay') as never });
      const mastra = signMastraTools({ pay: own }, options);
      expect(await message((mastra.pay.execute as unknown as (a: Obj, o: Obj) => Promise<unknown>)(args, {}))).toContain(said);
    }
    const plain = tool({ inputSchema: jsonSchema(object as never), execute: body('pay') as never });
    const signed = signAiSdkTools({ pay: plain }, options);
    expect(await message((signed.pay.execute as unknown as (a: Obj, o: Obj) => Promise<unknown>)(both, {}))).toBe('ran');
  });
});

it('takes no tool that is signed already, so its guard is never left out', async () => {
  const { helper, guard } = await job();
  const signer = await helper();
  const signed = signAiSdkTools({ crm_lookup: { execute: body('crm_lookup') } }, { signer, guard });
  expect(() => signAiSdkTools(signed, { signer })).toThrow('signed already');
  expect(() => signMastraTools(signed, { signer })).toThrow('signed already');
});

it('answers the model with the refusal of the guard by default', async () => {
  const { helper, guard } = await job();
  const tools = signAiSdkTools({ crm_lookup: { execute: body('crm_lookup') } }, { signer: await helper(), guard });
  const run = tools.crm_lookup.execute as unknown as (a: Obj) => Promise<string>;
  await run({ customer_id: 'C1' });
  await run({ customer_id: 'C2' });
  expect(await run({ customer_id: 'C3' })).toContain('Refused by Vouch Protocol, so the tool did not run');
  expect(ran).toHaveLength(2);
});

it('checkToolCall counts a call under a job card', async () => {
  const { helper, guard } = await job();
  const signer = await helper();
  const codes: unknown[] = [];
  for (const id of ['C1', 'C2', 'C3']) {
    const { arguments: args, credential } = await signer.signCall('crm_lookup', { customer_id: id });
    const said = await checkToolCall(guard, { function: { name: 'crm_lookup', arguments: JSON.stringify(args) } }, credential);
    codes.push(said.code ?? said.allowed);
  }
  expect(codes).toEqual([true, true, 'job_full']);
});

/** A guarded MCP server's side of `callMcpTool`: it lists the tools and checks each call. */
function served(guard: Guard) {
  const sent: Obj[] = [];
  const said: Decision[] = [];
  const intent = { 'com.vouch-protocol/intent': { resource: 'any/{customer_id}' } };
  const inputSchema = { type: 'object', properties: { customer_id: { type: 'string' } } };
  return {
    sent,
    said,
    listTools: async () => ({ tools: [{ name: 'crm_lookup', inputSchema, _meta: intent }] }),
    callTool: async (params: { name: string; arguments?: Obj; _meta?: Obj }) => {
      sent.push(params as Obj);
      const credential = params._meta?.['com.vouch-protocol/credential'];
      said.push(await guard.checkCall({ action: params.name, arguments: params.arguments, credential }));
      return said.at(-1)!.code ?? 'ran';
    },
  };
}

describe('callMcpTool under a job card', () => {
  it('does not send a call of a lead outside the card it keeps, and says how to send it on purpose', async () => {
    const { lead, helper } = await job({ ...BODY, lines: [{ action: 'send_email', max: 1 }] });
    await helper(['send_email']);
    const guard = { checkCall: async () => ({ allowed: true }) } as unknown as Guard;
    const server = served(guard);
    const call = (agent: never) => callMcpTool(agent, server as never, 'crm_lookup', { customer_id: 'C1' }, { target: TARGET });
    expect(await message(call(lead as never))).toContain('sign it with agent.signer');
    expect(server.sent).toEqual([]);
    await call(lead.signer as never);
    const credential = (server.sent[0]._meta as Obj)['com.vouch-protocol/credential'] as VouchCredential;
    expect(intentOf(credential).resource).toBe('any/C1');
    expect(credential.credentialSubject).not.toHaveProperty('delegationChain');
  });

  it('sends a call of a replica under its grant, and none outside it', async () => {
    const { replica, grant } = await issueReplicaIdentity(await newAgent(), {
      action: 'crm_lookup',
      target: TARGET,
      resource: 'any/C1',
    });
    const server = served({ checkCall: async () => ({ allowed: true }) } as unknown as Guard);
    await callMcpTool(replica, server as never, 'crm_lookup', { customer_id: 'C1' });
    const credential = (server.sent[0]._meta as Obj)['com.vouch-protocol/credential'] as VouchCredential;
    expect(credential.credentialSubject.delegationChain).toMatchObject([{ parentCredential: grant }]);
    const other = callMcpTool(replica, server as never, 'crm_lookup', { customer_id: 'C2' });
    await expect(other).rejects.toThrow('was not sent');
    expect(server.sent).toHaveLength(1);
  });

  it('signs under the card the helper holds, for its target, and shares the limit', async () => {
    const { helper, guard, cardId } = await job();
    const server = served(guard);
    const [one, two] = [await helper(), await helper()];
    expect(await callMcpTool(one, server, 'crm_lookup', { customer_id: 'C1' })).toBe('ran');
    expect(await callMcpTool(two, server, 'crm_lookup', { customer_id: 'C2' })).toBe('ran');
    expect(await callMcpTool(one, server, 'crm_lookup', { customer_id: 'C3' })).toBe('job_full');
    const credential = (server.sent[0]._meta as Obj)['com.vouch-protocol/credential'];
    expect(intentOf(credential)).toMatchObject({ target: TARGET, resource: jobCallResource(cardId, { customer_id: 'C1' }) });
    expect(proofs(credential)).toBe(2);
  });

  it("carries both proofs for a lead's call under its card", async () => {
    const { lead, helper, guard } = await job();
    await helper(); // the lead keeps the card from now on
    const server = served(guard);
    expect(await callMcpTool(lead, server, 'crm_lookup', { customer_id: 'C1' })).toBe('ran');
    expect(proofs((server.sent[0]._meta as Obj)['com.vouch-protocol/credential'])).toBe(2);
  });

  it('is not sent for an action the helper does not hold', async () => {
    const { helper, guard } = await job();
    const server = served(guard);
    await expect(callMcpTool(await helper(['deploy']), server, 'crm_lookup', { customer_id: 'C1' })).rejects.toThrow('not sent');
    expect(server.sent).toEqual([]);
  });
});

/** An agent with heartbeats at a vitals service that counts its card, played by the core's own rules. */
async function countedAtVitals() {
  const vitals = new Vitals(await newAgent());
  const owner = await newAgent();
  const agent = await newAgent();
  running.push(agent);
  vitals.trustAgent(agent.agentLine);
  const agentMldsaKey = agent.signer.publicKeyMLDSAMultikey();
  const card = await issueJobCard(owner, agent.agentLine, { ...BODY, vitals: vitals.did } as never, {
    storeId: newJobIds().storeId,
    target: TARGET,
  });
  const askJobPass = async (request: Obj) => {
    const read = jobRule<Obj>('job.passRequestVerify', { request, now: jobTime(), agentMldsaKey });
    const { livePass } = jobRule<{ livePass: Obj }>('job.passBuild', {
      vitals: vitals.did,
      subject: read.agent,
      sessionId: read.sessionId,
      sessionKey: read.sessionKey,
      sessionMldsaKey: read.sessionMldsaKey,
      card: read.card,
      now: jobTime(),
      validSeconds: 30,
      scope: [],
      decayLambda: 0,
      initialTrust: 1,
      maxTtl: 30,
    });
    return { ok: true, jobPass: livePass };
  };
  const target = { did: vitals.did, send: (hb: Obj) => vitals.answer(hb) as Promise<Obj>, askJobPass };
  await agent.startHeartbeats(target as never, { every: 30, card: card as never });
  return { agent, card };
}

describe('a card counted at a vitals service', () => {
  const holds = (pass: unknown, proof: unknown, credential: unknown) => {
    const subject = (pass as { credentialSubject: { sessionKey: string; sessionMldsaKey: string } }).credentialSubject;
    const { sessionKey, sessionMldsaKey } = subject;
    expect(sessionProofProblem(proof, credential as Obj, sessionKey, jobTime(), { sessionMldsaKey })).toBeNull();
  };

  it.each(Object.entries(WRAPPERS))('%s gives the guard the job pass and the session proof', async (_name, wrap) => {
    const { agent, card } = await countedAtVitals();
    const checkCall = vi.fn(async () => ({ allowed: true }) as Decision);
    const guard = { checkCall } as unknown as Guard;
    const tools = wrap({ signer: agent, parentCredential: card, guard });
    expect(await outcome(tools('crm_lookup', { customer_id: 'C1' }))).toBe('ran');
    const [request, more] = checkCall.mock.calls[0] as unknown as [Obj, Obj];
    holds(more.livePass, more.sessionProof, request.credential);
  });

  it('callMcpTool sends both in _meta', async () => {
    const { agent, card } = await countedAtVitals();
    const { guard } = await job();
    const server = served(guard);
    await callMcpTool(agent, server, 'crm_lookup', { customer_id: 'C1' }, { parentCredential: card });
    const meta = server.sent[0]._meta as Obj;
    holds(meta['com.vouch-protocol/live-pass'], meta['com.vouch-protocol/session-proof'], meta['com.vouch-protocol/credential']);
  });

  it('sends neither for a card counted elsewhere', async () => {
    const { helper, guard } = await job();
    const server = served(guard);
    await callMcpTool(await helper(), server, 'crm_lookup', { customer_id: 'C1' });
    expect(Object.keys(server.sent[0]._meta as Obj)).toEqual(['com.vouch-protocol/credential']);
  });
});

it('signs an agent card under a grant that names its key, for a guard that knows the company alone', async () => {
  const [company, agent] = [await newAgent(), await newAgent()];
  const pin = { ed25519: await company.signer.getPublicKeyMultikey(), mldsa: company.signer.publicKeyMLDSAMultikey() };
  const card = { name: 'Billing', url: 'https://agents.acme.example/a2a' };
  const allow = [{ action: 'operate', target: card.url, resource: 'a2a:agent-card' }];
  const policy = policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { roots: [company.did], keys: { [company.did]: pin } },
      checks: { revocation: false },
      rules: [{ did: '*', allow }],
    },
    { env: {} },
  );
  const guard = new Guard(policy, { replayStore: new MemoryReplayStore(), log: () => undefined });
  const signed = async (to: string) => {
    const parentCredential = await company.delegate({ to, ...allow[0] });
    return agent.signAgentCard(card, { parentCredential });
  };
  expect((await checkAgentCard(guard, await signed(agent.agentLine))).allowed).toBe(true);
  expect((await checkAgentCard(guard, await signed(agent.did))).allowed).toBe(false);
  const anotherKey = agent.did + company.agentLine.slice(company.did.length);
  await expect(signed(anotherKey)).rejects.toThrow('key');
});
