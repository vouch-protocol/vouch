/**
 * The TypeScript guard counts calls under a job card the way the Python guard
 * does: the core's `job.guard` says each step (check, mark, late checks,
 * take, answer), and a refused call takes no slot.
 */
import { describe, expect, it } from 'vitest';

import { Agent, Guard, MemoryReplayStore, policyFromObject, requireGuard } from '../src/index';
import { MemoryJobStore, issueJobCard, jobCallResource } from '../src/job';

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

async function family(withStore = true, audit?: unknown) {
  const owner = await Agent.create(undefined, { persist: false });
  const agent = await Agent.create(undefined, { persist: false });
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
  return { store, sign, tool, guard, owner, card };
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
    const stranger = await Agent.create(undefined, { persist: false });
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
