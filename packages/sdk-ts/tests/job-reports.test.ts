/**
 * A guard's reports of tries. A guard the card's owner named in `watchedBy`
 * reports each call it refuses as outside the card to the card's vitals
 * service, signed with its own key, in the background. Calls inside the card,
 * cards that do not name it and refusals that are not tries are not
 * reported, and a report that cannot be sent never changes the answer.
 */
import { describe, expect, it } from 'vitest';

import { AgentIdentity, Guard, MemoryReplayStore, policyFromObject } from '../src/index';
import { TryReporter, type TakesReports } from '../src/guard/reports';
import { issueJobCard, jobCallResource, jobRule, newJobIds } from '../src/job';

type Obj = Record<string, unknown>;
const TARGET = 'acme-dev';
const VITALS = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';

async function job(watchers: string[]) {
  const owner = await AgentIdentity.create(undefined, { persist: false });
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const body = {
    title: 'Fix the login bug',
    endsIn: 3600,
    vitals: VITALS,
    watchedBy: [...watchers].sort(),
    lines: [{ action: 'run_tests' }, { action: 'read_file', where: { path: { within: 'acme-app/' } } }],
  };
  const card = await issueJobCard(owner, agent.did, body, { storeId: newJobIds().storeId, target: TARGET });
  const cardId = String((card.credentialSubject as { intent: { resource: string } }).intent.resource).slice(4);
  const digest = jobRule<{ cardDigest: string }>('job.lines', { card }).cardDigest;
  const sign = async (action: string, args: Obj) =>
    (await agent.sign({ intent: { action, target: TARGET, resource: jobCallResource(cardId, args) }, parentCredential: card })) as unknown as Obj;
  return { owner, agent, card: card as unknown as Obj, digest, sign };
}

class Inbox implements TakesReports {
  readonly got: Obj[] = [];
  down = false;
  async report(report: Obj): Promise<unknown> {
    if (this.down) throw new Error('the vitals service could not be reached');
    this.got.push(report);
    return { counted: 1 };
  }
}

const OFF = { path: '/srv/payroll/salaries.csv' };

describe('a guard reports tries under a card that names it', () => {
  it('signs a report the vitals service can check, of tries only', async () => {
    const guard = await AgentIdentity.create(undefined, { persist: false });
    const { agent, digest, sign } = await job([guard.did]);
    const inbox = new Inbox();
    const reporter = new TryReporter(guard, inbox);
    const off = await sign('read_file', OFF);
    reporter.note(off, { arguments: OFF }, 'job_outside');
    // Not tries: an honest refusal, a replay, a full line told for the first time.
    for (const code of ['job_pass_missing', 'job_already_used', 'job_full', 'nonce_replay', undefined]) {
      reporter.note(await sign('read_file', OFF), { arguments: OFF }, code);
    }
    await reporter.settle();
    expect(inbox.got).toHaveLength(1);
    const said = jobRule<{ kind: string; by: string; job: string; member: string; tries: Obj[] }>('job.reportVerify', {
      report: inbox.got[0],
      now: String(inbox.got[0].validFrom),
      watchedBy: [guard.did],
      requirePostQuantum: false,
    });
    expect(said).toMatchObject({ kind: 'guard', by: guard.did, job: digest, member: agent.did });
    expect(said.tries).toEqual([{ credential: off, arguments: OFF }]);
    // Another guard's name does not check out.
    const other = await AgentIdentity.create(undefined, { persist: false });
    expect(() =>
      jobRule('job.reportVerify', { report: inbox.got[0], now: String(inbox.got[0].validFrom), watchedBy: [other.did], requirePostQuantum: false }),
    ).toThrow();
  });

  it('dates each report by the clock it is given', async () => {
    const guard = await AgentIdentity.create(undefined, { persist: false });
    const { sign } = await job([guard.did]);
    const inbox = new Inbox();
    const later = new Date(Date.now() + 7 * 60_000);
    later.setUTCMilliseconds(0);
    const reporter = new TryReporter(guard, inbox, () => later);
    reporter.note(await sign('read_file', OFF), { arguments: OFF }, 'job_outside');
    await reporter.settle();
    expect(inbox.got).toHaveLength(1);
    expect(inbox.got[0].validFrom).toBe(later.toISOString().replace('.000Z', 'Z'));
  });

  it('sends nothing for a card that does not name it', async () => {
    const guard = await AgentIdentity.create(undefined, { persist: false });
    const stranger = await AgentIdentity.create(undefined, { persist: false });
    const { sign } = await job([stranger.did]);
    const inbox = new Inbox();
    const reporter = new TryReporter(guard, inbox);
    for (let n = 0; n < 3; n++) reporter.note(await sign('read_file', OFF), { arguments: OFF }, 'job_outside');
    await reporter.settle();
    expect(inbox.got).toEqual([]);
  });

  it('keeps a report it could not send, and sends it with the next try, each call once', async () => {
    const guard = await AgentIdentity.create(undefined, { persist: false });
    const { sign } = await job([guard.did]);
    const inbox = new Inbox();
    const reporter = new TryReporter(guard, inbox);
    inbox.down = true;
    const first = await sign('read_file', OFF);
    reporter.note(first, { arguments: OFF }, 'job_outside');
    await reporter.settle();
    expect(inbox.got).toEqual([]);
    inbox.down = false;
    reporter.note(await sign('read_file', OFF), { arguments: OFF }, 'job_outside');
    await reporter.settle();
    expect(inbox.got).toHaveLength(1);
    expect((inbox.got[0].tries as unknown[]).length).toBe(2);
    // The same signed call again is not sent again.
    reporter.note(first, { arguments: OFF }, 'job_outside');
    await reporter.settle();
    expect(inbox.got).toHaveLength(1);
  });

  it('needs a did:key identity and a store that takes reports', async () => {
    const guard = await AgentIdentity.create(undefined, { persist: false });
    const policy = policyFromObject(
      { version: 1, target: TARGET, trust: { roots: [guard.did] }, rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }], audit: false },
      { env: {} },
    );
    expect(() => new Guard(policy, { replayStore: new MemoryReplayStore(), identity: guard })).toThrow(/VitalsJobStore/);
  });

  it('a guard whose report cannot be sent still answers at once', async () => {
    const watcher = await AgentIdentity.create(undefined, { persist: false });
    const { owner, sign } = await job([watcher.did]);
    const inbox = new Inbox();
    inbox.down = true;
    const store = Object.assign(inbox, {
      storeId: VITALS,
      countsSignedCalls: true as const,
      count: async () => ({ answer: 'unavailable' as const }),
      lastLook: async () => 'unavailable' as const,
      take: () => ({ answer: 'unavailable' as const }),
      free: () => ({ answer: 'unavailable' as const }),
      stop: () => undefined,
      read: () => ({ lines: [] }),
      approve: () => undefined,
    });
    const policy = policyFromObject(
      { version: 1, target: TARGET, trust: { roots: [owner.did] }, checks: { revocation: false }, rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }], audit: false },
      { env: {} },
    );
    const guard = new Guard(policy, { replayStore: new MemoryReplayStore(), jobStore: store as never, identity: watcher });
    const credential = await sign('read_file', OFF);
    const resource = (credential.credentialSubject as { intent: { resource: string } }).intent.resource;
    const started = Date.now();
    const decision = await guard.check(credential, { action: 'read_file', resource, arguments: OFF });
    expect(decision.allowed).toBe(false);
    expect(Date.now() - started).toBeLessThan(2000);
    await guard.reportsSent();
  });
});
