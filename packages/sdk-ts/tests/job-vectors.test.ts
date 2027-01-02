/**
 * The job card vectors (TypeScript side, test-vectors/job/): the suggester
 * gives the same bytes as Python and Rust, in any tool order; the YAML round
 * trips; the card, call resource, call digest and job step are the core's;
 * and a memory counter plays the counter vector step by step, so one family
 * shares one set of limits whatever language its guard is written in.
 */

import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, it } from 'vitest';

import { canonicalize } from '../src/jcs';

/** The JCS text of a value. */
const jcs = (value: unknown): string => Buffer.from(canonicalize(value)).toString('utf8');
import {
  MemoryJobStore,
  checkJobCall,
  issueJobCard,
  jobAnswer,
  jobCallDigest,
  jobCallResource,
  jobCardFromText,
  jobCardIntent,
  jobCardText,
  jobFamily,
  jobOf,
  jobRule,
  showJobCard,
  suggestJobCard,
  type JobCheck,
  type JobRequest,
} from '../src/job';
import { AgentIdentity } from '../src';

const dir = path.join(__dirname, '../../../test-vectors/job');
const load = (name: string) => JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));
const SUGGEST = load('suggest.json');
const TEXT = load('text.json');
const WIRE = load('wire.json');
const COUNTER = load('counter.json');

describe('the suggester (shared vector)', () => {
  for (const c of SUGGEST.cases) {
    it(`gives the card in the vector: ${String(c.request.prompt).slice(0, 40)}`, () => {
      const got = suggestJobCard(c.request);
      expect(got.body).toEqual(c.body);
      expect(got.why).toEqual(c.why);
      expect(jobCardText(c.body)).toBe(c.text);
    });
  }

  it('gives the same bytes every time and in any tool order', () => {
    const request = SUGGEST.cases[0].request;
    const first = jcs(suggestJobCard(request));
    for (let i = 0; i < 1000; i++) expect(jcs(suggestJobCard(request))).toBe(first);
    let seed = 20261228;
    const next = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31);
    for (let round = 0; round < 20; round++) {
      const tools = [...request.tools];
      for (let i = tools.length - 1; i > 0; i--) {
        const j = next() % (i + 1);
        [tools[i], tools[j]] = [tools[j], tools[i]];
      }
      expect(jcs(suggestJobCard({ ...request, tools }))).toBe(first);
    }
  });
});

describe('the card text (shared vector)', () => {
  for (const c of TEXT.cases) {
    it(`round trips: ${String(c.body.title).slice(0, 30)}`, () => {
      expect(jobCardText(c.body, c.target)).toBe(c.text);
      expect(jobCardFromText(c.text).body).toEqual(c.body);
    });
  }
  for (const c of TEXT.named) {
    it(`round trips with device names: ${String(c.body.title).slice(0, 30)}`, () => {
      expect(jobCardText(c.body, c.target, c.names)).toBe(c.text);
      const back = jobCardFromText(c.text);
      expect(back.body).toEqual(c.body);
      expect(back.names).toEqual(c.names);
    });
  }
  for (const c of TEXT.refused) {
    it(`refuses: ${String(c.text).slice(0, 30)}`, () => {
      expect(() => jobCardFromText(c.text)).toThrow(c.line === undefined ? /./ : new RegExp(`line ${c.line}`));
    });
  }

  it('shows the screen with the fence and the key warning', () => {
    const body = SUGGEST.cases[0].body;
    const on = showJobCard({ body, agentDid: 'did:key:z6Mkagent', fence: 'on', keyLocked: true });
    expect(on).toContain('Fence: on (Linux)');
    expect(on).not.toContain('Your key is not locked');
    const off = showJobCard({ body, agentDid: 'did:key:z6Mkagent', fence: 'off', keyLocked: false });
    expect(off).toContain("Fence: off. Your agent's own code could reach anything you can.");
    expect(off).toContain('Your key is not locked. An agent that reads it can sign as you.');
  });
});

describe('the card on the wire (shared vector)', () => {
  it('issues, names calls and checks them as the vector says', () => {
    for (const c of WIRE.issue) {
      const r = c.request;
      expect(
        jobCardIntent({
          body: r.body,
          cardId: r.cardId,
          storeId: r.storeId,
          now: r.nowIso,
          ownerDid: r.ownerDid,
          agentDid: r.agentDid,
          target: r.target,
        }),
      ).toEqual(c.answer);
    }
    for (const c of WIRE.callResource) expect(jobCallResource(c.cardId, c.arguments)).toBe(c.resource);
    for (const c of WIRE.callDigest) expect(jobCallDigest(c.action, c.target, c.resource)).toBe(c.callDigest);
    for (const c of WIRE.check) {
      expect(checkJobCall({ credential: c.credential, call: c.call, storeId: c.storeId })).toEqual(c.check);
    }
  });

  it('refuses arguments that hold the credential name', () => {
    expect(() => jobCallResource('CsFXbjXghw9E3bxgTZwZkQ', { credential: 'x' })).toThrow();
  });

  it('signs a card the core reads back, with the owner as its issuer', async () => {
    const owner = await AgentIdentity.create(undefined, { persist: false });
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const store = new MemoryJobStore();
    const body = WIRE.issue[0].request.body;
    const card = await issueJobCard(owner, agent.did, body, { storeId: store.storeId, target: 'acme-dev' });
    const issuer = typeof card.issuer === 'string' ? card.issuer : (card.issuer as { id: string }).id;
    expect(issuer).toBe(owner.did);
    const job = jobOf(card)!;
    expect((job.countedAt as { store: string }).store).toBe(store.storeId);
    expect((job.lines as { id: string }[]).map((l) => l.id)).toEqual(['f1', 'l1', 'l2', 'a1']);
    expect((await owner.verify(card)).valid).toBe(true);
  });
});

/** Play counter.json on a store: every step's answer at its time, the yes, the stop and the end. */
function playCounter(store: MemoryJobStore): void {
  COUNTER.steps.forEach(
    (
      step: { what: string; now: string; check: JobCheck; arguments: Record<string, unknown>; taken: unknown; answer: unknown },
      i: number,
    ) => {
      for (const event of COUNTER.events as { after: number; kind: string; n: number; seed: string; seconds: number; now: string; mldsaSecretKey: string }[]) {
        if (event.after !== i) continue;
        if (event.kind === 'stop') {
          store.stop();
          continue;
        }
        const request = store.read().requests[event.n - 1];
        const { approval } = jobRule<{ approval: Record<string, unknown> }>('approval.build', {
          card: COUNTER.card,
          request: stripState(request),
          now: event.now,
          seconds: event.seconds,
          seed: event.seed,
          mldsaSecretKey: event.mldsaSecretKey,
        });
        store.approve(event.n, approval, COUNTER.card, event.now);
      }
      const taken = step.check.kind === 'free' ? store.free(step.check) : store.take(step.check, step.arguments, step.now);
      const { usedApproval: _used, ...said } = taken;
      expect(said, step.what).toEqual(step.taken);
      expect(jobAnswer(step.check, taken), step.what).toEqual(step.answer);
    },
  );
  const held = store.read();
  expect(held.lines).toEqual(COUNTER.end.lines);
  expect(held.requests.map(({ requestId: _id, ...rest }) => rest)).toEqual(COUNTER.end.requests);
  const byDid = (a: { did: string }, b: { did: string }) => (a.did < b.did ? -1 : a.did > b.did ? 1 : 0);
  expect([...held.members].sort(byDid)).toEqual([...COUNTER.end.members].sort(byDid));
  expect(jobFamily(held.members)).toEqual(COUNTER.end.family);
}

/** A request as the counter keeps it, without what `read` adds. */
function stripState(request: JobRequest): Omit<JobRequest, 'approved' | 'used'> {
  const { approved: _a, used: _u, ...rest } = request;
  return rest;
}

describe('the family counter (shared vector)', () => {
  it('plays the counter vector on a memory counter', () => {
    playCounter(new MemoryJobStore(COUNTER.storeId));
  });

  it('refuses a call counted at another store', () => {
    const store = new MemoryJobStore();
    const step = COUNTER.steps[0];
    expect(store.take(step.check, step.arguments)).toEqual({ answer: 'wrong_store' });
    expect(jobAnswer(step.check, { answer: 'wrong_store' }).code).toBe('job_wrong_store');
  });

  it("refuses a yes that is not the card owner's, or not for this request", () => {
    const store = new MemoryJobStore(COUNTER.storeId);
    const ask = COUNTER.steps.find((s: { check: JobCheck }) => s.check.kind === 'ask');
    store.take(ask.check, ask.arguments, COUNTER.owner.now);
    const request = stripState(store.read().requests[0]);
    const build = (seed: string, asked = request) =>
      jobRule<{ approval: Record<string, unknown> }>('approval.build', {
        card: COUNTER.card,
        request: asked,
        now: COUNTER.owner.now,
        seconds: 300,
        seed,
        mldsaSecretKey: COUNTER.owner.mldsaSecretKey,
      }).approval;
    // Another key cannot even make one.
    expect(() => build('11'.repeat(32))).toThrow(/do not both verify under the owner's keys/);
    // The owner's yes to another request is not a yes to this one.
    const other = build(COUNTER.owner.seed, { ...request, requestId: 'AAAAAAAAAAAAAAAAAAAAAA' });
    expect(() => store.approve(1, other, COUNTER.card, COUNTER.owner.now)).toThrow();
    expect(store.read().requests[0].approved).toBe(false);
    store.approve(1, build(COUNTER.owner.seed), COUNTER.card, COUNTER.owner.now);
    expect(store.read().requests[0].approved).toBe(true);
    expect(() => store.approve(1, build(COUNTER.owner.seed), COUNTER.card, COUNTER.owner.now)).toThrow(
      /approved already/,
    );
  });
});

describe('a yes counts only when it checks out at use', () => {
  it('is no yes once it ran out, and is no yes when it is only a stored file', () => {
    const store = new MemoryJobStore(COUNTER.storeId);
    const ask = COUNTER.steps.find((s: { check: JobCheck }) => s.check.kind === 'ask');
    expect(store.take(ask.check, ask.arguments, COUNTER.owner.now).request).toBe(1);
    const request = stripState(store.read().requests[0]);
    const { approval } = jobRule<{ approval: Record<string, unknown> }>('approval.build', {
      card: COUNTER.card,
      request,
      now: COUNTER.owner.now,
      seconds: 60,
      seed: COUNTER.owner.seed,
      mldsaSecretKey: COUNTER.owner.mldsaSecretKey,
    });
    store.approve(1, approval, COUNTER.card, COUNTER.owner.now);
    // Two minutes on, the yes ran out: the call is asked about again.
    const late = store.take(ask.check, ask.arguments, '2026-12-28T12:07:00Z');
    expect(late.answer).toBe('need_approval');
    expect(late.request).toBe(2);
    expect(store.read().requests[0].used).toBe(false);
  });

  it('cannot be used by another agent asking for the same call', () => {
    const store = new MemoryJobStore(COUNTER.storeId);
    const asks = COUNTER.steps.filter((s: { check: JobCheck }) => s.check.kind === 'ask');
    const lead = asks[0];
    const other = asks.find((s: { check: JobCheck }) => s.check.caller !== lead.check.caller);
    expect(other.check.callDigest).toBe(lead.check.callDigest);
    store.take(lead.check, lead.arguments, COUNTER.owner.now);
    const { approval } = jobRule<{ approval: Record<string, unknown> }>('approval.build', {
      card: COUNTER.card,
      request: stripState(store.read().requests[0]),
      now: COUNTER.owner.now,
      seconds: 300,
      seed: COUNTER.owner.seed,
      mldsaSecretKey: COUNTER.owner.mldsaSecretKey,
    });
    store.approve(1, approval, COUNTER.card, COUNTER.owner.now);
    expect(store.take(other.check, other.arguments, COUNTER.owner.now).answer).toBe('need_approval');
    expect(store.take(lead.check, lead.arguments, COUNTER.owner.now).answer).toBe('allowed');
  });
});

describe('AgentIdentity.jobCard', () => {
  it('signs only on a yes, and never waits for someone to type', async () => {
    const owner = await AgentIdentity.create(undefined, { persist: false });
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const store = new MemoryJobStore();
    const tools = [{ name: 'crm_lookup', arguments: ['customer_id'] }, { name: 'deploy' }];
    const base = { to: agent.did, tools, target: 'acme-dev', store };
    await expect(owner.jobCard('Look up 20 customers', base)).rejects.toThrow(/run: vouch job/);
    await expect(owner.jobCard('Look up 20 customers', { ...base, approve: () => false })).rejects.toThrow(
      /said no/,
    );
    let shown = '';
    const card = await owner.jobCard('Look up 20 customers', {
      ...base,
      approve: (screen) => {
        shown = screen;
        return true;
      },
    });
    expect(shown).toContain('Your key is not locked');
    expect(jobOf(card)?.countedAt).toEqual({ store: store.storeId });
    expect((await owner.verify(card)).valid).toBe(true);
  });

  it("never drafts past the owner's policy", async () => {
    const owner = await AgentIdentity.create(undefined, { persist: false });
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const ceiling = {
      version: 1,
      target: 'acme',
      trust: { issuers: ['did:web:acme.com'] },
      rules: [
        {
          did: '*',
          allow: [
            { action: 'read_sales', resource: '**' },
            { action: 'read_salaries', resource: '**', tier: 'critical' },
          ],
        },
      ],
    };
    const tools = [{ name: 'run_sql' }, { name: 'read_sales' }, { name: 'read_salaries' }, { name: 'deploy' }];
    const groups = (body: { lines: Record<string, unknown>[] }): Record<string, string> =>
      Object.fromEntries(
        body.lines.map((l) => [l.action as string, l.ask ? 'ask' : 'max' in l || 'total' in l ? 'limited' : 'free']),
      );
    for (const policy of [ceiling, JSON.stringify(ceiling)]) {
      let drafted: { lines: Record<string, unknown>[] } | undefined;
      await owner.jobCard('Compare sales and salaries this year', {
        to: agent.did,
        tools,
        target: 'acme',
        store: new MemoryJobStore(),
        policy,
        approve: (_screen, body) => {
          drafted = body as unknown as { lines: Record<string, unknown>[] };
          return true;
        },
      });
      expect(groups(drafted!)).toEqual({ read_sales: 'free', read_salaries: 'ask' });
    }
    // Adversarial: a policy that does not load is refused, not ignored.
    await expect(
      owner.jobCard('Compare sales', {
        to: agent.did,
        tools,
        target: 'acme',
        store: new MemoryJobStore(),
        policy: { version: 9 },
        approve: () => true,
      }),
    ).rejects.toThrow(/policy/);
  });
});

const EDGE = load('edge.json');

describe('devices that count on their own (shared vector)', () => {
  it('plays the edge vector on memory counters: shares, a yes as a file and a signed stop', () => {
    const card = EDGE.card;
    const stores = new Map<string, MemoryJobStore>();
    const at = (id: string): MemoryJobStore => {
      // Boot text '': the vector's request ids are the ones with no boot text.
      if (!stores.has(id)) stores.set(id, new MemoryJobStore(id, ''));
      return stores.get(id)!;
    };
    EDGE.steps.forEach((step: Record<string, any>, i: number) => {
      for (const event of EDGE.events) {
        if (event.after !== i) continue;
        if (event.kind === 'approve') at(event.store).approve(event.n, event.approval, card, event.now);
        else at(event.store).stop(event.stop, event.card ?? card, event.now);
      }
      const checked = checkJobCall({ credential: step.credential, call: step.call, storeId: step.store });
      expect(checked, `step ${i}: ${step.what}`).toEqual(step.check);
      let taken: Record<string, unknown>;
      if ('refusal' in checked) taken = { answer: 'unavailable' };
      else if (checked.kind === 'free') taken = at(step.store).free(checked);
      else {
        taken = at(step.store).take(checked, step.call.arguments, step.now);
        delete taken.usedApproval;
      }
      expect(taken, `step ${i}: ${step.what}`).toEqual(step.taken);
      expect(jobAnswer(checked, taken as never)).toEqual(step.answer);
    });
    for (const id of EDGE.alone) expect(at(id).read()).toEqual(EDGE.end[id]);
    expect(at(EDGE.hub).read().lines).toEqual(EDGE.end[EDGE.hub].lines);
  });

  it('refuses a stop file that is not the owner\'s, or is for a card not counted here', () => {
    const stop = EDGE.events.find((e: Record<string, unknown>) => e.kind === 'stop' && !('card' in e)).stop;
    const forged = JSON.parse(JSON.stringify(stop));
    forged.credentialSubject.job = 'uEiAnother';
    const device = new MemoryJobStore(EDGE.alone[0]);
    expect(() => device.stop(forged, EDGE.card, '2026-12-28T10:30:00Z')).toThrow();
    expect(() => new MemoryJobStore(EDGE.other).stop(stop, EDGE.card, '2026-12-28T10:30:00Z')).toThrow();
    expect(device.read().stopped).toBe(false);
  });

  it("stops only a stranger's own card when they sign a stop for it", () => {
    const event = EDGE.events.find((e: Record<string, unknown>) => e.kind === 'stop' && 'card' in e);
    const device = new MemoryJobStore(EDGE.alone[0], '');
    device.stop(event.stop, event.card, event.now);
    const { cardDigest } = jobRule<{ cardDigest: string }>('job.stopVerify', {
      stop: event.stop,
      card: event.card,
      now: event.now,
    });
    expect(device.read().stoppedCards).toEqual([cardDigest]);
    expect(device.read().stopped).toBe(false);
    const free = EDGE.steps.find((s: Record<string, unknown>) => s.what === 'device B, a free line');
    const checked = checkJobCall({ credential: free.credential, call: free.call, storeId: EDGE.alone[0] });
    expect(device.free(checked)).toEqual({ answer: 'allowed' });
    expect(() => device.stop(event.stop, EDGE.card, event.now)).toThrow();
  });

  it('gives each start of a memory store its own request ids', () => {
    const asked = EDGE.steps.find((s: Record<string, unknown>) => s.what === 'device A asks the owner');
    const ids = [0, 1].map(() => {
      const device = new MemoryJobStore(EDGE.alone[0]);
      expect(device.take(asked.check, asked.call.arguments, asked.now).answer).toBe('need_approval');
      return device.read().requests[0].requestId;
    });
    expect(ids[0]).not.toEqual(ids[1]);
  });
});

describe('answer.json: signed vitals answers', () => {
  const ANSWER = load('answer.json');
  for (const c of ANSWER.cases as Array<Record<string, unknown> & { name: string; kind: string; notKinds: string[] }>) {
    it(`${c.name}: the same bytes, and good only as an answer of its kind`, () => {
      const made = jobRule<{ answer: unknown }>('job.countAnswer', {
        vitals: ANSWER.vitals, seed: ANSWER.seed, kind: c.kind, request: c.request, store: ANSWER.store, said: c.said, now: ANSWER.now,
        postQuantum: false,
      }).answer;
      expect(jcs(made)).toBe(jcs(c.answer));
      const asked = {
        answer: c.answer, vitals: ANSWER.vitals, request: c.request, now: ANSWER.now, requirePostQuantum: false,
      };
      // The vector has one signature, so the default refuses it.
      expect(() =>
        jobRule('job.countVerify', { ...asked, requirePostQuantum: true, kind: c.kind, store: ANSWER.store }),
      ).toThrow('post_quantum_required');
      expect(jobRule<{ said: unknown }>('job.countVerify', { ...asked, kind: c.kind, store: ANSWER.store }).said).toEqual(c.said);
      for (const other of c.notKinds) {
        expect(() => jobRule('job.countVerify', { ...asked, kind: other, store: ANSWER.store })).toThrow();
      }
      expect(() => jobRule('job.countVerify', { ...asked, kind: c.kind, store: 'st_other' })).toThrow(/another store/);
    });
  }
});

describe('cards signed with two keys (shared vector)', () => {
  const { cases } = EDGE.postQuantum as {
    cases: { what: string; request: { fn: string } & Record<string, unknown>; answer?: unknown; error?: string }[];
  };

  it('answers every case as the vector says', () => {
    expect(cases.length).toBeGreaterThanOrEqual(20);
    for (const c of cases) {
      const run = () => jobRule(c.request.fn, c.request);
      if (c.error === undefined) expect(run(), c.what).toEqual(c.answer);
      else expect(run, c.what).toThrow(c.error);
    }
  });
});
