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
    expect((await owner.verify(card)).isValid).toBe(true);
  });
});

/** Play counter.json on a store: every step's answer, the yes, the stop and the end. */
function playCounter(store: MemoryJobStore): void {
  COUNTER.steps.forEach((step: { what: string; check: JobCheck; arguments: Record<string, unknown>; taken: unknown; answer: unknown }, i: number) => {
    if (i === COUNTER.approve.after) {
      const a = COUNTER.approve;
      const request = store.read().requests[a.n - 1];
      const { approval } = jobRule<{ approval: Record<string, unknown> }>('approval.build', {
        card: COUNTER.card,
        request: stripState(request),
        now: a.now,
        seconds: a.seconds,
        seed: a.seed,
      });
      store.approve(a.n, approval, COUNTER.card, a.now);
    }
    if (i === COUNTER.stopAfter) store.stop();
    const taken = step.check.kind === 'free' ? store.free(step.check) : store.take(step.check, step.arguments);
    const { usedApproval: _used, ...said } = taken;
    expect(said, step.what).toEqual(step.taken);
    expect(jobAnswer(step.check, taken), step.what).toEqual(step.answer);
  });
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
    expect(jobAnswer(step.check, { answer: 'wrong_store' }).allowed).toBe(false);
  });

  it("refuses a yes that is not the card owner's, or not for this request", () => {
    const store = new MemoryJobStore(COUNTER.storeId);
    const ask = COUNTER.steps.find((s: { check: JobCheck }) => s.check.kind === 'ask');
    store.take(ask.check, ask.arguments);
    const request = stripState(store.read().requests[0]);
    const build = (seed: string, asked = request) =>
      jobRule<{ approval: Record<string, unknown> }>('approval.build', {
        card: COUNTER.card,
        request: asked,
        now: COUNTER.approve.now,
        seconds: 300,
        seed,
      }).approval;
    // Another key cannot even make one.
    expect(() => build('11'.repeat(32))).toThrow(/does not verify/);
    // The owner's yes to another request is not a yes to this one.
    const other = build(COUNTER.approve.seed, { ...request, requestId: 'AAAAAAAAAAAAAAAAAAAAAA' });
    expect(() => store.approve(1, other, COUNTER.card, COUNTER.approve.now)).toThrow();
    expect(store.read().requests[0].approved).toBe(false);
    store.approve(1, build(COUNTER.approve.seed), COUNTER.card, COUNTER.approve.now);
    expect(store.read().requests[0].approved).toBe(true);
    expect(() => store.approve(1, build(COUNTER.approve.seed), COUNTER.card, COUNTER.approve.now)).toThrow(
      /approved already/,
    );
  });
});
