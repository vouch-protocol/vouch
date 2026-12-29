/**
 * The swarm story, played on the Vouch Protocol core compiled to
 * WebAssembly: an owner, a vitals service, a guard, a shared job counter, a
 * lead agent and 20 helpers. Nothing here decides anything itself. The core
 * suggests and draws the card (jobRules job.suggest, job.show, job.issue),
 * signs every card, grant and call (issueCredential), builds and signs each
 * heartbeat (heartbeatRules agentStart and agentStep, ed25519Sign), checks it
 * and makes the live pass (heartbeatRules vitalsStart and vitalsStep), checks
 * each call as a guard does (verifyDecision, guardSessionRefusal, then
 * job.check, job.takeStep and job.answer), and signs and checks the owner's
 * yes and the owner's stop (approval.build, approval.verify, job.stopBuild,
 * job.stopVerify).
 *
 * The page keeps a clock of its own, so "45 seconds later" takes no waiting.
 * Every time the core is asked about goes in as `now`.
 */

import type { Core, Identity, Json } from '../_shared/wasm';

export type SwarmCore = Core & {
  ed25519Sign: (seedB64: string, messageB64: string) => string;
  heartbeatRules: (requestJson: string) => string;
  canarySecret: () => string;
  canaryCommitment: (secret: string) => string;
  guardSessionRefusal: (requestJson: string) => string;
};

/** The calls this demo makes. The page says so and runs nothing when one is missing. */
export const NEEDS = [
  'generateEd25519',
  'issueCredential',
  'verifyDecision',
  'jobRules',
  'ed25519Sign',
  'heartbeatRules',
  'canarySecret',
  'canaryCommitment',
  'guardSessionRefusal',
] as const;

export const TARGET = 'shop';
export const PROMPT = 'Look up 20 customers, email asha@acme.com and deploy to live';
export const TOOLS = [
  { name: 'read_file', label: 'read a file', arguments: ['path'] },
  { name: 'look_up_customer', label: 'look up a customer', arguments: ['customer_id'] },
  { name: 'send_email', label: 'send an email', arguments: ['to'] },
  { name: 'deploy', label: 'deploy the app', arguments: ['env'] },
];
export const ACTIONS = TOOLS.map((t) => t.name);
export const LABELS = Object.fromEntries(TOOLS.map((t) => [t.name, t.label]));
/** How long a live pass lasts, as in Ram's notebook. */
export const PASS_SECONDS = 10;
/** The clock difference a guard allows, as the policy default. */
export const SKEW_SECONDS = 30;
/** The trust a routine call needs, as the policy default. */
export const ROUTINE_THRESHOLD = 0.5;

type FullIdentity = Identity & { multikey: string };

const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');

function hexOf(b64: string): string {
  return Array.from(atob(b64), (c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
}

function newId(core: SwarmCore): FullIdentity {
  return JSON.parse(core.generateEd25519()) as FullIdentity;
}

function uuid(): string {
  return `urn:uuid:${crypto.randomUUID()}`;
}

/** The page's own clock. It starts at the real time and moves only when the story says so. */
export class Clock {
  private ms = Math.floor(Date.now() / 1000) * 1000;

  now(): string {
    return iso(this.ms);
  }

  wait(seconds: number) {
    this.ms += seconds * 1000;
  }
}

function job<T = Json>(core: SwarmCore, fn: string, request: Json = {}): T {
  return JSON.parse(core.jobRules(JSON.stringify({ fn, ...request }))) as T;
}

function heartbeat<T = Json>(core: SwarmCore, request: Json): T {
  return JSON.parse(core.heartbeatRules(JSON.stringify(request))) as T;
}

/* ------------------------------------------------------------------ */
/* Heartbeats and live passes                                           */
/* ------------------------------------------------------------------ */

/** A vitals service: it checks heartbeats and signs live passes with its own key. */
export class VitalsService {
  readonly id: FullIdentity;
  private state: string;

  constructor(private core: SwarmCore, private clock: Clock) {
    this.id = newId(core);
    this.state = heartbeat<{ vitals: string }>(core, {
      fn: 'vitalsStart',
      settings: {
        did: this.id.did_key,
        ownKey: this.id.multikey,
        refuseOwn: true,
        requireAudience: true,
        livePassValidity: PASS_SECONDS,
      },
      now: clock.now(),
      asText: true,
    }).vitals;
  }

  private step(event: Json): Json {
    const out = heartbeat(this.core, { fn: 'vitalsStep', vitals: this.state, now: this.clock.now(), event });
    this.state = out.vitals as string;
    return out.answer;
  }

  /** The signed live pass for one heartbeat. Throws with the service's words when it refuses. */
  check(request: Json): Json {
    const answer = this.step({ type: 'heartbeat', request: JSON.stringify(request) });
    if (answer.ok !== true || !answer.sign) {
      throw new Error(`the vitals service refused the heartbeat: ${JSON.stringify(answer.words ?? answer.reasons)}`);
    }
    const signature = this.core.ed25519Sign(this.id.seed_b64, answer.sign.signingInput);
    const signed = this.step({ type: 'signed', livePass: answer.livePass, proof: answer.sign.proof, signature });
    return signed.livePass;
  }
}

/** One agent's heartbeat session: each heartbeat signed with the agent's own key. */
class Heartbeats {
  private state: string;
  private pending: string | null = null;

  constructor(private core: SwarmCore, private id: FullIdentity, vitalsDid: string) {
    this.state = heartbeat<{ agent: string }>(core, {
      fn: 'agentStart',
      did: id.did_key,
      publicKey: id.multikey,
      sessionId: uuid(),
      to: vitalsDid,
      asText: true,
    }).agent;
  }

  /** The next heartbeat, signed. */
  build(now: string): Json {
    const fresh = this.core.canarySecret();
    const commitment = this.core.canaryCommitment(fresh);
    const out = heartbeat(this.core, {
      fn: 'agentStep',
      agent: this.state,
      event: { type: 'build', now, commitment, reveal: this.pending },
    });
    const signature = this.core.ed25519Sign(this.id.seed_b64, out.sign.signingInput);
    const done = heartbeat(this.core, { fn: 'agentStep', agent: out.agent, event: { type: 'signed', signature } });
    this.state = done.agent as string;
    this.pending = fresh;
    return done.request;
  }
}

/* ------------------------------------------------------------------ */
/* The shared job counter                                               */
/* ------------------------------------------------------------------ */

type Taken = { answer: string; full?: Json; request?: number };
export type FiledRequest = Json & { n: number; requestId: string; action: string; arguments: Json; caller: string };

/** One job counter for the whole family, keeping what job.takeStep says to keep. */
export class Counter {
  private lines = new Map<string, { n: number; total: number; values: Set<string> }>();
  private creds = new Set<string>();
  private calls = new Map<string, number>();
  private approvals = new Map<string, Json>();
  private used = new Set<string>();
  readonly requests: FiledRequest[] = [];
  private stoppedCard: string | null = null;

  constructor(private core: SwarmCore, private clock: Clock, readonly storeId: string) {}

  get stopped(): boolean {
    return this.stoppedCard !== null;
  }

  private open(key: string): { request: FiledRequest | null; approval: Json | null } {
    const n = this.calls.get(key);
    if (n === undefined) return { request: null, approval: null };
    const request = this.requests[n - 1];
    if (this.used.has(request.requestId)) return { request: null, approval: null };
    return { request, approval: this.approvals.get(request.requestId) ?? null };
  }

  take(check: Json, args: Json): Taken {
    if (check.cardStore !== this.storeId) return { answer: 'wrong_store' };
    const stored: Record<string, Json> = {};
    for (const t of (check.takes ?? []) as { keyHex: string; valueDigest?: string | null }[]) {
      const line = this.lines.get(t.keyHex) ?? { n: 0, total: 0, values: new Set<string>() };
      const entry: Json = { n: line.n, total: line.total };
      if (t.valueDigest != null) entry.valueSeen = line.values.has(t.valueDigest);
      stored[t.keyHex] = entry;
    }
    const key = String(check.requestKey);
    const { request, approval } = this.open(key);
    const step = job(this.core, 'job.takeStep', {
      check,
      arguments: args,
      stored,
      credentialSeen: this.creds.has(String(check.credentialKey)),
      request,
      approval,
      stopped: this.stopped,
      now: this.clock.now(),
    });
    const out: Taken = { answer: step.answer };
    if (step.full !== undefined) out.full = step.full;
    if (step.answer === 'allowed') {
      if (step.useApproval != null) {
        this.used.add(step.useApproval);
        this.calls.delete(key);
      }
      for (const w of step.writes as { keyHex: string; n: number; total: number; value?: string | null }[]) {
        const line = this.lines.get(w.keyHex) ?? { n: 0, total: 0, values: new Set<string>() };
        line.n = w.n;
        line.total = w.total;
        if (w.value != null) line.values.add(w.value);
        this.lines.set(w.keyHex, line);
      }
      this.creds.add(String(check.credentialKey));
    } else if (step.newRequest !== undefined) {
      const n = this.requests.length + 1;
      this.requests.push({ ...step.newRequest, n, requestId: job<{ cardId: string }>(this.core, 'job.newIds').cardId });
      this.calls.set(key, n);
      out.request = n;
    } else if (step.request !== undefined) {
      out.request = step.request;
    }
    return out;
  }

  free(check: Json): Taken {
    if (check.cardStore !== this.storeId) return { answer: 'wrong_store' };
    return { answer: this.stopped ? 'stopped' : 'allowed' };
  }

  /** How many of a line's slots are used. */
  count(keyHex: string): number {
    return this.lines.get(keyHex)?.n ?? 0;
  }

  /** Keep the owner's yes to request n, once the core has checked it. */
  approve(n: number, approval: Json, card: Json) {
    const request = this.requests[n - 1];
    job(this.core, 'approval.verify', { approval, card, request, now: this.clock.now() });
    this.approvals.set(request.requestId, approval);
  }

  /** Take the owner's stop, once the core has checked it is the owner's, for this card, at this store. */
  stop(stop: Json, card: Json) {
    const ok = job<{ ok: boolean; cardDigest: string }>(this.core, 'job.stopVerify', {
      stop,
      card,
      now: this.clock.now(),
      storeId: this.storeId,
    });
    if (!ok.ok) throw new Error('the counter did not take the stop');
    this.stoppedCard = ok.cardDigest;
  }
}

/* ------------------------------------------------------------------ */
/* The family, the guard, and one call                                  */
/* ------------------------------------------------------------------ */

export type Member = {
  name: string;
  id: FullIdentity;
  chain: Json[];
  beats: Heartbeats;
  livePass: Json | null;
};

export type Verdict = { who: string; what: string; allowed: boolean; words: string; code: string };

export type Swarm = {
  core: SwarmCore;
  clock: Clock;
  owner: FullIdentity;
  vitals: VitalsService;
  card: Json;
  cardId: string;
  counter: Counter;
  /** Each line's counter key, by action. */
  lineKeys: Record<string, string>;
  family: Member[];
};

export type Suggested = { body: Json; why: string[]; screen: string; owner: FullIdentity; lead: FullIdentity };

/** Step 1a: the core reads the prompt and the four tools, and suggests a card. No AI model is used. */
export function suggest(core: SwarmCore): Suggested {
  const owner = newId(core);
  const lead = newId(core);
  const { body, why } = job<{ body: Json; why: string[] }>(core, 'job.suggest', { prompt: PROMPT, tools: TOOLS });
  const screen = job<{ text: string }>(core, 'job.show', {
    body,
    agentDid: lead.did_key,
    labels: LABELS,
    fence: 'off',
    keyLocked: false,
  }).text;
  return { body, why, screen, owner, lead };
}

function signed(core: SwarmCore, clock: Clock, by: Identity, intent: Json, parent: Json[] | null, validSeconds?: number): Json {
  return JSON.parse(
    core.issueCredential(
      JSON.stringify({
        issuer: by.did_key,
        intent,
        now: clock.now(),
        ed25519Seed: by.seed_b64,
        ...(validSeconds && { validSeconds }),
        ...(parent && { parentCredential: parent.length === 1 ? parent[0] : parent }),
      }),
    ),
  );
}

/** Step 1b: the owner says yes, and the owner's key signs the card. */
export function signCard(core: SwarmCore, s: Suggested): Swarm {
  const clock = new Clock();
  const ids = job<{ cardId: string; storeId: string }>(core, 'job.newIds');
  const issued = job<{ intent: Json; validSeconds: number }>(core, 'job.issue', {
    body: s.body,
    cardId: ids.cardId,
    storeId: ids.storeId,
    nowIso: clock.now(),
    ownerDid: s.owner.did_key,
    agentDid: s.lead.did_key,
    target: TARGET,
  });
  const card = signed(core, clock, s.owner, issued.intent, null, issued.validSeconds);
  const lines = job<{ lines: { action: string; keyHex: string }[] }>(core, 'job.lines', { card }).lines;
  const vitals = new VitalsService(core, clock);
  return {
    core,
    clock,
    owner: s.owner,
    vitals,
    card,
    cardId: ids.cardId,
    counter: new Counter(core, clock, ids.storeId),
    lineKeys: Object.fromEntries(lines.map((l) => [l.action, l.keyHex])),
    family: [
      { name: 'lead', id: s.lead, chain: [card], beats: new Heartbeats(core, s.lead, vitals.id.did_key), livePass: null },
    ],
  };
}

/** Step 2: the lead makes `n` helpers, each with its own key and a grant under the card. */
export function makeHelpers(swarm: Swarm, n: number): Member[] {
  const { core, clock } = swarm;
  const lead = swarm.family[0];
  const { resource, policy } = swarm.card.credentialSubject.intent;
  const helpers: Member[] = [];
  for (let i = 1; i <= n; i += 1) {
    const id = newId(core);
    const grant = signed(
      core,
      clock,
      lead.id,
      { action: ACTIONS, target: TARGET, resource, policy, delegatee: id.did_key },
      lead.chain,
      1800,
    );
    helpers.push({
      name: `helper ${i}`,
      id,
      chain: [...lead.chain, grant],
      beats: new Heartbeats(core, id, swarm.vitals.id.did_key),
      livePass: null,
    });
  }
  swarm.family.push(...helpers);
  return helpers;
}

/** Each named member sends one signed heartbeat, and keeps the live pass the vitals service signs. */
export function checkIn(swarm: Swarm, members: Member[]) {
  for (const m of members) {
    const request = m.beats.build(swarm.clock.now());
    m.livePass = swarm.vitals.check(request);
  }
}

/** One call by one member: signed with its own key, then checked and counted as a guard does. */
export function call(swarm: Swarm, who: Member, action: string, args: Json, what: string): Verdict {
  const { core, clock } = swarm;
  const resource = job<{ resource: string }>(core, 'job.callResource', { cardId: swarm.cardId, arguments: args }).resource;
  let credential: Json;
  try {
    credential = signed(core, clock, who.id, { action, target: TARGET, resource }, who.chain);
  } catch (e) {
    const text = e instanceof Error ? e.message : String(e);
    return { who: who.name, what, allowed: false, code: 'not_signed', words: `not signed: ${text.replace(/^json error: /, '')}` };
  }
  // 1. The signature and the chain back to the owner.
  const verified = JSON.parse(
    core.verifyDecision(
      JSON.stringify({ credential, now: clock.now(), clockSkewSeconds: SKEW_SECONDS, checkStatus: false, trustedRoots: [swarm.owner.did_key] }),
    ),
  ) as { valid: boolean; reason: string | null };
  if (!verified.valid) return { who: who.name, what, allowed: false, code: 'did_not_verify', words: verified.reason ?? 'refused' };
  // 2. A live pass from the vitals service this guard trusts, for this agent, still fresh.
  const session = JSON.parse(
    core.guardSessionRefusal(
      JSON.stringify({
        requireSession: true,
        trustThreshold: ROUTINE_THRESHOLD,
        livePass: who.livePass,
        issuer: who.id.did_key,
        issuerKey: who.id.multikey,
        vitals: [swarm.vitals.id.did_key],
        quorum: 1,
        now: clock.now(),
        clockSkewSeconds: SKEW_SECONDS,
      }),
    ),
  ) as { refusal: null | { reason: string; note: string } };
  if (session.refusal) {
    return { who: who.name, what, allowed: false, code: session.refusal.note || session.refusal.reason, words: session.refusal.reason };
  }
  // 3. The card's lines and the shared count.
  const check = job(core, 'job.check', {
    credential,
    chain: who.chain,
    call: { action, target: TARGET, resource, arguments: args },
    storeId: swarm.counter.storeId,
  });
  let taken: Taken | null = null;
  if (check.kind === 'free') taken = swarm.counter.free(check);
  else if (check.kind === 'limited' || check.kind === 'ask') taken = swarm.counter.take(check, args);
  const answer = job<{ allowed: boolean; code?: string; detail?: string; reason?: string }>(core, 'job.answer', { check, taken });
  return {
    who: who.name,
    what,
    allowed: answer.allowed,
    code: answer.allowed ? 'allowed' : answer.code ?? 'refused',
    words: answer.allowed ? 'allowed' : answer.detail ?? answer.reason ?? 'refused',
  };
}

/** The owner's yes to one filed request, signed with the owner's key and checked by the counter. */
export function approve(swarm: Swarm, request: FiledRequest) {
  const approval = job<{ approval: Json }>(swarm.core, 'approval.build', {
    card: swarm.card,
    request,
    now: swarm.clock.now(),
    seconds: 300,
    seed: hexOf(swarm.owner.seed_b64),
  }).approval;
  swarm.counter.approve(request.n, approval, swarm.card);
}

/** The owner's one stop for the card, signed with the owner's key and given to the shared counter. */
export function stopJob(swarm: Swarm): Json {
  const stop = job<{ stop: Json }>(swarm.core, 'job.stopBuild', { card: swarm.card, seed: hexOf(swarm.owner.seed_b64) }).stop;
  swarm.counter.stop(stop, swarm.card);
  return stop;
}

/** A tally of verdicts: how many of each answer, largest first. */
export function tally(rows: Verdict[]): { words: string; allowed: boolean; times: number }[] {
  const m = new Map<string, { words: string; allowed: boolean; times: number }>();
  for (const r of rows) {
    const k = `${r.allowed}|${r.words}`;
    const e = m.get(k) ?? { words: r.words, allowed: r.allowed, times: 0 };
    e.times += 1;
    m.set(k, e);
  }
  return [...m.values()].sort((a, b) => Number(b.allowed) - Number(a.allowed) || b.times - a.times);
}
