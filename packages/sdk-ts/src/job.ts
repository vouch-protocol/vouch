/**
 * Job cards: one owner-signed grant for a whole job.
 *
 * You give your agent one prompt. A job card says what the agent, and every
 * helper it makes, is free to do, may do only so many times, and must ask
 * you about first. You sign it once. Every call goes through a guard, which
 * checks it against the card and counts it in one place, so the whole family
 * shares one set of limits.
 *
 * Every rule is the Rust core's (`jobRules` in core-wasm), so TypeScript
 * decides exactly as Python and the other SDKs do: the suggester (no model,
 * the same bytes every time), the card's text form and screen, the call
 * resource, the guard's job step, the counter's take and the family view.
 * This file only turns TypeScript values into the core's requests, and keeps
 * a counter in memory.
 *
 * @example
 * ```ts
 * import { AgentIdentity, suggestJobCard, showJobCard, issueJobCard, MemoryJobStore } from '@vouch-protocol-official/sdk';
 *
 * const owner = await AgentIdentity.create(undefined, { persist: false });
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const { body } = suggestJobCard({
 *   prompt: 'Look up 20 customers and email Asha',
 *   tools: [{ name: 'crm_lookup', arguments: ['customer_id'] }, { name: 'send_email', arguments: ['to'] }],
 * });
 * console.log(showJobCard({ body, agentDid: agent.did }));
 * const store = new MemoryJobStore();
 * const card = await issueJobCard(owner, agent.did, body, { storeId: store.storeId, target: 'acme-dev' });
 * ```
 */

import type { Agent } from './agent';
import { ruleCall } from './core';
import type { Signer } from './signer';
import type { Intent } from './types';
import type { VouchCredential } from './vc';

/** What every job resource starts with. */
export const JOB_RESOURCE_PREFIX = 'job:';

/** A card body: `{title, endsIn, lines}`, as the suggester gives it and the owner edits it. */
export interface JobCardBody {
  title: string;
  /** Seconds the card lasts, 60 to 86400. */
  endsIn: number;
  lines: JobCardLine[];
}

/** One line of a card: free (no `max`, `total` or `ask`), limited, or ask-first. */
export interface JobCardLine {
  id?: string;
  action: string;
  where?: Record<string, { within: string } | { value: unknown } | { oneOf: unknown[] }>;
  different?: string;
  max?: number;
  total?: { argument: string; max: number };
  ask?: boolean;
}

/** A tool as the suggester reads it. */
export interface JobTool {
  name: string;
  label?: string;
  group?: 'free' | 'limited' | 'ask';
  arguments?: string[];
  hints?: { readOnly?: boolean; destructive?: boolean };
}

/** The owner's contacts, whose values a card may pin when the prompt names them. */
export interface JobContact {
  name: string;
  values: Record<string, unknown>;
}

/** What the suggester reads: the owner's prompt, the agent's tools and the owner's own contacts. */
export interface JobSuggestRequest {
  prompt: string;
  tools: JobTool[];
  contacts?: JobContact[];
  workspace?: string;
}

/** The core's job step for one call (see `job.check`). */
export type JobCheck = Record<string, unknown> & { kind: string };

/** A counter's answer for one call: `{answer, full?, request?, usedApproval?}`. */
export type JobTaken = Record<string, unknown> & { answer: string };

/** The guard's decision from a check and a counter's answer. */
export interface JobDecision {
  allowed: boolean;
  code?: string;
  reason?: string;
  detail?: string;
  [name: string]: unknown;
}

/**
 * Run the core's job rule `fn` (such as `job.check`) on `request`.
 *
 * @throws Error the core refused the request; the message says why.
 *
 * @example
 * ```ts
 * import { jobRule } from '@vouch-protocol-official/sdk';
 *
 * const { reasons } = jobRule<{ reasons: { code: string }[] }>('job.reasons');
 * console.log(reasons.map((r) => r.code).includes('job_full')); // true
 * ```
 */
export function jobRule<T = Record<string, unknown>>(fn: string, request: Record<string, unknown> = {}): T {
  return ruleCall<T>('jobRules', { fn, ...request });
}

/** A protocol time (`YYYY-MM-DDTHH:MM:SSZ`) for now or `moment`. *
 * @example
 * ```ts
 * import { jobTime } from '@vouch-protocol-official/sdk';
 *
 * console.log(jobTime(new Date(Date.UTC(2026, 11, 28, 12)))); // 2026-12-28T12:00:00Z
 * ```
 */
export function jobTime(moment: Date = new Date()): string {
  return moment.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** A fresh `cardId` and `storeId`, 16 random bytes each. *
 * @example
 * ```ts
 * import { newJobIds } from '@vouch-protocol-official/sdk';
 *
 * const { storeId } = newJobIds();
 * console.log(storeId.startsWith('st_')); // true
 * ```
 */
export function newJobIds(): { cardId: string; storeId: string } {
  return jobRule('job.newIds');
}

/**
 * The suggested card for a prompt and a tool list, with one plain line of
 * why for each placement. No model and no randomness: the same input gives
 * the same bytes, in any tool order.
 *
 * @example
 * ```ts
 * import { suggestJobCard } from '@vouch-protocol-official/sdk';
 *
 * const { body, why } = suggestJobCard({
 *   prompt: 'Look up 20 customers and email Asha',
 *   tools: [{ name: 'crm_lookup', arguments: ['customer_id'] }, { name: 'deploy' }],
 * });
 * console.log(body.lines, why);
 * ```
 */
export function suggestJobCard(request: JobSuggestRequest): { body: JobCardBody; why: string[] } {
  return jobRule('job.suggest', { ...request });
}

/**
 * A card body your own model proposed, put through the suggester's floor:
 * anything it loosens (a pinned value not in your text, a risky tool made
 * free) is put back, and `why` says so.
 *
 * @example
 * ```ts
 * import { reviewJobCard } from '@vouch-protocol-official/sdk';
 *
 * const request = { prompt: 'Ship the fix', tools: [{ name: 'deploy' }] };
 * const { body } = reviewJobCard({ title: 'Ship the fix', endsIn: 3600, lines: [{ action: 'deploy' }] }, request);
 * console.log(body.lines[0].ask); // true: deploy stays ask-first
 * ```
 */
export function reviewJobCard(
  proposal: JobCardBody,
  request: JobSuggestRequest,
): { body: JobCardBody; why: string[] } {
  return jobRule('job.review', { proposal, ...request });
}

/** The card's YAML, as the owner reads and edits it. *
 * @example
 * ```ts
 * import { jobCardText } from '@vouch-protocol-official/sdk';
 *
 * console.log(jobCardText({ title: 'Look up customers', endsIn: 3600, lines: [{ action: 'crm_lookup', max: 5 }] }, 'acme-dev'));
 * ```
 */
export function jobCardText(body: JobCardBody, target?: string): string {
  return jobRule<{ text: string }>('job.toText', target === undefined ? { body } : { body, target }).text;
}

/**
 * A card body read back from its YAML.
 *
 * @throws Error the text is not a card; the message names the line.
 *
 * @example
 * ```ts
 * import { jobCardFromText, jobCardText } from '@vouch-protocol-official/sdk';
 *
 * const text = jobCardText({ title: 'Look up customers', endsIn: 3600, lines: [{ action: 'crm_lookup', max: 5 }] });
 * console.log(jobCardFromText(text).body.lines); // [{ action: 'crm_lookup', max: 5 }]
 * ```
 */
export function jobCardFromText(text: string): { body: JobCardBody; target?: string } {
  return jobRule('job.fromText', { text });
}

/**
 * The card's screen, as plain text: what is free, limited and ask-first,
 * where it is counted, whether the fence is on, and a warning when the
 * owner's key is not locked.
 *
 * @example
 * ```ts
 * import { showJobCard } from '@vouch-protocol-official/sdk';
 *
 * const body = { title: 'Look up customers', endsIn: 3600, lines: [{ action: 'crm_lookup', max: 5 }] };
 * console.log(showJobCard({ body, agentDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK', fence: 'on' }));
 * ```
 */
export function showJobCard(opts: {
  body: JobCardBody;
  agentDid: string;
  labels?: Record<string, string>;
  fence?: 'on' | 'off';
  keyLocked?: boolean;
}): string {
  return jobRule<{ text: string }>('job.show', {
    body: opts.body,
    agentDid: opts.agentDid,
    labels: opts.labels ?? {},
    fence: opts.fence ?? 'off',
    keyLocked: opts.keyLocked ?? true,
  }).text;
}

/** A warning when a value has look-alike characters, mixed scripts or a look-alike domain, else null. *
 * @example
 * ```ts
 * import { jobLookAlike } from '@vouch-protocol-official/sdk';
 *
 * console.log(jobLookAlike('asha@acme.com')); // null
 * console.log(jobLookAlike('asha@acme.com.evil.io')); // a warning
 * ```
 */
export function jobLookAlike(text: string): string | null {
  return jobRule<{ warning: string | null }>('job.lookAlike', { text }).warning;
}

/**
 * The intent the owner signs for a card body, and its window. The core
 * numbers the lines and sorts the actions, so one body gives one card.
 *
 * @example
 * ```ts
 * import { jobCardIntent } from '@vouch-protocol-official/sdk';
 *
 * const { intent, validUntil } = jobCardIntent({
 *   body: { title: 'Look up customers', endsIn: 3600, lines: [{ action: 'crm_lookup', max: 5 }] },
 *   cardId: 'CsFXbjXghw9E3bxgTZwZkQ',
 *   storeId: 'st_SYjgm9eTNd96B9jJnGdzTJ',
 *   now: '2026-12-28T12:00:00Z',
 *   ownerDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
 *   agentDid: 'did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG',
 *   target: 'acme-dev',
 * });
 * console.log(intent.resource, validUntil); // job:CsFXbjXghw9E3bxgTZwZkQ 2026-12-28T13:00:00Z
 * ```
 */
export function jobCardIntent(opts: {
  body: JobCardBody;
  cardId: string;
  storeId: string;
  now: string;
  ownerDid: string;
  agentDid: string;
  target: string;
}): { intent: Record<string, unknown>; validFrom: string; validUntil: string; validSeconds: number } {
  return jobRule('job.issue', {
    body: opts.body,
    cardId: opts.cardId,
    storeId: opts.storeId,
    nowIso: opts.now,
    ownerDid: opts.ownerDid,
    agentDid: opts.agentDid,
    target: opts.target,
  });
}

/**
 * Sign a job card for `agentDid` with `owner` (an `AgentIdentity` or a
 * `Signer` holding the owner's key, never the agent's). The card is a root
 * grant: never sign one under a grant you hold.
 *
 * @throws Error the body is not a card the core reads.
 *
 * @example
 * ```ts
 * import { AgentIdentity, MemoryJobStore, issueJobCard } from '@vouch-protocol-official/sdk';
 *
 * const owner = await AgentIdentity.create(undefined, { persist: false });
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const store = new MemoryJobStore();
 * const body = { title: 'Look up customers', endsIn: 3600, lines: [{ action: 'crm_lookup', max: 5 }] };
 * const card = await issueJobCard(owner, agent.did, body, { storeId: store.storeId, target: 'acme-dev' });
 * console.log((await owner.verify(card)).isValid); // true
 * ```
 */
export async function issueJobCard(
  owner: Agent | Signer,
  agentDid: string,
  body: JobCardBody,
  opts: { storeId: string; target: string; cardId?: string; now?: Date },
): Promise<VouchCredential> {
  const ownerDid = 'getDid' in owner ? owner.getDid() : owner.did;
  const moment = opts.now ?? new Date();
  const issued = jobCardIntent({
    body,
    cardId: opts.cardId ?? newJobIds().cardId,
    storeId: opts.storeId,
    now: jobTime(moment),
    ownerDid,
    agentDid,
    target: opts.target,
  });
  return owner.sign({
    intent: issued.intent as unknown as Intent,
    validSeconds: issued.validSeconds,
    validFrom: new Date(issued.validFrom),
  });
}

/** `policy.job` of a grant, when it is a card, else null. *
 * @example
 * ```ts
 * import { jobOf } from '@vouch-protocol-official/sdk';
 *
 * const grant = { credentialSubject: { intent: { policy: { job: { format: 1, title: 'Look up customers' } } } } };
 * console.log(jobOf(grant)?.title); // Look up customers
 * console.log(jobOf({})); // null
 * ```
 */
export function jobOf(grant: unknown): Record<string, unknown> | null {
  const subject = (grant as { credentialSubject?: { intent?: { policy?: { job?: unknown } } } } | null)
    ?.credentialSubject;
  const job = subject?.intent?.policy?.job;
  return job && typeof job === 'object' && !Array.isArray(job) ? (job as Record<string, unknown>) : null;
}

/**
 * The resource a call under a card signs: `job:<card id>/sha256:<hex>`, the
 * hex being SHA-256 of the JCS of the call's arguments.
 *
 * @throws Error the arguments hold the reserved name `credential`, or a
 *   number JSON cannot carry exactly.
 *
 * @example
 * ```ts
 * import { jobCallResource } from '@vouch-protocol-official/sdk';
 *
 * console.log(jobCallResource('CsFXbjXghw9E3bxgTZwZkQ', { customer_id: 'C1' })); // job:CsFXbjXghw9E3bxgTZwZkQ/sha256:...
 * ```
 */
export function jobCallResource(cardId: string, args: Record<string, unknown>): string {
  return jobRule<{ resource: string }>('job.callResource', { cardId, arguments: args }).resource;
}

/** What an owner's approval approves: SHA-256 of the JCS of `{action, target, resource}`. *
 * @example
 * ```ts
 * import { jobCallDigest, jobCallResource } from '@vouch-protocol-official/sdk';
 *
 * const resource = jobCallResource('CsFXbjXghw9E3bxgTZwZkQ', { env: 'prod' });
 * console.log(jobCallDigest('deploy', 'acme-dev', resource)); // 64 hex characters
 * ```
 */
export function jobCallDigest(action: string, target: string, resource: string): string {
  return jobRule<{ callDigest: string }>('job.callDigest', { action, target, resource }).callDigest;
}

/**
 * The guard's job step for a verified credential: what the call needs from
 * the counter (`free`, `limited`, `ask`), `not_a_job`, or `refused` with the
 * reason.
 *
 * @example
 * ```ts
 * import { AgentIdentity, MemoryJobStore, checkJobCall, issueJobCard, jobCallResource } from '@vouch-protocol-official/sdk';
 *
 * const owner = await AgentIdentity.create(undefined, { persist: false });
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const store = new MemoryJobStore();
 * const body = { title: 'Look up customers', endsIn: 3600, lines: [{ action: 'crm_lookup', max: 5 }] };
 * const card = await issueJobCard(owner, agent.did, body, { storeId: store.storeId, target: 'acme-dev' });
 * const cardId = String(card.credentialSubject.intent.resource).slice('job:'.length);
 * const args = { customer_id: 'C1' };
 * const resource = jobCallResource(cardId, args);
 * const credential = await agent.sign({ action: 'crm_lookup', target: 'acme-dev', resource, parentCredential: card });
 * const check = checkJobCall({ credential, call: { action: 'crm_lookup', target: 'acme-dev', resource, arguments: args }, storeId: store.storeId });
 * console.log(check.kind); // limited
 * ```
 */
export function checkJobCall(opts: {
  credential: VouchCredential | Record<string, unknown>;
  call: { action: string; target: string; resource: string; arguments: Record<string, unknown> };
  storeId: string | null;
}): JobCheck {
  return jobRule<JobCheck>('job.check', { credential: opts.credential, call: opts.call, storeId: opts.storeId });
}

/** The decision, and its words, from the job step and the counter's answer. *
 * @example
 * ```ts
 * import { jobAnswer } from '@vouch-protocol-official/sdk';
 *
 * const check = { kind: 'limited', action: 'crm_lookup', takes: [] };
 * console.log(jobAnswer(check, { answer: 'unavailable' }).allowed); // false: nothing is spent on a guess
 * ```
 */
export function jobAnswer(check: JobCheck, taken: JobTaken | null): JobDecision {
  return jobRule<JobDecision>('job.answer', { check, taken });
}

/**
 * The family a counter has seen, as a tree: each member's depth and its
 * number of helpers. `note` is set when the helper count has doubled since
 * `last`, at most once in ten minutes (`lastAt` and `now` in seconds).
 *
 * @example
 * ```ts
 * import { jobFamily } from '@vouch-protocol-official/sdk';
 *
 * const family = jobFamily([
 *   { did: 'did:key:z6Mklead', parent: 'did:key:z6Mkowner' },
 *   { did: 'did:key:z6Mkhelper', parent: 'did:key:z6Mklead' },
 * ]);
 * console.log(family.helpers, family.depth); // 1 1
 * ```
 */
export function jobFamily(
  members: { did: string; parent?: string | null }[],
  opts?: { last?: number; lastAt?: number; now?: number },
): {
  members: { did: string; parent: string | null; depth: number; helpers: number }[];
  count: number;
  helpers: number;
  depth: number;
  note: string | null;
} {
  return jobRule('job.family', { members, ...(opts ?? {}) });
}

/** What a guard needs from a job counter. `storeId` is the id a card's `countedAt.store` names. */
export interface JobStore {
  readonly storeId: string;
  /** Take what one limited or ask-first call needs, in one step. */
  take(check: JobCheck, args: Record<string, unknown>): JobTaken;
  /** For a free call: allowed, or stopped. */
  free(check: JobCheck): JobTaken;
  /** Stop every card counted here, free lines too. */
  stop(): void;
  /** The counts, the requests and the family. */
  read(): JobStoreState;
  /** Keep the owner's approval of request `n`, once the core has checked it. */
  approve(n: number, approval: Record<string, unknown>, card: VouchCredential | Record<string, unknown>, now?: string): void;
}

/** One request a full or ask-first line filed for the owner. */
export interface JobRequest {
  n: number;
  requestId: string;
  kind: 'ask' | 'full';
  lineId: unknown;
  callDigest: string;
  cardDigest: unknown;
  cardId: unknown;
  action: unknown;
  target: unknown;
  arguments: Record<string, unknown>;
  caller: unknown;
  title: unknown;
  approved?: boolean;
  used?: boolean;
}

/** What a counter holds. */
export interface JobStoreState {
  storeId: string;
  stopped: boolean;
  lines: { keyHex: string; n: number; total: number; values: number }[];
  requests: JobRequest[];
  members: { did: string; parent?: string | null }[];
}

interface Line {
  n: number;
  total: number;
  values: Set<string>;
}

/**
 * The job counter in this process. Each take is one synchronous step around
 * the core's `job.takeStep`, so it decides exactly as every other language's
 * counter does, and nothing runs in between two takes.
 *
 * @example
 * ```ts
 * import { MemoryJobStore } from '@vouch-protocol-official/sdk';
 *
 * const store = new MemoryJobStore();
 * console.log(store.read().stopped); // false
 * store.stop();
 * console.log(store.read().stopped); // true
 * ```
 */
export class MemoryJobStore implements JobStore {
  readonly storeId: string;
  private readonly lines = new Map<string, Line>();
  private readonly creds = new Set<string>();
  private readonly requests: JobRequest[] = [];
  private readonly calls = new Map<string, number>();
  private readonly approvals = new Map<string, Record<string, unknown>>();
  private readonly used = new Set<string>();
  private readonly members = new Map<string, { did: string; parent?: string | null }>();
  private stopped = false;

  /** @param storeId the id a card's `countedAt.store` names; default: a new one. */
  constructor(storeId?: string) {
    this.storeId = storeId ?? newJobIds().storeId;
  }

  private openRequest(call: string): JobRequest | undefined {
    const n = this.calls.get(call);
    if (n === undefined) return undefined;
    const request = this.requests[n - 1];
    return this.used.has(request.requestId) ? undefined : request;
  }

  private recordMembers(check: JobCheck): void {
    const family = [...(((check.family as { did?: unknown; parent?: unknown }[]) ?? []))];
    const caller = check.caller;
    if (typeof caller === 'string' && caller && !family.some((m) => m.did === caller)) {
      const parent = family.length > 0 ? family[family.length - 1].did : null;
      family.push({ did: caller, parent });
    }
    for (const member of family) {
      if (typeof member.did === 'string' && !this.members.has(member.did)) {
        this.members.set(member.did, { ...(member as { did: string; parent?: string | null }) });
      }
    }
  }

  take(check: JobCheck, args: Record<string, unknown>): JobTaken {
    if (check.cardStore !== this.storeId) return { answer: 'wrong_store' };
    const takes = (check.takes as { keyHex: string; valueDigest?: string; lineId?: unknown }[]) ?? [];
    const call = String(check.callDigest);
    const stored: Record<string, Record<string, unknown>> = {};
    for (const t of takes) {
      const line = this.lines.get(t.keyHex) ?? { n: 0, total: 0, values: new Set<string>() };
      const entry: Record<string, unknown> = { n: line.n, total: line.total };
      if (t.valueDigest !== undefined && t.valueDigest !== null) entry.valueSeen = line.values.has(t.valueDigest);
      stored[t.keyHex] = entry;
    }
    const open = this.openRequest(call);
    const approval = open !== undefined && this.approvals.has(open.requestId) ? { requestId: open.requestId } : null;
    const step = jobRule<{
      answer: string;
      full?: unknown;
      writes: { keyHex: string; n: number; total: number; value?: string | null }[];
      useApproval?: string;
      fileRequest?: boolean;
    }>('job.takeStep', {
      takes,
      stored,
      credentialSeen: this.creds.has(String(check.credentialKey)),
      approval,
      stopped: this.stopped,
    });
    const out: JobTaken = { answer: step.answer };
    if (step.full !== undefined) out.full = step.full;
    if (step.answer === 'allowed') {
      if (step.useApproval !== undefined && step.useApproval !== null) {
        this.used.add(step.useApproval);
        this.calls.delete(call);
        out.usedApproval = step.useApproval;
      }
      for (const write of step.writes) {
        let line = this.lines.get(write.keyHex);
        if (line === undefined) {
          line = { n: 0, total: 0, values: new Set<string>() };
          this.lines.set(write.keyHex, line);
        }
        line.n = write.n;
        line.total = write.total;
        if (write.value !== undefined && write.value !== null) line.values.add(write.value);
      }
      this.creds.add(String(check.credentialKey));
    } else if (step.fileRequest) {
      out.request = this.fileRequest(check, args, step.answer, step.full);
    }
    this.recordMembers(check);
    return out;
  }

  private fileRequest(check: JobCheck, args: Record<string, unknown>, answer: string, full: unknown): number {
    const call = String(check.callDigest);
    const found = this.openRequest(call);
    if (found !== undefined) return found.n;
    const n = this.requests.length + 1;
    const takes = (check.takes as { lineId?: unknown }[]) ?? [];
    const lineId = (full as { lineId?: unknown } | undefined)?.lineId ?? takes[0]?.lineId;
    this.requests.push({
      n,
      requestId: newJobIds().cardId,
      kind: answer === 'need_approval' ? 'ask' : 'full',
      lineId,
      callDigest: call,
      cardDigest: check.cardDigest,
      cardId: check.cardId,
      action: check.action,
      target: check.target,
      arguments: { ...args },
      caller: check.caller,
      title: check.title,
    });
    this.calls.set(call, n);
    return n;
  }

  free(check: JobCheck): JobTaken {
    if (check.cardStore !== this.storeId) return { answer: 'wrong_store' };
    if (this.stopped) return { answer: 'stopped' };
    this.recordMembers(check);
    return { answer: 'allowed' };
  }

  stop(): void {
    this.stopped = true;
  }

  read(): JobStoreState {
    return {
      storeId: this.storeId,
      stopped: this.stopped,
      lines: [...this.lines.entries()]
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([keyHex, v]) => ({ keyHex, n: v.n, total: v.total, values: v.values.size })),
      requests: this.requests.map((r) => ({
        ...r,
        approved: this.approvals.has(r.requestId),
        used: this.used.has(r.requestId),
      })),
      members: [...this.members.keys()].sort().map((did) => this.members.get(did)!),
    };
  }

  approve(n: number, approval: Record<string, unknown>, card: VouchCredential | Record<string, unknown>, now?: string): void {
    if (!Number.isInteger(n) || n < 1 || n > this.requests.length) throw new Error(`there is no request ${n}`);
    if (this.stopped) throw new Error('this job was stopped, so nothing can be approved');
    const request = this.requests[n - 1];
    jobRule('approval.verify', { approval, card, request, now: now ?? jobTime() });
    if (this.used.has(request.requestId)) throw new Error(`request ${n} was approved and used already`);
    if (this.approvals.has(request.requestId)) throw new Error(`request ${n} is approved already`);
    this.approvals.set(request.requestId, { ...approval });
  }
}
