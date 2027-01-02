/**
 * Count a job card at a vitals service, for guards on many servers.
 *
 * A job card's limits hold for the whole family of agents, so every guard
 * must count in one place. When the guards run on different servers, that
 * place is the vitals service the card counts at (`vouch vitals --counter`).
 * Give each guard a {@link VitalsJobStore}:
 *
 * ```ts
 * import { Guard, VitalsJobStore } from '@vouch-protocol-official/sdk';
 *
 * const jobStore = new VitalsJobStore('http://127.0.0.1:8088', { vitals: vitalsDid, storeId, mldsaKey });
 * const guard = new Guard(policy, { jobStore });
 * ```
 *
 * For each call under the card, the guard sends the signed call to the
 * vitals service (`POST /count`). The vitals service checks the call again
 * itself, counts it in its own store, and signs its answer. The guard takes
 * the answer only when it is that vitals service's answer to this very call
 * and this very request (the core's `job.countVerify`).
 *
 * Once the count says yes, the guard takes a last look (`POST
 * /still-allowed`) as its last step before the tool runs. A stop that landed
 * after the count, or a counter that cannot answer at that moment, refuses
 * the call; the slot it took stays used, so a limit is never passed.
 *
 * When no answer comes within `timeoutMs` (2000 by default), the guard sends
 * the very same request once more: the vitals service keeps each answer for
 * 30 seconds and gives a request sent again the same answer, counted once, so
 * a slow counter is waited for and not taken for a missing one. When the
 * second try gets no answer either, or an answer does not check out, the call
 * is refused as `job_store_unavailable`, free calls too.
 *
 * A slot can be used by a call that never runs, and this is the only way the
 * count and the calls that ran can differ: the counter counted the call, and
 * then the guard refused it, because neither answer came back in time, or
 * because the last look found the job stopped or got no answer. A call never
 * runs without its slot, so a limit is never passed.
 *
 * This is the same store as the Python `vouch.job.vitals.VitalsJobStore`.
 */

import { jobRule, jobTime, type JobCheck, type JobStore, type JobStoreState, type JobTaken } from './job';
import { requiresPostQuantum } from './pq-defaults';
import { mldsaMultikey } from './robotics/post-quantum-rule';

/** The longest answer read from a vitals service, in bytes. */
export const MAX_VITALS_ANSWER_BYTES = 64 * 1024;
/** How long a guard waits for the vitals service by default, in milliseconds. */
export const DEFAULT_VITALS_TIMEOUT_MS = 2000;

/** What the last look says about a call's card right now. */
export type LastLook = 'allowed' | 'stopped' | 'paused' | 'unavailable';

/** A signed call as a guard hands it to a store that counts at a vitals service, with its pass and proof. */
export interface CountedCall {
  credential: Record<string, unknown>;
  livePass?: unknown;
  sessionProof?: unknown;
}

/**
 * A job store that counts signed calls somewhere else, such as a vitals
 * service. The guard hands it the signed call and takes a last look there
 * right before the tool runs.
 */
export interface SignedCallCounter {
  readonly countsSignedCalls: true;
  count(check: JobCheck, args: Record<string, unknown>, now: string, call: CountedCall): Promise<JobTaken>;
  lastLook(credential: Record<string, unknown>, now?: string): Promise<LastLook>;
}

/**
 * True when `store` counts signed calls (a {@link VitalsJobStore}).
 *
 * @example
 * ```ts
 * import { MemoryJobStore, VitalsJobStore, countsSignedCalls } from '@vouch-protocol-official/sdk';
 *
 * console.log(countsSignedCalls(new MemoryJobStore())); // false
 * console.log(countsSignedCalls(new VitalsJobStore('https://vitals.example', { vitals: 'did:key:z6Mk...', storeId: 'st_...' }))); // true
 * ```
 */
export function countsSignedCalls(store: unknown): store is SignedCallCounter {
  return (store as { countsSignedCalls?: unknown } | null)?.countsSignedCalls === true;
}

export interface VitalsJobStoreOptions {
  /** The vitals service's DID (a did:key). Only answers signed by it count. */
  vitals: string;
  /** The id of the store the vitals service counts in, as the card's `countedAt.store`. */
  storeId: string;
  /**
   * The vitals service's ML-DSA key (`u...`), which checks the second
   * signature of its answers. `vouch vitals` prints it when it starts. A guard
   * whose policy pins the key, or trusts the owner of a card that names it,
   * finds it there.
   */
  mldsaKey?: string;
  /**
   * `false` takes an answer on its Ed25519 signature alone, for a vitals
   * service on an older version.
   */
  requirePostQuantum?: boolean;
  /**
   * The vitals service's count token (`VOUCH_VITALS_COUNT_TOKEN`), sent as
   * `Authorization: Bearer`. A vitals service that listens beyond this
   * machine requires it.
   */
  token?: string;
  /**
   * Milliseconds to wait for an answer (default 2000, at most 30 000). Past
   * it, the same request is sent once more; past a second wait, the call is
   * refused.
   */
  timeoutMs?: number;
}

class NoAnswer extends Error {}
/** Nothing came back in time: down, slow or cut off. */
class NoReply extends NoAnswer {}

/** True when `host` names this machine only: `localhost` or a loopback address. */
function isLoopback(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase();
  if (h === 'localhost' || h === '::1') return true;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(h);
  const v4 = mapped ? mapped[1] : h;
  const parts = v4.split('.');
  return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255) && parts[0] === '127';
}

/** The most seconds of waiting an answer's check counts (the core's `MOST_WAITED_SECONDS`). */
const MOST_WAITED_SECONDS = 120;

/** Whole seconds, rounded up, since `asked` (`performance.now()`), at most two minutes; 0 without it. */
function secondsSince(asked: number | undefined): number {
  if (asked === undefined) return 0;
  return Math.min(MOST_WAITED_SECONDS, Math.max(0, Math.ceil((performance.now() - asked) / 1000)));
}

function jsonObject(value: unknown): Record<string, unknown> | null {
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) return value as Record<string, unknown>;
  if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value) as unknown;
      return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : null;
    } catch {
      return null;
    }
  }
  return null;
}

/** A session proof as it goes in a request: one proof, or the list of two. */
function proofOf(value: unknown): unknown {
  let given = value;
  if (typeof given === 'string') {
    try {
      given = JSON.parse(given) as unknown;
    } catch {
      return null;
    }
  }
  return Array.isArray(given) ? given : jsonObject(given);
}

/**
 * The job counter at a vitals service, over `POST /count`.
 *
 * @example
 * ```ts
 * import { VitalsJobStore } from '@vouch-protocol-official/sdk';
 *
 * const jobStore = new VitalsJobStore('https://vitals.example', { vitals: 'did:key:z6Mk...', storeId: 'st_...' });
 * // Add mldsaKey: 'u...', or let the guard take it from the policy or the card.
 * console.log(jobStore.countsSignedCalls); // true
 * // Give it to every guard of the job: new Guard(policy, { jobStore })
 * ```
 *
 * @throws Error the URL is not one a count request may go to: plain `http`
 *   goes only to this machine, `https` to any other.
 */
export class VitalsJobStore implements JobStore, SignedCallCounter {
  /** The guard hands this store the signed call, not only the check. */
  readonly countsSignedCalls = true as const;
  readonly url: string;
  readonly vitals: string;
  readonly storeId: string;
  readonly timeoutMs: number;
  /** The vitals service's ML-DSA key (`u...`), or undefined when nobody named it. */
  readonly mldsaKey?: string;
  /** Whether an answer needs both signatures. */
  readonly requirePostQuantum: boolean;
  private readonly token?: string;

  constructor(url: string, options: VitalsJobStoreOptions) {
    let parts: URL;
    try {
      parts = new URL(url);
    } catch {
      throw new Error(`${JSON.stringify(url)} is not a vitals service address: use http(s)://host:port`);
    }
    if ((parts.protocol !== 'http:' && parts.protocol !== 'https:') || !parts.hostname) {
      throw new Error(`${JSON.stringify(url)} is not a vitals service address: use http(s)://host:port`);
    }
    if (parts.username || parts.password) {
      throw new Error('a vitals service address holds no user name or password');
    }
    if (parts.protocol === 'http:' && !isLoopback(parts.hostname)) {
      throw new Error(
        `${JSON.stringify(url)} is plain http to another machine: the signed calls and the count token ` +
          'would travel in the clear. Use https (a TLS proxy in front of vouch vitals)',
      );
    }
    if (typeof options.vitals !== 'string' || !options.vitals.startsWith('did:key:')) {
      throw new Error("vitals must be the vitals service's did:key");
    }
    const timeoutMs = options.timeoutMs ?? DEFAULT_VITALS_TIMEOUT_MS;
    if (!(timeoutMs > 0 && timeoutMs <= 30_000)) {
      throw new Error('timeoutMs must be more than 0 and at most 30000');
    }
    this.url = `${parts.protocol}//${parts.host}`;
    this.vitals = options.vitals;
    this.storeId = options.storeId;
    this.timeoutMs = timeoutMs;
    this.requirePostQuantum = requiresPostQuantum(options.requirePostQuantum);
    if (options.mldsaKey !== undefined) {
      const text = mldsaMultikey(options.mldsaKey);
      if (text === undefined) throw new Error("mldsaKey must be the vitals service's ML-DSA key (u...)");
      this.mldsaKey = text;
    }
    if (options.token) this.token = options.token;
  }

  /**
   * This store with the vitals service's ML-DSA key, for one card that names it.
   * @internal
   */
  _withKey(mldsaKey: string): VitalsJobStore {
    return new VitalsJobStore(this.url, {
      vitals: this.vitals,
      storeId: this.storeId,
      timeoutMs: this.timeoutMs,
      token: this.token,
      requirePostQuantum: this.requirePostQuantum,
      mldsaKey,
    });
  }

  // -- what the guard calls ----------------------------------------------------

  /**
   * Count one call at the vitals service: `{answer, full?, request?}`, as a
   * store's `take` (or `free`) says it. An answer that cannot be had or does
   * not check out is `unavailable`, free calls too.
   */
  async count(check: JobCheck, args: Record<string, unknown>, now: string, call: CountedCall): Promise<JobTaken> {
    void check;
    try {
      let made: { request: Record<string, unknown>; nonce: string };
      try {
        made = jobRule('job.countRequest', {
          credential: call.credential,
          arguments: args,
          livePass: jsonObject(call.livePass),
          sessionProof: proofOf(call.sessionProof),
        });
      } catch (error) {
        throw new NoAnswer(`the count request could not be made: ${(error as Error).message}`);
      }
      // No reply in time: the same request once more. The vitals service
      // keeps each answer for 30 seconds and counts a request sent again once.
      const asked = performance.now();
      const reply = await this.post('/count', made.request).catch((error: unknown) => {
        if (error instanceof NoReply) return this.post('/count', made.request);
        throw error;
      });
      const signed = reply.answer;
      if (signed === null || typeof signed !== 'object' || Array.isArray(signed)) {
        const reasons = reply.reasons;
        const said = Array.isArray(reasons) && reasons.length > 0 ? String(reasons[0]) : 'no answer';
        throw new NoAnswer(`the vitals service did not count the call: ${said}`);
      }
      try {
        return this.verified('count', made.request, signed, now, asked);
      } catch (error) {
        throw new NoAnswer(`the count answer does not check out: ${(error as Error).message}`);
      }
    } catch (error) {
      return { answer: 'unavailable', why: error instanceof Error ? error.message : String(error) };
    }
  }

  /**
   * The counter's word on the call's card right now: `allowed`, `stopped`,
   * `paused` (the caller, or an agent above it, was paused by the owner or a
   * rule), or `unavailable` when it cannot be had or does not check out.
   * Nothing is counted. The guard asks this itself right before the tool runs.
   */
  async lastLook(credential: Record<string, unknown>, now?: string): Promise<LastLook> {
    try {
      const made = jobRule<{ nonce: string }>('job.countRequest', { credential, arguments: {} });
      const look = { credential, nonce: made.nonce };
      const asked = performance.now();
      const reply = await this.post('/still-allowed', look).catch((error: unknown) => {
        if (error instanceof NoReply) return this.post('/still-allowed', look);
        throw error;
      });
      const signed = reply.answer;
      if (signed === null || typeof signed !== 'object' || Array.isArray(signed)) return 'unavailable';
      const taken = this.verified('look', look, signed, now, asked);
      const said = taken.answer;
      return said === 'allowed' || said === 'stopped' || said === 'paused' ? said : 'unavailable';
    } catch {
      return 'unavailable';
    }
  }

  /**
   * What the vitals service said in `signed`: its answer of `kind` (`count`
   * or `look`) to the very body `sent`, from this store, fresh. Throws for
   * anything else, such as an answer to another route or another body.
   * Without `now`, the time is the time now. `asked` is when the body was
   * sent (`performance.now()`): an answer that came slowly, but within this store's
   * wait, is checked as fresh when it came, `now` plus the seconds waited.
   */
  private verified(
    kind: 'count' | 'look' | 'report',
    sent: Record<string, unknown>,
    signed: unknown,
    now?: string,
    asked?: number,
  ): JobTaken {
    if (this.requirePostQuantum && this.mldsaKey === undefined) {
      throw new Error(
        `mldsa_key_missing: the ML-DSA key of the vitals service ${this.vitals} is not known, so the second ` +
          "signature of its answer cannot be checked. Give the one `vouch vitals` prints when it starts: mldsaKey: 'u...'. " +
          'For a service on an older version, give requirePostQuantum: false',
      );
    }
    const { said } = jobRule<{ said: JobTaken }>('job.countVerify', {
      answer: signed,
      vitals: this.vitals,
      mldsaPublicKey: this.mldsaKey ?? null,
      requirePostQuantum: this.requirePostQuantum,
      kind,
      request: sent,
      store: this.storeId,
      now: now || jobTime(),
      waited: now ? secondsSince(asked) : 0,
    });
    return { ...said };
  }

  /** True only when the counter says, signed for this call, that calls under its card may still run. */
  async stillAllowed(credential: Record<string, unknown>, now?: string): Promise<boolean> {
    return (await this.lastLook(credential, now)) === 'allowed';
  }

  /**
   * Send a signed report of tries (`job.reportBuild`) to the vitals service:
   * `{counted, pause?}`, how many of its tries were new real ones, and the
   * pause id when they paused the agent. A guard made with `identity` sends
   * these itself.
   *
   * @throws Error the vitals service refused it (a guard the card does not
   *   name, another card), could not be reached, or sent no signed answer.
   */
  async report(report: Record<string, unknown>, card: Record<string, unknown>): Promise<{ counted: number; pause?: string }> {
    const body = { report, card };
    const reply = await this.post('/report', body);
    const signed = reply.answer;
    if (reply.ok !== true || signed === null || typeof signed !== 'object' || Array.isArray(signed)) {
      const reasons = reply.reasons;
      const said = Array.isArray(reasons) && reasons.length > 0 ? String(reasons[0]) : 'refused';
      const detail = typeof reply.detail === 'string' ? `: ${reply.detail}` : '';
      throw new Error(`the vitals service said ${said}${detail}`);
    }
    const taken = this.verified('report', body, signed) as unknown as Record<string, unknown>;
    if (taken.answer !== 'read' || typeof taken.counted !== 'number') {
      throw new Error('the vitals service did not say it read the report');
    }
    const out: { counted: number; pause?: string } = { counted: taken.counted };
    if (typeof taken.pause === 'string') out.pause = taken.pause;
    return out;
  }

  take(): JobTaken {
    return { answer: 'unavailable', why: 'a vitals counter needs the signed call: give this store to a Guard' };
  }

  free(): JobTaken {
    return this.take();
  }

  stop(): void {
    throw new Error("stop the job at the vitals service with the owner's key: vouch revoke <card file> --vitals <url>");
  }

  read(): JobStoreState {
    throw new Error("the counts are at the vitals service; the owner reads them there: vouch job approve <n> --vitals <url> --card <card file>");
  }

  approve(): void {
    throw new Error("approve the request at the vitals service: vouch job approve <n> --vitals <url> --card <card file>");
  }

  // -- the parts ---------------------------------------------------------------

  private async post(path: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (this.token !== undefined) headers.Authorization = `Bearer ${this.token}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let raw: Uint8Array;
    try {
      const response = await fetch(this.url + path, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        redirect: 'manual',
        signal: controller.signal,
      });
      if (response.status >= 300 && response.status < 400) throw new NoAnswer('the vitals service sent a redirect');
      raw = await readCapped(response, MAX_VITALS_ANSWER_BYTES);
    } catch (error) {
      if (error instanceof NoAnswer) throw error;
      throw new NoReply(`the vitals service could not be reached (${error instanceof Error ? error.name : typeof error})`);
    } finally {
      clearTimeout(timer);
    }
    let reply: unknown;
    try {
      reply = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
    } catch {
      throw new NoAnswer("the vitals service's answer is not JSON");
    }
    if (reply === null || typeof reply !== 'object' || Array.isArray(reply)) {
      throw new NoAnswer("the vitals service's answer is not an object");
    }
    return reply as Record<string, unknown>;
  }
}

async function readCapped(response: Response, cap: number): Promise<Uint8Array> {
  const reader = response.body?.getReader();
  if (reader === undefined) return new Uint8Array();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > cap) {
      await reader.cancel();
      throw new NoAnswer("the vitals service's answer is too large");
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return out;
}
