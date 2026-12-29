/**
 * Replay protection for the verifier.
 *
 * A signed credential can be copied and presented again. The verifier keeps
 * a replay store by default and accepts each credential once: after every
 * other check passes, it asks the store to check and mark the credential in
 * one step, and refuses it when the store has seen it ("this credential was
 * already used"). Vouch Protocol remembers every short-lived credential it
 * accepts until it expires, so it can never be used twice; long-lived ones
 * such as badges are meant to be shown many times (a window longer than 12
 * hours is not tracked). If you run more than one server, give them one
 * shared store. With the store turned off
 * (`replayStore: false`) a credential verifies as often as it is shown until
 * it expires.
 *
 * The key is `SHA-256(issuer || 0x00 || SHA-256(proofValue))` in hex (the
 * proofValue of the proof the verifier checked; for a proof set, the Ed25519
 * one), and it is kept until the credential's validUntil plus the largest
 * clock skew any verifier may allow (120 seconds). So verifiers that share a
 * store agree, whatever clock skew each one allows.
 * Mirrors `vouch.replay.replay_key` and `replay_expiry`.
 */

import * as crypto from 'crypto';

import { MAX_CLOCK_SKEW_SECONDS, checkClockSkew, parseProtocolTimeNs } from './timefmt';

/** A replay store could not answer. The verifier then refuses. */
export class ReplayStoreError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReplayStoreError';
  }
}

/**
 * Where a verifier remembers the credentials it has accepted.
 *
 * `checkAndMark` must be atomic: when `key` is not recorded (or has expired),
 * record it until `expiresAtMs` and return true; when it is recorded, return
 * false. `nowMs` is the verifier's own clock for this check (a store may use
 * its own). It must throw when it cannot answer, never guess: the verifier
 * then refuses the credential.
 */
export interface ReplayStore {
  checkAndMark(key: string, expiresAtMs: number, nowMs?: number): boolean | Promise<boolean>;
}

/** A credential's key, or one a task grant's check makes to count a tool's calls. */
const REPLAY_KEY = /^(tool-governor:(counted|use):)?[0-9a-f]{64}$/;

/** The replay key for a credential (64 hex characters). */
export function replayKey(issuer: string, proofValue: string): string {
  if (typeof issuer !== 'string' || !issuer) throw new ReplayStoreError('issuer must be a non-empty string');
  if (typeof proofValue !== 'string' || !proofValue) {
    throw new ReplayStoreError('proofValue must be a non-empty string');
  }
  const inner = crypto.createHash('sha256').update(proofValue, 'utf8').digest();
  return crypto
    .createHash('sha256')
    .update(Buffer.concat([Buffer.from(issuer, 'utf8'), Buffer.from([0]), inner]))
    .digest('hex');
}

/**
 * Milliseconds since the epoch until which a credential must stay remembered:
 * its validUntil plus the largest clock skew any verifier may allow (120
 * seconds). The time is the same for every `clockSkewSeconds`, so every
 * verifier that shares the store sees the credential as used while it could
 * accept it. `clockSkewSeconds` is still checked (0 to 120).
 */
export function replayExpiryMs(validUntil: string, clockSkewSeconds: number): number {
  checkClockSkew(clockSkewSeconds);
  const ns = parseProtocolTimeNs(validUntil);
  return Number(ns / 1_000_000n) + MAX_CLOCK_SKEW_SECONDS * 1000 + 1;
}

export interface MemoryReplayStoreOptions {
  /** Most live keys kept at once (default 1 000 000). */
  maxEntries?: number;
  /** Clock in milliseconds (default Date.now), for tests. */
  now?: () => number;
}

/** Default size of the in-memory store: one million live entries. */
export const DEFAULT_REPLAY_STORE_ENTRIES = 1_000_000;

/**
 * How long the store keeps an entry after its end, if there is room (the same
 * in every language). A check that began a moment ago, or a clock that is set
 * back a little, still gets an answer.
 */
const KEEP_ENDED_MS = 120_000;

/**
 * A replay store in this process's memory. When it is full it first drops the
 * entries that have expired (in expiry order, so this is cheap), and if it is
 * still full it refuses (throws) rather than forget a live entry, since
 * forgetting one would let that credential be presented again. The verifier
 * keeps each entry until its credential's validUntil plus 120 seconds, so size
 * `maxEntries` for the credentials used in that time.
 *
 * Set the clock back to before the end of an entry that was dropped, and the
 * store cannot say what was used before: it throws until the clock is past that
 * end.
 */
export class MemoryReplayStore implements ReplayStore {
  private readonly seen = new Map<string, number>();
  // A min-heap of [expiresAt, key], so expired entries are found in order.
  private readonly heap: Array<[number, string]> = [];
  // The latest end of any entry that is no longer held.
  private dropped = -Infinity;
  private readonly maxEntries: number;
  private readonly clock: () => number;

  constructor(opts: MemoryReplayStoreOptions = {}) {
    this.maxEntries = opts.maxEntries ?? DEFAULT_REPLAY_STORE_ENTRIES;
    if (!Number.isInteger(this.maxEntries) || this.maxEntries < 1) {
      throw new ReplayStoreError('maxEntries must be a positive integer');
    }
    this.clock = opts.now ?? Date.now;
  }

  checkAndMark(key: string, expiresAtMs: number, nowMs?: number): boolean {
    if (typeof key !== 'string' || !REPLAY_KEY.test(key)) {
      throw new ReplayStoreError('a replay key is 64 hex characters');
    }
    if (!Number.isFinite(expiresAtMs)) throw new ReplayStoreError('the expiry must be a number');
    const now = nowMs !== undefined && Number.isFinite(nowMs) ? nowMs : this.clock();
    const until = this.seen.get(key);
    if (until !== undefined && until > now) return false;
    if (this.dropped > now) {
      throw new ReplayStoreError('the clock was set back, so the replay store cannot say what was used before');
    }
    if (until === undefined && this.seen.size >= this.maxEntries) {
      // Entries go by the store's own clock, never by a later moment a caller
      // passes in, so a check at another time cannot drop what the live clock
      // still holds.
      const at = Math.min(now, this.clock());
      this.purge(at - KEEP_ENDED_MS);
      if (this.seen.size >= this.maxEntries) this.purge(at);
      if (this.seen.size >= this.maxEntries) {
        throw new ReplayStoreError('the replay store is full of live entries');
      }
    }
    const end = Math.max(expiresAtMs, until ?? expiresAtMs);
    this.seen.set(key, end);
    this.push([end, key]);
    return true;
  }

  /** Number of keys held (expired ones included until they are purged). */
  get size(): number {
    return this.seen.size;
  }

  /**
   * Forget `key`, which a guard marked for a call it then refused because its
   * audit entry could not be written. Not part of the public API: the guard
   * reaches it by name.
   */
  private releaseKey(key: string): void {
    this.seen.delete(key);
  }

  private purge(now: number): void {
    while (this.heap.length && this.heap[0][0] <= now) {
      const [at, key] = this.pop();
      // A key marked again later has a newer expiry; only drop the current one.
      if (this.seen.get(key) === at) {
        this.seen.delete(key);
        this.dropped = Math.max(this.dropped, at);
      }
    }
  }

  private push(item: [number, string]): void {
    const h = this.heap;
    h.push(item);
    let i = h.length - 1;
    while (i > 0) {
      const parent = (i - 1) >> 1;
      if (h[parent][0] <= h[i][0]) break;
      [h[parent], h[i]] = [h[i], h[parent]];
      i = parent;
    }
  }

  private pop(): [number, string] {
    const h = this.heap;
    const top = h[0];
    const last = h.pop()!;
    if (h.length) {
      h[0] = last;
      let i = 0;
      for (;;) {
        const l = 2 * i + 1;
        const r = l + 1;
        let m = i;
        if (l < h.length && h[l][0] < h[m][0]) m = l;
        if (r < h.length && h[r][0] < h[m][0]) m = r;
        if (m === i) break;
        [h[m], h[i]] = [h[i], h[m]];
        i = m;
      }
    }
    return top;
  }
}
