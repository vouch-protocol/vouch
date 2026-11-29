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
 * one), and it is kept until the credential's validUntil plus the clock skew.
 * Mirrors `vouch.nonce.replay_key` and `replay_expiry`.
 */

import * as crypto from 'crypto';

import { checkClockSkew, parseProtocolTimeNs } from './timefmt';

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

/** Milliseconds since the epoch until which a credential must stay remembered. */
export function replayExpiryMs(validUntil: string, clockSkewSeconds: number): number {
  const skew = checkClockSkew(clockSkewSeconds);
  const ns = parseProtocolTimeNs(validUntil);
  return Number(ns / 1_000_000n) + skew * 1000 + 1;
}

export interface MemoryReplayStoreOptions {
  /** Most keys kept at once (default 100 000). */
  maxEntries?: number;
  /** Clock in milliseconds (default Date.now), for tests. */
  now?: () => number;
}

/**
 * A replay store in this process's memory. When it is full it first drops the
 * entries that have expired, and if it is still full it refuses (throws)
 * rather than forget a live entry, since forgetting one would let that
 * credential be presented again.
 */
export class MemoryReplayStore implements ReplayStore {
  private readonly seen = new Map<string, number>();
  private readonly maxEntries: number;
  private readonly clock: () => number;

  constructor(opts: MemoryReplayStoreOptions = {}) {
    this.maxEntries = opts.maxEntries ?? 100_000;
    if (!Number.isInteger(this.maxEntries) || this.maxEntries < 1) {
      throw new ReplayStoreError('maxEntries must be a positive integer');
    }
    this.clock = opts.now ?? Date.now;
  }

  checkAndMark(key: string, expiresAtMs: number, nowMs?: number): boolean {
    if (typeof key !== 'string' || !/^[0-9a-f]{64}$/.test(key)) {
      throw new ReplayStoreError('a replay key is 64 hex characters');
    }
    if (!Number.isFinite(expiresAtMs)) throw new ReplayStoreError('the expiry must be a number');
    const now = nowMs !== undefined && Number.isFinite(nowMs) ? nowMs : this.clock();
    const until = this.seen.get(key);
    if (until !== undefined && until > now) return false;
    if (until === undefined && this.seen.size >= this.maxEntries) {
      for (const [k, t] of this.seen) if (t <= now) this.seen.delete(k);
      if (this.seen.size >= this.maxEntries) {
        throw new ReplayStoreError('the replay store is full of live entries');
      }
    }
    this.seen.set(key, expiresAtMs);
    return true;
  }

  /** Number of keys held (expired ones included until they are purged). */
  get size(): number {
    return this.seen.size;
  }
}
