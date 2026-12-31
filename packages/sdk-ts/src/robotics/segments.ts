/**
 * Segmented verification of long robotics logs and embodiment histories.
 *
 * A black-box, safety or perception log, or an embodiment history, can be
 * longer than one call should hold in memory. These helpers hand it to the
 * core one segment at a time. After each segment the core returns a small
 * state (for a log: the next entry number and the hash the next entry must
 * link to; for a fork check: the open windows on one body and the first
 * fork), and the next segment carries it. Memory stays bounded by one
 * segment, and the verdict after the last segment is the one the whole-log
 * check gives.
 *
 * The state can be saved and resumed later. Pass a 32-byte `stateKey` when it
 * is kept outside this process: the core then refuses a state that was
 * changed while it was stored.
 */

import { createReadStream } from 'node:fs';
import { createInterface } from 'node:readline';

import { coreMessage, type RoboticsLimitsSource } from '../core';

import { GENESIS_PREV_HASH } from './blackbox';
import { b64, keyArgs, nowArg, rcall } from './core-bridge';
import { type PostQuantumCheck, pqRule } from './post-quantum-rule';
import type { Keys } from './verify';

type Obj = Record<string, unknown>;

/** The verdict over everything fed so far. */
export interface SegmentVerdict {
  ok: boolean;
  reason?: string;
}

/** The fork-check verdict over everything fed so far. */
export interface ForkSegmentVerdict {
  ok: boolean;
  conflict?: { bodyA: string; bodyB: string };
  reason?: string;
}

/** Options shared by the segment checkers. */
export interface SegmentOptions {
  /** A state from an earlier run, to resume. */
  state?: Obj;
  /** 32 bytes that seal the state, for a state kept outside this process. */
  stateKey?: Uint8Array;
  /** The largest segment (a policy or its `robotics` section). */
  limits?: RoboticsLimitsSource;
}

/**
 * Checks a hash-linked log (black box, safety ledger, perception log) one
 * segment at a time. Feed the entries in order, then finish against the
 * signed head.
 */
export class LogSegmentVerifier {
  private _state: Obj | null;
  private _verdict: SegmentVerdict = { ok: true };
  private readonly genesis: string;
  private readonly key?: string;
  private readonly limits?: RoboticsLimitsSource;

  constructor(opts: SegmentOptions & { genesisPrevHash?: string } = {}) {
    this._state = opts.state ?? null;
    this.genesis = opts.genesisPrevHash ?? GENESIS_PREV_HASH;
    this.key = opts.stateKey ? b64(opts.stateKey) : undefined;
    this.limits = opts.limits;
  }

  /** The state to save and pass to a later run. */
  get state(): Obj | null {
    return this._state;
  }

  /** The verdict over every entry fed so far. */
  get verdict(): SegmentVerdict {
    return this._verdict;
  }

  /** Check the next entries. Returns the verdict over everything so far. */
  feed(entries: Array<Record<string, unknown>>): SegmentVerdict {
    if (!this._verdict.ok) return this._verdict;
    try {
      const r = rcall<{ ok: boolean; reason: string | null; state: Obj | null }>(
        'verify_log_segment',
        {
          entries,
          state: this._state ?? undefined,
          genesisPrevHash: this._state ? undefined : this.genesis,
          stateKey: this.key,
        },
        this.limits
      );
      this._state = r.state;
      this._verdict = r.ok ? { ok: true } : { ok: false, reason: r.reason ?? undefined };
    } catch (e) {
      this._verdict = { ok: false, reason: coreMessage(e) };
    }
    return this._verdict;
  }

  /** The end of the log against a signed head and count. */
  finish(head: unknown, count: unknown): SegmentVerdict {
    if (!this._verdict.ok) return this._verdict;
    try {
      const r = rcall<{ ok: boolean; reason: string | null }>('finish_log_segments', {
        state: this.startState(),
        head,
        count,
        stateKey: this.key,
      });
      return r.ok ? { ok: true } : { ok: false, reason: r.reason ?? undefined };
    } catch (e) {
      return { ok: false, reason: coreMessage(e) };
    }
  }

  /** The end of a black-box log against the robot's signed head credential. */
  finishHead(credential: Obj, robotKeys: Keys, opts: { now?: Date | string } & PostQuantumCheck = {}): SegmentVerdict {
    if (!this._verdict.ok) return this._verdict;
    const k = keyArgs(credential, robotKeys);
    if (!k) return { ok: false, reason: 'no key for the head issuer' };
    try {
      const r = rcall<{ ok: boolean; reason: string | null }>('finish_log_segments_head', {
        ...pqRule(opts),
        state: this.startState(),
        head: credential,
        robotPub: k.publicKey,
        issuerDid: k.issuerDid,
        stateKey: this.key,
        now: nowArg(opts.now),
      });
      return r.ok ? { ok: true } : { ok: false, reason: r.reason ?? undefined };
    } catch (e) {
      return { ok: false, reason: coreMessage(e) };
    }
  }

  /** The state, or that of an empty log when nothing was fed. */
  private startState(): Obj | null {
    if (this._state) return this._state;
    this.feed([]);
    return this._state;
  }
}

/**
 * Checks an embodiment history for forks one segment at a time. The
 * history must be in `validFrom` order (the order it is recorded in); a
 * segment that starts earlier than the one before it is refused.
 */
export class ForkSegmentChecker {
  private _state: Obj | null;
  private _verdict: ForkSegmentVerdict = { ok: true };
  private readonly key?: string;
  private readonly limits?: RoboticsLimitsSource;

  constructor(opts: SegmentOptions = {}) {
    this._state = opts.state ?? null;
    this.key = opts.stateKey ? b64(opts.stateKey) : undefined;
    this.limits = opts.limits;
  }

  get state(): Obj | null {
    return this._state;
  }

  get verdict(): ForkSegmentVerdict {
    return this._verdict;
  }

  /** How many embodiments were checked. */
  get count(): number {
    return typeof this._state?.count === 'number' ? this._state.count : 0;
  }

  /** A running hash of every embodiment checked, the same wherever the history was cut. */
  get digest(): string | undefined {
    return typeof this._state?.digest === 'string' ? this._state.digest : undefined;
  }

  /** Check the next embodiments. Returns the verdict over everything so far. */
  feed(embodiments: Array<Record<string, unknown>>): ForkSegmentVerdict {
    if (this._state === null && !this._verdict.ok) return this._verdict;
    try {
      const r = rcall<{
        ok: boolean;
        conflict: { bodyA: string; bodyB: string } | null;
        reason: string | null;
        state: Obj | null;
      }>(
        'check_no_fork_segment',
        { embodiments, state: this._state ?? undefined, stateKey: this.key },
        this.limits
      );
      this._state = r.state;
      const verdict: ForkSegmentVerdict = { ok: r.ok };
      if (r.conflict) verdict.conflict = r.conflict;
      if (r.reason) verdict.reason = r.reason;
      this._verdict = verdict;
    } catch (e) {
      this._state = null;
      this._verdict = { ok: false, reason: coreMessage(e) };
    }
    return this._verdict;
  }
}

/** A log or history source: a JSON Lines file path, or the items themselves. */
export type SegmentSource = string | Iterable<Obj> | AsyncIterable<Obj>;

/**
 * The items of a source: a path is read as JSON Lines (one JSON object per
 * line, blank lines skipped) without loading the file whole.
 */
export async function* readItems(source: SegmentSource): AsyncGenerator<Obj> {
  if (typeof source !== 'string') {
    yield* source as AsyncIterable<Obj>;
    return;
  }
  const lines = createInterface({ input: createReadStream(source, { encoding: 'utf8' }), crlfDelay: Infinity });
  let n = 0;
  for await (const line of lines) {
    n += 1;
    if (line.trim() === '') continue;
    let item: unknown;
    try {
      item = JSON.parse(line);
    } catch {
      throw new Error(`line ${n} is not JSON`);
    }
    yield item as Obj;
  }
}

async function* chunks(source: SegmentSource, size: number): AsyncGenerator<Obj[]> {
  if (!Number.isInteger(size) || size < 1) throw new Error('segmentSize must be a whole number from 1');
  let batch: Obj[] = [];
  for await (const item of readItems(source)) {
    batch.push(item);
    if (batch.length >= size) {
      yield batch;
      batch = [];
    }
  }
  if (batch.length > 0) yield batch;
}

/**
 * Verify a long log from a JSON Lines file or an iterator, one segment at a
 * time. With `head` and `count` (or `headCredential` and `robotKeys` for a
 * black-box head), the log must also end there.
 */
export async function verifyLogStream(
  source: SegmentSource,
  opts: SegmentOptions & {
    segmentSize?: number;
    genesisPrevHash?: string;
    head?: unknown;
    count?: unknown;
    headCredential?: Obj;
    robotKeys?: Keys;
    now?: Date | string;
  } & PostQuantumCheck = {}
): Promise<SegmentVerdict> {
  const v = new LogSegmentVerifier(opts);
  try {
    for await (const segment of chunks(source, opts.segmentSize ?? 10_000)) {
      if (!v.feed(segment).ok) return v.verdict;
    }
  } catch (e) {
    return { ok: false, reason: coreMessage(e) };
  }
  if (opts.headCredential !== undefined) return v.finishHead(opts.headCredential, opts.robotKeys, {
      now: opts.now,
      mldsaKeys: opts.mldsaKeys,
      requirePostQuantum: opts.requirePostQuantum,
    });
  if (opts.head !== undefined || opts.count !== undefined) return v.finish(opts.head, opts.count);
  return v.verdict;
}

/**
 * Check a long embodiment history (in `validFrom` order) for forks from a
 * JSON Lines file or an iterator, one segment at a time.
 */
export async function checkNoForkStream(
  source: SegmentSource,
  opts: SegmentOptions & { segmentSize?: number } = {}
): Promise<ForkSegmentVerdict & { count: number; digest?: string }> {
  const c = new ForkSegmentChecker(opts);
  try {
    for await (const segment of chunks(source, opts.segmentSize ?? 10_000)) {
      c.feed(segment);
      if (c.state === null) break;
    }
  } catch (e) {
    return { ok: false, reason: coreMessage(e), count: c.count };
  }
  if (c.state === null && c.count === 0) c.feed([]);
  return { ...c.verdict, count: c.count, digest: c.digest };
}
