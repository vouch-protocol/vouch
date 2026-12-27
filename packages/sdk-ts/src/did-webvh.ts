/**
 * did:webvh v1.0 resolution (DIF did:webvh v1.0, identity.foundation/didwebvh/v1.0).
 *
 * A did:webvh DID looks like a did:web DID with one extra part, the SCID:
 *
 *     did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com
 *
 * The DID document is not one file. It is a log (`did.jsonl`), one signed
 * entry per version, each entry chained to the one before by a hash. The SCID
 * is a hash of the first entry, so the DID itself commits to where its history
 * starts. A resolver reads every entry, checks every hash and signature, and
 * uses the last entry's `state` as the DID document.
 *
 * The DID syntax and every log rule run in the Rust core (`parseDidWebvh`,
 * `verifyDidWebvhLog`), the reference's rules. This module keeps the host's
 * jobs: fetching the log, the deadline, the record of the highest version
 * seen, the cache of verified states, and creating a new DID's first entry.
 * The shared cases in test-vectors/did-webvh are the contract: every refusal
 * has a stable code and a fixed text, and the same log gets the same answer
 * in every language.
 *
 * What is supported: `"method": "did:webvh:1.0"` logs with SHA-256 multihashes
 * and `eddsa-jcs-2022` log proofs; the full DID syntax with A-label domains, a
 * port and path segments; full log verification (SCID, entry hashes, versionId
 * numbering, versionTime order, parameters, authorized keys, pre-rotation,
 * state ids); the latest state plus metadata; `versionId`, `versionTime` and
 * `versionNumber` queries (credential verification always uses the latest
 * entry); a record of the highest version seen per DID, so a log later served
 * truncated or forked is refused (the verifiers keep one by default,
 * {@link DEFAULT_WEBVH_RECORD}); and creating a new DID, the first entry of its
 * log for an Ed25519 key ({@link createDidWebvhLog}). Updates and key rotation
 * are left to the DIF did:webvh tools.
 *
 * What is refused: witnesses (`unsupported`); a `state.id` that changes
 * (`invalidDid` when the DID is not portable, `unsupported` when it is: moving
 * a DID); other method versions (`unsupported`); a domain whose `%XX` escapes
 * decode to non-ASCII text (`unsupported`; write the A-label form); raw
 * non-ASCII characters in the DID, single-label domains, IP addresses in any
 * form and `localhost` (`invalidDid`); DID URLs (`unsupported`); a deactivated
 * DID (`deactivated`) and `null` parameters (`invalidDid`). Watchers are
 * reported in the metadata and never contacted. A did:webvh DID is never
 * treated as the did:web DID at the same location.
 *
 * The order of the checks (the first one that fails decides the error):
 *
 *   1. The bytes: the size limit, no byte order mark, UTF-8, then the lines
 *      (split on "\n"; one final newline is allowed, no blank line, at most
 *      `maxEntries` lines, each at most `maxLineBytes`). Each line, in order,
 *      must be one JSON object: no CRLF, nesting at most 64 levels, no
 *      repeated member name, no number outside +/-(2^53 - 1), no lone
 *      surrogate; exactly the members versionId, versionTime, parameters,
 *      state and proof, of the right types; `proof` a non-empty list of at
 *      most `maxProofs` objects. All lines are read before any entry is
 *      verified.
 *   2. Then each entry, in order: no entry after a deactivated one, or after
 *      `updateKeys` was emptied when pre-rotation is off; the versionId; the
 *      versionTime (UTC, later than the one before, at most five minutes ahead
 *      of `now`); the parameters (unknown members, then null, then the three
 *      the first entry must set, then method, scid, updateKeys, nextKeyHashes,
 *      witness, watchers, portable, deactivated, ttl); the pre-rotation
 *      commitment; the SCID (first entry); the entry hash; every proof, in
 *      order; the state's id.
 *   3. Then the log as a whole: some entry's `state.id` is the DID; the
 *      version seen before is still in the log; the version query; and last,
 *      that the selected version is not the deactivated one.
 *
 * Any failure refuses the whole log, even for a query that names an earlier
 * entry. Log proofs are checked with the Data Integrity signing input
 * (`hashData`) and strict Ed25519 only, never with `verifyProof`, which also
 * accepts an older signing input. When resolving, the deadline is checked
 * before and after the core verifies the log.
 *
 * Mistakes by the caller (a wrong argument type, two queries at once, bad
 * limits) throw a plain `TypeError` or `RangeError`, never a `DidWebvhError`.
 */

import * as crypto from 'crypto';

import { core, coreMessage, stripKind, toJsonText } from './core';
import { hashData } from './data-integrity';
import { canonicalize } from './jcs';
import { b58encode, encodeEd25519Public } from './multikey';
import { isWellFormedText } from './pycompat';
import { DEFAULT_FETCH_TIMEOUT_MS, safeFetchBytes, SafeFetchError } from './safe-fetch';
import { dateToNs, resolveNowNs } from './timefmt';

type Obj = Record<string, unknown>;

/** The did:webvh prefix. */
export const DID_WEBVH_PREFIX = 'did:webvh:';
/** The only method version accepted. */
export const DID_WEBVH_METHOD = 'did:webvh:1.0';
/** How far ahead of the resolver's clock a versionTime may be, in seconds. */
export const DID_WEBVH_MAX_FUTURE_SECONDS = 300;
/** The largest log any caller may allow (5 MiB). */
export const DID_WEBVH_HARD_MAX_BYTES = 5 * 1024 * 1024;
/**
 * The highest counts any caller may allow. Every proof hashes its entry's
 * proof options and every entry is hashed a few times, so these bound the work
 * one log can ask for.
 */
export const DID_WEBVH_HARD_MAX_ENTRIES = 1000;
export const DID_WEBVH_HARD_MAX_PROOFS = 4;
export const DID_WEBVH_HARD_MAX_UPDATE_KEYS = 32;
export const DID_WEBVH_HARD_MAX_NEXT_KEY_HASHES = 32;
/**
 * The longest a verifier keeps a resolved state before fetching the log again,
 * in seconds (less when the log's ttl says so; ttl 0 means never).
 */
export const DID_WEBVH_MAX_CACHE_SECONDS = 300;
/** How deeply one log line may nest objects and lists. */
export const DID_WEBVH_MAX_DEPTH = 64;
/** The Accept header sent when fetching a log. */
export const DID_WEBVH_ACCEPT = 'text/jsonl, application/jsonl, application/json';

const CRYPTOSUITE = 'eddsa-jcs-2022';
const PROOF_TYPE = 'DataIntegrityProof';
const PROOF_PURPOSE = 'assertionMethod';
const SCID_PLACEHOLDER = '{SCID}';
const DEFAULT_TTL = 3600;
const MAX_TTL = 2 ** 31;
// Numbers every reader holds exactly (JavaScript and Go read JSON numbers as
// doubles), so a log hashes to the same bytes in every language.
const MAX_SAFE_INTEGER = Number.MAX_SAFE_INTEGER;
const NS_PER_SECOND = 1_000_000_000n;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/** The stable error codes. */
export type DidWebvhErrorCode =
  | 'invalidDid'
  | 'notFound'
  | 'unsupported'
  | 'deactivated'
  | 'tooLarge'
  | 'timeout'
  | 'fetchFailed';

/** The error codes by name. */
export const DID_WEBVH_ERROR_CODES = Object.freeze({
  INVALID_DID: 'invalidDid',
  NOT_FOUND: 'notFound',
  UNSUPPORTED: 'unsupported',
  DEACTIVATED: 'deactivated',
  TOO_LARGE: 'tooLarge',
  TIMEOUT: 'timeout',
  FETCH_FAILED: 'fetchFailed',
} as const);

/**
 * A did:webvh DID, log or resolution was refused.
 *
 * `code` is one of the stable codes, `text` the fixed text (also the
 * message), and `entry` the 1-based log line the problem is in, or null.
 */
export class DidWebvhError extends Error {
  readonly code: DidWebvhErrorCode;
  readonly text: string;
  readonly entry: number | null;
  /** For `deactivated`: the versionId of the log's last entry (the log itself verified); otherwise null. */
  latestVersionId: string | null = null;

  constructor(code: DidWebvhErrorCode, text: string, entry: number | null = null, options?: { cause?: unknown }) {
    super(text, options);
    this.name = 'DidWebvhError';
    this.code = code;
    this.text = text;
    this.entry = entry;
  }
}

function fail(code: DidWebvhErrorCode, text: string, entry: number | null = null): DidWebvhError {
  return new DidWebvhError(code, text, entry);
}

function invalid(text: string, entry: number | null = null): DidWebvhError {
  return new DidWebvhError('invalidDid', text, entry);
}

function isObj(value: unknown): value is Obj {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// ---------------------------------------------------------------------------
// The DID: syntax and the DID-to-HTTPS transformation (spec 3.3, 3.4), in the core
// ---------------------------------------------------------------------------

/** A did:webvh DID, split into its parts. */
export interface DidWebvhParts {
  /** The DID, exactly as given. */
  did: string;
  /** The 46-character SCID. */
  scid: string;
  /** The domain, percent-decoded once and lower-cased. */
  host: string;
  /** The port, or null. */
  port: number | null;
  /** The path segments, each percent-decoded once. */
  path: string[];
}

/** The core's reading of a DID: its parts and log URL, or the refusal. */
function parsed(did: unknown): DidWebvhParts & { url: string } {
  if (typeof did !== 'string' || !did.startsWith(DID_WEBVH_PREFIX)) throw invalid('not a did:webvh DID');
  const out = JSON.parse(core().parseDidWebvh(did)) as {
    error?: { code: DidWebvhErrorCode; text: string };
    scid: string;
    host: string;
    port: number | null;
    path: string[];
    url: string;
  };
  if (out.error) throw fail(out.error.code, out.error.text);
  return { did, scid: out.scid, host: out.host, port: out.port ?? null, path: out.path, url: out.url };
}

/**
 * Check a did:webvh DID and split it into its parts (spec 3.3), in the core:
 *
 * - `did:webvh:`, then the 46-character base58btc SCID, then the domain, then
 *   optional path segments, separated by `:`;
 * - the domain is letters, digits, `.`, `-` and `%XX` escapes (an optional
 *   port as `%3A` and 1 to 65535), decoded once to ASCII, with two or more
 *   labels of 1 to 63 characters, at most 253 characters in all, not an IP
 *   address in any form, and not `localhost` or a name under it;
 * - every path segment is letters, digits, `.`, `-`, `_` and `%XX` escapes,
 *   decoded once to UTF-8 text that is not `.` or `..`, holds no `/`, `\` or
 *   control character, and does not begin or end with whitespace;
 * - a DID URL (anything after `/`, `?` or `#`) is `unsupported`, after the DID
 *   before it has been checked.
 *
 * @throws DidWebvhError `invalidDid` or `unsupported`, with the rule that failed.
 */
export function parseDidWebvh(did: unknown): DidWebvhParts {
  const { url: _url, ...parts } = parsed(did);
  return parts;
}

/** True when `did` is a string that starts with `did:webvh:` (colon included). */
export function isDidWebvh(did: unknown): boolean {
  return typeof did === 'string' && did.startsWith(DID_WEBVH_PREFIX);
}

/**
 * The HTTPS URL of a did:webvh DID's log (spec 3.4):
 * `https://{host}[:{port}]/{path}/did.jsonl`, or
 * `https://{host}[:{port}]/.well-known/did.jsonl` with no path. Each path
 * segment is decoded once and encoded again with uppercase hex.
 *
 * @throws DidWebvhError the DID breaks a rule of {@link parseDidWebvh}.
 */
export function didWebvhToUrl(did: string): string {
  return parsed(did).url;
}

// ---------------------------------------------------------------------------
// Limits and results
// ---------------------------------------------------------------------------

/**
 * Size and count limits for one log. Each may be lowered; none may be raised
 * past its default, except `maxBytes`, which goes up to 5 MiB.
 */
export interface WebvhLimits {
  /** The largest log, at most 5 MiB (default 1 MiB). */
  maxBytes: number;
  /** The most entries (default and most 1000). */
  maxEntries: number;
  /** The longest line, without its newline (default 128 KiB). */
  maxLineBytes: number;
  /** The most proofs on one entry (default and most 4). */
  maxProofs: number;
  /** The most keys in one `updateKeys` (default and most 32). */
  maxUpdateKeys: number;
  /** The most hashes in one `nextKeyHashes` (default and most 32). */
  maxNextKeyHashes: number;
}

/** The default limits. */
export const DEFAULT_WEBVH_LIMITS: Readonly<WebvhLimits> = Object.freeze({
  maxBytes: 1024 * 1024,
  maxEntries: 1000,
  maxLineBytes: 128 * 1024,
  maxProofs: 4,
  maxUpdateKeys: 32,
  maxNextKeyHashes: 32,
});

const LIMIT_NAMES = Object.keys(DEFAULT_WEBVH_LIMITS) as Array<keyof WebvhLimits>;

/**
 * Complete limits from the ones given; the rest keep their defaults.
 *
 * @throws TypeError `given` is not an object or names a limit that does not exist.
 * @throws RangeError a limit is not a positive whole number, `maxBytes` is
 *   over 5 MiB, or a count limit is over its default ("maxEntries may be at
 *   most 1000").
 */
export function webvhLimits(given: Partial<WebvhLimits> = {}): WebvhLimits {
  if (given === null || typeof given !== 'object' || Array.isArray(given)) {
    throw new TypeError('limits must be an object of did:webvh limits');
  }
  for (const name of Object.keys(given)) {
    if (!(LIMIT_NAMES as string[]).includes(name)) throw new TypeError(`${name} is not a did:webvh limit`);
  }
  const out = { ...DEFAULT_WEBVH_LIMITS };
  for (const name of LIMIT_NAMES) {
    const value = (given as Record<string, unknown>)[name];
    if (value === undefined) continue;
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) {
      throw new RangeError(`${name} must be a positive whole number`);
    }
    out[name] = value;
  }
  if (out.maxBytes > DID_WEBVH_HARD_MAX_BYTES) {
    throw new RangeError(`maxBytes may be at most ${DID_WEBVH_HARD_MAX_BYTES} (5 MiB)`);
  }
  for (const [name, most] of [
    ['maxEntries', DID_WEBVH_HARD_MAX_ENTRIES],
    ['maxProofs', DID_WEBVH_HARD_MAX_PROOFS],
    ['maxUpdateKeys', DID_WEBVH_HARD_MAX_UPDATE_KEYS],
    ['maxNextKeyHashes', DID_WEBVH_HARD_MAX_NEXT_KEY_HASHES],
  ] as const) {
    if (out[name] > most) throw new RangeError(`${name} may be at most ${most}`);
  }
  return out;
}

/** The DID document metadata of a resolution (spec 3.6.2). */
export interface WebvhMetadata {
  /** The selected entry's versionId. */
  versionId: string;
  /** The selected entry's versionTime. */
  versionTime: string;
  /** The first entry's versionTime. */
  created: string;
  /** The last entry's versionTime. */
  updated: string;
  scid: string;
  /** Active after the last entry. */
  portable: boolean;
  /** Active after the last entry. */
  deactivated: boolean;
  /** Active after the last entry, as text. */
  ttl: string;
  /** Active after the last entry (always empty: witnesses are not supported). */
  witness: Obj;
  /** Active after the last entry. Never contacted. */
  watchers: string[];
}

/** A verified did:webvh log, resolved to one version. */
export interface WebvhResolution {
  /** The selected entry's `state`, as the log holds it. Its `id` is exactly the DID. */
  document: Obj;
  metadata: WebvhMetadata;
  /** The selected entry's version number. */
  versionNumber: number;
  /** The versionId of the log's last entry, to remember so a shorter log can be refused later. */
  latestVersionId: string;
}

// ---------------------------------------------------------------------------
// Verifying a log (in the core)
// ---------------------------------------------------------------------------

/** base58btc(0x12 0x20 || SHA-256(JCS(value))): a SHA-256 multihash, for creating a DID. */
function jcsHash(value: unknown): string {
  const digest = crypto.createHash('sha256').update(canonicalize(value)).digest();
  const out = new Uint8Array(34);
  out[0] = 0x12;
  out[1] = 0x20;
  out.set(digest, 2);
  return b58encode(out);
}

/** A monotonic clock, in milliseconds. */
function monotonicMs(): number {
  return performance.now();
}

/**
 * Refuse once the resolution's deadline (a {@link monotonicMs} value) has
 * passed. Null means no deadline (offline verification).
 */
function checkDeadline(deadline: number | null): void {
  if (deadline !== null && monotonicMs() > deadline) throw fail('timeout', 'resolving the DID took too long');
}

/** The version number in a versionId, or null when it is not one. */
function versionNumberOf(versionId: string): number | null {
  const dash = versionId.indexOf('-');
  if (dash === -1) return null;
  const head = versionId.slice(0, dash);
  return /^[1-9][0-9]{0,8}$/.test(head) ? Number(head) : null;
}

/** Options for {@link verifyDidWebvhLog}. */
export interface VerifyDidWebvhLogOptions {
  /**
   * The resolver's time: a Date or a protocol-time string (default: now). No
   * versionTime may be more than five minutes after it.
   */
  now?: Date | string;
  /** Resolve the entry with exactly this versionId. */
  versionId?: string;
  /** Resolve the entry active at this time (the last one at or before it). */
  versionTime?: string | Date;
  /** Resolve the entry with this version number. */
  versionNumber?: number;
  /** Size and count limits; the ones left out keep their defaults. */
  limits?: Partial<WebvhLimits>;
  /** The latest versionId seen for this DID before: the log must still hold it. */
  seenVersionId?: string;
}

function absent(value: unknown): boolean {
  return value === undefined || value === null;
}

/**
 * Verify a did:webvh log you already hold and resolve one version of it.
 * Pure and offline: nothing is fetched. Every entry is checked in the order
 * the module docs list (in the core), and any failure refuses the whole log.
 *
 * @param did The DID being resolved (a bare did:webvh DID).
 * @param logBytes The `did.jsonl` bytes.
 * @throws DidWebvhError the DID or the log is refused, a query names no entry
 *   (`notFound`), or the selected version is the deactivated one
 *   (`deactivated`).
 * @throws TypeError an argument has the wrong type.
 * @throws RangeError more than one query, a malformed `seenVersionId` or bad limits.
 * @throws ProtocolTimeError `now` (or a Date query) is not a valid time.
 */
export function verifyDidWebvhLog(
  did: string,
  logBytes: Uint8Array,
  options: VerifyDidWebvhLogOptions = {}
): WebvhResolution {
  return verifyLog(did, logBytes, options, null);
}

/**
 * {@link verifyDidWebvhLog}, with the resolution's deadline (a
 * {@link monotonicMs} value, or null) checked before and after the core's
 * check.
 */
function verifyLog(
  did: string,
  logBytes: Uint8Array,
  options: VerifyDidWebvhLogOptions,
  deadline: number | null
): WebvhResolution {
  if (!(logBytes instanceof Uint8Array)) throw new TypeError('logBytes must be bytes (a Uint8Array)');
  const limits = webvhLimits(options.limits ?? {});
  const versionId = absent(options.versionId) ? undefined : options.versionId;
  const versionTime = absent(options.versionTime) ? undefined : options.versionTime;
  const versionNumber = absent(options.versionNumber) ? undefined : options.versionNumber;
  const seenVersionId = absent(options.seenVersionId) ? undefined : options.seenVersionId;
  if ([versionId, versionTime, versionNumber].filter((q) => q !== undefined).length > 1) {
    throw new RangeError('give at most one of versionId, versionTime and versionNumber');
  }
  if (versionId !== undefined && typeof versionId !== 'string') throw new TypeError('versionId must be a string');
  if (versionNumber !== undefined && (typeof versionNumber !== 'number' || !Number.isSafeInteger(versionNumber))) {
    throw new TypeError('versionNumber must be a whole number');
  }
  if (versionTime !== undefined && typeof versionTime !== 'string' && !(versionTime instanceof Date)) {
    throw new TypeError('versionTime must be a string or a Date');
  }
  if (seenVersionId !== undefined && typeof seenVersionId !== 'string') {
    throw new TypeError('seenVersionId must be a string');
  }
  if (typeof did !== 'string') throw invalid('not a did:webvh DID');
  // A Date is a valid time by construction once checked; a string goes to the
  // core as it is (the core's grammar is the reference's).
  resolveNowNs(options.now);
  const now = options.now instanceof Date ? options.now.toISOString() : options.now ?? new Date().toISOString();
  if (versionTime instanceof Date) dateToNs(versionTime, 'versionTime');
  const query =
    versionTime instanceof Date
      ? { versionTime: versionTime.toISOString() }
      : versionTime !== undefined
        ? { versionTime }
        : versionId !== undefined
          ? { versionId }
          : versionNumber !== undefined
            ? { versionNumber }
            : {};
  checkDeadline(deadline);
  let answer: string;
  try {
    answer = core().verifyDidWebvhLog(
      toJsonText({
        did,
        logB64: Buffer.from(logBytes.buffer, logBytes.byteOffset, logBytes.byteLength).toString('base64'),
        now,
        options: { ...query, seenVersionId, limits },
        withLatestVersionId: true,
      })
    );
  } catch (e) {
    // A caller's mistake the core found (the form of the version seen).
    throw new RangeError(stripKind(coreMessage(e)));
  }
  checkDeadline(deadline);
  const out = JSON.parse(answer) as
    | { error: { code: DidWebvhErrorCode; text: string; entry: number | null }; latestVersionId?: string }
    | WebvhResolution;
  if ('error' in out) {
    const error = fail(out.error.code, out.error.text, out.error.entry ?? null);
    // A deactivated log verified as a whole, so its latest version is known:
    // a caller records it, and a log from before the deactivation is then refused.
    if (typeof out.latestVersionId === 'string') error.latestVersionId = out.latestVersionId;
    throw error;
  }
  return out;
}

// ---------------------------------------------------------------------------
// The highest version seen, per DID
// ---------------------------------------------------------------------------

/**
 * Where the latest versionId resolved for each DID is kept. A shared store
 * (for several servers) implements the same two calls, and `pin` when it can.
 */
export interface VersionRecord {
  get(did: string): string | null | undefined | Promise<string | null | undefined>;
  put(did: string, versionId: string): void | Promise<void>;
  /**
   * Optional: never forget `did`, whatever else is recorded. The verifiers
   * call it for every did:webvh trusted root.
   */
  pin?(did: string): void | Promise<void>;
}

/**
 * Remembers the latest versionId resolved for each DID, in memory. Give it to
 * {@link resolveDidWebvh} as `record`: a later log that no longer holds that
 * version (served truncated, or forked) is refused. Make one and keep it for
 * as long as the program runs; a new record each time remembers nothing. The
 * verifiers already keep one, {@link DEFAULT_WEBVH_RECORD}.
 *
 * It holds up to `maxDids` DIDs (default 65 536). When it is full, the DID used
 * least recently is forgotten first. A pinned DID ({@link pin}; the verifiers
 * pin every did:webvh trusted root) is never forgotten and does not count
 * toward `maxDids`.
 */
export class MemoryVersionRecord implements VersionRecord {
  private readonly max: number;
  /** Least recently used first. */
  private readonly seen = new Map<string, string>();
  private readonly pinned = new Map<string, string | null>();

  /** @throws RangeError `maxDids` is not a positive whole number. */
  constructor(maxDids: number = 65536) {
    if (typeof maxDids !== 'number' || !Number.isSafeInteger(maxDids) || maxDids < 1) {
      throw new RangeError('maxDids must be a positive whole number');
    }
    this.max = maxDids;
  }

  /** The latest versionId recorded for `did`, or null. */
  get(did: string): string | null {
    if (this.pinned.has(did)) return this.pinned.get(did) ?? null;
    const versionId = this.seen.get(did);
    if (versionId === undefined) return null;
    this.seen.delete(did);
    this.seen.set(did, versionId); // now the most recently used
    return versionId;
  }

  /**
   * Record `versionId` as the latest version of `did`. A version number lower
   * than the one recorded is ignored.
   *
   * @throws RangeError `versionId` is not a did:webvh versionId.
   */
  put(did: string, versionId: string): void {
    const number = typeof versionId === 'string' ? versionNumberOf(versionId) : null;
    if (number === null) throw new RangeError('not a did:webvh versionId');
    if (this.pinned.has(did)) {
      const current = this.pinned.get(did) ?? null;
      if (current === null || (versionNumberOf(current) ?? 0) <= number) this.pinned.set(did, versionId);
      return;
    }
    const current = this.seen.get(did);
    const kept = current !== undefined && (versionNumberOf(current) ?? 0) > number ? current : versionId;
    this.seen.delete(did);
    this.seen.set(did, kept); // now the most recently used
    while (this.seen.size > this.max) {
      this.seen.delete(this.seen.keys().next().value as string); // the DID used least recently
    }
  }

  /**
   * Never forget `did` (a trusted root), whatever else is recorded.
   *
   * @throws TypeError `did` is not a string.
   */
  pin(did: string): void {
    if (typeof did !== 'string') throw new TypeError('did must be a string');
    if (this.pinned.has(did)) return;
    const current = this.seen.get(did) ?? null;
    this.seen.delete(did);
    this.pinned.set(did, current);
  }

  /** Forget every DID, pinned ones too. */
  clear(): void {
    this.seen.clear();
    this.pinned.clear();
  }
}

/**
 * The record of the highest version seen that `verify`, `Verifier`,
 * `verifyDelegationChain` and the status-list key resolver use unless they
 * are given their own (`didWebvhRecord`) or told to keep none
 * (`didWebvhRecord: false`). One per process.
 */
export const DEFAULT_WEBVH_RECORD = new MemoryVersionRecord();

/**
 * Verified resolutions the verifiers reuse, per DID, for at most
 * {@link DID_WEBVH_MAX_CACHE_SECONDS} and never longer than the log's ttl asks
 * (a ttl of 0 is never kept). Bounded: the DID used least recently goes first.
 */
class StateCache {
  private readonly items = new Map<string, { until: number; resolution: WebvhResolution }>();

  constructor(private readonly max: number = 1024) {}

  get(did: string): WebvhResolution | null {
    const item = this.items.get(did);
    if (item === undefined) return null;
    this.items.delete(did);
    if (monotonicMs() >= item.until) return null;
    this.items.set(did, item); // now the most recently used
    return item.resolution;
  }

  put(did: string, resolution: WebvhResolution): void {
    const ttl = Number(resolution.metadata.ttl);
    const seconds = Number.isSafeInteger(ttl) ? Math.min(DID_WEBVH_MAX_CACHE_SECONDS, ttl) : 0;
    this.items.delete(did);
    if (seconds <= 0) return;
    this.items.set(did, { until: monotonicMs() + seconds * 1000, resolution });
    while (this.items.size > this.max) {
      this.items.delete(this.items.keys().next().value as string);
    }
  }

  clear(): void {
    this.items.clear();
  }
}

/**
 * The states the verifiers keep (internal; not exported from the package). A
 * test can `clear()` it.
 *
 * @internal
 */
export const WEBVH_STATES = new StateCache();

// ---------------------------------------------------------------------------
// Fetching and resolving
// ---------------------------------------------------------------------------

/** A function that returns the bytes at an https URL, or throws. */
export type DidLogFetcher = (url: string) => Promise<Uint8Array>;

/** Options for {@link resolveDidWebvh}. */
export interface ResolveDidWebvhOptions extends Omit<VerifyDidWebvhLogOptions, 'seenVersionId'> {
  /** The most milliseconds the whole resolution may take (default 10 000). */
  timeoutMs?: number;
  /**
   * The fetcher for the log (default: https only, public addresses only, no
   * redirects, the byte limit, the deadline). Its answer must come back within
   * the deadline and be no larger than `limits.maxBytes`. It may throw a
   * `DidWebvhError` to report its own code; any other failure is
   * `fetchFailed`.
   */
  fetch?: DidLogFetcher;
  /**
   * Optional record of the highest version seen: the version seen before must
   * still be in the log, and the log's latest version is recorded after it
   * verifies. Keep one record and pass it every time.
   */
  record?: VersionRecord;
}

const HOST_NOT_PUBLIC = new Set([
  'the host could not be resolved',
  'the host resolves to an address that is not public',
  'a local address is not fetched',
  'a non-public address is not fetched',
]);

class DeadlinePassed extends Error {}

/** A fetch failure as a did:webvh error with its code. */
function fetchFailure(e: unknown): DidWebvhError {
  if (e instanceof DidWebvhError) return e;
  const make = (code: DidWebvhErrorCode, text: string) => new DidWebvhError(code, text, null, { cause: e });
  if (e instanceof DeadlinePassed) return make('timeout', 'fetching the DID log took too long');
  if (e instanceof SafeFetchError) {
    if (e.status === 404 || e.status === 410) return make('notFound', 'the DID log was not found');
    if (e.message === 'the document is larger than the limit') return make('tooLarge', 'the DID log is larger than the limit');
    if (e.message === 'the document could not be fetched in time') return make('timeout', 'fetching the DID log took too long');
    if (HOST_NOT_PUBLIC.has(e.message)) return make('fetchFailed', 'the DID log host does not resolve to a public address');
  }
  return make('fetchFailed', 'the DID log could not be fetched');
}

/** GET the log once, with no redirects, a byte cap and the deadline. */
async function fetchLog(url: string, timeoutMs: number, maxBytes: number, fetcher?: DidLogFetcher): Promise<Uint8Array> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const work = fetcher
      ? fetcher(url)
      : safeFetchBytes(url, { timeoutMs, maxBytes, accept: DID_WEBVH_ACCEPT, framed: true });
    const body = await Promise.race([
      work,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new DeadlinePassed()), timeoutMs);
      }),
    ]);
    if (!(body instanceof Uint8Array)) throw new Error('the fetcher did not return bytes');
    if (body.length > maxBytes) throw fail('tooLarge', 'the DID log is larger than the limit');
    return body;
  } catch (e) {
    throw fetchFailure(e);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** The timeout option, checked. */
function checkedTimeoutMs(timeoutMs: unknown): number {
  const value = timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw new RangeError('timeoutMs must be a positive number');
  }
  return value;
}

/** The fetch option, checked. */
function checkedFetcher(fetcher: unknown): DidLogFetcher | undefined {
  if (fetcher === undefined || fetcher === null) return undefined;
  if (typeof fetcher !== 'function') {
    throw new TypeError("fetch must be a function that takes the log's URL and returns its bytes");
  }
  return fetcher as DidLogFetcher;
}

/**
 * Fetch a did:webvh DID's log and resolve it (spec 3.6.2).
 *
 * The DID is checked first ({@link parseDidWebvh}), so a bad DID is refused
 * before anything is fetched. The log is fetched once, from the URL
 * {@link didWebvhToUrl} names, with no redirects; `did-witness.json` and
 * watchers are never fetched. Then {@link verifyDidWebvhLog} runs on the bytes.
 * Fetching and verifying share one deadline, checked again before each entry.
 *
 * @throws DidWebvhError as for {@link verifyDidWebvhLog}, plus `notFound`
 *   (HTTP 404 or 410), `tooLarge`, `timeout` and `fetchFailed` for the fetch.
 * @throws TypeError / RangeError a bad `timeoutMs`, `limits` or `fetch`.
 */
export async function resolveDidWebvh(did: string, options: ResolveDidWebvhOptions = {}): Promise<WebvhResolution> {
  const started = monotonicMs();
  const url = didWebvhToUrl(did);
  const limits = webvhLimits(options.limits ?? {});
  const timeoutMs = checkedTimeoutMs(options.timeoutMs);
  const fetcher = checkedFetcher(options.fetch);
  const body = await fetchLog(url, timeoutMs, limits.maxBytes, fetcher);
  const deadline = started + timeoutMs;
  const record = options.record;
  const seen = record ? await record.get(did) : undefined;
  let result: WebvhResolution;
  try {
    result = verifyLog(
      did,
      body,
      {
        now: options.now,
        versionId: options.versionId,
        versionTime: options.versionTime,
        versionNumber: options.versionNumber,
        limits,
        seenVersionId: seen ?? undefined,
      },
      deadline
    );
  } catch (e) {
    // A log that verifies but ends in a deactivation is recorded too, so a
    // copy of the log from before the deactivation is refused later.
    if (record && e instanceof DidWebvhError && e.latestVersionId !== null) {
      await recordLatest(record, did, e.latestVersionId);
    }
    throw e;
  }
  checkDeadline(deadline);
  if (record) await recordLatest(record, did, result.latestVersionId);
  return result;
}

/**
 * Record `versionId` for `did` unless the record already holds a later
 * version (another verifier sharing the record may have put one since this
 * one read it).
 */
async function recordLatest(record: VersionRecord, did: string, versionId: string): Promise<void> {
  const current = await record.get(did);
  if (current !== null && current !== undefined && (versionNumberOf(current) ?? 0) > (versionNumberOf(versionId) ?? 0)) {
    return;
  }
  await record.put(did, versionId);
}

/**
 * The DID document of a did:webvh DID: the latest state of its verified log
 * (a deactivated DID has none). The counterpart of `resolveDidWebDocument`.
 *
 * @throws DidWebvhError as for {@link resolveDidWebvh}.
 */
export async function resolveDidWebvhDocument(did: string, options: ResolveDidWebvhOptions = {}): Promise<Obj> {
  return (await resolveDidWebvh(did, options)).document;
}

/** Options for {@link resolveDidWebvhForVerifier}. @internal */
export interface VerifierResolveOptions {
  /** The most milliseconds the resolution may take. */
  timeoutMs?: number;
  /** The record of the highest version seen, or null for none. */
  record?: VersionRecord | null;
  /** The fetcher for the log. */
  fetch?: DidLogFetcher;
  /**
   * True when `fetch` is the built-in HTTPS fetch: the verified state may then
   * be kept and reused. Logs from a caller's own fetcher are checked every
   * time.
   */
  keep?: boolean;
}

/**
 * The latest state of a did:webvh DID, for credential verification.
 *
 * A state read over the built-in HTTPS fetch (`keep`) is kept and reused for
 * {@link DID_WEBVH_MAX_CACHE_SECONDS} at most, and never longer than the log's
 * `ttl` (0: never kept), so a busy verifier does not fetch and check the same
 * log for every credential. A kept state is used only while `record` has seen
 * nothing newer for the DID.
 *
 * @internal
 */
export async function resolveDidWebvhForVerifier(
  did: string,
  options: VerifierResolveOptions = {}
): Promise<WebvhResolution> {
  const record = options.record ?? undefined;
  if (options.keep) {
    const cached = WEBVH_STATES.get(did);
    if (cached !== null) {
      const seen = record ? (await record.get(did)) ?? null : null;
      if (seen === null || seen === cached.latestVersionId) {
        if (record && seen === null) await record.put(did, cached.latestVersionId);
        return cached;
      }
    }
  }
  const result = await resolveDidWebvh(did, { timeoutMs: options.timeoutMs, record, fetch: options.fetch });
  if (options.keep) WEBVH_STATES.put(did, result);
  return result;
}

// ---------------------------------------------------------------------------
// Creating a DID (spec 3.6.1)
// ---------------------------------------------------------------------------

const DID_CONTEXT = ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'];
// Bytes a did:webvh path segment may hold as they are; the rest are %XX.
const SEGMENT_SAFE = new Set(
  [...'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._'].map((c) => c.charCodeAt(0))
);
// A stand-in SCID, so the rest of a DID can be checked before its SCID exists.
const STAND_IN_SCID = '1'.repeat(46);
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/**
 * A path segment written for a did:webvh DID: letters, digits, `-`, `.` and
 * `_` as they are, every other UTF-8 byte as uppercase `%XX`.
 */
function didSegment(segment: string): string {
  if (!isWellFormedText(segment)) throw new RangeError('a path segment is not well-formed text');
  let out = '';
  for (const b of new TextEncoder().encode(segment)) {
    out += SEGMENT_SAFE.has(b) ? String.fromCharCode(b) : '%' + b.toString(16).toUpperCase().padStart(2, '0');
  }
  return out;
}

/**
 * The part of a did:webvh DID after its SCID, for a domain (`host` or
 * `host:port`) and an optional path, checked by {@link parseDidWebvh}'s rules.
 */
function didLocation(domain: unknown, path: unknown): string {
  if (typeof domain !== 'string') throw new TypeError('domain must be a string, such as example.com');
  const colon = domain.indexOf(':');
  const host = colon === -1 ? domain : domain.slice(0, colon);
  const component = host.toLowerCase() + (colon === -1 ? '' : '%3A' + domain.slice(colon + 1));
  // A "/", "?" or "#" here is part of no domain.
  if (/[/?#]/.test(component)) throw invalid('the domain holds a character a did:webvh domain cannot');
  let segments: string[];
  if (path === undefined || path === null) {
    segments = [];
  } else if (typeof path === 'string') {
    const trimmed = path.replace(/^\/+|\/+$/g, '');
    segments = trimmed ? trimmed.split('/') : [];
  } else if (Array.isArray(path) && path.every((segment) => typeof segment === 'string')) {
    segments = [...path];
  } else {
    throw new TypeError('path must be a string or a list of strings');
  }
  const location = [component, ...segments.map(didSegment)].join(':');
  parseDidWebvh(DID_WEBVH_PREFIX + STAND_IN_SCID + ':' + location);
  return location;
}

/** A private Ed25519 key, as {@link createDidWebvhLog} takes it. */
export type DidWebvhCreateKey = crypto.KeyObject | string | Record<string, unknown>;

/** The Ed25519 private key a key argument holds. */
function ed25519PrivateKey(key: unknown): crypto.KeyObject {
  if (key instanceof crypto.KeyObject) {
    if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519') {
      throw new RangeError('the key is not a private Ed25519 key');
    }
    return key;
  }
  let jwk: unknown = key;
  if (typeof key === 'string') {
    try {
      jwk = JSON.parse(key);
    } catch {
      throw new RangeError('the key is not a private Ed25519 JWK');
    }
  } else if (key === null || typeof key !== 'object' || Array.isArray(key) || key instanceof Uint8Array) {
    throw new TypeError('the key must be an Ed25519 private KeyObject or a private Ed25519 JWK');
  }
  const o = isObj(jwk) ? jwk : null;
  if (o && (typeof o.x !== 'string' || o.x === '')) throw new RangeError('the key is not a private Ed25519 JWK');
  const d = o && typeof o.d === 'string' && /^[A-Za-z0-9_-]+$/.test(o.d) ? Buffer.from(o.d, 'base64url') : null;
  if (!o || o.kty !== 'OKP' || o.crv !== 'Ed25519' || !d || d.length !== 32) {
    throw new RangeError('the key is not a private Ed25519 JWK');
  }
  return crypto.createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, d]), format: 'der', type: 'pkcs8' });
}

/** The first log entry, without its proof (its versionId is the SCID). */
function firstEntry(did: string, scid: string, updateKey: string, versionTime: string): Obj {
  return {
    versionId: scid,
    versionTime,
    parameters: { method: DID_WEBVH_METHOD, scid, updateKeys: [updateKey], portable: false },
    state: {
      '@context': [...DID_CONTEXT],
      id: did,
      verificationMethod: [{ id: did + '#key-1', type: 'Multikey', controller: did, publicKeyMultibase: updateKey }],
      authentication: [did + '#key-1'],
      assertionMethod: [did + '#key-1'],
    },
  };
}

/** A new did:webvh DID and the log to host for it. */
export interface CreatedDidWebvh {
  /** The new DID. */
  did: string;
  /** The `did.jsonl` contents: one entry and a newline. Host it at {@link didWebvhToUrl} of the DID. */
  log: Uint8Array;
}

/**
 * Create a new did:webvh DID for an Ed25519 key, with its log (spec 3.6.1,
 * "Create (Register)"). The port of Python's `vouch.did_webvh.create_log`.
 *
 * The log has one entry. Its parameters are `method` `did:webvh:1.0`, the
 * SCID, `updateKeys` (the key's Multikey) and `portable: false`. Its state is
 * a DID document that lists the same key as `<did>#key-1`, with the DID as its
 * controller, under `authentication` and `assertionMethod`, so credentials a
 * Signer makes with the key for the DID verify against it. The entry is signed
 * with the key (`eddsa-jcs-2022`), and the finished log is checked with
 * {@link verifyDidWebvhLog} before it is returned.
 *
 * The same key, domain, path and `now` always give the same DID and the same
 * bytes, in every language. Updating the log later (new keys, pre-rotation,
 * deactivation) is done with the DIF did:webvh tools.
 *
 * @param key An Ed25519 private KeyObject, or a private Ed25519 JWK (object or
 *   JSON text).
 * @param domain Where the log is hosted: `example.com`, or `example.com:8443`
 *   with a port. It follows the did:webvh domain rules (two or more labels,
 *   ASCII `xn--` form, no IP address, not `localhost`).
 * @param path Optional path segments, as a list (`['dids', 'issuer']`) or a
 *   string (`'dids/issuer'`). Without one the log goes under `/.well-known/`.
 * @param now The entry's versionTime (a Date or a protocol-time string, cut to
 *   whole seconds); the current time when omitted.
 * @throws DidWebvhError the domain or path breaks a did:webvh rule.
 * @throws TypeError an argument has the wrong type.
 * @throws RangeError the key is not a usable Ed25519 private key.
 * @throws ProtocolTimeError `now` is not a valid time.
 */
export function createDidWebvhLog(
  key: DidWebvhCreateKey,
  domain: string,
  path?: string | string[] | null,
  now?: Date | string
): CreatedDidWebvh {
  const location = didLocation(domain, path);
  const privateKey = ed25519PrivateKey(key);
  const x = (crypto.createPublicKey(privateKey).export({ format: 'jwk' }) as { x: string }).x;
  const updateKey = encodeEd25519Public(new Uint8Array(Buffer.from(x, 'base64url')));
  const ns = resolveNowNs(now);
  let seconds = ns / NS_PER_SECOND;
  if (ns < 0n && ns % NS_PER_SECOND !== 0n) seconds -= 1n; // whole seconds, rounded down
  const versionTime = new Date(Number(seconds) * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');

  const template = `${DID_WEBVH_PREFIX}${SCID_PLACEHOLDER}:${location}`;
  const scid = jcsHash(firstEntry(template, SCID_PLACEHOLDER, updateKey, versionTime));
  const did = `${DID_WEBVH_PREFIX}${scid}:${location}`;
  const entry = firstEntry(did, scid, updateKey, versionTime);
  entry.versionId = '1-' + jcsHash(entry);
  const proof: Obj = {
    type: PROOF_TYPE,
    cryptosuite: CRYPTOSUITE,
    verificationMethod: `did:key:${updateKey}#${updateKey}`,
    created: versionTime,
    proofPurpose: PROOF_PURPOSE,
  };
  const signature = crypto.sign(null, hashData(entry, proof), privateKey);
  if (signature.length !== 64) throw new RangeError('the signing key gave no Ed25519 signature');
  proof.proofValue = 'z' + b58encode(new Uint8Array(signature));
  entry.proof = [proof];
  const log = new TextEncoder().encode(JSON.stringify(entry) + '\n');
  verifyDidWebvhLog(did, log, { now: versionTime });
  return { did, log };
}
