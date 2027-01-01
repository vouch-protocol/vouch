/**
 * Vouch Protocol Verifier (TypeScript).
 *
 * Verifies W3C Verifiable Credentials with Data Integrity proofs
 * (eddsa-jcs-2022, and the post-quantum proof set) via
 * `Verifier.verify(credential, ...)`, the one-line `verify(credential)` and
 * `verifier.checkVouchCredential(credential)` (Specification §8).
 *
 * Every rule runs in the Rust core (`core.ts`), the same code every Vouch
 * Protocol SDK runs: the credential's shape, the trusted issuers and roots,
 * the delegation chain, the proofs, the status lists and the replay key.
 * This module does the host's part, in two phases the core plans:
 *
 *   1. the core checks everything that needs nothing fetched (shape, proofs'
 *      own fields, and for a delegation chain its size, trusted start and
 *      links). A refusal here means nothing is fetched at all;
 *   2. the keys: the caller's trusted keys and key resolver, and the DID
 *      documents (did:web) or verified logs (did:webvh) the core names;
 *   3. the core decides with them; only once every signature has verified
 *      does it name the status lists to fetch, and then decides again with
 *      the lists in hand;
 *   4. the replay store: an accepted short-lived credential is marked used.
 *
 * A verdict of "valid" always means a signature was checked. When the key
 * cannot be found the answer is "not valid" ("no key to check the signature
 * with"). Checking only the structure and dates of a credential is a
 * separate, plainly named call: {@link Verifier.checkStructureOnly}.
 */

import * as crypto from 'crypto';

import { core, coreJson, coreMessage, toJsonText, WholeNumberError } from './core';
import { CRYPTOSUITE_ID, ed25519PublicKeyFromRaw, ed25519RawPublicKey, isStrictEd25519PublicKeyObject } from './data-integrity';
import { DEFAULT_WEBVH_RECORD, DID_WEBVH_ACCEPT, DidWebvhError, isDidWebvh, resolveDidWebvhForVerifier, type DidLogFetcher, type VersionRecord } from './did-webvh';
import { UnusableDocumentError, fetchDidWebDocument } from './did-resolve';
import {
  decode as decodeMultikey,
  encodeEd25519Public,
  encodeMLDSAPublic,
  encodeSLHDSA128Public,
  mldsaAlgorithmOfLength,
} from './multikey';
import { requiresPostQuantum } from './pq-defaults';
import { parseKeyJson } from './key-json';
import { nestingTooDeep, parsePyJson } from './pycompat';
import { MemoryReplayStore, replayExpiryMs, type ReplayStore } from './replay';
import type { JsonFetcher } from './safe-fetch';
import {
  MAX_DOCUMENT_VALUES,
  MAX_JSON_DEPTH,
  MAX_LIST_VALUES,
  safeFetchBytes,
  safeFetchJson,
  DEFAULT_FETCH_MAX_BYTES,
} from './safe-fetch';
import { MAX_STATUS_LIST_BYTES } from './status-list';
import { checkClockSkew, parseProtocolTimeNs, resolveNowNs } from './timefmt';
import { normalizeRoot } from './trusted-roots';
import {
  ATTR_ACTION,
  ATTR_CREDENTIAL_ID,
  ATTR_DID,
  ATTR_PROOF,
  observe,
  proofSuite,
  showableAction,
  showableText,
  telemetryEnabled,
} from './telemetry';
import { codeFor, helpFor } from './help';
import type { CredentialPassport, VerifyOutcome, JWKKey, VerifierConfig } from './types';
import type { DelegationLink, Intent, VouchCredential } from './vc';
import {
  detectRenamedFields,
  ISSUER_RENAMED,
  MLDSA_RENAMED,
  refuseRenamed,
  RESULT_RENAMED,
  TRUSTED_ROOT_RENAMED,
} from './renamed';

/** A public key in any form `Verifier.verify` accepts. */
export type PublicKeyInput = crypto.KeyObject | string | Record<string, unknown>;

/**
 * Who you trust to start a delegation chain: one DID, a list of DIDs, or a
 * `{did: key}` map. A bare domain means its did:web, so `yourcompany.com` is
 * `did:web:yourcompany.com`. An empty list or map trusts nobody.
 */
export type TrustedRoot = string | string[] | Record<string, PublicKeyInput>;

/** Every vouchVersion this codebase has issued. */
export const SUPPORTED_VOUCH_VERSIONS: readonly string[] = ['1.0'];
/** Largest encoded delegation chain (compact JSON, UTF-8) a verifier looks at. */
export const MAX_CHAIN_BYTES = 1024 * 1024;

/** The refusal when the issuer's key cannot be established. */
export const REASON_NO_KEY = 'no key to check the signature with';
/**
 * The refusal when a chained credential arrives and no trusted roots are known.
 * A refusal names the chain's starting point in place of "<root DID>" (see
 * {@link untrustedRootReason}).
 */
export const REASON_UNTRUSTED_START =
  "the chain's starting point is not trusted: run `vouch trust <root DID>`";
/** The refusal when the chain starts somewhere the trusted roots do not name. */
export const REASON_START_NOT_LISTED =
  "the chain's starting point is not trusted: run `vouch trust <root DID>` " +
  '(it is not one of the trusted roots)';
const ROOT_PLACEHOLDER = '<root DID>';
// A DID shown as it is in a refusal: plain characters only, and not too long.
const SHOWABLE_DID = /^did:[a-z0-9]+:[A-Za-z0-9._:%-]{1,200}$/;

/**
 * A DID read from a file or a call, for a message or the log. One with characters no DID needs is not repeated: it
 * could change the screen, the log, or a command someone pastes.
 */
export function shownDid(did: unknown): string {
  return showableDid(did) ? did : 'a DID with unusual characters (not shown)';
}

/** Whether `did` can stand in a log line as it is. */
export function showableDid(did: unknown): did is string {
  return typeof did === 'string' && SHOWABLE_DID.test(did);
}

/**
 * The refusal for a delegation chain whose starting point is not trusted. It
 * names the chain's starting point (the first grant's issuer) in the
 * `vouch trust` command that trusts it, when that is a DID made of plain
 * characters; otherwise it says `<root DID>`.
 *
 * @param root the issuer of the chain's first link, as the credential states it
 * @param rootsGiven true when trusted roots were known but did not name it
 */
export function untrustedRootReason(root: unknown, rootsGiven: boolean): string {
  const template = rootsGiven ? REASON_START_NOT_LISTED : REASON_UNTRUSTED_START;
  return showableDid(root)
    ? template.replace(ROOT_PLACEHOLDER, root)
    : template;
}

export const REASON_BUDGET = 'verifier_budget_exceeded';
/**
 * The refusal when the caller pins the issuer's public key, the credential
 * carries a post-quantum proof, and no ML-DSA key was given.
 */
export const MISSING_MLDSA_KEY =
  'missing ML-DSA key: this credential carries an ML-DSA post-quantum proof; ' +
  "pass options.mldsaPublicKey or publish the key in the issuer's DID document " +
  '(a did:key encodes only the Ed25519 key)';

/** Options for verification. Every one is optional. */
export interface VerifyOptions {
  /** Resolves the Ed25519 key of a delegation grant issuer by DID. did:key always resolves offline. */
  keyResolver?: (did: string) => PublicKeyInput | null | undefined | Promise<PublicKeyInput | null | undefined>;
  /**
   * Resolves the ML-DSA key (raw bytes of any level, or a "u" Multikey) of
   * the issuer or of a delegation grant issuer. A did:key names only its
   * Ed25519 key, so a did:key issuer's ML-DSA key comes from here, from
   * `mldsaPublicKey`, or from a pin in the policy file.
   */
  mldsaKeyResolver?: (
    did: string
  ) => Uint8Array | string | null | undefined | Promise<Uint8Array | string | null | undefined>;
  /**
   * Resolves the SLH-DSA-SHA2-128s key (32 bytes or a Multikey) of the issuer
   * or of a delegation grant issuer, as `mldsaKeyResolver` does for
   * ML-DSA. Its key checks an `slhdsa128-jcs-2024` proof the credential
   * carries. To require that proof of the issuer, pass `slhdsa128PublicKey`
   * or name the suite in `requireSuites`.
   */
  slhdsa128KeyResolver?: (
    did: string
  ) => Uint8Array | string | null | undefined | Promise<Uint8Array | string | null | undefined>;
  /**
   * Who you trust to start a delegation chain: one DID, a list of DIDs (a
   * bare domain means its did:web, so `yourcompany.com` is
   * `did:web:yourcompany.com`; a did:webvh root is always the exact DID), or a
   * `{did: key}` map whose keys are also used for those issuers. When
   * omitted there are none: a credential carrying a chain is then refused; a
   * credential with no chain needs none. An empty list or map trusts nobody.
   * The same name in every Vouch Protocol SDK.
   */
  trustedRoot?: TrustedRoot;
  /** Evaluation time (default: now). A Date, or a protocol-time string with an offset. */
  now?: Date | string;
  /**
   * The issuer's ML-DSA public key (raw bytes: 1312 for ML-DSA-44, 1952 for
   * ML-DSA-65; or a "u" Multikey string). Needed to verify a post-quantum
   * proof; supplying it also requires one, even with `requirePostQuantum:
   * false`.
   */
  mldsaPublicKey?: Uint8Array | string;
  /**
   * The issuer's SLH-DSA-SHA2-128s public key (raw 32 bytes or a Multikey
   * string). Needed to verify an SLH-DSA proof when the issuer's DID document
   * does not publish it; supplying it also requires that proof.
   */
  slhdsa128PublicKey?: Uint8Array | string;
  /**
   * Require the post-quantum proof on the credential and on every delegation
   * grant (default true). `false` accepts a credential or grant with the
   * Ed25519 proof alone, unless the issuer's ML-DSA key is known (given,
   * looked up, pinned, or published in its DID document): a known key always
   * requires its proof.
   */
  requirePostQuantum?: boolean;
  /**
   * Cryptosuite names the credential's proofs must include, from
   * `eddsa-jcs-2022`, `mldsa44-jcs-2024`, `mldsa65-jcs-2024` and `slhdsa128-jcs-2024`. A
   * credential without one of them is refused. The Ed25519 proof is always
   * required.
   */
  requireSuites?: string[];
  /** When given, intent.resource must equal it. */
  expectedResource?: string;
  /** Fetch did:web DID documents and did:webvh logs for keys (default true). */
  allowDidResolution?: boolean;
  /** Fetcher for did:web DID documents (default: https only, no redirects, 10 s, 1 MiB). */
  fetchDidDocument?: JsonFetcher;
  /**
   * Fetcher for did:webvh logs, returning the raw `did.jsonl` bytes (default:
   * https only, no redirects, 10 s, 1 MiB; for `checkVouchCredential`, the
   * verifier's own `fetchDidLog` when it has one). The log is verified in full
   * either way and its latest state is the DID document. A state read over the
   * default fetch is reused for up to five minutes (never longer than the log's
   * ttl); logs from a fetcher of your own are checked every time.
   */
  fetchDidLog?: DidLogFetcher;
  /**
   * The record of the highest version seen of each did:webvh issuer, so a log
   * served later rolled back or forked is refused. By default the
   * process-wide {@link DEFAULT_WEBVH_RECORD} (for `checkVouchCredential`, the
   * verifier's own setting); pass your own (anything with `get` and `put`, a
   * shared store for several servers) or `false` to keep none. Every
   * did:webvh trusted root is pinned in a record that can pin, so it is never
   * forgotten.
   */
  didWebvhRecord?: VersionRecord | boolean | null;
  /** Check credentialStatus when present (default true). Off means a revoked credential still verifies. */
  checkStatus?: boolean;
  /** Fetcher for status list credentials (default: https only, no redirects, 10 s, 5 MiB). */
  fetchStatusList?: JsonFetcher;
  /**
   * Where accepted short-lived credentials are remembered, so each one is
   * accepted once (a credential valid for longer than the replay window is
   * shown many times and not tracked). On by default: `verify()` and the
   * static `Verifier.verify` share one in-memory store, and each `Verifier`
   * instance keeps its own. Pass a shared store (for example Redis) when
   * several servers verify, or `false` to turn replay protection off.
   */
  replayStore?: ReplayStore | false | null;
  /** The most links a delegation chain may have. There is no fixed depth limit. */
  maxDepth?: number;
  /**
   * Single use applies to credentials valid for at most this many seconds
   * (default 12 hours), so the store never keeps an entry longer. A credential
   * with a longer window (a badge, a certificate) is meant to be shown many
   * times: it is neither tracked nor refused.
   */
  maxReplayWindowSeconds?: number;
  /**
   * The most time one verification may spend fetching DID documents and status
   * lists, in milliseconds (default 20 000). Each fetch also has its own
   * 10 second deadline.
   */
  maxFetchMs?: number;
  /**
   * A did:key issuer is accepted only when the caller pinned or listed it:
   * its key was handed over, `keyResolver` or a trusted key names it, it is
   * one of the trusted roots, or its delegation chain starts at one. Naming
   * trusted roots does not lift the rule for anyone else. Anyone can make a
   * did:key, so this is on by default. A host that decides issuer trust
   * itself (the guard) turns it off with `false`.
   */
  requirePinnedDidKey?: boolean;
  /**
   * With trusted roots named, refuse a credential that carries no delegation
   * chain unless a root issued it (default true), so leaving the chain off
   * never steps outside a grant. A host that applies its own chain rule (the
   * guard) turns it off.
   */
  chainRequiredOutsideRoots?: boolean;
  /**
   * The text of a revoked list (the file `vouch revoke` keeps): what it names
   * is refused, and so is everything when the text is not such a list. A guard
   * reads the list of its own policy.
   */
  revokedList?: string;
  /**
   * Check the credential as a delegation grant on its own (for example a
   * root grant a host publishes), which may leave `intent.target` out.
   * Default false: the credential is the one presented to act on and must
   * name its target. Set it only where the caller knows it holds a grant;
   * never decide it from the credential itself.
   */
  asGrant?: boolean;
}

/** Default longest validity window accepted with a replay store: 12 hours. */
export const DEFAULT_MAX_REPLAY_WINDOW_SECONDS = 12 * 3600;
/** Default total fetch time for one verification. */
export const DEFAULT_MAX_FETCH_MS = 20_000;
const PER_FETCH_MS = 10_000;

// (No refusal for long windows: a credential valid for longer than the replay
// window is not tracked, since long-lived credentials are meant to be shown
// many times.)
/** The refusal for a credential presented a second time. */
export const REASON_REPLAYED = 'this credential was already used';
/** The refusal for a credential past its end (the core's words). */
export const REASON_EXPIRED = 'the credential expired';
/** The refusal when the public key given is not the key a did:key issuer encodes (or the DID does not decode). */
export const REASON_KEY_NOT_DID_KEY = "the public key given is not the did:key issuer's key";

type Obj = Record<string, unknown>;

function asObj(v: unknown): Obj | null {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : null;
}

/** The store `verify()` and the static `Verifier.verify` share by default. */
const MODULE_REPLAY_STORE = new MemoryReplayStore();

/** The in-memory replay store `verify()` and the static `Verifier.verify` use by default. */
export function defaultReplayStore(): ReplayStore {
  return MODULE_REPLAY_STORE;
}

/**
 * The store a call uses: undefined or null means the default, `false` turns
 * replay protection off, and anything else must be a replay store.
 *
 * @throws TypeError any other value (so `0`, `""` or a typo never turns it off).
 */
export function chooseReplayStore(given: unknown, fallback: ReplayStore = MODULE_REPLAY_STORE): ReplayStore | false {
  if (given === undefined || given === null) return fallback;
  if (given === false) return false;
  if (typeof given === 'object' && typeof (given as ReplayStore).checkAndMark === 'function') {
    return given as ReplayStore;
  }
  throw new TypeError('replayStore must be a replay store, or false to turn replay protection off');
}

/** The refusal from {@link rememberOnce} when a credential's validity window cannot be read. */

/** The refusal from {@link rememberOnce} when a credential's validity window cannot be read. */
export const REASON_WINDOW_MALFORMED = 'validity window is malformed';

/** What a host keeps in its replay store for a credential (the core's answer). */
interface ReplayIdentity {
  key: string;
  /** Seconds since the epoch until which the key is kept. */
  expiresAt: number;
  /** False for a credential valid longer than the replay window: never tracked. */
  singleUse: boolean;
}

/** The replay key and keep-until of a credential, from the core. */
export function replayIdentity(
  credential: Record<string, unknown>,
  nowNs: bigint,
  clockSkew: number,
  maxReplayWindowSeconds: number = DEFAULT_MAX_REPLAY_WINDOW_SECONDS
): ReplayIdentity {
  return coreJson<ReplayIdentity>(core().replayIdentity, {
    credential,
    now: nsToProtocolTime(nowNs),
    clockSkewSeconds: clockSkew,
    maxReplayWindowSeconds,
  });
}

/**
 * Milliseconds since the epoch until which a marked credential is kept: the
 * core's answer, and never before validUntil plus the largest clock skew any
 * verifier may allow (120 seconds). So the time is the same with every
 * version of the core this SDK runs on.
 *
 * @throws when the credential has no readable validUntil.
 */
export function keepUntilMs(replay: ReplayIdentity, credential: Record<string, unknown>): number {
  const fromCore = Math.floor(replay.expiresAt * 1000) + 1;
  if (!Number.isFinite(fromCore)) throw new TypeError('the core gave no keep-until time');
  return Math.max(fromCore, replayExpiryMs(credential.validUntil as string, 0));
}

/**
 * Mark a key in a store at `nowMs`: null when it was the first use, else the
 * refusal. A store keeps a key until its credential ends (plus the largest
 * skew, {@link keepUntilMs}), so its answer counts only up to then: `ended` is
 * asked once more after it, and its refusal (or null) is the answer.
 */
async function markOnce(
  store: ReplayStore,
  replay: ReplayIdentity,
  credential: Record<string, unknown>,
  nowMs: number,
  ended: () => string | null
): Promise<string | null> {
  if (!replay.singleUse) return null;
  let first: boolean;
  try {
    first = await store.checkAndMark(replay.key, keepUntilMs(replay, credential), nowMs);
  } catch {
    return 'the replay store could not answer';
  }
  if (!first) return REASON_REPLAYED;
  return ended();
}

/**
 * The earliest of a document's validUntil and every proof's `expires`, in
 * nanoseconds since the epoch. Null when it has neither, which only a document
 * that may leave validUntil out can have (`needValidUntil` false). Throws when
 * a time cannot be read, or when validUntil is needed and missing.
 */
function earliestEndNs(held: Record<string, unknown>, needValidUntil: boolean): bigint | null {
  const proofs = (Array.isArray(held.proof) ? held.proof : [held.proof]) as Array<Record<string, unknown>>;
  const times = [
    ...(needValidUntil || 'validUntil' in held ? [held.validUntil] : []),
    ...proofs.filter((proof) => proof && typeof proof === 'object' && 'expires' in proof).map((proof) => proof.expires),
  ];
  if (times.length === 0) return null;
  return times.map((time) => parseProtocolTimeNs(time)).reduce((a, b) => (b < a ? b : a));
}

/**
 * For each status list a decision used (`url -> list`), the last moment it
 * still counts, in nanoseconds since the epoch: its validUntil or the
 * `expires` of a proof on it, the earliest, plus the clock skew (the core's
 * rule). A list with neither is left out. One whose time cannot be read counts
 * as ended already (0).
 */
export function statusEnds(lists: Record<string, unknown>, clockSkewSeconds: number): Map<string, bigint> {
  const skew = BigInt(checkClockSkew(clockSkewSeconds)) * 1_000_000_000n;
  const ends = new Map<string, bigint>();
  for (const [url, list] of Object.entries(lists)) {
    try {
      const first = earliestEndNs(list as Record<string, unknown>, false);
      if (first !== null) ends.set(url, first + skew);
    } catch {
      ends.set(url, 0n);
    }
  }
  return ends;
}

/**
 * The core's refusal once a status list in `ends` (`url -> last moment it
 * counts`, in nanoseconds) no longer counts at `nowNs`: `status_unavailable`
 * for one of the credential's own lists, otherwise
 * `delegation_status_unavailable` (a grant's list). Null while every one still
 * counts.
 */
export function statusRefusal(credential: Record<string, unknown>, ends: Map<string, bigint>, nowNs: bigint): string | null {
  const ended = [...ends].filter(([, end]) => nowNs > end).map(([url]) => url);
  if (ended.length === 0) return null;
  const status = credential.credentialStatus;
  const own = (Array.isArray(status) ? status : [status])
    .map((entry) => (entry && typeof entry === 'object' ? (entry as Record<string, unknown>).statusListCredential : undefined))
    .filter((url): url is string => typeof url === 'string');
  return ended.some((url) => own.includes(url)) ? 'status_unavailable' : 'delegation_status_unavailable';
}

/**
 * Whether a credential that has verified has ended by `nowNs`: its own
 * validUntil, that of any grant in its delegation chain, or the `expires` of a
 * proof on one of them, plus the clock skew, is past. One that cannot be read
 * counts as ended.
 */
export function hasEnded(credential: Record<string, unknown>, nowNs: bigint, clockSkewSeconds: number): boolean {
  const latest = nowNs - BigInt(checkClockSkew(clockSkewSeconds)) * 1_000_000_000n;
  try {
    const grants = chainLinks(credential).map((link) => link.parentCredential as Record<string, unknown>);
    return [credential, ...grants].some((held) => {
      const end = earliestEndNs(held, true);
      return end === null || end < latest;
    });
  } catch {
    return true;
  }
}

/**
 * Mark a credential that has passed every other check as used, for flows that
 * verify it in several steps (a fleet chain, an identity chain), with the
 * verifier's rules: the same key, and single use only for a window of 12 hours
 * or less. The steps before this one take time, so the clock is read again,
 * before and after the store answers: a credential that has ended meanwhile is
 * refused, remembered or not (`false` remembers nothing). Its own end, the end
 * of every grant above it, and the end of every proof count. Null when it may
 * be accepted, otherwise the refusal.
 */
export async function rememberOnce(
  store: ReplayStore | false,
  credential: Record<string, unknown>,
  issuer: string,
  clockSkew: number
): Promise<string | null> {
  void issuer; // the core reads the issuer from the credential itself
  const ended = (): string | null => (hasEnded(credential, resolveNowNs(), clockSkew) ? REASON_EXPIRED : null);
  if (ended()) return REASON_EXPIRED;
  if (!store) return null;
  let replay: ReplayIdentity;
  const nowNs = resolveNowNs();
  try {
    replay = replayIdentity(credential, nowNs, clockSkew);
  } catch {
    return REASON_WINDOW_MALFORMED;
  }
  return markOnce(store, replay, credential, Number(nowNs / 1_000_000n), ended);
}

function refuse(error: string, answer?: unknown): VerifyOutcome {
  const out: VerifyOutcome = detectRenamedFields({ valid: false, passport: null, reason: error }, RESULT_RENAMED);
  // A budget refusal names the limit reached ("size" or "depth").
  const { limit, cause, revokedEntry, windowTime } = (answer && typeof answer === 'object' ? answer : {}) as {
    limit?: unknown;
    cause?: unknown;
    revokedEntry?: unknown;
    windowTime?: unknown;
  };
  if (typeof limit === 'string') out.limit = limit;
  // Which proof a grant or a status list was refused over.
  if (typeof cause === 'string') out.cause = cause;
  // The signed time of a window refusal, only when its signature holds.
  if (typeof windowTime === 'string') out.windowTime = windowTime;
  // What the server's own revoked list names.
  if (typeof revokedEntry === 'string') out.revokedEntry = revokedEntry;
  // What to do next: fixed text from the table, never built from the credential.
  const help = helpFor(error);
  if (help !== undefined) out.help = help;
  const code = codeFor(error);
  if (code !== undefined) out.code = code;
  return out;
}

/**
 * A time in nanoseconds since the epoch as a protocol time with nine
 * fraction digits (the core reads it to the microsecond, as the reference
 * does).
 */
function nsToProtocolTime(ns: bigint): string {
  const second = ns >= 0n ? ns / 1_000_000_000n : -((-ns + 999_999_999n) / 1_000_000_000n);
  const fraction = ns - second * 1_000_000_000n;
  const whole = new Date(Number(second) * 1000).toISOString().slice(0, 19);
  return `${whole}.${fraction.toString().padStart(9, '0')}Z`;
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/** One total deadline for every fetch a verification makes. */
class FetchBudget {
  private readonly deadline: number;

  constructor(maxMs: number) {
    if (!Number.isFinite(maxMs) || maxMs <= 0) throw new TypeError('maxFetchMs must be a positive number');
    this.deadline = Date.now() + maxMs;
  }

  remaining(): number {
    return Math.min(PER_FETCH_MS, this.deadline - Date.now());
  }

  /** Wrap a fetcher so it never runs past the budget. */
  wrap(fetcher: JsonFetcher | undefined, maxBytes: number, maxValues: number, framed = false): JsonFetcher {
    return async (url: string) => {
      const left = this.remaining();
      if (left <= 0) {
        // A fetcher may want to know: a guard says so in its log.
        (fetcher as { notAskedFor?: (url: string) => void } | undefined)?.notAskedFor?.(url);
        throw new Error('the fetch time for this verification is used up');
      }
      if (!fetcher) return safeFetchJson(url, { timeoutMs: left, maxBytes, maxValues, framed });
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        return await Promise.race([
          fetcher(url),
          new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error('the fetch took too long')), left);
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    };
  }

  /** Wrap a did:webvh log fetcher (raw bytes) so it never runs past the budget. */
  wrapBytes(fetcher: DidLogFetcher | undefined, maxBytes: number): DidLogFetcher {
    return async (url: string) => {
      const left = this.remaining();
      if (left <= 0) throw new Error('the fetch time for this verification is used up');
      if (!fetcher) return safeFetchBytes(url, { timeoutMs: left, maxBytes, accept: DID_WEBVH_ACCEPT, framed: true });
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        return await Promise.race([
          fetcher(url),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error('the fetch took too long')), left);
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    };
  }
}

/**
 * The did:webvh version record one verification uses: the process-wide
 * {@link DEFAULT_WEBVH_RECORD} for undefined, null or true, no record for
 * false, else the caller's own (anything with `get` and `put`).
 *
 * @throws TypeError `choice` is none of these.
 */
function webvhRecord(choice: unknown): VersionRecord | null {
  if (choice === undefined || choice === null || choice === true) return DEFAULT_WEBVH_RECORD;
  if (choice === false) return null;
  const o = choice as Partial<VersionRecord> | null;
  if (
    (typeof choice === 'object' || typeof choice === 'function') &&
    typeof o?.get === 'function' &&
    typeof o?.put === 'function'
  ) {
    return choice as VersionRecord;
  }
  throw new TypeError('didWebvhRecord must have get and put methods, or be false');
}

/**
 * The caller's did:webvh log fetcher, or undefined.
 *
 * @throws TypeError `fetcher` is not a function.
 */
function logFetcher(fetcher: unknown): DidLogFetcher | undefined {
  if (fetcher === undefined || fetcher === null) return undefined;
  if (typeof fetcher !== 'function') {
    throw new TypeError('fetchDidLog must be a function that takes a URL and returns bytes');
  }
  return fetcher as DidLogFetcher;
}

/** How one verification reads did:webvh logs. */
interface WebvhSettings {
  /** The record of the highest version seen, or null for none. */
  record: VersionRecord | null;
  /** The caller's log fetcher; undefined means the built-in HTTPS fetch. */
  fetchLog: DidLogFetcher | undefined;
}

/**
 * Finds a signer's keys for one verification: the caller's trusted keys, then
 * the caller's resolver, then the DID itself (did:key offline, did:web through
 * its DID document, did:webvh through the latest state of its verified log).
 *
 * Fetching DID documents shares the verification's time budget: once it is
 * spent, a DID that still needs fetching has no key. A did:webvh log is
 * checked against the settings' version record and fetched with the caller's
 * fetcher when one is given.
/**
 * True for the methods whose keys come from a fetched DID document: did:web
 * and did:webvh. Each prefix keeps its trailing colon, so a did:webvh DID never
 * takes the did:web path.
 */
function hasDidDocument(did: string): boolean {
  return did.startsWith('did:web:') || isDidWebvh(did);
}

/** A key the caller supplied, as the core reads keys: a Multikey, or "unusable". */
const UNUSABLE_KEY = 'unusable';

export function keyText(supplied: PublicKeyInput): unknown {
  // A Multikey or a JWK (object or text) goes to the core as it is, which
  // reads it as the reference does; a key object goes as its Multikey.
  if (typeof supplied === 'string') return supplied;
  if (supplied instanceof crypto.KeyObject) {
    const key = coerceEd25519PublicKey(supplied);
    const raw = key ? ed25519RawPublicKey(key) : null;
    return raw ? encodeEd25519Public(raw) : UNUSABLE_KEY;
  }
  return supplied && typeof supplied === 'object' ? supplied : UNUSABLE_KEY;
}

export function slhdsaText(key: Uint8Array | string): string {
  if (key instanceof Uint8Array) return key.length === 32 ? encodeSLHDSA128Public(key) : UNUSABLE_KEY;
  return typeof key === 'string' ? key : UNUSABLE_KEY;
}

export function mldsaText(key: Uint8Array | string): string {
  if (key instanceof Uint8Array) {
    return mldsaAlgorithmOfLength(key.length) !== undefined ? encodeMLDSAPublic(key) : UNUSABLE_KEY;
  }
  return typeof key === 'string' ? key : UNUSABLE_KEY;
}

/**
 * Gathers what the core needs to know a signer's keys: the caller's trusted
 * keys, then the caller's resolver, then (for did:web and did:webvh) the DID
 * document or the latest state of the verified log. A did:key needs nothing:
 * the core reads its key from the DID.
 *
 * Fetching DID documents shares the verification's time budget: once it is
 * spent, a DID that still needs fetching has no key. A did:webvh log is
 * checked against the settings' version record and fetched with the caller's
 * fetcher when one is given.
 */
class KeySource {
  readonly trusted: Map<string, PublicKeyInput>;
  private readonly documents = new Map<string, Promise<Obj | null>>();
  private readonly fetchDoc: JsonFetcher;
  private readonly fetchLog: DidLogFetcher;

  constructor(
    trusted: Map<string, PublicKeyInput> | null,
    private readonly resolver: VerifyOptions['keyResolver'],
    private readonly mlResolver: VerifyOptions['mldsaKeyResolver'],
    readonly allowResolution: boolean,
    fetchDidDocument: JsonFetcher | undefined,
    private readonly budget: FetchBudget,
    private readonly webvh: WebvhSettings,
    private readonly slhResolver?: VerifyOptions['slhdsa128KeyResolver']
  ) {
    this.trusted = new Map(trusted ?? []);
    this.fetchDoc = budget.wrap(fetchDidDocument, DEFAULT_FETCH_MAX_BYTES, MAX_DOCUMENT_VALUES);
    this.fetchLog = budget.wrapBytes(webvh.fetchLog, DEFAULT_FETCH_MAX_BYTES);
  }

  /**
   * Keep the did:webvh trusted roots in the version record for good, when
   * the record can pin (see `MemoryVersionRecord.pin`).
   */
  async pinRoots(rootDids: string[] | null): Promise<void> {
    const record = this.webvh.record;
    if (!record || typeof record.pin !== 'function') return;
    for (const did of rootDids ?? []) {
      if (typeof did === 'string' && isDidWebvh(did)) await record.pin(did);
    }
  }

  /**
   * The DID document of a did:web DID as received (the core refuses one that
   * names another DID), or the latest state of a did:webvh DID's verified log
   * (see `standIn` for a log that was refused). Null when it cannot be found, or when the
   * fetch time is spent.
   */
  document(did: string): Promise<Obj | null> {
    let doc = this.documents.get(did);
    if (!doc) {
      const remaining = this.budget.remaining();
      if (remaining <= 0) return Promise.resolve(null);
      const found = isDidWebvh(did)
        ? resolveDidWebvhForVerifier(did, {
            timeoutMs: remaining,
            record: this.webvh.record,
            fetch: this.fetchLog,
            keep: this.webvh.fetchLog === undefined,
          }).then((resolution) => resolution.document)
        : fetchDidWebDocument(did, this.fetchDoc);
      doc = found
        .then((d) => (d as Obj | null) ?? null)
        .catch(standIn);
      this.documents.set(did, doc);
    }
    return doc;
  }

  /**
   * The keys the caller supplied for these DIDs (`{did: Multikey or
   * "unusable"}`): the trusted map first, else the resolver's answer. A DID
   * with no answer is left out, so the core looks at the DID itself.
   */
  async supplied(dids: string[]): Promise<Record<string, unknown>> {
    const out: Record<string, unknown> = {};
    for (const did of new Set(dids)) {
      let given: PublicKeyInput | null | undefined;
      if (this.trusted.has(did)) {
        given = this.trusted.get(did);
      } else if (this.resolver) {
        try {
          given = await this.resolver(did);
        } catch {
          given = null;
        }
      }
      if (given !== null && given !== undefined) out[did] = keyText(given);
    }
    return out;
  }

  /** The ML-DSA keys the caller's resolver gives for these DIDs. */
  async mldsa(dids: string[]): Promise<Record<string, string>> {
    const out: Record<string, string> = {};
    if (!this.mlResolver) return out;
    for (const did of new Set(dids)) {
      let ml: Uint8Array | string | null | undefined = null;
      try {
        ml = await this.mlResolver(did);
      } catch {
        // A lookup that failed refuses: the requirement stands with no
        // usable key, never dropped.
        out[did] = UNUSABLE_KEY;
        continue;
      }
      if (ml !== null && ml !== undefined) out[did] = mldsaText(ml);
    }
    return out;
  }

  /** The SLH-DSA keys the caller's resolver gives for these DIDs. */
  async slhdsa128(dids: string[]): Promise<Record<string, string>> {
    const out: Record<string, string> = {};
    if (!this.slhResolver) return out;
    for (const did of new Set(dids)) {
      let slh: Uint8Array | string | null | undefined = null;
      try {
        slh = await this.slhResolver(did);
      } catch {
        // A lookup that failed refuses: the requirement stands with no
        // usable key, never dropped.
        out[did] = UNUSABLE_KEY;
        continue;
      }
      if (slh !== null && slh !== undefined) out[did] = slhdsaText(slh);
    }
    return out;
  }

  /**
   * The documents of the DIDs the core asked for, that were found, leaving
   * out those already in `have`. A DID whose Ed25519 key was pinned is
   * fetched too: the post-quantum keys its document publishes stay required.
   */
  async fetchDocuments(dids: string[], have: Record<string, unknown>): Promise<Record<string, Obj>> {
    const out: Record<string, Obj> = {};
    if (!this.allowResolution) return out;
    for (const did of dids) {
      if (did in have || !hasDidDocument(did)) continue;
      const doc = await this.document(did);
      if (doc) out[did] = doc;
    }
    return out;
  }
}

/**
 * What is handed to the core for a document that could not be used: null when
 * the fetch failed. An answer that is no document, or a did:webvh log that was
 * refused, is an empty document, and a deactivated DID says so. The core
 * refuses both, whatever keys are pinned.
 */
function standIn(error: unknown): Obj | null {
  if (error instanceof DidWebvhError) {
    if (error.code === 'deactivated') return { deactivated: true };
    return ['invalidDid', 'unsupported', 'tooLarge'].includes(error.code) ? {} : null;
  }
  return error instanceof UnusableDocumentError ? {} : null;
}

/**
 * Accept a KeyObject, a Multikey string, or a JWK (object or JSON text). Every
 * form is checked with the strict Ed25519 rules: a key that is not canonical,
 * not on the curve or of small order is refused (null).
 */
function coerceEd25519PublicKey(publicKey: PublicKeyInput): crypto.KeyObject | null {
  if (publicKey instanceof crypto.KeyObject) {
    return isStrictEd25519PublicKeyObject(publicKey)
      ? publicKey.type === 'public'
        ? publicKey
        : crypto.createPublicKey(publicKey)
      : null;
  }
  if (typeof publicKey === 'string' && publicKey.startsWith('z')) {
    try {
      const { algorithm, rawKey } = decodeMultikey(publicKey);
      return algorithm === 'Ed25519' ? ed25519PublicKeyFromRaw(rawKey) : null;
    } catch {
      return null;
    }
  }
  let jwk: Obj | null = null;
  if (typeof publicKey === 'string') {
    try {
      jwk = asObj(JSON.parse(publicKey));
    } catch {
      return null;
    }
  } else {
    jwk = asObj(publicKey);
  }
  if (jwk && jwk.kty === 'OKP' && jwk.crv === 'Ed25519' && typeof jwk.x === 'string') {
    const x = jwk.x;
    if (!/^[A-Za-z0-9_-]+$/.test(x)) return null;
    const raw = new Uint8Array(Buffer.from(x, 'base64url'));
    if (Buffer.from(raw).toString('base64url') !== x) return null;
    try {
      return ed25519PublicKeyFromRaw(raw);
    } catch {
      return null;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Reading a credential's shape
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Reading a credential
// ---------------------------------------------------------------------------

function parseCredential(credential: unknown): Obj | null {
  if (typeof credential === 'string') {
    if (nestingTooDeep(credential, MAX_JSON_DEPTH)) return null;
    try {
      // Readers differ on which copy of a repeated member wins, so text that
      // names a member twice is not a credential.
      parsePyJson(credential, { uniqueMembers: true, maxDepth: MAX_JSON_DEPTH + 1 });
      return asObj(JSON.parse(credential));
    } catch {
      return null;
    }
  }
  return asObj(credential);
}

/**
 * The credential when it is plain JSON (what the core reads, and what has a
 * JCS form to sign): null when it holds a number that is not finite, text
 * that is not valid Unicode, a value JSON cannot carry, or nests too deeply.
 * A credential given as an object is null too when it holds a whole number
 * outside the 64-bit range: JSON.parse kept only a rounded double of it. One
 * given as text (`fromText`) goes to the core as that text, which reads every
 * number exactly.
 */
function plainJson(cred: Obj, fromText = false): Obj | null {
  try {
    if (nestingTooDeep(toJsonText(cred, !fromText), MAX_JSON_DEPTH)) return null;
    return cred;
  } catch {
    return null;
  }
}

function chainLinks(cred: Obj): Obj[] {
  const subject = asObj(cred.credentialSubject);
  const chain = subject ? subject.delegationChain : undefined;
  return Array.isArray(chain) ? (chain.map(asObj).filter((l) => l !== null) as Obj[]) : [];
}

function issuerDid(credential: Obj): string | null {
  let issuer = credential.issuer;
  const o = asObj(issuer);
  if (o) issuer = o.id;
  return typeof issuer === 'string' && issuer.startsWith('did:') && issuer.length > 4 ? issuer : null;
}

/**
 * A trusted root read as a `{did: key}` map: its `[did, key]` pairs. A `Map`
 * and any other object that is not a list are maps. Null when it is a list
 * of DIDs instead: one DID as text, an array, a `Set`, or anything else you
 * can walk with `for...of`. Python reads the same values the same way.
 *
 * @throws TypeError it is neither (a number, true or false, a function), or a
 *   `Map` has a key that is not text.
 */
export function rootMapEntries(roots: unknown): Array<[string, PublicKeyInput]> | null {
  if (typeof roots === 'string') return null;
  if (typeof roots !== 'object' || roots === null) {
    throw new TypeError('trustedRoot must be a {did: key} map or a list of DIDs');
  }
  if (roots instanceof Map) {
    const pairs: Array<[string, PublicKeyInput]> = [];
    for (const [did, key] of roots) {
      if (typeof did !== 'string') throw new TypeError('trustedRoot keys must be DIDs (strings)');
      pairs.push([did, key as PublicKeyInput]);
    }
    return pairs;
  }
  if (typeof (roots as { [Symbol.iterator]?: unknown })[Symbol.iterator] === 'function') return null;
  return Object.entries(roots as Record<string, PublicKeyInput>);
}

/**
 * `{did: key}` -> [keys, dids]; `[did, ...]` / `did` -> [empty, dids]; undefined -> [empty, null].
 * A bare domain means its did:web identifier. A `Map` is a map and a `Set` is
 * a list, as {@link rootMapEntries} reads them.
 *
 * @throws TypeError the value is not a map or a list of strings.
 * @throws TrustedRootError an entry is not a DID or a domain name.
 */
export function resolveRoots(roots: TrustedRoot | undefined | null): [Map<string, PublicKeyInput>, string[] | null] {
  // Only the roots the caller names count: a verifier never reads the
  // environment or a personal list.
  if (roots === undefined || roots === null) return [new Map(), null];
  const pairs = rootMapEntries(roots);
  if (pairs !== null) {
    const keys = new Map<string, PublicKeyInput>();
    for (const [did, key] of pairs) keys.set(normalizeRoot(did), key);
    return [keys, [...keys.keys()]];
  }
  const dids: string[] = [];
  for (const did of typeof roots === 'string' ? [roots] : (roots as Iterable<unknown>)) {
    if (typeof did !== 'string') throw new TypeError('trustedRoot must be a list of DIDs (strings)');
    dids.push(normalizeRoot(did));
  }
  return [new Map(), dids];
}

// ---------------------------------------------------------------------------
// The verifier
// ---------------------------------------------------------------------------

/** Options for {@link Verifier.checkStructureOnly}. */
export interface StructureOnlyOptions {
  now?: Date | string;
  clockSkewSeconds?: number;
  expectedResource?: string;
}

/**
 * Checks credentials: the signature, the time window, the delegation chain, revocation status and replay.
 *
 * @example
 * ```ts
 * import { AgentIdentity, Verifier } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const credential = await agent.sign({
 *   intent: { action: 'read', target: 'reports-api', resource: 'reports/q3' },
 * });
 * const result = await Verifier.verify(credential, agent.publicKeyJwk);
 * console.log(result.valid, result.passport?.issuer === agent.did); // true true
 * ```
 */
export class Verifier {
  private trustedKeys: Map<string, crypto.KeyObject>;
  /** Trusted starting points the config named without a key: each key is found from its DID. */
  private readonly trustedRootDids: string[] = [];
  /** True when the config named a trusted root, even as an empty list or map: that trusts no starting point. */
  private readonly rootGiven: boolean;
  private clockSkew: number;
  /** This verifier's did:webvh version record setting (undefined: the default record). */
  private readonly didWebvhRecord: VersionRecord | boolean | undefined;
  /** This verifier's did:webvh log fetcher (undefined: the built-in HTTPS fetch). */
  private readonly fetchDidLog: DidLogFetcher | undefined;
  /** This verifier's own replay store (on by default). */
  readonly replayStore: ReplayStore;

  /**
   * @param config.trustedRoot Who this verifier trusts to start a delegation
   *   chain: one DID, a list of DIDs, or a map of DIDs (or bare domains,
   *   short for their did:web) to their public keys. The keys of a map are
   *   used for those issuers. A DID given without a key may start a chain,
   *   and its key is found from the DID. An empty list or map trusts nobody.
   * @param config.clockSkewSeconds 0 to 120 (default 30).
   * @param config.didWebvhRecord The record of the highest version seen of
   *   each did:webvh issuer: by default {@link DEFAULT_WEBVH_RECORD}, or your
   *   own (anything with `get` and `put`), or `false` for none. A call's own
   *   `didWebvhRecord` option replaces it for that call.
   * @param config.fetchDidLog Optional `url -> bytes` that gets did:webvh logs
   *   instead of the built-in HTTPS fetch (a local copy, your own cache). The
   *   log is checked in full either way.
   * @throws ProtocolTimeError the clock skew is outside 0 to 120 seconds.
   * @throws TypeError `didWebvhRecord` or `fetchDidLog` is not usable.
   */
  constructor(config: VerifierConfig = {}) {
    refuseRenamed(config, TRUSTED_ROOT_RENAMED);
    refuseRenamed(config, MLDSA_RENAMED);
    const root = config.trustedRoot;
    this.trustedKeys = new Map();
    this.rootGiven = root !== undefined && root !== null;
    this.clockSkew = checkClockSkew(config.clockSkewSeconds ?? 30);
    webvhRecord(config.didWebvhRecord); // a bad choice fails here, not per credential
    this.didWebvhRecord = config.didWebvhRecord ?? undefined;
    this.fetchDidLog = logFetcher(config.fetchDidLog);
    this.replayStore = new MemoryReplayStore();

    // A value is read as resolveRoots reads it: a map (a Map too), or a list
    // (a Set too).
    const pairs = root !== undefined && root !== null ? rootMapEntries(root) : undefined;
    if (pairs === null) {
      // One DID or a list names starting points only: each key is found
      // from its DID.
      this.trustedRootDids.push(...(resolveRoots(root as TrustedRoot)[1] ?? []));
    } else if (pairs) {
      for (const [did, key] of pairs) {
        this.addTrustedRoot(did, key as string | JWKKey | Record<string, unknown>);
      }
    }
  }

  /** Add a trusted DID (or bare domain) and its public key. */
  addTrustedRoot(did: string, publicKey: string | JWKKey | Record<string, unknown>): void {
    const jwk = typeof publicKey === 'string' ? parseKeyJson(publicKey) : publicKey;
    const key = coerceEd25519PublicKey(jwk as Record<string, unknown>);
    if (!key) throw new Error('Invalid trusted root key: not a usable Ed25519 public key');
    this.trustedKeys.set(normalizeRoot(did), key);
  }

  /**
   * Check a credential's shape and dates WITHOUT checking any signature.
   *
   * This never says who made the credential: anyone can write one that
   * passes. Use it to reject junk early or to show a credential, never to
   * trust one. It returns no passport.
   */
  static checkStructureOnly(
    credential: VouchCredential | Record<string, unknown> | string,
    opts: StructureOnlyOptions = {}
  ): VerifyOutcome {
    const nowNs = resolveNowNs(opts.now);
    const skew = checkClockSkew(opts.clockSkewSeconds ?? 30);
    const cred = parseCredential(credential);
    if (!cred) return refuse('the credential is not a JSON object');
    let problem: string | null;
    try {
      problem = coreJson<{ problem: string | null }>(core().checkStructureOnly, {
        // Text goes to the core as that text, which reads every number exactly.
        credential: typeof credential === 'string' ? credential : cred,
        now: nsToProtocolTime(nowNs),
        clockSkewSeconds: skew,
        expectedResource: opts.expectedResource,
      }).problem;
    } catch {
      problem = 'the credential is malformed';
    }
    return problem === null ? detectRenamedFields({ valid: true, passport: null }, RESULT_RENAMED) : refuse(problem);
  }

  /**
   * Verify a W3C Vouch Credential (Specification §8.1). A "valid" answer
   * always means the credential's proof was checked:
   *
   *   1. Parse the credential and check its shape.
   *   2. For a delegation chain: refuse one larger than 1 MiB, require
   *      trusted starting points, and require every grant to be bound to the
   *      grant before it, before any signature is checked.
   *   3. Verify the delegation chain (Specification §9.3), from the trusted
   *      root down. Each grant issuer's key is looked up only after the grant
   *      before it, which names that issuer, has verified.
   *   4. Find the issuer's key: `publicKey` when given; otherwise the issuer's
   *      did:key, or the key its did:web document (or the latest state of its
   *      verified did:webvh log) lists under assertionMethod for the
   *      verificationMethod the proof names. No key means "not valid".
   *      For a chained credential this happens only after the whole chain has
   *      verified.
   *   5. Verify the proofs. The Ed25519 proof (eddsa-jcs-2022) is always
   *      needed, and every proof the credential carries must verify: the
   *      ML-DSA proof (mldsa44-jcs-2024 or mldsa65-jcs-2024, checked only
   *      with a key of its own level) and the SLH-DSA proof
   *      (slhdsa128-jcs-2024) too, when they are there. A key the caller
   *      supplies or the issuer's DID document publishes for ML-DSA or
   *      SLH-DSA makes that proof required, always. `requirePostQuantum`
   *      (true by default) needs one of the two, and `requireSuites` names
   *      the ones needed. mldsa87-jcs-2024 is refused: the W3C draft does
   *      not define it yet.
   *   6. Check credentialStatus, when present (unless `checkStatus: false`).
   *   7. With a `replayStore`, accept the credential only once.
   *
   * @param credential A Vouch Credential object OR a JSON-encoded string.
   * @param publicKey The issuer's Ed25519 key (KeyObject, JWK string or
   *   object, or Multikey string), for offline verification. When omitted the
   *   key is found as in step 4.
   * @param clockSkewSeconds Allowed clock drift, 0 to 120 (default 30).
   * @throws ProtocolTimeError `now` or the skew is not acceptable.
   * @throws TypeError / TrustedRootError `trustedRoot` is malformed.
   */
  static async verify(
    credential: VouchCredential | Record<string, unknown> | string,
    publicKey?: PublicKeyInput,
    clockSkewSeconds: number = 30,
    options: VerifyOptions = {}
  ): Promise<VerifyOutcome> {
    return verifyOnClock(credential, publicKey, clockSkewSeconds, options, []);
  }

  /**
   * Verify a W3C Vouch Credential, finding the issuer's key from this
   * verifier's trusted roots, did:key, or the issuer's did:web or did:webvh
   * document, using the verificationMethod each proof names.
   *
   * The chain's trusted starting points are `options.trustedRoot`, else this
   * verifier's trusted roots. The proofs are checked as {@link Verifier.verify} checks them:
   * the Ed25519 proof always, and the ML-DSA and SLH-DSA proofs when the
   * credential carries them or a key for them is known. A credential with the
   * Ed25519 proof alone is refused unless `requirePostQuantum: false`.
   */
  async checkVouchCredential(
    credential: VouchCredential | Record<string, unknown> | string,
    options: VerifyOptions = {}
  ): Promise<VerifyOutcome> {
    return this.checkKeepingListEnds(credential, options);
  }

  /**
   * @internal For the identity chain only. What `checkVouchCredential`
   * answers. `listEnds`, when given, is filled with the last moment each
   * status list used still counts, so the chain can judge them again later.
   */
  async checkKeepingListEnds(
    credential: VouchCredential | Record<string, unknown> | string,
    options: VerifyOptions = {},
    listEnds?: Map<string, bigint>
  ): Promise<VerifyOutcome> {
    // Checked first, before the credential is read.
    refuseRenamed(options, TRUSTED_ROOT_RENAMED);
    refuseRenamed(options, MLDSA_RENAMED);
    let roots: TrustedRoot | null | undefined = options.trustedRoot;
    const nowNs = resolveNowNs(options.now);
    if (roots === undefined && (this.rootGiven || this.trustedKeys.size > 0)) {
      roots = [...new Set([...this.trustedKeys.keys(), ...this.trustedRootDids])];
    }
    const choice = options.didWebvhRecord ?? this.didWebvhRecord;
    const webvh: WebvhSettings = {
      record: webvhRecord(choice),
      fetchLog: logFetcher(options.fetchDidLog) ?? this.fetchDidLog,
    };
    const budget = new FetchBudget(options.maxFetchMs ?? DEFAULT_MAX_FETCH_MS);
    return verifyCredential(credential, {
      explicitKey: undefined,
      options,
      source: new KeySource(
        this.trustedKeys,
        options.keyResolver,
        options.mldsaKeyResolver,
        options.allowDidResolution ?? true,
        options.fetchDidDocument,
        budget,
        webvh,
        options.slhdsa128KeyResolver
      ),
      budget,
      replayStore: chooseReplayStore(options.replayStore, this.replayStore),
      trustedRoot: roots,
      // The trusted roots go to the core as such.
      callersByName: [],
      nowNs,
      skew: this.clockSkew,
      listEnds,
    });
  }
}

/**
 * The context {@link Verifier.verify} checks a credential in. With `clock`,
 * every date in the check is read from it, and `options.now` is not used: a
 * guard hands over its own clock this way. `listEnds`, when given, is filled
 * with the last moment each status list used still counts ({@link
 * statusEnds}), so a caller with more steps to run (the guard) can judge them
 * again later.
 */
function staticContext(
  publicKey: PublicKeyInput | undefined,
  clockSkewSeconds: number,
  options: VerifyOptions,
  callersByName: readonly string[],
  clock?: () => bigint,
  listEnds?: Map<string, bigint>
): VerifyContext {
  // Checked first, before the credential is read.
  refuseRenamed(options, TRUSTED_ROOT_RENAMED);
  refuseRenamed(options, MLDSA_RENAMED);
  const trustedRoot = options.trustedRoot;
  const nowNs = clock ? clock() : resolveNowNs(options.now);
  const skew = checkClockSkew(clockSkewSeconds);
  const webvh: WebvhSettings = {
    record: webvhRecord(options.didWebvhRecord),
    fetchLog: logFetcher(options.fetchDidLog),
  };
  const budget = new FetchBudget(options.maxFetchMs ?? DEFAULT_MAX_FETCH_MS);
  return {
    explicitKey: publicKey,
    options,
    source: new KeySource(
      null,
      options.keyResolver,
      options.mldsaKeyResolver,
      options.allowDidResolution ?? true,
      options.fetchDidDocument,
      budget,
      webvh,
      options.slhdsa128KeyResolver
    ),
    budget,
    replayStore: chooseReplayStore(options.replayStore, MODULE_REPLAY_STORE),
    trustedRoot,
    callersByName,
    nowNs,
    clock,
    skew,
    listEnds,
  };
}

/**
 * {@link Verifier.verify}, with the callers the server names one by one (its
 * policy's, a role's; none with an empty list), and an optional `clock` and
 * `listEnds` (see {@link staticContext}). The names have no default, so no
 * guard can forget them.
 */
export async function verifyOnClock(
  credential: VouchCredential | Record<string, unknown> | string,
  publicKey: PublicKeyInput | undefined,
  clockSkewSeconds: number,
  options: VerifyOptions,
  callersByName: readonly string[],
  clock?: () => bigint,
  listEnds?: Map<string, bigint>
): Promise<VerifyOutcome> {
  return verifyCredential(
    credential,
    staticContext(publicKey, clockSkewSeconds, options, callersByName, clock, listEnds)
  );
}

/**
 * {@link verifyOnClock} with no `vouch.verify` span, for the guard. The
 * guard's own span reports the outcome, and a call it refuses must not leave
 * a child span that shows the action, credential id or issuer as written.
 * Internal: not exported from the package.
 */
export async function verifyWithoutSpan(
  credential: VouchCredential | Record<string, unknown> | string,
  publicKey: PublicKeyInput | undefined,
  clockSkewSeconds: number,
  options: VerifyOptions,
  callersByName: readonly string[],
  clock?: () => bigint,
  listEnds?: Map<string, bigint>,
  underPinnedCard = false
): Promise<VerifyOutcome> {
  const ctx = staticContext(publicKey, clockSkewSeconds, options, callersByName, clock, listEnds);
  return verifyCredentialCore(credential, { ...ctx, underPinnedCard });
}

interface VerifyContext {
  explicitKey: PublicKeyInput | undefined;
  options: VerifyOptions;
  source: KeySource;
  budget: FetchBudget;
  replayStore: ReplayStore | false;
  trustedRoot: TrustedRoot | null | undefined;
  /** The callers the server names one by one: what it says of such a DID holds for that one agent. */
  callersByName: readonly string[];
  nowNs: bigint;
  /** Where every date in the check is read, when the caller gave a clock. */
  clock?: () => bigint;
  skew: number;
  /** Filled with the end of each status list used, when given. */
  listEnds?: Map<string, bigint>;
  /** A guard's own: the call's chain starts with a job card whose owner it pins with the ML-DSA key the card names. */
  underPinnedCard?: boolean;
}

/** The core's verdict (see `decide_json` in core/vouch-core/src/decision.rs). */
interface CoreDecision {
  valid: boolean;
  reason: string | null;
  passport: Obj | null;
  replay: ReplayIdentity | null;
  issuerKey: string | null;
  issuerMldsaKey?: string | null;
  oneSignature?: string[];
  mldsaNotChecked?: string[];
}

/** The ML-DSA key each answer's proof held under. */
const MLDSA_KEYS = new WeakMap<VerifyOutcome, string>();

/**
 * @internal For the guard only: the ML-DSA key (a "u" Multikey) the credential
 * of `outcome` verified under, when it carried an ML-DSA proof.
 */
export function issuerMldsaKeyOf(outcome: VerifyOutcome): string | undefined {
  return MLDSA_KEYS.get(outcome);
}

/** Who a verified call was checked for on Ed25519 alone, and whose ML-DSA proof was not checked. */
export interface OnEd25519 {
  oneSignature: string[];
  mldsaNotChecked: string[];
}

const ON_ED25519 = new WeakMap<VerifyOutcome, OnEd25519>();

/** @internal For the guard only: see {@link OnEd25519}. */
export function onEd25519Of(outcome: VerifyOutcome): OnEd25519 {
  return ON_ED25519.get(outcome) ?? { oneSignature: [], mldsaNotChecked: [] };
}

interface CorePlan {
  refusal: string | null;
  dids: string[];
  statusLists: string[];
  truncated: boolean;
}

/** A core error that is a verdict, not a caller mistake. */
function errorVerdict(error: unknown): string | null {
  const message = coreMessage(error);
  if (message.includes('missing_mldsa_key')) return MISSING_MLDSA_KEY;
  if (message.startsWith('json:')) return 'the credential is malformed (Error)';
  // A document read with JSON.parse that holds a whole number outside the
  // 64-bit range (toJsonText refuses it before the core is asked).
  if (error instanceof WholeNumberError) {
    return 'the credential is malformed (Error)';
  }
  return null;
}

/**
 * Ask the core. A post-quantum credential with no ML-DSA key handed over
 * is a refusal; any other error is the caller's settings.
 *
 * @throws TypeError the request's settings are not acceptable.
 */
function ask<T>(fn: (request: string) => string, request: Obj): T | string {
  try {
    return coreJson<T>(fn, request);
  } catch (error) {
    const verdict = errorVerdict(error);
    if (verdict !== null) return verdict;
    throw new TypeError(coreMessage(error));
  }
}

interface ChainInputs {
  reason: string | null;
  /** The core's answer behind `reason`, when it refused a grant above. */
  answer?: unknown;
  /** The core could not read the request (`reason` is then its error verdict). */
  unreadable: boolean;
  supplied: Record<string, unknown>;
  mldsaKeys: Record<string, string>;
  slhdsa128Keys: Record<string, string>;
  documents: Record<string, Obj>;
}

/**
 * The keys of a delegation chain's grant issuers, found from the trusted
 * root down: before a grant issuer's resolver is asked or its DID document
 * fetched, the core checks every grant above it (`throughLink`), so a DID
 * that no verified grant named is never looked up. `reason` is the core's
 * refusal of a grant above, or null when every issuer was looked up (the
 * whole chain is then still to be checked with these inputs).
 */
async function chainInputs(
  request: Obj,
  signers: string[],
  source: KeySource,
  wantsDocument: (did: string) => boolean
): Promise<ChainInputs> {
  const inputs: ChainInputs = {
    reason: null,
    unreadable: false,
    supplied: {},
    mldsaKeys: {},
    slhdsa128Keys: {},
    documents: {},
  };
  const seen = new Set<string>();
  for (let i = 0; i < signers.length; i++) {
    const did = signers[i];
    if (seen.has(did)) continue;
    if (i > 0) {
      const probe = ask<{ reason: string | null }>(core().verifyDelegationChainRequest, {
        ...request,
        resolvedKeys: inputs.supplied,
        mldsaKeys: inputs.mldsaKeys,
        slhdsa128Keys: inputs.slhdsa128Keys,
        documents: inputs.documents,
        throughLink: i,
      });
      if (typeof probe === 'string') return { ...inputs, reason: probe, unreadable: true };
      if (probe.reason !== null) return { ...inputs, reason: probe.reason, answer: probe };
    }
    seen.add(did);
    Object.assign(inputs.supplied, await source.supplied([did]));
    Object.assign(inputs.mldsaKeys, await source.mldsa([did]));
    Object.assign(inputs.slhdsa128Keys, await source.slhdsa128([did]));
    if (wantsDocument(did)) Object.assign(inputs.documents, await source.fetchDocuments([did], inputs.documents));
  }
  return inputs;
}

/** The refusal for a did:key issuer the caller neither pinned nor listed (the same words in every SDK). */
export const REASON_UNPINNED_DID_KEY =
  'the issuer is a did:key that was not pinned or listed: pass its key, or list its DID in the trusted roots';

/**
 * {@link verifyCredentialCore}, inside a `vouch.verify` span when telemetry is
 * on: the decision and its fixed reason; the issuer, action, credential id and
 * proof suite only when valid.
 */
async function verifyCredential(credential: unknown, ctx: VerifyContext): Promise<VerifyOutcome> {
  if (!telemetryEnabled()) return verifyCredentialCore(credential, ctx);
  return observe('vouch.verify', 'verify', {}, async (op) => {
    const result = await verifyCredentialCore(credential, ctx);
    op.decision(result.valid, result.reason);
    const passport = result.valid ? result.passport : null;
    if (passport) {
      op.set(ATTR_DID, showableText(passport.issuer || undefined, '<did>'));
      op.set(ATTR_ACTION, showableAction(passport.action));
      op.set(ATTR_CREDENTIAL_ID, showableText(passport.credentialId, '<credential>'));
      op.set(ATTR_PROOF, proofSuite(passport.rawCredential));
    }
    return result;
  });
}

async function verifyCredentialCore(credential: unknown, ctx: VerifyContext): Promise<VerifyOutcome> {
  const { options, source, nowNs, skew } = ctx;
  // Finding keys and lists takes time, so each decision after one, and the mark
  // in the replay store, reads the time again from the clock. When the caller
  // fixed the time, every decision and the mark use it. The one exception is
  // the check right after the replay store answers: a shared store forgets a
  // key in real time, so there the time this check has taken, rounded up to the
  // microsecond, is added to the fixed time. A credential that ends while it is
  // being checked is refused, and so is one whose status list stops counting
  // meanwhile.
  const started = performance.now();
  const fixed = !ctx.clock && options.now !== undefined && options.now !== null;
  const later = ctx.clock ?? ((): bigint => (fixed ? nowNs : resolveNowNs()));
  // The core reads a time to the microsecond.
  const afterStore = (): bigint =>
    fixed ? (nowNs / 1000n) * 1000n + BigInt(Math.ceil((performance.now() - started) * 1000)) * 1000n : later();
  const parsed = parseCredential(credential);
  if (!parsed) return refuse('the credential is not a JSON object');
  const cred = plainJson(parsed, typeof credential === 'string');
  if (!cred) return refuse('the credential is malformed (Error)');

  // Caller configuration is checked first, so a bad setting is an error
  // whatever the credential holds (and whether or not a store is in use).
  const maxWindow = options.maxReplayWindowSeconds;
  if (maxWindow !== undefined && (typeof maxWindow !== 'number' || !Number.isInteger(maxWindow) || maxWindow < 1)) {
    throw new TypeError('maxReplayWindowSeconds must be a positive whole number of seconds');
  }
  const [rootKeys, rootDids] = resolveRoots(ctx.trustedRoot);
  for (const [did, key] of rootKeys) if (!source.trusted.has(did)) source.trusted.set(did, key);
  await source.pinRoots(rootDids);

  const request: Obj = {
    // A credential received as text goes to the core as that text, so the
    // core's one strict reader decides on the bytes the issuer signed (a
    // number JSON.parse would round, or a member named twice, is refused).
    credential: typeof credential === 'string' ? credential : cred,
    now: nsToProtocolTime(nowNs),
    clockSkewSeconds: skew,
    requirePostQuantum: requiresPostQuantum(options.requirePostQuantum),
    checkStatus: options.checkStatus !== false,
    maxReplayWindowSeconds: maxWindow ?? DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
    callersByName: ctx.callersByName,
  };
  if (rootDids !== null) {
    request.trustedRoot = rootDids;
    if (options.chainRequiredOutsideRoots === false) request.chainRequiredOutsideRoots = false;
  }
  if (options.expectedResource !== undefined) request.expectedResource = options.expectedResource;
  if (options.maxDepth !== undefined) request.maxDepth = options.maxDepth;
  const explicit = ctx.explicitKey !== undefined && ctx.explicitKey !== null;
  if (explicit) request.publicKey = keyText(ctx.explicitKey!);
  if (options.mldsaPublicKey !== undefined) request.mldsaPublicKey = mldsaText(options.mldsaPublicKey);
  if (options.slhdsa128PublicKey !== undefined) {
    request.slhdsa128PublicKey = slhdsaText(options.slhdsa128PublicKey);
  }
  if (options.requireSuites !== undefined && options.requireSuites.length > 0) {
    request.requireSuites = options.requireSuites;
  }
  if (options.asGrant === true) request.credentialRole = 'grant';
  // A guard that pins the owner of the call's job card: an agent below the
  // card whose ML-DSA key is not known is checked on Ed25519.
  if (ctx.underPinnedCard) request.mldsaMayBeUncheckedUnderCard = true;

  // 1. Everything that needs nothing fetched.
  const plan = ask<CorePlan>(core().verifyInputsNeeded, { ...request, phase: 'documents' });
  if (typeof plan === 'string') return refuse(plan);
  if (plan.refusal !== null) return refuse(plan.refusal, plan);

  // 2. The keys, from the trusted root down: first the grant issuers of the
  // delegation chain, and the chain is verified with them; only then the
  // credential issuer's own, so a DID no trusted party named is never looked
  // up or fetched.
  const issuer = issuerDid(cred)!;
  const signers = chainLinks(cred)
    .map((link) => link.issuer)
    .filter((d): d is string => typeof d === 'string');
  const found = await chainInputs(request, signers, source, (did) => plan.dids.includes(did));
  if (found.reason !== null) return refuse(found.reason, found.answer);
  const { supplied, mldsaKeys, slhdsa128Keys, documents } = found;
  if (signers.length > 0) {
    const chain = ask<{ reason: string | null }>(core().verifyDelegationChainRequest, {
      ...request,
      resolvedKeys: supplied,
      mldsaKeys,
      slhdsa128Keys,
      documents,
    });
    if (typeof chain === 'string') return refuse(chain);
    if (chain.reason !== null) return refuse(chain.reason, chain);
  }
  if (!explicit) Object.assign(supplied, await source.supplied([issuer].filter((d) => !(d in supplied))));
  Object.assign(mldsaKeys, await source.mldsa([issuer].filter((d) => !(d in mldsaKeys))));
  Object.assign(slhdsa128Keys, await source.slhdsa128([issuer].filter((d) => !(d in slhdsa128Keys))));
  Object.assign(documents, await source.fetchDocuments([issuer].filter((d) => plan.dids.includes(d)), documents));
  request.resolvedKeys = supplied;
  request.mldsaKeys = mldsaKeys;
  request.slhdsa128Keys = slhdsa128Keys;
  request.documents = documents;

  // 3. The decision, without status first: status lists are fetched only
  // for a credential whose signatures and chain have verified.
  let decision = ask<CoreDecision>(core().verifyDecision, {
    ...request,
    now: nsToProtocolTime(later()),
    checkStatus: false,
    ...(options.revokedList !== undefined && { revokedList: options.revokedList }),
  });
  if (typeof decision === 'string') return refuse(decision);
  if (!decision.valid) return refuse(decision.reason ?? 'the credential did not verify', decision);
  if (
    options.requirePinnedDidKey !== false &&
    issuer.startsWith('did:key:') &&
    !explicit &&
    // Named roots lift the rule only for a root itself, or for an issuer a
    // root's delegation chain vouches for; a parent grant named by digest
    // alone proves nothing.
    signers.length === 0 &&
    (rootDids === null || !rootDids.includes(issuer)) &&
    !(issuer in supplied)
  ) {
    return refuse(REASON_UNPINNED_DID_KEY);
  }
  let ends = new Map<string, bigint>();
  if (request.checkStatus) {
    const lists = ask<CorePlan>(core().verifyInputsNeeded, { ...request, phase: 'statusLists' });
    if (typeof lists === 'string') return refuse(lists);
    if (lists.refusal !== null) return refuse(lists.refusal, lists);
    if (lists.statusLists.length > 0) {
      const fetchStatusList = ctx.budget.wrap(options.fetchStatusList, MAX_STATUS_LIST_BYTES, MAX_LIST_VALUES, true);
      const statusLists: Record<string, unknown> = {};
      for (const url of lists.statusLists) {
        try {
          statusLists[url] = await fetchStatusList(url);
        } catch {
          // A list that cannot be fetched is left out: status_unavailable.
        }
      }
      // A list may be signed with another key of its issuer than the one the
      // credential used: the issuer's DID documents are then needed too. A
      // document is fetched even when the Ed25519 key was pinned or handed
      // over, so a post-quantum key it publishes is required on its lists.
      Object.assign(documents, await source.fetchDocuments([issuer, ...signers], documents));
      const now = nsToProtocolTime(later());
      decision = ask<CoreDecision>(core().verifyDecision, { ...request, now, documents, statusLists });
      if (typeof decision === 'string') return refuse(decision);
      if (!decision.valid) return refuse(decision.reason ?? 'the credential did not verify', decision);
      ends = statusEnds(statusLists, skew);
      for (const [url, end] of ends) ctx.listEnds?.set(url, end);
    }
  }

  // 4. Accept each short-lived credential once.
  if (ctx.replayStore && decision.replay) {
    // A status list counts only up to its own end, too.
    const refusal = await markOnce(ctx.replayStore, decision.replay, cred, Number(later() / 1_000_000n), () => {
      const at = afterStore();
      return hasEnded(cred, at, skew) ? REASON_EXPIRED : statusRefusal(cred, ends, at);
    });
    if (refusal !== null) return refuse(refusal);
  }
  const outcome = detectRenamedFields(
    {
      valid: true,
      passport: toPassport(decision.passport!, cred),
      issuerKey: decision.issuerKey ?? undefined,
    },
    RESULT_RENAMED
  );
  if (decision.issuerMldsaKey) MLDSA_KEYS.set(outcome, decision.issuerMldsaKey);
  if (decision.oneSignature) {
    ON_ED25519.set(outcome, { oneSignature: decision.oneSignature, mldsaNotChecked: decision.mldsaNotChecked ?? [] });
  }
  return outcome;
}

/** The core's passport, with the SDK's convenience fields. */
function toPassport(p: Obj, cred: Obj): CredentialPassport {
  const intent = p.intent as Intent;
  const until = Date.parse(p.validUntil as string);
  const issuer = p.issuer as string;
  const chain = ((p.delegationChain as Obj[]) ?? []).map(
    (link) =>
      ({
        issuer: link.issuer,
        subject: link.subject,
        intent: link.intent,
        validFrom: link.validFrom,
        validUntil: link.validUntil,
        parentProofValue: link.parentProofValue,
      }) as unknown as DelegationLink
  );
  const passport: CredentialPassport = {
    sub: p.sub as string,
    issuer,
    validFrom: p.validFrom as string,
    validUntil: p.validUntil as string,
    credentialId: p.credentialId as string,
    intent,
    action: intent.action,
    target: intent.target,
    resource: intent.resource,
    isExpired: Number.isNaN(until) ? false : until < Date.now(),
    reputationScore: typeof p.reputationScore === 'number' ? p.reputationScore : undefined,
    delegationChain: chain,
    rawCredential: cred as unknown as VouchCredential,
    ...(typeof p.parentGrantDigest === 'string' ? { parentGrantDigest: p.parentGrantDigest } : {}),
    ...(typeof p.keyNamedBy === 'string' ? { keyNamedBy: p.keyNamedBy } : {}),
  };
  return detectRenamedFields(passport, ISSUER_RENAMED);
}

// ---------------------------------------------------------------------------
// One-line verification
// ---------------------------------------------------------------------------

/**
 * Verify a Vouch Credential in one line (the receiving-side counterpart to
 * {@link sign}).
 *
 * ```ts
 * const { valid } = await verify(credential);                   // did:key / did:web / did:webvh issuers
 * const r = await verify(credential, key, { trustedRoot: 'did:web:yourcompany.com' });
 * ```
 *
 * With a `publicKey`, verifies offline against that key. Without one, the
 * issuer's key is found from its DID: a did:key offline, a did:web through its
 * DID document, a did:webvh through its verified log. Every option of
 * {@link Verifier.verify} is forwarded (`mldsaPublicKey`, `trustedRoot`,
 * `checkStatus`, `replayStore`, ...).
 *
 * The Ed25519 proof is always needed. The ML-DSA and SLH-DSA proofs must
 * verify too when the credential carries them, and each is required when you
 * give its key (`mldsaPublicKey`, `slhdsa128PublicKey`) or the issuer's DID
 * document publishes it. Post-quantum by default: a credential with the
 * Ed25519 proof alone is refused unless `requirePostQuantum: false`. A
 * did:key names only its Ed25519 key, so give a did:key issuer's ML-DSA key
 * (`mldsaPublicKey`, `mldsaKeyResolver`) or pin it in the policy file. Under a
 * grant that names the agent's key, the root's key is enough.
 *
 * The answer reads the same under both of its names: `valid` and `reason`
 * (the same in every Vouch Protocol SDK).
 *
 * @example
 * ```ts
 * import { AgentIdentity, verify } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const credential = await agent.sign({
 *   intent: { action: 'read', target: 'reports-api', resource: 'reports/q3' },
 * });
 * // A did:key names only the Ed25519 key, so give the ML-DSA key too.
 * const result = await verify(credential, agent.publicKeyJwk, {
 *   mldsaPublicKey: agent.signer.publicKeyMLDSA(),
 * });
 * console.log(result.valid); // true
 * ```
 */
export async function verify(
  credential: VouchCredential | Record<string, unknown> | string,
  publicKey?: PublicKeyInput,
  opts?: { clockSkewSeconds?: number } & VerifyOptions
): Promise<VerifyOutcome> {
  const { clockSkewSeconds, ...rest } = opts ?? {};
  return Verifier.verify(credential, publicKey, clockSkewSeconds ?? 30, rest);
}

// ---------------------------------------------------------------------------
// Delegation chain verification (Specification 9.3)
// ---------------------------------------------------------------------------
/** The proof value a link binds to its parent (eddsa-jcs-2022 member of a proof set). */
export function parentProofBinding(grant: Obj): string {
  const proof = grant.proof;
  if (Array.isArray(proof)) {
    for (const p of proof) {
      const o = asObj(p);
      if (o && o.cryptosuite === CRYPTOSUITE_ID) return typeof o.proofValue === 'string' ? o.proofValue : '';
    }
    for (const p of proof) {
      const o = asObj(p);
      if (o && typeof o.proofValue === 'string' && o.proofValue) return o.proofValue;
    }
    return '';
  }
  const o = asObj(proof);
  return o && typeof o.proofValue === 'string' ? o.proofValue : '';
}

/**
 * Verify a credential's embedded `delegationChain`. Resolves to null when the
 * chain is valid (or absent), otherwise a stable reason code. A faithful port
 * of `vouch.verifier.verify_delegation_chain`, run in the core; the shared vectors in
 * test-vectors/delegation-chain are the contract.
 *
 * First, before any signature is checked:
 *
 * - the credential's own binding fields: a present delegationChain is a list
 *   (null, {}, "", 0 or false is malformed), a present parentGrantDigest is a
 *   string, and the credential does not carry a digest together with a
 *   non-empty delegationChain (`bindingFieldsProblem`) -> malformed_delegation
 * - the chain is a list of links, encoded no larger than 1 MiB (and no longer
 *   than `maxDepth` links when given; there is no fixed depth limit)
 *   -> verifier_budget_exceeded
 * - trusted starting points are known: `trustedRoot` -> untrusted_principal
 * - every link names an issuer and a subject, each link's issuer is the
 *   previous link's subject, the last subject is the credential's issuer
 *   -> delegation_subject_issuer_mismatch, and the first issuer is a trusted
 *   root -> untrusted_principal
 * - when every link carries its grant as an object, each grant is bound to
 *   the grant before it (`chainBindingProblem`): the first grant is a root
 *   grant, and every later grant carries the digest of the grant before it
 *   (`parentGrantDigest`) or embeds a chain equal to the links before it
 *   -> delegation_parent_mismatch (a binding field of the wrong type, both
 *   bindings on one grant, or no JCS form -> malformed_delegation)
 *
 * Then for every link, in order (first failure wins): delegation_link_unsigned,
 * delegation_link_issuer_mismatch, delegation_issuer_key_unresolved,
 * delegation_signature_invalid (every proof on the grant is the issuer's, for
 * assertionMethod, and its Ed25519 proof, eddsa-jcs-2022, verifies; with
 * `requirePostQuantum` (true by default), or when the grant issuer's DID document publishes an
 * ML-DSA or SLH-DSA key, its post-quantum proof too), delegation_link_tampered,
 * delegation_no_delegatee, delegation_subject_mismatch, delegation_expired /
 * delegation_not_yet_valid. Then across the chain:
 * delegation_subject_issuer_mismatch, untrusted_principal and
 * scope_exceeds_parent:<dimension>.
 *
 * Keys resolve from `trustedRoot` (when it is a `{did: key}` map), then
 * `keyResolver`, then did:key (offline), then (only with
 * `allowDidResolution: true` here) the did:web or did:webvh document's
 * assertionMethod key the grant's proof names. Revocation is not checked here; the full verifier
 * checks a grant's credentialStatus with the credential's.
 *
 */
export async function verifyDelegationChain(
  credential: Obj | string,
  options: VerifyOptions & { clockSkewSeconds?: number } = {}
): Promise<string | null> {
  // Checked first, before the credential is read.
  refuseRenamed(options, TRUSTED_ROOT_RENAMED);
  refuseRenamed(options, MLDSA_RENAMED);
  const trustedRoot = options.trustedRoot;
  const nowNs = resolveNowNs(options.now);
  const skew = checkClockSkew(options.clockSkewSeconds ?? 30);
  const webvh: WebvhSettings = {
    record: webvhRecord(options.didWebvhRecord),
    fetchLog: logFetcher(options.fetchDidLog),
  };
  const parsed = parseCredential(credential);
  const cred = parsed ? plainJson(parsed, typeof credential === 'string') : null;
  if (!cred) return 'malformed_delegation';
  const [rootKeys, rootDids] = resolveRoots(trustedRoot);
  const request: Obj = {
    // Text goes to the core as that text, which reads every number exactly.
    credential: typeof credential === 'string' ? credential : cred,
    now: nsToProtocolTime(nowNs),
    clockSkewSeconds: skew,
    requirePostQuantum: requiresPostQuantum(options.requirePostQuantum),
  };
  if (rootDids !== null) request.trustedRoot = rootDids;
  if (options.maxDepth !== undefined) request.maxDepth = options.maxDepth;
  const run = (linksOnly: boolean): string | null => {
    const answer = ask<{ reason: string | null }>(core().verifyDelegationChainRequest, { ...request, linksOnly });
    return typeof answer === 'string' ? 'malformed_delegation' : answer.reason;
  };
  // First the checks that need no key (the link fields, the trusted start,
  // the binding): a chain they refuse asks for no key and fetches nothing.
  const early = run(true);
  if (early !== null || chainLinks(cred).length === 0) return early;
  const budget = new FetchBudget(options.maxFetchMs ?? DEFAULT_MAX_FETCH_MS);
  const source = new KeySource(
    rootKeys,
    options.keyResolver,
    options.mldsaKeyResolver,
    options.allowDidResolution ?? false,
    options.fetchDidDocument,
    budget,
    webvh,
    options.slhdsa128KeyResolver
  );
  await source.pinRoots(rootDids);
  const signers = chainLinks(cred)
    .map((link) => link.issuer)
    .filter((d): d is string => typeof d === 'string');
  const found = await chainInputs(request, signers, source, () => true);
  if (found.reason !== null) return found.unreadable ? 'malformed_delegation' : found.reason;
  request.resolvedKeys = found.supplied;
  request.mldsaKeys = found.mldsaKeys;
  request.slhdsa128Keys = found.slhdsa128Keys;
  request.documents = found.documents;
  return run(false);
}
