/**
 * The policy a guard reads: who may call, what a credential may look like,
 * which checks run, and what each caller may do.
 *
 * A `Policy` is the in-code form of `vouch-policy.json`. Build one from the
 * JSON document with `Policy.fromObject`, or from the file with `loadPolicy`.
 * Unknown keys are errors, so a typo never widens what is allowed. Durations
 * are strings with a unit (`"90s"`, `"1h"`, `"30d"`); bare numbers are
 * refused. Mirrors vouch/policy/__init__.py.
 */

import * as fs from 'fs';

import { othersCanWrite, ownedByAnother } from '../file-mode';
import { b58decode, decode as decodeMultikey, MLDSA_ALGORITHMS, REASON_PQ_KEY_NOT_BASE64URL } from '../multikey';
import { POST_QUANTUM_DEFAULTS } from '../pq-defaults';
import { inFolder, pathAsWritten } from '../paths';
import { shellQuote, vouchDir } from '../readfile';
import { tryParseProtocolTimeNs } from '../timefmt';
import { normalizeRoot } from '../trusted-roots';
import {
  ANY,
  RuleError,
  RuleSet,
  TIERS,
  blockDidProblem,
  exceptListProblem,
  loadPolicyRules,
  normalizeExcept,
  normalizePattern,
  patternProblem,
} from './rules';
import {
  JsonSyntaxError,
  JsonTooDeepError,
  MAX_DEPTH,
  Problem,
  checkPlainDocument,
  decimalText,
  isDecimal,
  parseStrictJson,
  pointerToken,
  yamlNodeToPlain,
} from './strict-json';

/** A policy cannot be used: a component refuses to start on it. */
export class PolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PolicyError';
  }
}

export const DEFAULT_MAX_LIFETIME = 3600;
export const MAX_LIFETIME_LIMIT = 12 * 3600;
export const DEFAULT_MAX_PRESENTATION_LIFETIME = 30 * 86400;
/** The bounds of `credential.maxGrantLifetime`: one minute to 400 days. */
export const MIN_GRANT_LIFETIME = 60;
export const MAX_GRANT_LIFETIME_LIMIT = 400 * 86400;
export const DEFAULT_MAX_BYTES = 262144;
/** The default `robotics.maxInputBytes`: the largest log or history the robotics log checks and fork check read in one call (64 MiB). */
export const DEFAULT_ROBOTICS_MAX_INPUT_BYTES = 64 * 1024 * 1024;
/** The default `robotics.maxItems`: the most items one list may hold there. */
export const DEFAULT_ROBOTICS_MAX_ITEMS = 1_000_000;
/** The hard ceilings an operator may raise them to; a longer log is checked in segments. */
export const ROBOTICS_CEILING_BYTES = 1024 * 1024 * 1024;
export const ROBOTICS_CEILING_ITEMS = 50_000_000;
export const DEFAULT_POLICY_FILES = ['vouch-policy.json', 'vouch-policy.yaml', 'vouch-policy.yml'];
export const MAX_POLICY_BYTES = 1024 * 1024;
export const CLI_POLICY_FILE = 'policy.json';

export interface PinnedKey {
  ed25519: string;
  mldsa?: string;
  /** An SLH-DSA-SHA2-128s Multikey ("u", base64url). */
  slhdsa128?: string;
}

export interface TrustPolicy {
  issuers: string[];
  keys: Map<string, PinnedKey>;
  roots: string[];
  /** Undefined means on whenever roots are set. */
  acceptDelegates?: boolean;
  allowAnyIssuer: boolean;
}

export interface AuthorityRule {
  enforceEpoch: boolean;
  requireLiveCosign: boolean;
}

export interface TierPolicy {
  name: string;
  statusMaxAge: number;
  /**
   * Whether a call on this tier must carry a live pass. Left out, it must when the policy
   * names a vitals service; only `false` turns that off.
   */
  requireSession?: boolean;
  trustThreshold: number;
  /** As written in the policy; undefined means the tier's defaults. */
  authority?: AuthorityRule;
  intentSealMaxAge?: number;
}

export interface Policy {
  version: 1;
  target?: string;
  trust: TrustPolicy;
  credential: {
    maxLifetime: number;
    maxPresentationLifetime: number;
    clockSkew: number;
    requirePostQuantum: boolean;
    /**
     * `requirePostQuantumJobCards`: a call under a job card is refused
     * unless the card's owner has an ML-DSA key pinned in `trust.keys`
     * and the card names that key. The card, its yeses and its stop then
     * carry both signatures under the pinned key. The agent's own call is
     * left as it is.
     */
    requirePostQuantumJobCards: boolean;
    /**
     * The cryptosuites a credential's proofs must include (requireSuites),
     * in the order written. Empty: no such rule.
     */
    requireSuites: string[];
    maxBytes: number;
    /**
     * The longest a grant may last (maxGrantLifetime), in seconds, or
     * undefined for no limit. With it, every grant in a chain must end, and
     * end at most this long after it starts.
     */
    maxGrantLifetime?: number;
  };
  checks: { revocation: boolean; chain: 'auto' | 'required' | 'optional'; requireResource: boolean; revokedList?: string };
  rules: RuleSet;
  freshness: { defaultTier: string; authorityEpochMaxStep: number; tiers: Map<string, TierPolicy> };
  network: {
    replayStore: string;
    didResolution: boolean;
    fetchHosts: string[];
    fetchBudget: number;
    allowedHosts: string[];
    allowedOrigins: string[];
    workers: number;
    maxPending: number;
    maxPendingPerHost?: number;
  };
  heartbeat: HeartbeatPolicy;
  signing: SigningPolicy;
  robotics: RoboticsPolicy;
  /** Where a guard records each decision (`audit`, new in SDK 6.0.0). */
  audit: AuditPolicy;
  source: string;
  /**
   * The whole path of the file it was loaded from, also when the program has since gone to another folder. Undefined
   * for a policy built in code.
   */
  file?: string;
}

/**
 * Where a guard records each decision (`audit`, new in SDK 6.0.0). Recording is
 * on by default, in `vouch-audit.jsonl` next to the policy file.
 * `"audit": false` turns it off, `{"file": ...}` names the file, and
 * `{"required": true}` refuses a call whose entry could not be written.
 */
export interface AuditPolicy {
  /** False when the policy says `"audit": false`. */
  on: boolean;
  /** The file as the policy names it; undefined means `vouch-audit.jsonl`. */
  file?: string;
  required: boolean;
  /** Whether the policy wrote `audit` at all. */
  written: boolean;
}

/** Limits for the robotics log checks and fork check (see `robotics` in vouch-policy.json). */
export interface RoboticsPolicy {
  maxInputBytes: number;
  maxItems: number;
}

export interface VitalsPolicy {
  agents: string[];
  acceptAnyDidKey: boolean;
  interval: number;
  maxMissed: number;
  livePassValidity: number;
  requireAudience: boolean;
  quorumMembers: string[];
  initialTrust: number;
  decayLambda: number;
  maxTtl: number;
  scope: string[];
  maxRequestAge: number;
  requireActionLeafHashes: boolean;
}

export interface HeartbeatPolicy {
  vitals: string[];
  quorum: number;
  client: { vitals?: string; interval: number };
  /** Undefined when the policy has no `heartbeat.vitalsService` section. */
  vitalsService?: VitalsPolicy;
}

export interface SigningPolicy {
  defaultValidity: number;
  maxValidity: number;
  hybrid: boolean;
  consent: 'never' | 'first-use' | 'always';
  allowAnyAction: boolean;
  /** A sidecar signs an intent that names a delegatee (a grant) only when this is on. */
  allowGrants: boolean;
}

// No tier asks for an intent seal unless the policy file sets intentSealMaxAge for it.
const TIER_DEFAULTS: Record<string, [number, number, boolean, boolean, number | undefined]> = {
  routine: [30 * 86400, 0.5, false, false, undefined],
  sensitive: [86400, 0.75, true, false, undefined],
  critical: [3600, 0.9, true, true, undefined],
};

/** The defaults of one tier. */
export function defaultTier(name: string): TierPolicy {
  const [age, threshold, , , seal] = TIER_DEFAULTS[name] ?? TIER_DEFAULTS.critical;
  return { name, statusMaxAge: age, trustThreshold: threshold, intentSealMaxAge: seal };
}

/** The authority checks a tier applies (written, else its defaults). */
export function authorityRule(tier: TierPolicy): AuthorityRule {
  if (tier.authority) return tier.authority;
  const [, , epoch, cosign] = TIER_DEFAULTS[tier.name] ?? TIER_DEFAULTS.critical;
  return { enforceEpoch: epoch, requireLiveCosign: cosign };
}

/** The settings of tier `name` (an unknown name is the strictest). */
export function tierOf(policy: Policy, name: string | undefined): TierPolicy {
  const key = name && (TIERS as readonly string[]).includes(name) ? name : 'critical';
  // A tier the policy does not hold, or one built in code that does not say, asks for a live
  // pass when the policy names a vitals service, as a loaded policy's tiers do. Only an
  // explicit `requireSession: false` turns that off.
  const tier = policy.freshness.tiers.get(key) ?? defaultTier(key);
  if (tier.requireSession !== undefined) return tier;
  return { ...tier, requireSession: policy.heartbeat.vitals.length > 0 };
}

/** Whether delegates (unlisted issuers with a chain from a root) are accepted. */
export function delegatesAccepted(trust: TrustPolicy): boolean {
  if (trust.acceptDelegates === undefined) return trust.roots.length > 0;
  return trust.acceptDelegates && trust.roots.length > 0;
}

/** The trusted starting points of a delegation chain. */
export function chainRoots(trust: TrustPolicy): string[] {
  if (trust.roots.length > 0) return [...new Set(trust.roots)].sort();
  return [...new Set([...trust.issuers, ...trust.keys.keys()])].sort();
}

/** True when every credential, a root's own included, must carry a chain. */
export function chainRequired(policy: Policy): boolean {
  return policy.checks.chain === 'required';
}

const DURATION = /^(0|[1-9][0-9]{0,8})([smhd])$/;
const UNIT: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400 };
const DID_RE = /^did:[a-z0-9]+:\S+$/;
const HOST_RE = /^[A-Za-z0-9.-]+(:[0-9]{1,5})?$/;
const ORIGIN_RE = /^(https?:\/\/[A-Za-z0-9.-]+(:[0-9]{1,5})?|chrome-extension:\/\/[a-p]{32}|moz-extension:\/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;

/** `origin` in small letters, without the port that goes without saying. */
function asABrowserSends(origin: string): string {
  const small = origin.toLowerCase();
  const [found, scheme, host, port] = /^(https?):\/\/([^:]+):(\d+)$/.exec(small) ?? [];
  if (found === undefined) return small;
  return Number(port) === (scheme === 'http' ? 80 : 443) ? `${scheme}://${host}` : `${scheme}://${host}:${Number(port)}`;
}

const MULTIKEY_RE = /^z[1-9A-HJ-NP-Za-km-z]+$/;
/** A post-quantum Multikey: base64url ("u"), as the W3C draft writes it. */
const PQ_MULTIKEY_RE = /^u[A-Za-z0-9_-]+$/;
const REPLAY_RE = /^(memory|(redis|rediss|unix):\/\/[\s\S]+)$/;
const URL_RE = /^https?:\/\//;
const NAME_MAX = 256;
const LIST_MAX = 10000;
const HOSTS_MAX = 1000;
/** The cryptosuites credential.requireSuites can name. */
export const REQUIRE_SUITES = ['eddsa-jcs-2022', 'mldsa44-jcs-2024', 'mldsa65-jcs-2024', 'slhdsa128-jcs-2024'];
const NOT_A_SUITE = 'must be "eddsa-jcs-2022", "mldsa44-jcs-2024", "mldsa65-jcs-2024" or "slhdsa128-jcs-2024"';
const DAY = 86400;

/** Duration limits, in seconds, that JSON Schema cannot say on strings. */
const LIMITS: Record<string, [number, number]> = {
  maxLifetime: [1, MAX_LIFETIME_LIMIT],
  maxPresentationLifetime: [1, 366 * DAY],
  maxGrantLifetime: [MIN_GRANT_LIFETIME, MAX_GRANT_LIFETIME_LIMIT],
  clockSkew: [0, 120],
  statusMaxAge: [0, 366 * DAY],
  intentSealMaxAge: [1, DAY],
  fetchBudget: [1, 300],
  clientInterval: [1, DAY],
  vitalsInterval: [1, DAY],
  livePassValidity: [1, 30 * DAY],
  maxTtl: [1, 30 * DAY],
  maxRequestAge: [1, DAY],
  defaultValidity: [1, MAX_LIFETIME_LIMIT],
  maxValidity: [1, MAX_LIFETIME_LIMIT],
};

function duration(value: unknown): number | undefined {
  if (typeof value !== 'string') return undefined;
  const m = DURATION.exec(value);
  return m ? Number(m[1]) * UNIT[m[2]] : undefined;
}

/** A duration in seconds as the file writes it ("1h", "90s"). */
export function humanDuration(seconds: number): string {
  for (const [unit, size] of [['d', 86400], ['h', 3600], ['m', 60]] as const) {
    if (seconds >= size && seconds % size === 0) return `${seconds / size}${unit}`;
  }
  return `${Math.trunc(seconds)}s`;
}

function cut(value: unknown): string {
  const text = String(value);
  return text.length <= 80 ? text : `${text.slice(0, 77)}...`;
}

function isName(value: unknown): value is string {
  // eslint-disable-next-line no-control-regex
  return typeof value === 'string' && value.length > 0 && value.length <= NAME_MAX && !/[\u0000-\u001f\u007f]/.test(value);
}

function num(value: number): string {
  return Number.isInteger(value) ? String(value) : String(value);
}

/** A value as the Python reference prints it in a message (True, None, 2). */
function pyRepr(value: unknown): string {
  if (value === true) return 'True';
  if (value === false) return 'False';
  if (value === null || value === undefined) return 'None';
  if (typeof value === 'string') return value;
  return typeof value === 'object' ? JSON.stringify(value) : String(value);
}

type Obj = Record<string, unknown>;

/** Whether the document itself holds this key (never an inherited one). */
function own(o: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(o, key);
}

function isObj(value: unknown): value is Obj {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

class Reader {
  errors: string[] = [];
  constructor(private readonly source: string) {}

  err(pointer: string, message: string): void {
    const line = `${this.source}: ${pointer ? `${pointer}: ` : ''}${message}`;
    if (!this.errors.includes(line)) this.errors.push(line);
  }

  obj(value: unknown, pointer: string, allowed: readonly string[]): Obj {
    if (value === undefined || value === null) return {};
    if (!isObj(value)) {
      this.err(pointer, 'must be an object');
      return {};
    }
    for (const key of Object.keys(value)) {
      if (!allowed.includes(key)) this.err(pointer, `unknown key "${cut(key)}"`);
    }
    return value;
  }

  bool(s: Obj, key: string, p: string, fallback: boolean): boolean {
    if (!own(s, key)) return fallback;
    if (typeof s[key] !== 'boolean') {
      this.err(`${p}/${key}`, 'must be a boolean');
      return fallback;
    }
    return s[key] as boolean;
  }

  /** An integer from `lo` up to a hard ceiling, refused above it with a fixed reason. */
  ceiling(s: Obj, key: string, p: string, fallback: number, lo: number, ceiling: number, unit: string): number {
    if (!own(s, key)) return fallback;
    const v = s[key];
    if (typeof v !== 'number' || !Number.isInteger(v) || isDecimal(s, key)) {
      this.err(`${p}/${key}`, 'must be an integer');
      return fallback;
    }
    if (v < lo) {
      this.err(`${p}/${key}`, `must be at least ${lo}`);
      return fallback;
    }
    if (v > ceiling) {
      this.err(`${p}/${key}`, `is above the hard ceiling of ${ceiling} ${unit}; check a longer log in segments`);
      return fallback;
    }
    return v;
  }

  int(s: Obj, key: string, p: string, fallback: number, lo: number, hi: number): number {
    if (!own(s, key)) return fallback;
    const v = s[key];
    // "8.0" is a float in the Python reference, so it is not an integer here either.
    if (typeof v !== 'number' || !Number.isInteger(v) || isDecimal(s, key)) {
      this.err(`${p}/${key}`, 'must be an integer');
      return fallback;
    }
    if (v < lo || v > hi) {
      this.err(`${p}/${key}`, `must be between ${lo} and ${hi}`);
      return fallback;
    }
    return v;
  }

  number(s: Obj, key: string, p: string, fallback: number, lo: number, hi: number, aboveLo = false): number {
    if (!own(s, key)) return fallback;
    const v = s[key];
    if (typeof v !== 'number' || Number.isNaN(v)) {
      this.err(`${p}/${key}`, 'must be a number');
      return fallback;
    }
    if ((aboveLo ? v <= lo : v < lo) || v > hi) {
      const low = aboveLo ? `more than ${num(lo)}` : num(lo);
      this.err(`${p}/${key}`, `must be between ${low} and ${num(hi)}`);
      return fallback;
    }
    return v;
  }

  seconds(s: Obj, key: string, p: string, fallback: number, limit: string): number {
    if (!own(s, key)) return fallback;
    const [lo, hi] = LIMITS[limit];
    const v = duration(s[key]);
    if (v === undefined) {
      this.err(`${p}/${key}`, 'must be a duration like "90s", "5m", "1h" or "30d"');
      return fallback;
    }
    if (v < lo || v > hi) {
      this.err(`${p}/${key}`, `must be between ${humanDuration(lo)} and ${humanDuration(hi)}`);
      return fallback;
    }
    return v;
  }

  string(s: Obj, key: string, p: string, maxLen: number): string | undefined {
    if (!own(s, key)) return undefined;
    const v = s[key];
    if (typeof v !== 'string') {
      this.err(`${p}/${key}`, 'must be a string');
      return undefined;
    }
    if (v.length > maxLen) {
      this.err(`${p}/${key}`, `must be at most ${maxLen} characters`);
      return undefined;
    }
    return v;
  }

  name(value: unknown, pointer: string): string | undefined {
    if (typeof value !== 'string' || value.length === 0) {
      this.err(pointer, 'must be a non-empty string');
      return undefined;
    }
    if (!isName(value)) {
      this.err(pointer, `must be at most ${NAME_MAX} characters, with no control characters`);
      return undefined;
    }
    return value;
  }

  listOf(s: Obj, key: string, p: string, maxItems: number): unknown[] {
    if (!own(s, key)) return [];
    const v = s[key];
    if (!Array.isArray(v)) {
      this.err(`${p}/${key}`, 'must be a list');
      return [];
    }
    if (v.length > maxItems) {
      this.err(`${p}/${key}`, `must have at most ${maxItems} items`);
      return [];
    }
    return v;
  }

  unique(items: unknown[], pointer: string): void {
    const seen: unknown[] = [];
    items.forEach((item, i) => {
      if (['string', 'number', 'boolean'].includes(typeof item) && seen.includes(item)) {
        this.err(`${pointer}/${i}`, `"${cut(item)}" is listed twice`);
      }
      seen.push(item);
    });
  }

  did(value: unknown, pointer: string, root = false): string | undefined {
    const message = root ? 'is not a DID or a domain name' : 'is not a DID';
    // eslint-disable-next-line no-control-regex
    if (typeof value !== 'string' || value.length === 0 || value.length > 2048 || /[\s\u0000-\u001f\u007f-\u009f]/.test(value)) {
      this.err(pointer, message);
      return undefined;
    }
    let text = value;
    if (text.startsWith('did:')) {
      if (!DID_RE.test(text)) {
        this.err(pointer, message);
        return undefined;
      }
    } else {
      if (!root) {
        this.err(pointer, message);
        return undefined;
      }
      text = text.toLowerCase();
      const host = text.split(':', 1)[0];
      if (!host.includes('.') && host !== 'localhost') {
        this.err(pointer, message);
        return undefined;
      }
    }
    try {
      return normalizeRoot(text);
    } catch {
      this.err(pointer, message);
      return undefined;
    }
  }

  dids(s: Obj, key: string, p: string, root = false, maxItems = LIST_MAX): string[] {
    const items = this.listOf(s, key, p, maxItems);
    this.unique(items, `${p}/${key}`);
    const out: string[] = [];
    items.forEach((item, i) => {
      const did = this.did(item, `${p}/${key}/${i}`, root);
      if (did !== undefined && !out.includes(did)) out.push(did);
    });
    return out;
  }

  suites(s: Obj, key: string, p: string): string[] {
    const items = this.listOf(s, key, p, REQUIRE_SUITES.length);
    this.unique(items, `${p}/${key}`);
    const out: string[] = [];
    items.forEach((item, i) => {
      if (typeof item !== 'string' || !REQUIRE_SUITES.includes(item)) {
        this.err(`${p}/${key}/${i}`, NOT_A_SUITE);
        return;
      }
      if (!out.includes(item)) out.push(item);
    });
    return out;
  }

  hosts(s: Obj, key: string, p: string): string[] {
    const items = this.listOf(s, key, p, HOSTS_MAX);
    this.unique(items, `${p}/${key}`);
    const out: string[] = [];
    items.forEach((item, i) => {
      if (typeof item !== 'string' || item.length > 253 || !HOST_RE.test(item)) {
        this.err(`${p}/${key}/${i}`, 'is not a host name');
        return;
      }
      out.push(item.toLowerCase());
    });
    return out;
  }

  origins(s: Obj, key: string, p: string): string[] {
    const items = this.listOf(s, key, p, HOSTS_MAX);
    this.unique(items, `${p}/${key}`);
    const out: string[] = [];
    items.forEach((item, i) => {
      if (typeof item !== 'string' || !ORIGIN_RE.test(item)) {
        this.err(`${p}/${key}/${i}`, 'is not an origin like "https://app.example.com"');
        return;
      }
      out.push(asABrowserSends(item));
    });
    return [...new Set(out)];
  }

  multikey(
    value: unknown,
    pointer: string,
    kind: 'Ed25519' | 'ML-DSA' | 'SLH-DSA-SHA2-128s'
  ): string | undefined {
    // A post-quantum key (ML-DSA of any level, SLH-DSA) is base64url ("u"),
    // as the W3C draft writes it; an Ed25519 key is base58btc ("z").
    const shape = kind === 'Ed25519' ? MULTIKEY_RE : PQ_MULTIKEY_RE;
    if (typeof value !== 'string' || value.length > 4096 || !shape.test(value)) {
      if (kind !== 'Ed25519' && typeof value === 'string' && value.startsWith('z')) {
        this.err(pointer, REASON_PQ_KEY_NOT_BASE64URL);
      } else {
        this.err(pointer, `is not an ${kind} Multikey`);
      }
      return undefined;
    }
    try {
      const algorithm = decodeMultikey(value).algorithm;
      const fits = algorithm === kind || (kind === 'ML-DSA' && (MLDSA_ALGORITHMS as readonly string[]).includes(algorithm));
      if (!fits) throw new Error();
      return value;
    } catch {
      if (kind === 'Ed25519' && isWeakEd25519(value)) this.err(pointer, 'is a weak Ed25519 key');
      else this.err(pointer, `is not an ${kind} Multikey`);
      return undefined;
    }
  }
}

/** An ed25519-pub Multikey of the right length that the strict checks refuse. */
function isWeakEd25519(value: string): boolean {
  try {
    const raw = b58decode(value.slice(1));
    return raw.length === 34 && raw[0] === 0xed && raw[1] === 0x01;
  } catch {
    return false;
  }
}

/**
 * Check an allow entry's `except` list. `resource` is the entry's own pattern,
 * normalised, or null when it does not load.
 */
function readExcepts(r: Reader, value: unknown, p: string, resource: string | null): void {
  const problem = exceptListProblem(value);
  if (problem !== null) {
    r.err(p, problem);
    return;
  }
  (value as unknown[]).forEach((pattern, k) => {
    try {
      normalizeExcept(pattern, resource);
    } catch (error) {
      if (!(error instanceof RuleError)) throw error;
      r.err(`${p}/${k}`, error.message);
    }
  });
}

const TOP = ['$schema', 'version', 'description', 'target', 'trust', 'credential', 'checks', 'rules', 'freshness', 'network', 'heartbeat', 'signing', 'robotics', 'audit'];

/** `audit`: false, true, or `{"file"?, "required"?}`. Null is the same as leaving it out. */
function readAudit(r: Reader, doc: Obj): AuditPolicy {
  const p = '/audit';
  const value = doc.audit;
  const written = own(doc, 'audit') && value !== null && value !== undefined;
  if (value === undefined || value === null || typeof value === 'boolean') {
    return { on: value !== false, required: false, written };
  }
  if (!isObj(value)) {
    r.err(p, 'must be false, true, or an object with "file" and "required"');
    return { on: true, required: false, written };
  }
  const section = r.obj(value, p, ['file', 'required']);
  let file: string | undefined;
  if (own(section, 'file')) {
    const given = section.file;
    if (typeof given !== 'string' || given.length === 0) r.err(`${p}/file`, 'must be a non-empty string');
    // eslint-disable-next-line no-control-regex
    else if ([...given].length > 4096 || /[\u0000-\u001f\u007f]/.test(given)) {
      r.err(`${p}/file`, 'must be at most 4096 characters, with no control characters');
    } else file = given;
  }
  return { on: true, ...(file !== undefined ? { file } : {}), required: r.bool(section, 'required', p, false), written };
}

/**
 * The policy as JSON text the core reads, kept for each policy this module
 * made: the document as it was written. A guard hands it to the core, which
 * works out from it where the guard records and the policy's id.
 */
const DOCUMENTS = new WeakMap<object, string>();

/** Keep `document`'s JSON text for `policy`. A document with no JSON form keeps none. */
export function keepPolicyText(policy: object, document: unknown): void {
  try {
    const text = typeof document === 'string' ? document : JSON.stringify(document);
    if (typeof text === 'string') DOCUMENTS.set(policy, text);
  } catch {
    // Nothing kept: policyText writes a short form.
  }
}

/**
 * The policy as JSON text for the core: the document it was read from. A
 * policy made some other way gets a short document with its target and its
 * `audit` setting.
 */
export function policyText(policy: Policy): string {
  const kept = DOCUMENTS.get(policy);
  if (kept !== undefined) return kept;
  const shortForm: Obj = { version: 1 };
  if (policy.target !== undefined) shortForm.target = policy.target;
  const audit = policy.audit;
  if (audit?.written) {
    if (!audit.on) shortForm.audit = false;
    else if (audit.file === undefined && !audit.required) shortForm.audit = true;
    else shortForm.audit = { ...(audit.file !== undefined ? { file: audit.file } : {}), ...(audit.required ? { required: true } : {}) };
  }
  return JSON.stringify(shortForm);
}

function readRules(r: Reader, doc: Obj, target: string | undefined, targetWritten: boolean): RuleSet {
  if (!own(doc, 'rules')) return new RuleSet();
  const blocks = doc.rules;
  const before = r.errors.length;
  if (!Array.isArray(blocks)) {
    r.err('/rules', 'must be a list');
    return new RuleSet();
  }
  if (blocks.length > LIST_MAX) {
    r.err('/rules', `must have at most ${LIST_MAX} items`);
    return new RuleSet();
  }
  blocks.forEach((block, i) => {
    const bp = `/rules/${i}`;
    if (!isObj(block)) {
      r.err(bp, 'must be an object');
      return;
    }
    r.obj(block, bp, ['did', 'allow']);
    const did = block.did;
    const notADid =
      // eslint-disable-next-line no-control-regex
      did !== ANY && (typeof did !== 'string' || did.length > 2048 || !DID_RE.test(did) || /[\u0000-\u001f\u007f-\u009f]/.test(did));
    if (notADid) r.err(`${bp}/did`, 'must be a DID or "*"');
    if (!Array.isArray(block.allow)) {
      r.err(`${bp}/allow`, 'must be a list');
      return;
    }
    const fenced = block.allow.some((entry: unknown) => isObj(entry) && Object.prototype.hasOwnProperty.call(entry, 'except'));
    const problem = fenced && !notADid ? blockDidProblem(did) : null;
    if (problem !== null) r.err(`${bp}/did`, problem);
    if (block.allow.length > LIST_MAX) {
      r.err(`${bp}/allow`, `must have at most ${LIST_MAX} items`);
      return;
    }
    block.allow.forEach((entry: unknown, j: number) => {
      const ep = `${bp}/allow/${j}`;
      if (!isObj(entry)) {
        r.err(ep, 'must be an object');
        return;
      }
      r.obj(entry, ep, ['id', 'action', 'target', 'resource', 'tier', 'except']);
      r.name(entry.action, `${ep}/action`);
      if (own(entry, 'target')) r.name(entry.target, `${ep}/target`);
      if (!own(entry, 'target') && target === undefined && !targetWritten) {
        r.err(ep, 'has no target and the policy has no top-level target');
      }
      const resource = entry.resource;
      let normalised: string | null = null;
      if (typeof resource !== 'string' || resource.length === 0) {
        r.err(`${ep}/resource`, 'must be a non-empty string');
      } else if (resource.length > 4096) {
        r.err(`${ep}/resource`, 'must be at most 4096 characters');
      } else {
        try {
          normalised = normalizePattern(resource);
        } catch (error) {
          if (!(error instanceof RuleError)) throw error;
          r.err(`${ep}/resource`, patternProblem(error));
        }
      }
      if (own(entry, 'except')) readExcepts(r, entry.except, `${ep}/except`, normalised);
      if (own(entry, 'id') && (typeof entry.id !== 'string' || entry.id.length > 256)) {
        r.err(`${ep}/id`, 'must be a string of at most 256 characters');
      }
      if (own(entry, 'tier') && !(TIERS as readonly unknown[]).includes(entry.tier)) {
        r.err(`${ep}/tier`, `must be one of ${TIERS.join(', ')}`);
      }
    });
  });
  if (r.errors.length > before || (targetWritten && target === undefined)) return new RuleSet();
  try {
    return loadPolicyRules(blocks, target);
  } catch (error) {
    r.err('/rules', error instanceof RuleError || error instanceof Error ? error.message : String(error));
    return new RuleSet();
  }
}

function readVitals(r: Reader, value: unknown): VitalsPolicy {
  const p = '/heartbeat/vitalsService';
  const s = r.obj(value, p, ['agents', 'acceptAnyDidKey', 'interval', 'maxMissed', 'livePassValidity', 'requireAudience', 'quorumMembers', 'initialTrust', 'decayLambda', 'maxTtl', 'scope', 'maxRequestAge', 'requireActionLeafHashes']);
  const members = r.dids(s, 'quorumMembers', p, false, 16);
  if (Array.isArray(s.quorumMembers) && s.quorumMembers.length === 1) {
    r.err(`${p}/quorumMembers`, 'must name no vitals services, or 2 to 16');
  }
  let scope = ['agent_actions'];
  if (own(s, 'scope')) {
    const items = r.listOf(s, 'scope', p, 64);
    if (Array.isArray(s.scope) && s.scope.length === 0) r.err(`${p}/scope`, 'must name at least one scope');
    const names = items.map((item, i) => r.name(item, `${p}/scope/${i}`));
    if (items.length > 0 && names.every((n) => n !== undefined)) scope = names as string[];
  }
  const interval = r.seconds(s, 'interval', p, 60, 'vitalsInterval');
  const livePass = r.seconds(s, 'livePassValidity', p, 120, 'livePassValidity');
  if (livePass < interval) r.err(`${p}/livePassValidity`, 'a live pass must last at least one interval');
  return {
    agents: r.dids(s, 'agents', p, false, 100000),
    acceptAnyDidKey: r.bool(s, 'acceptAnyDidKey', p, false),
    interval,
    maxMissed: r.int(s, 'maxMissed', p, 2, 0, 1000),
    livePassValidity: livePass,
    requireAudience: r.bool(s, 'requireAudience', p, true),
    quorumMembers: members,
    initialTrust: r.number(s, 'initialTrust', p, 1, 0, 1),
    decayLambda: r.number(s, 'decayLambda', p, 0.01, 0, 10, true),
    maxTtl: r.seconds(s, 'maxTtl', p, 3600, 'maxTtl'),
    scope,
    maxRequestAge: r.seconds(s, 'maxRequestAge', p, 120, 'maxRequestAge'),
    requireActionLeafHashes: r.bool(s, 'requireActionLeafHashes', p, true),
  };
}

/**
 * Build a Policy from the JSON document. Every error found is reported
 * together, one line each: `<source>: <JSON pointer>: <message>`.
 *
 * @example
 * ```ts
 * import { policyFromObject } from '@vouch-protocol-official/sdk';
 *
 * const policy = policyFromObject({
 *   version: 1,
 *   target: 'billing-api',
 *   trust: { issuers: ['did:web:agents.acme.com'] },
 *   rules: [{ did: '*', allow: [{ action: 'charge', resource: 'invoices/**' }] }],
 *   credential: { maxLifetime: '10m' },
 * });
 * console.log(policy.target); // billing-api
 * ```
 */
export function policyFromObject(
  document: unknown,
  options: { source?: string; env?: Record<string, string | undefined>; problems?: Problem[] } = {},
): Policy {
  const source = options.source ?? '<memory>';
  const env = options.env ?? (typeof process !== 'undefined' ? process.env : {});
  const r = new Reader(source);
  for (const [pointer, message] of options.problems ?? []) r.err(pointer, message);
  if (!isObj(document)) {
    r.err('/', 'policy must be a JSON object');
    throw new PolicyError(r.errors.join('\n'));
  }
  const doc = r.obj(document, '', TOP);
  if (!own(doc, 'version')) r.err('/version', 'version is required');
  else if (doc.version === '1') r.err('/version', 'must be the number 1, not the text "1": take the quotes away');
  else if (isDecimal(doc, 'version') && typeof doc.version === 'number') {
    r.err('/version', `unsupported version ${cut(decimalText(doc.version))}; this loader reads version 1`);
  } else if (doc.version !== 1) r.err('/version', `unsupported version ${cut(pyRepr(doc.version))}; this loader reads version 1`);
  r.string(doc, '$schema', '', 2048);
  r.string(doc, 'description', '', 4096);
  let target: string | undefined;
  if (own(doc, 'target')) target = r.name(doc.target, '/target');

  // trust
  const t = r.obj(doc.trust, '/trust', ['issuers', 'keys', 'roots', 'acceptDelegates', 'allowAnyIssuer']);
  const keys = new Map<string, PinnedKey>();
  let rawKeys: unknown = t.keys === undefined ? {} : t.keys;
  if (!isObj(rawKeys)) {
    r.err('/trust/keys', 'must be an object');
    rawKeys = {};
  } else if (Object.keys(rawKeys).length > LIST_MAX) {
    r.err('/trust/keys', `must have at most ${LIST_MAX} keys`);
    rawKeys = {};
  }
  for (const [rawDid, rawKey] of Object.entries(rawKeys as Obj)) {
    const kp = `/trust/keys/${pointerToken(cut(rawDid))}`;
    const did = r.did(rawDid, kp, true);
    let ed: string | undefined;
    let ml: string | undefined;
    let slh: string | undefined;
    if (isObj(rawKey)) {
      const k = r.obj(rawKey, kp, ['ed25519', 'mldsa', 'slhdsa128']);
      if (!own(k, 'ed25519')) r.err(kp, 'ed25519 is required');
      else ed = r.multikey(k.ed25519, `${kp}/ed25519`, 'Ed25519');
      if (own(k, 'mldsa')) ml = r.multikey(k.mldsa, `${kp}/mldsa`, 'ML-DSA');
      if (own(k, 'slhdsa128')) slh = r.multikey(k.slhdsa128, `${kp}/slhdsa128`, 'SLH-DSA-SHA2-128s');
    } else {
      ed = r.multikey(rawKey, kp, 'Ed25519');
    }
    if (did !== undefined && keys.has(did)) r.err(kp, `"${cut(did)}" is listed twice`);
    else if (did !== undefined && ed !== undefined) {
      keys.set(did, { ed25519: ed, ...(ml ? { mldsa: ml } : {}), ...(slh ? { slhdsa128: slh } : {}) });
    }
  }
  let acceptDelegates = t.acceptDelegates as boolean | undefined;
  if (acceptDelegates !== undefined && typeof acceptDelegates !== 'boolean') {
    r.err('/trust/acceptDelegates', 'must be a boolean');
    acceptDelegates = undefined;
  }
  const trust: TrustPolicy = {
    issuers: r.dids(t, 'issuers', '/trust'),
    keys,
    roots: r.dids(t, 'roots', '/trust', true),
    acceptDelegates,
    allowAnyIssuer: r.bool(t, 'allowAnyIssuer', '/trust', false),
  };

  // credential
  const c = r.obj(doc.credential, '/credential', ['maxLifetime', 'maxPresentationLifetime', 'clockSkew', 'requirePostQuantum', 'requirePostQuantumJobCards', 'requireSuites', 'maxBytes', 'maxGrantLifetime']);
  const credential = {
    maxLifetime: r.seconds(c, 'maxLifetime', '/credential', DEFAULT_MAX_LIFETIME, 'maxLifetime'),
    maxPresentationLifetime: r.seconds(c, 'maxPresentationLifetime', '/credential', DEFAULT_MAX_PRESENTATION_LIFETIME, 'maxPresentationLifetime'),
    clockSkew: r.seconds(c, 'clockSkew', '/credential', 30, 'clockSkew'),
    requirePostQuantum: r.bool(c, 'requirePostQuantum', '/credential', POST_QUANTUM_DEFAULTS.verify),
    requirePostQuantumJobCards: r.bool(c, 'requirePostQuantumJobCards', '/credential', false),
    requireSuites: r.suites(c, 'requireSuites', '/credential'),
    maxBytes: r.int(c, 'maxBytes', '/credential', DEFAULT_MAX_BYTES, 1024, 4194304),
    maxGrantLifetime: own(c, 'maxGrantLifetime') ? r.seconds(c, 'maxGrantLifetime', '/credential', 0, 'maxGrantLifetime') : undefined,
  };

  // checks
  const ch = r.obj(doc.checks, '/checks', ['revocation', 'chain', 'requireResource', 'revokedList']);
  let chain = (own(ch, 'chain') ? ch.chain : 'auto') as Policy['checks']['chain'];
  if (!['auto', 'required', 'optional'].includes(chain)) {
    r.err('/checks/chain', 'must be "auto", "required" or "optional"');
    chain = 'auto';
  }
  const checks = {
    revocation: r.bool(ch, 'revocation', '/checks', true),
    chain,
    requireResource: r.bool(ch, 'requireResource', '/checks', true),
    // The file `vouch revoke` keeps, when the policy names it.
    revokedList: own(ch, 'revokedList') ? r.name(ch.revokedList, '/checks/revokedList') : undefined,
  };

  const rules = readRules(r, doc, target, own(doc, 'target'));

  // freshness
  const f = r.obj(doc.freshness, '/freshness', ['defaultTier', 'authorityEpochMaxStep', 'tiers']);
  let defaultTierName = (own(f, 'defaultTier') ? f.defaultTier : 'routine') as string;
  if (!(TIERS as readonly string[]).includes(defaultTierName)) {
    r.err('/freshness/defaultTier', `must be one of ${TIERS.join(', ')}`);
    defaultTierName = 'routine';
  }
  const tiersIn = r.obj(f.tiers, '/freshness/tiers', [...TIERS]);
  const tiers = new Map<string, TierPolicy>();
  for (const name of TIERS) {
    const tp = `/freshness/tiers/${name}`;
    const tv = r.obj(tiersIn[name], tp, ['statusMaxAge', 'requireSession', 'trustThreshold', 'authority', 'intentSealMaxAge']);
    const base = defaultTier(name);
    const threshold = r.number(tv, 'trustThreshold', tp, base.trustThreshold, 0, 1);
    let authority: AuthorityRule | undefined;
    if (own(tv, 'authority')) {
      const a = r.obj(tv.authority, `${tp}/authority`, ['enforceEpoch', 'requireLiveCosign']);
      const d = authorityRule(base);
      authority = {
        enforceEpoch: r.bool(a, 'enforceEpoch', `${tp}/authority`, d.enforceEpoch),
        requireLiveCosign: r.bool(a, 'requireLiveCosign', `${tp}/authority`, d.requireLiveCosign),
      };
    }
    let seal = base.intentSealMaxAge;
    if (own(tv, 'intentSealMaxAge')) {
      seal = tv.intentSealMaxAge === null ? undefined : r.seconds(tv, 'intentSealMaxAge', tp, seal ?? 0, 'intentSealMaxAge');
    }
    tiers.set(name, {
      name,
      statusMaxAge: r.seconds(tv, 'statusMaxAge', tp, base.statusMaxAge, 'statusMaxAge'),
      // Not written: left out, so the tier asks for a live pass whenever the
      // policy names a vitals service, even one added in code after the file
      // was read.
      requireSession: own(tv, 'requireSession') ? r.bool(tv, 'requireSession', tp, true) : undefined,
      trustThreshold: threshold,
      authority,
      intentSealMaxAge: seal,
    });
  }
  const freshness = {
    defaultTier: defaultTierName,
    authorityEpochMaxStep: r.int(f, 'authorityEpochMaxStep', '/freshness', 1, 1, 1_000_000),
    tiers,
  };

  // network
  const n = r.obj(doc.network, '/network', ['replayStore', 'didResolution', 'fetchHosts', 'fetchBudget', 'allowedHosts', 'allowedOrigins', 'workers', 'maxPending', 'maxPendingPerHost']);
  let store = (own(n, 'replayStore') ? n.replayStore : 'memory') as unknown;
  const override = env.VOUCH_REPLAY_STORE;
  if (override !== undefined && override.trim() !== '') store = override.trim();
  if (typeof store !== 'string' || !REPLAY_RE.test(store)) {
    // Never echo the value: a Redis URL can carry a password.
    r.err('/network/replayStore', 'must be "memory" or a redis://, rediss:// or unix:// URL');
    store = 'memory';
  }
  const network = {
    replayStore: store as string,
    didResolution: r.bool(n, 'didResolution', '/network', true),
    fetchHosts: r.hosts(n, 'fetchHosts', '/network'),
    fetchBudget: r.seconds(n, 'fetchBudget', '/network', 20, 'fetchBudget'),
    allowedHosts: r.hosts(n, 'allowedHosts', '/network'),
    allowedOrigins: r.origins(n, 'allowedOrigins', '/network'),
    workers: r.int(n, 'workers', '/network', 8, 1, 256),
    maxPending: r.int(n, 'maxPending', '/network', 64, 1, 65536),
    maxPendingPerHost: own(n, 'maxPendingPerHost') && n.maxPendingPerHost !== null ? r.int(n, 'maxPendingPerHost', '/network', 1, 1, 65536) : undefined,
  };

  // heartbeat
  const h = r.obj(doc.heartbeat, '/heartbeat', ['vitals', 'quorum', 'client', 'vitalsService']);
  const cl = r.obj(h.client, '/heartbeat/client', ['vitals', 'interval']);
  let url = r.string(cl, 'vitals', '/heartbeat/client', 2048);
  if (url !== undefined && !URL_RE.test(url)) {
    r.err('/heartbeat/client/vitals', 'must be an http:// or https:// URL');
    url = undefined;
  }
  const heartbeat: HeartbeatPolicy = {
    vitals: r.dids(h, 'vitals', '/heartbeat', false, 16),
    quorum: r.int(h, 'quorum', '/heartbeat', 1, 1, 16),
    client: { vitals: url, interval: r.seconds(cl, 'interval', '/heartbeat/client', 60, 'clientInterval') },
    vitalsService: own(h, 'vitalsService') ? readVitals(r, h.vitalsService) : undefined,
  };

  // signing
  const sg = r.obj(doc.signing, '/signing', [
    'defaultValidity',
    'maxValidity',
    'hybrid',
    'consent',
    'allowAnyAction',
    'allowGrants',
  ]);
  const defaultValidity = r.seconds(sg, 'defaultValidity', '/signing', 300, 'defaultValidity');
  const maxValidity = r.seconds(sg, 'maxValidity', '/signing', 3600, 'maxValidity');
  if (defaultValidity > maxValidity) r.err('/signing/defaultValidity', 'default validity is longer than the maximum');
  let consent = (own(sg, 'consent') ? sg.consent : 'never') as SigningPolicy['consent'];
  if (!['never', 'first-use', 'always'].includes(consent)) {
    r.err('/signing/consent', 'must be "never", "first-use" or "always"');
    consent = 'never';
  }
  const signing: SigningPolicy = {
    defaultValidity,
    maxValidity,
    hybrid: r.bool(sg, 'hybrid', '/signing', true),
    consent,
    allowAnyAction: r.bool(sg, 'allowAnyAction', '/signing', false),
    allowGrants: r.bool(sg, 'allowGrants', '/signing', false),
  };

  // robotics
  const rb = r.obj(doc.robotics, '/robotics', ['maxInputBytes', 'maxItems']);
  const robotics: RoboticsPolicy = {
    maxInputBytes: r.ceiling(rb, 'maxInputBytes', '/robotics', DEFAULT_ROBOTICS_MAX_INPUT_BYTES, 1024 * 1024, ROBOTICS_CEILING_BYTES, 'bytes'),
    maxItems: r.ceiling(rb, 'maxItems', '/robotics', DEFAULT_ROBOTICS_MAX_ITEMS, 10_000, ROBOTICS_CEILING_ITEMS, 'items'),
  };

  const audit = readAudit(r, doc);

  if (checks.chain === 'required' && trust.roots.length === 0) {
    r.err('/checks/chain', 'a chain is required but trust.roots is empty, so nothing says where a chain may start');
  }
  if (trust.acceptDelegates === true && trust.roots.length === 0) {
    r.err('/trust/acceptDelegates', 'accepting delegates needs trust.roots');
  }
  if (heartbeat.quorum > Math.max(1, heartbeat.vitals.length)) {
    r.err('/heartbeat/quorum', 'quorum is larger than the number of trusted vitals services');
  }
  if (r.errors.length > 0) throw new PolicyError(r.errors.join('\n'));
  const policy = Object.freeze({
    version: 1,
    target,
    trust: Object.freeze(trust),
    credential: Object.freeze(credential),
    checks: Object.freeze(checks),
    rules,
    freshness: Object.freeze(freshness),
    network: Object.freeze(network),
    heartbeat: Object.freeze(heartbeat),
    signing: Object.freeze(signing),
    robotics: Object.freeze(robotics),
    audit: Object.freeze(audit),
    source,
  }) as Policy;
  keepPolicyText(policy, document);
  return policy;
}

const rulesFor = (policy: Policy, did: string): number =>
  (policy.rules as unknown as { byDid?: Map<string, unknown[]> }).byDid?.get(did)?.length ?? 0;

/**
 * Which grant breaks `credential.maxGrantLifetime`: the index of the first
 * one, root first, that lasts longer than `limit` seconds or whose start or
 * end is missing or unreadable, or undefined when every grant keeps it
 * (always undefined with no limit). A grant that lasts exactly `limit` keeps
 * it. `test-vectors/grant-lifetime` holds every language to the same answers.
 *
 * @example
 * grantTooLong([['2026-01-01T00:00:00Z', '2026-03-01T00:00:00Z']], 30 * 86400); // 0
 */
export function grantTooLong(windows: ReadonlyArray<readonly [unknown, unknown]>, limit: number | undefined): number | undefined {
  if (limit === undefined) return undefined;
  const most = BigInt(Math.trunc(limit)) * 1_000_000_000n;
  for (let i = 0; i < windows.length; i++) {
    const from = tryParseProtocolTimeNs(windows[i][0]);
    const until = tryParseProtocolTimeNs(windows[i][1]);
    if (from === null || until === null || until - from > most) return i;
  }
  return undefined;
}

/**
 * True when a signer with DID `did` may sign something under `policy`: the
 * rules name it, or `signing.allowAnyAction` is set, or there is a `"*"` rule
 * and the signer is one of the callers `trust` accepts, or could be with a
 * grant from a root.
 */
export function signerMaySign(policy: Policy, did: string): boolean {
  if (policy.signing.allowAnyAction || rulesFor(policy, did) > 0) return true;
  if (rulesFor(policy, ANY) === 0) return false;
  const { issuers, keys, roots, allowAnyIssuer } = policy.trust;
  return allowAnyIssuer || issuers.includes(did) || keys.has(did) || roots.includes(did) || delegatesAccepted(policy.trust);
}

/** The start-up check of a signer. @throws PolicyError */
export function checkSigner(policy: Policy, did: string): void {
  if (!signerMaySign(policy, did)) {
    const shown = cut(did);
    const star =
      rulesFor(policy, ANY) > 0 ? ' (a "*" rule is for the callers in "trust", and this DID is not one)' : '';
    throw new PolicyError(
      `the signer has no rules for its own DID ${shown}${star}. Add what it may sign to "rules", for example ` +
        `{"did": "${shown}", "allow": [{"action": "read_report", "target": "files", "resource": "reports/**"}]}`,
    );
  }
}

// -- finding and reading the file ---------------------------------------------

export { vouchDir };

/** The command-line tools' personal policy: `$VOUCH_DIR/policy.json`. */
export function cliPolicyPath(env: Record<string, string | undefined> = process.env): string {
  return inFolder(vouchDir(env), CLI_POLICY_FILE);
}

/** The file the search order names, or undefined. */
export function findPolicyFile(file: string | undefined, env: Record<string, string | undefined>, cli = false): string | undefined {
  if (file) return file;
  const named = (env.VOUCH_POLICY ?? '').trim();
  if (named) return named;
  const found = DEFAULT_POLICY_FILES.find((name) => fs.existsSync(name));
  if (found) return found;
  if (cli && fs.existsSync(cliPolicyPath(env))) return cliPolicyPath(env);
  return undefined;
}

/** The command is in the Python package; npm users may not have it. */
const WRITE_ONE =
  'To write one: pip install vouch-protocol, then vouch policy init --root yourcompany.com';

function noPolicyMessage(cli: boolean): string {
  let places = 'pass one in code (or --policy), set VOUCH_POLICY, or put vouch-policy.json in the working directory';
  if (cli) places += ', or save one at $VOUCH_DIR/policy.json';
  return `no policy file: ${places}. ${WRITE_ONE}`;
}


/** Read the policy file under the file rules (regular file, 1 MiB, owner-only writes). */
export function readPolicyBytes(file: string): Buffer {
  const raw = readOwnFile(file, 'policy file');
  if (raw === undefined) {
    throw new PolicyError(
      `${file}: there is no such file. To make it: pip install vouch-protocol, then ` +
        `vouch policy init ${shellQuote(file)} --root yourcompany.com`,
    );
  }
  return raw;
}

/**
 * Read a file only this user (or root) can change, under the policy file's
 * rules: a regular file of at most 1 MiB. `kind` names it in the errors.
 *
 * @returns its bytes, or undefined when there is no such file.
 * @throws PolicyError it cannot be read, or breaks a rule.
 */
export function readOwnFile(file: string, kind: string): Buffer | undefined {
  let fd: number;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? 'Error';
    if (code === 'ENOENT') return undefined;
    throw new PolicyError(`${file}: cannot read the ${kind} (${code})`);
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new PolicyError(`${file}: cannot read the ${kind} (not a regular file)`);
    if (othersCanWrite(st)) {
      const fix = ownedByAnother(st) ? 'it belongs to another user' : `to fix it, run: chmod go-w ${shellQuote(file)}`;
      throw new PolicyError(`${file}: ${kind} can be changed by other users (${fix})`);
    }
    if (st.size > MAX_POLICY_BYTES) throw new PolicyError(`${file}: ${kind} is larger than 1 MiB`);
    const buf = Buffer.alloc(MAX_POLICY_BYTES + 1);
    let total = 0;
    for (;;) {
      const n = fs.readSync(fd, buf, total, buf.length - total, null);
      if (n === 0) break;
      total += n;
      if (total > MAX_POLICY_BYTES) break;
    }
    if (total > MAX_POLICY_BYTES) throw new PolicyError(`${file}: ${kind} is larger than 1 MiB`);
    return buf.subarray(0, total);
  } finally {
    fs.closeSync(fd);
  }
}

type YamlParse = (text: string) => unknown;

function defaultYamlParse(): YamlParse | undefined {
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const yaml = require('yaml');
    return (text: string) => {
      const doc = yaml.parseDocument(text, { schema: 'core', merge: false, uniqueKeys: true, prettyErrors: false });
      // Any warning (an unknown tag such as !foo or !!binary) is an error, as
      // in the Python reference.
      const [first] = [...doc.errors, ...doc.warnings];
      if (first) throw new JsonSyntaxError('not valid YAML', text.slice(0, first.pos[0]).split('\n').length);
      return yamlNodeToPlain(yaml, doc.contents);
    };
  } catch {
    return undefined;
  }
}

/**
 * Decode and parse a policy document.
 * @returns the document and the problems found inside it.
 * @throws PolicyError the text is not valid JSON (or YAML) at all.
 */
export function parsePolicyText(raw: Uint8Array, source: string, options: { yaml?: boolean; yamlParse?: YamlParse } = {}): { document: unknown; problems: Problem[] } {
  const kind = options.yaml ? 'YAML' : 'JSON';
  if (raw.length >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
    throw new PolicyError(`${source}: not valid ${kind} (it starts with a byte-order mark)`);
  }
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw);
  } catch {
    throw new PolicyError(`${source}: not valid ${kind} (not UTF-8 text)`);
  }
  try {
    if (!options.yaml) return parseStrictJson(text);
    const parse = options.yamlParse ?? defaultYamlParse();
    if (!parse) {
      throw new PolicyError(`${source}: not valid YAML (reading YAML needs the yaml package: npm install yaml, or write the policy as JSON)`);
    }
    if (/(^|[\s[{,])[&*][^\s]/m.test(text) || /^\s*<<\s*:/m.test(text)) {
      throw new PolicyError(`${source}: not valid YAML (anchors, aliases and merge keys are not allowed)`);
    }
    const problems: Problem[] = [];
    const document = checkPlainDocument(parse(text), problems);
    return { document, problems };
  } catch (error) {
    if (error instanceof PolicyError) throw error;
    if (error instanceof JsonTooDeepError || error instanceof RangeError) {
      throw new PolicyError(`${source}: nested more than ${MAX_DEPTH} levels`);
    }
    const near = error instanceof JsonSyntaxError && error.line !== undefined ? ` (near line ${error.line})` : '';
    throw new PolicyError(`${source}: not valid ${kind}${near}`);
  }
}

/**
 * Load the policy: `path`, else `VOUCH_POLICY`, else `./vouch-policy.json`
 * (then `.yaml`, `.yml`); with `cli`, also `$VOUCH_DIR/policy.json`. The file
 * must be a regular file of at most 1 MiB that only its owner can change. JSON
 * is strict; YAML needs the `yaml` package (or `yamlParse`).
 *
 * @throws PolicyError no policy file is found, or it does not load (every
 *   problem at once, one per line).
 *
 * @example
 * ```ts
 * import { loadPolicy } from '@vouch-protocol-official/sdk';
 *
 * import * as fs from 'node:fs';
 * import * as os from 'node:os';
 * import * as path from 'node:path';
 *
 * const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'policy-')), 'vouch-policy.json');
 * fs.writeFileSync(file, JSON.stringify({ version: 1, target: 'billing-api' }), { mode: 0o600 });
 * const policy = loadPolicy(file);
 * console.log(policy.target); // billing-api
 * ```
 */
export function loadPolicy(
  file?: string,
  options: { env?: Record<string, string | undefined>; cli?: boolean; yamlParse?: YamlParse } = {},
): Policy {
  const env = options.env ?? process.env;
  const found = findPolicyFile(file, env, options.cli ?? false);
  if (!found) throw new PolicyError(noPolicyMessage(options.cli ?? false));
  const raw = readPolicyBytes(found);
  const lower = found.toLowerCase();
  const { document, problems } = parsePolicyText(raw, found, {
    yaml: lower.endsWith('.yaml') || lower.endsWith('.yml'),
    yamlParse: options.yamlParse,
  });
  const policy = Object.freeze({ ...policyFromObject(document, { source: found, env, problems }), file: pathAsWritten(found) });
  keepPolicyText(policy, document);
  return policy;
}

/** A Policy from what a component was given: a Policy, a path, a document, or nothing (the search order). */
export function resolvePolicy(policy?: Policy | string | Record<string, unknown>, options: { env?: Record<string, string | undefined> } = {}): Policy {
  if (policy === undefined || typeof policy === 'string') return loadPolicy(policy, options);
  if (policy === null || typeof policy !== 'object') throw new PolicyError('a policy is a Policy, a file path or an object');
  if ((policy as Policy).rules instanceof RuleSet && own(policy, 'source')) return policy as Policy;
  return policyFromObject(policy, options);
}

export { RuleSet, RuleError, loadPolicyRules } from './rules';
