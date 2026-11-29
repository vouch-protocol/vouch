/**
 * v1.7 capability attenuation: the non-expansion rule over the six delegation
 * dimensions, verifier cost budgets, and chain-cascade revocation
 * (Specification 9.3-9.6).
 *
 * Faithful port of `vouch/attenuation.py` and core/vouch-core/src/attenuation.rs;
 * they MUST agree verdict-for-verdict against test-vectors/delegation-attenuation.
 *
 * Security posture: default-deny. Any malformed input or ambiguous comparison
 * rejects, because delegation grants authority and a false "valid" is an
 * authority-escalation bug.
 *
 * The rules, in plain terms (the same in every language):
 *
 * - A dimension a link leaves out is inherited from its parent. A dimension a
 *   link writes down must be well formed: `null` or the wrong type is refused
 *   on every link, so nobody can erase a bound by writing `null`.
 * - A parent bound that is malformed refuses the step: the child cannot be
 *   shown to be inside it.
 * - A resource is refused when it holds a backslash, `%2F` or `%5C` (any
 *   case), an ASCII control character, or a `.` or `..` path segment (also
 *   spelled with `%2e`), because a server that normalises the URL would land
 *   outside the parent's resource.
 * - A child rate can never allow a burst its parent forbids, in exact
 *   integers: `child.limit <= parent.limit` and
 *   `child.limit * ceil(parent.window / child.window) <= parent.limit`.
 * - Every number in a budget or a rate is an integer of the right range.
 * - Times follow the one strict grammar in ./timefmt, compared to the
 *   nanosecond.
 * - There is no fixed depth limit; a caller may set `maxDepth`. An encoded
 *   chain larger than 1 MiB is refused, and so is JSON nested deeper than 128
 *   levels.
 */

import { canonicalize } from './jcs';
import { parseProtocolTimeNs } from './timefmt';

/** Largest integer every language represents exactly (2^53 - 1). */
export const MAX_SAFE_INTEGER = Number.MAX_SAFE_INTEGER;

/** Deepest JSON nesting a delegation chain may use (the Rust parser's limit). */
export const MAX_JSON_NESTING = 128;

/** Largest encoded chain (compact JSON, UTF-8) a verifier will look at. */
export const MAX_CHAIN_BYTES = 1024 * 1024;

const MAX_CLOCK_SKEW = 120;
const NS_PER_SECOND = 1_000_000_000n;

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = any;

export interface Verdict {
  valid: boolean;
  code?: string;
  dimension?: string;
  limit?: string;
  linkIndex?: number;
  detail?: string;
}

// ---------------------------------------------------------------------------
// Small value checks
// ---------------------------------------------------------------------------

function isObj(v: Json): boolean {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function has(o: Json, k: string): boolean {
  return isObj(o) && Object.prototype.hasOwnProperty.call(o, k);
}

/** A JSON number: finite, never a boolean. */
function isNumber(v: Json): boolean {
  return typeof v === 'number' && Number.isFinite(v);
}

/** The integer value of `v` when it is a JSON number with an integral value in [low, high]. */
function asInt(v: Json, low: number, high: number): number | null {
  if (!isNumber(v) || !Number.isInteger(v)) return null;
  if (v < low || v > high) return null;
  return v;
}

/**
 * True when `value` nests arrays or objects deeper than `limit` levels. Walks
 * with an explicit stack, so a hostile value cannot exhaust the call stack.
 * A scalar has depth 0 and `[]` has depth 1.
 */
export function jsonNestingExceeds(value: Json, limit = MAX_JSON_NESTING): boolean {
  const stack: Array<[Json, number]> = [[value, 0]];
  while (stack.length) {
    const [item, d] = stack.pop()!;
    if (item === null || typeof item !== 'object') continue;
    const depth = d + 1;
    if (depth > limit) return true;
    const children = Array.isArray(item) ? item : Object.values(item);
    for (const child of children) {
      if (child !== null && typeof child === 'object') stack.push([child, depth]);
    }
  }
  return false;
}

/**
 * UTF-8 length of the JCS (RFC 8785) form of `value`, the size every language
 * measures a delegation chain by.
 *
 * @throws Error the value nests deeper than {@link MAX_JSON_NESTING} or is
 *   not plain JSON (a number that is not finite, a lone surrogate).
 */
export function encodedSize(value: Json): number {
  if (jsonNestingExceeds(value)) throw new Error('delegation chain nests too deeply');
  if (!plainJsonValues(value)) throw new Error('delegation chain is not plain JSON');
  try {
    return canonicalize(value).length;
  } catch {
    throw new Error('delegation chain is not plain JSON');
  }
}

/**
 * The cost limit a delegation chain breaks, or null: `depth` when the caller
 * set `maxDepth` and the chain has more links, `size` when its compact JSON
 * encoding is larger than `maxBytes` (1 MiB by default). There is no default
 * depth limit. Run it before checking any signature.
 *
 * @throws Error the chain is not plain JSON or nests deeper than 128 levels
 *   (the caller reports it as malformed).
 */
export function chainBudgetExceeded(
  chain: Json,
  opts: { maxDepth?: number | null; maxBytes?: number } = {}
): 'depth' | 'size' | null {
  const maxDepth = opts.maxDepth ?? null;
  if (maxDepth !== null && Array.isArray(chain) && chain.length > maxDepth) return 'depth';
  if (encodedSize(chain) > (opts.maxBytes ?? MAX_CHAIN_BYTES)) return 'size';
  return null;
}

/** Equality in the JSON data model: numbers by value, a boolean is never a number. */
function jsonEqual(a: Json, b: Json): boolean {
  if (typeof a === 'boolean' || typeof b === 'boolean') return a === b;
  if (typeof a === 'number' || typeof b === 'number') return isNumber(a) && isNumber(b) && a === b;
  if (typeof a === 'string' || typeof b === 'string') return a === b;
  if (a === null || b === null) return a === b;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((x, i) => jsonEqual(x, b[i]));
  }
  if (isObj(a) && isObj(b)) {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    if (ka.length !== kb.length) return false;
    return ka.every((k) => has(b, k) && jsonEqual(a[k], b[k]));
  }
  return false;
}

// ---------------------------------------------------------------------------
// Dimension helpers
// ---------------------------------------------------------------------------

/** A string or an array of strings -> Set; anything else (null included) throws. */
function stringSet(v: Json): Set<string> {
  if (typeof v === 'string') return new Set([v]);
  if (Array.isArray(v)) {
    const out = new Set<string>();
    for (const item of v) {
      if (typeof item !== 'string') throw new Error('action/target array must be strings');
      out.add(item);
    }
    return out;
  }
  throw new Error('action/target must be a string or array of strings');
}

/**
 * True when a resource could escape its parent once a server normalises it:
 * a backslash, `%2F` or `%5C` in any case, an ASCII control character, or a
 * `.` / `..` segment (with `%2e` read as `.`) before the first `?` or `#`.
 */
export function resourceIsUnsafe(resource: string): boolean {
  const lowered = resource.toLowerCase();
  if (resource.includes('\\') || lowered.includes('%2f') || lowered.includes('%5c')) return true;
  for (let i = 0; i < resource.length; i++) {
    const c = resource.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  const path = lowered.split(/[?#]/, 1)[0];
  for (const segment of path.split('/')) {
    const s = segment.split('%2e').join('.');
    if (s === '.' || s === '..') return true;
  }
  return false;
}

/**
 * True when `child` equals `parent` or extends it at a `/` boundary (trailing
 * slashes ignored) and `child` is not an unsafe resource.
 */
export function resourceWithin(child: string, parent: string): boolean {
  if (resourceIsUnsafe(child)) return false;
  const c = child.replace(/\/+$/, '');
  const p = parent.replace(/\/+$/, '');
  if (c === p) return true;
  return c.length > p.length && c.startsWith(p) && c[p.length] === '/';
}

// P[nM][nD][T[nH][nM][nS]]: ISO-8601 order, ASCII digits only. A month in the
// date part counts as 30 days.
const DURATION = /^P(?:([0-9]+)M)?(?:([0-9]+)D)?(?:T(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+)S)?)?$/;
const DURATION_UNITS = [2_592_000n, 86_400n, 3_600n, 60n, 1n];
const MAX_DURATION_DIGITS = 16;

/**
 * Seconds in an ISO-8601 duration `P[nM][nD][T[nH][nM][nS]]`. Digits are ASCII
 * only, every field and the total are at most 2^53 - 1, and at least one field
 * is present. A month in the date part is 30 days.
 */
export function parseDurationSeconds(s: Json): number {
  if (typeof s !== 'string') throw new Error('a duration is a string');
  const m = DURATION.exec(s);
  if (!m || s === 'P' || s === 'PT' || s.endsWith('T')) {
    throw new Error(`invalid duration: ${JSON.stringify(s.slice(0, 64))}`);
  }
  let total = 0n;
  let sawField = false;
  for (let i = 0; i < 5; i++) {
    const digits = m[i + 1];
    if (digits === undefined) continue;
    if (digits.length > MAX_DURATION_DIGITS) throw new Error('duration field is too large');
    total += BigInt(digits) * DURATION_UNITS[i];
    sawField = true;
  }
  if (!sawField) throw new Error(`invalid duration: ${JSON.stringify(s.slice(0, 64))}`);
  if (total > BigInt(MAX_SAFE_INTEGER)) throw new Error('duration is too large');
  return Number(total);
}

/**
 * True when a child rate can never allow more events than its parent. The
 * parent allows `parentLimit` events in any `parentWindow` seconds. A child
 * window as long as the parent's (or longer) can spend its whole limit in one
 * burst, so it needs `childLimit <= parentLimit`. A shorter child window
 * repeats `ceil(parentWindow / childWindow)` times inside one parent window,
 * so it needs `childLimit * ceil(...) <= parentLimit`. Under 10 per hour: 240
 * per day is refused (240 at once), 1 per minute is refused (60 in an hour),
 * 2 per 12 minutes is allowed (10 in an hour). Exact integers, no overflow.
 * Mirrors `vouch.attenuation.rate_within`.
 */
export function rateWithin(
  childLimit: bigint,
  childWindow: bigint,
  parentLimit: bigint,
  parentWindow: bigint
): boolean {
  const repeats = (parentWindow + childWindow - 1n) / childWindow;
  return childLimit <= parentLimit && childLimit * repeats <= parentLimit;
}

/** `[limit, windowSeconds]` of a rate object. */
function parseRate(rate: Json): [bigint, bigint] {
  if (!isObj(rate)) throw new Error('rate must be an object');
  const limit = asInt(rate.limit, 0, MAX_SAFE_INTEGER);
  if (limit === null) throw new Error('rate.limit must be an integer from 0 to 2^53 - 1');
  const secs = parseDurationSeconds(rate.window);
  if (secs <= 0) throw new Error('rate.window must be positive');
  return [BigInt(limit), BigInt(secs)];
}

/**
 * Child policy is equal to or stricter than the parent's. A numeric "max*" key
 * is a ceiling, a "min*" key a floor, any other numeric key must be restated
 * unchanged; other values must be equal in the JSON data model.
 */
function policyNotWeaker(parent: Json, child: Json): boolean {
  if (!isObj(parent) || !isObj(child)) return false;
  for (const k of Object.keys(parent)) {
    if (!has(child, k)) return false;
    const pv = parent[k];
    const cv = child[k];
    const pNum = isNumber(pv);
    const cNum = isNumber(cv);
    if (pNum && cNum) {
      if (k.startsWith('max')) {
        if (cv > pv) return false;
      } else if (k.startsWith('min')) {
        if (cv < pv) return false;
      } else if (cv !== pv) {
        return false;
      }
    } else if (pNum !== cNum) {
      return false;
    } else if (!jsonEqual(pv, cv)) {
      return false;
    }
  }
  return true;
}

/** A link's `[validFrom, validUntil]` in nanoseconds; null when absent. Throws when present but malformed. */
function windowOf(link: Json): [bigint | null, bigint | null] {
  const vf = has(link, 'validFrom') ? parseProtocolTimeNs(link.validFrom) : null;
  const vu = has(link, 'validUntil') ? parseProtocolTimeNs(link.validUntil) : null;
  return [vf, vu];
}

/**
 * The first dimension a link writes down in a form that cannot be compared,
 * or null. `null` is malformed everywhere.
 */
export function malformedDimension(link: Json): string | null {
  if (!isObj(link)) return 'action';
  const intent = has(link, 'intent') ? link.intent : {};
  if (!isObj(intent)) return 'action';
  for (const dim of ['action', 'target']) {
    if (has(intent, dim)) {
      try {
        stringSet(intent[dim]);
      } catch {
        return dim;
      }
    }
  }
  if (has(intent, 'resource')) {
    const res = intent.resource;
    if (typeof res !== 'string' || resourceIsUnsafe(res)) return 'resource';
  }
  try {
    windowOf(link);
  } catch {
    return 'time';
  }
  if (has(link, 'rate')) {
    try {
      parseRate(link.rate);
    } catch {
      return 'rate';
    }
  }
  if (has(link, 'policy')) {
    if (!isObj(link.policy) || jsonNestingExceeds(link.policy)) return 'policy';
  }
  return null;
}

/**
 * Map a signed Vouch credential onto the six-dimension link shape that
 * `nonExpansion` compares (Specification 9.2): action / target / resource from
 * `credentialSubject.intent`, time from `validFrom` / `validUntil`, rate and
 * policy from `intent.rate` / `intent.policy`, subject from `intent.delegatee`.
 * Mirrors `vouch.attenuation.capability_view` (Python reference).
 */
export function capabilityView(credential: Json, includeTime = true): Json {
  const subject = credential?.credentialSubject;
  const intent: Json =
    subject && typeof subject === 'object' && subject.intent && typeof subject.intent === 'object'
      ? subject.intent
      : {};
  let issuer = credential?.issuer;
  if (Array.isArray(issuer)) issuer = issuer.length ? issuer[0] : null;
  const dims: Json = {};
  for (const k of ['action', 'target', 'resource', 'amount']) {
    if (k in intent) dims[k] = intent[k];
  }
  const view: Json = {
    issuer: issuer ?? null,
    subject: intent.delegatee ?? null,
    intent: dims,
  };
  if (includeTime) {
    for (const k of ['validFrom', 'validUntil']) {
      if (credential && k in credential) view[k] = credential[k];
    }
  }
  for (const k of ['rate', 'policy']) {
    if (k in intent) view[k] = intent[k];
  }
  return view;
}

/**
 * Returns the offending dimension if `child` broadens `parent`, else null. A
 * malformed dimension on either side is reported as that dimension: a child
 * cannot erase a bound with `null`, and nothing can be shown to sit inside a
 * malformed parent bound.
 */
export function nonExpansion(parent: Json, child: Json): string | null {
  let dim = malformedDimension(child);
  if (dim !== null) return dim;
  dim = malformedDimension(parent);
  if (dim !== null) return dim;
  const pIntent = has(parent, 'intent') ? parent.intent : {};
  const cIntent = has(child, 'intent') ? child.intent : {};

  for (const d of ['action', 'target']) {
    if (has(cIntent, d) && has(pIntent, d)) {
      const p = stringSet(pIntent[d]);
      for (const a of stringSet(cIntent[d])) if (!p.has(a)) return d;
    }
  }

  if (has(cIntent, 'resource') && has(pIntent, 'resource')) {
    if (!resourceWithin(cIntent.resource, pIntent.resource)) return 'resource';
  }

  const [cf, cu] = windowOf(child);
  const [pf, pu] = windowOf(parent);
  if (cf !== null && pf !== null && cf < pf) return 'time';
  if (cu !== null && pu !== null && cu > pu) return 'time';

  // rate: never a burst the parent forbids, in exact integers.
  if (has(child, 'rate') && has(parent, 'rate')) {
    const [cl, cs] = parseRate(child.rate);
    const [pl, ps] = parseRate(parent.rate);
    if (!rateWithin(cl, cs, pl, ps)) return 'rate';
  }

  const pPol = has(parent, 'policy') ? parent.policy : null;
  if (has(child, 'policy') && pPol !== null && pPol !== undefined) {
    if (!policyNotWeaker(pPol, child.policy)) return 'policy';
  }

  // spend: an action's intent.amount stays within the parent's maxSpend.
  if (isObj(pPol) && has(pPol, 'maxSpend') && has(cIntent, 'amount')) {
    const amount = cIntent.amount;
    const cap = pPol.maxSpend;
    if (!isNumber(amount) || !isNumber(cap) || amount > cap) return 'policy';
  }

  return null;
}

/**
 * The child's effective capability: any dimension it omits is inherited
 * unchanged from its parent's effective capability (Specification 9.2).
 * `amount` is per action and is never inherited.
 */
export function inherit(parentEffective: Json, child: Json): Json {
  const out: Json = { ...child };
  const pIntent = isObj(parentEffective?.intent) ? parentEffective.intent : {};
  const cIntent: Json = isObj(child?.intent) ? { ...child.intent } : {};
  for (const k of ['action', 'target', 'resource']) {
    if (!has(cIntent, k) && has(pIntent, k)) cIntent[k] = pIntent[k];
  }
  out.intent = cIntent;
  for (const k of ['rate', 'policy', 'validFrom', 'validUntil']) {
    if ((out[k] === undefined || out[k] === null) && parentEffective?.[k] !== undefined && parentEffective?.[k] !== null) {
      out[k] = parentEffective[k];
    }
  }
  return out;
}

/**
 * Walk root to leaf comparing each step against its parent's EFFECTIVE
 * capability (inherited dimensions included). Returns the first offending
 * dimension, or null. A malformed dimension on the root is reported too.
 */
export function firstBroaderStep(views: Json[]): string | null {
  if (views.length === 0) return null;
  const rootDim = malformedDimension(views[0]);
  if (rootDim !== null) return rootDim;
  let effective = views[0];
  for (const child of views.slice(1)) {
    const dim = nonExpansion(effective, child);
    if (dim !== null) return dim;
    effective = inherit(effective, child);
  }
  return null;
}

/** A grant's effective capability, inheriting from the grants in its own chain. */
export function effectiveCapability(credential: Json, includeTime = true): Json {
  const chain = credential?.credentialSubject?.delegationChain;
  let effective: Json | null = null;
  if (Array.isArray(chain)) {
    for (const link of chain) {
      const grant = link?.parentCredential;
      if (grant && typeof grant === 'object') {
        const view = capabilityView(grant, includeTime);
        effective = effective === null ? view : inherit(effective, view);
      }
    }
  }
  const own = capabilityView(credential, includeTime);
  return effective === null ? own : inherit(effective, own);
}

function malformed(detail: string): Verdict {
  return { valid: false, code: 'malformed_delegation', detail };
}

interface ParsedOptions {
  roots: string[] | null;
  revoked: number[];
  maxDepth: number | null;
  maxTtl: number | null;
  skewNs: bigint;
  nowNs: bigint;
}

function checkOptions(
  trustedRoots: Json,
  revokedIndices: Json,
  budget: Json,
  nowIso: Json,
  clockSkewSeconds: Json
): Verdict | ParsedOptions {
  let roots: string[] | null = null;
  if (trustedRoots !== undefined && trustedRoots !== null) {
    if (!Array.isArray(trustedRoots) || !trustedRoots.every((r) => typeof r === 'string')) {
      return malformed('trustedRoots must be a list of strings');
    }
    roots = [...trustedRoots];
  }
  const revoked: number[] = [];
  if (revokedIndices !== undefined && revokedIndices !== null) {
    if (!Array.isArray(revokedIndices)) return malformed('revokedIndices must be a list of integers');
    for (const v of revokedIndices) {
      const idx = asInt(v, 0, MAX_SAFE_INTEGER);
      if (idx === null) return malformed('revokedIndices must be integers from 0 to 2^53 - 1');
      revoked.push(idx);
    }
  }
  const b = budget === undefined || budget === null ? {} : budget;
  if (!isObj(b)) return malformed('budget must be an object');
  let maxDepth: number | null = null;
  let maxTtl: number | null = null;
  if (has(b, 'maxDepth')) {
    maxDepth = asInt(b.maxDepth, 0, MAX_SAFE_INTEGER);
    if (maxDepth === null) return malformed('budget.maxDepth must be an integer from 0 to 2^53 - 1');
  }
  if (has(b, 'maxCumulativeTtlSeconds')) {
    maxTtl = asInt(b.maxCumulativeTtlSeconds, 0, MAX_SAFE_INTEGER);
    if (maxTtl === null) {
      return malformed('budget.maxCumulativeTtlSeconds must be an integer from 0 to 2^53 - 1');
    }
  }
  const skew = asInt(clockSkewSeconds, 0, MAX_CLOCK_SKEW);
  if (skew === null) return malformed(`clockSkewSeconds must be an integer from 0 to ${MAX_CLOCK_SKEW}`);
  let nowNs: bigint;
  try {
    nowNs = parseProtocolTimeNs(nowIso);
  } catch (e) {
    return malformed(`nowIso: ${(e as Error).message}`);
  }
  return { roots, revoked, maxDepth, maxTtl, skewNs: BigInt(skew) * NS_PER_SECOND, nowNs };
}

/**
 * Validate a delegation chain (root to leaf) under the v1.7 rules and return a
 * verdict identical in shape to the core JSON boundary. Mirrors
 * `vouch.attenuation.validate_chain`.
 *
 * `trustedRoots` null (or omitted) skips the root check; a list names the
 * trusted roots, and an empty list trusts nobody. There is no default depth
 * limit; a caller may set `budget.maxDepth`. A chain whose compact JSON is
 * larger than 1 MiB is refused with limit `size`.
 */
export function validateChain(
  chain: Json[],
  trustedRoots: string[] | null = null,
  revokedIndices: number[] | null = null,
  budget: Json = null,
  nowIso: Json = '',
  clockSkewSeconds: Json = 30,
): Verdict {
  const opt = checkOptions(trustedRoots, revokedIndices, budget, nowIso, clockSkewSeconds);
  if ('valid' in opt) return opt;

  if (!Array.isArray(chain) || chain.length === 0) return malformed('empty delegation chain');
  if (opt.maxDepth !== null && chain.length > opt.maxDepth) {
    return { valid: false, code: 'verifier_budget_exceeded', limit: 'depth' };
  }
  let over: 'depth' | 'size' | null;
  try {
    over = chainBudgetExceeded(chain);
  } catch (e) {
    return malformed((e as Error).message);
  }
  if (over !== null) return { valid: false, code: 'verifier_budget_exceeded', limit: over };

  for (let i = 0; i < chain.length; i++) {
    const link = chain[i];
    if (
      !isObj(link) ||
      typeof link.issuer !== 'string' ||
      typeof link.subject !== 'string' ||
      (has(link, 'intent') && !isObj(link.intent))
    ) {
      return malformed(`link ${i} malformed`);
    }
  }
  if (opt.roots !== null && !opt.roots.includes(chain[0].issuer)) {
    return { valid: false, code: 'untrusted_principal' };
  }
  const revoked = opt.revoked.filter((i) => i < chain.length);
  if (revoked.length > 0) {
    return { valid: false, code: 'delegation_revoked', linkIndex: Math.min(...revoked) };
  }

  const rootDim = malformedDimension(chain[0]);
  if (rootDim !== null) return { valid: false, code: 'scope_exceeds_parent', dimension: rootDim };
  let effective = chain[0];
  const windows: Array<[bigint | null, bigint | null]> = [windowOf(chain[0])];
  for (let i = 1; i < chain.length; i++) {
    const parent = chain[i - 1];
    const child = chain[i];
    if (parent.subject !== child.issuer) {
      return { valid: false, code: 'subject_issuer_mismatch', linkIndex: i };
    }
    const dim = nonExpansion(effective, child);
    if (dim !== null) return { valid: false, code: 'scope_exceeds_parent', dimension: dim };
    effective = inherit(effective, child);
    windows.push(windowOf(effective));
  }

  // Effective validity window: the latest start and the earliest end.
  let effStart: bigint | null = null;
  let effEnd: bigint | null = null;
  for (const [vf, vu] of windows) {
    if (vf !== null && (effStart === null || vf > effStart)) effStart = vf;
    if (vu !== null && (effEnd === null || vu < effEnd)) effEnd = vu;
  }
  const now = opt.nowNs;
  const skew = opt.skewNs;
  if (effStart !== null && effEnd !== null && effStart > effEnd) {
    return { valid: false, code: 'outside_validity_window' };
  }
  if (effStart !== null && now < effStart - skew) return { valid: false, code: 'outside_validity_window' };
  if (effEnd !== null && now > effEnd + skew) return { valid: false, code: 'outside_validity_window' };

  // Cumulative TTL over each link's effective window. An open window has no
  // finite TTL, so a TTL budget refuses it.
  if (opt.maxTtl !== null) {
    let total = 0n;
    for (const [vf, vu] of windows) {
      if (vf === null || vu === null) {
        return { valid: false, code: 'verifier_budget_exceeded', limit: 'cumulative_ttl' };
      }
      if (vu > vf) total += vu - vf;
    }
    if (total > BigInt(opt.maxTtl) * NS_PER_SECOND) {
      return { valid: false, code: 'verifier_budget_exceeded', limit: 'cumulative_ttl' };
    }
  }
  return { valid: true };
}

const REQUEST_OPTIONS = ['trustedRoots', 'revokedIndices', 'budget', 'nowIso', 'clockSkewSeconds'];

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/** True when every number is finite and every string (and key) is well-formed UTF-16. */
function plainJsonValues(value: Json): boolean {
  const stack: Json[] = [value];
  while (stack.length) {
    const v = stack.pop();
    if (typeof v === 'number') {
      if (!Number.isFinite(v)) return false;
    } else if (typeof v === 'string') {
      if (LONE_SURROGATE.test(v)) return false;
    } else if (Array.isArray(v)) {
      for (const x of v) stack.push(x);
    } else if (v !== null && typeof v === 'object') {
      for (const [k, x] of Object.entries(v)) {
        if (LONE_SURROGATE.test(k)) return false;
        stack.push(x);
      }
    }
  }
  return true;
}

/**
 * JSON boundary matching the core: request in, verdict JSON out. Infallible.
 * An option that is present must be well formed (null included).
 */
export function validateChainJson(requestJson: string): string {
  if (typeof requestJson !== 'string') return JSON.stringify(malformed('request must be JSON text'));
  let req: Json;
  try {
    req = JSON.parse(requestJson);
  } catch {
    return JSON.stringify(malformed('request json is not valid JSON'));
  }
  // A number that is not finite (1e400 parses to Infinity) or a lone
  // surrogate in any string is not plain JSON: refuse, as every language does.
  if (!plainJsonValues(req)) return JSON.stringify(malformed('request json holds a non-finite number or a lone surrogate'));
  if (!isObj(req)) return JSON.stringify(malformed('request must be a JSON object'));
  if (!Array.isArray(req.chain)) return JSON.stringify(malformed('missing chain array'));
  for (const key of REQUEST_OPTIONS) {
    if (has(req, key) && req[key] === null) return JSON.stringify(malformed(`${key} must not be null`));
  }
  const verdict = validateChain(
    req.chain,
    has(req, 'trustedRoots') ? req.trustedRoots : null,
    has(req, 'revokedIndices') ? req.revokedIndices : null,
    has(req, 'budget') ? req.budget : null,
    has(req, 'nowIso') ? req.nowIso : '',
    has(req, 'clockSkewSeconds') ? req.clockSkewSeconds : 30,
  );
  return JSON.stringify(verdict);
}
