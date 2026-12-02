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
 * Mirrors `vouch/did_webvh.py`, the Python reference, rule for rule. The shared
 * cases in test-vectors/did-webvh are the contract: every refusal has a stable
 * code and a fixed text, and the same log gets the same answer in every
 * language.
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
 * before each entry, so a large log cannot run past it.
 *
 * Mistakes by the caller (a wrong argument type, two queries at once, bad
 * limits) throw a plain `TypeError` or `RangeError`, never a `DidWebvhError`.
 */

import * as crypto from 'crypto';

import { decodeEd25519ProofValue, hashData, verifyEd25519Strict } from './data-integrity';
import { canonicalize } from './jcs';
import { b58decode, b58encode, decode as decodeMultikey, encodeEd25519Public } from './multikey';
import { isWellFormedText, nestingTooDeep, parsePyJson, pyKeys, PyFloat, PyRepeatedMember } from './pycompat';
import { DEFAULT_FETCH_TIMEOUT_MS, safeFetchBytes, SafeFetchError } from './safe-fetch';
import { dateToNs, isProtocolTime, parseProtocolTimeNs, resolveNowNs } from './timefmt';

type Obj = Record<string, unknown>;

/** Every did:webvh DID starts with this, colon included. */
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

function hasOwn(obj: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function isObj(value: unknown): value is Obj {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && !(value instanceof PyFloat);
}

// Strict UTF-8 that keeps a leading U+FEFF, as Python's decoder does.
const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

// ---------------------------------------------------------------------------
// The DID: syntax and the DID-to-HTTPS transformation (spec 3.3, 3.4)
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

const SCID_RE = /^[1-9A-HJ-NP-Za-km-z]{46}$/;
const DOMAIN_CHARS = /^(?:[A-Za-z0-9.-]|%[0-9A-Fa-f]{2})+$/;
const SEGMENT_CHARS = /^(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})+$/;
const ESCAPE = /%([0-9A-Fa-f]{2})/g;
const PORT_RE = /^[1-9][0-9]{0,4}$/;
const LDH = /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$/;
const HEX_LABEL = /^0[xX][0-9A-Fa-f]*$/;
const UNRESERVED = new Set(
  [...'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~'].map((c) => c.charCodeAt(0))
);
// Unicode White_Space, written out so every language uses the same set.
const WHITESPACE = new Set<number>([
  0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680,
  0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a,
  0x2028, 0x2029, 0x202f, 0x205f, 0x3000,
]);

/** Percent-decode `text` exactly once (every `%` already starts a valid escape). */
function decodeOnce(text: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < text.length; ) {
    if (text[i] === '%') {
      out.push(parseInt(text.slice(i + 1, i + 3), 16));
      i += 3;
    } else {
      out.push(text.charCodeAt(i));
      i += 1;
    }
  }
  return Uint8Array.from(out);
}

const UINT64_MAX = (1n << 64n) - 1n;

/**
 * A number the way C's `strtoul(.., 0)` reads one inside `inet_aton` ("0x"
 * hex, a leading "0" octal, else decimal), up to 2^64 - 1. Null when it is
 * not one.
 */
function cNumber(part: string): bigint | null {
  let digits: string;
  let pattern: RegExp;
  let prefix: string;
  if (part.startsWith('0x') || part.startsWith('0X')) {
    digits = part.slice(2);
    pattern = /^[0-9A-Fa-f]+$/;
    prefix = '0x';
  } else if (part.length > 1 && part.startsWith('0')) {
    digits = part.slice(1);
    pattern = /^[0-7]+$/;
    prefix = '0o';
  } else {
    digits = part;
    pattern = /^[0-9]+$/;
    prefix = '';
  }
  if (!pattern.test(digits)) return null;
  const value = BigInt(prefix + digits);
  return value <= UINT64_MAX ? value : null;
}

/** True when `host` is an IPv4 address in any form `inet_aton` accepts. */
function isInetAtonAddress(host: string): boolean {
  const parts = host.split('.');
  if (parts.length === 0 || parts.length > 4) return false;
  const values: bigint[] = [];
  for (const part of parts) {
    const value = cNumber(part);
    if (value === null) return false;
    values.push(value);
  }
  if (values.slice(0, -1).some((v) => v > 255n)) return false;
  return values[values.length - 1] < 1n << BigInt(8 * (5 - parts.length));
}

/** The host and port of the domain component (spec 3.3, "webvh-domain"). */
function parseDomain(component: string): [string, number | null] {
  if (!DOMAIN_CHARS.test(component)) throw invalid('the domain holds a character a did:webvh domain cannot');
  const colons: number[] = [];
  for (const m of component.matchAll(ESCAPE)) {
    if (m[1].toLowerCase() === '3a') colons.push(m.index as number);
  }
  let port: number | null = null;
  if (colons.length > 1) throw invalid('the domain has more than one port separator');
  if (colons.length === 1) {
    const portText = component.slice(colons[0] + 3);
    if (!/^[0-9]+$/.test(portText)) throw invalid('a percent-encoded colon may only come before the port');
    if (!PORT_RE.test(portText) || Number(portText) > 65535) {
      throw invalid('the port must be 1 to 65535, with no leading zero');
    }
    port = Number(portText);
    component = component.slice(0, colons[0]);
  }
  const rawLabels = component.split('.');
  if (rawLabels.some((label) => !label)) throw invalid('a did:webvh domain label is empty');
  if (rawLabels.length < 2) throw invalid('a did:webvh domain needs at least two labels');
  const decoded = decodeOnce(component);
  if (decoded.some((b) => b >= 0x80)) {
    try {
      UTF8.decode(decoded);
    } catch {
      throw invalid('the domain does not decode to UTF-8 text');
    }
    throw fail('unsupported', 'internationalized domains must be written in their A-label (xn--) form');
  }
  const host = UTF8.decode(decoded);
  const labels = host.split('.');
  if (labels.some((label) => !label)) throw invalid('a did:webvh domain label is empty');
  if (!labels.every((label) => LDH.test(label))) {
    throw invalid(
      'a domain label must be 1 to 63 letters, digits or hyphens, not starting or ending with a hyphen'
    );
  }
  if (host.length > 253) throw invalid('the domain is longer than 253 characters');
  const last = labels[labels.length - 1];
  if (/^[0-9]+$/.test(last) || HEX_LABEL.test(last) || isInetAtonAddress(host)) {
    throw invalid('the domain is an IP address, not a domain name');
  }
  if (last.toLowerCase() === 'localhost') throw invalid('localhost is not a did:webvh domain');
  return [host.toLowerCase(), port];
}

/** One path segment, percent-decoded once (spec 3.3, "webvh-path-segment"). */
function parseSegment(segment: string): string {
  if (!segment) throw invalid('a did:webvh path segment is empty');
  if (!SEGMENT_CHARS.test(segment)) throw invalid('a did:webvh path segment holds a character it cannot');
  let decoded: string;
  try {
    decoded = UTF8.decode(decodeOnce(segment));
  } catch {
    throw invalid('a did:webvh path segment does not decode to UTF-8 text');
  }
  if (decoded === '.' || decoded === '..') throw invalid('a did:webvh path segment is . or ..');
  const points = Array.from(decoded, (ch) => ch.codePointAt(0) as number);
  if (points.some((c) => c === 0x2f || c === 0x5c || c < 0x20 || c === 0x7f)) {
    throw invalid('a did:webvh path segment holds /, \\ or a control character');
  }
  if (WHITESPACE.has(points[0]) || WHITESPACE.has(points[points.length - 1])) {
    throw invalid('a did:webvh path segment begins or ends with whitespace');
  }
  return decoded;
}

/**
 * Split a did:webvh DID into its parts, strictly (spec 3.3), before anything
 * is fetched:
 *
 * - the DID starts with `did:webvh:`; the SCID is exactly 46 base58btc
 *   characters (so the `{SCID}` placeholder never parses);
 * - the domain is letters, digits, hyphens, dots and `%XX` escapes. A `%3A`
 *   (either case) followed by 1 to 5 digits at its end is the port, 1 to 65535
 *   with no leading zero; any other `%3A` is refused. It is decoded once, must
 *   be ASCII (a U-label is `unsupported`), and must then be two or more LDH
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
  if (typeof did !== 'string' || !did.startsWith(DID_WEBVH_PREFIX)) throw invalid('not a did:webvh DID');
  let cut = did.length;
  for (const mark of ['/', '?', '#']) {
    const index = did.indexOf(mark);
    if (index !== -1) cut = Math.min(cut, index);
  }
  const bare = did.slice(0, cut);
  const suffix = did.slice(cut);
  const parts = bare.slice(DID_WEBVH_PREFIX.length).split(':');
  if (!SCID_RE.test(parts[0])) throw invalid('the SCID is not 46 base58btc characters');
  if (parts.length < 2) throw invalid('a did:webvh DID needs a domain after the SCID');
  const [host, port] = parseDomain(parts[1]);
  const path = parts.slice(2).map(parseSegment);
  if (suffix) throw fail('unsupported', 'did:webvh DID URLs (a path, query or fragment) are not supported');
  return { did: bare, scid: parts[0], host, port, path };
}

/** True when `did` is a string that starts with `did:webvh:` (colon included). */
export function isDidWebvh(did: unknown): boolean {
  return typeof did === 'string' && did.startsWith(DID_WEBVH_PREFIX);
}

/** A decoded path segment encoded for a URL: unreserved bytes as they are, the rest as uppercase `%XX`. */
function encodeSegment(segment: string): string {
  let out = '';
  for (const b of new TextEncoder().encode(segment)) {
    out += UNRESERVED.has(b) ? String.fromCharCode(b) : '%' + b.toString(16).toUpperCase().padStart(2, '0');
  }
  return out;
}

function logUrl(parsed: DidWebvhParts): string {
  const authority = parsed.port === null ? parsed.host : `${parsed.host}:${parsed.port}`;
  if (parsed.path.length) return `https://${authority}/${parsed.path.map(encodeSegment).join('/')}/did.jsonl`;
  return `https://${authority}/.well-known/did.jsonl`;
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
  return logUrl(parseDidWebvh(did));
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
// Reading the log (step 1 of the check order)
// ---------------------------------------------------------------------------

const ENTRY_MEMBERS = ['versionId', 'versionTime', 'parameters', 'state', 'proof'];
const PROOF_MEMBERS = new Set(['type', 'cryptosuite', 'verificationMethod', 'created', 'proofPurpose', 'proofValue']);
const PROOF_REQUIRED = ['type', 'cryptosuite', 'verificationMethod', 'proofPurpose', 'proofValue'];
const PARAMETERS = [
  'method',
  'scid',
  'updateKeys',
  'nextKeyHashes',
  'witness',
  'watchers',
  'portable',
  'deactivated',
  'ttl',
];

class OutOfRange extends Error {}

/** Refuse a number outside +/-(2^53 - 1) as it is read, in document order. */
function boundNumber(lexeme: string, isFloat: boolean): void {
  if (isFloat) {
    // Also refuses one too large for a double (1e400 is Infinity).
    if (!(Math.abs(Number(lexeme)) <= MAX_SAFE_INTEGER)) throw new OutOfRange();
    return;
  }
  if (lexeme.length - (lexeme.startsWith('-') ? 1 : 0) > 16) throw new OutOfRange(); // 2^53 - 1 has 16 digits
  const value = BigInt(lexeme);
  if (value > BigInt(MAX_SAFE_INTEGER) || value < -BigInt(MAX_SAFE_INTEGER)) throw new OutOfRange();
}

/** The parsed value with every float as a plain number, member order kept. */
function plain(value: unknown): unknown {
  if (value instanceof PyFloat) return value.value;
  if (Array.isArray(value)) return value.map(plain);
  if (isObj(value)) {
    const out: Obj = {};
    for (const key of pyKeys(value)) {
      // Own data property, so a member named "__proto__" stays data.
      Object.defineProperty(out, key, { value: plain(value[key]), writable: true, enumerable: true, configurable: true });
    }
    return out;
  }
  return value;
}

/** True when any string in `value`, member names included, holds a lone surrogate. */
function hasLoneSurrogate(value: unknown): boolean {
  const stack: unknown[] = [value];
  while (stack.length) {
    const item = stack.pop();
    if (typeof item === 'string') {
      if (!isWellFormedText(item)) return true;
    } else if (Array.isArray(item)) {
      // One at a time: spreading a very long list into push() overflows the
      // call stack.
      for (const element of item) stack.push(element);
    } else if (isObj(item)) {
      for (const key of Object.keys(item)) {
        stack.push(key, item[key]);
      }
    }
  }
  return false;
}

/** One log line as an entry object, checked for shape. */
function readLine(line: Uint8Array, number: number, limits: WebvhLimits): Obj {
  if (line.length === 0) throw invalid('the DID log has a blank line', number);
  if (line.length > limits.maxLineBytes) throw fail('tooLarge', 'a DID log line is longer than the limit', number);
  if (line[line.length - 1] === 0x0d) throw invalid('the DID log uses CRLF line endings', number);
  if (line[0] !== 0x7b || line[line.length - 1] !== 0x7d) throw invalid('a DID log line is not one JSON object', number);
  if (nestingTooDeep(line, DID_WEBVH_MAX_DEPTH)) throw invalid('a DID log line is nested too deeply', number);
  let parsed: unknown;
  try {
    parsed = parsePyJson(UTF8.decode(line), { uniqueMembers: true, onNumber: boundNumber });
  } catch (e) {
    if (e instanceof PyRepeatedMember) throw invalid('a DID log line repeats a member name', number);
    if (e instanceof OutOfRange) {
      throw invalid('a DID log line holds a number beyond 2^53 - 1, which not every reader holds exactly', number);
    }
    throw invalid('a DID log line is not valid JSON', number);
  }
  const entry = plain(parsed);
  if (!isObj(entry)) throw invalid('a DID log line is not one JSON object', number);
  if (hasLoneSurrogate(entry)) throw invalid('a DID log line holds text that is not valid Unicode', number);
  if (ENTRY_MEMBERS.some((name) => !hasOwn(entry, name))) throw invalid('a DID log entry is missing a member', number);
  if (Object.keys(entry).length !== ENTRY_MEMBERS.length) {
    throw invalid('a DID log entry has a member did:webvh does not define', number);
  }
  if (
    !(
      typeof entry.versionId === 'string' &&
      typeof entry.versionTime === 'string' &&
      isObj(entry.parameters) &&
      isObj(entry.state)
    )
  ) {
    throw invalid('a DID log entry member has the wrong type', number);
  }
  const proofs = entry.proof;
  if (!Array.isArray(proofs) || proofs.length === 0) {
    throw invalid("a DID log entry's proof is not a non-empty list", number);
  }
  if (proofs.length > limits.maxProofs) throw fail('tooLarge', 'a DID log entry has more proofs than the limit', number);
  if (!proofs.every(isObj)) throw invalid("a DID log entry's proof is not a JSON object", number);
  return entry;
}

/** Every entry of a log, read and shape-checked. */
function readLog(bytes: Uint8Array, limits: WebvhLimits): Obj[] {
  if (bytes.length > limits.maxBytes) throw fail('tooLarge', 'the DID log is larger than the limit');
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    throw invalid('the DID log starts with a byte order mark');
  }
  try {
    UTF8.decode(bytes);
  } catch {
    throw invalid('the DID log is not UTF-8 text');
  }
  const lines: Uint8Array[] = [];
  let start = 0;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0x0a) continue;
    lines.push(bytes.subarray(start, i));
    start = i + 1;
    // Past this many pieces the count is over the limit even after the final
    // newline is set aside; stop splitting.
    if (lines.length > limits.maxEntries + 1) throw fail('tooLarge', 'the DID log has more entries than the limit');
  }
  lines.push(bytes.subarray(start));
  if (lines[lines.length - 1].length === 0) lines.pop(); // the final newline
  if (lines.length === 0) throw invalid('the DID log is empty');
  if (lines.length > limits.maxEntries) throw fail('tooLarge', 'the DID log has more entries than the limit');
  return lines.map((line, i) => readLine(line, i + 1, limits));
}

// ---------------------------------------------------------------------------
// Hashes (spec 3.7.2, 3.7.3, 3.7.6)
// ---------------------------------------------------------------------------

/** base58btc(0x12 0x20 || SHA-256(data)): a SHA-256 multihash. */
function multihashB58(data: Uint8Array): string {
  const digest = crypto.createHash('sha256').update(data).digest();
  const out = new Uint8Array(34);
  out[0] = 0x12;
  out[1] = 0x20;
  out.set(digest, 2);
  return b58encode(out);
}

function jcsHash(value: unknown): string {
  return multihashB58(canonicalize(value));
}

function isSha256Multihash(text: string): boolean {
  let raw: Uint8Array;
  try {
    raw = b58decode(text);
  } catch {
    return false;
  }
  return raw.length === 34 && raw[0] === 0x12 && raw[1] === 0x20 && b58encode(raw) === text;
}

/** A pre-rotation hash: base58btc(multihash(UTF-8 of the Multikey)). */
function keyHash(key: string): string {
  return multihashB58(new TextEncoder().encode(key));
}

/** Every member name and every string value in `value`. */
function stringsAndKeys(value: unknown): [string[], string[]] {
  const keys: string[] = [];
  const strings: string[] = [];
  const stack: unknown[] = [value];
  while (stack.length) {
    const item = stack.pop();
    if (typeof item === 'string') {
      strings.push(item);
    } else if (Array.isArray(item)) {
      for (const element of item) stack.push(element);
    } else if (isObj(item)) {
      for (const key of Object.keys(item)) {
        keys.push(key);
        stack.push(item[key]);
      }
    }
  }
  return [keys, strings];
}

/** `value` with every occurrence of the SCID in a string replaced by `{SCID}`. */
function withPlaceholder(value: unknown, scid: string): unknown {
  if (typeof value === 'string') return value.split(scid).join(SCID_PLACEHOLDER);
  if (Array.isArray(value)) return value.map((v) => withPlaceholder(v, scid));
  if (isObj(value)) {
    const out: Obj = {};
    for (const key of Object.keys(value)) {
      Object.defineProperty(out, key, {
        value: withPlaceholder(value[key], scid),
        writable: true,
        enumerable: true,
        configurable: true,
      });
    }
    return out;
  }
  return value;
}

/** The entry without its proof, every other member kept as data. */
function withoutProof(entry: Obj): Obj {
  const out: Obj = {};
  for (const key of Object.keys(entry)) {
    if (key === 'proof') continue;
    Object.defineProperty(out, key, { value: entry[key], writable: true, enumerable: true, configurable: true });
  }
  return out;
}

/**
 * The SCID is the hash of the first entry with the SCID written as `{SCID}`
 * (spec 3.7.2). The replacement is done on the parsed strings, so an escaped
 * spelling of the SCID is replaced too. A first entry that names the SCID in a
 * member name, or holds the literal `{SCID}`, is refused: readers that replace
 * text and readers that replace values would hash it differently.
 */
function checkScid(entry: Obj, scid: string): void {
  const body = withoutProof(entry);
  const [keys, strings] = stringsAndKeys(body);
  if (keys.some((key) => key.includes(scid))) throw invalid('the first entry uses the SCID in a member name', 1);
  if ([...keys, ...strings].some((text) => text.includes(SCID_PLACEHOLDER))) {
    throw invalid('the first entry holds the literal {SCID}', 1);
  }
  const preliminary = withPlaceholder(body, scid) as Obj;
  preliminary.versionId = SCID_PLACEHOLDER;
  if (jcsHash(preliminary) !== scid) throw invalid('the SCID is not the hash of the first entry', 1);
}

// ---------------------------------------------------------------------------
// Verifying the entries (step 2 of the check order)
// ---------------------------------------------------------------------------

const METHOD_VERSION = /^did:webvh:(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;

function checkMethod(value: unknown, number: number): void {
  if (typeof value !== 'string') throw invalid('method is not a did:webvh method version', number);
  if (value === DID_WEBVH_METHOD) return;
  const m = METHOD_VERSION.exec(value);
  if (!m) throw invalid('method is not a did:webvh method version', number);
  if (number > 1 && Number(m[1]) < 1) throw invalid('a did:webvh log cannot move to a lower method version', number);
  throw fail('unsupported', 'only did:webvh:1.0 logs are supported', number);
}

function isStringList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

/** The parameters in force after an entry. */
interface Active {
  method?: string;
  scid?: string;
  updateKeys: string[];
  nextKeyHashes: string[];
  witness: Obj;
  watchers: string[];
  portable: boolean;
  deactivated: boolean;
  ttl: number;
}

function ed25519Multikey(key: unknown): boolean {
  try {
    return decodeMultikey(key as string).algorithm === 'Ed25519';
  } catch {
    return false;
  }
}

/**
 * Check one entry's parameters and return the parameters active after it
 * (spec 3.7.1), in a fixed order: unknown names, then null, then that the
 * first entry sets method, scid and updateKeys, then each parameter in turn.
 */
function checkParameters(given: Obj, active: Active | null, number: number, limits: WebvhLimits): Active {
  const names = Object.keys(given);
  if (names.some((name) => !PARAMETERS.includes(name))) {
    throw invalid('the parameters hold a member did:webvh v1.0 does not define', number);
  }
  if (names.some((name) => given[name] === null)) throw invalid('a did:webvh parameter is null', number);
  const first = number === 1;
  for (const required of ['method', 'scid', 'updateKeys']) {
    if (first && !hasOwn(given, required)) throw invalid(`the first entry does not set ${required}`, number);
  }

  if (hasOwn(given, 'method')) checkMethod(given.method, number);
  if (hasOwn(given, 'scid')) {
    if (!first) throw invalid('only the first entry may set scid', number);
    if (typeof given.scid !== 'string' || !SCID_RE.test(given.scid)) {
      throw invalid('scid is not 46 base58btc characters', number);
    }
  }
  if (hasOwn(given, 'updateKeys')) {
    const keys = given.updateKeys;
    if (!isStringList(keys)) throw invalid('updateKeys must be a list of Multikey strings', number);
    if (keys.length > limits.maxUpdateKeys) throw fail('tooLarge', 'updateKeys holds more keys than the limit', number);
    for (const key of keys) {
      if (!ed25519Multikey(key)) throw invalid('an updateKeys entry is not an Ed25519 Multikey', number);
    }
    if (new Set(keys).size !== keys.length) throw invalid('updateKeys lists a key twice', number);
  }
  if (hasOwn(given, 'nextKeyHashes')) {
    const hashes = given.nextKeyHashes;
    if (!isStringList(hashes)) throw invalid('nextKeyHashes must be a list of strings', number);
    if (hashes.length > limits.maxNextKeyHashes) {
      throw fail('tooLarge', 'nextKeyHashes holds more hashes than the limit', number);
    }
    if (new Set(hashes).size !== hashes.length) throw invalid('nextKeyHashes lists a hash twice', number);
  }
  if (hasOwn(given, 'witness')) {
    if (!isObj(given.witness)) throw invalid('witness must be a JSON object', number);
    if (Object.keys(given.witness).length > 0) throw fail('unsupported', 'did:webvh witnesses are not supported', number);
  }
  if (hasOwn(given, 'watchers')) {
    const watchers = given.watchers;
    if (!isStringList(watchers)) throw invalid('watchers must be a list of strings', number);
    if (new Set(watchers).size !== watchers.length) throw invalid('watchers lists a URL twice', number);
  }
  if (hasOwn(given, 'portable')) {
    if (typeof given.portable !== 'boolean') throw invalid('portable must be true or false', number);
    if (given.portable && !first) throw invalid('only the first entry may set portable to true', number);
  }
  if (hasOwn(given, 'deactivated') && typeof given.deactivated !== 'boolean') {
    throw invalid('deactivated must be true or false', number);
  }
  if (hasOwn(given, 'ttl')) {
    const ttl = given.ttl;
    if (typeof ttl !== 'number' || !Number.isInteger(ttl) || ttl < 0 || ttl > MAX_TTL) {
      throw invalid('ttl must be a whole number of seconds from 0 to 2^31', number);
    }
  }

  const after: Active =
    first || active === null
      ? { updateKeys: [], nextKeyHashes: [], witness: {}, watchers: [], portable: false, deactivated: false, ttl: DEFAULT_TTL }
      : { ...active, updateKeys: [...active.updateKeys], nextKeyHashes: [...active.nextKeyHashes], witness: { ...active.witness }, watchers: [...active.watchers] };
  if (hasOwn(given, 'method')) after.method = given.method as string;
  if (hasOwn(given, 'scid')) after.scid = given.scid as string;
  if (hasOwn(given, 'updateKeys')) after.updateKeys = [...(given.updateKeys as string[])];
  if (hasOwn(given, 'nextKeyHashes')) after.nextKeyHashes = [...(given.nextKeyHashes as string[])];
  if (hasOwn(given, 'witness')) after.witness = {};
  if (hasOwn(given, 'watchers')) after.watchers = [...(given.watchers as string[])];
  if (hasOwn(given, 'portable')) after.portable = given.portable as boolean;
  if (hasOwn(given, 'deactivated')) after.deactivated = given.deactivated as boolean;
  if (hasOwn(given, 'ttl')) after.ttl = given.ttl as number;
  return after;
}

/**
 * The Multikey a log proof's `did:key:<key>#<key>` names (spec 3.7.4, 3.7.8:
 * the body and the fragment must be the same).
 */
function proofKey(verificationMethod: unknown, number: number): string {
  const shape = "a log entry proof's verificationMethod must be did:key:<key>#<key>";
  if (typeof verificationMethod !== 'string' || !verificationMethod.startsWith('did:key:')) throw invalid(shape, number);
  const rest = verificationMethod.slice('did:key:'.length);
  const hashMark = rest.indexOf('#');
  if (hashMark === -1) throw invalid(shape, number);
  const body = rest.slice(0, hashMark);
  if (body !== rest.slice(hashMark + 1)) throw invalid(shape, number);
  if (!ed25519Multikey(body)) throw invalid("a log entry proof's key is not an Ed25519 Multikey", number);
  return body;
}

const ED25519_P = 2n ** 255n - 19n;
const ED25519_L = 2n ** 252n + 27742317777372353535851937790883648493n;
// Every 32-byte string that decodes to a point of small order (the reference's
// vouch.ed25519_check.small_order_encodings): the eight torsion points, the
// x = 0 points with either sign bit, and the unreduced forms that fit.
const SMALL_ORDER_ENCODINGS = new Set([
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0000000000000000000000000000000000000000000000000000000000000080',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000080',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
]);

function littleEndian(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

/**
 * The reference's check of a signature's form (vouch.ed25519_check.check_signature):
 * R is a reduced encoding (y < p) that is not of small order, and S is below
 * the group order. An R that is not on the curve passes here and then fails
 * verification, so it is "does not verify", never a malformed proofValue.
 */
function signatureFormOk(signature: Uint8Array): boolean {
  const r = signature.subarray(0, 32);
  const y = littleEndian(Uint8Array.from(r, (b, i) => (i === 31 ? b & 0x7f : b)));
  if (y >= ED25519_P) return false;
  if (SMALL_ORDER_ENCODINGS.has(Buffer.from(r).toString('hex'))) return false;
  return littleEndian(signature.subarray(32)) < ED25519_L;
}

/**
 * Every proof on the entry is a valid eddsa-jcs-2022 proof by an authorized
 * update key (spec 3.6.2 step 2, 3.7.4). The signing input is `hashData`:
 * SHA-256 of the JCS proof configuration joined with SHA-256 of the JCS entry
 * without its proof. The entry's half is computed once and shared by every
 * proof. The key and the signature follow the strict Ed25519 rules.
 */
function checkProofs(entry: Obj, authorized: string[], number: number): void {
  // An entry has exactly the five did:webvh members, so it has no @context
  // and the proof configuration is the proof without its proofValue.
  let documentHash: Buffer | null = null;
  for (const proof of entry.proof as Obj[]) {
    if (Object.keys(proof).some((name) => !PROOF_MEMBERS.has(name))) {
      throw invalid('a log entry proof has a member it may not have', number);
    }
    if (PROOF_REQUIRED.some((name) => !hasOwn(proof, name))) throw invalid('a log entry proof is missing a member', number);
    if (proof.type !== PROOF_TYPE) throw invalid('a log entry proof is not a DataIntegrityProof', number);
    if (proof.cryptosuite !== CRYPTOSUITE) throw invalid('a log entry proof must use eddsa-jcs-2022', number);
    if (proof.proofPurpose !== PROOF_PURPOSE) {
      throw invalid("a log entry proof's proofPurpose must be assertionMethod", number);
    }
    if (hasOwn(proof, 'created') && !isProtocolTime(proof.created)) {
      throw invalid("a log entry proof's created is not a valid time", number);
    }
    const key = proofKey(proof.verificationMethod, number);
    if (!authorized.includes(key)) throw invalid('a log entry proof is not made by an authorized update key', number);
    let signature: Uint8Array;
    try {
      signature = decodeEd25519ProofValue(proof.proofValue);
    } catch {
      throw invalid("a log entry proof's proofValue is not an Ed25519 signature", number);
    }
    if (!signatureFormOk(signature)) {
      throw invalid("a log entry proof's proofValue is not an Ed25519 signature", number);
    }
    const unsigned: Obj = {};
    for (const name of Object.keys(proof)) if (name !== 'proofValue') unsigned[name] = proof[name];
    const rawKey = decodeMultikey(key).rawKey;
    if (documentHash === null) documentHash = crypto.createHash('sha256').update(canonicalize(withoutProof(entry))).digest();
    const signingInput = new Uint8Array(64);
    signingInput.set(crypto.createHash('sha256').update(canonicalize(unsigned)).digest(), 0);
    signingInput.set(documentHash, 32);
    if (!verifyEd25519Strict(rawKey, signingInput, signature)) {
      throw invalid('a log entry proof does not verify', number);
    }
  }
}

/**
 * The state's `id` parses as a did:webvh DID with the log's SCID (spec 3.6.2
 * step 6), and is the first entry's id: a DID that is not portable may not
 * move (spec 3.7.7), and moves of a portable DID are not supported.
 */
function checkStateId(state: Obj, scid: string, firstId: string | null, portable: boolean, number: number): string {
  const stateId = hasOwn(state, 'id') ? state.id : undefined;
  if (typeof stateId !== 'string') throw invalid('the state has no id', number);
  let parsed: DidWebvhParts;
  try {
    parsed = parseDidWebvh(stateId);
  } catch (e) {
    if (e instanceof DidWebvhError) throw invalid('the state id is not a bare did:webvh DID', number);
    throw e;
  }
  if (parsed.scid !== scid) throw invalid("the state id's SCID is not the DID's SCID", number);
  if (firstId !== null && stateId !== firstId) {
    if (!portable) throw invalid('the state id changed, but the DID is not portable', number);
    throw fail('unsupported', 'did:webvh DIDs that move (portability) are not supported', number);
  }
  return stateId;
}

interface Verified {
  entries: Obj[];
  /** The parameters active after each entry. */
  after: Active[];
  /** Each entry's versionTime, in nanoseconds. */
  times: bigint[];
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

/**
 * Verify every entry in order, then that the DID appears. The deadline, when
 * there is one, is checked before each entry.
 */
function verifyEntries(
  did: DidWebvhParts,
  entries: Obj[],
  nowNs: bigint,
  limits: WebvhLimits,
  deadline: number | null = null
): Verified {
  let active: Active | null = null;
  const afterEach: Active[] = [];
  const times: bigint[] = [];
  let previousId = '';
  let previousNs: bigint | null = null;
  let firstId: string | null = null;
  let matches = 0;
  const scid = did.scid;
  const limitNs = nowNs + BigInt(DID_WEBVH_MAX_FUTURE_SECONDS) * NS_PER_SECOND;

  for (let index = 0; index < entries.length; index++) {
    checkDeadline(deadline);
    const entry = entries[index];
    const number = index + 1;
    const preRotation = active !== null && active.nextKeyHashes.length > 0;
    if (active !== null && active.deactivated) {
      throw invalid('the DID log has an entry after the DID was deactivated', number);
    }
    if (active !== null && !preRotation && active.updateKeys.length === 0) {
      throw invalid('the DID log has an entry after updateKeys was emptied', number);
    }

    // versionId: "<number>-<entryHash>" (spec 3.6.2 step 3).
    const versionId = entry.versionId as string;
    const pieces = versionId.split('-');
    if (pieces.length !== 2) throw invalid('a versionId must be its number, one dash and the entry hash', number);
    if (!/^[1-9][0-9]*$/.test(pieces[0])) {
      throw invalid('a versionId number must be written without leading zeros', number);
    }
    if (pieces[0].length > 9 || Number(pieces[0]) !== number) {
      throw invalid('the versionId numbers must run 1, 2, 3 and so on', number);
    }
    if (!isSha256Multihash(pieces[1])) throw invalid('the entry hash is not a SHA-256 multihash', number);

    // versionTime (spec 3.6.2 step 4).
    const versionTime = entry.versionTime as string;
    let momentNs: bigint;
    try {
      momentNs = parseProtocolTimeNs(versionTime);
    } catch {
      throw invalid('a versionTime is not a valid time', number);
    }
    if (!(versionTime.endsWith('Z') || versionTime.endsWith('+00:00'))) {
      throw invalid('a versionTime must be in UTC (Z or +00:00)', number);
    }
    if (previousNs !== null && momentNs <= previousNs) {
      throw invalid('each versionTime must be later than the one before', number);
    }
    if (momentNs > limitNs) throw invalid('a versionTime is more than five minutes in the future', number);

    // Parameters (spec 3.6.2 step 1, 3.7.1).
    const given = entry.parameters as Obj;
    const after = checkParameters(given, active, number, limits);

    // Pre-rotation (spec 3.6.2 step 7, 3.7.6).
    if (preRotation) {
      if (!hasOwn(given, 'updateKeys')) throw invalid('under pre-rotation every entry must set updateKeys', number);
      const committed = (active as Active).nextKeyHashes;
      if ((given.updateKeys as string[]).some((key) => !committed.includes(keyHash(key)))) {
        throw invalid('an updateKeys key is not committed in the previous nextKeyHashes', number);
      }
      if (!hasOwn(given, 'nextKeyHashes')) throw invalid('under pre-rotation every entry must set nextKeyHashes', number);
    }

    // SCID (spec 3.6.2 step 5, 3.7.2).
    if (number === 1) {
      if (given.scid !== scid) throw invalid("the log's scid is not the DID's SCID", number);
      checkScid(entry, scid);
    }

    // Entry hash (spec 3.6.2 step 3, 3.7.3).
    const body = withoutProof(entry);
    body.versionId = number === 1 ? scid : previousId;
    if (jcsHash(body) !== pieces[1]) throw invalid('the entry hash does not match the entry', number);

    // Proofs by an authorized key (spec 3.6.2 step 2, 3.7.4, 3.7.5).
    const authorized =
      number === 1 || preRotation ? [...(given.updateKeys as string[])] : [...(active as Active).updateKeys];
    checkProofs(entry, authorized, number);

    // The state's id (spec 3.6.2 step 6).
    const stateId = checkStateId(entry.state as Obj, scid, firstId, after.portable, number);
    if (firstId === null) firstId = stateId;
    if (stateId === did.did) matches += 1;

    active = after;
    afterEach.push(after);
    times.push(momentNs);
    previousId = versionId;
    previousNs = momentNs;
  }

  if (matches === 0) throw invalid("no entry's state id is the DID being resolved");
  return { entries, after: afterEach, times };
}

/** The version number in a versionId, or null when it is not one. */
function versionNumberOf(versionId: string): number | null {
  const dash = versionId.indexOf('-');
  if (dash === -1) return null;
  const head = versionId.slice(0, dash);
  return /^[1-9][0-9]{0,8}$/.test(head) ? Number(head) : null;
}

/**
 * The version remembered from an earlier resolution is still in the log
 * (spec 4, "Truncation or withholding of log entries" and "split view").
 */
function checkSeen(verified: Verified, seenVersionId: string): void {
  const seen = versionNumberOf(seenVersionId);
  if (seen === null) throw new RangeError('seenVersionId is not a did:webvh versionId');
  if (seen > verified.entries.length) throw invalid('the DID log is older than a version seen before');
  if (verified.entries[seen - 1].versionId !== seenVersionId) {
    throw invalid('the DID log does not include a version seen before');
  }
}

/** The index of the entry a query names, else of the last entry. */
function select(
  verified: Verified,
  versionId: string | undefined,
  versionTime: string | Date | undefined,
  versionNumber: number | undefined
): number {
  const entries = verified.entries;
  if (versionId !== undefined) {
    const index = entries.findIndex((entry) => entry.versionId === versionId);
    if (index === -1) throw fail('notFound', 'no entry has that versionId');
    return index;
  }
  if (versionNumber !== undefined) {
    if (versionNumber >= 1 && versionNumber <= entries.length) return versionNumber - 1;
    throw fail('notFound', 'no entry has that version number');
  }
  if (versionTime !== undefined) {
    let wanted: bigint;
    if (versionTime instanceof Date) {
      wanted = dateToNs(versionTime, 'versionTime');
    } else {
      try {
        wanted = parseProtocolTimeNs(versionTime);
      } catch {
        throw invalid('the versionTime query is not a valid time');
      }
    }
    let found = -1;
    verified.times.forEach((moment, index) => {
      if (moment <= wanted) found = index;
    });
    if (found === -1) throw fail('notFound', 'the DID did not exist at that time');
    return found;
  }
  return entries.length - 1;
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
 * the module docs list, and any failure refuses the whole log.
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
 * {@link monotonicMs} value, or null) checked before each entry.
 */
function verifyLog(
  did: string,
  logBytes: Uint8Array,
  options: VerifyDidWebvhLogOptions,
  deadline: number | null
): WebvhResolution {
  const parsed = parseDidWebvh(did);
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
  const nowNs = resolveNowNs(options.now);

  const entries = readLog(logBytes, limits);
  const verified = verifyEntries(parsed, entries, nowNs, limits, deadline);
  if (seenVersionId !== undefined) checkSeen(verified, seenVersionId);
  const index = select(verified, versionId, versionTime, versionNumber);

  const last = verified.after[verified.after.length - 1];
  if (index === entries.length - 1 && last.deactivated) {
    const error = fail('deactivated', 'the DID is deactivated');
    // The whole log verified, so its latest version is known: a caller records
    // it, and a log from before the deactivation is then refused.
    error.latestVersionId = entries[entries.length - 1].versionId as string;
    throw error;
  }
  const selected = entries[index];
  return {
    document: selected.state as Obj,
    metadata: {
      versionId: selected.versionId as string,
      versionTime: selected.versionTime as string,
      created: entries[0].versionTime as string,
      updated: entries[entries.length - 1].versionTime as string,
      scid: parsed.scid,
      portable: last.portable,
      deactivated: last.deactivated,
      ttl: String(last.ttl),
      witness: { ...last.witness },
      watchers: [...last.watchers],
    },
    versionNumber: index + 1,
    latestVersionId: entries[entries.length - 1].versionId as string,
  };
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
      : safeFetchBytes(url, { timeoutMs, maxBytes, accept: DID_WEBVH_ACCEPT });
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
  parseDomain(component); // a "/", "?" or "#" here is part of no domain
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
