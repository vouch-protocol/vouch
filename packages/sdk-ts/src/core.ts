/**
 * The Vouch Protocol rule engine: the Rust core, built to WebAssembly
 * (`@vouch-protocol-official/core-wasm`).
 *
 * The protocol's rules (the verifier's decision, issuance, delegation chains,
 * authority state, live passes, equivocation proofs, trusted roots) are
 * written once, in Rust, and every SDK calls the same code. This SDK keeps
 * only the host's jobs: fetching DID documents and status lists, the replay
 * store, keys held in this process, and the TypeScript API.
 *
 * In Node the module loads itself the first time it is used, synchronously,
 * from the installed package. In a browser or edge runtime, call
 * {@link initCore} once with the `.wasm` bytes (or a compiled module) before
 * using the SDK.
 */

import * as wasm from '@vouch-protocol-official/core-wasm';
import { readFileSync } from 'node:fs';

import { packageRequire } from './node-builtin';

export type CoreModule = typeof wasm;

let loaded = false;

function wasmPath(): string {
  return packageRequire().resolve('@vouch-protocol-official/core-wasm/vouch_core_wasm_bg.wasm');
}

/**
 * Load the core from bytes or a compiled module (for runtimes with no file
 * system). In Node this is optional: {@link core} loads it on first use.
 */
export function initCore(source: BufferSource | WebAssembly.Module): void {
  if (loaded) return;
  wasm.initSync({ module: source });
  loaded = true;
}

/**
 * Set once a call into the core broke off mid-way (the engine's stack ran
 * out inside it, or it trapped): its memory may then be inconsistent, so no
 * later call is trusted with it.
 */
let stopped: string | null = null;

/** Whether an error thrown from a core call means the call broke off. */
function brokeOff(e: unknown): boolean {
  if (typeof WebAssembly !== 'undefined' && e instanceof WebAssembly.RuntimeError) return true;
  const name = (e as { name?: unknown } | null)?.name;
  const message = String((e as { message?: unknown } | null)?.message ?? '');
  return (name === 'RangeError' || name === 'InternalError') && /call stack|recursion/i.test(message);
}

const guarded = new Map<PropertyKey, unknown>();

/**
 * The core's functions, each refusing to run once a call has broken off.
 * The core's deepest walks (a credential nested 500 levels) take about
 * 300 KiB of the engine's stack: a caller that has already used nearly all
 * of it can run out inside the core, and that instance is then stopped for
 * the rest of the process.
 */
const coreView = new Proxy(wasm, {
  get(target, key) {
    const value = (target as Record<PropertyKey, unknown>)[key];
    if (typeof value !== 'function') return value;
    let fn = guarded.get(key);
    if (!fn) {
      fn = (...args: unknown[]) => {
        if (stopped) throw new Error(`the Vouch Protocol core stopped after an earlier call broke off: ${stopped}`);
        try {
          return (value as (...a: unknown[]) => unknown)(...args);
        } catch (e) {
          if (brokeOff(e)) stopped = String((e as { message?: unknown })?.message ?? e);
          throw e;
        }
      };
      guarded.set(key, fn);
    }
    return fn;
  },
}) as CoreModule;

/** The loaded core. Loads it from the installed package on first use (Node). */
export function core(): CoreModule {
  if (!loaded) {
    wasm.initSync({ module: readFileSync(wasmPath()) });
    loaded = true;
  }
  return coreView;
}

/**
 * Call a core function that answers in JSON text, and parse the answer. A
 * request with no JSON form (see `toJsonText`) is refused before the core is
 * called.
 */
export function coreJson<T = Record<string, unknown>>(
  fn: (request: string) => string,
  request: unknown,
): T {
  return JSON.parse(fn(toJsonText(request))) as T;
}

/**
 * Run one robotics facade of the core (`roboticsCall`): the request holds the
 * facade's arguments in camelCase (bytes as standard base64, JSON arguments as
 * JSON values, an optional `now`; the JavaScript clock otherwise). Returns the
 * parsed answer.
 */
export function roboticsCall<T = unknown>(
  name: string,
  request: Record<string, unknown>,
  limits?: RoboticsLimitsSource,
): T {
  if (!limits) return JSON.parse(core().roboticsCall(name, roboticsRequestText(request))) as T;
  const l = 'robotics' in limits ? limits.robotics : limits;
  return JSON.parse(core().roboticsCallLimited(name, roboticsRequestText(request), l.maxInputBytes, l.maxItems)) as T;
}

/**
 * The input limits of the robotics log checks and fork check (the policy's
 * `robotics` section): 64 MiB and 1,000,000 items by default. In WebAssembly
 * the core accepts up to 256 MiB and 5,000,000 items (its memory is at most
 * 4 GiB) and refuses more with a message that says so; a longer log is
 * checked in segments (`robotics/segments`).
 */
export interface RoboticsLimits {
  maxInputBytes: number;
  maxItems: number;
}

/** Limits, or a loaded policy that carries them. */
export type RoboticsLimitsSource = RoboticsLimits | { robotics: RoboticsLimits };

/** The rule entries that take one JSON request, by name. */
export type RuleEntry =
  | 'proofRules'
  | 'timeRules'
  | 'rootOfTrustRules'
  | 'recoveryRules'
  | 'reasoningRules'
  | 'statusListRules'
  | 'accountabilityRules'
  | 'heartbeatRules'
  | 'toolRules'
  | 'transportRules'
  | 'mediaRules'
  | 'limitsRules'
  | 'jobRules'
  | 'identityRules'
  | 'policyRules'
  | 'guardRules';

/**
 * Run one rule entry of the core (`{op, ...}` in, JSON out; bytes as standard
 * base64) and parse the answer. A refusal throws an `Error` whose message is
 * the reference's text, as the core gives it. A request with no JSON form is
 * refused before the core is called.
 */
export function ruleCall<T = Record<string, unknown>>(entry: RuleEntry, request: unknown): T {
  const text = toJsonText(request);
  let answer: string;
  try {
    const rule = (core() as unknown as Record<string, unknown>)[entry];
    if (typeof rule !== 'function') throw new Error(`the installed core has no ${entry}`);
    answer = (rule as (request: string) => string)(text);
  } catch (e) {
    throw new Error(stripKind(coreMessage(e)));
  }
  return JSON.parse(answer) as T;
}

/** The kind prefixes core-wasm 4.4.0 puts in front of a refusal's text. */
const KINDS = ['json error: ', 'crypto error: ', 'invalid did: ', 'invalid multikey: '];

/**
 * A core refusal's text without its kind prefix. A newer core sends the
 * words alone (vouch_core::error::plain_words), and this leaves them as they are.
 */
// core-wasm 4.4.0 puts the kind in front; removable once sdk-ts needs core-wasm 4.4.1 or later.
export function stripKind(message: string): string {
  for (const kind of KINDS) if (message.startsWith(kind)) return message.slice(kind.length);
  return message;
}

/** Bytes as standard base64, the form the core's rule entries read. */
export function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');
}

/** Standard base64 from the core as bytes. */
export function unb64(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(text, 'base64'));
}

/** The message of an error the core threw (wasm-bindgen throws `Error`s). */
export function coreMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** True when the text holds no lone UTF-16 surrogate (it has a UTF-8 form). */
function wellFormed(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
  }
  return true;
}

const TWO_TO_64 = 2 ** 64;
const TWO_TO_63 = 2 ** 63;

/**
 * A value holds a whole number outside the 64-bit range, which has no exact
 * JSON reading. The message is the core's, with the number's first digits, so
 * it is not for a log.
 */
export class WholeNumberError extends RangeError {
  constructor(message: string) {
    super(message);
    this.name = 'WholeNumberError';
  }
}

/** The core's refusal for a whole number outside the 64-bit range. */
export function outOfRangeMessage(digits: string): string {
  return `the whole number ${digits.slice(0, 40)} is outside the 64-bit range, so it has no exact JSON reading`;
}

/**
 * A Number, String or Boolean object as the plain value JSON.stringify writes
 * for it, so a replacer checks that value. JSON.stringify calls the replacer
 * before it unwraps such an object.
 */
export function unboxed(v: unknown): unknown {
  if (v === null || typeof v !== 'object') return v;
  if (v instanceof Number || v instanceof String || v instanceof Boolean) return v.valueOf();
  // One made in another realm (a vm context, an iframe).
  switch (Object.prototype.toString.call(v)) {
    case '[object Number]':
      return unwrap(Number.prototype.valueOf, v);
    case '[object String]':
      return unwrap(String.prototype.valueOf, v);
    case '[object Boolean]':
      return unwrap(Boolean.prototype.valueOf, v);
  }
  return v;
}

function unwrap(valueOf: () => unknown, v: object): unknown {
  try {
    return valueOf.call(v);
  } catch {
    return v; // only named so by Symbol.toStringTag
  }
}

/**
 * The core's refusal for a number that is a whole number outside the 64-bit
 * range, or null. A number read by JSON.parse has lost its exact digits, and
 * JSON.stringify writes 1e21 as "1e+21", which the core reads as a double. So
 * 1e21 counts as the whole number it stands for. Its digits are written the
 * way Go writes them: 1e21 is "1000000000000000000000", 2^64 is
 * "18446744073709552000".
 */
export function wideWholeNumber(v: number): string | null {
  if (!Number.isInteger(v) || (v < TWO_TO_64 && v >= -TWO_TO_63)) return null;
  const text = String(Math.abs(v));
  const m = /^(\d)(?:\.(\d+))?e\+(\d+)$/.exec(text);
  const digits = m ? m[1] + (m[2] ?? '') + '0'.repeat(Number(m[3]) - (m[2] ?? '').length) : text;
  return outOfRangeMessage((v < 0 ? '-' : '') + digits);
}

/**
 * The value with each whole number outside the 64-bit range written as 0, so
 * the core can be shown it. Only for a rule that reads no number, such as the
 * DID document rules (which key a document gives a DID): a number there is
 * still a number, so the answer is the same. Never for a document whose
 * signature is checked. Past 512 levels the rest is left as it is, and the
 * core refuses it for its depth.
 */
export function wideNumbersAsZero(value: unknown, depth = 0): unknown {
  const v = unboxed(value);
  if (typeof v === 'number') return wideWholeNumber(v) === null ? value : 0;
  if (typeof v === 'bigint') return v >= -(BigInt(2) ** BigInt(63)) && v < BigInt(2) ** BigInt(64) ? value : 0;
  if (v === null || typeof v !== 'object' || depth > 512) return value;
  if (Array.isArray(v)) return v.map((item) => wideNumbersAsZero(item, depth + 1));
  // No prototype, so a member named __proto__ stays a member.
  const out: Record<string, unknown> = Object.create(null);
  for (const [k, item] of Object.entries(v)) out[k] = wideNumbersAsZero(item, depth + 1);
  return out;
}

/**
 * A value as JSON text for the core, refused (TypeError or RangeError) when
 * it has no JSON form the other languages can read: a number that is not
 * finite, text that is not valid Unicode, a bigint, a function, a symbol,
 * undefined in a list, or nothing at all. JSON.stringify would write an
 * undefined list item as null, so the core would see another value than the
 * one given; it is refused, as the JCS writer refuses it. An undefined member
 * of an object is left out, as JCS leaves it out.
 *
 * A whole number outside the 64-bit range is refused too, with the core's
 * message ({@link wideWholeNumber}), so a document to sign or verify reads
 * the same here as in every other language. `exact` false leaves that rule
 * out, for a value whose digest is taken over the text written here (a
 * grant's digest).
 */
export function toJsonText(value: unknown, exact = true): string {
  return jsonText(value, null, exact);
}

/**
 * A robotics request as JSON text. The request's own members and the members
 * of its `params` object are the call's arguments: one set to undefined is
 * left out, as an argument that was not given. Deeper down, inside an
 * argument (a scope, a domain, an envelope, a grant subject), a member set to
 * undefined is sent as null, the way Python (None) and Go (nil) send it. So
 * a cap written `{maxSpeedMps: undefined}` reads as a cap the check cannot
 * read, never as "no cap". This holds for any object, a class instance too.
 */
function roboticsRequestText(request: unknown): string {
  return jsonText(request, request, true);
}

/** `value` as JSON text; with `request` (an object), the robotics rule above. */
function jsonText(value: unknown, request: unknown, exact: boolean): string {
  const rule = request !== null && typeof request === 'object';
  const params = rule ? (request as { params?: unknown }).params : undefined;
  const text = JSON.stringify(value, function (this: unknown, _key: string, given: unknown) {
    const v = unboxed(given);
    if (v === undefined && Array.isArray(this)) throw new TypeError('undefined in a list has no JSON form');
    if (v === undefined && rule && this !== request && this !== params) return null;
    if (typeof v === 'number') {
      if (!Number.isFinite(v)) throw new RangeError('a number is not finite');
      if (exact) {
        const wide = wideWholeNumber(v);
        if (wide !== null) throw new WholeNumberError(wide);
      }
    }
    if (typeof v === 'string' && !wellFormed(v)) throw new RangeError('the text is not valid Unicode');
    if (typeof v === 'bigint' || typeof v === 'function' || typeof v === 'symbol') {
      throw new TypeError(`a ${typeof v} has no JSON form`);
    }
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      for (const k of Object.keys(v)) if (!wellFormed(k)) throw new RangeError('the text is not valid Unicode');
    }
    return v;
  });
  if (text === undefined) throw new TypeError('the value has no JSON form');
  return text;
}
