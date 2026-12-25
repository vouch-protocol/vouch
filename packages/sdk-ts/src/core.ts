/**
 * The Vouch Protocol rule engine: the Rust core, built to WebAssembly
 * (`@vouch-protocol-official/core-wasm`).
 *
 * The protocol's rules (the verifier's decision, issuance, delegation chains,
 * authority state, session vouchers, equivocation proofs, trusted roots) are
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
import { createRequire } from 'node:module';

export type CoreModule = typeof wasm;

let loaded = false;

function wasmPath(): string {
  // ES module builds make a require from their own URL; CommonJS builds
  // (where import.meta is empty) have `require`.
  const url = (import.meta as { url?: string }).url;
  const req: NodeRequire = typeof url === 'string' && url ? createRequire(url) : require;
  return req.resolve('@vouch-protocol-official/core-wasm/vouch_core_wasm_bg.wasm');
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
  | 'statusListRules';

/**
 * Run one rule entry of the core (`{op, ...}` in, JSON out; bytes as standard
 * base64) and parse the answer. A refusal throws an `Error` whose message is
 * the reference's text (the core's kind prefix, such as "json error: ", is
 * dropped). A request with no JSON form is refused before the core is called.
 */
export function ruleCall<T = Record<string, unknown>>(entry: RuleEntry, request: unknown): T {
  const text = toJsonText(request);
  let answer: string;
  try {
    answer = (core()[entry] as (request: string) => string)(text);
  } catch (e) {
    throw new Error(stripKind(coreMessage(e)));
  }
  return JSON.parse(answer) as T;
}

/** The kind prefixes the core puts in front of a refusal's text. */
const KINDS = ['json error: ', 'crypto error: ', 'invalid did: ', 'invalid multikey: '];

/** A core refusal's text without its kind prefix. */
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

/**
 * A value as JSON text for the core, refused (TypeError or RangeError) when
 * it has no JSON form the other languages can read: a number that is not
 * finite, text that is not valid Unicode, a bigint, a function, a symbol,
 * undefined in a list, or nothing at all. JSON.stringify would write an
 * undefined list item as null, so the core would see another value than the
 * one given; it is refused, as the JCS writer refuses it. An undefined member
 * of an object is left out, as JCS leaves it out.
 */
export function toJsonText(value: unknown): string {
  return jsonText(value, null);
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
  return jsonText(request, request);
}

/** `value` as JSON text; with `request` (an object), the robotics rule above. */
function jsonText(value: unknown, request: unknown): string {
  const rule = request !== null && typeof request === 'object';
  const params = rule ? (request as { params?: unknown }).params : undefined;
  const text = JSON.stringify(value, function (this: unknown, _key: string, v: unknown) {
    if (v === undefined && Array.isArray(this)) throw new TypeError('undefined in a list has no JSON form');
    if (v === undefined && rule && this !== request && this !== params) return null;
    if (typeof v === 'number' && !Number.isFinite(v)) throw new RangeError('a number is not finite');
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
