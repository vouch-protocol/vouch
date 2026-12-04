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

/** The loaded core. Loads it from the installed package on first use (Node). */
export function core(): CoreModule {
  if (!loaded) {
    wasm.initSync({ module: readFileSync(wasmPath()) });
    loaded = true;
  }
  return wasm;
}

/** Call a core function that answers in JSON text, and parse the answer. */
export function coreJson<T = Record<string, unknown>>(
  fn: (request: string) => string,
  request: unknown,
): T {
  return JSON.parse(fn(JSON.stringify(request))) as T;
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
 * finite, text that is not valid Unicode, a bigint, a function, a symbol, or
 * nothing at all.
 */
export function toJsonText(value: unknown): string {
  const text = JSON.stringify(value, (_key, v: unknown) => {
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
