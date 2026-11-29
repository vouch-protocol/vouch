/**
 * A careful fetch for documents a verifier needs from the network: did:web DID
 * documents and status list credentials.
 *
 * - https only, and no user name or password in the URL.
 * - Redirects are never followed: any answer other than 200 is a failure.
 * - One total deadline covers connecting, waiting and reading the body.
 * - The body is read up to a byte cap and refused past it, before it is
 *   parsed, whatever the server's Content-Length says.
 * - Error messages are fixed text. They never repeat what the server sent.
 *
 * Uses the global `fetch` (Node 18+, browsers, React Native). Callers that need
 * something else (a proxy, a cache, an offline store) pass their own fetcher
 * to the verifier instead.
 */

import { nestingTooDeep, parsePyJson } from './pycompat';

/** A function that returns the parsed JSON at an https URL, or throws. */
export type JsonFetcher = (url: string) => Promise<unknown>;

export interface SafeFetchOptions {
  /** Total deadline in milliseconds (default 10 000). */
  timeoutMs?: number;
  /** Largest body accepted, in bytes (default 1 MiB). */
  maxBytes?: number;
  /**
   * Parse strictly: nesting at most {@link MAX_JSON_DEPTH} levels, checked on
   * the raw text first, and no member name repeated in an object (readers
   * differ on which copy wins). Default true.
   */
  strict?: boolean;
}

/** Deepest JSON nesting accepted in a fetched document (Python's vouch.ssrf.MAX_JSON_DEPTH). */
export const MAX_JSON_DEPTH = 512;

/** A network document could not be fetched under the rules above. */
export class SafeFetchError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SafeFetchError';
  }
}

export const DEFAULT_FETCH_TIMEOUT_MS = 10_000;
export const DEFAULT_FETCH_MAX_BYTES = 1024 * 1024;

/** Parse and check a URL for {@link safeFetchBytes}. */
export function checkHttpsUrl(url: unknown): URL {
  if (typeof url !== 'string' || url.length === 0 || url.length > 2048) {
    throw new SafeFetchError('not a usable URL');
  }
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new SafeFetchError('not a usable URL');
  }
  if (u.protocol !== 'https:') throw new SafeFetchError('only https URLs are fetched');
  if (u.username || u.password) throw new SafeFetchError('a URL with user information is not fetched');
  return u;
}

/** Fetch the body at `url` under the rules in the module docs. */
export async function safeFetchBytes(url: string, opts: SafeFetchOptions = {}): Promise<Uint8Array> {
  const u = checkHttpsUrl(url);
  const timeoutMs = opts.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  const maxBytes = opts.maxBytes ?? DEFAULT_FETCH_MAX_BYTES;
  const f = (globalThis as { fetch?: typeof fetch }).fetch;
  if (typeof f !== 'function') throw new SafeFetchError('no fetch implementation is available');

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let res: Response;
    try {
      res = await f(u.toString(), {
        redirect: 'manual',
        signal: controller.signal,
        headers: { accept: 'application/did+json, application/json' },
      });
    } catch {
      throw new SafeFetchError('the document could not be fetched');
    }
    if (res.status !== 200) {
      try {
        await res.body?.cancel();
      } catch {
        // nothing more to do
      }
      throw new SafeFetchError('the server did not answer 200');
    }
    const declared = Number(res.headers.get('content-length'));
    if (Number.isFinite(declared) && declared > maxBytes) {
      try {
        await res.body?.cancel();
      } catch {
        // nothing more to do
      }
      throw new SafeFetchError('the document is larger than the limit');
    }
    if (!res.body) return new Uint8Array();
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      let step: ReadableStreamReadResult<Uint8Array>;
      try {
        step = await reader.read();
      } catch {
        throw new SafeFetchError('the document could not be read');
      }
      if (step.done) break;
      total += step.value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // nothing more to do
        }
        throw new SafeFetchError('the document is larger than the limit');
      }
      chunks.push(step.value);
    }
    const out = new Uint8Array(total);
    let at = 0;
    for (const c of chunks) {
      out.set(c, at);
      at += c.byteLength;
    }
    return out;
  } finally {
    clearTimeout(timer);
  }
}

/** Fetch and parse a JSON document (UTF-8, strictly decoded). */
export async function safeFetchJson(url: string, opts: SafeFetchOptions = {}): Promise<unknown> {
  const bytes = await safeFetchBytes(url, opts);
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new SafeFetchError('the document is not UTF-8');
  }
  if (opts.strict ?? true) {
    if (nestingTooDeep(text, MAX_JSON_DEPTH)) throw new SafeFetchError('the document is nested too deeply');
    try {
      parsePyJson(text, { uniqueMembers: true, maxDepth: MAX_JSON_DEPTH + 1 });
    } catch {
      throw new SafeFetchError('the document is not JSON with unique member names');
    }
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new SafeFetchError('the document is not JSON');
  }
}
