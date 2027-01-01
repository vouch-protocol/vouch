/**
 * A careful fetch for documents a verifier needs from the network: did:web DID
 * documents, did:webvh logs and status list credentials. Mirrors `vouch.ssrf`.
 *
 * - https only, and no user name or password in the URL.
 * - Only public addresses: an IP literal that is private, loopback,
 *   link-local, multicast, reserved or otherwise not globally routable is
 *   refused, and so is `localhost`. On Node the host is looked up once, every
 *   address in the answer must be public, and the connection goes to a checked
 *   address, so a second DNS answer cannot point it at an internal service.
 * - Redirects are never followed: any answer other than 200 is a failure.
 * - One total deadline covers the lookup, connecting, waiting and reading.
 * - The body is read up to a byte cap and refused past it, before it is
 *   parsed, whatever the server's Content-Length says.
 * - Error messages are fixed text. They never repeat what the server sent.
 *
 * Outside Node (browsers, React Native) the global `fetch` is used; the
 * platform resolves names there, so only IP literals and `localhost` can be
 * checked. Callers that need something else (a proxy, a cache, an offline
 * store) pass their own fetcher to the verifier instead.
 */

import * as dns from 'dns';
import * as https from 'https';
import * as net from 'net';

import { nestingTooDeep, parsePyJson } from './pycompat';

/** A function that returns the parsed JSON at an https URL, or throws. */
export type JsonFetcher = (url: string) => Promise<unknown>;

export interface SafeFetchOptions {
  /** Total deadline in milliseconds (default 10 000). */
  timeoutMs?: number;
  /** Largest body accepted, in bytes (default 1 MiB). */
  maxBytes?: number;
  /** Most values the JSON may hold (default {@link MAX_DOCUMENT_VALUES}). */
  maxValues?: number;
  /**
   * Parse strictly: nesting at most {@link MAX_JSON_DEPTH} levels, checked on
   * the raw text first, and no member name repeated in an object (readers
   * differ on which copy wins). Default true.
   */
  strict?: boolean;
  /**
   * Resolve a host name to every address it has (Node only). Defaults to
   * `dns.lookup` with `all: true`. Every answer is checked as public.
   */
  lookup?: (host: string) => Promise<Array<{ address: string; family: number }>>;
  /** The Accept header (default `application/did+json, application/json`). */
  accept?: string;
  /**
   * The answer must say where it ends, by Content-Length or chunks (Node).
   * Set for a did:webvh log and a status list, so one cut short by a dropped
   * connection cannot pass as whole. Default false.
   */
  framed?: boolean;
}

/** Why an answer that must say where it ends, and does not, is refused. */
const UNFRAMED = 'the answer has no Content-Length and is not chunked';

/** The Accept header sent when the caller names none. */
export const DEFAULT_ACCEPT = 'application/did+json, application/json';

/** Deepest JSON nesting accepted in a fetched document (Python's vouch.ssrf.MAX_JSON_DEPTH). */
export const MAX_JSON_DEPTH = 512;

/**
 * Most values accepted in a fetched status list, counted by the commas and
 * brackets in it (Python's vouch.net.ssrf.MAX_LIST_VALUES). A status list is
 * one long text and some twenty short values; millions of tiny ones take far
 * longer to read and check than to send.
 */
export const MAX_LIST_VALUES = 10_000;

/** The same for a DID document, which may list many keys (Python's MAX_DOCUMENT_VALUES). */
export const MAX_DOCUMENT_VALUES = 100_000;

function tooManyValues(bytes: Uint8Array, most: number): boolean {
  let values = 0;
  for (const b of bytes) {
    if (b === 0x2c /* , */ || b === 0x5b /* [ */ || b === 0x7b /* { */) values++;
  }
  return values > most;
}

/**
 * A network document could not be fetched under the rules above. `status` is
 * the HTTP status when the server answered with something other than 200.
 */
export class SafeFetchError extends Error {
  readonly status?: number;

  constructor(message: string, status?: number) {
    super(message);
    this.name = 'SafeFetchError';
    if (status !== undefined) this.status = status;
  }
}

/** An answer came, and it is not JSON that can be read. @internal */
export class UnusableAnswerError extends SafeFetchError {}

export const DEFAULT_FETCH_TIMEOUT_MS = 10_000;
export const DEFAULT_FETCH_MAX_BYTES = 1024 * 1024;

// ---------------------------------------------------------------------------
// Which addresses are public
// ---------------------------------------------------------------------------

function v4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^[0-9]{1,3}$/.test(p) || Number(p) > 255) return null;
    n = n * 256 + Number(p);
  }
  return n;
}

// IPv4 ranges that are not globally routable (IANA special-purpose registry).
const V4_BLOCKED: Array<[string, number]> = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
];

function v4Public(ip: string): boolean {
  const n = v4ToInt(ip);
  if (n === null) return false;
  for (const [base, bits] of V4_BLOCKED) {
    const b = v4ToInt(base)!;
    const size = 2 ** (32 - bits);
    if (n >= b && n < b + size) return false;
  }
  return true;
}

/** The 128-bit value of an IPv6 address, or null. */
function v6ToBig(ip: string): bigint | null {
  let text = ip;
  const zone = text.indexOf('%');
  if (zone >= 0) return null; // a scoped (zone) address is never public
  let tail: number[] = [];
  const lastColon = text.lastIndexOf(':');
  if (text.includes('.')) {
    const v4 = v4ToInt(text.slice(lastColon + 1));
    if (v4 === null) return null;
    tail = [Math.floor(v4 / 65536), v4 % 65536];
    text = text.slice(0, lastColon + 1) + '0:0';
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const groups = halves.length === 2 ? [...head, ...Array(8 - head.length - rest.length).fill('0'), ...rest] : head;
  if (groups.length !== 8) return null;
  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    n = (n << 16n) | BigInt(parseInt(g, 16));
  }
  if (tail.length) n = (n & ~0xffffffffn) | (BigInt(tail[0]) << 16n) | BigInt(tail[1]);
  return n;
}

function inV6(n: bigint, prefix: string, bits: number): boolean {
  const base = v6ToBig(prefix)!;
  const shift = BigInt(128 - bits);
  return n >> shift === base >> shift;
}

function v4FromBig(n: bigint): string {
  const v = Number(n & 0xffffffffn);
  return [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255].join('.');
}

/**
 * True only for a globally routable unicast address. IPv4-mapped, NAT64 and
 * 6to4 addresses are judged by the IPv4 address they carry.
 */
export function isPublicAddress(ip: string): boolean {
  if (typeof ip !== 'string') return false;
  const kind = net.isIP(ip);
  if (kind === 4) return v4Public(ip);
  if (kind !== 6) return false;
  const n = v6ToBig(ip);
  if (n === null) return false;
  if (n === 0n || n === 1n) return false; // unspecified, loopback
  if (inV6(n, '::ffff:0:0', 96)) return v4Public(v4FromBig(n)); // IPv4-mapped
  if (inV6(n, '64:ff9b::', 96)) return v4Public(v4FromBig(n)); // NAT64
  if (inV6(n, '2002::', 16)) return v4Public(v4FromBig(n >> 80n)); // 6to4
  for (const [prefix, bits] of [
    ['::', 96], // IPv4-compatible (deprecated)
    ['64:ff9b:1::', 48],
    ['100::', 64],
    ['2001::', 23], // IETF protocol assignments, Teredo included
    ['2001:db8::', 32],
    ['3fff::', 20],
    ['5f00::', 16],
    ['fc00::', 7],
    ['fe80::', 10],
    ['fec0::', 10],
    ['ff00::', 8],
  ] as Array<[string, number]>) {
    if (inV6(n, prefix, bits)) return false;
  }
  // Global unicast is 2000::/3; everything else is reserved.
  return inV6(n, '2000::', 3);
}

function hostOf(u: URL): string {
  return u.hostname.startsWith('[') ? u.hostname.slice(1, -1) : u.hostname;
}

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
  const host = hostOf(u).toLowerCase();
  if (!host) throw new SafeFetchError('not a usable URL');
  if (host === 'localhost' || host.endsWith('.localhost') || host === 'localhost.') {
    throw new SafeFetchError('a local address is not fetched');
  }
  if (net.isIP(host) && !isPublicAddress(host)) throw new SafeFetchError('a non-public address is not fetched');
  return u;
}

function isNode(): boolean {
  const p = (globalThis as { process?: { versions?: { node?: string } } }).process;
  return !!p?.versions?.node;
}

async function lookupAll(host: string): Promise<Array<{ address: string; family: number }>> {
  return dns.promises.lookup(host, { all: true, verbatim: true });
}

/** Fetch the body at `url` under the rules in the module docs. */
export async function safeFetchBytes(url: string, opts: SafeFetchOptions = {}): Promise<Uint8Array> {
  const u = checkHttpsUrl(url);
  const timeoutMs = opts.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  const maxBytes = opts.maxBytes ?? DEFAULT_FETCH_MAX_BYTES;
  const accept = opts.accept ?? DEFAULT_ACCEPT;
  if (isNode()) return nodeFetch(u, timeoutMs, maxBytes, opts.lookup ?? lookupAll, accept, opts.framed ?? false);
  return platformFetch(u, timeoutMs, maxBytes, accept);
}

/**
 * Node: look the host up once, check every answer, and connect to a checked
 * address (TLS still names and verifies the host).
 */
async function nodeFetch(
  u: URL,
  timeoutMs: number,
  maxBytes: number,
  lookup: (host: string) => Promise<Array<{ address: string; family: number }>>,
  accept: string,
  framed: boolean
): Promise<Uint8Array> {
  const deadline = Date.now() + timeoutMs;
  const host = hostOf(u);
  let address: string;
  let family: number;
  if (net.isIP(host)) {
    address = host;
    family = net.isIP(host);
  } else {
    let answers: Array<{ address: string; family: number }>;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      answers = await Promise.race([
        lookup(host),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error('timeout')), timeoutMs);
        }),
      ]);
    } catch {
      throw new SafeFetchError('the host could not be resolved');
    } finally {
      if (timer) clearTimeout(timer);
    }
    if (!Array.isArray(answers) || answers.length === 0) throw new SafeFetchError('the host could not be resolved');
    for (const a of answers) {
      if (!isPublicAddress(a.address)) throw new SafeFetchError('the host resolves to an address that is not public');
    }
    address = answers[0].address;
    family = answers[0].family === 6 ? 6 : 4;
  }
  return connectAndRead(u, host, address, family, Math.max(1, deadline - Date.now()), maxBytes, {}, accept, framed);
}

/**
 * Connect to `address` for the URL `u` and read the body. Internal: callers
 * use {@link safeFetchBytes}, which checks the address first.
 *
 * @internal
 */
export function connectAndRead(
  u: URL,
  host: string,
  address: string,
  family: number,
  timeoutMs: number,
  maxBytes: number,
  tls: { ca?: string | Buffer } = {},
  accept: string = DEFAULT_ACCEPT,
  framed = false
): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (message: string, status?: number) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      req.destroy();
      reject(new SafeFetchError(message, status));
    };
    const req = https.request(
      {
        protocol: 'https:',
        hostname: host,
        port: u.port ? Number(u.port) : 443,
        path: u.pathname + u.search,
        method: 'GET',
        agent: false,
        servername: net.isIP(host) ? undefined : host,
        headers: { accept, 'user-agent': 'vouch-protocol/fetch' },
        ca: tls.ca,
        lookup: (_h: string, o: { all?: boolean } | number, cb: (...args: unknown[]) => void) => {
          if (typeof o === 'object' && o && o.all) cb(null, [{ address, family }]);
          else cb(null, address, family);
        },
      } as https.RequestOptions,
      (res) => {
        if (res.statusCode !== 200) return fail('the server did not answer 200', res.statusCode);
        const chunked = /^chunked$/i.test(String(res.headers['transfer-encoding'] ?? '').trim());
        if (framed && res.headers['content-length'] === undefined && !chunked) return fail(UNFRAMED);
        const declared = Number(res.headers['content-length']);
        if (Number.isFinite(declared) && declared > maxBytes) return fail('the document is larger than the limit');
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (c: Buffer) => {
          total += c.length;
          if (total > maxBytes) return fail('the document is larger than the limit');
          chunks.push(c);
        });
        res.on('end', () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(new Uint8Array(Buffer.concat(chunks)));
        });
        res.on('error', () => fail('the document could not be read'));
      }
    );
    const timer = setTimeout(() => fail('the document could not be fetched in time'), timeoutMs);
    req.on('error', () => fail('the document could not be fetched'));
    req.end();
  });
}

/** Browsers and React Native: the platform fetch, with the same limits. */
async function platformFetch(u: URL, timeoutMs: number, maxBytes: number, accept: string): Promise<Uint8Array> {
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
        headers: { accept },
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
      throw new SafeFetchError('the server did not answer 200', res.status);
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
  return parseFetched(await safeFetchBytes(url, opts), opts.strict ?? true, opts.maxValues);
}

/** The JSON in a fetched document. @internal */
export function parseFetched(bytes: Uint8Array, strict: boolean, maxValues = MAX_DOCUMENT_VALUES): unknown {
  if (tooManyValues(bytes, maxValues)) throw new UnusableAnswerError('the document holds too many values');
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new UnusableAnswerError('the document is not UTF-8');
  }
  if (strict) {
    if (nestingTooDeep(text, MAX_JSON_DEPTH)) throw new UnusableAnswerError('the document is nested too deeply');
    try {
      parsePyJson(text, { uniqueMembers: true, maxDepth: MAX_JSON_DEPTH + 1 });
    } catch {
      throw new UnusableAnswerError('the document is not JSON with unique member names');
    }
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new UnusableAnswerError('the document is not JSON');
  }
}
