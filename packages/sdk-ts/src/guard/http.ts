/**
 * HTTP adapter on the web-standard `Request` (Node, Deno, Bun, edge).
 *
 *   const decision = await checkRequest(guard, request, { action: 'charge' });
 *   if (!decision.allowed) return refusalResponse(decision, 'charge');
 *
 * The credential comes in the `Vouch-Credential` header only. A `Request` joins
 * the lines of a header into one text, and two credentials joined are not a
 * credential, so a request that sends two credentials is refused. The call binds
 * to the action and, by default, the method and the request URL
 * (`METHOD <url>`); for POST, PUT and PATCH, and DELETE with a body, the body
 * too (`METHOD <url>#sha256:<hex>`, see `httpResource`). `bindBody: false` leaves
 * the body out; `resource` gives a string or a function of the request
 * instead. Mirrors vouch/guard/fastapi.py and its status mapping.
 *
 * The URL is the request's own `request.url`, the one Hono and other routers of
 * web-standard requests match. Its host must be a plain host and an optional
 * port, such as `api.example.com`, `127.0.0.1:8080` or `[::1]:8080`, and when
 * the request carries a Host header, the URL must name the same host. The Host
 * header must be in the one form a URL parser writes: lower case, an IPv6
 * address in its short form, an IPv4 address as four decimal numbers
 * (`127.0.0.1`, not `127.1`), and a port without leading zeros that leaves out
 * the scheme's default port (`api.example.com`, not `api.example.com:443` on
 * https). The guard signs it as it was sent. A framework that writes another
 * host into the URL than the Host header names needs a `resource` instead. On
 * every route, a Host header that holds more than a host and a port is
 * refused, and so is a URL that holds a `#`, a path with an empty piece, or
 * a path or query with a piece that reads as `.` or `..` (also escaped, with
 * a space or control character around it, or cut at a `;`). Each is refused
 * as `invalid resource`. A path that escapes a letter, digit, `-`, `.`, `_` or
 * `~` (such as `%61` for `a`) is signed in its one form, with the character
 * itself, as the rules read it. Hono's `app.mount('/admin', handler)` takes the
 * prefix off the URL, so a guard inside it cannot see it: check the request
 * outside, or mount with `{ replaceRequest: false }`. `app.route` keeps it.
 *
 * On a route that signs the body for POST, PUT, PATCH and DELETE (the
 * default), a request with another method, such as GET, HEAD or OPTIONS, is
 * refused when it carries a body: its headers say so (a `Content-Length`
 * other than 0, or a `Transfer-Encoding`), or a byte of it arrives, as an
 * HTTP/2 server may send one with neither header. Its credential covers no
 * body. A POST, PUT,
 * PATCH or DELETE whose headers say it carries a body, while the `Request`
 * holds none, is refused too: the body did not reach the guard.
 *
 * Code that turns an Express or `node:http` request into a `Request` refuses a
 * target that the URL parser reads differently, builds the URL from the Host
 * header and the target the router read, and passes the body's bytes, so that
 * a route that signs the body works. Express routes `req.url` as text, while
 * `new URL()` resolves `..`, `%2e%2e` and `\`. The guard compares paths with
 * case, so turn on case-sensitive routing for the app and for each router.
 * Put the raw parser before any other body parser, such as `express.json()`:
 * a parser that runs first leaves no bytes for it. It stops at 100 kB unless
 * you raise its `limit`.
 *
 *   app.set('case sensitive routing', true);
 *   const router = express.Router({ caseSensitive: true });
 *   app.use(express.raw({ type: () => true, limit: '1mb' }));  // first: req.body holds the body's bytes
 *
 *   const target = new URL(req.originalUrl, 'http://localhost');
 *   if (target.pathname + target.search !== req.originalUrl) return res.status(400).end();
 *   const request = new Request(`${req.protocol}://${req.headers.host}${req.originalUrl}`, {
 *     method: req.method,
 *     headers: req.headers as Record<string, string>,
 *     // Express 4 leaves `{}` in req.body when there is no body, so pass only bytes.
 *     body: Buffer.isBuffer(req.body) && !['GET', 'HEAD'].includes(req.method) ? req.body : undefined,
 *   });
 */

import {
  BODY_BOUND_METHODS,
  DETAIL_STORE_UNAVAILABLE,
  DETAIL_TOO_LARGE,
  REASON_BODY_TOO_LARGE,
  REASON_BUSY,
  REASON_AUDIT_NOT_WRITTEN,
  REASON_BUSY_ISSUER,
  REASON_GRANT_STATUS_UNAVAILABLE,
  REASON_NOT_READABLE,
  REASON_STATUS_UNAVAILABLE,
  STAR_FROM_FUNCTION,
  httpResource,
  recordRefusal,
  refusalPayload,
  urlText,
  type Decision,
  type Guard,
} from './engine';
import { REASON_INVALID_RESOURCE, hasADotPart, tailHasADotPart } from '../policy/rules';
import { parseStrictJson } from '../policy/strict-json';
import { PeerSpiffe, type TlsSocketLike } from '../spiffe';
import {
  TemplateError,
  checkResource,
  fieldNames,
  fillTemplate,
  foldedName,
  namesNoArgument,
  otherSpelling,
  resourceProblem,
} from '../template';
import { callSpend, checkAmount } from './amount';

/** The HTTP header that carries the session proof of a call under a card counted at a vitals service, as JSON. */
export const SESSION_PROOF_HEADER = 'Vouch-Session-Proof';

const NO_WORKSPACE_CHECK =
  'peerCertificate says which workspace a call comes from, and the guard does not check it. Say which workspace each ' +
  "agent may call from: new Guard(policy, { spiffe: new SpiffeBindings('bindings.json') })";

/**
 * Opt in to reading the caller's SPIFFE ID from the TLS connection. `socket` is the
 * Node.js socket of the request (`req.socket`; with Hono's node server
 * `c.env.incoming.socket`). `peer` is a `PeerSpiffe` built from the trust bundle of
 * each trust domain you accept. The ID is read only when `socket.authorized` is true,
 * the leaf has exactly one URI SAN, and it chains to an authority of its own trust
 * domain. A header is never read, and a request with no such certificate has no peer.
 */
export interface PeerCertificateOptions {
  socket: TlsSocketLike | null | undefined;
  peer: PeerSpiffe;
}

export interface CheckRequestOptions {
  action: string;
  /**
   * What the request acts on, in place of its method, URL and body: text such as
   * `reports`, a template filled from `params` (`reports/{name}`), or a function
   * of the request.
   */
  resource?: string | ((request: Request) => string);
  /** The route's parameters, for a `resource` template: `c.req.param()` in Hono, `req.params` in Express. */
  params?: Record<string, unknown>;
  bindBody?: boolean;
  /**
   * What the request spends, so that a spending cap (`maxSpend`) in the
   * caller's grant holds for it: the name of a route parameter in `params`, or
   * else of the JSON body's member. Write `query:total` when the handler reads
   * it from the query. A request that does not say it there once, as a number,
   * or that says it in another of these places too, is refused. A name that
   * differs only in letter case counts as said too. So call this before anything
   * else reads the body: the guard cannot look into a body that is gone, and
   * says so in its log. It does not look into a multipart form.
   */
  amount?: string;
  header?: string;
  livePassHeader?: string;
  /** Read the SPIFFE ID of the mTLS peer for a guard built with `spiffe`. Off unless given. */
  peerCertificate?: PeerCertificateOptions;
}

const UNAUTHENTICATED = new Set([
  'no credential',
  REASON_NOT_READABLE,
  'untrusted issuer',
  'credential did not verify',
  'credential already used',
  'credential revoked',
  'credential suspended',
  'grant revoked',
  'grant suspended',
]);
const UNAVAILABLE = new Set([
  REASON_BUSY,
  REASON_BUSY_ISSUER,
  REASON_STATUS_UNAVAILABLE,
  REASON_GRANT_STATUS_UNAVAILABLE,
  REASON_AUDIT_NOT_WRITTEN,
]);

/** The HTTP status a refusal maps to: 401, 403, 413 or 503. */
export function statusFor(decision: Decision): number {
  if (UNAVAILABLE.has(decision.reason ?? '') || decision.detail === DETAIL_STORE_UNAVAILABLE) return 503;
  if (decision.reason === REASON_BODY_TOO_LARGE) return 413;
  if (decision.reason === REASON_NOT_READABLE && decision.detail === DETAIL_TOO_LARGE) return 413;
  if (UNAUTHENTICATED.has(decision.reason ?? '')) return 401;
  return 403;
}

/** A JSON `Response` carrying the refusal, with its status. */
export function refusalResponse(decision: Decision, name: string): Response {
  return new Response(JSON.stringify(refusalPayload(decision, name)), {
    status: statusFor(decision),
    headers: { 'content-type': 'application/json' },
  });
}

/** Why a request is refused when the guard cannot read its address: fixed texts, sent with `invalid resource`. */
const DETAIL_HOST = "the request's Host header is not a plain host and port";
const DETAIL_URL_HOST = "the request's URL does not name a plain host and port";
const DETAIL_HOST_DISAGREES = "the request's URL names another host than its Host header";
const DETAIL_SCHEME = "the request's scheme is not http or https";
const DETAIL_TARGET = 'the request target is not a plain path and query';
const DETAIL_HOST_CASE = "the request's Host header must be in lower case";
const DETAIL_PORT_ZEROS = "the request's Host header must write its port without leading zeros";
const DETAIL_DEFAULT_PORT = "the request's Host header must leave out the default port, 80 for http and 443 for https";
const DETAIL_UNSIGNED_BODY = 'a request with this method must be sent without a body';
const DETAIL_BODY_MISSING = "the request's body did not reach the guard";
/** The port each scheme leaves out of a URL. */
const DEFAULT_PORTS: Record<string, string> = { 'http:': '80', 'https:': '443' };

/** A host name: labels of lower-case letters, digits, "-" and "_", split by single dots, with an optional dot at the end. An IPv4 address is one too. */
const HOST_NAME = /^[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*\.?$/;
/** A last label that a URL parser reads as a number: digits, or `0x` and hex digits. A host name that ends in one is read as an IPv4 address. */
const NUMBER_LABEL = /^(?:[0-9]+|0[xX][0-9A-Fa-f]*)$/;
/** An IPv4 address the one way every reader writes it: four decimal numbers from 0 to 255, with no leading zeros. */
const OCTET = '(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])';
const DOTTED_QUAD = new RegExp(`^${OCTET}(?:\\.${OCTET}){3}$`);
/** What may stand between the brackets of an IPv6 address. */
const IPV6_TEXT = /^[0-9a-f:.]{2,45}$/;
/** Kinds of character that never stand in an international host name: controls, format characters, surrogates, private use, unassigned code points and spaces. */
const NOT_IN_A_NAME = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Z}]/u;

/** Punycode (RFC 3492): the text an `xn--` label encodes, or undefined when it encodes none. */
function punycodeDecode(encoded: string): string | undefined {
  const base = 36;
  const out: number[] = [];
  const delimiter = encoded.lastIndexOf('-');
  for (let at = 0; at < delimiter; at++) out.push(encoded.charCodeAt(at));
  let n = 128;
  let bias = 72;
  let i = 0;
  for (let at = delimiter > 0 ? delimiter + 1 : 0; at < encoded.length; ) {
    const before = i;
    for (let w = 1, k = base; ; k += base) {
      if (at >= encoded.length) return undefined;
      const c = encoded.charCodeAt(at++);
      const digit = c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : base;
      if (digit >= base || digit > Math.floor((0x7fffffff - i) / w)) return undefined;
      i += digit * w;
      const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (digit < t) break;
      if (w > Math.floor(0x7fffffff / (base - t))) return undefined;
      w *= base - t;
    }
    const length = out.length + 1;
    let delta = before === 0 ? Math.floor((i - before) / 700) : Math.floor((i - before) / 2);
    delta += Math.floor(delta / length);
    let k = 0;
    for (; delta > 455; k += base) delta = Math.floor(delta / 35);
    bias = k + Math.floor((36 * delta) / (delta + 38));
    if (Math.floor(i / length) > 0x10ffff - n) return undefined;
    n += Math.floor(i / length);
    i %= length;
    out.splice(i, 0, n);
    i++;
  }
  return String.fromCodePoint(...out);
}

/**
 * Whether an `xn--` label is the encoded form of an international label, as a URL parser keeps it unchanged: what
 * follows `xn--` decodes as Punycode to a label that holds a character outside ASCII, no control, format, private,
 * unassigned or space character, does not start with a combining mark, and is in lower case and NFKC form already.
 * So `xn--caf-dma` (`café`) passes, and `xn--a`, `xn--abc-` (plain `abc`) and `xn--dca` (`É`) do not. Mirrors
 * `_encoded_label` in vouch/guard/_resource.py; `plainHost` also asks the URL parser.
 */
function encodedLabel(label: string): boolean {
  const text = punycodeDecode(label.slice(4));
  return (
    text !== undefined &&
    // eslint-disable-next-line no-control-regex
    /[^\x00-\x7f]/.test(text) &&
    !/^\p{M}/u.test(text) &&
    !NOT_IN_A_NAME.test(text) &&
    text.normalize('NFKC').toLowerCase() === text
  );
}

/** A URL parsed, or undefined when it cannot be. */
function parsed(url: string): URL | undefined {
  try {
    return new URL(url);
  } catch {
    return undefined;
  }
}
const PORT = /^[0-9]{1,5}$/;

/**
 * Whether `text` is a host and an optional port, and nothing more: a host name, an IPv4 address, or an IPv6
 * address in square brackets, then optionally `:` and 1 to 5 digits, a number from 1 to 65535. A value that holds a `/`,
 * `?`, `#`, `@`, `\`, `%`, a space, or a port that is not a number is not one, and neither is an empty value.
 * The host must already be written the one way a URL parser writes it, because a router that picks an app by its
 * Host header compares the text as sent: lower case, and an IPv6 address in its short form (`[::1]`, not
 * `[0:0::1]`). A name whose last label is a number (`1`, `0x7f`) is read by URL parsers as an IPv4 address, so it
 * must be one written as four decimal numbers from 0 to 255: `127.1`, `0x7f.0.0.1` and `2130706433` are not plain
 * hosts. A label that starts with `xn--` must be the encoded form of an international label (`encodedLabel`), and
 * the URL parser must keep the name as it is. Mirrors `plain_host` in vouch/guard/_resource.py.
 */
function plainHost(text: string): boolean {
  if (!text || text.length > 260) return false;
  let rest: string;
  if (text.startsWith('[')) {
    const end = text.indexOf(']');
    if (end < 0) return false;
    const literal = text.slice(1, end);
    rest = text.slice(end + 1);
    if (!IPV6_TEXT.test(literal)) return false;
    if (parsed(`http://[${literal}]/`)?.hostname !== `[${literal}]`) return false;
  } else {
    const colon = text.indexOf(':');
    const name = colon < 0 ? text : text.slice(0, colon);
    rest = colon < 0 ? '' : text.slice(colon);
    if (name.length > 254 || !HOST_NAME.test(name)) return false;
    const labels = (name.endsWith('.') ? name.slice(0, -1) : name).split('.');
    if (NUMBER_LABEL.test(labels[labels.length - 1]) && !DOTTED_QUAD.test(name)) return false;
    if (labels.some((label) => label.startsWith('xn--'))) {
      if (!labels.every((label) => !label.startsWith('xn--') || encodedLabel(label))) return false;
      if (parsed(`http://${name}/`)?.hostname !== name) return false;
    }
  }
  if (!rest) return true;
  const port = rest.slice(1);
  return rest[0] === ':' && PORT.test(port) && Number(port) >= 1 && Number(port) <= 65535;
}

/** `text` with its escapes decoded once, as UTF-8, as the app reads it, or undefined when they are not UTF-8 text. */
function decodedOnce(text: string): string | undefined {
  try {
    return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => decodeURIComponent(run));
  } catch {
    return undefined;
  }
}

/**
 * Whether a URL's path, decoded once as the app reads it, is one every reader splits and reads the same way: it
 * starts with `/`, has no empty piece except one at the end for a trailing slash, and no `.` or `..` piece as the
 * rules read one (they decode its escapes once more, as some apps do, and read the look-alike dots and slashes as
 * dots and slashes). The URL parser has resolved plain dot pieces already; what it keeps, such as `//` or
 * `%2F..%2F`, a router reads as text and the rules would resolve. Mirrors `plain_path` in
 * vouch/guard/_resource.py, which reads the path the server decoded already.
 */
function plainPath(path: string): boolean {
  if (!path.startsWith('/')) return false;
  if (path.slice(1).split('/').slice(0, -1).includes('')) return false;
  return !hasADotPart(path);
}

/**
 * Why the request's path or query cannot be read as the router reads it, or undefined: its escapes are not UTF-8
 * text, its path is not plain (see plainPath), or its query holds a `.` or `..` piece next to a `/` as the rules
 * read one. Mirrors `request_url` in vouch/guard/_resource.py.
 */
function targetProblem(url: URL): string | undefined {
  const path = decodedOnce(url.pathname);
  const query = decodedOnce(url.search.slice(1));
  if (path === undefined || query === undefined) return DETAIL_TARGET;
  return plainPath(path) && !tailHasADotPart(`?${query}`) ? undefined : DETAIL_TARGET;
}

/**
 * Why the request's URL cannot be read as its route reads it, or undefined, for a route whose resource names its
 * own text: the Host header must be plain, and the URL must parse, hold no `#`, and have a plain path and query.
 */
function routeProblem(request: Request): string | undefined {
  const header = request.headers.get('host');
  const problem = header === null ? undefined : hostProblem(header);
  if (problem !== undefined) return problem;
  if (request.url.includes('#')) return DETAIL_TARGET;
  const url = parsed(request.url);
  if (url === undefined) return DETAIL_URL_HOST;
  return (header === null ? undefined : defaultPortProblem(header, url)) ?? targetProblem(url);
}

/**
 * Why the Host header `header` cannot be signed as it was sent, or undefined. It must be a plain host (`plainHost`)
 * and write its port without leading zeros. An upper-case host gets its own detail, so that the client knows to
 * send it in lower case. Mirrors `host_problem` in vouch/guard/_resource.py, with `defaultPortProblem`.
 */
function hostProblem(header: string): string | undefined {
  if (!plainHost(header)) {
    const lower = header.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
    return lower !== header && plainHost(lower) ? DETAIL_HOST_CASE : DETAIL_HOST;
  }
  const port = portOf(header);
  return port.length > 1 && port.startsWith('0') ? DETAIL_PORT_ZEROS : undefined;
}

/** Why the Host header writes out the default port of the URL's scheme, which a URL leaves out, or undefined. */
function defaultPortProblem(header: string, url: URL): string | undefined {
  return portOf(header) === DEFAULT_PORTS[url.protocol] ? DETAIL_DEFAULT_PORT : undefined;
}

/** The port of a plain host, as written, or '' when it has none. */
function portOf(host: string): string {
  const at = host.startsWith('[') ? host.indexOf(']') + 1 : host.indexOf(':');
  return at >= 0 && host[at] === ':' ? host.slice(at + 1) : '';
}

/**
 * The request's URL, when the guard can read it as the request's address: an http or https URL whose host is a
 * plain host and port, and the one its Host header names, when it has one. Else why not.
 */
function requestAddress(request: Request): { url: URL } | { problem: string } {
  const header = request.headers.get('host');
  const headerProblem = header === null ? undefined : hostProblem(header);
  if (headerProblem !== undefined) return { problem: headerProblem };
  // A server hands over the target as sent. Not every router reads a '#' in it as the start of a fragment, and
  // `hash` cannot tell an empty fragment from none, so the raw text is checked.
  if (request.url.includes('#')) return { problem: DETAIL_TARGET };
  const url = parsed(request.url);
  if (url === undefined) return { problem: DETAIL_URL_HOST };
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return { problem: DETAIL_SCHEME };
  if (!plainHost(url.host)) return { problem: DETAIL_URL_HOST };
  if (header !== null) {
    // The header is signed as sent, so it must be written the way the URL writes it.
    const problem = defaultPortProblem(header, url);
    if (problem !== undefined) return { problem };
    if (header !== url.host) return { problem: DETAIL_HOST_DISAGREES };
  }
  const problem = targetProblem(url);
  return problem === undefined ? { url } : { problem };
}

/** Whether the request's headers say it has a body: a `Content-Length` other than 0, or any `Transfer-Encoding`. */
function announcesBody(request: Request): boolean {
  if (request.headers.has('transfer-encoding')) return true;
  const length = request.headers.get('content-length');
  return length !== null && !/^[ \t]*0+[ \t]*$/.test(length);
}

/**
 * Whether a byte of the request's body arrives. An HTTP/2 or HTTP/3 server may
 * hand over a body with neither `Content-Length` nor `Transfer-Encoding`, so a
 * copy is read until its end or its first byte; the route still reads the body.
 */
async function bodyArrives(request: Request): Promise<boolean> {
  if (request.body === null) return false;
  // Read before the guard, while the route may have seen it.
  if (request.bodyUsed) return true;
  const copy = request.clone();
  const reader = copy.body?.getReader?.();
  if (!reader) return (await copy.arrayBuffer()).byteLength > 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return false;
    if (value.byteLength > 0) {
      // Not awaited: it settles only when the handler's copy is dropped too.
      reader.cancel().catch(() => undefined);
      return true;
    }
  }
}

/** @throws TypeError the request's body is gone. */
function unread(request: Request, action: string): void {
  if (!request.bodyUsed) return;
  throw new TypeError(
    `'${action}': the request's body was read before the guard saw it. Call checkRequest before anything reads it, ` +
      'such as a validator, or say what the request acts on with resource and put the amount in the URL',
  );
}

/** The request's body, or undefined as soon as it passes `limit` bytes. */
async function bodyUpTo(request: Request, limit: number): Promise<Uint8Array | undefined> {
  const copy = request.clone();
  const reader = copy.body?.getReader?.();
  if (!reader) {
    const whole = new Uint8Array(await copy.arrayBuffer());
    return whole.length > limit ? undefined : whole;
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      // Not awaited: it settles only when the handler's copy is dropped too.
      reader.cancel().catch(() => undefined);
      return undefined;
    }
    chunks.push(value);
  }
  const body = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    body.set(chunk, at);
    at += chunk.byteLength;
  }
  return body;
}

/** A path or query parameter's number: one that a framework read already stays as it is. */
function plainNumber(sent: unknown): unknown {
  if (typeof sent !== 'string') return sent;
  return /^\d{1,300}(\.\d{1,300})?$/.test(sent) ? Number(sent) : Number.NaN;
}

/** `amount: 'query:total'`: the handler reads `total` from the query. */
const QUERY = 'query:';

/** The actions whose amount was looked for in the body and said in the query, said once each. */
const ELSEWHERE = new Set<string>();

/**
 * What the request spends, for `Call.amount`. It is read from one place only: an
 * amount counted anywhere else would let a caller state one there and leave the
 * handler to its own default. NaN, which the guard refuses, when the request does
 * not say it there once, as a number, or says it in another place too, and
 * undefined when its body is too large.
 */
async function requestSpend(
  request: Request,
  options: CheckRequestOptions & { amount: string },
  limit: number,
): Promise<number | undefined> {
  const asks = options.amount.startsWith(QUERY);
  const name = asks ? options.amount.slice(QUERY.length) : options.amount;
  const counted = (said: unknown): number => callSpend({ [name]: plainNumber(said) }, name) ?? Number.NaN;
  // total[]=5 counts too: some programs read it as total.
  const folded = foldedName(name);
  const said = (pairs: URLSearchParams) => [...pairs].filter(([key]) => foldedName(key.split('[')[0]) === folded);
  const asked = said(new URL(request.url).searchParams);
  const inPath = !asks && Object.prototype.hasOwnProperty.call(options.params ?? {}, name);
  const inBody = !asks && !inPath && BODY_BOUND_METHODS.includes(request.method.toUpperCase());
  if (!asks && !inPath && !inBody) {
    // No parameter of that name, and no body: the query is never read in its place.
    if (asked.length > 0) sayInQuery(options.action, name);
    return Number.NaN;
  }
  if (inBody) unread(request, options.action);
  const kind = kindOf(request);
  let sent: Record<string, unknown> | undefined = kind === 'two' ? undefined : {};
  const mayHold = kind === 'json' || (kind === 'form' && !inBody);
  // An amount in the route or the query is found there, also after a validator read the body.
  if (mayHold && request.bodyUsed) {
    sayElsewhere(options.action, `had its body read before the guard, which cannot see whether it says ${name} as well`, 'Call checkRequest first');
  } else if (mayHold) {
    if (Number(request.headers.get('content-length') ?? '0') > limit) return undefined;
    let body: Uint8Array | undefined;
    try {
      body = await bodyUpTo(request, limit);
    } catch {
      return Number.NaN; // it broke off, so nobody can tell what it says
    }
    if (body === undefined) return undefined;
    if (kind === 'json') sent = members(body);
    else if (said(new URLSearchParams(new TextDecoder().decode(body))).length > 0) return Number.NaN;
  }
  const there = sent !== undefined && Object.prototype.hasOwnProperty.call(sent, name);
  if (inBody) {
    if (asked.length > 0) {
      sayInQuery(options.action, name);
    } else if (/^(multipart\/form-data|application\/x-www-form-urlencoded)/i.test(request.headers.get('content-type') ?? '')) {
      sayElsewhere(options.action, `is a form, and the guard reads ${name} from a JSON body`, 'Put the amount in the URL');
    }
  }
  // Many readers take two names that differ only in letter case for one.
  if (sent === undefined || otherSpelling(name, sent) !== undefined) return Number.NaN;
  if (!asks && otherSpelling(name, options.params ?? {}) !== undefined) return Number.NaN;
  if (inBody) return there && asked.length === 0 ? callSpend(sent, name) : Number.NaN;
  if (there) return Number.NaN;
  if (inPath) return asked.length > 0 ? Number.NaN : counted((options.params ?? {})[name]);
  return asked.length === 1 && asked[0][0] === name ? counted(asked[0][1]) : Number.NaN;
}

function sayInQuery(action: string, name: string): void {
  sayElsewhere(
    action,
    `says ${name} in its query, and the guard does not read it there`,
    `If the handler reads the query, write amount: 'query:${name}'`,
  );
}

/**
 * What the sender says a body is: `json` for JSON, or when the sender did not
 * say, `form` for `total=5&note=x`, `two` for two types at once, of which the
 * next reader may pick the other. Nothing else names an amount, so an upload is
 * left alone, whatever its size.
 */
function kindOf(request: Request): 'json' | 'form' | 'two' | 'other' {
  const header = request.headers.get('content-type') ?? '';
  if (header.includes(',')) return 'two';
  const kind = header.split(';')[0].trim().toLowerCase();
  if (kind === 'application/x-www-form-urlencoded') return 'form';
  return /^$|^text\/plain$|^application\/json$|\+json$/.test(kind) ? 'json' : 'other';
}

/**
 * The members of the JSON object a body holds: none when it holds no JSON
 * object, undefined when the next reader may read it another way.
 */
function members(body: Uint8Array): Record<string, unknown> | undefined {
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(body);
    if (!text.includes('\0') && !/^[\ufeff \t\r\n]*\{/.test(text)) return {};
    // Strict: a member named twice reads differently to the next reader.
    const { document, problems } = parseStrictJson(text);
    return problems.length === 0 ? (document as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

function sayElsewhere(action: string, found: string, change: string): void {
  const key = `${action} ${found}`;
  if (ELSEWHERE.has(key) || ELSEWHERE.size >= 1000) return;
  ELSEWHERE.add(key);
  console.error(`Vouch Protocol: a request for ${action} ${found}. ${change}`);
}

/** The actions whose `resource` leaves a body out, said once each. */
const UNSIGNED = new Set<string>();

function sayUnsigned(action: string): void {
  if (UNSIGNED.has(action) || UNSIGNED.size >= 1000) return;
  UNSIGNED.add(action);
  console.error(
    `Vouch Protocol: a signature for ${action} covers its resource and not the request's body or query. Leave ` +
      'resource out, and it covers the whole request',
  );
}

const FIXED = new Set<string>();

/** Tell the owner, once for each route, that its template names none of the route's parameters. */
function sayFixed(action: string, resource: string, params: string[]): void {
  // One route is one action with one resource: two routes that share an action are told apart.
  const key = JSON.stringify([action, resource]);
  if (FIXED.has(key) || FIXED.size >= 1000) return;
  FIXED.add(key);
  console.error(
    `Vouch Protocol: the resource '${resource}' for ${action} names none of the route's path parameters ` +
      `(${params.join(', ')}), so one signature covers the route whatever they hold. Name one in it, such as ` +
      `'${resource}/{${params[0]}}'`,
  );
}

/** The text of `resource`, with its `{name}` fields filled from the route's `params`. */
function routeResource(resource: string, params: Record<string, unknown> | undefined): string {
  for (const field of fieldNames(resource)) {
    const other = otherSpelling(field, params ?? {});
    if (other !== undefined) {
      throw new TemplateError(`the argument '${other}' differs from {${field}} only in letter case`);
    }
  }
  return resource.includes('{') ? fillTemplate(resource, params ?? {}) : resource;
}

/** The request's path, for the log. */
function requestPath(request: Request): string {
  try {
    return new URL(request.url).pathname;
  } catch {
    return '-';
  }
}

/**
 * Decide one request. The request body is read from a clone, so the handler can
 * still read it.
 *
 * @throws TypeError `resource` is a template that could not work, or names something `params` does not hold. Or
 *   something read the body before this, and the guard needs it.
 */
export async function checkRequest(guard: Guard, request: Request, options: CheckRequestOptions): Promise<Decision> {
  if (typeof (options.params as { then?: unknown } | undefined | null)?.then === 'function') {
    throw new TypeError(`'${options.action}': params is a promise. Write params: await params`);
  }
  checkResource(options.resource, options.action, (name) => {
    if (options.params && Object.prototype.hasOwnProperty.call(options.params, name)) return true;
    throw new TypeError(
      `'${options.action}': resource names {${name}}, and params has no ${name}. Pass the route's parameters: ` +
        'params: c.req.param() in Hono, params: req.params in Express',
    );
  });
  checkAmount(options.amount, options.action);
  // A refusal before the guard is asked is recorded in its audit trail too.
  const early = (decision: Decision): Decision =>
    recordRefusal(guard, decision, {
      action: options.action,
      resource: '',
      transport: 'http',
      logResource: `${request.method} ${requestPath(request)}`,
    });
  if (typeof options.amount === 'function' || (options.amount as unknown) === QUERY) {
    throw new TypeError(`'${options.action}': amount takes a name here`);
  }
  const inBody = BODY_BOUND_METHODS.includes(request.method.toUpperCase());
  if (options.resource === undefined && options.bindBody !== false && inBody) unread(request, options.action);
  // On every route: the Host header, and the path and query. The URL's host is checked when the URL names the
  // resource: by default, or for a function of the request, which may read it.
  const address: { url?: URL; problem?: string } =
    typeof options.resource === 'string' ? { problem: routeProblem(request) } : requestAddress(request);
  if (address.problem !== undefined) {
    return early({ allowed: false, reason: REASON_INVALID_RESOURCE, detail: address.problem });
  }
  const limit = guard.policy.credential.maxBytes;
  const credential = request.headers.get(options.header ?? 'Vouch-Credential') ?? undefined;
  if (credential !== undefined && new TextEncoder().encode(credential).length > limit) {
    return early({ allowed: false, reason: REASON_NOT_READABLE, detail: DETAIL_TOO_LARGE });
  }
  const jsonHeader = (text: string | null): unknown => {
    if (!text || text.length > limit) return undefined;
    try {
      return JSON.parse(text);
    } catch {
      return undefined;
    }
  };
  const livePass = jsonHeader(request.headers.get(options.livePassHeader ?? 'Vouch-Live-Pass'));
  const sessionProof = jsonHeader(request.headers.get(SESSION_PROOF_HEADER));
  let resource = '';
  let resourceError: string | undefined;
  try {
    if (typeof options.resource === 'string') resource = routeResource(options.resource, options.params);
    else if (options.resource) {
      resource = options.resource(request);
      if (typeof resource !== 'string' || !resource) throw new Error('resource must give a non-empty string');
      // A function's result is one name, as a filled template is.
      if (resource.includes('*')) throw new TemplateError(STAR_FROM_FUNCTION);
    } else {
      const url = address.url ?? new URL(request.url);
      // The path and query in the one form both guards sign, the form httpResource writes.
      const query = url.search === '' ? '' : `?${urlText(url.search.slice(1), true)}`;
      const base = `${url.protocol}//${url.host}${urlText(url.pathname)}${query}`;
      if (options.bindBody !== false && !inBody && (announcesBody(request) || (await bodyArrives(request)))) {
        // The credential for this method covers no body, while the route may still read the one that came.
        return early({ allowed: false, reason: REASON_INVALID_RESOURCE, detail: DETAIL_UNSIGNED_BODY });
      }
      if (options.bindBody === false || !inBody) {
        resource = `${request.method.toUpperCase()} ${base}`;
      } else {
        // Code in front of the guard that read the body and passed none on, such as another body parser.
        if (request.body === null && announcesBody(request)) {
          return early({ allowed: false, reason: REASON_INVALID_RESOURCE, detail: DETAIL_BODY_MISSING });
        }
        const declared = Number(request.headers.get('content-length') ?? '0');
        if (declared > limit) return early({ allowed: false, reason: REASON_BODY_TOO_LARGE });
        const body = await bodyUpTo(request, limit);
        if (body === undefined) return early({ allowed: false, reason: REASON_BODY_TOO_LARGE });
        resource = httpResource(request.method, base, body);
      }
    }
  } catch (error) {
    resourceError = resourceProblem(error);
  }
  let amount: number | undefined;
  if (options.amount !== undefined) {
    const spends = await requestSpend(request, { ...options, amount: options.amount }, limit);
    if (spends === undefined) return early({ allowed: false, reason: REASON_BODY_TOO_LARGE });
    amount = spends;
  }
  if (options.resource !== undefined && options.bindBody !== false && inBody) {
    sayUnsigned(options.action);
  }
  const params = Object.keys(options.params ?? {}).sort();
  if (typeof options.resource === 'string' && namesNoArgument(options.resource, params)) {
    sayFixed(options.action, options.resource, params);
  }
  const path = requestPath(request);
  if (options.peerCertificate && !(options.peerCertificate.peer instanceof PeerSpiffe)) {
    throw new TypeError('peerCertificate.peer must be a PeerSpiffe');
  }
  if (options.peerCertificate && !guard.checksWorkspace) throw new TypeError(NO_WORKSPACE_CHECK);
  return guard.check(credential, {
    action: options.action,
    resource,
    transport: 'http',
    livePass: livePass,
    sessionProof,
    logResource: `${request.method} ${path}`,
    resourceError,
    amount,
    peerSpiffeId: options.peerCertificate
      ? options.peerCertificate.peer.tryFromSocket(options.peerCertificate.socket)
      : undefined,
  });
}
