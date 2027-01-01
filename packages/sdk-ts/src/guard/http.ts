/**
 * HTTP adapter on the web-standard `Request` (Node, Deno, Bun, edge).
 *
 *   const decision = await checkRequest(guard, request, { action: 'charge' });
 *   if (!decision.allowed) return refusalResponse(decision, 'charge');
 *
 * The credential comes in the `Vouch-Credential` header, or in a JSON body as
 * `vouchProtocol.credential`, where no header limit applies. A request that uses
 * both places is refused. With `resource` or `bindBody: false` the signature does
 * not cover the body, and the guard does not look in it: only the headers count,
 * nobody has checked a `vouchProtocol` member in the body, and
 * `decision.lookedInBody` is false. `bodyCredential: true` takes a credential
 * from the body there too, and then refuses a body that is not plain JSON.
 * A `Request` joins the lines of a header into one text,
 * and two credentials joined are not a credential, so a request that sends two
 * credentials is refused. The call binds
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
 * refused, and so is a URL that holds a `#`, a `%` with no two hex digits after
 * it, a path with an empty piece or one that starts with a `;`, or
 * a path or query with a piece that reads as `.` or `..` (also escaped, with
 * a space or control character around it, or cut at a `;`). So is a request with
 * a header such as `X-HTTP-Method-Override` that names another method. Each is refused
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
 *   // A `Request` cannot hold the body of a GET or a HEAD, so refuse one that has it.
 *   const bare = ['GET', 'HEAD'].includes(req.method);
 *   if (bare && Buffer.isBuffer(req.body) && req.body.length > 0) return res.status(400).end();
 *   const request = new Request(`${req.protocol}://${req.headers.host}${req.originalUrl}`, {
 *     method: req.method,
 *     headers: req.headers as Record<string, string>,
 *     // Express 4 leaves `{}` in req.body when there is no body, so pass only bytes.
 *     body: Buffer.isBuffer(req.body) && !bare ? req.body : undefined,
 *   });
 */

import { ruleCall } from '../core';
import {
  BODY_BOUND_METHODS,
  BODY_MEMBER,
  DETAIL_STORE_UNAVAILABLE,
  DETAIL_TOO_LARGE,
  REASON_BODY_TOO_LARGE,
  REASON_BUSY,
  REASON_AUDIT_NOT_WRITTEN,
  REASON_BUSY_ISSUER,
  REASON_GRANT_STATUS_UNAVAILABLE,
  REASON_NOT_READABLE,
  REASON_NO_CREDENTIAL,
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
import { hasLoneSurrogate, parseStrictJson } from '../policy/strict-json';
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
   * Whether a route with `resource` or `bindBody: false` takes a credential from
   * the JSON body too, as any other route does. The guard then reads every body
   * to its end, and refuses one that is not plain JSON or is over the limit, a
   * body sent with a GET, and a request that uses both places. New in 6.1.0.
   */
  bodyCredential?: boolean;
  /**
   * What the request spends, so that a spending cap (`maxSpend`) in the
   * caller's grant holds for it. `total` is the route parameter of that name in
   * `params`, or else a member of the JSON body, or a query parameter on a GET.
   * To say the place yourself, write `path:total`, `body:total` or
   * `query:total`. A request that does not say it there once, as a number,
   * or that says it in another of these places too, is refused. A name that
   * differs only in letter case counts as said too, and so does one such as
   * `order[total]` or `order.total`. So call this before anything else reads the
   * body: the guard refuses a body that is gone, and one of a type it cannot
   * look into, such as an upload. See `bodyHasNoAmount`.
   */
  amount?: string;
  /**
   * Whether the handler never takes the amount from the body. Set it on a route
   * with its amount in the URL that takes an upload, or whose body something
   * reads before the guard, such as a validator. A plain `total` is then a route
   * parameter only. With `body:total` it changes nothing.
   */
  bodyHasNoAmount?: boolean;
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
const DETAIL_BODY_TYPE = 'the guard cannot look for the amount in a body of this type';
const DETAIL_TOO_MANY = "the request's query or form has more than 500 parts";
const DETAIL_METHOD_HEADER = 'a header of the request names another method than its own';
/** Headers that some servers take the method from, in place of the request's own. */
const METHOD_HEADERS = ['X-HTTP-Method-Override', 'X-HTTP-Method', 'X-Method-Override'];
/** The most parts a query or a form may have beside an amount: servers stop reading after a number of them, Express at 1000. */
const MOST_PARTS = 500;
/** The deepest a JSON body may nest. Not every reader takes more. */
const DEEPEST = 256;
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
 * starts with `/`, has no empty piece except one at the end for a trailing slash, no piece that starts with `;`
 * (some servers drop a `;` and what follows it, which leaves nothing of that piece), and no `.` or `..` piece as the
 * rules read one (they decode its escapes once more, as some apps do, and read the look-alike dots and slashes as
 * dots and slashes). The URL parser has resolved plain dot pieces already; what it keeps, such as `//` or
 * `%2F..%2F`, a router reads as text and the rules would resolve. Mirrors `plain_path` in
 * vouch/guard/_resource.py, which reads the path the server decoded already.
 */
function plainPath(path: string): boolean {
  if (!path.startsWith('/')) return false;
  const pieces = path.slice(1).split('/');
  if (pieces.slice(0, -1).includes('') || pieces.some((piece) => piece.startsWith(';'))) return false;
  return !hasADotPart(path);
}

/** Whether a `%` in `text` has no two hex digits after it. Readers differ about one, such as `%u0074`. */
function brokenEscape(text: string): boolean {
  return /%(?![0-9A-Fa-f]{2})/.test(text);
}

/**
 * Why the request's path or query cannot be read as the router reads it, or undefined: its escapes are not UTF-8
 * text, its path has a broken escape or is not plain (see plainPath), or its query holds a `.` or `..` piece next to
 * a `/` as the rules read one. Mirrors `request_url` in vouch/guard/_resource.py.
 */
function targetProblem(url: URL): string | undefined {
  const path = decodedOnce(url.pathname);
  const query = decodedOnce(url.search.slice(1));
  if (path === undefined || query === undefined) return DETAIL_TARGET;
  if (brokenEscape(url.pathname)) return DETAIL_TARGET;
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
/** `amount: 'body:total'`: the handler reads `total` from the JSON body. */
const IN_BODY = 'body:';
/** `amount: 'path:total'`: the handler reads the path parameter `total`. */
const IN_PATH = 'path:';

/**
 * The parts of a name, without letter case: `order[total]` and `order.total` are both `order` and `total`. Many
 * programs read such a name as a member inside another, and some end a name at a zero character. Many also drop the
 * spaces, control characters and byte order marks around one, and some the `?` that a second one leaves at the start of
 * a query.
 */
function nameParts(name: string): string[] {
  return (
    foldedName(name)
      .split(/[[\].\0]/)
      .map((part) => part.replace(/^[\0-\x20\x85\s?]+|[\0-\x20\x85\s?]+$/g, ''))
      .filter((part) => part !== '')
  );
}

/** Whether some reader may take `said` for `name`. Mirrors `reads_as` in core/vouch-core/src/http_call.rs. */
function readsAs(name: string, said: string): boolean {
  if (foldedName(name) === foldedName(said)) return true;
  const want = nameParts(name);
  const parts = nameParts(said);
  return want.length > 0 && parts.some((_, at) => want.every((part, i) => parts[at + i] === part));
}

/** Whether `held` has a name that some reader may take for `name`, and that is not `name` itself. */
function otherName(name: string, held: Record<string, unknown>): boolean {
  return Object.keys(held).some((said) => said !== name && readsAs(name, said));
}

/**
 * Each name in a query or a form that some reader may take for `name`. Some split the pairs at `;` too. A name that
 * is no text, or still holds a `%` once decoded, counts: a second decoding could give any name.
 */
function saidInPairs(name: string, text: string): string[] {
  return text
    .split(/[&;]/)
    .filter((pair) => pair !== '')
    .map((pair) => decodedOnce(pair.split('=')[0].replace(/\+/g, ' ')) ?? '\ufffd')
    .filter((said) => /[%\ufffd]/.test(said) || readsAs(name, said));
}

/** Whether a path says `name` beside a part, as in `/pay/5;total=6`. */
function saidInPath(name: string, path: string): boolean {
  return path.split('/').some((part) => part.includes(';') && saidInPairs(name, part.slice(part.indexOf(';') + 1)).length > 0);
}

/** Whether a text is in more than 500 parts, empty ones too. */
function tooManyParts(text: string): boolean {
  return text.split('&').length > MOST_PARTS;
}

/** Whether a header names another method than the request's own. It may say its own more than once. */
function namesAnotherMethod(request: Request): boolean {
  return METHOD_HEADERS.some((header) => {
    const said = request.headers.get(header);
    return said !== null && said.split(',').some((one) => one.trim().toUpperCase() !== request.method.toUpperCase());
  });
}

/** What an owner was told about where an amount is looked for, said once for each action. */
const ELSEWHERE = new Set<string>();

/**
 * What the request spends, for `Call.amount`. It is read from one place only: an
 * amount counted anywhere else would let a caller state one there and leave the
 * handler to its own default. NaN, which the guard refuses, when the request does
 * not say it there once, as a number, or says it in another place too. Or a
 * refusal, when the guard cannot look into its body.
 */
async function requestSpend(
  request: Request,
  options: CheckRequestOptions & { amount: string },
  limit: number,
): Promise<number | Decision> {
  const prefix = [QUERY, IN_BODY, IN_PATH].find((place) => options.amount.startsWith(place)) ?? '';
  const name = options.amount.slice(prefix.length);
  const params = options.params ?? {};
  const inParams = Object.prototype.hasOwnProperty.call(params, name);
  const bodyBound = BODY_BOUND_METHODS.includes(request.method.toUpperCase());
  // A plain name is the path parameter of that name, or else a member of the JSON body, or of the query when the
  // method, such as GET, carries no body.
  const inQuery = prefix === QUERY || (prefix === '' && !inParams && !bodyBound);
  const inBody = prefix === IN_BODY || (prefix === '' && !inParams && bodyBound && !options.bodyHasNoAmount);
  const notFound = (): number => {
    if (prefix === '' && !inParams) {
      sayNotFound(options.action, name, Object.keys(params), inQuery ? 'the query' : inBody ? 'the JSON body' : undefined);
    }
    return Number.NaN;
  };
  const found = (spends: number): number => {
    if (prefix === '' && !Number.isNaN(spends)) sayFound(options.action, name, inQuery);
    return Number.isNaN(spends) ? notFound() : spends;
  };
  if ((!inQuery && !inBody && !inParams) || (inBody && !bodyBound)) return notFound();
  const url = new URL(request.url);
  const asked = saidInPairs(name, url.search.slice(1));
  if (inBody) {
    unread(request, options.action);
    if (asked.length > 0 && prefix === IN_BODY) {
      sayElsewhere(options.action, `says ${name} in its query, and the guard does not read it there`, `If the handler reads the query, write amount: 'query:${name}'`);
    } else if (/^(multipart\/form-data|application\/x-www-form-urlencoded)/i.test(request.headers.get('content-type') ?? '')) {
      sayElsewhere(options.action, `is a form, and the guard reads ${name} from a JSON body`, 'Put the amount in the URL');
    }
  }
  let sent: Record<string, unknown> | undefined = {};
  if (inBody || !options.bodyHasNoAmount) {
    const kind = kindOf(request);
    if (kind === 'two') return notFound();
    if (request.bodyUsed) {
      sayElsewhere(
        options.action,
        `had its body read before the guard, which cannot see whether it says ${name} as well, so it is refused`,
        'Call checkRequest first, or set bodyHasNoAmount: true when the handler never takes the amount from the body',
      );
      return Number.NaN;
    }
    if (kind !== 'form' || !inBody) {
      const length = request.headers.get('content-length') ?? '0';
      if (kind === 'other' && !/^[ \t]*0+[ \t]*$/.test(length)) return UNREADABLE;
      if (Number(length) > limit) return BODY_TOO_LARGE;
      let body: Uint8Array | undefined;
      try {
        body = await bodyUpTo(request, limit);
      } catch {
        return Number.NaN; // it broke off, so nobody can tell what it says
      }
      if (kind === 'other' && body?.length !== 0) return UNREADABLE;
      if (body === undefined) return BODY_TOO_LARGE;
      // The headers say that a body comes, and none did, so the handler may read one that the guard never saw.
      if (body.length === 0 && announcesBody(request)) return BODY_MISSING;
      if (kind === 'json') {
        sent = members(body, packed(request));
      } else if (kind === 'form') {
        const form = utf8(body);
        if (form !== undefined && tooManyParts(form)) return TOO_MANY;
        // Some readers go by what the body looks like.
        const json = form !== undefined && (mayBeAnObject(form) || form.replace(AROUND, '').startsWith('['));
        if (form === undefined || json || saidInPairs(name, form).length > 0) return Number.NaN;
      }
    }
  }
  // Many readers take two names that differ only in letter case, or one inside another, for one.
  if (sent === undefined || otherName(name, sent) || otherName(name, params)) return notFound();
  if (saidInPath(name, decodedOnce(url.pathname) ?? '')) return notFound();
  const inSent = Object.prototype.hasOwnProperty.call(sent, name);
  const counted = (said: unknown): number => callSpend({ [name]: plainNumber(said) }, name) ?? Number.NaN;
  if (inBody) {
    return found(inSent && !inParams && asked.length === 0 ? callSpend(sent, name) ?? Number.NaN : Number.NaN);
  }
  if (inSent) return notFound();
  if (inQuery) {
    const once = asked.length === 1 && asked[0] === name && !inParams;
    return found(once ? counted(url.searchParams.get(name)) : Number.NaN);
  }
  return asked.length > 0 ? Number.NaN : counted(params[name]);
}

const BODY_TOO_LARGE: Decision = { allowed: false, reason: REASON_BODY_TOO_LARGE };
const BODY_MISSING: Decision = { allowed: false, reason: REASON_INVALID_RESOURCE, detail: DETAIL_BODY_MISSING };
const TOO_MANY: Decision = { allowed: false, reason: REASON_INVALID_RESOURCE, detail: DETAIL_TOO_MANY };
const UNREADABLE: Decision = { allowed: false, reason: REASON_INVALID_RESOURCE, detail: DETAIL_BODY_TYPE };

/** Tell the owner where the guard read a plain name, and how to say the place. */
function sayFound(action: string, name: string, inQuery: boolean): void {
  const [found, here, other] = inQuery ? ['the query', 'query', 'body'] : ['the JSON body', 'body', 'query'];
  sayOnce(
    `the guard reads ${name} for ${action} from ${found}, because a plain name does not say where it is`,
    `If the handler reads it there, write amount: '${here}:${name}'. If not, write amount: '${other}:${name}' or ` +
      `amount: 'path:${name}', with the route's params`,
  );
}

/** Tell the owner where the guard looked for a plain name, and how to say the place. */
function sayNotFound(action: string, name: string, params: string[], then?: string): void {
  sayElsewhere(
    action,
    `does not say ${name} once, as a number, where the guard looks, so it is refused. It looked in params ` +
      `(${params.join(', ') || 'none came'})${then === undefined ? '' : `, then in ${then}`}`,
    `Say where it is: write amount: 'path:${name}' and pass the route's parameters (params: c.req.param() in Hono, ` +
      `params: req.params in Express), or write amount: 'query:${name}' or amount: 'body:${name}'`,
  );
}

/**
 * What the sender says a body is: `json` for JSON, or when the sender did not
 * say, `form` for `total=5&note=x`, `two` for two types at once, of which the
 * next reader may pick the other, and `other` for one the guard does not look
 * into, such as an upload, or text in letters other than UTF-8.
 */
function kindOf(request: Request): 'json' | 'form' | 'two' | 'other' {
  const header = (request.headers.get('content-type') ?? '').toLowerCase();
  if (header.includes(',')) return 'two';
  const [kind, ...parts] = header.split(';').map((part) => part.trim());
  for (const part of parts) {
    if (part.startsWith('charset') && !/^[^=]*=\s*"*(utf-?8|us-ascii|iso-8859-1|latin1|windows-1252)"*$/.test(part)) return 'other';
  }
  if (kind === 'application/x-www-form-urlencoded') return packed(request) ? 'other' : 'form';
  return /^$|^text\/plain$|^(application|text)\/json$|\+json$/.test(kind) ? 'json' : 'other';
}

/** Whether the body is packed, with gzip say. */
function packed(request: Request): boolean {
  return !['', 'identity'].includes((request.headers.get('content-encoding') ?? '').trim().toLowerCase());
}

/** `body` as text, or undefined when it is not UTF-8. A byte order mark at the start is left out. */
function utf8(body: Uint8Array): string | undefined {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(body);
  } catch {
    return undefined;
  }
}

/** White space at the start, and what some readers drop as if it were. */
const AROUND = /^[\0-\x20\x85\s]+/;

/** Whether a reader that takes comments or odd white space may find JSON in a text that is not declared an object. */
function mayBeAnObject(text: string): boolean {
  return /^(?:\{|\/\/|\/\*)/.test(text.replace(AROUND, ''));
}

/**
 * The members of the JSON object a body holds: none when it holds no JSON
 * object, undefined when the next reader may read it another way.
 */
function members(body: Uint8Array, isPacked: boolean): Record<string, unknown> | undefined {
  const text = utf8(body);
  if (text === undefined) return undefined;
  // A packed body holds what the next reader unpacks.
  if (!text.includes('\0') && !mayBeAnObject(text)) return isPacked && text !== '' ? undefined : {};
  try {
    // Strict: a member named twice reads differently to the next reader.
    const { document, problems } = parseStrictJson(text, { asServers: true, depth: DEEPEST });
    const held = document as Record<string, unknown>;
    return problems.length === 0 && !Object.keys(held).some(hasLoneSurrogate) ? held : undefined;
  } catch {
    return undefined;
  }
}

function sayElsewhere(action: string, found: string, change: string): void {
  sayOnce(`a request for ${action} ${found}`, change);
}

function sayOnce(said: string, change: string): void {
  if (ELSEWHERE.has(said) || ELSEWHERE.size >= 1000) return;
  ELSEWHERE.add(said);
  console.error(`Vouch Protocol: ${said}. ${change}`);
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

const DETAIL_TWO_PLACES =
  'the request carries vouchProtocol in its body and a Vouch Protocol header too: send one of them';

const DETAIL_BODY_NOT_JSON =
  'this route also takes a credential from the body, so the body must be plain JSON in UTF-8';
const DETAIL_BODY_NOT_READ = 'the guard does not look for a credential in the body on this route';

/** The core's `bodyProofs`: what a body carries, and the text its signature covers. */
interface BodyProofs {
  proofs?: { credential?: Record<string, unknown>; livePass?: unknown; sessionProof?: unknown } | null;
  rest?: string;
  problem?: string;
}

/** With `whole`, a body that is not JSON is a problem. */
function bodyProofs(body: Uint8Array, whole: boolean): BodyProofs {
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body);
  } catch {
    return whole ? { problem: DETAIL_BODY_NOT_JSON } : { proofs: null };
  }
  // The core skips such a body too. This saves handing it over.
  if (!whole && !text.includes(BODY_MEMBER) && !text.includes('\\u')) return { proofs: null };
  return ruleCall<BodyProofs>('policyRules', { fn: 'bodyProofs', body: text, whole });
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
  if (typeof options.amount === 'function' || [QUERY, IN_BODY, IN_PATH].includes(options.amount as string)) {
    throw new TypeError(`'${options.action}': amount takes a name here`);
  }
  const inBody = BODY_BOUND_METHODS.includes(request.method.toUpperCase());
  if (options.resource === undefined && options.bindBody !== false && inBody) unread(request, options.action);
  // On every route: the Host header, and the path and query. The URL's host is checked when the URL names the
  // resource: by default, or for a function of the request, which may read it.
  const address: { url?: URL; problem?: string } =
    typeof options.resource === 'string' ? { problem: routeProblem(request) } : requestAddress(request);
  if (address.problem === undefined && options.amount !== undefined && brokenEscape(new URL(request.url).search)) {
    address.problem = DETAIL_TARGET; // the amount may be in the query, and readers differ about it
  }
  if (address.problem !== undefined) {
    return early({ allowed: false, reason: REASON_INVALID_RESOURCE, detail: address.problem });
  }
  if (namesAnotherMethod(request)) {
    return early({ allowed: false, reason: REASON_INVALID_RESOURCE, detail: DETAIL_METHOD_HEADER });
  }
  if (options.amount !== undefined) {
    if (tooManyParts(new URL(request.url).search)) return early({ ...TOO_MANY });
    // Many servers and libraries drop such a body, so nobody can tell what it says.
    if (!inBody && !options.bodyHasNoAmount && (announcesBody(request) || (await bodyArrives(request)))) {
      return early({ allowed: false, reason: REASON_INVALID_RESOURCE, detail: DETAIL_UNSIGNED_BODY });
    }
  }
  if (options.bodyCredential && !inBody && (announcesBody(request) || (await bodyArrives(request)))) {
    return early({ allowed: false, reason: REASON_INVALID_RESOURCE, detail: DETAIL_UNSIGNED_BODY });
  }
  const limit = guard.policy.credential.maxBytes;
  let credential: string | Record<string, unknown> | undefined = request.headers.get(options.header ?? 'Vouch-Credential') ?? undefined;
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
  let livePass = jsonHeader(request.headers.get(options.livePassHeader ?? 'Vouch-Live-Pass'));
  let sessionProof = jsonHeader(request.headers.get(SESSION_PROOF_HEADER));
  const signsBody = options.resource === undefined && options.bindBody !== false && inBody;
  let rest: Uint8Array | undefined;
  // Where the signature does not cover the body, it may be an upload of any size, which the route reads for itself.
  // So there the guard looks only when the route says so, and then at the whole body.
  const whole = inBody && options.bodyCredential === true && !signsBody;
  if (inBody && !signsBody && !whole && credential === undefined) {
    return early({ allowed: false, reason: REASON_NO_CREDENTIAL, detail: DETAIL_BODY_NOT_READ });
  }
  if (whole) {
    unread(request, options.action);
    if (request.body === null && announcesBody(request)) return early({ ...BODY_MISSING });
  }
  if ((signsBody || whole) && request.body !== null) {
    if (Number(request.headers.get('content-length') ?? '0') > limit) {
      return early({ allowed: false, reason: REASON_BODY_TOO_LARGE });
    }
    let sent: Uint8Array | undefined;
    try {
      sent = await bodyUpTo(request, limit);
    } catch {
      return early({ ...BODY_MISSING }); // it broke off before its end
    }
    if (sent === undefined) return early({ allowed: false, reason: REASON_BODY_TOO_LARGE });
    if (whole && sent.length === 0 && announcesBody(request)) return early({ ...BODY_MISSING });
    if (whole && packed(request)) return early({ allowed: false, reason: REASON_NOT_READABLE, detail: DETAIL_BODY_NOT_JSON });
    const found = bodyProofs(sent, whole);
    if (found.problem !== undefined) return early({ allowed: false, reason: REASON_NOT_READABLE, detail: found.problem });
    if (found.proofs) {
      const names = [options.header ?? 'Vouch-Credential', options.livePassHeader ?? 'Vouch-Live-Pass', SESSION_PROOF_HEADER];
      if (names.some((name) => request.headers.has(name))) {
        return early({ allowed: false, reason: REASON_NOT_READABLE, detail: DETAIL_TWO_PLACES });
      }
      ({ credential, livePass, sessionProof } = found.proofs);
      rest = new TextEncoder().encode(found.rest ?? '');
    }
  }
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
        if (request.body === null && announcesBody(request)) return early({ ...BODY_MISSING });
        const declared = Number(request.headers.get('content-length') ?? '0');
        if (declared > limit) return early({ allowed: false, reason: REASON_BODY_TOO_LARGE });
        const body = rest ?? (await bodyUpTo(request, limit));
        if (body === undefined) return early({ allowed: false, reason: REASON_BODY_TOO_LARGE });
        if (body.length === 0 && announcesBody(request)) return early({ ...BODY_MISSING });
        resource = httpResource(request.method, base, body);
      }
    }
  } catch (error) {
    resourceError = resourceProblem(error);
  }
  let amount: number | undefined;
  if (options.amount !== undefined) {
    const spends = await requestSpend(request, { ...options, amount: options.amount }, limit);
    if (typeof spends !== 'number') return early({ ...spends });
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
  const decision = await guard.check(credential, {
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
  // A hidden key, as `code` is.
  Object.defineProperty(decision, 'lookedInBody', { value: signsBody || whole, enumerable: false, configurable: true });
  return decision;
}
