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
 */

import {
  BODY_BOUND_METHODS,
  DETAIL_STORE_UNAVAILABLE,
  DETAIL_TOO_LARGE,
  REASON_BODY_TOO_LARGE,
  REASON_BUSY,
  REASON_BUSY_ISSUER,
  REASON_GRANT_STATUS_UNAVAILABLE,
  REASON_NOT_READABLE,
  REASON_STATUS_UNAVAILABLE,
  STAR_FROM_FUNCTION,
  httpResource,
  refusalPayload,
  type Decision,
  type Guard,
} from './engine';
import { parseStrictJson } from '../policy/strict-json';
import { PeerSpiffe, type TlsSocketLike } from '../spiffe';
import { TemplateError, checkResource, fillTemplate, namesNoArgument, resourceProblem } from '../template';
import { callSpend, checkAmount } from './amount';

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
   * else of the JSON body's member (of the query parameter, for a GET). Write
   * `query:total` when the handler of a POST reads it from the query. A request
   * that does not say it there once, as a number, or that says it in another of
   * these places too, is refused. So call this before anything else reads the
   * body: the guard cannot look into a body that is gone, and says so in its log.
   */
  amount?: string;
  header?: string;
  voucherHeader?: string;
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
const UNAVAILABLE = new Set([REASON_BUSY, REASON_BUSY_ISSUER, REASON_STATUS_UNAVAILABLE, REASON_GRANT_STATUS_UNAVAILABLE]);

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
  const asked = [...new URL(request.url).searchParams].filter(([key]) => key.split('[')[0] === name);
  const inPath = !asks && Object.prototype.hasOwnProperty.call(options.params ?? {}, name);
  const inBody = !asks && !inPath && BODY_BOUND_METHODS.includes(request.method.toUpperCase());
  if (inBody) unread(request, options.action);
  let sent: Record<string, unknown> | undefined = {};
  // An amount in the route or the query is found there, also after a validator read the body.
  if (mayBeJson(request) && request.bodyUsed) {
    sayElsewhere(options.action, `had its body read before the guard, which cannot see whether it says ${name} as well`, 'Call checkRequest first');
  } else if (mayBeJson(request)) {
    if (Number(request.headers.get('content-length') ?? '0') > limit) return undefined;
    const body = await bodyUpTo(request, limit);
    if (body === undefined) return undefined;
    sent = members(body);
  }
  const there = sent !== undefined && Object.prototype.hasOwnProperty.call(sent, name);
  if (inBody) {
    if (asked.length > 0) {
      sayElsewhere(options.action, `says ${name} in its query, and the guard reads it from the JSON body`, `If the handler reads the query, write amount: 'query:${name}'`);
    } else if (/^(multipart\/form-data|application\/x-www-form-urlencoded)/i.test(request.headers.get('content-type') ?? '')) {
      sayElsewhere(options.action, `is a form, and the guard reads ${name} from a JSON body`, 'Put the amount in the URL');
    }
    return there && asked.length === 0 ? callSpend(sent ?? {}, name) : Number.NaN;
  }
  if (sent === undefined || there) return Number.NaN;
  if (inPath) return asked.length > 0 ? Number.NaN : counted((options.params ?? {})[name]);
  return asked.length === 1 && asked[0][0] === name ? counted(asked[0][1]) : Number.NaN;
}

/**
 * JSON, or a body whose sender did not say what it is. Nothing else names an
 * amount, so an upload is left alone, whatever its size.
 */
function mayBeJson(request: Request): boolean {
  const kind = (request.headers.get('content-type') ?? '').split(';')[0].trim().toLowerCase();
  return /^$|^text\/plain$|^application\/json$|\+json$/.test(kind);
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
  // eslint-disable-next-line no-console
  console.error(`Vouch Protocol: a request for ${action} ${found}. ${change}`);
}

/** The actions whose `resource` leaves a body out, said once each. */
const UNSIGNED = new Set<string>();

function sayUnsigned(action: string): void {
  if (UNSIGNED.has(action) || UNSIGNED.size >= 1000) return;
  UNSIGNED.add(action);
  // eslint-disable-next-line no-console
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
  // eslint-disable-next-line no-console
  console.error(
    `Vouch Protocol: the resource '${resource}' for ${action} names none of the route's path parameters ` +
      `(${params.join(', ')}), so one signature covers the route whatever they hold. Name one in it, such as ` +
      `'${resource}/{${params[0]}}'`,
  );
}

/** The text of `resource`, with its `{name}` fields filled from the route's `params`. */
function routeResource(resource: string, params: Record<string, unknown> | undefined): string {
  return resource.includes('{') ? fillTemplate(resource, params ?? {}) : resource;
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
  if (typeof options.amount === 'function' || (options.amount as unknown) === QUERY) {
    throw new TypeError(`'${options.action}': amount takes a name here`);
  }
  const inBody = BODY_BOUND_METHODS.includes(request.method.toUpperCase());
  if (options.resource === undefined && options.bindBody !== false && inBody) unread(request, options.action);
  const limit = guard.policy.credential.maxBytes;
  const credential = request.headers.get(options.header ?? 'Vouch-Credential') ?? undefined;
  if (credential !== undefined && new TextEncoder().encode(credential).length > limit) {
    return { allowed: false, reason: REASON_NOT_READABLE, detail: DETAIL_TOO_LARGE };
  }
  let voucher: unknown;
  const voucherText = request.headers.get(options.voucherHeader ?? 'Vouch-Session-Voucher');
  if (voucherText && voucherText.length <= limit) {
    try {
      voucher = JSON.parse(voucherText);
    } catch {
      voucher = undefined;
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
      const url = new URL(request.url);
      const base = `${url.protocol}//${url.host}${url.pathname}${url.search}`;
      if (options.bindBody === false || !inBody) {
        resource = `${request.method.toUpperCase()} ${base}`;
      } else {
        const declared = Number(request.headers.get('content-length') ?? '0');
        if (declared > limit) return { allowed: false, reason: REASON_BODY_TOO_LARGE };
        const body = await bodyUpTo(request, limit);
        if (body === undefined) return { allowed: false, reason: REASON_BODY_TOO_LARGE };
        resource = httpResource(request.method, base, body);
      }
    }
  } catch (error) {
    resourceError = resourceProblem(error);
  }
  let amount: number | undefined;
  if (options.amount !== undefined) {
    const spends = await requestSpend(request, { ...options, amount: options.amount }, limit);
    if (spends === undefined) return { allowed: false, reason: REASON_BODY_TOO_LARGE };
    amount = spends;
  }
  if (options.resource !== undefined && options.bindBody !== false && inBody) {
    sayUnsigned(options.action);
  }
  const params = Object.keys(options.params ?? {}).sort();
  if (typeof options.resource === 'string' && namesNoArgument(options.resource, params)) {
    sayFixed(options.action, options.resource, params);
  }
  const path = (() => {
    try {
      return new URL(request.url).pathname;
    } catch {
      return '-';
    }
  })();
  if (options.peerCertificate && !(options.peerCertificate.peer instanceof PeerSpiffe)) {
    throw new TypeError('peerCertificate.peer must be a PeerSpiffe');
  }
  if (options.peerCertificate && !guard.checksWorkspace) throw new TypeError(NO_WORKSPACE_CHECK);
  return guard.check(credential, {
    action: options.action,
    resource,
    transport: 'http',
    sessionVoucher: voucher,
    logResource: `${request.method} ${path}`,
    resourceError,
    amount,
    peerSpiffeId: options.peerCertificate
      ? options.peerCertificate.peer.tryFromSocket(options.peerCertificate.socket)
      : undefined,
  });
}
