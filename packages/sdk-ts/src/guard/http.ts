/**
 * HTTP adapter on the web-standard `Request` (Node, Deno, Bun, edge).
 *
 *   const decision = await checkRequest(guard, request, { action: 'charge' });
 *   if (!decision.allowed) return refusalResponse(decision, 'charge');
 *
 * The credential comes in the `Vouch-Credential` header only. The call binds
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
  REASON_BUSY,
  REASON_BUSY_ISSUER,
  REASON_GRANT_STATUS_UNAVAILABLE,
  REASON_NO_CREDENTIAL,
  REASON_STATUS_UNAVAILABLE,
  httpResource,
  refusalPayload,
  type Decision,
  type Guard,
} from './engine';
import { PeerSpiffe, type TlsSocketLike } from '../spiffe';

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
  resource?: string | ((request: Request) => string);
  bindBody?: boolean;
  header?: string;
  voucherHeader?: string;
  /** Read the SPIFFE ID of the mTLS peer for a guard built with `spiffe`. Off unless given. */
  peerCertificate?: PeerCertificateOptions;
}

const UNAUTHENTICATED = new Set([
  'no credential',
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
  if (decision.reason === REASON_NO_CREDENTIAL && decision.detail === DETAIL_TOO_LARGE) return 413;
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

/** Decide one request. The request body is read from a clone, so the handler can still read it. */
export async function checkRequest(guard: Guard, request: Request, options: CheckRequestOptions): Promise<Decision> {
  const limit = guard.policy.credential.maxBytes;
  const credential = request.headers.get(options.header ?? 'Vouch-Credential') ?? undefined;
  if (credential !== undefined && new TextEncoder().encode(credential).length > limit) {
    return { allowed: false, reason: REASON_NO_CREDENTIAL, detail: DETAIL_TOO_LARGE };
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
    if (typeof options.resource === 'string') resource = options.resource;
    else if (options.resource) {
      resource = options.resource(request);
      if (typeof resource !== 'string' || !resource) throw new Error('resource must give a non-empty string');
    } else {
      const url = new URL(request.url);
      const base = `${url.protocol}//${url.host}${url.pathname}${url.search}`;
      if (options.bindBody === false || !BODY_BOUND_METHODS.includes(request.method.toUpperCase())) {
        resource = `${request.method.toUpperCase()} ${base}`;
      } else {
        const declared = Number(request.headers.get('content-length') ?? '0');
        if (declared > limit) return { allowed: false, reason: REASON_NO_CREDENTIAL, detail: DETAIL_TOO_LARGE };
        const body = new Uint8Array(await request.clone().arrayBuffer());
        if (body.length > limit) return { allowed: false, reason: REASON_NO_CREDENTIAL, detail: DETAIL_TOO_LARGE };
        resource = httpResource(request.method, base, body);
      }
    }
  } catch (error) {
    resourceError = error instanceof Error ? error.name : 'Error';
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
  return guard.check(credential, {
    action: options.action,
    resource,
    transport: 'http',
    sessionVoucher: voucher,
    logResource: `${request.method} ${path}`,
    resourceError,
    peerSpiffeId: options.peerCertificate
      ? options.peerCertificate.peer.tryFromSocket(options.peerCertificate.socket)
      : undefined,
  });
}
