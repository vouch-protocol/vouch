/**
 * OpenTelemetry spans for Vouch Protocol operations. Off by default.
 *
 * Give the SDK a tracer once and every sign, verify, delegate, guard decision
 * and live pass check becomes a span:
 *
 * ```ts
 * import { trace } from '@opentelemetry/api';
 * import { enableTelemetry } from '@vouch-protocol-official/sdk';
 * enableTelemetry(trace.getTracer('my-service'));
 * ```
 *
 * The SDK imports nothing from OpenTelemetry: it uses the tracer it is given
 * (anything with the `@opentelemetry/api` Tracer shape). Without
 * `enableTelemetry`, each operation pays one check of a module variable.
 *
 * The spans carry the agent's DID, the action name, the credential id, the
 * proof suite, the decision and its fixed refusal reason. They never carry
 * the call's arguments, the intent's resource, keys, proofs or anything
 * fetched; a refusal reason that would name a DID has it replaced with
 * `<did>`, and an action name that is not plain printable text of at most 160
 * characters with `<action>`. A refused call puts no text the caller chose on
 * its span: its action is always `<action>`. Ids and DIDs go on a span only
 * as plain printable text of at most 160 characters, else as a stand-in such
 * as `<credential>`. The `vouch.*` names are the Python SDK's and the Go
 * sidecar's, listed in docs/observability/opentelemetry.md.
 *
 * A refused issuer's DID is never recorded: a refused credential's issuer is
 * only what it claims. To see refusals from known partners, name them:
 * `enableTelemetry(tracer, { recordRefusedIssuers: [...] })` records the
 * claimed issuer as `vouch.refusal.issuer` on a refused guard span when, and
 * only when, it is exactly one of those DIDs.
 */

import { createHash } from 'crypto';

/** The part of an OpenTelemetry Span this SDK uses. */
export interface TelemetrySpan {
  setAttribute(key: string, value: string | number | boolean): unknown;
  addEvent(name: string, attributes?: Record<string, string | number | boolean>): unknown;
  setStatus(status: { code: number; message?: string }): unknown;
  end(): void;
}

/** The part of an OpenTelemetry Tracer this SDK uses. */
export interface TelemetryTracer {
  startActiveSpan<F extends (span: TelemetrySpan) => unknown>(name: string, fn: F): ReturnType<F>;
}

export const ATTR_OPERATION = 'vouch.operation';
export const ATTR_DID = 'vouch.did';
export const ATTR_ACTION = 'vouch.intent.action';
export const ATTR_CREDENTIAL_ID = 'vouch.credential.id';
export const ATTR_PROOF = 'vouch.proof';
export const ATTR_DECISION = 'vouch.decision';
export const ATTR_REASON = 'vouch.refusal.reason';
export const ATTR_DETAIL = 'vouch.refusal.detail';
export const ATTR_REFUSED_ISSUER = 'vouch.refusal.issuer';
export const ATTR_DELEGATEE = 'vouch.delegation.delegatee';
export const ATTR_TRANSPORT = 'vouch.guard.transport';
export const ATTR_RULE_ID = 'vouch.guard.rule_id';
export const ATTR_TIER = 'vouch.guard.tier';
export const ATTR_SESSION_ID = 'vouch.heartbeat.session_id';
export const EVENT_DECISION = 'vouch.decision';

/** SpanStatusCode.ERROR in @opentelemetry/api. */
const STATUS_ERROR = 2;

/** What an action name that may not go on a span is replaced with. */
export const ACTION_STAND_IN = '<action>';

/** Options for {@link enableTelemetry}. */
export interface TelemetryOptions {
  /**
   * DIDs of partners whose refusals you want to see. When a guard refuses a
   * credential whose claimed issuer is exactly one of these, the span carries
   * it as `vouch.refusal.issuer`. Any other refused issuer is never recorded.
   * Empty (off) by default.
   */
  recordRefusedIssuers?: readonly string[];
}

let tracer: TelemetryTracer | undefined;
let refusedIssuers: ReadonlySet<string> = new Set();

/**
 * Turn the spans on with this tracer (for example `trace.getTracer('svc')`).
 *
 * @example
 * ```ts
 * import { BasicTracerProvider, InMemorySpanExporter, SimpleSpanProcessor } from '@opentelemetry/sdk-trace-base';
 * import { AgentIdentity, disableTelemetry, enableTelemetry } from '@vouch-protocol-official/sdk';
 *
 * const exporter = new InMemorySpanExporter();
 * const provider = new BasicTracerProvider({ spanProcessors: [new SimpleSpanProcessor(exporter)] });
 * enableTelemetry(provider.getTracer('my-service'), { recordRefusedIssuers: ['did:web:partner.example.com'] });
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * await agent.sign({ intent: { action: 'read', target: 'files', resource: 'reports/q3' } });
 * console.log(exporter.getFinishedSpans().map((span) => span.name)); // [ 'vouch.sign' ]
 * disableTelemetry();
 * ```
 */
export function enableTelemetry(given: TelemetryTracer, options: TelemetryOptions = {}): void {
  if (!given || typeof (given as TelemetryTracer).startActiveSpan !== 'function') {
    throw new TypeError('enableTelemetry needs an OpenTelemetry Tracer (trace.getTracer(...))');
  }
  const partners = options.recordRefusedIssuers ?? [];
  if (!Array.isArray(partners)) {
    throw new TypeError('recordRefusedIssuers takes a list of DIDs');
  }
  for (const did of partners) {
    if (typeof did !== 'string' || !did.startsWith('did:') || !SHOWABLE.test(did)) {
      throw new TypeError(`recordRefusedIssuers: ${JSON.stringify(did)} is not a DID`);
    }
  }
  tracer = given;
  refusedIssuers = new Set(partners);
}

/**
 * Turn the spans off again, and forget the partner list.
 *
 * @example
 * ```ts
 * import { disableTelemetry, telemetryEnabled } from '@vouch-protocol-official/sdk';
 *
 * disableTelemetry();
 * console.log(telemetryEnabled()); // false
 * ```
 */
export function disableTelemetry(): void {
  tracer = undefined;
  refusedIssuers = new Set();
}

/** The claimed issuer of a refused credential, when the operator named it; else undefined. */
export function refusedIssuer(issuer: unknown): string | undefined {
  return typeof issuer === 'string' && refusedIssuers.has(issuer) ? issuer : undefined;
}

/**
 * An action name as it may go on a span: plain printable text of at most 160 characters, else `<action>`.
 *
 * @example
 * ```ts
 * import { showableAction } from '@vouch-protocol-official/sdk';
 *
 * console.log(showableAction('read_day')); // read_day
 * console.log(showableAction('read_day\nforged log line')); // <action>
 * ```
 */
export function showableAction(action: unknown): string | undefined {
  if (action === undefined || action === null) return undefined;
  return typeof action === 'string' && SHOWABLE.test(action) ? action : ACTION_STAND_IN;
}

/** Other text someone chose (a DID, a credential or session id) as it may go on a span, else `standIn`. */
export function showableText(value: unknown, standIn: string): string | undefined {
  if (value === undefined || value === null) return undefined;
  return typeof value === 'string' && SHOWABLE.test(value) ? value : standIn;
}

/**
 * True after {@link enableTelemetry}, false before it and after {@link disableTelemetry}.
 *
 * @example
 * ```ts
 * import { telemetryEnabled } from '@vouch-protocol-official/sdk';
 *
 * console.log(telemetryEnabled()); // false until enableTelemetry is called
 * ```
 */
export function telemetryEnabled(): boolean {
  return tracer !== undefined;
}

// Upper or lower case, as the core reads a DID (span.rs names_a_did).
const DID = /did:[^\s`'"()]+/gi;
const SHOWABLE = /^[\x20-\x7e]{1,160}$/;

/**
 * A guard span's action: `<action>` for a refused call, whose caller chose it
 * and may have written a DID or anything else there.
 */
export function guardAction(action: unknown, allowed: boolean): string | undefined {
  const shown = showableAction(action);
  return shown === undefined || allowed ? shown : ACTION_STAND_IN;
}

/**
 * A refusal reason as it may go on a span: DIDs replaced with `<did>`, text
 * in brackets and details after a reason code's colon dropped, at most 160
 * plain characters, else `refused`. The same rule as the Python SDK.
 *
 * @example
 * ```ts
 * import { fixedReason } from '@vouch-protocol-official/sdk';
 *
 * console.log(fixedReason('live_pass_unverified:no vitals service key supplied')); // live_pass_unverified
 * ```
 */
export function fixedReason(reason: unknown): string {
  if (typeof reason !== 'string' || reason === '') return 'refused';
  let text = reason.replace(DID, '<did>');
  text = text.split(' (')[0];
  const colon = text.indexOf(':');
  if (colon > 0 && /^[a-z0-9_]+$/.test(text.slice(0, colon))) text = text.slice(0, colon);
  text = text.trim();
  return SHOWABLE.test(text) ? text : 'refused';
}

/**
 * Text a caller chose, as a guard's log line shows it for a refused call:
 * `sha256:` and the first 16 hex digits of the SHA-256 of its UTF-8 bytes, or
 * `-` for none. The same text always gives the same digest, so repeated tries
 * can be matched up, and the text itself never reaches the log. The Python and
 * Go guards write the same.
 *
 * A helper for the guard adapters (mcp-guard uses it), exported for them only.
 *
 * @internal
 */
export function logDigest(value: unknown): string {
  if (typeof value !== 'string' || value === '') return '-';
  // Node reads a lone surrogate as U+FFFD, as Python and Go do here.
  return `sha256:${createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 16)}`;
}

/** The proof suite as the Go sidecar names it (`eddsa-jcs-2022`, or a proof set's joined with `+`). */
export function proofSuite(credential: unknown): string | undefined {
  const proof = (credential as { proof?: unknown } | null)?.proof;
  const proofs = Array.isArray(proof) ? proof : [proof];
  const suites = proofs
    .map((p) => (p && typeof p === 'object' ? (p as { cryptosuite?: unknown }).cryptosuite : undefined))
    .filter((s): s is string => typeof s === 'string' && SHOWABLE.test(s));
  return suites.length ? suites.join('+') : undefined;
}

/** One operation's span; every method does nothing when telemetry is off. */
export class Operation {
  constructor(private readonly span: TelemetrySpan | undefined) {}

  set(key: string, value: unknown): void {
    if (!this.span || value === undefined || value === null || value === '') return;
    if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
      this.span.setAttribute(key, value);
    }
  }

  /** The decision, as attributes and as one `vouch.decision` event. */
  decision(allowed: boolean, reason?: unknown, detail?: string): void {
    if (!this.span) return;
    const attrs: Record<string, string> = { [ATTR_DECISION]: allowed ? 'allow' : 'refuse' };
    if (!allowed) {
      attrs[ATTR_REASON] = fixedReason(reason);
      if (detail) attrs[ATTR_DETAIL] = fixedReason(detail);
    }
    for (const [k, v] of Object.entries(attrs)) this.span.setAttribute(k, v);
    this.span.addEvent(EVENT_DECISION, attrs);
  }

  event(name: string, attrs: Record<string, string | number | boolean> = {}): void {
    this.span?.addEvent(name, attrs);
  }
}

const OFF = new Operation(undefined);

/**
 * Run `fn` inside a span named `name` (or plainly, when telemetry is off).
 * An error thrown by `fn` marks the span failed with the error's name only.
 */
export async function observe<T>(
  name: string,
  kind: string,
  attrs: Record<string, unknown>,
  fn: (op: Operation) => Promise<T> | T,
): Promise<T> {
  const t = tracer;
  if (!t) return fn(OFF);
  return t.startActiveSpan(name, async (span: TelemetrySpan) => {
    const op = new Operation(span);
    op.set(ATTR_OPERATION, kind);
    for (const [k, v] of Object.entries(attrs)) op.set(k, v);
    try {
      return await fn(op);
    } catch (error) {
      span.setAttribute('error.type', error instanceof Error ? error.name : typeof error);
      span.setStatus({ code: STATUS_ERROR });
      throw error;
    } finally {
      span.end();
    }
  }) as Promise<T>;
}

/** {@link observe} for synchronous work. */
export function observeSync<T>(
  name: string,
  kind: string,
  attrs: Record<string, unknown>,
  fn: (op: Operation) => T,
): T {
  const t = tracer;
  if (!t) return fn(OFF);
  return t.startActiveSpan(name, (span: TelemetrySpan) => {
    const op = new Operation(span);
    op.set(ATTR_OPERATION, kind);
    for (const [k, v] of Object.entries(attrs)) op.set(k, v);
    try {
      return fn(op);
    } catch (error) {
      span.setAttribute('error.type', error instanceof Error ? error.name : typeof error);
      span.setStatus({ code: STATUS_ERROR });
      throw error;
    } finally {
      span.end();
    }
  }) as T;
}
