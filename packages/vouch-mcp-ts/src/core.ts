/**
 * What both lines of the MCP SDK share: the check, the hints, the handler-table
 * hold, the guarded server class and guardServer. `index.ts` puts them on
 * `@modelcontextprotocol/sdk` 1.x, `server.ts` on `@modelcontextprotocol/server` 2.x.
 * This module imports neither SDK, so each entry loads only the line it is for.
 *
 * @internal
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import { isDeepStrictEqual } from 'node:util';

import { z } from 'zod';

import {
  CREDENTIAL_ARG,
  CREDENTIAL_META_KEY,
  LIVE_PASS_META_KEY,
  SESSION_PROOF_META_KEY,
  Guard,
  PolicyError,
  argsDigest,
  callResource,
  callSpend,
  checkAmount,
  checkResource,
  INTENT_META_KEY,
  logDigest,
  PeerSpiffe,
  SpiffeError,
  REASON_NO_MATCHING_RULE,
  helpFor,
  refusalPayload,
  resolvePolicy,
  resourceProblem,
  type Amount,
  type AuditSetting,
  type Decision,
  type JobStore,
  type Policy,
  type Resource,
  type TlsSocketLike,
} from '@vouch-protocol-official/sdk';

export { CREDENTIAL_ARG, CREDENTIAL_META_KEY, LIVE_PASS_META_KEY, Guard, PolicyError };
export type { Decision, Policy };

/** The refusal for a tool whose body was put in place without this server's check. */
export const REASON_NOT_PROTECTED = 'tool is not protected';

/** The detail when a call sends a `credential` that the tool takes itself. */
export const DETAIL_OWN_CREDENTIAL =
  "the tool has a `credential` argument of its own, and the guard reads the caller's " +
  "credential there: remove the tool's argument or give it another name";

/** Thrown when a call is refused. Carries the structured refusal. */
export class VouchRefusedError extends Error {
  readonly decision: Decision;
  readonly tool: string;

  constructor(decision: Decision, tool: string) {
    super(JSON.stringify(refusalPayload(decision, tool)));
    this.name = 'VouchRefusedError';
    this.decision = decision;
    this.tool = tool;
  }
}

/**
 * Options of `McpServer` and `guardServer`: a policy (a loaded Policy, or the
 * path of a policy file) or a ready guard. With neither, the policy file is
 * found by the search order: `VOUCH_POLICY`, else `./vouch-policy.json`.
 */
export interface VouchServerOptions {
  policy?: Policy | string;
  guard?: Guard;
  /**
   * Tell an agent that connects, in the server's MCP `instructions` (after your
   * own), that each call needs a credential and what to sign. Default true.
   */
  credentialHint?: boolean;
  /**
   * For a guard built with `spiffe`: read each caller's workspace (its SPIFFE
   * ID) from the client certificate of the HTTPS connection the call came
   * over. It takes the trust bundle of each trust domain you accept:
   * `new PeerSpiffe({ bundles: { 'example.org': 'workspaces-ca.pem' } })`.
   *
   * Serve with `https.createServer({ key, cert, ca, requestCert: true })` and
   * the SDK's `StreamableHTTPServerTransport`, a server and a transport for
   * each request, with one guard for them all. A
   * header is never read, and a call with no such connection behind it (stdio,
   * for example) has no workspace, so the guard refuses it.
   *
   * It is for the root entry, `@vouch-protocol-official/mcp-guard`, on the
   * 1.x line, where each request comes with its TLS connection. The `/server`
   * entry refuses it when a server is built or guarded.
   */
  peerCertificate?: PeerSpiffe;
  /**
   * Where the guard records each decision, for the guard built from `policy`
   * (new in 5.0.0). By default every decision, allowed or refused, goes to
   * `vouch-audit.jsonl` next to the policy file. `false` records nothing, a
   * path records in that file, and `{ file?, required? }` with
   * `required: true` also refuses a call whose entry could not be written.
   * It wins over the policy's `audit`. A tool call's arguments are never
   * written. With `guard`, set it on the Guard you built instead.
   */
  audit?: AuditSetting;
  /**
   * Where calls under a job card are counted, for the guard built from
   * `policy`. By default the folder store the card names on this computer
   * (`$VOUCH_DIR/jobs/<store id>`, the one `vouch job` makes), which every
   * guard here shares, whatever language it is written in. A call the card
   * does not allow, or that is over a limit, is refused with the core's
   * words and never runs; a refused call uses no slot and no yes. When the
   * servers of one job run on different machines, a `VitalsJobStore`: each
   * call is counted at the vitals service, and right before the tool runs
   * the server asks it once more whether the owner stopped the job. With
   * `guard`, set it on the Guard you built instead.
   */
  jobStore?: JobStore;
}

// -- the connection a call came over -------------------------------------------

/**
 * The connection of the web request being handled, and the server it is for: a
 * server that a tool calls in the same process is not the caller's to use.
 */
const CONNECTION = new AsyncLocalStorage<{ low: object; socket: TlsSocketLike | undefined }>();

/** The transport methods that take a web request, from any SDK release. */
const TAKES_A_REQUEST = ['handleRequest', 'handlePostMessage'];

const WHY_NOT: Record<string, string> = {
  svid_untrusted:
    'no authority in peerCertificate signed it. If it was signed through another certificate, add that one to the same file',
  trust_domain_not_accepted: 'peerCertificate has no bundle for its trust domain',
};

/** What the owner was told about each certificate reader, or about each guard that has none. */
const TOLD = new WeakMap<object, Set<string>>();

/** How one server learns which workspace a call came from. */
class Peers {
  readonly #low: Obj;
  readonly #peer: PeerSpiffe | undefined;
  readonly #guard: Guard;

  constructor(low: Obj, guard: Guard, peer: PeerSpiffe | undefined) {
    if (peer !== undefined && !(peer instanceof PeerSpiffe)) {
      throw new TypeError("peerCertificate takes a PeerSpiffe: new PeerSpiffe({ bundles: { 'example.org': 'workspaces-ca.pem' } })");
    }
    // Read, but never checked: a call would run whatever workspace it came from.
    if (peer !== undefined && !guard.checksWorkspace) {
      throw new TypeError(
        "peerCertificate says which workspace a call comes from, and the guard does not check it. Say which workspace " +
          "each agent may call from: new Guard(policy, { spiffe: new SpiffeBindings('bindings.json') })",
      );
    }
    this.#low = low;
    this.#peer = peer;
    this.#guard = guard;
    if (!peer) {
      if (guard.checksWorkspace) {
        this.#tell(
          "the guard checks each caller's workspace (spiffe), and nothing tells it which one a call came from, so it " +
            "refuses every call. Add peerCertificate: new PeerSpiffe({ bundles: { 'example.org': 'workspaces-ca.pem' } })",
        );
      }
      return;
    }
    // Every transport this server is connected to, now or later, says which
    // connection the request it handles came over.
    const connect = low.connect;
    if (typeof connect !== 'function') return;
    this.#watch(low.transport);
    Object.defineProperty(low, 'connect', {
      value: (transport: unknown, ...rest: unknown[]): unknown => {
        this.#watch(transport);
        return connect.call(low, transport, ...rest);
      },
      writable: false,
      configurable: false,
    });
  }

  #watch(transport: unknown): void {
    if (transport === null || typeof transport !== 'object') return;
    const t = transport as Record<string, unknown>;
    const low = this.#low;
    for (const method of TAKES_A_REQUEST) {
      const original = t[method];
      if (typeof original !== 'function') continue;
      t[method] = function (this: unknown, request: unknown, ...rest: unknown[]): unknown {
        const socket = (request as { socket?: TlsSocketLike } | null | undefined)?.socket;
        return CONNECTION.run({ low, socket }, () => original.call(this, request, ...rest));
      };
    }
  }

  /** The SPIFFE ID of the workspace the call being served came from. */
  current(): string | undefined {
    if (!this.#peer) return undefined;
    const from = CONNECTION.getStore();
    const socket = from?.low === this.#low ? from.socket : undefined;
    try {
      return this.#peer.fromSocket(socket);
    } catch (error) {
      if (!socket) {
        this.#tell(
          'a call came with no HTTPS request behind it (over stdio, for example), so there is no workspace certificate ' +
            "to read. Serve over https, and pass Node's own request to StreamableHTTPServerTransport.handleRequest()",
        );
      } else if (socket.authorized !== true) {
        this.#tell(
          'a call came over a connection with no verified client certificate, so its workspace is not known. Ask for ' +
            'one: https.createServer({ key, cert, ca: [caPem], requestCert: true })',
        );
      } else {
        const reason = error instanceof SpiffeError ? error.reason : 'svid_malformed';
        const why = WHY_NOT[reason] ?? reason;
        this.#tell(`a call came with a client certificate that names no workspace this server accepts (${why})`);
      }
      return undefined;
    }
  }

  /** Tell the server's owner each thing once, also when each request gets a server of its own. */
  #tell(line: string): void {
    const about = this.#peer ?? this.#guard;
    const told = TOLD.get(about) ?? new Set<string>();
    TOLD.set(about, told);
    if (told.has(line)) return;
    told.add(line);
    // eslint-disable-next-line no-console
    console.error(`Vouch Protocol: ${line}`);
  }
}

function buildGuard(options: VouchServerOptions): Guard {
  if (options.guard && options.policy) throw new PolicyError('pass guard or policy, not both');
  if (options.guard) {
    if (!(options.guard instanceof Guard)) throw new PolicyError('guard must be a Guard');
    if (options.audit !== undefined) {
      throw new PolicyError('pass audit to the Guard you built: new Guard(policy, { audit })');
    }
    if (options.jobStore !== undefined) {
      throw new PolicyError('pass jobStore to the Guard you built: new Guard(policy, { jobStore })');
    }
    return options.guard;
  }
  return new Guard(resolvePolicy(options.policy), {
    ...(options.audit === undefined ? {} : { audit: options.audit }),
    ...(options.jobStore === undefined ? {} : { jobStore: options.jobStore }),
  });
}

type Obj = Record<string, unknown>;

function asObj(value: unknown): Obj | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Obj) : undefined;
}

function sent(value: unknown): boolean {
  return value !== undefined && value !== null && value !== '';
}

/** `_meta` first; only an absent, null or empty entry falls through to the argument. */
function pickCredential(meta: unknown, argument: unknown): unknown {
  const value = asObj(meta)?.[CREDENTIAL_META_KEY];
  if (sent(value)) return value;
  return sent(argument) ? argument : undefined;
}

/** A request's `_meta`: in the handler's `extra` on mcp 1.x, in `ctx.mcpReq` on mcp 2.x. */
function metaOf(extra: unknown): unknown {
  const own = asObj(extra);
  const request = asObj(own?.mcpReq);
  return request ? request._meta : own?._meta;
}

/**
 * The `credential` argument as JSON text. A client may send the credential as
 * text or as the JSON object itself; null is none sent.
 */
function credentialText(value: unknown): unknown {
  if (value === undefined || typeof value === 'string') return value;
  return value === null ? '' : JSON.stringify(value);
}

/** The most the text below may take of a server's instructions. */
const MAX_INSTRUCTIONS = 512;

/** A name shown to an agent as it is: up to 100 letters, digits, marks, symbols and plain spaces, in any script. */
const QUOTABLE = /^[\p{L}\p{M}\p{N}\p{P}\p{S} ]{1,100}$/u;

/** A DID shown as it is: plain characters only, and not too long. */
const SHOWABLE_DID = /^did:[a-z0-9]+:[A-Za-z0-9._:%-]{1,200}$/;

/**
 * What a guarded server adds to its MCP `instructions`, at most 512 characters:
 * what a call needs, which target to sign for, and whose grant to sign under
 * when the policy trusts only named roots. Same text as in Python.
 */
export function credentialInstructions(target: string, roots: readonly string[] = []): string {
  const named = `target = ${JSON.stringify(target)}`;
  const grant = roots.length > 0 ? ' Sign under a grant from its owner.' : '';
  const tries: Array<[string, string]> = [["target = this server's name (ask its owner)", grant]];
  if (QUOTABLE.test(target)) {
    tries.unshift([named, grant]);
    if (roots.length > 0 && roots.every((root) => SHOWABLE_DID.test(root))) {
      tries.unshift([named, ` Sign under a grant from ${roots.join(' or ')}.`]);
    }
  }
  let text = '';
  for (const [what, under] of tries) {
    text =
      'Each guarded tool call needs its own Vouch Credential, signed by the calling agent ' +
      `for exactly that call: action = the tool name, ${what}, resource = the arguments ` +
      `you send as RFC 8785 JSON, unless the tool says otherwise.${under} Send it in _meta ` +
      `under ${CREDENTIAL_META_KEY}, or in the \`credential\` argument. Never make one up. If ` +
      'you cannot sign, tell the user.';
    if ([...text].length <= MAX_INSTRUCTIONS) break;
  }
  return text;
}

/**
 * What a tool's listing says to sign. An argument the caller leaves out counts
 * with the tool's default value. Same text as in Python.
 */
function resourceNote(resource: Resource): string {
  if (typeof resource !== 'string') {
    return 'The server sets the resource to sign for this tool. Ask its owner what it is.';
  }
  const filled = named(resource).length > 0 ? ', defaults included' : '';
  return `Sign each call with resource = ${JSON.stringify(resource)}, filled from its arguments${filled}.`;
}

/** What a tool's listing says to state as `amount`. Same text as in Python. */
function amountNote(amount: Amount): string {
  const of = typeof amount === 'string' ? `its argument ${JSON.stringify(amount)}` : 'what it spends';
  return `State amount = ${of} in what you sign.`;
}

/**
 * A tool's own `_meta`, with what the guard says to sign in place of any
 * intent the tool's own says: the guard checks the call, so its word is the
 * one a client reads. None when that leaves nothing.
 */
function withIntent(own: unknown, entry: Obj): Obj | undefined {
  const out: Obj = { ...asObj(own), ...entry };
  if (!(INTENT_META_KEY in entry)) delete out[INTENT_META_KEY];
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * What a listing says to sign for one tool: the `_meta` entry, when there is
 * one, and the text for its description. The same entry as the Python guard
 * writes, key for key: `{"resource": "reports/{path}"}` for a template, and
 * `{"arguments": "all"}` for a tool that signs all its arguments (the
 * default), each with `"amount"` when an argument holds what a call spends.
 * A tool whose resource or amount is a function gets no entry: only the
 * server knows the function, and half of what to sign would be wrong.
 */
function toPublish(resource: Resource | undefined, amount: Amount | undefined): [Obj, string] {
  const notes: string[] = [];
  if (resource !== undefined) notes.push(resourceNote(resource));
  if (amount !== undefined) notes.push(amountNote(amount));
  if (typeof resource === 'function' || typeof amount === 'function') return [{}, notes.join(' ')];
  const entry: Obj = resource === undefined ? { arguments: 'all' } : { resource };
  if (typeof amount === 'string') entry.amount = amount;
  return [{ [INTENT_META_KEY]: entry }, notes.join(' ')];
}

const FIELD = /\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

/** The arguments a template names. */
const named = (template: string): string[] => [...template.matchAll(FIELD)].map((m) => m[1]);

/** Why a call to a tool whose template names none of its arguments is refused. */
const NAMES_NO_ARGUMENT = "the resource template names none of the tool's arguments";

/** Why a call is refused when a `resource` function gives text with `*`. Same words as the SDK and Python. */
const STAR_FROM_FUNCTION =
  "the resource holds '*', which a rule reads as a pattern for many names: a resource function gives one name";

/**
 * Why a call is refused when a value a template puts in place holds `*`,
 * which a rule reads as a pattern for many names. The SDK's `fillTemplate`
 * refuses it too, in the same words; this guard checks it itself, so it holds
 * with any SDK release beside it.
 */
function starProblem(template: unknown, args: Obj): string | undefined {
  if (typeof template !== 'string') return undefined;
  for (const name of named(template)) {
    const given = Object.prototype.hasOwnProperty.call(args, name) ? args[name] : undefined;
    // The text the SDK puts in place: a value's JSON form when it has one of its own.
    const toJSON = (given as { toJSON?: unknown } | null | undefined)?.toJSON;
    const value = typeof toJSON === 'function' ? toJSON.call(given) : given;
    if (typeof value === 'string' && value.includes('*')) {
      return `TemplateError: {${name}} holds '*', which a rule reads as a pattern for many names: a template takes one name`;
    }
  }
  return undefined;
}

/**
 * The problem with a resource template that names none of a tool's
 * arguments, when the tool takes some: one credential would cover every call
 * to it, whatever the arguments. Python says the same after the tool's name;
 * here the line starts with `tool '<name>'`, as every message in this package
 * does.
 */
function fixedResourceProblem(resource: unknown, tool: string, args: readonly string[]): string | undefined {
  if (typeof resource !== 'string' || named(resource).length > 0) return undefined;
  const takes = args.filter((name) => name !== CREDENTIAL_ARG);
  if (takes.length === 0) return undefined;
  // The example keeps the plain parts of the template: a pattern has no place in one.
  const base = resource.split('/').filter((part) => part && !part.includes('*')).join('/');
  const example = base ? `${base}/{${takes[0]}}` : `{${takes[0]}}`;
  return (
    `tool '${tool}': the resource template '${resource}' names none of its arguments, so one credential ` +
    `would cover every call to it. Name an argument in it, such as '${example}', or leave ` +
    'resource out to have every argument signed'
  );
}

/** One argument of a tool: whether a template can hold it, and whether it may be text. */
interface Argument {
  name: string;
  plain: boolean;
  /** Whether a call fills a template's field with it, unless it sends null or the like. */
  fills: boolean;
  text: boolean;
}

interface GuardedTool {
  name: string;
  arguments: Argument[];
  resource?: Resource;
  amount?: Amount;
}

const PLAIN = new Set(['string', 'integer', 'number', 'boolean']);

/** `there`: each call has the argument, or the tool has a default for it. */
function argument(name: string, types: string[], there: boolean): Argument {
  const field = there && /^[A-Za-z_][A-Za-z0-9_]*$/.test(name);
  const fits = (kinds: string[]): boolean => field && kinds.length > 0 && kinds.every((t) => PLAIN.has(t));
  const fills = fits(types.filter((t) => t !== 'null'));
  return { name, plain: fits(types), fills, text: types.includes('string') };
}

/** The JSON types a schema allows. `whole` is the tool's, for what `$ref` names in it. */
function typesOf(schema: unknown, whole: Obj | undefined, depth = 0): string[] {
  const s = asObj(schema);
  if (!s || depth > 8) return [];
  const own = Array.isArray(s.type) ? s.type : s.type === undefined ? [] : [s.type];
  const shared = /^#\/(?:\$defs|definitions)\/(.+)$/.exec(String(s.$ref ?? ''))?.[1];
  const elsewhere = shared === undefined ? [] : [(asObj(whole?.$defs) ?? asObj(whole?.definitions))?.[shared]];
  const choices = [s.anyOf, s.oneOf, elsewhere].flatMap((c) => (Array.isArray(c) ? c : []));
  return [...own.map(String), ...choices.flatMap((c) => typesOf(c, whole, depth + 1))];
}

/** The JSON types a Zod field (Zod 3 or 4) allows, null included, as far as they are known. */
function zodTypes(field: unknown, depth = 0): string[] {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const def = (field as any)?._def;
  if (!def || depth > 8) return [];
  const kind = String(def.typeName ?? def.type ?? '').replace(/^Zod/, '').toLowerCase();
  if (kind === 'nullable') return ['null', ...zodTypes(def.innerType, depth + 1)];
  if (kind === 'union') return (def.options as unknown[]).flatMap((option) => zodTypes(option, depth + 1));
  if (kind === 'enum' || kind === 'nativeenum') return ['string'];
  if (kind === 'literal') return (Array.isArray(def.values) ? def.values : [def.value]).map((v: unknown) => (v === null ? 'null' : typeof v));
  const inner = def.innerType ?? def.schema; // optional, default, refined, ...
  return inner ? zodTypes(inner, depth + 1) : [kind];
}

/** The arguments of a Zod shape or object. */
function zodArguments(schema: unknown): Argument[] {
  return Object.entries(fieldsOf(schema)).map(([name, field]) => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const leftOut = (field as any)?.safeParse?.(undefined)?.success === true;
    return argument(name, zodTypes(field), !leftOut || defaultOf(field) !== undefined);
  });
}

/** The arguments of a JSON Schema, as `tools/list` gives it. */
function schemaArguments(schema: unknown): Argument[] {
  const whole = asObj(schema);
  const required = Array.isArray(whole?.required) ? whole.required : [];
  return Object.entries(asObj(whole?.properties) ?? {}).map(([name, field]) =>
    argument(name, typesOf(field, whole), required.includes(name) || defaultOf(field) !== undefined),
  );
}

/**
 * What a server's owner should hear at start: the tools no grant for a path
 * covers (when callers need a grant), and the arguments a template leaves out.
 * Same text as in Python, but for how the setting is written.
 */
function advice(tools: readonly GuardedTool[], roots: boolean, shown: (tool: string, resource: string) => string): string[] {
  const out: string[] = [];
  // With roots a grant has to cover the resource too, so leaving it out is no
  // way to have every argument signed.
  const every = roots
    ? 'use a function of the arguments as resource'
    : 'leave resource out: a signature then covers every argument';
  for (const { name, resource, amount, arguments: args } of tools) {
    if (typeof resource !== 'string') continue;
    for (const { name: n } of args.filter((a) => !a.fills && named(resource).includes(a.name))) {
      out.push(
        `the resource of ${name} names ${n}, so a call that leaves ${n} out, or gives a list or an object for it, is refused`,
      );
    }
    const signed = [...named(resource), amount, CREDENTIAL_ARG];
    const unsigned = args.filter((a) => !signed.includes(a.name));
    if (unsigned.length > 0) {
      out.push(
        `a signature for ${name} does not cover ${unsigned.map((a) => a.name).join(', ')}: its resource is ` +
          `${JSON.stringify(resource)}. Name an argument there to have it signed` +
          (unsigned.every((a) => a.plain) ? '' : `. For a list, an object, or one that may be left out and has no default, ${every}`),
      );
    }
  }
  const uncovered = tools.filter((t) => t.resource === undefined);
  if (roots && uncovered.length > 0) {
    const examples = uncovered.map((t) => [
      t.name,
      // Text goes last: it may hold a "/", which would end its field.
      ...t.arguments
        .filter((a) => a.plain && a.name !== CREDENTIAL_ARG)
        .sort((a, b) => Number(a.text) - Number(b.text))
        .map((a) => `{${a.name}}`),
    ]);
    // A template must name an argument of a tool that takes some.
    const takesNone = (t: GuardedTool) => t.arguments.every((a) => a.name === CREDENTIAL_ARG);
    const example = examples.find((e) => e.length > 1) ?? examples.find((e, i) => takesNone(uncovered[i]));
    const names = uncovered.map((t) => t.name).join(', ');
    out.push(
      example
        ? `a grant for a path does not cover calls to ${names}. Say what each call acts ` +
            `on, for example ${shown(example[0], JSON.stringify(example.join('/')))}, which a grant for ${example[0]} covers`
        : `a grant for a path does not cover calls to ${names}. Say what each call acts on: give resource a ` +
            `function of the arguments that returns a path, such as one under ${uncovered[0].name}`,
    );
  }
  return out;
}

/** Print each line once. */
function say(lines: readonly string[], said: Set<string>): void {
  for (const line of lines) {
    if (said.has(line)) continue;
    said.add(line);
    // eslint-disable-next-line no-console
    console.error(`Vouch Protocol: ${line}`);
  }
}

/** Add it after the developer's own text. The SDK sends this field when an agent connects. */
function tellAgents(low: Obj, target: string, policy: Policy): void {
  const own = low._instructions;
  const added = credentialInstructions(target, policy.trust.roots);
  low._instructions = typeof own === 'string' && own ? `${own}\n\n${added}` : added;
}

/** True for a Zod schema (Zod 3 or 4): one argument, or an object of them. */
function isZod(value: unknown): boolean {
  const s = asObj(value);
  return s !== undefined && ('_def' in s || '_zod' in s);
}

/** The arguments a tool's input schema declares: a Zod shape or object, or a JSON Schema. */
function fieldsOf(schema: unknown): Obj {
  const s = asObj(schema);
  if (!s) return {};
  if (isZod(s)) return asObj(typeof s.shape === 'function' ? (s.shape as () => unknown)() : s.shape) ?? {};
  // A plain object of Zod fields, whatever the fields are called.
  return Object.values(s).every(isZod) ? s : asObj(s.properties) ?? {};
}

/**
 * `takes` and `takesAny` of the guard's call, from a tool's input schema. A
 * schema that names no arguments takes none. One that says it takes others
 * too, or that is not known, takes any.
 */
function whatItTakes(schema: unknown): Takes {
  const s = asObj(schema);
  if (!s) return { takes: [], takesAny: true };
  if (!isZod(s)) {
    const names = Object.keys(fieldsOf(s));
    if (Object.values(s).every(isZod)) return { takes: names, takesAny: false }; // a plain object of Zod fields
    const more = ['additionalProperties', 'patternProperties', '$ref', 'allOf', 'anyOf', 'oneOf'];
    // {} as additionalProperties takes anything, as true does.
    return { takes: names, takesAny: more.some((key) => s[key] !== undefined && s[key] !== false) };
  }
  // An object that keeps the fields it does not list: loose() or catchall() in
  // Zod 4, passthrough() or catchall() in Zod 3.
  const def = asObj(asObj(s._zod)?.def) ?? asObj(s._def) ?? {};
  const kept = asObj(def.catchall);
  const rest = kept && (asObj(asObj(kept._zod)?.def)?.type ?? asObj(kept._def)?.typeName);
  const keeps = def.unknownKeys === 'passthrough' || (kept !== undefined && rest !== 'never' && rest !== 'ZodNever');
  return { takes: Object.keys(fieldsOf(s)), takesAny: s.shape === undefined || keeps };
}

/** False when a credential holds no grant, so it is under no job card. */
function mayBeUnderACard(credential: unknown): boolean {
  try {
    const read = asObj(typeof credential === 'string' ? JSON.parse(credential) : credential);
    const chain = asObj(read?.credentialSubject)?.delegationChain;
    return Array.isArray(chain) && chain.length > 0;
  } catch {
    return false; // the guard refuses it
  }
}

function declares(schema: unknown, name: string): boolean {
  return Object.prototype.hasOwnProperty.call(fieldsOf(schema), name);
}

/**
 * A tool's input schema with one more field. Like the SDK, takes a Zod object
 * or a plain object of Zod fields.
 *
 * @throws TypeError any other schema: a field cannot be added to it.
 */
function withField(tool: string, schema: unknown, field: Obj): Obj {
  const s = (schema ?? {}) as Obj;
  if (!('_def' in s) && !('_zod' in s)) return { ...s, ...field };
  // Zod 4 refuses extend() on an object with refinements, and has safeExtend() for it.
  const extend = s.safeExtend ?? s.extend;
  if (typeof extend !== 'function') {
    throw new TypeError(
      `tool '${tool}': inputSchema must be a Zod object or a plain object of Zod fields, so that ` +
        'the credential argument can be added to it',
    );
  }
  return extend.call(s, field) as Obj;
}

function withoutCredential(args: Obj): Obj {
  const out: Obj = {};
  for (const [key, value] of Object.entries(args)) if (key !== CREDENTIAL_ARG) out[key] = value;
  return out;
}

/** `takes` and `takesAny` of a guard's call. */
interface Takes {
  takes: string[];
  takesAny: boolean;
}

/** What an owner set for one tool, and what is known of its arguments. */
interface Settings {
  resource?: Resource;
  amount?: Amount;
  /** The defaults of the arguments a call may leave out. */
  defaults?: Obj;
  /** Names that `resource` or `amount` read and the tool does not: what a call says there counts for nothing. */
  unread?: string[];
  /** The template names none of the arguments the tool takes: every call is refused. */
  namesNone?: boolean;
  /** What the tool takes, for a call under a job card. */
  takes?: Takes;
}

async function decide(
  guard: Guard,
  tool: string,
  args: Obj,
  meta: unknown,
  target: string,
  peerSpiffeId: string | undefined,
  settings: Settings = {},
  asSent?: Obj,
): Promise<Decision> {
  const resourceOf = settings.resource;
  // With the tool's defaults, for what `resource` and `amount` read by name.
  const counted = withoutCredential({ ...settings.defaults, ...args });
  for (const name of settings.unread ?? []) delete counted[name];
  const credential = pickCredential(meta, args[CREDENTIAL_ARG]);
  const payload = withoutCredential(args);
  // Under a job card the call signs the hash of its arguments: the ones the
  // tool runs with (its defaults filled in), or the ones the client sent.
  const runsWith = withoutCredential({ ...settings.defaults, ...args });
  let resource = '';
  let resourceAsSent: string | undefined;
  let resourceError: string | undefined;
  try {
    resource = callResource(resourceOf === undefined ? payload : counted, resourceOf);
    if (asSent && resourceOf === undefined) resourceAsSent = callResource(asSent);
  } catch (error) {
    resourceError = resourceProblem(error);
  }
  if (resourceError === undefined) resourceError = starProblem(resourceOf, counted);
  if (resourceError === undefined && typeof resourceOf === 'function' && resource.includes('*')) {
    // A function's result is one name too. The SDK says so in the same words;
    // this guard checks it itself, as it does for a template.
    resourceError = `TemplateError: ${STAR_FROM_FUNCTION}`;
  }
  // A tool whose template names none of its arguments, or a call with
  // arguments to one: one credential must not cover calls with any arguments.
  if (settings.namesNone || fixedResourceProblem(resourceOf, tool, Object.keys(payload))) {
    resourceError = `TemplateError: ${NAMES_NO_ARGUMENT}`;
  }
  // The log shows what the call acts on when the tool says and it is short
  // plain text; the digest of the arguments follows it on the line.
  const shown =
    resourceOf !== undefined && !resourceError && [...resource].length <= 128 && /^[\p{L}\p{M}\p{N}\p{P}\p{S} ]*$/u.test(resource)
      ? resource
      : undefined;
  return guard.check(credential, {
    action: tool,
    resource,
    resourceAsSent,
    target,
    transport: 'mcp',
    livePass: asObj(meta)?.[LIVE_PASS_META_KEY],
    sessionProof: asObj(meta)?.[SESSION_PROOF_META_KEY],
    logResource: shown,
    logArgs: argsDigest(payload),
    resourceError,
    arguments: runsWith,
    argumentsAsSent: asSent ?? payload,
    ...settings.takes,
    amount: callSpend(counted, settings.amount),
    peerSpiffeId,
  });
}

/** A refused call, as a tool result. */
function refusalResult(decision: Decision, tool: string): Obj {
  return { content: [{ type: 'text', text: JSON.stringify(refusalPayload(decision, tool)) }], isError: true };
}

/** The help case for a tool the caller sees in this server's tool list. */
const HELP_CASE_LISTED = 'tool_listed';
/** The most tool names the owner is told about, once each, per guard. */
const MAX_TOLD = 1000;
const toldOwner = new WeakMap<object, Set<string>>();

/** How many pages of the server's own tool list a refusal reads, and how long it may take (ms). */
const LIST_PAGES = 5;
let listMs = 2000;
/** How long the names a caller was shown are kept (ms), and for how many callers per server. */
const LIST_KEPT_MS = 5000;
const LIST_KEPT_CALLERS = 256;
const seenNames = new WeakMap<object, Map<string, { until: number; names: ReadonlySet<string> }>>();

/** For tests: how long the tool list may take. */
export function setListTimeoutForTests(ms: number): void {
  listMs = ms;
}

/**
 * True when `name` is in the answer this server's own `tools/list` handler
 * gives the caller of this request (asked with its `extra`, at most LIST_PAGES
 * pages within the time limit). The names are kept for that caller's session a
 * few seconds, so refusals in a row ask once. Any failure, a list that takes too
 * long, or no handler: false.
 */
async function listedToCaller(low: Obj, name: string, extra: unknown, identity: unknown): Promise<boolean> {
  // The caller, for keeping the names it was shown: always with the identity
  // the guard verified, so callers that sign as different identities never
  // share. Then its session; or, with no HTTP request and no signed-in user
  // (stdio, in memory), the connection itself. Anything else (HTTP with no
  // session, which cannot be told from another caller) keeps nothing.
  const said = asObj(extra);
  const session = said?.sessionId;
  const overHttp = said?.requestInfo !== undefined || said?.http !== undefined || said?.request !== undefined;
  let caller: string | undefined;
  if (typeof identity !== 'string' || identity === '') caller = undefined;
  else if (typeof session === 'string' && session !== '') caller = `s:${session}\n${identity}`;
  else if (!overHttp && said?.authInfo === undefined) caller = `l:${identity}`;
  let kept = seenNames.get(low);
  if (!kept) seenNames.set(low, (kept = new Map()));
  const now = Date.now();
  const held = caller === undefined ? undefined : kept.get(caller);
  if (held && held.until > now) return held.names.has(name);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<undefined>((resolve) => {
    timer = setTimeout(() => resolve(undefined), listMs);
  });
  const names = await Promise.race([listedNames(low, extra), late]).finally(() => clearTimeout(timer));
  if (names === undefined) return false;
  if (caller !== undefined) {
    if (kept.size >= LIST_KEPT_CALLERS) {
      for (const [key, entry] of kept) if (entry.until <= now) kept.delete(key);
      if (kept.size >= LIST_KEPT_CALLERS) kept.delete(kept.keys().next().value as string);
    }
    kept.set(caller, { until: now + LIST_KEPT_MS, names });
  }
  return names.has(name);
}

/** The tool names this server's own `tools/list` handler shows the caller, from at most LIST_PAGES pages. */
async function listedNames(low: Obj, extra: unknown): Promise<ReadonlySet<string> | undefined> {
  const handlers = low._requestHandlers;
  const list = handlers instanceof Map ? (handlers.get('tools/list') as Handler | undefined) : undefined;
  if (!list) return undefined;
  const names = new Set<string>();
  let cursor: unknown;
  try {
    for (let page = 0; page < LIST_PAGES; page++) {
      const params = cursor === undefined ? {} : { cursor };
      const result = asObj(await list({ method: 'tools/list', params }, extra));
      const tools = result?.tools;
      if (Array.isArray(tools)) {
        for (const tool of tools) {
          const found = asObj(tool)?.name;
          if (typeof found === 'string') names.add(found);
        }
      }
      cursor = result?.nextCursor;
      if (typeof cursor !== 'string' || !cursor) break;
    }
  } catch {
    // The server's own listing failed: nothing is known of the tool.
    return undefined;
  }
  return names;
}

/**
 * `decision`, with help that says the tool exists, when it was refused for
 * having no rule and the caller sees the tool in this server's tool list. A
 * tool that is not in that list (none by that name, or one the server hides)
 * keeps the general help, so the refusal says no more than the list does. The
 * owner's log says, once per tool, which policy file and action to change.
 */
async function sayListed(decision: Decision, guard: Guard, low: Obj, name: string, extra: unknown): Promise<Decision> {
  if (decision.allowed || decision.reason !== REASON_NO_MATCHING_RULE) return decision;
  // The identity the guard verified for this call, for keeping the names.
  if (!(await listedToCaller(low, name, extra, decision.passport?.issuer))) return decision;
  let told = toldOwner.get(guard);
  if (!told) toldOwner.set(guard, (told = new Set()));
  if (!told.has(name) && told.size < MAX_TOLD) {
    told.add(name);
    const policy = guard.policy;
    const where = policy.file ?? (policy.source === '<memory>' ? 'given in code' : policy.source);
    // eslint-disable-next-line no-console
    console.error(
      `Vouch Protocol: a call to the listed tool ${JSON.stringify(name)} was refused: no rule in the policy ` +
        `(${where}) allows it for the caller. If it should be allowed, add the action ${JSON.stringify(name)} ` +
        'to a rule for that identity there',
    );
  }
  // A copy: the code sent is read again from the reason and detail, which say the same.
  const help = helpFor(decision.reason, decision.detail, HELP_CASE_LISTED) ?? decision.help;
  return { ...decision, help, helpCase: HELP_CASE_LISTED };
}

/**
 * Refused lines said before the guard is asked, grouped as the guard groups
 * its own: the first five of one refusal (the same tool digest and the same
 * words) print in full, and the rest are counted in one line,
 * `DENY x14  sha256:...  <reason>`, said when 10 seconds have passed since
 * the last such line and when the program ends. The audit trail still has
 * every call. With `NODE_DEBUG=vouch`, every line is printed.
 */
const EARLY_FULL = 5;
const EARLY_WINDOW_MS = 10_000;
const EARLY_MOST = 256;
const earlyGroups = new Map<string, { digest: string; words: string; count: number; at: number; said: number }>();
let earlyExitHooked = false;

function earlyDebug(): boolean {
  const named = typeof process === 'undefined' ? undefined : process.env?.NODE_DEBUG;
  return typeof named === 'string' && /(^|[\s,])vouch($|[\s,])/i.test(named);
}

function earlyCount(group: { digest: string; words: string; count: number }): void {
  // eslint-disable-next-line no-console
  console.error(`DENY x${group.count}  ${group.digest}  ${group.words}  (the same refusal again; the audit trail has each call)`);
}

/** Say every count not said yet; `clear`: forget the refusals too. */
function flushEarlyDenyLines(clear = false): void {
  for (const group of earlyGroups.values()) {
    if (group.count > 0) earlyCount(group);
    group.count = 0;
  }
  if (clear) earlyGroups.clear();
}

function denyEarly(tool: unknown, words: string): void {
  const digest = logDigest(tool);
  const line = `DENY   -  ${digest}  -  ${words}`;
  if (earlyDebug()) {
    // eslint-disable-next-line no-console
    console.error(line);
    return;
  }
  if (!earlyExitHooked && typeof process !== 'undefined' && typeof process.once === 'function') {
    earlyExitHooked = true;
    process.once('exit', () => flushEarlyDenyLines());
  }
  const key = `${digest}\n${words}`;
  const now = Date.now();
  let group = earlyGroups.get(key);
  if (group === undefined) {
    if (earlyGroups.size >= EARLY_MOST) flushEarlyDenyLines(true);
    group = { digest, words, count: 0, at: now, said: 0 };
    earlyGroups.set(key, group);
  }
  if (group.said < EARLY_FULL) {
    group.said += 1;
    // eslint-disable-next-line no-console
    console.error(line);
    return;
  }
  group.count += 1;
  if (now - group.at >= EARLY_WINDOW_MS) {
    earlyCount(group);
    group.count = 0;
    group.at = now;
  }
}

function notProtected(tool: string): never {
  denyEarly(tool, REASON_NOT_PROTECTED);
  throw new VouchRefusedError({ allowed: false, reason: REASON_NOT_PROTECTED }, tool);
}

/**
 * The refusal for a call whose tool is not the one this server made, or
 * checked, for the name. With the guard, the refusal came before it was
 * asked, and is recorded in its audit trail.
 */
function notProtectedResult(tool: string, guard?: Guard): Obj {
  if (guard) return refusalResult(refusedEarly(guard, tool, { allowed: false, reason: REASON_NOT_PROTECTED }), tool);
  denyEarly(tool, REASON_NOT_PROTECTED);
  return refusalResult({ allowed: false, reason: REASON_NOT_PROTECTED }, tool);
}

/**
 * What stands for one call from the gate to the tool body. mcp 2.x may hand
 * the body a copy of the call's context, with the same abort signal; mcp 1.x
 * hands it the context itself. Each call has a signal of its own.
 */
function callOf(extra: unknown): object | undefined {
  const context = asObj(extra);
  const signal = asObj(context?.mcpReq)?.signal;
  return signal !== null && typeof signal === 'object' ? signal : context;
}

// -- the tools/call handler table ---------------------------------------------

type Handler = (request: unknown, extra: unknown) => unknown;
type Admit = (handler: Handler) => Handler;

/** Methods a protocol object dispatches requests through: pinned, so none can be swapped on the object. */
const DISPATCH = ['_onrequest', '_resolveRequestHandler', '_middlewareFor', '_withMiddleware'];

/** Where mcp 2.x keeps request middleware (`use()`, and extensions' `ctx.use`). */
const MIDDLEWARE = ['_requestMiddleware', '_extensionMiddleware'];

const MIDDLEWARE_REFUSED =
  'tools/call middleware on a guarded server would run before the call is checked. Do that work in the tool ' +
  'body, where it runs after the call is checked';

/**
 * Refuse a middleware entry for `tools/call`, which would run before any
 * handler, and so before the check. An entry is frozen first, so the method
 * it names now is the one it names when the SDK reads it.
 *
 * @throws TypeError the entry is for `tools/call`, or names its method in a way that could change.
 */
function refuseToolsCallMiddleware(entry: unknown): void {
  if (entry === null || typeof entry !== 'object') return;
  Object.freeze(entry);
  const method = Object.getOwnPropertyDescriptor(entry, 'method');
  const plain = method === undefined ? !('method' in entry) : 'value' in method;
  if (!plain || method?.value === 'tools/call') throw new TypeError(MIDDLEWARE_REFUSED);
}

/**
 * Hold a protocol object's `tools/call` entry: every handler written into the
 * table, however it is written, or found there on read, is replaced by what
 * `admit` gives for it (tracked by identity). `listing` goes round the
 * `tools/list` handler the same way. The table itself cannot be replaced, and
 * its `tools/call` entry cannot be removed. A fallback handler serves
 * `tools/call` only through `admit`. On mcp 2.x, middleware for `tools/call`
 * is refused, now and later, since it runs before the handler.
 *
 * @throws TypeError the object has no handler table, or has `tools/call` middleware.
 */
function holdToolsCall(low: Obj, admit: Admit, listing?: Admit): void {
  const current = low._requestHandlers as Map<string, Handler> | undefined;
  if (!(current instanceof Map)) throw new TypeError('this server has no request handler table to guard');
  if (Object.getOwnPropertyDescriptor(low, '_requestHandlers')?.configurable === false) {
    throw new TypeError(
      'this server is guarded already. Guard a server once, with the entry for its SDK: ' +
        '@vouch-protocol-official/mcp-guard for @modelcontextprotocol/sdk, and ' +
        '@vouch-protocol-official/mcp-guard/server for @modelcontextprotocol/server',
    );
  }
  for (const field of MIDDLEWARE) {
    const entries = low[field];
    if (Array.isArray(entries)) entries.forEach(refuseToolsCallMiddleware);
  }
  const admitted = new WeakSet<Handler>();
  const admits = new Map<string, Admit>([['tools/call', admit]]);
  if (listing) admits.set('tools/list', listing);
  const hold = (key: string, value: Handler): Handler => {
    const through = admits.get(key);
    if (!through || typeof value !== 'function' || admitted.has(value)) return value;
    const held = through(value);
    admitted.add(held);
    return held;
  };
  class HeldHandlers extends Map<string, Handler> {
    set(key: string, value: Handler): this {
      return super.set(key, hold(key, value));
    }
    get(key: string): Handler | undefined {
      const value = super.get(key);
      if (value === undefined) return value;
      const held = hold(key, value);
      if (held !== value) super.set(key, held);
      return held;
    }
    delete(key: string): boolean {
      // A missing entry would leave tools/call to the fallback handler.
      if (key === 'tools/call' && super.has(key)) throw new TypeError('a guarded server keeps its tools/call handler');
      return super.delete(key);
    }
    clear(): void {
      if (super.has('tools/call')) throw new TypeError('a guarded server keeps its tools/call handler');
      super.clear();
    }
  }
  // No method of the table can be replaced: its class is frozen, and it
  // takes no property of its own and no other prototype. Its entries are not
  // properties, so set, delete and clear still work as above.
  Object.freeze(HeldHandlers.prototype);
  Object.freeze(HeldHandlers);
  const table = new HeldHandlers();
  for (const [key, value] of current) table.set(key, value);
  Object.preventExtensions(table);
  Object.defineProperty(low, '_requestHandlers', { value: table, writable: false, configurable: false, enumerable: false });

  // The handler for a method with none in the table: for tools/call it runs
  // only as `admit` lets it, whenever it is set.
  const behind = new WeakMap<Handler, Handler>();
  const fallbackFor = (fallback: unknown): unknown => {
    if (typeof fallback !== 'function') return fallback;
    const own = fallback as Handler;
    return (request: unknown, extra: unknown) => {
      if (asObj(request)?.method !== 'tools/call') return own(request, extra);
      let held = behind.get(own);
      if (!held) behind.set(own, (held = admit(own)));
      return held(request, extra);
    };
  };
  let fallback = fallbackFor(low.fallbackRequestHandler);
  Object.defineProperty(low, 'fallbackRequestHandler', {
    get: () => fallback,
    set: (next: unknown) => {
      fallback = fallbackFor(next);
    },
    enumerable: true,
    configurable: false,
  });

  for (const field of MIDDLEWARE) {
    const entries = low[field];
    if (!Array.isArray(entries)) continue;
    // Only entries and the length can be written: no method of the list
    // can be replaced, and it keeps the prototype it has.
    const entry = (key: string | symbol): boolean =>
      key === 'length' || (typeof key === 'string' && /^(0|[1-9][0-9]*)$/.test(key));
    const held = new Proxy(entries, {
      set: (target, key, value, receiver) => {
        if (!entry(key)) throw new TypeError(MIDDLEWARE_REFUSED);
        if (key !== 'length') refuseToolsCallMiddleware(value);
        return Reflect.set(target, key, value, receiver);
      },
      defineProperty: (target, key, descriptor) => {
        if (!entry(key) || !('value' in descriptor)) throw new TypeError(MIDDLEWARE_REFUSED);
        if (key !== 'length') refuseToolsCallMiddleware(descriptor.value);
        return Reflect.defineProperty(target, key, descriptor);
      },
      setPrototypeOf: () => {
        throw new TypeError(MIDDLEWARE_REFUSED);
      },
    });
    Object.defineProperty(low, field, { value: held, writable: false, configurable: false, enumerable: false });
  }
  const proto = Object.getPrototypeOf(low) as Obj | null;
  for (const method of DISPATCH) {
    let own = proto?.[method];
    if (typeof own !== 'function') continue;
    if (method === '_middlewareFor') {
      // No middleware runs for tools/call, whatever an entry came to say.
      const forMethod = own as (this: unknown, method: unknown) => unknown;
      own = function (this: unknown, name: unknown) {
        return name === 'tools/call' ? [] : forMethod.call(this, name);
      };
    }
    Object.defineProperty(low, method, { value: own, writable: false, configurable: false });
  }
}

/** The handler accessors a protected server installed on its registry entries. */
const GUARDED_ACCESSORS = new WeakSet<object>();

/**
 * What one line of the MCP SDK gives the guard. Each entry says it for its own line.
 *
 * @internal
 */
export interface SdkLine {
  /** Each web request comes with the TLS connection it came over, which `peerCertificate` reads. */
  tlsConnection: boolean;
}

const PEER_CERTIFICATE_LINE =
  'peerCertificate reads the TLS connection each request comes over. Use it with ' +
  '@vouch-protocol-official/mcp-guard on @modelcontextprotocol/sdk 1.x, where each request comes with its TLS ' +
  'connection. On @modelcontextprotocol/server 2.x a request comes without one, so every call would be refused';

/** @throws TypeError `peerCertificate` is given on a line where no request comes with its connection. */
function checkPeerCertificateLine(line: SdkLine, options: VouchServerOptions): void {
  if (!line.tlsConnection && options?.peerCertificate !== undefined) throw new TypeError(PEER_CERTIFICATE_LINE);
}

/** Guarded servers whose constructor has finished. Before that, a tool one registers waits in `EARLY`. */
const BUILT = new WeakSet<object>();

/** The tools registered while a guarded server was being built, by an extension's `setup` for example. */
const EARLY = new WeakMap<object, Array<{ name: string; config: unknown; cb: unknown; settle: (real: object) => void }>>();

/**
 * What `registerTool` gives for a tool registered while the server is being
 * built: it stands for the SDK's registered tool once there is one. A
 * registered tool is not a promise, so `then` is always undefined.
 */
function waitingTool(name: string): { handle: object; settle: (real: object) => void } {
  let real: object | undefined;
  const ready = (): object => {
    if (real) return real;
    throw new Error(
      `tool '${name}' is not ready yet: it was registered while the server was being built. Use what ` +
        'registerTool() gave for it after new McpServer() has returned',
    );
  };
  const handle = new Proxy(
    {},
    {
      get: (_target, key) => (key === 'then' && !real ? undefined : Reflect.get(ready(), key)),
      set: (_target, key, value) => Reflect.set(ready(), key, value),
      has: (_target, key) => Reflect.has(ready(), key),
      deleteProperty: (_target, key) => Reflect.deleteProperty(ready(), key),
      defineProperty: (_target, key, descriptor) => Reflect.defineProperty(ready(), key, descriptor),
      ownKeys: () => Reflect.ownKeys(ready()),
      getOwnPropertyDescriptor: (_target, key) => {
        const descriptor = Reflect.getOwnPropertyDescriptor(ready(), key);
        // The handle holds no property itself, so each one is said to be configurable.
        return descriptor && { ...descriptor, configurable: true };
      },
      getPrototypeOf: () => (real ? Reflect.getPrototypeOf(real) : Object.prototype),
    },
  );
  return {
    handle,
    settle: (registered) => {
      real = registered;
    },
  };
}

/** Extra options a Vouch-protected tool accepts, on top of the SDK's config. */
export interface VouchToolOptions {
  /**
   * Skip protection entirely. Logs a warning at registration and on every call,
   * because an unprotected tool on a protected server is a decision someone
   * should be able to see in the logs.
   */
  unprotected?: boolean;
  /**
   * What a call acts on, as a template such as `reports/{path}` or a function of
   * the arguments as the client sent them, so that a grant for `reports` covers it. Agents read a
   * template in the tool's listing. Without it a credential is for exactly one
   * call with exactly its arguments, as JSON.
   */
  resource?: Resource;
  /**
   * The argument that holds what a call spends, by name, or a function of the
   * arguments, so that a spending cap (`maxSpend`) in the caller's grant holds
   * for it: the credential must state the same `amount`.
   */
  amount?: Amount;
}

/** The config object a Vouch-protected tool takes: the SDK's, plus ours. */
export type VouchToolConfig<InputArgs> = VouchToolOptions & {
  title?: string;
  description?: string;
  inputSchema?: InputArgs;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  outputSchema?: any;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  annotations?: any;
  _meta?: Record<string, unknown>;
};

/**
 * The guarded server class over an SDK's own `McpServer` class (either line).
 * Each entry gives it a type of its own; see `McpServer` there.
 *
 * @internal
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function guardedMcpServer(BaseMcpServer: any, line: SdkLine = { tlsConnection: true }): any {
  class McpServer extends BaseMcpServer {
    readonly vouchGuard: Guard;
    readonly #target: string;

    /** The tool bodies this server made, each with the one tool name it serves. */
    readonly #own = new WeakMap<object, string>();

    /**
     * The body of the latest registration the SDK took under each name, set
     * once that registration is complete. Only it is served under the name: a
     * body moved back onto its first name after another tool used it is not.
     */
    readonly #current = new Map<string, unknown>();

    /** What was said about them at start. */
    readonly #said = new Set<string>();

    /**
     * The check of a call to each guarded tool, by name, made on the arguments
     * as the client sent them, before the SDK reads them: `[decision, the
     * arguments to pass on]`.
     */
    readonly #checks = new Map<string, (args: Obj, extra: unknown) => Promise<[Decision, Obj]>>();

    /**
     * For each call being served (see `callOf`), the body of the guarded tool
     * it was checked for before the SDK read its arguments. That body takes it
     * once and runs without a second check, which would find the credential
     * used. Any other body, or the same one run again, is checked there.
     */
    readonly #checked = new WeakMap<object, unknown>();

    /**
     * For each request this server's gate passed on to the SDK, whether the
     * tool under its name is still the one the gate found there, with the
     * same check. Asked again right before the SDK looks the tool up.
     */
    readonly #still = new WeakMap<object, () => boolean>();

    /** The tools registered with the check, by name. */
    readonly #guarded = new Map<string, GuardedTool>();

    readonly #hint: boolean;

    readonly #peers: Peers;

    constructor(serverInfo: unknown, options: VouchServerOptions = {}, ...rest: unknown[]) {
      checkPeerCertificateLine(line, options);
      // On mcp 2.x an extension's setup runs in here, and may register a tool:
      // that tool waits until this server is built (see registerTool).
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      super(serverInfo, ...rest);

      const name = (serverInfo as { name?: string })?.name ?? 'mcp';
      this.vouchGuard = buildGuard(options);
      this.#target = this.vouchGuard.policy.target ?? name;

      // eslint-disable-next-line no-console
      console.error(`Vouch Protocol: guarding '${name}' (${this.vouchGuard.describe()})`);

      // Register the SDK's own tools/call handler now, and hold the table: no
      // other tools/call handler can serve this server, however it is set.
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const self = this as any;
      self.setToolRequestHandlers();
      const low = self.server as Obj;
      // mcp 2.x verifies a later round's requestState between this server's
      // check and its own lookup of the tool, and this server asks again right
      // before that lookup, through the SDK method below. A release without it
      // in that form is one this server cannot guard yet.
      const invoke = low._invokeInputRequiredCapableHandler;
      if (typeof low._verifyRequestState === 'function' && (typeof invoke !== 'function' || invoke.length !== 4)) {
        throw new TypeError(
          'Vouch Protocol: this release of @modelcontextprotocol/server is not supported yet by ' +
            '@vouch-protocol-official/mcp-guard. Use a release it supports: 2.0.0 to 2.6.0.',
        );
      }
      this.#peers = new Peers(low, this.vouchGuard, options.peerCertificate);
      // What guardServer() on this server compares its own settings with,
      // from either entry.
      self.vouchSettings = { peerCertificate: options.peerCertificate };
      for (const guarded of [self, low]) {
        Object.defineProperty(guarded, 'vouchGuarded', { value: true, writable: false, configurable: false });
      }
      if (low.vouchGuard === undefined) {
        Object.defineProperty(low, 'vouchGuard', { value: this.vouchGuard, writable: false, configurable: false });
        Object.defineProperty(low, 'vouchSettings', { value: self.vouchSettings, writable: false, configurable: false });
      }
      this.#hint = options.credentialHint !== false;
      if (this.#hint) tellAgents(low, this.#target, this.vouchGuard.policy);
      const original = (low._requestHandlers as Map<string, Handler>).get('tools/call');
      // Each call to a guarded tool is checked here, before the SDK reads its
      // arguments, so no refine or transform of the tool's runs for a call
      // that is refused.
      holdToolsCall(low, (handler) =>
        handler === original
          ? async (request: unknown, extra: unknown) => {
              const params = asObj(asObj(request)?.params);
              const tool = params?.name;
              // A tool this server holds under the name, but did not make for it
              // (one renamed with update({ name }), say), is refused here, before
              // the SDK reads its arguments. This comes before the check is looked
              // up: a check kept under the name may belong to another tool, one
              // renamed away or removed. A name the server does not hold goes on
              // to the SDK, which answers that it has no such tool.
              const registry = self._registeredTools as Record<string, { handler?: unknown } | undefined>;
              // The body under the name now, or undefined when no tool holds it.
              const holder = (): unknown =>
                typeof tool === 'string' && Object.prototype.hasOwnProperty.call(registry, tool) ? registry[tool]?.handler : undefined;
              const body = holder();
              if (body !== undefined && !this.#isOwn(body, tool as string)) return notProtectedResult(tool as string, this.vouchGuard);
              const check = typeof tool === 'string' ? this.#checks.get(tool) : undefined;
              // The check may wait (on a replay store, a DID document or a status
              // list), and the SDK looks the tool up again after it. The tool
              // under the name then must still be this one, with this check.
              const still = (): boolean =>
                holder() === body && (body === undefined || (this.#isOwn(body, tool as string) && this.#checks.get(tool as string) === check));
              // A new request object for the SDK, with the name read once. The
              // SDK hands this same object to each round it runs for the call,
              // so the question above is kept with it.
              const forward = (args?: Obj): Obj => {
                const forwarded = params
                  ? { ...(request as Obj), params: { ...params, name: tool, ...(args ? { arguments: args } : {}) } }
                  : { ...(request as Obj) };
                this.#still.set(forwarded, still);
                return forwarded;
              };
              if (!check) return original!(forward(), extra);
              const [decision, passed] = await check(asObj(params?.arguments) ?? {}, extra);
              if (!decision.allowed) {
                return refusalResult(await sayListed(decision, this.vouchGuard, low, tool as string, extra), tool as string);
              }
              if (!still()) return notProtectedResult(tool as string);
              const call = callOf(extra);
              if (call && body !== undefined) this.#checked.set(call, body);
              return original!(forward(passed), extra);
            }
          : async (request: unknown) => {
              const raw = asObj(asObj(request)?.params)?.name;
              const tool = typeof raw === 'string' ? raw : '-';
              return refusalResult(refusedEarly(this.vouchGuard, raw, { allowed: false, reason: REASON_NOT_PROTECTED }), tool);
            },
      );
      this.#protectRegistry();

      // mcp 2.x may wait again between this gate and its own lookup of the
      // tool: it verifies a later round's requestState first. So the tool
      // under the name is asked for once more right before that lookup, which
      // follows without a wait. A call the gate did not pass on is refused.
      if (typeof invoke === 'function') {
        Object.defineProperty(low, '_invokeInputRequiredCapableHandler', {
          value: (method: unknown, handler: Handler, request: unknown, ctx: unknown) =>
            (invoke as (...a: unknown[]) => unknown).call(
              low,
              method,
              method === 'tools/call'
                ? (req: unknown, context: unknown) => {
                    const still = req !== null && typeof req === 'object' ? this.#still.get(req) : undefined;
                    if (!still || !still()) {
                      const name = asObj(asObj(req)?.params)?.name;
                      return Promise.resolve(notProtectedResult(typeof name === 'string' ? name : '-'));
                    }
                    return handler(req, context);
                  }
                : handler,
              request,
              ctx,
            ),
          writable: false,
          configurable: false,
        });
      }

      // Built: register, with the check, each tool that waited.
      BUILT.add(this);
      const early = EARLY.get(this) ?? [];
      EARLY.delete(this);
      for (const { name: tool, config, cb, settle } of early) settle(this.#register(tool, config, cb));
    }

    /**
     * Start serving, after checking that every registered tool runs through
     * this server's check.
     *
     * @throws PolicyError a tool was put in place without protection.
     */
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    async connect(transport: any): Promise<void> {
      const missing = this.vouchUnprotectedTools();
      if (missing.length > 0) {
        throw new PolicyError(
          `Vouch Protocol: refusing to start: tool(s) ${missing.join(', ')} were registered without ` +
            "protection. Register tools through this server's registerTool() or tool(), or " +
            'mark them unprotected: true.',
        );
      }
      const roots = this.vouchGuard.policy.trust.roots.length > 0;
      say(advice([...this.#guarded.values()], roots, (_, r) => `resource: ${r} in the tool's config`), this.#said);
      return super.connect(transport);
    }

    /** The names of registered tools whose body this server did not wrap. */
    vouchUnprotectedTools(): string[] {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const registry = (this as any)._registeredTools as Record<string, { handler?: unknown }>;
      return Object.keys(registry).filter((name) => !this.#isOwn(registry[name]?.handler, name));
    }

    /** True when `handler` is the body this server made for the tool `name` at its latest registration. */
    #isOwn(handler: unknown, name: string): boolean {
      return typeof handler === 'function' && this.#own.get(handler) === name && this.#current.get(name) === handler;
    }

    /** Mark a body this server made for `name`, and freeze it so nothing can be hung on it. */
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    #adopt<F extends (...a: any[]) => unknown>(fn: F, name: string): F {
      this.#own.set(fn, name);
      return Object.freeze(fn);
    }

    /**
     * Make the SDK's tool registry refuse what this server cannot check.
     *
     * Every entry written to the registry, by any route, gets a guarded
     * accessor on its handler; a task tool, or any handler that is not a
     * function, is refused with a TypeError. The registry object itself cannot
     * be replaced, and dispatch runs only a body this server made.
     */
    #protectRegistry(): void {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const self = this as any;
      const store = self._registeredTools as Record<string, unknown>;
      for (const [name, entry] of Object.entries(store)) this.#protectEntry(name, entry);
      const registry = new Proxy(store, {
        defineProperty: (target, key, descriptor) => {
          if (typeof key === 'string') {
            if (!('value' in descriptor)) {
              throw new TypeError(`Vouch: the tool ${JSON.stringify(key.slice(0, 80))} must be stored as a value`);
            }
            this.#protectEntry(key, descriptor.value);
          }
          return Reflect.defineProperty(target, key, descriptor);
        },
        setPrototypeOf: () => {
          throw new TypeError('Vouch: the tool registry cannot be given a prototype');
        },
      });
      Object.defineProperty(self, '_registeredTools', {
        value: registry,
        writable: false,
        configurable: false,
        enumerable: true,
      });

      // Dispatch: the SDK calls these with the registry entry. Anything this
      // server did not make is refused before it runs, whatever the entry holds.
      const name = (tool: unknown): string =>
        Object.keys(store).find((key) => store[key] === tool) ?? '-';
      const refuse = (tool: unknown): never => notProtected(name(tool));
      const baseExecute = BaseMcpServer.prototype as unknown as {
        executeToolHandler: (tool: unknown, args: unknown, extra: unknown) => Promise<unknown>;
      };
      Object.defineProperty(self, 'executeToolHandler', {
        value: async (tool: { handler?: unknown; inputSchema?: unknown }, args: unknown, extra: unknown) => {
          // Read the handler once, so the body that runs is the one checked.
          // mcp 1.x runs `handler`; mcp 2.x runs `executor`, made here from it.
          const handler = tool?.handler as (...a: unknown[]) => unknown;
          if (!this.#isOwn(handler, name(tool))) refuse(tool);
          const { inputSchema } = tool;
          const executor = inputSchema === undefined ? (_a: unknown, c: unknown) => handler(c) : (a: unknown, c: unknown) => handler(a, c);
          return baseExecute.executeToolHandler.call(self, { handler, inputSchema, executor }, args, extra);
        },
        writable: false,
        configurable: false,
      });
      Object.defineProperty(self, 'handleAutomaticTaskPolling', {
        // Only a task tool takes this route, and this server makes none.
        value: async (tool: unknown) => refuse(tool),
        writable: false,
        configurable: false,
      });
    }

    /**
     * Put a guarded accessor on a registry entry's handler (and callback).
     *
     * @throws TypeError the entry has no function handler (a task tool, for
     *   example), or cannot take the accessor.
     */
    #protectEntry(name: string, entry: unknown): void {
      const refuse = (): never => {
        throw new TypeError(
          `Vouch: the tool ${JSON.stringify(name.slice(0, 80))} cannot be protected: its handler is ` +
            'not a plain function (a task tool, for example). A Vouch-protected server does not ' +
            'take task tools; register the tool with registerTool().',
        );
      };
      const checked = (value: unknown): unknown => {
        if (typeof value !== 'function' || 'createTask' in value) refuse();
        return value;
      };
      if (!entry || typeof entry !== 'object') refuse();
      const tool = entry as Record<string, unknown>;
      if (!Object.prototype.hasOwnProperty.call(tool, 'handler')) refuse();
      for (const field of ['handler', 'callback']) {
        const descriptor = Object.getOwnPropertyDescriptor(tool, field);
        if (!descriptor) continue;
        if (descriptor.get && GUARDED_ACCESSORS.has(descriptor.get)) continue;
        let current = checked(descriptor.get ? descriptor.get.call(tool) : descriptor.value);
        const get = (): unknown => current;
        GUARDED_ACCESSORS.add(get);
        // Not configurable: the accessor cannot be defined away or deleted.
        Object.defineProperty(tool, field, {
          get,
          set(next: unknown) {
            current = checked(next);
          },
          enumerable: descriptor.enumerable ?? true,
          configurable: false,
        });
      }
    }

    /**
     * Register a tool. Protected unless `unprotected: true` is set in the config.
     *
     * The generics mirror the SDK's own, so a tool body still gets its arguments
     * typed from `inputSchema`. The Vouch options are added to the config object
     * rather than the positional signature, so the call shape is unchanged.
     */
    // The base method is overloaded and generic, so an override that narrows it
    // would not be assignable. The config is documented by VouchToolConfig and
    // the example annotates its callbacks; see the README.
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    registerTool(name: string, config: VouchToolConfig<any>, cb: any): any {
      if (!BUILT.has(this) && this instanceof McpServer) {
        // Called while this server is being built (by an extension's setup on
        // mcp 2.x), before its own fields exist. The tool waits, and is
        // registered with the check as soon as the server is built.
        const { handle, settle } = waitingTool(name);
        const early = EARLY.get(this) ?? [];
        EARLY.set(this, early);
        early.push({ name, config, cb, settle });
        return handle;
      }
      return this.#register(name, config, cb);
    }

    /** `registerTool`, on a server that is built. */
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    #register(name: string, config: unknown, cb: any): any {
      const { unprotected, resource, amount, ...sdkConfig } = (config ?? {}) as VouchToolOptions &
        Record<string, unknown>;

      // Never a truthy guess: this one turns the guard off.
      if (unprotected !== undefined && typeof unprotected !== 'boolean') {
        throw new TypeError(`tool '${name}': unprotected must be true or false`);
      }
      checkResource(resource, name, (field) => declares(sdkConfig.inputSchema, field));
      checkAmount(amount, name, (field) => declares(sdkConfig.inputSchema, field));
      for (const [option, given] of Object.entries({ resource, amount })) {
        if (unprotected && given !== undefined) throw new Error(`${option} has no meaning on an unprotected tool`);
      }
      // A template that names none of the tool's arguments: the server still
      // starts, the log says why, and every call to the tool is refused.
      const fixedProblem = unprotected
        ? undefined
        : fixedResourceProblem(resource, name, Object.keys(fieldsOf(sdkConfig.inputSchema)));
      // eslint-disable-next-line no-console
      if (fixedProblem) console.error(`Vouch Protocol: ${fixedProblem}. Every call to it is refused`);
      const namesNone = fixedProblem !== undefined;

      if (unprotected) {
        // eslint-disable-next-line no-console
        console.error(
          `Vouch: tool '${name}' is registered UNPROTECTED; calls to it are not checked`,
        );
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const warned = this.#adopt(async (...callArgs: any[]) => {
          // eslint-disable-next-line no-console
          console.error(`Vouch: UNPROTECTED call to '${name}'`);
          return cb(...callArgs);
        }, name);
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const registered = (super.registerTool as any)(name, sdkConfig, warned);
        // Only once the SDK took it: a name it refuses keeps the check it had.
        this.#guarded.delete(name);
        this.#checks.delete(name);
        this.#current.set(name, warned);
        return registered;
      }

      if (declares(sdkConfig.inputSchema, CREDENTIAL_ARG)) {
        throw new Error(
          `tool '${name}' has a \`credential\` argument of its own, and the guard reads the ` +
            "caller's credential there. Rename the tool's argument, or register the tool " +
            'with unprotected: true.',
        );
      }

      // Optional in the schema so a client can send the credential in the
      // request's _meta instead; the guard refuses a call that has neither.
      const inputSchema = withField(name, sdkConfig.inputSchema, {
        [CREDENTIAL_ARG]: z
          .preprocess(credentialText, z.string())
          .optional()
          .describe(
            'A Vouch Credential authorising exactly this call, as JSON. ' +
              `May instead be sent in the request _meta under "${CREDENTIAL_META_KEY}".`,
          ),
      });

      const guard = this.vouchGuard;
      const target = this.#target;
      const peers = this.#peers;
      // The defaults are read now, once: reading one may run a function of the
      // owner's, and nothing of the owner's runs for a call before its check.
      const { fixed, changing } = readDefaults(fieldsOf(sdkConfig.inputSchema));
      const takes = whatItTakes(sdkConfig.inputSchema ?? {});
      refuseChangingDefaults(name, { resource, amount }, changing);
      const check = async (sent: Obj, extra: unknown): Promise<[Decision, Obj]> => {
        const defaults = defaultsFor(fixed, sent);
        const settings: Settings = { resource, amount, defaults, namesNone, takes };
        const asSent = withoutCredential(sent);
        // Signed as sent, or with the defaults filled in. The defaults that
        // were counted are the ones the tool gets.
        const decision = await decide(guard, name, { ...defaults, ...sent }, metaOf(extra), target, peers.current(), settings, asSent);
        return [decision, { ...defaults, ...asSent }];
      };
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const guarded = this.#adopt(async (args: any, extra: any) => {
        const supplied = (args ?? {}) as Obj;
        const call = callOf(extra);
        // Checked before the SDK read the arguments: for this body, and it is
        // still the tool registered under its name.
        const registry = (this as unknown as { _registeredTools: Record<string, { handler?: unknown } | undefined> })._registeredTools;
        if (call && this.#checked.get(call) === guarded && registry[name]?.handler === guarded && this.#current.get(name) === guarded) {
          this.#checked.delete(call);
        } else {
          const decision = await decide(guard, name, supplied, metaOf(extra), target, peers.current(), { resource, amount, namesNone, takes });
          if (!decision.allowed) throw new VouchRefusedError(decision, name);
        }
        return cb(withoutCredential(supplied), extra);
      }, name);

      const published: Obj = { ...sdkConfig, inputSchema };
      const [entry, note] = toPublish(resource, amount);
      const meta = withIntent(sdkConfig._meta, entry);
      if (meta) published._meta = meta;
      if (note && this.#hint) published.description = [sdkConfig.description, note].filter(Boolean).join('\n\n');
      // Worked out before the SDK takes the tool: reading the schema may throw.
      const described: GuardedTool = { name, arguments: zodArguments(sdkConfig.inputSchema), resource, amount };
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const registered = (super.registerTool as any)(name, published, guarded);
      this.#guarded.set(name, described);
      this.#checks.set(name, check);
      this.#current.set(name, guarded);
      return registered;
    }

    /**
     * The SDK's older `tool()` entry point, kept working and protected.
     *
     * The SDK deprecates it in favour of `registerTool`. Takes what the SDK
     * takes: an optional description, then the tool's arguments as Zod fields,
     * its annotations, or both. `unprotected: true`, `resource` and `amount` may
     * sit in either object. A Zod field is always an argument of the tool, whatever its
     * name is, so an argument called `unprotected` never turns the guard off.
     */
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    tool(name: string, ...rest: any[]): any {
      const cb = rest[rest.length - 1];
      const middle = rest.slice(0, -1);

      const config: Obj = {};
      const fields: Obj = {};
      const annotations: Obj = {};
      for (const part of middle) {
        if (typeof part === 'string') config.description = part;
        else if (isZod(part)) config.inputSchema = part;
        else {
          for (const [key, value] of Object.entries((part ?? {}) as Obj)) {
            if (isZod(value)) fields[key] = value;
            else if (['unprotected', 'resource', 'amount'].includes(key)) config[key] = value;
            else annotations[key] = value;
          }
        }
      }
      if (Object.keys(fields).length > 0) config.inputSchema = fields;
      if (Object.keys(annotations).length > 0) config.annotations = annotations;

      return this.registerTool(name, config, cb);
    }
  }
  // mcp 2.x has no `tool()`: a guarded server offers none either.
  if (typeof BaseMcpServer.prototype.tool !== 'function') {
    delete (McpServer.prototype as unknown as Obj).tool;
  }
  return McpServer;
}

/**
 * A refusal made before the guard is asked: recorded in the guard's audit
 * trail first (the tool's name, never its arguments), then logged once.
 */
function refusedEarly(guard: Guard | undefined, tool: unknown, refused: Decision): Decision {
  const recorded = (guard as unknown as { recorded?: (decision: Decision, call: object) => Decision } | undefined)?.recorded;
  // logArgs set: the entry shows no resource made from the arguments.
  const call = { action: typeof tool === 'string' ? tool : '-', resource: '', transport: 'mcp', logArgs: '' };
  // A guard from an SDK without an audit trail records nothing.
  const decision = typeof recorded === 'function' ? recorded.call(guard, refused, call) : refused;
  const said = decision.detail ? ` (${decision.detail})` : decision.note ? ` [${decision.note}]` : '';
  denyEarly(tool, `${decision.reason}${said}`);
  return decision;
}

/** The refusal of a tool that takes a `credential` argument of its own. */
function ownCredential(guard: Guard, tool: string): Decision {
  return refusedEarly(guard, tool, { allowed: false, reason: REASON_NOT_PROTECTED, detail: DETAIL_OWN_CREDENTIAL });
}

/**
 * The input schema of one tool: a Zod shape or object, or a JSON Schema. On
 * an SDK McpServer, the one it holds. On a low-level server, a copy of the one
 * it last listed to a client (`listed`, filled as each listing passes through
 * the guard). Only a tool it has not listed yet is looked up in a new listing.
 */
async function schemaOf(server: Obj, low: Obj, name: string, extra: unknown, listed: ReadonlyMap<string, unknown>): Promise<unknown> {
  const registry = asObj(server._registeredTools);
  if (registry) {
    const tool = Object.prototype.hasOwnProperty.call(registry, name) ? asObj(registry[name]) : undefined;
    return tool?.inputSchema;
  }
  if (listed.has(name)) return listed.get(name);
  // The listing as the table holds it, which fills `listed` on its way out.
  const list = (low._requestHandlers as Map<string, Handler>).get('tools/list');
  if (!list) return undefined;
  let cursor: unknown;
  try {
    // A server lists its tools in pages. One that never stops is left at 100.
    for (let page = 0; page < 100; page++) {
      const params = cursor === undefined ? {} : { cursor };
      const result = asObj(await list({ method: 'tools/list', params }, extra));
      if (listed.has(name)) return listed.get(name);
      cursor = result?.nextCursor;
      if (typeof cursor !== 'string' || !cursor) return undefined;
    }
  } catch {
    // The server's own listing failed: nothing is known of the tool.
  }
  return undefined;
}

/** The default an argument has in a tool's input schema, or undefined. */
function defaultOf(field: unknown): unknown {
  if (!isZod(field)) return asObj(field)?.default ?? undefined;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const read = (field as any).safeParse?.(undefined);
  return read?.success ? (read.data ?? undefined) : undefined;
}

/**
 * The default a call that leaves an argument out gets, read from the schema
 * itself, so no refine or transform of the tool's runs. Undefined for a
 * default that a transform or preprocess goes round: such a value is not one
 * a caller could have sent, so it stays outside what a credential covers.
 *
 * A Zod default may be a function of the owner's, and reading it runs that
 * function. So this runs only when a tool is registered, never for a call.
 */
function countedDefault(field: unknown): unknown {
  if (!isZod(field)) return asObj(field)?.default ?? undefined;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const f = field as any;
  const v4 = f._zod?.def;
  if (v4) {
    const inner = v4.innerType?._zod?.def?.type;
    return v4.type === 'default' && inner !== 'pipe' && inner !== 'transform' ? (v4.defaultValue ?? undefined) : undefined;
  }
  const v3 = f._def;
  const inner = v3?.innerType?._def?.typeName;
  if (v3?.typeName !== 'ZodDefault' || inner === 'ZodEffects' || typeof v3.defaultValue !== 'function') return undefined;
  return v3.defaultValue() ?? undefined;
}

/** What is known of a tool's defaults, read once, when it is registered. */
interface Defaults {
  /** A copy of each default that is one fixed value, by argument name. */
  fixed: ReadonlyMap<string, unknown>;
  /** The arguments whose default is worked out anew each time, or could not be read. */
  changing: readonly string[];
}

const NO_DEFAULTS: Defaults = { fixed: new Map(), changing: [] };

/** One read of each default, by argument name: `{ value }`, or `{}` for one that could not be read. */
function readEach(fields: Obj): Map<string, { value?: unknown }> {
  const out = new Map<string, { value?: unknown }>();
  for (const [name, field] of Object.entries(fields)) {
    try {
      const value = countedDefault(field);
      if (value !== undefined) out.set(name, { value });
    } catch {
      out.set(name, {});
    }
  }
  return out;
}

/**
 * Read each default twice, when a tool is registered. A default that gives
 * the same value both times is fixed, and a copy of it is kept for the calls.
 * One that gives two values, or cannot be read, is worked out anew for each
 * call: it stays out of what is counted, and the SDK fills it after the check.
 */
function readDefaults(fields: Obj): Defaults {
  const first = readEach(fields);
  if (first.size === 0) return NO_DEFAULTS;
  // A default read from the clock gives the same value twice within one
  // millisecond. So the second read waits for the clock to move on, at most
  // for a short while (a test may have stopped the clock).
  const start = Date.now();
  for (let i = 0; i < 100_000 && Date.now() === start; i++) {
    // wait
  }
  const second = readEach(fields);
  const fixed = new Map<string, unknown>();
  const changing: string[] = [];
  for (const name of new Set([...first.keys(), ...second.keys()])) {
    const [a, b] = [first.get(name)?.value, second.get(name)?.value];
    const kept = a !== undefined && b !== undefined && isDeepStrictEqual(a, b) ? copyOf(a) : undefined;
    if (kept) fixed.set(name, kept.copy);
    else changing.push(name);
  }
  return { fixed, changing };
}

/** A copy that shares nothing with the value, or undefined when it cannot be copied. */
function copyOf(value: unknown): { copy: unknown } | undefined {
  try {
    return { copy: structuredClone(value) };
  } catch {
    return undefined;
  }
}

/**
 * Refuse a tool whose `resource` or `amount` reads an argument with a default
 * that is worked out anew for each call: no credential could cover it.
 *
 * @throws TypeError such an argument is read.
 */
function refuseChangingDefaults(tool: string, settings: Settings, changing: readonly string[]): void {
  for (const [option, reads] of [
    ['resource', typeof settings.resource === 'string' ? named(settings.resource) : []],
    ['amount', typeof settings.amount === 'string' ? [settings.amount] : []],
  ] as const) {
    const name = reads.find((n) => changing.includes(n));
    if (name === undefined) continue;
    throw new TypeError(
      `tool '${tool}': ${option} reads the argument '${name}', and its default is not one fixed value, so a ` +
        `credential cannot cover it. Give '${name}' a fixed default, or have callers always send it`,
    );
  }
}

/**
 * The defaults of the arguments a call leaves out: a fresh copy of each value
 * kept when the tool was registered, so a tool that changes its arguments
 * cannot change a default. No code of the owner's runs here.
 */
function defaultsFor(fixed: ReadonlyMap<string, unknown> | undefined, args: Obj): Obj {
  const out: Obj = {};
  for (const [name, value] of fixed ?? []) {
    if (!Object.prototype.hasOwnProperty.call(args, name)) out[name] = structuredClone(value);
  }
  return out;
}

/** The defaults in a JSON Schema a server listed: plain values, so reading them runs nothing. */
function listedDefaults(fields: Obj): Map<string, unknown> {
  const out = new Map<string, unknown>();
  for (const [name, field] of Object.entries(fields)) {
    if (isZod(field)) continue;
    const value = asObj(field)?.default;
    if (value !== undefined && value !== null) out.set(name, value);
  }
  return out;
}

/** A plain JSON copy, or undefined when the value has none. */
function jsonCopy(value: unknown): unknown {
  try {
    const text = JSON.stringify(value);
    return text === undefined ? undefined : JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** The arguments `resource` and `amount` read by name. */
function readByName({ resource, amount }: Settings): string[] {
  return [...(typeof resource === 'string' ? named(resource) : []), ...(typeof amount === 'string' ? [amount] : [])];
}

/** Options of `guardServer`: those of `McpServer`, and what the server's tools act on. */
export interface GuardServerOptions extends VouchServerOptions {
  /** By tool name, what `resource` is on a tool of `McpServer`: a template or a function. */
  resource?: Record<string, Resource>;
  /** By tool name, what `amount` is on a tool of `McpServer`: the argument that holds what a call spends. */
  amount?: Record<string, Amount>;
}

/**
 * Pass what a `tools/list` handler lists through: each tool says what to sign
 * for it, and the server's owner hears what a grant or a signature leaves out.
 */
function published(
  resources: ReadonlyMap<string, Resource>,
  amounts: ReadonlyMap<string, Amount>,
  hint: boolean,
  roots: boolean,
  listed?: Map<string, unknown>,
): Admit {
  const said = new Set<string>();
  return (original) => async (request: unknown, extra: unknown) => {
    const result = asObj(await original(request, extra));
    if (!result || !Array.isArray(result.tools)) return result;
    const tools = result.tools as Obj[];
    // What each tool takes, as clients are told: a plain JSON copy, which a
    // call reads without running anything of the owner's.
    for (const tool of tools) {
      const name = asObj(tool)?.name;
      if (typeof name === 'string') listed?.set(name, jsonCopy(tool.inputSchema));
    }
    const seen = tools.map((t) => ({
      name: String(t?.name),
      arguments: schemaArguments(t?.inputSchema),
      resource: resources.get(String(t?.name)),
      amount: amounts.get(String(t?.name)),
    }));
    const lines = advice(seen, roots, (tool, r) => `guardServer(server, { resource: { ${JSON.stringify(tool)}: ${r} } })`);
    for (const { name, resource, amount, arguments: args } of seen) {
      const takes = args.length > 0 ? (field: string) => args.some((a) => a.name === field) : undefined;
      try {
        checkResource(resource, name, takes);
        checkAmount(amount, name, takes);
        const fixedProblem = fixedResourceProblem(resource, name, args.map((a) => a.name));
        if (fixedProblem) throw new TypeError(fixedProblem);
      } catch (error) {
        lines.push(`${(error as Error).message}. Every call to it is refused`);
      }
    }
    const whole = !asObj(asObj(request)?.params)?.cursor && !result.nextCursor;
    for (const [option, given] of Object.entries({ resource: resources, amount: amounts })) {
      const missing = [...given.keys()].filter((name) => !seen.some((t) => t.name === name)).sort();
      if (whole && missing.length > 0) lines.push(`${option} names ${missing.join(', ')}, and this server has no such tool`);
    }
    say(lines, said);
    return {
      ...result,
      tools: tools.map((tool, i) => {
        const [entry, note] = toPublish(seen[i].resource, seen[i].amount);
        if (!note && Object.keys(entry).length === 0) return tool;
        const out: Obj = { ...tool };
        if (hint && note) out.description = [tool.description, note].filter(Boolean).join('\n\n');
        const meta = withIntent(tool._meta, entry);
        if (meta) out._meta = meta;
        else delete out._meta;
        return out;
      }),
    };
  };
}

/** A policy without where it was read from. */
const unplaced = (policy: Policy) => ({ ...policy, source: '', file: '' });

/** `guardServer` for the entry whose guarded server class is `McpServer`. @internal */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function guardServerFor(
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  McpServer: any,
  line: SdkLine = { tlsConnection: true },
): <T extends object>(server: T, options?: GuardServerOptions) => T {
  return (server, options = {}) => {
    checkPeerCertificateLine(line, options);
    return guardOne(McpServer, server, options);
  };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function guardOne<T extends object>(McpServer: any, server: T, options: GuardServerOptions): T {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const s = server as any;
  if (server instanceof McpServer || s.vouchGuarded || s.server?.vouchGuarded) {
    const held = (s.vouchGuard ?? s.server?.vouchGuard) as Guard;
    const first = (s.vouchSettings ?? s.server?.vouchSettings ?? {}) as GuardServerOptions;
    const { guard: other = held, policy = held.policy, resource, amount, peerCertificate } = options;
    if (
      other !== held ||
      (policy !== held.policy && !isDeepStrictEqual(unplaced(resolvePolicy(policy)), unplaced(held.policy))) ||
      (resource !== undefined && !isDeepStrictEqual(resource, first.resource)) ||
      (amount !== undefined && !isDeepStrictEqual(amount, first.amount)) ||
      (peerCertificate !== undefined && peerCertificate !== first.peerCertificate)
    ) {
      throw new Error(
        'this server is guarded already, so these settings would not count. Give them where it is guarded the first ' +
          "time, or resource and amount in the tool's config",
      );
    }
    return server;
  }
  const guard = buildGuard(options);
  const name = s.name ?? s._serverInfo?.name ?? s.server?._serverInfo?.name ?? 'mcp';
  const target = guard.policy.target ?? name;
  if (options.resource !== undefined && !asObj(options.resource)) {
    throw new TypeError("resource takes tool names and what their calls act on: { read_report: 'reports/{path}' }");
  }
  const resources = new Map<string, Resource>(Object.entries(options.resource ?? {}));
  for (const [tool, given] of resources) {
    if (given === undefined) throw new TypeError(`tool '${tool}': resource takes a template or a function`);
    checkResource(given, tool);
  }
  if (options.amount !== undefined && !asObj(options.amount)) {
    throw new TypeError("amount takes tool names and the argument that holds what a call spends: { pay: 'amount' }");
  }
  const amounts = new Map<string, Amount>(Object.entries(options.amount ?? {}));
  for (const [tool, given] of amounts) {
    if (given === undefined) throw new TypeError(`tool '${tool}': amount takes an argument's name or a function`);
    checkAmount(given, tool);
  }
  const settingsFor = (tool: string): Settings => ({ resource: resources.get(tool), amount: amounts.get(tool) });
  const low: Obj | undefined = s._requestHandlers instanceof Map ? s : s.server?._requestHandlers instanceof Map ? s.server : undefined;

  // The tools of an SDK McpServer: their defaults are read when the server is
  // guarded, or when a tool is registered later, and kept by input schema. A
  // call reads only what was kept, so nothing of the owner's runs before the
  // check. A schema that was not kept (one set by a tool's update(), say)
  // counts no defaults.
  const registry = low && low !== s ? asObj(s._registeredTools) : undefined;
  const kept = new WeakMap<object, Defaults>();
  const told = new Set<string>();
  const learn = (tool: unknown, schema: unknown): void => {
    const key = asObj(schema);
    if (typeof tool !== 'string' || !key) return;
    let known = kept.get(key);
    if (!known) kept.set(key, (known = readDefaults(fieldsOf(key))));
    refuseChangingDefaults(tool, settingsFor(tool), known.changing);
    // A template that names none of the tool's arguments: the server still
    // starts, the log says why, and every call to the tool is refused.
    const fixedProblem = fixedResourceProblem(settingsFor(tool).resource, tool, Object.keys(fieldsOf(key)));
    if (fixedProblem) say([`${fixedProblem}. Every call to it is refused`], told);
  };
  const entryOf = (tool: unknown): Obj | undefined =>
    registry && typeof tool === 'string' && Object.prototype.hasOwnProperty.call(registry, tool) ? asObj(registry[tool]) : undefined;
  if (registry) for (const tool of Object.keys(registry)) learn(tool, entryOf(tool)?.inputSchema);

  // The tools of a low-level server, as it last listed them to a client.
  const listed = new Map<string, unknown>();

  const peers = new Peers(low ?? {}, guard, options.peerCertificate);

  if (low) {
    // An SDK McpServer registers its tools/call handler lazily: register it now.
    if (low !== s && typeof s.setToolRequestHandlers === 'function') s.setToolRequestHandlers();
    if (options.credentialHint !== false) tellAgents(low, target, guard.policy);
    holdToolsCall(low, (original) => async (request: unknown, extra: unknown) => {
      const params = asObj(asObj(request)?.params) ?? {};
      const tool = typeof params.name === 'string' ? params.name : '';
      const args = asObj(params.arguments) ?? {};
      // A `credential` argument that is not the caller's credential (that one
      // came in _meta) and that the tool takes itself: it is removed from the
      // arguments, so the tool would run without it.
      const own =
        sent(asObj(params._meta)?.[CREDENTIAL_META_KEY]) &&
        sent(args[CREDENTIAL_ARG]) &&
        declares(await schemaOf(s, low, tool, extra, listed), CREDENTIAL_ARG);
      const settings: Settings = settingsFor(tool);
      if (!own && (settings.resource !== undefined || settings.amount !== undefined)) {
        const schema = await schemaOf(s, low, tool, extra, listed);
        const fields = fieldsOf(schema);
        const names = Object.keys(fields);
        const key = asObj(schema);
        const fixed = registry ? (key ? kept.get(key)?.fixed : undefined) : listedDefaults(fields);
        settings.defaults = defaultsFor(fixed, args);
        if (names.length > 0) settings.unread = readByName(settings).filter((name) => !names.includes(name));
        settings.namesNone = fixedResourceProblem(settings.resource, tool, names) !== undefined;
      }
      if (!own && mayBeUnderACard(pickCredential(params._meta, args[CREDENTIAL_ARG]))) {
        const schema = await schemaOf(s, low, tool, extra, listed);
        // A tool registered with no input schema is handed no arguments.
        settings.takes = whatItTakes(schema ?? (entryOf(tool) ? {} : undefined));
      }
      const decision = own ? ownCredential(guard, tool) : await decide(guard, tool, args, params._meta, target, peers.current(), settings);
      if (!decision.allowed) return refusalResult(await sayListed(decision, guard, low, tool, extra), tool);
      // The defaults that were counted are the ones the tool gets.
      const passed = { ...(request as Obj), params: { ...params, arguments: { ...settings.defaults, ...withoutCredential(args) } } };
      return original(passed, extra);
    }, published(resources, amounts, options.credentialHint !== false, guard.policy.trust.roots.length > 0, registry ? undefined : listed));
    if (registry) {
      // A tool registered later has its defaults read as soon as it is registered.
      for (const method of ['registerTool', 'tool']) {
        const own = s[method];
        if (typeof own !== 'function') continue;
        Object.defineProperty(s, method, {
          value: function (this: unknown, tool: unknown, ...rest: unknown[]): unknown {
            const made = own.call(this, tool, ...rest);
            try {
              learn(tool, entryOf(tool)?.inputSchema);
            } catch (error) {
              (made as { remove?: () => void } | undefined)?.remove?.();
              throw error;
            }
            return made;
          },
          writable: true,
          configurable: true,
          enumerable: false,
        });
      }
    }
    if (low !== s) {
      // The SDK McpServer's own dispatch helpers cannot be replaced either.
      const proto = Object.getPrototypeOf(s);
      for (const method of ['executeToolHandler', 'handleAutomaticTaskPolling']) {
        if (typeof proto[method] === 'function') {
          Object.defineProperty(s, method, { value: proto[method].bind(s), writable: false, configurable: false });
        }
      }
    }
  } else {
    const original = s.callTool;
    if (typeof original !== 'function') {
      throw new TypeError(`${s.constructor?.name ?? 'server'} has no callTool to guard; use McpServer instead`);
    }
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    s.callTool = async (tool: string, args: Obj, ...more: any[]) => {
      const supplied = args ?? {};
      let meta: unknown;
      for (const extra of more) {
        const candidate = asObj(extra)?._meta;
        if (asObj(candidate)) meta = candidate;
      }
      const decision = await decide(guard, tool, supplied, meta, target, peers.current(), settingsFor(tool));
      if (!decision.allowed) throw new VouchRefusedError(decision, tool);
      return original.call(server, tool, withoutCredential(supplied), ...more);
    };
  }
  for (const guarded of new Set([s, low ?? s])) {
    Object.defineProperty(guarded, 'vouchGuard', { value: guard, writable: false, configurable: false });
    Object.defineProperty(guarded, 'vouchSettings', { value: options, writable: false, configurable: false });
    Object.defineProperty(guarded, 'vouchGuarded', { value: true, writable: false, configurable: false });
  }
  return server;
}
