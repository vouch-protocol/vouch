/**
 * Vouch Protocol guarded MCP servers: change one import, every tool checks first.
 *
 * `McpServer` is a drop-in replacement for the MCP SDK's `McpServer` in which
 * every registered tool is guarded by default:
 *
 * ```ts
 * import { McpServer } from '@vouch-protocol-official/mcp-guard';
 * // was: import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
 *
 * const server = new McpServer({ name: 'files', version: '1.0.0' });   // reads vouch-policy.json
 *
 * server.registerTool(
 *   'read_file',
 *   { inputSchema: { path: z.string() }, resource: 'reports/{path}' },
 *   async ({ path }) => ({ content: [{ type: 'text', text: read(path) }] }),
 * );
 * ```
 *
 * The decision is the SDK's guard engine (`Guard` from
 * `@vouch-protocol-official/sdk`); this package is the MCP plumbing only. The
 * credential travels in the request's `_meta` under
 * `com.vouch-protocol/credential`, or in the optional `credential` argument.
 * The policy comes from `options.policy`, `options.guard`, or the policy file
 * (`VOUCH_POLICY`, else `./vouch-policy.json`). A server that cannot protect
 * anything refuses to start.
 *
 * `guardServer(server, { guard })` guards a server this package did not build
 * (an SDK `McpServer` or low-level `Server`) by gating its `tools/call`
 * handler. The `tools/call` handler table is held: a handler set later by
 * `setRequestHandler`, written into the table, or swapped in by any other
 * route runs only behind the check (or, on `McpServer`, is refused).
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import { isDeepStrictEqual } from 'node:util';

import { McpServer as BaseMcpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';

import {
  CREDENTIAL_ARG,
  CREDENTIAL_META_KEY,
  SESSION_VOUCHER_META_KEY,
  Guard,
  PolicyError,
  argsDigest,
  callResource,
  callSpend,
  checkAmount,
  checkResource,
  INTENT_META_KEY,
  PeerSpiffe,
  SpiffeError,
  refusalPayload,
  resolvePolicy,
  resourceProblem,
  type Amount,
  type Decision,
  type Policy,
  type Resource,
  type TlsSocketLike,
} from '@vouch-protocol-official/sdk';

export { CREDENTIAL_ARG, CREDENTIAL_META_KEY, SESSION_VOUCHER_META_KEY, Guard, PolicyError };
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
   */
  peerCertificate?: PeerSpiffe;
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
    return options.guard;
  }
  return new Guard(resolvePolicy(options.policy));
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
 * What a listing says to sign for one tool: the `_meta` entry, when there is
 * one, and the text for its description.
 */
function toPublish(resource: Resource | undefined, amount: Amount | undefined): [Obj, string] {
  const entry: Obj = {};
  const notes: string[] = [];
  if (typeof resource === 'string') entry.resource = resource;
  if (resource !== undefined) notes.push(resourceNote(resource));
  if (typeof amount === 'string') entry.amount = amount;
  if (amount !== undefined) notes.push(amountNote(amount));
  return [Object.keys(entry).length > 0 ? { [INTENT_META_KEY]: entry } : {}, notes.join(' ')];
}

const FIELD = /\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

/** The arguments a template names. */
const named = (template: string): string[] => [...template.matchAll(FIELD)].map((m) => m[1]);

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
    const example = examples.find((e) => e.length > 1) ?? examples[0];
    out.push(
      `a grant for a path does not cover calls to ${uncovered.map((t) => t.name).join(', ')}. Say what each call acts ` +
        `on, for example ${shown(example[0], JSON.stringify(example.join('/')))}, which a grant for ${example[0]} covers`,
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

/** What an owner set for one tool, and what is known of its arguments. */
interface Settings {
  resource?: Resource;
  amount?: Amount;
  /** The defaults of the arguments a call may leave out. */
  defaults?: Obj;
  /** Names that `resource` or `amount` read and the tool does not: what a call says there counts for nothing. */
  unread?: string[];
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
  let resource = '';
  let resourceAsSent: string | undefined;
  let resourceError: string | undefined;
  try {
    resource = callResource(resourceOf === undefined ? payload : counted, resourceOf);
    if (asSent && resourceOf === undefined) resourceAsSent = callResource(asSent);
  } catch (error) {
    resourceError = resourceProblem(error);
  }
  let shown = argsDigest(payload);
  if (resourceOf !== undefined && !resourceError && resource.length <= 128 && /^[\x20-\x7e]*$/.test(resource)) shown = `${resource} ${shown}`;
  return guard.check(credential, {
    action: tool,
    resource,
    resourceAsSent,
    target,
    transport: 'mcp',
    sessionVoucher: asObj(meta)?.[SESSION_VOUCHER_META_KEY],
    logResource: shown,
    resourceError,
    amount: callSpend(counted, settings.amount),
    peerSpiffeId,
  });
}

function notProtected(tool: string): never {
  // eslint-disable-next-line no-console
  console.error(`DENY   -  ${tool}  -  ${REASON_NOT_PROTECTED}`);
  throw new VouchRefusedError({ allowed: false, reason: REASON_NOT_PROTECTED }, tool);
}

// -- the tools/call handler table ---------------------------------------------

type Handler = (request: unknown, extra: unknown) => unknown;
type Admit = (handler: Handler) => Handler;

/**
 * Hold a protocol object's `tools/call` entry: every handler written into the
 * table, however it is written, or found there on read, is replaced by what
 * `admit` gives for it (tracked by identity). `listing` goes round the
 * `tools/list` handler the same way. The table itself cannot be replaced.
 */
function holdToolsCall(low: Obj, admit: Admit, listing?: Admit): void {
  const current = low._requestHandlers as Map<string, Handler> | undefined;
  if (!(current instanceof Map)) throw new TypeError('this server has no request handler table to guard');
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
  }
  const table = new HeldHandlers();
  for (const [key, value] of current) table.set(key, value);
  Object.defineProperty(low, '_requestHandlers', { value: table, writable: false, configurable: false, enumerable: false });
}

/** The handler accessors a protected server installed on its registry entries. */
const GUARDED_ACCESSORS = new WeakSet<object>();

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
   * the arguments, so that a grant for `reports` covers it. Agents read a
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
 * An MCP server whose tools are protected by default.
 *
 * A thin subclass. The constructor takes everything the SDK's `McpServer`
 * takes; `registerTool` and `tool` take everything theirs take plus
 * `unprotected`, `resource` and `amount`. Registration, schema generation, and dispatch
 * all stay with the SDK.
 *
 * Only a body this server wrapped runs. A handler put in place any other way
 * (`update({ callback })` on a registered tool, or a write straight into the
 * tool registry) is refused when it is called, with "tool is not protected",
 * and `connect()` refuses to start while such a tool is registered. Task tools
 * (`experimental.tasks.registerToolTask`) are refused with a TypeError when
 * they are registered.
 */
export class McpServer extends BaseMcpServer {
  readonly vouchGuard: Guard;
  readonly #target: string;

  /** The tool bodies this server made, each with the one tool name it serves. */
  readonly #own = new WeakMap<object, string>();

  /** What was said about them at start. */
  readonly #said = new Set<string>();

  /**
   * The arguments of each call being served, as the client sent them, and the
   * guarded tool the call names. Kept for a guarded tool only, so nothing an
   * unprotected one goes on to call can be checked against them.
   */
  readonly #sent = new WeakMap<object, { tool: string; args: Obj }>();

  /** The tools registered with the check, by name. */
  readonly #guarded = new Map<string, GuardedTool>();

  readonly #hint: boolean;

  readonly #peers: Peers;

  constructor(serverInfo: ConstructorParameters<typeof BaseMcpServer>[0], options: VouchServerOptions = {}, ...rest: unknown[]) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    super(serverInfo as any, ...(rest as []));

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
    this.#peers = new Peers(low, this.vouchGuard, options.peerCertificate);
    // What guardServer() on this server compares its own settings with.
    self.vouchSettings = { peerCertificate: options.peerCertificate };
    this.#hint = options.credentialHint !== false;
    if (this.#hint) tellAgents(low, this.#target, this.vouchGuard.policy);
    const original = (low._requestHandlers as Map<string, Handler>).get('tools/call');
    holdToolsCall(low, (handler) =>
      handler === original
        ? async (request: unknown, extra: unknown) => {
            const params = asObj(asObj(request)?.params);
            const tool = params?.name;
            if (asObj(extra) && typeof tool === 'string' && this.#guarded.has(tool)) {
              this.#sent.set(extra as object, { tool, args: asObj(params?.arguments) ?? {} });
            }
            return original!(request, extra);
          }
        : async (request: unknown) => {
            const raw = asObj(asObj(request)?.params)?.name;
            const tool = typeof raw === 'string' ? raw : '-';
            // eslint-disable-next-line no-console
            console.error(`DENY   -  ${tool}  -  ${REASON_NOT_PROTECTED}`);
            const decision: Decision = { allowed: false, reason: REASON_NOT_PROTECTED };
            return { content: [{ type: 'text', text: JSON.stringify(refusalPayload(decision, tool)) }], isError: true };
          },
    );
    this.#protectRegistry();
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

  /** True when `handler` is a body this server made for the tool `name`. */
  #isOwn(handler: unknown, name: string): boolean {
    return typeof handler === 'function' && this.#own.get(handler) === name;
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
        const handler = tool?.handler;
        if (!this.#isOwn(handler, name(tool))) refuse(tool);
        return baseExecute.executeToolHandler.call(self, { handler, inputSchema: tool.inputSchema }, args, extra);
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

    if (unprotected) {
      this.#guarded.delete(name);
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
      return (super.registerTool as any)(name, sdkConfig, warned);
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
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const guarded = this.#adopt(async (args: any, extra: any) => {
      const supplied = (args ?? {}) as Obj;
      const sent = asObj(extra) ? this.#sent.get(extra) : undefined;
      if (sent) this.#sent.delete(extra); // for one check, of the tool that was called
      const asSent = sent?.tool === name ? sent.args : undefined;
      const decision = await decide(guard, name, supplied, extra?._meta, target, peers.current(), { resource, amount }, asSent);
      if (!decision.allowed) throw new VouchRefusedError(decision, name);
      return cb(withoutCredential(supplied), extra);
    }, name);

    const published: Obj = { ...sdkConfig, inputSchema };
    const [entry, note] = toPublish(resource, amount);
    if (Object.keys(entry).length > 0) published._meta = { ...entry, ...asObj(sdkConfig._meta) };
    if (note && this.#hint) published.description = [sdkConfig.description, note].filter(Boolean).join('\n\n');
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const registered = (super.registerTool as any)(name, published, guarded);
    this.#guarded.set(name, { name, arguments: zodArguments(sdkConfig.inputSchema), resource, amount });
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

function ownCredential(tool: string): Decision {
  // eslint-disable-next-line no-console
  console.error(`DENY   -  ${tool}  -  ${REASON_NOT_PROTECTED} (${DETAIL_OWN_CREDENTIAL})`);
  return { allowed: false, reason: REASON_NOT_PROTECTED, detail: DETAIL_OWN_CREDENTIAL };
}

/** The input schema of one tool: a Zod shape or object, or a JSON Schema. */
async function schemaOf(server: Obj, low: Obj, name: string, extra: unknown): Promise<unknown> {
  const registry = asObj(server._registeredTools);
  if (registry) {
    const tool = Object.prototype.hasOwnProperty.call(registry, name) ? asObj(registry[name]) : undefined;
    return tool?.inputSchema;
  }
  const list = (low._requestHandlers as Map<string, Handler>).get('tools/list');
  if (!list) return undefined;
  let cursor: unknown;
  try {
    // A server lists its tools in pages. One that never stops is left at 100.
    for (let page = 0; page < 100; page++) {
      const params = cursor === undefined ? {} : { cursor };
      const listed = asObj(await list({ method: 'tools/list', params }, extra));
      const tools = Array.isArray(listed?.tools) ? (listed.tools as unknown[]) : [];
      const tool = tools.map(asObj).find((t) => t?.name === name);
      if (tool) return tool.inputSchema;
      cursor = listed?.nextCursor;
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
): Admit {
  const said = new Set<string>();
  return (original) => async (request: unknown, extra: unknown) => {
    const result = asObj(await original(request, extra));
    if (!result || !Array.isArray(result.tools)) return result;
    const tools = result.tools as Obj[];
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
        if (!note) return tool;
        const out: Obj = { ...tool };
        if (hint) out.description = [tool.description, note].filter(Boolean).join('\n\n');
        if (Object.keys(entry).length > 0) out._meta = { ...entry, ...asObj(tool._meta) };
        return out;
      }),
    };
  };
}

/** A policy without where it was read from. */
const unplaced = (policy: Policy) => ({ ...policy, source: '', file: '' });

/**
 * Guard an already-built server's tool dispatch.
 *
 * Works on the SDK's `McpServer` and its low-level `Server`: the `tools/call`
 * handler is gated, so every call to every tool, including tools and handlers
 * added later, is checked before the SDK runs anything. The credential comes
 * from `_meta` (or a `credential` argument, removed before the SDK sees the
 * arguments), and the call binds to the arguments exactly as the client sent
 * them. A tool with a `credential` argument of its own would never receive it:
 * a call that sends one beside the credential in `_meta` is refused before
 * anything is checked, with a detail that says what to change. Any other object
 * with a `callTool` method is guarded through that method. Calling it again on
 * the same server, or on `McpServer`, does nothing. With other settings than the
 * first time it is an error, since they would not count.
 *
 * `resource` says what calls act on, by tool name, so that a grant for `reports`
 * covers them: `{ read_report: 'reports/{path}' }`. `amount` names, by tool, the
 * argument that holds what a call spends. Agents read both in the server's tool
 * listing, and an argument a call leaves out counts with the tool's default.
 *
 * Prefer `McpServer` where you can: a wrapper someone has to remember to apply
 * is a wrapper someone will forget.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function guardServer<T extends object>(server: T, options: GuardServerOptions = {}): T {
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
        declares(await schemaOf(s, low, tool, extra), CREDENTIAL_ARG);
      const settings: Settings = settingsFor(tool);
      if (!own && (settings.resource !== undefined || settings.amount !== undefined)) {
        const fields = fieldsOf(await schemaOf(s, low, tool, extra));
        const listed = Object.keys(fields);
        const defaults = listed.map((name) => [name, defaultOf(fields[name])] as const);
        settings.defaults = Object.fromEntries(defaults.filter(([, value]) => value !== undefined));
        if (listed.length > 0) settings.unread = readByName(settings).filter((name) => !listed.includes(name));
      }
      const decision = own ? ownCredential(tool) : await decide(guard, tool, args, params._meta, target, peers.current(), settings);
      if (!decision.allowed) {
        return { content: [{ type: 'text', text: JSON.stringify(refusalPayload(decision, tool)) }], isError: true };
      }
      const passed = { ...(request as Obj), params: { ...params, arguments: withoutCredential(args) } };
      return original(passed, extra);
    }, published(resources, amounts, options.credentialHint !== false, guard.policy.trust.roots.length > 0));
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
