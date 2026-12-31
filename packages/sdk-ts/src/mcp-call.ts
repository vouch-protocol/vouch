/**
 * Call a tool on a guarded MCP server: signed, then sent, in one line.
 *
 * What is signed is what the server publishes for the tool in its listing, in
 * `_meta["com.vouch-protocol/intent"]`:
 *
 * - `{"resource": "customers/{id}"}`: the template, filled from the call's
 *   arguments the way the guard fills it.
 * - `{"arguments": "all"}`: the JSON form (JCS) of every argument, which is what
 *   a guarded tool checks by default.
 *
 * Either may say `"amount": "<argument>"`: the argument that holds what the call
 * spends. Nothing is guessed. When the server says nothing for the tool, or
 * says something unclear, or the arguments do not fit it, the call is not sent
 * and {@link CallNotSent} says why. A call is never sent unsigned.
 *
 * The target is the caller's, or the one the agent's grant is for. It is never
 * read from the server: a server could then ask for a credential that another
 * server accepts.
 *
 * Each call gets a credential of its own, valid for 60 seconds. On the 2.x line
 * of the MCP SDK a tool may ask for more input and expect the call again: each
 * round is signed afresh, just before it is sent, up to 3 rounds for one call.
 *
 * This module imports no MCP SDK: it takes a `Client` of either line by its
 * shape. Mirrors vouch/_mcp_call.py and vouch/_mcp_sign.py.
 */

import {
  CREDENTIAL_ARG,
  CREDENTIAL_META_KEY,
  INTENT_META_KEY,
  LIVE_PASS_META_KEY,
  SESSION_PROOF_META_KEY,
  callResource,
} from './guard/index';
import { helpFor } from './help';
import { canonicalizeToString } from './jcs';
import { callPostQuantum, cardResource, sessionPasses } from './job';
import { grantFor, grantedIntent, signChecked, signerWithout, type Under } from './operator-grant';
import { signsPostQuantum } from './pq-defaults';
import { isPrintableChar } from './pycompat';
import { checkResource, fillTemplate } from './template';
import type { SignOptions } from './types';
import type { VouchCredential } from './vc';

/** How long each credential stays valid, in seconds. One call needs only a moment. */
const VALID_SECONDS = 60;

/** The most pages of tools, and tools, read from one server. */
const MAX_PAGES = 200;
const MAX_TOOLS = 10_000;

/** The longest resource template signed for. */
const MAX_TEMPLATE = 4096;

/**
 * The most rounds one call may take, each signed with a credential of its own:
 * the call, and two more that answer the server's questions. At most one of
 * the later rounds may carry no answers (the server sent only a request state).
 */
const MAX_ROUNDS = 3;
const MAX_STATE_ONLY_ROUNDS = 1;

/** The keys a published intent may hold. `target` is an older form: it is compared, never used. */
const KEYS = ['version', 'resource', 'arguments', 'amount', 'target'];

type Obj = Record<string, unknown>;

/** An MCP `Client`, of `@modelcontextprotocol/sdk` 1.x or `@modelcontextprotocol/client` 2.x. */
export interface McpClient {
  listTools(params?: { cursor?: string }): Promise<{ tools: readonly unknown[]; nextCursor?: string }>;
  callTool(params: {
    name: string;
    arguments?: Record<string, unknown>;
    _meta?: Record<string, unknown>;
  }): Promise<unknown>;
}

/** Options for {@link callMcpTool}. */
export interface McpCallOptions {
  /**
   * The name the server's policy checks calls against, by default the server's
   * own name. Left out, it is the one the agent's grant is for.
   */
  target?: string;
  /**
   * The grant (or grant chain, root first) to sign under. Left out, it is the
   * one the agent holds (a helper's), else the one the environment variable
   * `VOUCH_GRANT` names, when there is one.
   */
  parentCredential?: VouchCredential | VouchCredential[];
  /**
   * Sign each call with the ML-DSA key too (default true, and false under a
   * job card, as `signCall` signs): two proofs, Ed25519 and ML-DSA. `false`
   * signs with the Ed25519 key alone. An agent with no ML-DSA key does not
   * send a call that needs it, and the refusal says how to add one.
   */
  postQuantum?: boolean;
}

/**
 * A call to a guarded MCP server was not sent, so the server never saw it. The
 * message says why, and what to do.
 *
 * @example
 * ```ts
 * import { CallNotSent } from '@vouch-protocol-official/sdk';
 *
 * const error = new CallNotSent('read_customer was not sent: say which server this is, with target');
 * console.log(error.name); // CallNotSent
 * ```
 */
export class CallNotSent extends Error {
  /** What to do next, in one or two plain sentences, when the table has help for it. */
  declare readonly help?: string;
  constructor(message: string) {
    super(message);
    this.name = 'CallNotSent';
    const help = helpFor(message);
    if (help !== undefined) this.help = help;
  }
}

/**
 * Sign one call to `tool` for exactly what the server publishes, and send it.
 *
 * Returns what the client's own `callTool` returns. A refusal by the server
 * comes back the same way, as a result with `isError`.
 *
 * @param agent who signs: an `AgentIdentity` or a `Signer`.
 * @param client a connected MCP `Client`, of the 1.x or the 2.x line.
 * @param tool the tool's name.
 * @param args the call's arguments, by name.
 * @throws CallNotSent the call was not sent: the server says nothing clear
 *   about what to sign for the tool, the arguments do not fit it, or the call is
 *   outside the grant. Or a later round was not sent, because the server asked
 *   for more rounds than one call may take.
 * @throws TypeError the tool, the arguments or the target is not of a usable kind.
 *
 * @example
 * ```ts
 * import { AgentIdentity, CallNotSent, callMcpTool } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * // Any connected MCP Client goes here. This one has a single tool, which says what to sign.
 * const client = {
 *   listTools: async () => ({
 *     tools: [{
 *       name: 'read_customer',
 *       inputSchema: { type: 'object', properties: { id: { type: 'number' } } },
 *       _meta: { 'com.vouch-protocol/intent': { resource: 'customers/{id}' } },
 *     }],
 *   }),
 *   callTool: async (params: { name: string }) => `called ${params.name}`,
 * };
 * console.log(await callMcpTool(agent, client, 'read_customer', { id: 1 }, { target: 'crm' })); // called read_customer
 * try {
 *   await callMcpTool(agent, client, 'read_customer', { id: '../staff/1' }, { target: 'crm' });
 * } catch (error) {
 *   console.log(error instanceof CallNotSent); // true
 * }
 * ```
 */
export async function callMcpTool<C extends McpClient>(
  agent: { sign(opts: SignOptions): Promise<VouchCredential> },
  client: C,
  tool: string,
  args: Record<string, unknown> = {},
  options: McpCallOptions = {},
): Promise<Awaited<ReturnType<C['callTool']>>> {
  if (typeof agent?.sign !== 'function') throw new TypeError('callMcpTool needs an agent that signs');
  if (typeof tool !== 'string' || !tool) {
    throw new TypeError('callMcpTool takes the tool\'s name as text, such as "read_customer"');
  }
  if (!isObj(args)) throw new TypeError('callMcpTool takes the arguments as an object');
  signsPostQuantum(options?.postQuantum); // a value of the wrong kind is the caller's mistake, not a refused call
  if (options?.target !== undefined && (typeof options.target !== 'string' || !options.target)) {
    throw new TypeError('target must be the target\'s name as text, such as "crm"');
  }
  const refuse = (why: string): never => {
    throw new CallNotSent(`${tool} was not sent: ${why}`);
  };

  // Everything below refuses before anything is sent.
  // The arguments are read first, once, so that nothing the caller changes later counts.
  const sent = asSent(args, refuse);
  const under = await grantFor(agent, options?.parentCredential, { action: tool, target: options?.target }).catch((e: unknown) => refuse(messageOf(e)));
  const target = options?.target ?? grantedTarget(under) ??
    refuse(
      'say which server this is, with target (the name its policy checks calls against, by default the server\'s own ' +
        'name). It is never read from the server, so that a credential for one server cannot be used at another',
    );
  if (typeof client?.listTools !== 'function' || typeof client?.callTool !== 'function') {
    refuse('callMcpTool takes a connected MCP Client');
  }
  const listed = await readListing(client, tool, refuse);
  if (listed.target !== undefined && listed.target !== target) {
    refuse(
      `the server says it checks calls for the target ${JSON.stringify(listed.target)}, and this call is for ` +
        `${JSON.stringify(target)}. Check target`,
    );
  }
  const intent = intentOf(tool, target, listed, JSON.parse(sent) as Obj, under, refuse);
  const postQuantum = callPostQuantum(options?.postQuantum, under.parent);

  /** One round's params, with a credential of its own. */
  const signed = async (round: number, more: Obj = {}): Promise<Parameters<McpClient['callTool']>[0]> => {
    let credential: VouchCredential;
    try {
      const request: SignOptions = { intent: intent as SignOptions['intent'], validSeconds: VALID_SECONDS, postQuantum };
      if (under.parent !== undefined) request.parentCredential = under.parent;
      credential = await signChecked(signerWithout(agent, under), request, under.parent);
    } catch (error) {
      throw new CallNotSent(
        `${round > 1 ? 'the next round of ' : ''}${tool} was not sent: it cannot be signed${under.words} (${messageOf(error)})`,
      );
    }
    // The arguments are read from the signed text each time, so nothing changes them in between.
    const meta: Obj = { [CREDENTIAL_META_KEY]: credential };
    // A server refuses a call that needs them and comes without.
    const passes = await sessionPasses(agent, credential).catch(() => undefined);
    if (passes?.livePass) meta[LIVE_PASS_META_KEY] = passes.livePass;
    if (passes?.sessionProof) meta[SESSION_PROOF_META_KEY] = passes.sessionProof;
    return { ...more, name: tool, arguments: JSON.parse(sent) as Obj, _meta: meta };
  };

  const line = secondLine(client, refuse);
  const result = line ? await inRounds(line, tool, signed) : await client.callTool(await signed(1));
  return result as Awaited<ReturnType<C['callTool']>>;
}

type Refuse = (why: string) => never;

const isObj = (value: unknown): value is Obj => value !== null && typeof value === 'object' && !Array.isArray(value);

const own = (value: object, key: string): boolean => Object.prototype.hasOwnProperty.call(value, key);

const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));

const quoted = (names: readonly string[]): string => names.map((name) => `'${name}'`).join(', ');

/** The target the grant is for, when it is for one. */
function grantedTarget(under: Under): string | undefined {
  const { target } = grantedIntent(under.parent);
  return typeof target === 'string' && target && !target.includes('*') ? target : undefined;
}

// -- the arguments -----------------------------------------------------------------

/** A whole number from 2**53 up whose shortest digits, which JSON writes, are not its value. */
function inexact(whole: number): boolean {
  return Math.abs(whole) >= 2 ** 53 && BigInt(String(whole)) !== BigInt(whole);
}

/**
 * The arguments as the JSON text that sends them. They are signed in this form,
 * and sent in it, so what is signed is what is sent. A value JSON would drop or
 * change without a word (NaN, a function, a Map) is refused. An argument that
 * is `undefined` was not given.
 */
function asSent(args: Obj, refuse: Refuse): string {
  if (own(args, CREDENTIAL_ARG)) {
    refuse(
      `it has an argument named '${CREDENTIAL_ARG}', which is where a guarded server reads a credential. The ` +
        "credential goes in the call's _meta by itself",
    );
  }
  const noForm = (what: string): never => refuse(`an argument has no JSON form (it holds ${what})`);
  let text = '';
  try {
    text = JSON.stringify(args, function check(this: unknown, key: string, value: unknown): unknown {
      const inList = Array.isArray(this);
      if (/\p{Surrogate}/u.test(key) || (typeof value === 'string' && /\p{Surrogate}/u.test(value))) {
        refuse('an argument holds half of a Unicode character (a lone surrogate), which cannot be sent');
      }
      if (typeof value === 'number') {
        if (!Number.isFinite(value)) noForm(String(value));
        // JSON.stringify writes a whole number below 1e21 with its shortest
        // digits, and one from 1e21 up reads back the same as its digits:
        // either way it has no exact reading outside the 64-bit range, in any
        // language. Inside the range, from 2**53 up, the shortest digits may
        // not be the value: 2**63 is written 9223372036854776000. Python and
        // the core refuse the same numbers.
        if (Number.isInteger(value) && (value >= 2 ** 64 || value < -(2 ** 63) || inexact(value))) {
          refuse(
            'an argument holds a whole number outside the 64-bit range, which has no exact JSON reading: write it as text',
          );
        }
      }
      if (typeof value === 'function' || typeof value === 'symbol' || typeof value === 'bigint') noForm(`a ${typeof value}`);
      if (value === undefined && inList) noForm('undefined in a list');
      if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
        const kind = Object.prototype.toString.call(value).slice(8, -1);
        if (kind !== 'Object') noForm(`a ${kind}`);
      }
      return value;
    });
  } catch (error) {
    if (error instanceof CallNotSent) throw error;
    refuse(`an argument has no JSON form (${messageOf(error)})`);
  }
  // A toJSON of the caller's own could make anything of the whole.
  const back: unknown = text === undefined ? undefined : JSON.parse(text);
  if (!isObj(back) || own(back, CREDENTIAL_ARG)) refuse('the arguments have no JSON form as an object');
  return text;
}

// -- what the server publishes --------------------------------------------------------

/** What a listing says to sign for one tool, once it is clear. */
interface Listed {
  template?: string;
  amount?: string;
  target?: string;
  /** The arguments the tool's input schema lists, the ones it needs, and the defaults of the rest. */
  names: ReadonlySet<string>;
  required: readonly string[];
  defaults: Obj;
}

interface Entry {
  /** What the server said, in one form, to tell whether it changed. */
  said: unknown;
  /** What it means, or why it is not clear. */
  read: Listed | string;
}

/** What each client's server said first for each tool. It stays for that client. */
const READ = new WeakMap<object, Map<string, Entry>>();

const CHANGED =
  'the server now says something else to sign for this tool than it said first in this session. Open a new session if ' +
  'the change is expected';
const TWICE = 'the server lists this tool twice, and says two different things about it';

/** What the server publishes for `tool`. Every page is read, and the first word on each tool counts. */
async function readListing(client: McpClient, tool: string, refuse: Refuse): Promise<Listed> {
  const known = READ.get(client) ?? new Map<string, Entry>();
  READ.set(client, known);
  if (!known.has(tool)) {
    for (const [name, entry] of await listing(client, refuse)) {
      const first = known.get(name);
      if (first === undefined) known.set(name, entry);
      else if (first.said !== entry.said) known.set(name, { said: first.said, read: CHANGED });
    }
  }
  const found = known.get(tool)?.read;
  if (found === undefined) return refuse(`the server lists no tool named '${tool}'`);
  return typeof found === 'string' ? refuse(found) : found;
}

async function listing(client: McpClient, refuse: Refuse): Promise<Map<string, Entry>> {
  const out = new Map<string, Entry>();
  const shownAs = new Map<string, unknown>();
  let cursor: string | undefined;
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const listed = await (cursor === undefined ? client.listTools() : client.listTools({ cursor }));
    for (const tool of Array.isArray(listed?.tools) ? (listed.tools as unknown[]) : []) {
      if (!isObj(tool) || typeof tool.name !== 'string') continue;
      const said = (isObj(tool._meta) ? tool._meta[INTENT_META_KEY] : undefined) ?? null;
      const shown = inOneForm([said, tool.inputSchema ?? null]);
      const before = out.get(tool.name);
      if (before === undefined) {
        out.set(tool.name, { said: inOneForm(said), read: readEntry(said, tool.inputSchema) });
        shownAs.set(tool.name, shown);
      } else if (shownAs.get(tool.name) !== shown) {
        out.set(tool.name, { said: before.said, read: TWICE });
      }
      if (out.size > MAX_TOOLS) refuse(`the server lists more than ${MAX_TOOLS} tools`);
    }
    cursor = listed?.nextCursor;
    if (typeof cursor !== 'string' || !cursor) return out;
  }
  return refuse(`the server lists its tools on more than ${MAX_PAGES} pages`);
}

/** `value` as text that two equal values share. One with no such text is like no other. */
function inOneForm(value: unknown): unknown {
  try {
    return canonicalizeToString(value);
  } catch {
    return {};
  }
}

/** What a tool's listing says, or the reason that it is not clear. */
function readEntry(said: unknown, schema: unknown): Listed | string {
  if (said === null) {
    return (
      'the server publishes nothing about what to sign for this tool, so it cannot be signed. Ask its owner to update ' +
      "the server's guard to the current Vouch Protocol, which publishes it for each guarded tool, and to give the " +
      "tool's resource and amount as a template and an argument name, which a client can read, in place of a function"
    );
  }
  if (!isObj(said)) return 'what the server publishes for this tool is not a JSON object';
  const unknown = Object.keys(said).filter((key) => !KEYS.includes(key)).sort();
  if (unknown.length > 0) {
    return `the server publishes ${quoted(unknown)} for this tool, which this release does not know. Update @vouch-protocol-official/sdk`;
  }
  if (own(said, 'version') && said.version !== 1) {
    return (
      `the server publishes version ${JSON.stringify(said.version)} of what to sign, and this release reads only version ` +
      '1. If the server is newer, update @vouch-protocol-official/sdk'
    );
  }
  const whole = isObj(schema) ? schema : {};
  const properties = isObj(whole.properties) ? whole.properties : {};
  const required = Array.isArray(whole.required) ? whole.required.filter((r): r is string => typeof r === 'string') : [];
  const names = new Set(Object.keys(properties));
  // The `credential` argument a guard adds, as text that may be left out, is the caller's credential.
  const credential = properties[CREDENTIAL_ARG];
  if (isObj(credential) && credential.type === 'string' && !required.includes(CREDENTIAL_ARG)) names.delete(CREDENTIAL_ARG);

  const { resource, amount, target } = said;
  if (own(said, 'resource') === own(said, 'arguments')) {
    return (
      'the server should publish either a resource template or that all the arguments are signed, and it publishes ' +
      (own(said, 'resource') ? 'both' : 'neither')
    );
  }
  if (own(said, 'arguments')) {
    if (said.arguments !== 'all') return `the server publishes arguments = ${JSON.stringify(said.arguments)}, and only "all" is known`;
  } else if (typeof resource !== 'string' || !resource || resource.length > MAX_TEMPLATE) {
    return `the server's resource template for this tool is not text of 1 to ${MAX_TEMPLATE} characters`;
  } else {
    try {
      checkResource(resource, '', (name) => names.has(name));
    } catch (error) {
      const why = messageOf(error).replace("tool '': ", '').replace('the resource template ', 'the template ');
      return `the server's resource template is unclear: ${why}`;
    }
    const problem = fixedTextProblem(resource);
    if (problem) return `the server's resource template is unclear: ${problem}`;
  }
  if (own(said, 'amount') && (typeof amount !== 'string' || !names.has(amount))) {
    return `the server says what a call spends is in ${JSON.stringify(amount)}, which is not one of the tool's arguments`;
  }
  if (own(said, 'target') && (typeof target !== 'string' || !target)) {
    return 'the server publishes a target for this tool that is not text';
  }
  const defaults = Object.entries(properties).flatMap(([name, field]): [string, unknown][] =>
    isObj(field) && field.default !== undefined && field.default !== null ? [[name, field.default]] : [],
  );
  return {
    template: resource as string | undefined,
    amount: amount as string | undefined,
    target: target as string | undefined,
    names,
    required,
    defaults: Object.fromEntries(defaults),
  };
}

/**
 * Why the template's own text, the part around its fields, cannot be signed as
 * it is: the same checks a value put in a field gets. Mirrors vouch/_mcp_sign.py.
 */
function fixedTextProblem(template: string): string | undefined {
  const pieces = template.split(/\{[A-Za-z_][A-Za-z0-9_]*\}/);
  const shown = JSON.stringify(template.length > 57 ? `${template.slice(0, 57)}...` : template);
  if (pieces.some((piece) => piece.includes('*'))) {
    return `the template ${shown} has '*' in its own text, which a rule reads as a pattern for many names`;
  }
  for (const piece of pieces) {
    let what: string;
    if (![...piece].every(isPrintableChar)) {
      what =
        'has a character in its own text that cannot be seen (a control character, a line break or an invisible ' +
        'mark), so it may not be read as it looks';
    } else if (piece.normalize('NFC') !== piece) {
      what =
        'writes a letter and its accent as two characters in its own text. Unicode also writes them as one (NFC), ' +
        'so the same word could be two different texts';
    } else if (piece.normalize('NFKC') !== piece) {
      what =
        'has a character in its own text that Unicode reads as another one (such as a full-width / or . or a ' +
        'ligature), so it may be read as something else';
    } else {
      continue;
    }
    return `the template ${shown} ${what}`;
  }
  return undefined;
}

// -- what to sign -------------------------------------------------------------------

const FIELD = /\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

/** The intent of the call, once it fits what the server publishes for the tool exactly. */
function intentOf(tool: string, target: string, listed: Listed, sent: Obj, under: Under, refuse: Refuse): Obj {
  const missing = listed.required.filter((name) => !own(sent, name));
  if (missing.length > 0) refuse(`the tool needs ${quoted(missing)}, which this call leaves out`);

  // The server fills an argument the call leaves out with its default.
  const values: Obj = { ...listed.defaults, ...sent };
  const intent: Obj = { action: tool, target };
  // Under a job card, a call signs its own arguments, as sent:
  // job:<card id>/sha256:<hex of their JCS>. The guard counts the call on them.
  let underCard: string | undefined;
  try {
    underCard = cardResource(under.parent, tool, target, sent);
  } catch (error) {
    refuse(messageOf(error));
  }
  if (underCard !== undefined) intent.resource = underCard;
  else if (listed.template === undefined) intent.resource = callResource(sent);
  else {
    checkValues(listed.template, listed.names, values, sent, refuse);
    try {
      intent.resource = fillTemplate(listed.template, values);
    } catch (error) {
      refuse(messageOf(error));
    }
  }

  if (listed.amount !== undefined) {
    if (!own(values, listed.amount)) refuse(`the server says what a call spends is in '${listed.amount}'; pass it`);
    const spends = values[listed.amount];
    if (typeof spends !== 'number' || spends < 0) {
      refuse(`amount must be a finite number of zero or more, not ${JSON.stringify(spends)}`);
    }
    if ((spends as number) > Number.MAX_SAFE_INTEGER) refuse(`amount must be at most ${Number.MAX_SAFE_INTEGER}, not ${spends}`);
    intent.amount = spends;
  } else {
    const { policy } = grantedIntent(under.parent);
    if (isObj(policy) && policy.maxSpend !== undefined && policy.maxSpend !== null) {
      refuse(
        'the grant caps what each call spends, and the server does not say which argument of this tool holds the amount',
      );
    }
  }
  return intent;
}

/** Refuse arguments a template would not cover, or that would not be read as they look. */
function checkValues(template: string, names: ReadonlySet<string>, values: Obj, sent: Obj, refuse: Refuse): void {
  const extra = Object.keys(sent).filter((name) => !names.has(name)).sort();
  if (extra.length > 0) {
    refuse(`the tool does not take ${quoted(extra)}. With a resource template, every argument must be one the tool lists`);
  }
  const fields = [...template.matchAll(FIELD)].map((match) => match[1]);
  if (fields.length === 0 && Object.keys(sent).length > 0) {
    refuse(
      "the server's resource template for this tool names none of the call's arguments, so a credential for it would " +
        'cover any arguments',
    );
  }
  for (const field of fields) {
    const value = own(values, field) ? values[field] : undefined;
    if (value === undefined || value === null) {
      refuse(`the server's resource template ${JSON.stringify(template)} needs the argument '${field}'; pass it`);
    }
    if (typeof value !== 'string') continue; // a number, true and false are plain text in JSON
    if (/[\p{C}\p{Z}]/u.test(value.replace(/ /g, ''))) {
      refuse(
        `{${field}} holds a character that cannot be seen (a control character, a line break or an invisible mark), so ` +
          'it may not be read as it looks',
      );
    }
    if (value.normalize('NFC') !== value) {
      refuse(
        `{${field}} holds a letter and its accent written as two characters (such as e and a separate accent mark), ` +
          'which Unicode also writes as one, so the same word could be two different texts. Write each accented letter ' +
          'as one character (Unicode NFC)',
      );
    }
    if (value.normalize('NFKC') !== value) {
      refuse(
        `{${field}} holds a character that Unicode reads as another one (such as a full-width / or . or a ligature), so ` +
          'it may be read as something else. Write it with the usual characters',
      );
    }
  }
}

// -- the 2.x line: a call in rounds -----------------------------------------------------

/** What a 2.x client gives beside its public methods: its own way to answer what a tool asks for. */
interface SecondLine {
  callTool(params: Obj, options: Obj): Promise<unknown>;
  _wireCodec(): unknown;
  _resolveNonCompleteResult(decoded: Obj, flow: Obj): Promise<unknown>;
}

/** The client as a 2.x one, or undefined on the 1.x line, where a call has one round. */
function secondLine(client: McpClient, refuse: Refuse): SecondLine | undefined {
  const c = client as unknown as Partial<Record<keyof SecondLine | 'getProtocolEra', unknown>>;
  if (typeof c.getProtocolEra !== 'function') return undefined;
  if (typeof c._wireCodec !== 'function' || typeof c._resolveNonCompleteResult !== 'function') {
    // Said before anything is sent, so that no call is left half done.
    refuse(
      'on this MCP release a tool may ask for more input during a call, and this release of ' +
        '@vouch-protocol-official/sdk cannot sign the rounds that answer it. Update @vouch-protocol-official/sdk, or use ' +
        'the 1.x line of the MCP SDK',
    );
  }
  return client as unknown as SecondLine;
}

/** Send the call, and each round the tool asks for, each with a credential of its own. */
async function inRounds(
  client: SecondLine,
  tool: string,
  signed: (round: number, more?: Obj) => Promise<Obj>,
): Promise<unknown> {
  let rounds = 0;
  let stateOnly = 0;
  const send = async (more: Obj, options: Obj): Promise<unknown> => {
    const { inputResponses, requestState } = more;
    rounds += 1;
    if (rounds > 1 && !(isObj(inputResponses) && Object.keys(inputResponses).length > 0)) stateOnly += 1;
    if (rounds > MAX_ROUNDS || stateOnly > MAX_STATE_ONLY_ROUNDS) {
      throw new CallNotSent(
        `the next round of ${tool} was not sent: the server asked for more rounds than one call may take (${MAX_ROUNDS} in ` +
          `all, and at most ${MAX_STATE_ONLY_ROUNDS} with nothing to answer), so it gets no more credentials. The rounds ` +
          'before were sent',
      );
    }
    const answers = {
      ...(inputResponses === undefined ? {} : { inputResponses }),
      ...(requestState === undefined ? {} : { requestState }),
    };
    // The answer to a question comes back here, so that the next round is signed here too.
    return client.callTool(await signed(rounds, answers), { ...options, allowInputRequired: true });
  };
  const flowStartedAt = Date.now();
  const first = await send({}, {});
  if (!isObj(first) || first.resultType !== 'input_required') return first;
  // The client's own code answers the questions and paces the rounds. Its own limit counts too, when it is lower.
  return client._resolveNonCompleteResult(
    { kind: 'input_required', inputRequests: first.inputRequests ?? {}, requestState: first.requestState },
    {
      codec: client._wireCodec(),
      request: { method: 'tools/call', params: { name: tool } },
      options: {},
      flowStartedAt,
      retry: send,
    },
  );
}
