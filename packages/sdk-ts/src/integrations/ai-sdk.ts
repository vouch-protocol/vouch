/**
 * Vouch Protocol for the Vercel AI SDK (`ai` package, versions 5 and later).
 *
 * `signAiSdkTools(tools, options)` takes the tools you hand to
 * `generateText` / `streamText` (a record of `tool({...})` objects) and
 * returns the same record with each `execute` signed: before a tool runs, the
 * call is signed as a Vouch Credential naming the tool (action), a target and
 * the call's resource. With an `AgentIdentity` or a `Signer` as the signer,
 * that credential carries two proofs, Ed25519 and ML-DSA. Under a grant
 * (`parentCredential`), a call outside the grant is not run. Pass a helper made
 * with `agent.helper()` as the signer, and each call is signed under the job
 * card it holds, with the Ed25519 proof alone.
 *
 * ```ts
 * import { generateText, tool } from 'ai';
 * import { AgentIdentity, signAiSdkTools } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create();
 * const tools = signAiSdkTools({ getWeather }, { signer: agent, target: 'weather-api' });
 * await generateText({ model, tools, prompt: 'Weather in Paris?' });
 * ```
 *
 * The module never imports `ai`: it wraps the tool objects by shape, so the
 * SDK stays an optional peer dependency.
 */

import { REFUSAL_CODES, codeFor, helpFor, isTableText, type RefusalCode } from '../help';
import { COUNTED, callResource } from '../guard/engine';
import { Under, cardIdOf, deepFreeze, grantFor, grantedIntent, signChecked } from '../operator-grant';
import { fillTemplate } from '../template';
import type { SignOptions, VouchCredential } from '../types';
import { refuseRenamed } from '../renamed';
import type { Decision, Guard } from '../guard/engine';
import { callPostQuantum, cardResource, sessionPasses } from '../job';
import { signsPostQuantum } from '../pq-defaults';

/** Anything that signs an intent: an `AgentIdentity` or a `Signer`. */
export interface IntentSigner {
  sign(opts: SignOptions): Promise<VouchCredential>;
}

/**
 * An intent field: a fixed string, a template such as `'calendar:{user}'`
 * filled from the call's input, or a function of the input.
 */
export type AiSdkIntentField = string | ((input: Record<string, unknown>) => string);

export interface AiSdkSignOptions {
  /** Who signs each call. */
  signer: IntentSigner;
  /**
   * The grant (or grant chain, root first) every call is signed under. A call
   * outside it is not run. Default: the grant `signer` holds (a helper's),
   * else the one the environment variable `VOUCH_GRANT` names, when there is
   * one. This option has the same name in every Vouch Protocol SDK.
   */
  parentCredential?: unknown;
  /** The intent's action. Default: the tool's name in the record. */
  action?: string | ((toolName: string) => string);
  /** Default: the granted target under `parentCredential`, else `'ai-sdk:tool'`. */
  target?: AiSdkIntentField;
  /**
   * Default: the JCS of the call's input, which a Vouch Protocol guard
   * compares by default. Under a grant that narrows the resource, pass a
   * template that names the input fields, for example `'calendar:{user}'`. Not
   * used under a job card, where a call is signed for the hash of its input.
   */
  resource?: AiSdkIntentField;
  /**
   * What the call spends (`intent.amount`, capped by a grant's `maxSpend`):
   * the name of the input field that holds it, or a function of the input.
   * Required under a grant that caps spend.
   */
  amount?: string | ((input: Record<string, unknown>) => unknown);
  /** How long each call's credential stays valid, in seconds. */
  validSeconds?: number;
  /**
   * Sign each call with the ML-DSA key too (default true, and false for a
   * helper under its job card, as `signCall` signs): two proofs, Ed25519 and ML-DSA. `false`
   * signs with the Ed25519 key alone. A signer with no ML-DSA key does not run
   * a call that needs it, and the refusal says how to add one.
   */
  postQuantum?: boolean;
  /**
   * A guard that checks each call under a job card right here, after it is
   * signed and given to `onSigned` and before the tool runs, so the card's
   * limits hold for a tool in this process. A call it refuses is a refused
   * call like any other, with the guard's `code`. A call that was let through
   * stays counted when the tool then fails. Leave it out for a tool that sends
   * the credential to a server with a guard of its own: a second check would
   * refuse the call or count it twice.
   */
  guard?: Guard;
  /** Receives each credential, with the tool's name. */
  onSigned?: (credential: VouchCredential, toolName: string) => void;
  /**
   * What a refused call does. `'answer'` (the default): the tool does not run
   * and its result is the refusal text, so the model sees why and the run
   * goes on. `'throw'`: `execute` throws `AiSdkSigningRefused`.
   */
  onRefused?: 'answer' | 'throw';
}

/** A call that could not be signed, and so did not run. */
export class AiSdkSigningRefused extends Error {
  readonly toolName: string;
  /** What to do next, in one or two plain sentences, when the table has help for the refusal. The message is unchanged. */
  declare readonly help?: string;
  /** One fixed word for the refusal, when the grant does not allow the call (see `REFUSAL_CODES`). */
  declare readonly code?: RefusalCode;
  /**
   * `code` is the code of the reason inside the message, and `null` means the refusal has no code. Left out, or not a
   * word from `REFUSAL_CODES`: the code the message itself has in the table.
   */
  constructor(toolName: string, message: string, code?: RefusalCode | null, said?: string) {
    super(message);
    this.name = 'AiSdkSigningRefused';
    this.toolName = toolName;
    const help = said ?? helpFor(message);
    if (help !== undefined) this.help = help;
    const listed = typeof code === 'string' && (REFUSAL_CODES as readonly string[]).includes(code);
    const found = code === null ? undefined : listed ? code : codeFor(message);
    if (found !== undefined) this.code = found;
  }
}

/** The text a refused call answers the model with. */
export function aiSdkRefusalText(error: Error): string {
  const said = `Refused by Vouch Protocol, so the tool did not run: ${error.message}`;
  // An error's own help is repeated only when it is the table's fixed text.
  const known = (error as { help?: unknown }).help;
  const help = isTableText(known) ? (known as string) : helpFor(error.message);
  // The help sentence goes last, so the model reads what to do next.
  return help === undefined ? said : `${said} ${help}`;
}

const SIGNED = Symbol.for('vouch-protocol.ai-sdk.signed');

function field(spec: AiSdkIntentField | undefined, input: Record<string, unknown>): string | undefined {
  if (spec === undefined) return undefined;
  if (typeof spec === 'function') {
    const value = spec({ ...input });
    if (typeof value !== 'string' || value.length === 0) {
      throw new Error('a target or resource function must return a non-empty string');
    }
    return value;
  }
  return fillTemplate(spec, input);
}

function checkAmount(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new Error(`amount must be a finite number of zero or more, not ${JSON.stringify(value) ?? String(value)}`);
  }
  if (value > Number.MAX_SAFE_INTEGER) throw new Error(`amount must be at most ${Number.MAX_SAFE_INTEGER}, not ${value}`);
  return value;
}

function callAmount(
  spec: AiSdkSignOptions['amount'],
  input: Record<string, unknown>,
  parent: unknown,
): number | undefined {
  if (spec === undefined) {
    const policy = grantedIntent(parent).policy as Record<string, unknown> | undefined;
    if (policy && typeof policy === 'object' && policy.maxSpend !== undefined) {
      throw new Error(
        'the grant caps spend (maxSpend), so each call must state its amount: pass amount (the input field that holds it, or a function of the input)',
      );
    }
    return undefined;
  }
  if (typeof spec === 'function') return checkAmount(spec({ ...input }));
  if (!Object.prototype.hasOwnProperty.call(input, spec)) {
    throw new Error(`amount '${spec}' names a field this call does not pass`);
  }
  return checkAmount(input[spec]);
}

/**
 * A frozen copy of a tool's input, each value read once. The AI SDK and Mastra
 * hand a tool plain values parsed from the model's JSON, which copy as they
 * are.
 *
 * @throws Error the input holds a value that is not plain JSON: a function, a
 *   class instance, a URL, a Date, a Map or Set, a typed array, a number that
 *   is not finite, or a value inside itself. Freezing would not keep such a
 *   value from changing, and the call could not be signed as the tool gets it.
 */
function inputCopy(input: unknown): unknown {
  const inside = new Set<object>();
  const copy = (value: unknown, at: string): unknown => {
    if (value === null || value === undefined || typeof value === 'string' || typeof value === 'boolean') {
      return value;
    }
    if (typeof value === 'number') {
      if (!Number.isFinite(value)) throw notPlain(at, `the number ${value}`);
      return value;
    }
    if (typeof value !== 'object') throw notPlain(at, `a ${typeof value}`);
    const proto = Object.getPrototypeOf(value);
    const list = Array.isArray(value);
    if (list ? proto !== Array.prototype : proto !== Object.prototype && proto !== null) {
      throw notPlain(at, kindOf(proto), proto === Date.prototype ? DATE_FIX : undefined);
    }
    if (inside.has(value)) throw notPlain(at, 'a value it is inside');
    inside.add(value);
    let out: unknown;
    if (list) {
      const items = value as unknown[];
      const length = items.length;
      const copied: unknown[] = [];
      for (let i = 0; i < length; i += 1) copied.push(copy(items[i], `${at}[${i}]`));
      out = copied;
    } else {
      const fields: Record<string, unknown> = Object.create(proto);
      for (const key of Object.keys(value)) {
        const inner = copy((value as Record<string, unknown>)[key], fieldPath(at, key));
        Object.defineProperty(fields, key, { value: inner, enumerable: true, writable: true, configurable: true });
      }
      out = fields;
    }
    inside.delete(value);
    return out;
  };
  let copied: unknown;
  try {
    copied = copy(input, 'input');
  } catch (error) {
    if (error instanceof NotPlainInput) throw error;
    throw new Error(`the tool input cannot be copied (${(error as Error).message})`);
  }
  return deepFreeze(copied);
}

/** A tool input that is not plain JSON values. */
class NotPlainInput extends Error {}

/** What to do about a Date in a tool input. */
const DATE_FIX =
  'keep that field a string in the schema (such as z.string().datetime()) and make the Date inside the tool';

function notPlain(at: string, what: string, fix?: string): NotPlainInput {
  const where = at.length > 100 ? `${at.slice(0, 97)}...` : at;
  return new NotPlainInput(
    `${where} is ${what}, and a tool input must be plain JSON values` +
      (fix ? `: ${fix}` : ' (a schema transform that makes a class or a URL cannot be signed as is)'),
  );
}

/** What a value with prototype `proto` is, for a message: "a Map object", say. */
function kindOf(proto: unknown): string {
  const made = proto ? Object.getOwnPropertyDescriptor(proto, 'constructor')?.value : undefined;
  const name = typeof made === 'function' && typeof made.name === 'string' ? made.name : '';
  return /^[A-Za-z_$][\w$]{0,40}$/.test(name) ? `a ${name} object` : 'an object of its own kind';
}

/** `at` and then the field `key`: `input.id`, or `input["two words"]`. */
function fieldPath(at: string, key: string): string {
  return /^[A-Za-z_$][\w$]*$/.test(key) ? `${at}.${key}` : `${at}[${JSON.stringify(key)}]`;
}

function plainInput(input: unknown): Record<string, unknown> {
  return input && typeof input === 'object' && !Array.isArray(input) ? (input as Record<string, unknown>) : {};
}

/**
 * Sign every tool in an AI SDK tool record. Returns a new record; the tools
 * you passed are left as they are. A tool with no `execute` (one the client
 * runs, or a provider tool) is passed through, since nothing runs here.
 *
 * Each call is signed from one frozen copy of its input, and the tool gets
 * that same copy. The input must be plain JSON values: one that holds a class
 * instance, a URL, a Date, a Map or Set, a typed array or a function is
 * refused, and the tool does not run.
 *
 * Each call's credential carries two proofs, Ed25519 and ML-DSA, when the
 * signer is an `AgentIdentity` or a `Signer`, and the Ed25519 proof alone
 * for a helper made with `agent.helper()` under its job card.
 *
 * @throws TypeError the record or an entry is not a tool object, no signer
 *   is given, or `parentCredential` and `parent` are both given.
 */
export function signAiSdkTools<T extends Record<string, unknown>>(tools: T, options: AiSdkSignOptions): T {
  return signToolRecord(tools, options, 'ai-sdk:tool');
}

/** What a call is signed for when neither the options nor the grant say. */
export interface CallDefaults {
  target?: (input: Record<string, unknown>) => string | undefined;
  resource?: (input: Record<string, unknown>, action: string) => string;
}

/** {@link signAiSdkTools}, with the target a call has when nothing else names one. */
export function signToolRecord<T extends Record<string, unknown>>(
  tools: T,
  options: AiSdkSignOptions,
  defaultTarget: string,
  defaults: CallDefaults = {},
): T {
  if (!tools || typeof tools !== 'object' || Array.isArray(tools)) {
    throw new TypeError('signAiSdkTools takes the record of tools you pass to generateText or streamText');
  }
  if (!options || !options.signer || typeof options.signer.sign !== 'function') {
    throw new TypeError('signAiSdkTools needs a signer (an AgentIdentity or a Signer)');
  }
  refuseRenamed(options, { parent: 'parentCredential' });
  if (options.onRefused !== undefined && options.onRefused !== 'answer' && options.onRefused !== 'throw') {
    throw new TypeError("onRefused is 'answer' or 'throw'");
  }
  // Checked once, when the tools are wrapped: a bad value is the caller's mistake, not a refused call.
  signsPostQuantum(options.postQuantum);
  if (options.guard !== undefined && typeof options.guard?.checkCall !== 'function') {
    throw new TypeError('guard must be a Guard');
  }
  const out: Record<string, unknown> = {};
  for (const [name, entry] of Object.entries(tools)) {
    if (!entry || typeof entry !== 'object') {
      throw new TypeError(`signAiSdkTools cannot sign ${name}: it is not a tool object`);
    }
    const original = (entry as { execute?: unknown }).execute;
    if (typeof original !== 'function') {
      out[name] = entry;
      continue;
    }
    if ((original as unknown as Record<symbol, unknown>)[SIGNED]) {
      throw new TypeError(`${name} is signed already; pass the tool before it was signed`);
    }
    const execute = async (given: unknown, callOptions?: Record<string, unknown>): Promise<unknown> => {
      let credential: VouchCredential;
      let under: Under | undefined;
      let input: unknown;
      // Only the grant check's and the signer's own words give a code. Words
      // from the caller's own target, resource or amount functions never do.
      let fromCheck = false;
      try {
        // One frozen copy of the input, read once: the call is signed from
        // it and the tool gets it, so nothing that changes the input later
        // (a getter, or code that runs while the signer works) reaches one
        // and not the other.
        input = inputCopy(given);
        const action = typeof options.action === 'function' ? options.action(name) : options.action ?? name;
        fromCheck = true;
        under = await grantFor(options.signer, options.parentCredential);
        fromCheck = false;
        const request = callRequest(action, input, options, under.parent, defaultTarget, defaults);
        fromCheck = true;
        // Only a credential for this very call lets the tool run: never
        // nothing, nor one the signer made for another call or gave before.
        // The tool and onSigned get the one frozen copy the check read.
        credential = deepFreeze(await signChecked(options.signer, request, under.parent));
      } catch (error) {
        const why = (error as Error).message;
        const hint =
          under?.parent && options.resource === undefined && cardIdOf(under.parent) === undefined ? resourceHint(under.parent, input) : '';
        const refused = new AiSdkSigningRefused(
          name,
          `${name} was not run: ${under ? `it cannot be signed${under.words} (${why})${hint}${under.hint}` : why}`,
          fromCheck ? codeFor(why) : null,
        );
        if (options.onRefused === 'throw') throw refused;
        return aiSdkRefusalText(refused);
      }
      options.onSigned?.(credential, name);
      const outside = countedCalls.get(callOptions?.vouchCredential as object);
      const { action: signedFor, resource } = credential.credentialSubject.intent as { action: string; resource: string };
      // What is around this tool signed the same call, and its guard counted it:
      // no job counter counts it twice.
      // A call that comes back to a tool it went through is a new one.
      const same =
        outside !== undefined && outside.action === signedFor && outside.resource === resource && !outside.through.has(execute);
      if (same) countedCalls.delete(callOptions?.vouchCredential as object);
      const counters = new Set(same ? outside.counters : []);
      const through = new Set(same ? outside.through : []).add(execute);
      if (options.guard !== undefined) {
        const refused = await guardRefusal(options.guard, options.signer, name, credential, input, entry, counters, same);
        if (refused !== undefined) {
          if (options.onRefused === 'throw') throw refused;
          return aiSdkRefusalText(refused);
        }
        countedCalls.set(credential, { action: signedFor, resource, counters, through });
      }
      try {
        return await (original as (i: unknown, o: unknown) => unknown).call(entry, input, {
          ...(callOptions ?? {}),
          vouchCredential: credential,
        });
      } catch (error) {
        if (options.guard !== undefined) sayItCounted(name, error);
        throw error;
      } finally {
        countedCalls.delete(credential);
      }
    };
    Object.defineProperty(execute, SIGNED, { value: true });
    out[name] = { ...(entry as Record<string, unknown>), execute };
  }
  return out as T;
}

/**
 * The calls a guard counted, by their credential, while their tool runs. A
 * tool that is signed inside gets that very object as `vouchCredential`.
 */
const countedCalls = new WeakMap<object, { action: string; resource: string; counters: Set<unknown>; through: Set<unknown> }>();

/**
 * Why `guard` does not let a signed call run, or undefined when it does.
 * `counters` are the job counters that counted this call already, and `counted`
 * says that a guard around this tool let it through.
 */
async function guardRefusal(
  guard: Guard,
  signer: IntentSigner,
  name: string,
  credential: VouchCredential,
  input: unknown,
  tool: object,
  counters: Set<unknown>,
  counted: boolean,
): Promise<AiSdkSigningRefused | undefined> {
  const still = counted ? '. Another guard let it through first, so the call still counts' : '';
  const { action, resource } = credential.credentialSubject.intent as { action: string; resource: string };
  if (!/^job:[^/]+\//.test(resource)) {
    return new AiSdkSigningRefused(
      name,
      `${name} was not run: guard checks calls under a job card, and this call is under none`,
      null,
    );
  }
  let decision: Decision;
  try {
    decision = await guard.checkCall(
      { action, arguments: plainInput(input), credential },
      { ...(await whatItTakes(tool)), ...(await sessionPasses(signer, credential)), [COUNTED]: counters },
    );
  } catch {
    return new AiSdkSigningRefused(name, `${name} was not run: the guard could not check it${still}`, null);
  }
  if (typeof decision?.allowed !== 'boolean') {
    return new AiSdkSigningRefused(name, `${name} was not run: the guard gave no decision${still}`, null);
  }
  if (decision.allowed) return undefined;
  const why = decision.detail ? `${decision.reason} (${decision.detail})` : `${decision.reason}`;
  return new AiSdkSigningRefused(
    name,
    `${name} was not run: the guard refused it: ${why}${still}`,
    (decision.code as RefusalCode | undefined) ?? null,
    decision.help,
  );
}

/**
 * `takes` and `takesAny` of the guard's call, from the tool's input schema: a
 * Zod object, a JSON Schema (`jsonSchema({...})`, as MCP tools have), or
 * another validator that gives one. A schema that names no arguments takes
 * none. One that says it takes others too, or that is not known, takes any.
 */
async function whatItTakes(tool: object): Promise<{ takes: string[]; takesAny: boolean }> {
  const { inputSchema, parameters } = tool as { inputSchema?: unknown; parameters?: unknown };
  let given: unknown = inputSchema ?? parameters;
  // The AI SDK takes a function that gives the schema too.
  if (typeof given === 'function' && !('~standard' in given)) given = given();
  const held = given as SchemaLike | undefined;
  const zod = held?._zod?.def ?? held?._def;
  if (zod) {
    const shape = typeof held?.shape === 'function' ? (held.shape as () => object)() : held?.shape;
    // passthrough() or catchall() in Zod 3, loose() or catchall() in Zod 4.
    const rest = zod.catchall?._zod?.def.type ?? zod.catchall?._def?.typeName;
    const keeps = zod.unknownKeys === 'passthrough' || (rest !== undefined && rest !== 'never' && rest !== 'ZodNever');
    return { takes: Object.keys(shape ?? {}), takesAny: !shape || keeps };
  }
  const schema = (await ((held?.jsonSchema ?? held?.['~standard']?.jsonSchema?.output?.({ target: 'draft-07' }) ?? held) as unknown)) as
    | Record<string, unknown>
    | undefined;
  const known = schema !== undefined && schema !== null && ('type' in schema || 'properties' in schema);
  const more = ['additionalProperties', 'patternProperties', '$ref', 'allOf', 'anyOf', 'oneOf'];
  return {
    takes: Object.keys((known && schema.properties) || {}),
    // {} as additionalProperties takes anything, as true does.
    takesAny: !known || more.some((key) => schema[key] !== undefined && schema[key] !== false),
  };
}

/** What is read of a tool's schema: Zod 3 and 4, the AI SDK's own, and Standard JSON Schema. */
interface SchemaLike {
  _zod?: { def: ZodDef };
  _def?: ZodDef;
  shape?: unknown;
  jsonSchema?: unknown;
  '~standard'?: { jsonSchema?: { output?: (options: { target: string }) => unknown } };
}
interface ZodDef {
  type?: string;
  typeName?: string;
  unknownKeys?: string;
  catchall?: SchemaLike;
}

/** A tool that fails after the guard counted its call: its error says that the call still counts. */
function sayItCounted(name: string, error: unknown): void {
  const said = `${name} was let through under its job card before it failed, so the call still counts.`;
  console.warn(`Vouch Protocol: ${said}`);
  if (error instanceof Error && Object.isExtensible(error)) Object.assign(error, { vouchNote: said });
}

/**
 * For a refusal under a grant of a tool that does not say what it acts on:
 * what to write, from the granted resource and the call's own input.
 */
function resourceHint(parent: unknown, rawInput: unknown): string {
  const granted = grantedIntent(parent).resource;
  const input = Object.entries(plainInput(rawInput));
  const plain = ['string', 'number'].flatMap((kind) => input.filter(([, value]) => typeof value === kind));
  let example = "'invoices/{invoiceId}'";
  if (typeof granted === 'string' && !/[{\p{C}]/u.test(granted) && plain.length) {
    const base = granted.replace(/\/+$/, '');
    const whole = plain.find(([, value]) => String(value).startsWith(`${base}/`));
    example = whole ? `'{${whole[0]}}'` : `'${base}/{${plain[0][0]}}'`;
  }
  return `. Pass resource (for example ${example}) to say which resource this call acts on`;
}

/** What a call is signed for: built from its input and the caller's own target, resource and amount functions. */
function callRequest(
  action: string,
  rawInput: unknown,
  options: AiSdkSignOptions,
  parent: unknown,
  defaultTarget: string,
  defaults: CallDefaults,
): SignOptions {
  const input = plainInput(rawInput);
  const granted = grantedIntent(parent);
  const target =
    field(options.target, input) ??
    (typeof granted.target === 'string' ? granted.target : undefined) ??
    defaults.target?.(input) ??
    defaultTarget;
  if (cardIdOf(parent) !== undefined && rawInput !== undefined && rawInput !== null && input !== rawInput) {
    throw new Error('a call under a job card takes its arguments by name');
  }
  const resource =
    cardResource(parent, action, target, input) ??
    field(options.resource, input) ??
    defaults.resource?.(input, action) ??
    callResource(input);
  const intent: Record<string, unknown> = { action, target, resource };
  const amount = callAmount(options.amount, input, parent);
  if (amount !== undefined) intent.amount = amount;
  const request: SignOptions = { intent: intent as SignOptions['intent'] };
  if (parent !== undefined) request.parentCredential = parent as SignOptions['parentCredential'];
  if (options.validSeconds !== undefined) request.validSeconds = options.validSeconds;
  request.postQuantum = callPostQuantum(options.postQuantum, parent, options.signer);
  return request;
}
