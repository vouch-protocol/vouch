/**
 * Vouch Protocol for the Vercel AI SDK (`ai` package, versions 5 and later).
 *
 * `signAiSdkTools(tools, options)` takes the tools you hand to
 * `generateText` / `streamText` (a record of `tool({...})` objects) and
 * returns the same record with each `execute` signed: before a tool runs, the
 * call is signed as a Vouch Credential naming the tool (action), a target and
 * the call's resource. Under a grant (`parent`), a call outside the grant is
 * not run.
 *
 * ```ts
 * import { generateText, tool } from 'ai';
 * import { Agent, signAiSdkTools } from '@vouch-protocol-official/sdk';
 *
 * const agent = await Agent.create();
 * const tools = signAiSdkTools({ getWeather }, { signer: agent, target: 'weather-api' });
 * await generateText({ model, tools, prompt: 'Weather in Paris?' });
 * ```
 *
 * The module never imports `ai`: it wraps the tool objects by shape, so the
 * SDK stays an optional peer dependency.
 */

import { callResource } from '../guard/engine';
import type { SignOptions, VouchCredential } from '../types';

/** Anything that signs an intent: an `Agent` or a `Signer`. */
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
   * outside it is not run.
   */
  parent?: unknown;
  /** The intent's action. Default: the tool's name in the record. */
  action?: string | ((toolName: string) => string);
  /** Default: the granted target under `parent`, else `'ai-sdk:tool'`. */
  target?: AiSdkIntentField;
  /**
   * Default: the JCS of the call's input, which a Vouch Protocol guard
   * compares by default. Under a grant that narrows the resource, pass a
   * template that names the input fields, for example `'calendar:{user}'`.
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
  constructor(toolName: string, message: string) {
    super(message);
    this.name = 'AiSdkSigningRefused';
    this.toolName = toolName;
  }
}

/** The text a refused call answers the model with. */
export function aiSdkRefusalText(error: Error): string {
  return `Refused by Vouch Protocol, so the tool did not run: ${error.message}`;
}

const DEFAULT_TARGET = 'ai-sdk:tool';
const TEMPLATE_FIELD = /\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
const SIGNED = Symbol.for('vouch-protocol.ai-sdk.signed');

/** Fill `{name}` fields from the input; a field the input lacks is an error. */
export function fillTemplate(template: string, input: Record<string, unknown>): string {
  return template.replace(TEMPLATE_FIELD, (_, name: string) => {
    if (!Object.prototype.hasOwnProperty.call(input, name)) {
      throw new Error(`the template '${template}' names {${name}}, which this call does not pass`);
    }
    const value = input[name];
    return typeof value === 'string' ? value : JSON.stringify(value);
  });
}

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

function lastGrant(parent: unknown): Record<string, unknown> | undefined {
  const grant = Array.isArray(parent) ? parent[parent.length - 1] : parent;
  return grant && typeof grant === 'object' ? (grant as Record<string, unknown>) : undefined;
}

function grantedIntent(parent: unknown): Record<string, unknown> {
  const subject = lastGrant(parent)?.credentialSubject as Record<string, unknown> | undefined;
  const intent = subject?.intent;
  return intent && typeof intent === 'object' ? (intent as Record<string, unknown>) : {};
}

function checkAmount(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new Error(`amount must be a finite number of zero or more, not ${JSON.stringify(value) ?? String(value)}`);
  }
  return value;
}

function callAmount(options: AiSdkSignOptions, input: Record<string, unknown>): number | undefined {
  const spec = options.amount;
  if (spec === undefined) {
    const policy = grantedIntent(options.parent).policy as Record<string, unknown> | undefined;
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

function plainInput(input: unknown): Record<string, unknown> {
  return input && typeof input === 'object' && !Array.isArray(input) ? (input as Record<string, unknown>) : {};
}

/**
 * Sign every tool in an AI SDK tool record. Returns a new record; the tools
 * you passed are left as they are. A tool with no `execute` (one the client
 * runs, or a provider tool) is passed through, since nothing runs here.
 *
 * @throws TypeError the record or an entry is not a tool object, or no signer
 *   is given.
 */
export function signAiSdkTools<T extends Record<string, unknown>>(tools: T, options: AiSdkSignOptions): T {
  if (!tools || typeof tools !== 'object' || Array.isArray(tools)) {
    throw new TypeError('signAiSdkTools takes the record of tools you pass to generateText or streamText');
  }
  if (!options || !options.signer || typeof options.signer.sign !== 'function') {
    throw new TypeError('signAiSdkTools needs a signer (an Agent or a Signer)');
  }
  if (options.onRefused !== undefined && options.onRefused !== 'answer' && options.onRefused !== 'throw') {
    throw new TypeError("onRefused is 'answer' or 'throw'");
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
    const execute = async (input: unknown, callOptions?: Record<string, unknown>): Promise<unknown> => {
      let credential: VouchCredential;
      try {
        credential = await signCall(name, input, options);
      } catch (error) {
        const refused = new AiSdkSigningRefused(
          name,
          `${name} was not run: it cannot be signed${options.parent !== undefined ? ' under the grant' : ''} (${
            (error as Error).message
          })`,
        );
        if (options.onRefused === 'throw') throw refused;
        return aiSdkRefusalText(refused);
      }
      options.onSigned?.(credential, name);
      return (original as (i: unknown, o: unknown) => unknown).call(entry, input, {
        ...(callOptions ?? {}),
        vouchCredential: credential,
      });
    };
    Object.defineProperty(execute, SIGNED, { value: true });
    out[name] = { ...(entry as Record<string, unknown>), execute };
  }
  return out as T;
}

async function signCall(name: string, rawInput: unknown, options: AiSdkSignOptions): Promise<VouchCredential> {
  const input = plainInput(rawInput);
  const action = typeof options.action === 'function' ? options.action(name) : options.action ?? name;
  const granted = grantedIntent(options.parent);
  const target =
    field(options.target, input) ?? (typeof granted.target === 'string' ? granted.target : undefined) ?? DEFAULT_TARGET;
  const resource = field(options.resource, input) ?? callResource(input);
  const intent: Record<string, unknown> = { action, target, resource };
  const amount = callAmount(options, input);
  if (amount !== undefined) intent.amount = amount;
  const request: SignOptions = { intent: intent as SignOptions['intent'] };
  if (options.parent !== undefined) request.parentCredential = options.parent as SignOptions['parentCredential'];
  if (options.validSeconds !== undefined) request.validSeconds = options.validSeconds;
  return options.signer.sign(request);
}
