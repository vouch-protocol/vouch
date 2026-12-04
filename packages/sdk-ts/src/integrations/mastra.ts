/**
 * Vouch Protocol for Mastra (`@mastra/core`, versions 1 and later).
 *
 * `signMastraTools(tools, options)` takes the record of tools you hand to a
 * Mastra `Agent` (tools made with `createTool`) and returns the same record
 * with each tool signed: before a tool runs, the call is signed as a Vouch
 * Credential naming the tool (action), a target and the call's resource.
 * Under a grant (`parent`), a call outside the grant, over its `maxSpend`,
 * under an expired grant, or that cannot be signed for any other reason does
 * not run: the model gets the refusal as the tool's result and the run goes
 * on.
 *
 * ```ts
 * import { Agent } from '@mastra/core/agent';
 * import { Agent as VouchAgent, signMastraTools } from '@vouch-protocol-official/sdk';
 *
 * const me = await VouchAgent.create();
 * const agent = new Agent({
 *   name: 'calendar',
 *   instructions: 'Help with my calendar.',
 *   model,
 *   tools: signMastraTools({ readDay }, { signer: me, target: 'calendar' }),
 * });
 * ```
 *
 * A Mastra tool runs through the same `execute(input, context)` shape as an
 * AI SDK tool, so this shares the signing rules of `signAiSdkTools`. The
 * tool's context carries its credential as `vouchCredential`. The module
 * never imports `@mastra/core`: it keeps each tool's own class, so Mastra
 * still sees a Mastra tool, and the framework stays an optional peer
 * dependency.
 */

import { signAiSdkTools } from './ai-sdk';
import type { AiSdkIntentField, AiSdkSignOptions } from './ai-sdk';

/** Options for `signMastraTools`: those of `signAiSdkTools`. */
export type MastraSignOptions = AiSdkSignOptions;

const DEFAULT_TARGET = 'mastra:tool';
const MASTRA_TOOL = Symbol.for('mastra.core.tool.Tool');

function grantedTarget(parent: unknown): string | undefined {
  const grant = Array.isArray(parent) ? parent[parent.length - 1] : parent;
  const subject = (grant as { credentialSubject?: { intent?: { target?: unknown } } } | undefined)
    ?.credentialSubject;
  const target = subject?.intent?.target;
  return typeof target === 'string' ? target : undefined;
}

/**
 * Sign every tool in a Mastra tool record. Returns a new record; the tools
 * you passed are left as they are. A tool with no `execute` (one the client
 * runs) is passed through, since nothing runs here.
 *
 * The target defaults to the granted target under `parent`, else
 * `'mastra:tool'`. The resource defaults to the JCS of the call's input,
 * which a Vouch Protocol guard compares by default.
 *
 * @throws TypeError the record or an entry is not a tool object, or no
 *   signer is given.
 *
 * @example
 * ```ts
 * import { Agent, signMastraTools } from '@vouch-protocol-official/sdk';
 *
 * const me = await Agent.create(undefined, { persist: false });
 * const readDay = {
 *   id: 'readDay',
 *   description: 'Read one day of a calendar',
 *   execute: async (input: { user: string; day: string }) => `${input.user} is free on ${input.day}`,
 * };
 * const tools = signMastraTools({ readDay }, { signer: me, resource: 'calendar:{user}/{day}' });
 * console.log(await tools.readDay.execute({ user: 'alice', day: 'mon' }, { toolCallId: 'call-1', messages: [] }));
 * // alice is free on mon
 * ```
 */
export function signMastraTools<T extends Record<string, unknown>>(tools: T, options: MastraSignOptions): T {
  if (!tools || typeof tools !== 'object' || Array.isArray(tools)) {
    throw new TypeError('signMastraTools takes the record of tools you pass to a Mastra Agent');
  }
  const target: AiSdkIntentField =
    options?.target ?? ((): string => grantedTarget(options.parent) ?? DEFAULT_TARGET);
  const signed = signAiSdkTools(tools, { ...options, target });
  const out: Record<string, unknown> = {};
  for (const [name, entry] of Object.entries(signed)) {
    const original = tools[name] as object;
    if (entry === original) {
      out[name] = entry;
      continue;
    }
    // Keep the tool's own class (and Mastra's tool marker), so Mastra still
    // treats it as the Mastra tool it was.
    const copy = Object.assign(Object.create(Object.getPrototypeOf(original)), entry as object);
    if ((original as Record<symbol, unknown>)[MASTRA_TOOL] && !(copy as Record<symbol, unknown>)[MASTRA_TOOL]) {
      Object.defineProperty(copy, MASTRA_TOOL, { value: true, enumerable: true });
    }
    out[name] = copy;
  }
  return out as T;
}
