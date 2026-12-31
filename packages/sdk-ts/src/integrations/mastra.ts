/**
 * Vouch Protocol for Mastra (`@mastra/core`, versions 1 and later).
 *
 * `signMastraTools(tools, options)` takes the record of tools you hand to a
 * Mastra `Agent` (tools made with `createTool`) and returns the same record
 * with each tool signed: before a tool runs, the call is signed as a Vouch
 * Credential naming the tool (action), a target and the call's resource.
 * With an `AgentIdentity` or a `Signer` as the signer, that credential
 * carries two proofs, Ed25519 and ML-DSA. Pass a helper made with
 * `agent.helper()` as the signer, and each call is signed under the job card
 * it holds, with the Ed25519 proof alone. Under a grant (`parentCredential`), a call
 * outside the grant, over its `maxSpend`, under an expired grant, or that
 * cannot be signed for any other reason does not run: the model gets the
 * refusal as the tool's result and the run goes on.
 *
 * ```ts
 * import { Agent } from '@mastra/core/agent';
 * import { AgentIdentity, signMastraTools } from '@vouch-protocol-official/sdk';
 *
 * const me = await AgentIdentity.create();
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

import { signToolRecord } from './ai-sdk';
import type { AiSdkSignOptions } from './ai-sdk';

const MASTRA_TOOL = Symbol.for('mastra.core.tool.Tool');

/**
 * Sign every tool in a Mastra tool record. Returns a new record; the tools
 * you passed are left as they are. A tool with no `execute` (one the client
 * runs) is passed through, since nothing runs here.
 *
 * The target defaults to the granted target under a grant, else
 * `'mastra:tool'`. The resource defaults to the JCS of the call's input,
 * which a Vouch Protocol guard compares by default.
 *
 * Each call's credential carries two proofs, Ed25519 and ML-DSA, when the
 * signer is an `AgentIdentity` or a `Signer`, and the Ed25519 proof alone
 * for a helper made with `agent.helper()` under its job card.
 *
 * @throws TypeError the record or an entry is not a tool object, no signer
 *   is given, or `parentCredential` and `parent` are both given.
 *
 * @example
 * ```ts
 * import { AgentIdentity, signMastraTools } from '@vouch-protocol-official/sdk';
 *
 * const me = await AgentIdentity.create(undefined, { persist: false });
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
export function signMastraTools<T extends Record<string, unknown>>(tools: T, options: AiSdkSignOptions): T {
  if (!tools || typeof tools !== 'object' || Array.isArray(tools)) {
    throw new TypeError('signMastraTools takes the record of tools you pass to a Mastra Agent');
  }
  const signed = signToolRecord(tools, options, 'mastra:tool');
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
