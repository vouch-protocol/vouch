/**
 * Sign every call a set of plain functions makes, before each one runs.
 *
 * The plain-function form of {@link signAiSdkTools}: the same signing, for
 * functions that are not AI SDK tool objects.
 */

import { AiSdkSigningRefused, signToolRecord, type AiSdkSignOptions } from './integrations/ai-sdk';

/** A function an agent runs as a tool: its arguments, and the credential of this call. */
export type SignableTool = (args: any, context: { vouchCredential?: unknown }) => unknown;

/**
 * Wrap each function so that every call is signed before it runs. A call that
 * cannot be signed is not run: the returned promise rejects with
 * {@link AiSdkSigningRefused}, which says why.
 *
 * Left out, the target is the grant's (else `agent:tool-call`) and the
 * resource is every argument in its canonical JSON form.
 *
 * @example
 * ```ts
 * import { Agent, signTools } from '@vouch-protocol-official/sdk';
 *
 * const agent = await Agent.create(undefined, { persist: false });
 * const tools = signTools({ read: ({ id }: { id: number }) => `report ${id}` }, { signer: agent });
 * console.log(await tools.read({ id: 3 }, {})); // report 3
 * ```
 */
export function signTools<T extends Record<string, SignableTool>>(
  tools: T,
  options: Omit<AiSdkSignOptions, 'onRefused'>,
): { [K in keyof T]: (args: Parameters<T[K]>[0], context?: Record<string, unknown>) => Promise<Awaited<ReturnType<T[K]>>> } {
  if (!tools || typeof tools !== 'object' || Array.isArray(tools)) {
    throw new TypeError('signTools takes a record of functions');
  }
  const records: Record<string, { execute: SignableTool }> = {};
  for (const [name, run] of Object.entries(tools)) {
    if (typeof run !== 'function') throw new TypeError(`signTools cannot sign ${name}: it is not a function`);
    records[name] = { execute: run };
  }
  const signed = signToolRecord(records, { ...options, onRefused: 'throw' }, 'agent:tool-call') as unknown as Record<
    string,
    { execute: (args: unknown, context?: Record<string, unknown>) => Promise<unknown> }
  >;
  return Object.fromEntries(
    Object.entries(signed).map(([name, tool]) => [name, (args: unknown, context = {}) => tool.execute(args, context)]),
  ) as never;
}

export { AiSdkSigningRefused };
