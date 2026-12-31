/**
 * Sign every call a set of plain functions makes, before each one runs.
 *
 * The plain-function form of {@link signAiSdkTools}: the same signing, for
 * functions that are not AI SDK tool objects.
 */

import { AiSdkSigningRefused, signToolRecord, type AiSdkSignOptions, type CallDefaults } from './integrations/ai-sdk';
import { pyRepr } from './pycompat';

/** A function an agent runs as a tool: its arguments, and the credential of this call. */
export type SignableTool = (args: any, context: { vouchCredential?: unknown }) => unknown;

// Mirrors _derive_target and _derive_resource in vouch/autosign.py.
const DEFAULTS: CallDefaults = {
  target: (input) => {
    const found = ['target', 'url', 'endpoint', 'to', 'host', 'service']
      .map((key) => (Object.hasOwn(input, key) ? input[key] : undefined))
      .find((value) => typeof value === 'string');
    return (found as string | undefined) || undefined;
  },
  resource: (input, action) => {
    const key = ['resource', 'path', 'id', 'invoice_id', 'query', 'table'].find(
      (name) => Object.hasOwn(input, name) && input[name] !== null && input[name] !== undefined,
    );
    if (key === undefined) return action;
    const value = input[key];
    const text = typeof value === 'string' ? value : pyRepr(value);
    if (!text) throw new Error("its resource must be a non-empty string, not ''");
    return text;
  },
};

/**
 * Wrap each function so that every call is signed before it runs. A call that
 * cannot be signed is not run: the returned promise rejects with
 * {@link AiSdkSigningRefused}, which says why.
 *
 * Left out, the target is the grant's, else the first of the arguments
 * `target`, `url`, `endpoint`, `to`, `host` and `service` that is text, else
 * `agent:tool-call`. The resource is the first of `resource`, `path`, `id`,
 * `invoice_id`, `query` and `table` that is not null, else the action. These
 * are the defaults of Python's `sign_tools`. A number is written as Python
 * writes it, except that JavaScript cannot tell `1.0` from `1`.
 *
 * Pass a helper made with `agent.helper()` as the `signer`, and each call is
 * signed under the job card it holds, for the hash of its arguments. With
 * `guard`, that guard checks and counts the call before the function runs. A
 * function does not say which arguments it takes, so when the card's line goes
 * by an argument, a call may only send the ones that line names. For a tool
 * that takes others too, use {@link signAiSdkTools} with an `inputSchema`.
 *
 * @example
 * ```ts
 * import { AgentIdentity, signTools } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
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
  const signed = signToolRecord(records, { ...options, onRefused: 'throw' }, 'agent:tool-call', DEFAULTS) as unknown as Record<
    string,
    { execute: (args: unknown, context?: Record<string, unknown>) => Promise<unknown> }
  >;
  return Object.fromEntries(
    Object.entries(signed).map(([name, tool]) => [name, (args: unknown, context = {}) => tool.execute(args, context)]),
  ) as never;
}

export { AiSdkSigningRefused };
