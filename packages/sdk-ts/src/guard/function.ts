/**
 * Guard plain handlers: `require(guard, handler, { action, resource })`
 * (exported as `require` from the guard subpath, `requireGuard` from the root).
 *
 * A handler takes one arguments object. The credential comes in its
 * `credential` member (removed before the handler runs). The call binds to
 * `action` (default: the handler's name) and the JCS of the other arguments,
 * unless `resource` maps them to another string. A refusal throws
 * {@link Refused}. Mirrors vouch/guard/function.py.
 */

import { callResource, type Decision, type Guard } from './engine';

/** A guarded call was refused. `decision` says why, in the fixed vocabulary. */
export class Refused extends Error {
  readonly decision: Decision;
  constructor(decision: Decision, readonly tool?: string) {
    super(decision.detail ? `${decision.reason} (${decision.detail})` : decision.reason ?? 'refused');
    this.name = 'Refused';
    this.decision = decision;
  }
}

export interface RequireOptions {
  action?: string;
  resource?: (args: Record<string, unknown>) => string;
}

type Args = Record<string, unknown>;

const GUARDED = new WeakMap<object, Guard>();

/**
 * Wrap a function so it runs only when the guard allows the call. The credential comes in the `credential` argument, and a refusal throws `Refused` with the guard's decision.
 *
 * @example
 * ```ts
 * import { Agent, Guard, callResource, policyFromObject, requireGuard } from '@vouch-protocol-official/sdk';
 *
 * const agent = await Agent.create(undefined, { persist: false });
 * const guard = new Guard(policyFromObject({
 *   version: 1,
 *   target: 'ledger',
 *   trust: { issuers: [agent.did] },
 *   rules: [{ did: agent.did, allow: [{ action: 'transfer', resource: '**' }] }],
 * }));
 * const transfer = requireGuard(
 *   guard,
 *   async ({ amount, to }: { amount: number; to: string }) => `sent ${amount} to ${to}`,
 *   { action: 'transfer' },
 * );
 * const credential = await agent.sign({
 *   intent: { action: 'transfer', target: 'ledger', resource: callResource({ amount: 10, to: 'bob' }) },
 * });
 * console.log(await transfer({ amount: 10, to: 'bob', credential })); // sent 10 to bob
 * ```
 */
export function guardHandler<A extends Args, R>(
  guard: Guard,
  handler: (args: A) => R | Promise<R>,
  options: RequireOptions = {},
): (args: A & { credential?: unknown }) => Promise<R> {
  const action = options.action ?? (handler.name || 'handler');
  const wrapped = async (args: A & { credential?: unknown }): Promise<R> => {
    const { credential, ...rest } = (args ?? {}) as Args;
    let resource = '';
    let resourceError: string | undefined;
    try {
      resource = callResource(rest, options.resource);
    } catch (error) {
      resourceError = error instanceof Error ? error.name : 'Error';
    }
    const decision = await guard.check(credential, {
      action,
      resource,
      transport: 'function',
      resourceError,
      logResource: resourceError ? 'args=-' : undefined,
    });
    if (!decision.allowed) throw new Refused(decision, action);
    return handler(rest as A);
  };
  GUARDED.set(wrapped, guard);
  return wrapped;
}

/** Guard every handler with the same guard (one replay store across them). */
export function requireAll<H extends (args: Args) => unknown>(guard: Guard, handlers: H[]): Array<(args: Args) => Promise<unknown>> {
  return handlers.map((h) => (GUARDED.get(h) === guard ? (h as unknown as (args: Args) => Promise<unknown>) : guardHandler(guard, h)));
}
