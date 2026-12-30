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

import { codeFor, helpFor, type RefusalCode } from '../help';
import { PolicyError } from '../policy';
import {
  checkResource,
  NAMES_NO_ARGUMENT,
  namesNoArgument,
  resourceProblem,
  TemplateError,
  type Resource,
} from '../template';
import { callSpend, checkAmount, type Amount } from './amount';
import { argsDigest, callResource, shortResource, type Decision, type Guard } from './engine';

/** A guarded call was refused. `decision` says why, in the fixed vocabulary. */
export class Refused extends Error {
  readonly decision: Decision;
  /** What to do next, in one or two plain sentences. The message is unchanged. */
  declare readonly help?: string;
  /**
   * The fixed code for the message, when it has one (see `REFUSAL_CODES`). It says no more than the message does, so
   * it can go to a caller, as some web frameworks send it. The exact one, for your own log, is `decision.code`.
   */
  declare readonly code?: RefusalCode;
  constructor(decision: Decision, readonly tool?: string) {
    super(decision.detail ? `${decision.reason} (${decision.detail})` : decision.reason ?? 'refused');
    this.name = 'Refused';
    this.decision = decision;
    const help = decision.help ?? helpFor(decision.reason, decision.detail);
    if (help !== undefined) this.help = help;
    const code = codeFor(decision.reason, decision.detail);
    if (code !== undefined) this.code = code;
  }
}

export interface RequireOptions {
  action?: string;
  /**
   * What the call acts on: a template such as `accounts/{to}`, or a function of
   * the arguments. Leave it out and a credential is for exactly these
   * arguments, as JSON. A template names at least one argument: a call with
   * arguments is refused under a template that names none, because one
   * credential would stand for calls with any arguments.
   */
  resource?: Resource;
  /**
   * The argument that holds what a call spends, by name, or a function of the
   * arguments, so that a spending cap (`maxSpend`) in the caller's grant holds
   * for it: the credential must state the same `amount`.
   */
  amount?: Amount;
}

type Args = Record<string, unknown>;

const GUARDED = new WeakMap<object, Guard>();

/**
 * Wrap a function so it runs only when the guard allows the call. The credential comes in the `credential` argument, and a refusal throws `Refused` with the guard's decision.
 *
 * @example
 * ```ts
 * import { AgentIdentity, Guard, callResource, policyFromObject, requireGuard } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * // The credential carries two signatures, so the pin names both keys.
 * const pin = { ed25519: await agent.signer.getPublicKeyMultikey(), mldsa: agent.signer.publicKeyMLDSAMultikey() };
 * const guard = new Guard(policyFromObject({
 *   version: 1,
 *   target: 'ledger',
 *   trust: { keys: { [agent.did]: pin } },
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
  if (guard.policy.target === undefined) {
    const { source } = guard.policy;
    throw new PolicyError(
      `the policy does not say what callers sign for: add "target": "billing-api" (the name of your service) to ${source.startsWith('<') ? 'it' : source}`,
    );
  }
  const action = options.action ?? (handler.name || 'handler');
  checkResource(options.resource, action);
  checkAmount(options.amount, action);
  const wrapped = async (args: A & { credential?: unknown }): Promise<R> => {
    const { credential, ...rest } = (args ?? {}) as Args;
    let resource = '';
    let resourceError: string | undefined;
    try {
      // One credential must not cover calls with any arguments.
      if (namesNoArgument(options.resource, Object.keys(rest))) throw new TemplateError(NAMES_NO_ARGUMENT);
      resource = callResource(rest, options.resource);
    } catch (error) {
      resourceError = resourceProblem(error);
    }
    const decision = await guard.check(credential, {
      action,
      resource,
      transport: 'function',
      resourceError,
      arguments: rest,
      amount: callSpend(rest, options.amount),
      // The log shows what the call acts on when a resource function chose it
      // and it is short plain text, then the digest of the arguments, as the
      // Python guard does. Never the arguments themselves.
      logResource: options.resource !== undefined && !resourceError ? shortResource(resource) : undefined,
      logArgs: resourceError ? 'args=-' : argsDigest(rest),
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
