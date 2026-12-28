/** What a call spends, as an adapter reads it. Mirrors vouch/guard/_resource.py. */

type Args = Record<string, unknown>;

/** Which argument holds what a call spends: its name, or a function of the arguments. */
export type Amount = string | ((args: Record<string, unknown>) => number);

/**
 * Refuse an `amount` that could not work, when it is given.
 *
 * @throws TypeError neither a name nor a function, or `declares` says the tool
 *   has no argument of that name.
 *
 * @example
 * ```ts
 * import { checkAmount } from '@vouch-protocol-official/sdk';
 *
 * checkAmount('total', 'pay', (name) => ['to', 'total'].includes(name)); // fine: pay has a `total`
 * ```
 */
export function checkAmount(amount: unknown, tool: string, declares?: (name: string) => boolean): void {
  if (amount === undefined || typeof amount === 'function') return;
  if (typeof amount !== 'string' || !amount) {
    throw new TypeError(
      `'${tool}': amount takes the name of the argument that holds what a call spends, or a function of the arguments`,
    );
  }
  if (declares && !declares(amount)) {
    throw new TypeError(`'${tool}': amount names '${amount}', which is not one of its arguments`);
  }
}

/**
 * What a call with these arguments spends, for `Call.amount`: undefined when
 * `amount` is not set, and NaN, which the guard refuses, when the arguments do
 * not say it as a number.
 *
 * @example
 * ```ts
 * import { callSpend } from '@vouch-protocol-official/sdk';
 *
 * console.log(callSpend({ to: 'bob', total: 50 }, 'total')); // 50
 * console.log(callSpend({ to: 'bob' }, 'total')); // NaN, which the guard refuses
 * ```
 */
export function callSpend(args: Args, amount: Amount | undefined): number | undefined {
  if (amount === undefined) return undefined;
  const { credential: _credential, ...payload } = args;
  try {
    const value: unknown =
      typeof amount === 'function'
        ? amount(payload)
        : Object.prototype.hasOwnProperty.call(payload, amount)
          ? payload[amount]
          : undefined;
    // A bigint is a whole number too: the guard refuses one past 2^53 - 1.
    return typeof value === 'number' || typeof value === 'bigint' ? Number(value) : Number.NaN;
  } catch {
    return Number.NaN; // the arguments do not fit: refused
  }
}
