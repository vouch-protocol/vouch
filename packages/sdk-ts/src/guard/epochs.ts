/**
 * Grant epochs: a grant ends when its delegate's authority epoch moves on
 * (vouch/guard/_epochs.py is the reference).
 *
 * A grant may record the authority epoch its delegate held when it was
 * issued, as `intent.delegateeEpoch`: a whole number from 0 to 2^53 - 1. A
 * guard that knows each delegate's current epoch (an epoch source, such as
 * `AuthorityEpochs`) accepts a delegated call only when the grant that
 * delegates to the caller records an epoch equal to the one it knows for the
 * caller, and every earlier grant that records one equals the one it knows
 * for that grant's delegate. Strict equality: a grant behind the known epoch
 * has ended, and one ahead of it is refused until the guard learns the new
 * epoch. A missing or malformed epoch, an unknown delegate and a source that
 * cannot answer are refused too, before anything is marked used.
 */

import { createRequire } from 'node:module';

import type { AuthoritySource } from './engine';

/** Where a grant records its delegate's authority epoch: `intent.delegateeEpoch`. */
export const GRANT_EPOCH_KEY = 'delegateeEpoch';
/** The largest epoch, held exactly by every JSON reader and binding. */
export const MAX_GRANT_EPOCH = Number.MAX_SAFE_INTEGER;
/** The note for a grant ahead of the epoch the guard knows. */
export const NOTE_AHEAD = 'grant_epoch_ahead';

type LeftOut = (did: string) => boolean;

interface LeftOutStore {
  getStore(): LeftOut | undefined;
  run<R>(leftOut: LeftOut, ask: () => R): R;
}

function newStore(): LeftOutStore {
  try {
    const url = (import.meta as { url?: string }).url;
    const builtin = (globalThis.process as unknown as { getBuiltinModule?: NodeRequire }).getBuiltinModule;
    const load = builtin ?? (typeof url === 'string' && url ? createRequire(url) : require);
    return new (load('async_hooks').AsyncLocalStorage)() as LeftOutStore;
  } catch {
    // A browser has no such module. This serves a source that answers at once.
    let now: LeftOut | undefined;
    return {
      getStore: () => now,
      run: (leftOut, ask) => {
        const before = now;
        now = leftOut;
        try {
          return ask();
        } finally {
          now = before;
        }
      },
    };
  }
}

const LEFT_OUT = Symbol.for('vouch-protocol.epochs-left-out');
/**
 * Set by a guard while it asks for an epoch: true for the DID of an authority
 * on its revoked list. `AuthorityEpochs` then leaves out what it said. One for
 * the whole program, also when it holds two copies of this package, and made
 * at the first use, so that the package loads in a browser.
 */
export function epochsLeftOut(): LeftOutStore {
  return ((globalThis as Record<symbol, unknown>)[LEFT_OUT] ??= newStore()) as LeftOutStore;
}

/** What a guard asks for a delegate's current epoch. */
export interface EpochSource {
  /** The epoch known for `did`: a whole number, or null/undefined when none is known; throws when it cannot answer. */
  epoch(did: string): unknown;
  /**
   * This source without what an authority said for which `isRevoked(did)` is
   * true. For one that keeps its epochs elsewhere: `AuthorityEpochs` needs no
   * such method.
   */
  withoutRevoked?(isRevoked: (did: string) => boolean): EpochSource;
}

/** `value` as an epoch, or undefined when it is not one. */
export function epochValue(value: unknown): number | undefined {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) return undefined;
  return value === 0 ? 0 : value; // -0 reads as 0
}

function note(code: string, ...parts: string[]): string {
  return parts.length ? `${code}:${parts.join(',')}` : code;
}

/**
 * undefined when every grant's recorded epoch holds, else the refusal note.
 * `links` are the verified chain's `[delegate DID, grant intent]` pairs, root
 * first. The last grant is checked first and must record an epoch; an
 * earlier grant is checked when it records one, and its note names it
 * (`link=<index>`).
 */
export async function grantEpochRefusal(
  links: ReadonlyArray<readonly [unknown, unknown]>,
  epochOf: (did: string) => unknown,
): Promise<string | undefined> {
  const last = links.length - 1;
  for (let index = last; index >= 0; index--) {
    const [subject, rawIntent] = links[index];
    const where = index === last ? [] : [`link=${index}`];
    const intent =
      rawIntent !== null && typeof rawIntent === 'object' && !Array.isArray(rawIntent)
        ? (rawIntent as Record<string, unknown>)
        : {};
    if (!Object.prototype.hasOwnProperty.call(intent, GRANT_EPOCH_KEY)) {
      if (index === last) return 'grant_epoch_missing';
      continue;
    }
    const recorded = epochValue(intent[GRANT_EPOCH_KEY]);
    if (recorded === undefined) return note('grant_epoch_malformed', ...where);
    if (typeof subject !== 'string' || subject === '') return note('authority_epoch_unknown', ...where);
    let known: unknown;
    try {
      known = await epochOf(subject);
    } catch (error) {
      return note('epoch_source_failed', ...where, error instanceof Error ? error.name : 'Error');
    }
    const current = epochValue(known);
    if (current === undefined) return note('authority_epoch_unknown', ...where);
    if (recorded < current) return note('grant_epoch_stale', ...where, `grant=${recorded}`, `current=${current}`);
    if (recorded > current) return note(NOTE_AHEAD, ...where, `grant=${recorded}`, `current=${current}`);
  }
  return undefined;
}

/**
 * The epochs an authority source knows: `epoch(did)` asks the source about
 * `did` with no voucher and reads `lastSeenEpoch`. A guard uses it when its
 * authority source has no `epoch` of its own and a tier checks the epoch.
 */
export function sourceEpochs(source: AuthoritySource): EpochSource {
  const without = (source as { withoutRevoked?: unknown }).withoutRevoked;
  return {
    epoch: async (did: string) => (await source(did, undefined))?.lastSeenEpoch,
    ...(typeof without === 'function' && {
      withoutRevoked: (isRevoked: (did: string) => boolean) => sourceEpochs(without.call(source, isRevoked) as AuthoritySource),
    }),
  };
}
