/**
 * How the pacing wrappers call a rule of the Rust core. Not exported from the
 * package. An answer in a shape the rule does not give is a refusal.
 */

import type { Signer } from '../signer';
import { BudgetPublicKey, publicKeyMember } from './budgets';
import { LimitRefusedError, limitsCall, protocolNow } from './store';

export type Json = Record<string, unknown>;

/** A time, or a protocol time already written. */
export type PacingTime = Date | string;

/**
 * What an answer member must be: text, a whole number, a number, true or
 * false, an object, a list, a list of text, or anything. `?` allows null.
 */
export type Kind = 's' | 's?' | 'i' | 'i?' | 'n' | 'n?' | 'b' | 'o' | 'o?' | 'a' | 'la' | 'ls';

function fits(value: unknown, kind: Kind): boolean {
  if (kind === 'a') return true;
  if (kind.endsWith('?') && value === null) return true;
  switch (kind[0] === 'l' ? kind : kind[0]) {
    case 's':
      return typeof value === 'string';
    case 'i':
      return Number.isInteger(value);
    case 'n':
      return typeof value === 'number';
    case 'b':
      return typeof value === 'boolean';
    case 'o':
      return typeof value === 'object' && value !== null && !Array.isArray(value);
    case 'la':
      return Array.isArray(value);
    default:
      return Array.isArray(value) && value.every((item) => typeof item === 'string');
  }
}

/** Run `pacing.<name>` and give the members of its answer named in `kinds`. */
export function askAll<T = Json>(name: string, request: object, kinds: Record<string, Kind>): T {
  const answer = limitsCall<Json>({ ...request, fn: `pacing.${name}` });
  const out: Json = {};
  for (const [member, kind] of Object.entries(kinds)) {
    if (!Object.prototype.hasOwnProperty.call(answer, member) || !fits(answer[member], kind)) {
      throw new LimitRefusedError([]);
    }
    out[member] = answer[member];
  }
  return out as T;
}

/** Run `pacing.<name>` and give one member of its answer. */
export function ask<T>(name: string, request: object, member: string, kind: Kind): T {
  return askAll<Record<string, T>>(name, request, { [member]: kind })[member];
}

/**
 * Run a rule that makes unsigned credentials, and sign the one in `member`
 * with `signer`, whose DID fills `issuerMember`. `validFrom` is now unless
 * given (`dated` false for a rule that takes none). A null credential (a refusal
 * with a reason) stays null.
 */
export async function signedAnswer(
  signer: Signer,
  name: string,
  issuerMember: string,
  request: object,
  kinds: Record<string, Kind>,
  member: string,
  dated = true
): Promise<Json> {
  const now = new Date();
  const filled: Json = { ...request, [issuerMember]: signer.getDid() };
  if (dated) filled.validFrom = protocolNow((filled.validFrom as PacingTime | undefined) ?? now);
  const answer = askAll(name, filled, kinds);
  const credential = answer[member] as Json | null;
  if (credential !== null) answer[member] = await signer.attachProof(credential, { created: now });
  return answer;
}

/** The same for a rule whose answer is the credential alone. */
export async function signed(
  signer: Signer,
  name: string,
  issuerMember: string,
  request: object,
  dated = true
): Promise<Json> {
  const answer = await signedAnswer(signer, name, issuerMember, request, { credential: 'o' }, 'credential', dated);
  return answer.credential as Json;
}

export function keyMember(key: unknown): unknown {
  return key === undefined ? undefined : publicKeyMember(key);
}

export function keyMap(keys: Record<string, BudgetPublicKey> | undefined): unknown {
  if (typeof keys !== 'object' || keys === null || Array.isArray(keys)) return keys;
  return Object.fromEntries(Object.entries(keys).map(([did, key]) => [did, publicKeyMember(key)]));
}

export function keyList(keys: readonly BudgetPublicKey[] | undefined): unknown {
  return Array.isArray(keys) ? keys.map(publicKeyMember) : keys;
}

/** A time written as the core reads it; one left out stays left out. */
export function timeMember(time: PacingTime | null | undefined): unknown {
  return time instanceof Date ? protocolNow(time) : time;
}

export function timeOrNow(time: PacingTime | undefined): unknown {
  return time === undefined ? protocolNow() : timeMember(time);
}
