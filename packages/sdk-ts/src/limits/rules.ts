/**
 * How the pacing wrappers call a rule of the Rust core. Not exported from the
 * package. An answer in a shape the rule does not give is a refusal.
 */

import type { Signer } from '../signer';
import { requiresPostQuantum, signsPostQuantum } from '../pq-defaults';
import { pqRule, signingMembers, type MldsaKeys } from '../robotics/post-quantum-rule';
import { BudgetPublicKey, publicKeyMember } from './budgets';
import { LimitRefusedError, limitsCall, protocolNow } from './store';

export type Json = Record<string, unknown>;

/** How a pacing record is signed (new in 6.1.0). */
export interface PacingSigning {
  /** Add the signer's ML-DSA proof beside the Ed25519 one (default false). */
  postQuantum?: boolean;
}

/** How a check reads the proofs of pacing records (new in 6.1.0). */
export interface PacingProofs {
  /**
   * The ML-DSA public keys you know, by DID (raw bytes or a "u" Multikey). A
   * record from one of these DIDs always needs both proofs.
   */
  mldsaKeys?: MldsaKeys;
  /**
   * `true` needs both proofs on every record. `false` lets the Ed25519 proof
   * decide for a signer whose ML-DSA key is not known. Left out, it does too
   * for a record with one proof, and warns on the console. It refuses a record
   * with two proofs whose second one cannot be checked.
   */
  requirePostQuantum?: boolean;
}

/** The request members of a check. A choice left out stays left out. */
export function proofRule(options: PacingProofs): Json {
  const { mldsaKeys } = pqRule(options);
  const members: Json = mldsaKeys === undefined ? {} : { mldsaKeys };
  if (options?.requirePostQuantum !== undefined) {
    members.requirePostQuantum = requiresPostQuantum(options.requirePostQuantum);
  }
  return members;
}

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
 * with a reason) stays null. It gets the ML-DSA proof too when the request
 * says `postQuantum: true`.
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
  const { postQuantum, ...members } = request as Json;
  const both = postQuantum !== undefined && signsPostQuantum(postQuantum);
  if (both) signingMembers(signer, true); // refuses a signer that holds no ML-DSA key
  const filled: Json = { ...members, [issuerMember]: signer.getDid() };
  if (dated) filled.validFrom = protocolNow((filled.validFrom as PacingTime | undefined) ?? now);
  const answer = askAll(name, filled, kinds);
  const credential = answer[member] as Json | null;
  if (credential !== null) {
    answer[member] = both
      ? await signer.attachProofSet(credential, { created: now })
      : await signer.attachProof(credential, { created: now });
  }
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
