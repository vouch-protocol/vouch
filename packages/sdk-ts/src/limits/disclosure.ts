/**
 * Comparing measurements without either side seeing the other first (new in
 * the next release), as `vouch.profiles.pacing.disclosure` does it in
 * Python. The rules, and every reason, are the Rust core's. Records are JSON
 * objects. An error is a refusal.
 */

import type { Signer } from '../signer';
import type { BudgetPublicKey } from './budgets';
import { ask, askAll, keyMap, keyMember, signed, type Json, type PacingTime } from './rules';

export interface OpenDisclosureRoundOptions {
  roundId: string;
  participants: readonly string[];
  schema: unknown;
  closingIndex: number;
  revealIndex: number;
  predicate: string;
  mode?: string | null;
  referenceValue?: number;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * The convenor's signed round descriptor, fixing every term before any
 * commitment.
 *
 * @example
 * ```ts
 * import { openDisclosureRound, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const convenor = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const descriptor = await openDisclosureRound(convenor, {
 *   roundId: 'round-1',
 *   participants: [convenor.getDid(), 'did:web:other.example'],
 *   schema: { unit: 'score' },
 *   closingIndex: 10,
 *   revealIndex: 20,
 *   predicate: 'maximum',
 * });
 * console.log(descriptor.proof);
 * ```
 */
export function openDisclosureRound(signer: Signer, options: OpenDisclosureRoundOptions): Promise<Json> {
  return signed(signer, 'disclosure.openRound', 'convenor', { ...options });
}

/**
 * The digest commitments bind to: the descriptor without its proof.
 *
 * @example
 * ```ts
 * import { descriptorDigest } from '@vouch-protocol-official/sdk';
 *
 * console.log(descriptorDigest({ id: 'urn:round' }));
 * ```
 */
export function descriptorDigest(descriptor: unknown): string {
  return ask('disclosure.descriptorDigest', { descriptor }, 'digest', 's');
}

export interface MeasurementCommitmentPayloadOptions {
  round: string;
  participant: string;
  descriptor: string;
  value: unknown;
}

/**
 * What a blinded commitment to a measurement covers.
 *
 * @example
 * ```ts
 * import { measurementCommitmentPayload } from '@vouch-protocol-official/sdk';
 *
 * console.log(measurementCommitmentPayload({ round: 'r', participant: 'did:web:a.example', descriptor: 'uD', value: 3 }));
 * ```
 */
export function measurementCommitmentPayload(options: MeasurementCommitmentPayloadOptions): Json {
  return ask('disclosure.commitmentPayload', { ...options }, 'payload', 'o');
}

export interface CommitMeasurementOptions {
  descriptor: Json;
  value: number;
  blinding: string;
  logIndex?: number;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * A participant's signed, blinded commitment to a measurement.
 *
 * @example
 * ```ts
 * import { openDisclosureRound, commitMeasurement, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const convenor = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const descriptor = await openDisclosureRound(convenor, {
 *   roundId: 'round-1',
 *   participants: [convenor.getDid(), 'did:web:other.example'],
 *   schema: { unit: 'score' },
 *   closingIndex: 10,
 *   revealIndex: 20,
 *   predicate: 'maximum',
 * });
 * const commitment = await commitMeasurement(convenor, { descriptor, value: 3, blinding: 'uSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUk' });
 * console.log(commitment.proof);
 * ```
 */
export function commitMeasurement(signer: Signer, options: CommitMeasurementOptions): Promise<Json> {
  return signed(signer, 'disclosure.commitMeasurement', 'participant', { ...options });
}

export interface RevealMeasurementOptions {
  descriptor: Json;
  value: number;
  blinding: string;
  logIndex?: number;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * A participant's signed reveal of the value behind a commitment.
 *
 * @example
 * ```ts
 * import { openDisclosureRound, revealMeasurement, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const convenor = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const descriptor = await openDisclosureRound(convenor, {
 *   roundId: 'round-1',
 *   participants: [convenor.getDid(), 'did:web:other.example'],
 *   schema: { unit: 'score' },
 *   closingIndex: 10,
 *   revealIndex: 20,
 *   predicate: 'maximum',
 * });
 * const reveal = await revealMeasurement(convenor, { descriptor, value: 3, blinding: 'uSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUk' });
 * console.log(reveal.proof);
 * ```
 */
export function revealMeasurement(signer: Signer, options: RevealMeasurementOptions): Promise<Json> {
  return signed(signer, 'disclosure.revealMeasurement', 'participant', { ...options });
}

export interface DisclosureRoundClosedOptions {
  descriptor: Json;
  logSize: number;
}

/**
 * True once the log has passed the round's closing index.
 *
 * @example
 * ```ts
 * import { openDisclosureRound, disclosureRoundClosed, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const convenor = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const descriptor = await openDisclosureRound(convenor, {
 *   roundId: 'round-1',
 *   participants: [convenor.getDid(), 'did:web:other.example'],
 *   schema: { unit: 'score' },
 *   closingIndex: 10,
 *   revealIndex: 20,
 *   predicate: 'maximum',
 * });
 * console.log(disclosureRoundClosed({ descriptor, logSize: 11 })); // true
 * ```
 */
export function disclosureRoundClosed(options: DisclosureRoundClosedOptions): boolean {
  return ask('disclosure.isClosed', { ...options }, 'closed', 'b');
}

export interface CollectDisclosureRoundOptions {
  descriptor: Json;
  commitments: readonly unknown[];
  reveals: readonly unknown[];
  participantPublicKeys: Record<string, BudgetPublicKey>;
  convenorPublicKey: BudgetPublicKey;
  logSize?: number;
  log?: Json | null;
  evidence?: Json | null;
  allowAssertedOrdering?: boolean;
}

/**
 * The round's state, built from the published commitments and reveals.
 *
 * @example
 * ```ts
 * import { openDisclosureRound, collectDisclosureRound, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const convenor = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const descriptor = await openDisclosureRound(convenor, {
 *   roundId: 'round-1',
 *   participants: [convenor.getDid(), 'did:web:other.example'],
 *   schema: { unit: 'score' },
 *   closingIndex: 10,
 *   revealIndex: 20,
 *   predicate: 'maximum',
 * });
 * const key = await convenor.getPublicKeyMultikey();
 * const state = collectDisclosureRound({
 *   descriptor,
 *   commitments: [],
 *   reveals: [],
 *   participantPublicKeys: { [convenor.getDid()]: key },
 *   convenorPublicKey: key,
 *   logSize: 30,
 *   allowAssertedOrdering: true,
 * });
 * console.log(state.nonCommitters);
 * ```
 */
export function collectDisclosureRound(options: CollectDisclosureRoundOptions): Json {
  return askAll('disclosure.collectRound', { ...options, participantPublicKeys: keyMap(options.participantPublicKeys), convenorPublicKey: keyMember(options.convenorPublicKey) }, { roundId: 's', committed: 'o', revealed: 'o', states: 'o', reasons: 'ls', ordering: 's?', nonCommitters: 'ls', unrevealed: 'ls', disqualified: 'ls' });
}

export interface DisclosureClosureRecordOptions {
  descriptor: Json;
  state: Json;
  logSize: number;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * The signed closure of a round, naming who did not commit.
 *
 * @example
 * ```ts
 * import { openDisclosureRound, collectDisclosureRound, disclosureClosureRecord, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const convenor = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const descriptor = await openDisclosureRound(convenor, {
 *   roundId: 'round-1',
 *   participants: [convenor.getDid(), 'did:web:other.example'],
 *   schema: { unit: 'score' },
 *   closingIndex: 10,
 *   revealIndex: 20,
 *   predicate: 'maximum',
 * });
 * const key = await convenor.getPublicKeyMultikey();
 * const state = collectDisclosureRound({
 *   descriptor,
 *   commitments: [],
 *   reveals: [],
 *   participantPublicKeys: { [convenor.getDid()]: key },
 *   convenorPublicKey: key,
 *   logSize: 30,
 *   allowAssertedOrdering: true,
 * });
 * const closure = await disclosureClosureRecord(convenor, { descriptor, state, logSize: 30 });
 * console.log(closure.proof);
 * ```
 */
export function disclosureClosureRecord(signer: Signer, options: DisclosureClosureRecordOptions): Promise<Json> {
  return signed(signer, 'disclosure.closureRecord', 'signer', { ...options });
}

export interface EvaluateDisclosurePredicateOptions {
  descriptor: Json;
  state: Json;
  threshold?: number;
}

/**
 * The comparison the descriptor fixed, over the revealed values.
 *
 * @example
 * ```ts
 * import { openDisclosureRound, collectDisclosureRound, evaluateDisclosurePredicate, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const convenor = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const descriptor = await openDisclosureRound(convenor, {
 *   roundId: 'round-1',
 *   participants: [convenor.getDid(), 'did:web:other.example'],
 *   schema: { unit: 'score' },
 *   closingIndex: 10,
 *   revealIndex: 20,
 *   predicate: 'maximum',
 * });
 * const key = await convenor.getPublicKeyMultikey();
 * const state = collectDisclosureRound({
 *   descriptor,
 *   commitments: [],
 *   reveals: [],
 *   participantPublicKeys: { [convenor.getDid()]: key },
 *   convenorPublicKey: key,
 *   logSize: 30,
 *   allowAssertedOrdering: true,
 * });
 * console.log(evaluateDisclosurePredicate({ descriptor, state }));
 * ```
 */
export function evaluateDisclosurePredicate(options: EvaluateDisclosurePredicateOptions): Json {
  return ask('disclosure.evaluatePredicate', { ...options }, 'evaluation', 'o');
}

export interface AbsoluteFromOrdinalOptions {
  descriptor: Json;
  difference: number;
}

/**
 * An absolute value recovered from a difference to the reference value.
 *
 * @example
 * ```ts
 * import { absoluteFromOrdinal } from '@vouch-protocol-official/sdk';
 *
 * const descriptor = { credentialSubject: { referenceValue: 10 } };
 * console.log(absoluteFromOrdinal({ descriptor, difference: -2.5 })); // 7.5
 * ```
 */
export function absoluteFromOrdinal(options: AbsoluteFromOrdinalOptions): number {
  return ask('disclosure.absoluteFromOrdinal', { ...options }, 'value', 'n');
}
