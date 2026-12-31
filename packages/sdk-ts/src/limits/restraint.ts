/**
 * Proof that no workload went past a ceiling (new in 6.0.0), as
 * `vouch.profiles.pacing.restraint` does it in Python. The rules, and every
 * reason, are the Rust core's. Records are JSON objects. An error is a
 * refusal.
 */

import type { Signer } from '../signer';
import type { BudgetPublicKey } from './budgets';
import {
  ask,
  askAll,
  keyMap,
  keyMember,
  proofRule,
  signed,
  signedAnswer,
  type Json,
  type PacingProofs,
  type PacingSigning,
  type PacingTime,
} from './rules';

export interface WorkloadCommitmentOptions {
  workloadId: string;
  salt: string;
}

/**
 * A blinded, stable handle for a workload. `salt` is at least 16 bytes,
 * multibase base64url.
 *
 * @example
 * ```ts
 * import { workloadCommitment } from '@vouch-protocol-official/sdk';
 *
 * console.log(workloadCommitment({ workloadId: 'train-1', salt: 'uAAECAwQFBgcICQoLDA0ODw' }));
 * ```
 */
export function workloadCommitment(options: WorkloadCommitmentOptions): string {
  return ask('restraint.workloadCommitment', { ...options }, 'workload', 's');
}

export interface WorkRecordOptions extends PacingSigning {
  censusCommitment: string;
  period: string;
  workload: string;
  magnitude: number;
  blinding?: string | null;
  chainCommitment?: string | null;
  chainReveal?: string | null;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * One device's signed work record, and the blinding the operator keeps
 * secret.
 *
 * @example
 * ```ts
 * import { workloadCommitment, workRecord, Signer, generateDidKeyIdentity, enrollCensusDevice, buildCensus } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = Signer.fromKeypair(id);
 * const keys = { [operator.getDid()]: await operator.getPublicKeyMultikey() };
 * const enrolled = await enrollCensusDevice(operator, {
 *   deviceDid: operator.getDid(),
 *   deviceId: 'serial-1',
 *   hardwareAttestation: { quote: 'evidence from the device' },
 * });
 * const census = buildCensus(operator.getDid(), [enrolled], keys).census!;
 * const workload = workloadCommitment({ workloadId: 'train-1', salt: 'uAAECAwQFBgcICQoLDA0ODw' });
 * const work = await workRecord(operator, {
 *   censusCommitment: census.commitmentDigest,
 *   period: '2027-01',
 *   workload,
 *   magnitude: 12,
 * });
 * console.log(work.credential);
 * ```
 */
export function workRecord(signer: Signer, options: WorkRecordOptions): Promise<Json> {
  return signedAnswer(signer, 'restraint.workRecord', 'device', { ...options }, { credential: 'o', blinding: 's' }, 'credential');
}

export interface PeriodAccountingOptions extends PacingProofs {
  census: Json;
  period: string;
  records?: readonly Json[];
  absences?: readonly Json[];
  priorCommitments?: Json | null;
  log?: Json | null;
  logEntries?: readonly unknown[];
  digestEntries?: readonly number[];
  devicePublicKeys?: Record<string, BudgetPublicKey>;
  operatorPublicKey?: BudgetPublicKey | null;
}

/**
 * The verified records and absences of one period, and everything worked out
 * from them.
 *
 * @example
 * ```ts
 * import { workloadCommitment, workRecord, periodAccounting, Signer, generateDidKeyIdentity, enrollCensusDevice, buildCensus } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = Signer.fromKeypair(id);
 * const keys = { [operator.getDid()]: await operator.getPublicKeyMultikey() };
 * const enrolled = await enrollCensusDevice(operator, {
 *   deviceDid: operator.getDid(),
 *   deviceId: 'serial-1',
 *   hardwareAttestation: { quote: 'evidence from the device' },
 * });
 * const census = buildCensus(operator.getDid(), [enrolled], keys).census!;
 * const workload = workloadCommitment({ workloadId: 'train-1', salt: 'uAAECAwQFBgcICQoLDA0ODw' });
 * const work = await workRecord(operator, {
 *   censusCommitment: census.commitmentDigest,
 *   period: '2027-01',
 *   workload,
 *   magnitude: 12,
 * });
 * const accounting = {
 *   census,
 *   period: '2027-01',
 *   records: [{ record: work.credential, publicKey: keys[operator.getDid()] }],
 * };
 * console.log(periodAccounting({ ...accounting }).periodRoot);
 * ```
 */
export function periodAccounting(options: PeriodAccountingOptions): Json {
  return askAll('restraint.periodAccounting', { ...options, ...proofRule(options), devicePublicKeys: keyMap(options.devicePublicKeys), operatorPublicKey: keyMember(options.operatorPublicKey) }, { admitted: 'la', records: 'o', absences: 'o', reasons: 'ls', completenessReasons: 'ls', brokenContinuity: 'la', periodRoot: 's', workloadAggregates: 'o', workloadRecordCounts: 'o', totalCommitment: 's', totalRecordCount: 'i', firstRecordIndex: 'i?', lastRecordIndex: 'i?' });
}

/**
 * A fresh one-time seed for the verifier to sample with.
 *
 * @example
 * ```ts
 * import { newSampleSeed } from '@vouch-protocol-official/sdk';
 *
 * console.log(newSampleSeed());
 * ```
 */
export function newSampleSeed(): string {
  return ask('restraint.newSampleSeed', {}, 'seed', 's');
}

/**
 * The public hash of a verifier's seed.
 *
 * @example
 * ```ts
 * import { sampleSeedDigest } from '@vouch-protocol-official/sdk';
 *
 * const seed = 'CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk';
 * console.log(sampleSeedDigest(seed));
 * ```
 */
export function sampleSeedDigest(seed: string): string {
  return ask('restraint.seedDigest', { seed }, 'seedDigest', 's');
}

export interface SampleSeedCommitmentOptions {
  seed: string;
  period: string;
}

/**
 * The log entry that commits a verifier to its seed.
 *
 * @example
 * ```ts
 * import { sampleSeedCommitment } from '@vouch-protocol-official/sdk';
 *
 * const seed = 'CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk';
 * console.log(sampleSeedCommitment({ seed, period: '2027-01' }));
 * ```
 */
export function sampleSeedCommitment(options: SampleSeedCommitmentOptions): Json {
  return ask('restraint.seedCommitment', { ...options }, 'entry', 'o');
}

export interface SampleSeedRevealOptions extends PacingProofs {
  seed: string;
  period: string;
  accounting?: Json | null;
}

/**
 * The log entry that reveals a verifier's seed.
 *
 * @example
 * ```ts
 * import { sampleSeedReveal } from '@vouch-protocol-official/sdk';
 *
 * const seed = 'CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk';
 * console.log(sampleSeedReveal({ seed, period: '2027-01' }));
 * ```
 */
export function sampleSeedReveal(options: SampleSeedRevealOptions): Json {
  return ask('restraint.seedReveal', { ...options, ...proofRule(options) }, 'entry', 'o');
}

export interface SampleSeedForOptions {
  verifierSeed: string;
  period: string;
  periodRoot: string;
}

/**
 * The seed a sample is drawn from.
 *
 * @example
 * ```ts
 * import { sampleSeedFor } from '@vouch-protocol-official/sdk';
 *
 * const seed = 'CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk';
 * console.log(sampleSeedFor({ verifierSeed: seed, period: '2027-01', periodRoot: 'uROOT' }));
 * ```
 */
export function sampleSeedFor(options: SampleSeedForOptions): string {
  return ask('restraint.sampleSeedFor', { ...options }, 'seedRoot', 's');
}

export interface SampleWorkloadsOptions {
  seedRoot: string;
  handles: readonly string[];
  sampleSize: number;
}

/**
 * Which workloads must be opened, chosen from the seed.
 *
 * @example
 * ```ts
 * import { sampleWorkloads } from '@vouch-protocol-official/sdk';
 *
 * console.log(sampleWorkloads({ seedRoot: 'uS', handles: ['w-1', 'w-2', 'w-3'], sampleSize: 2 }));
 * ```
 */
export function sampleWorkloads(options: SampleWorkloadsOptions): string[] {
  return ask('restraint.sampleWorkloads', { ...options }, 'selected', 'ls');
}

export interface RequiredSampleSizeOptions {
  workloadCount: number;
  policy?: Json | null;
}

/**
 * The smallest sample a verifier's policy accepts.
 *
 * @example
 * ```ts
 * import { requiredSampleSize } from '@vouch-protocol-official/sdk';
 *
 * console.log(requiredSampleSize({ workloadCount: 9 }));
 * ```
 */
export function requiredSampleSize(options: RequiredSampleSizeOptions): number {
  return ask('restraint.requiredSampleSize', { ...options }, 'sampleSize', 'i');
}

export interface BuildRestraintOpeningsOptions extends PacingProofs {
  accounting: Json;
  perRecord: Json;
}

/**
 * One opening per workload, added up from the amounts and blindings you
 * kept.
 *
 * @example
 * ```ts
 * import { workloadCommitment, workRecord, buildRestraintOpenings, Signer, generateDidKeyIdentity, enrollCensusDevice, buildCensus } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = Signer.fromKeypair(id);
 * const keys = { [operator.getDid()]: await operator.getPublicKeyMultikey() };
 * const enrolled = await enrollCensusDevice(operator, {
 *   deviceDid: operator.getDid(),
 *   deviceId: 'serial-1',
 *   hardwareAttestation: { quote: 'evidence from the device' },
 * });
 * const census = buildCensus(operator.getDid(), [enrolled], keys).census!;
 * const workload = workloadCommitment({ workloadId: 'train-1', salt: 'uAAECAwQFBgcICQoLDA0ODw' });
 * const work = await workRecord(operator, {
 *   censusCommitment: census.commitmentDigest,
 *   period: '2027-01',
 *   workload,
 *   magnitude: 12,
 * });
 * const accounting = {
 *   census,
 *   period: '2027-01',
 *   records: [{ record: work.credential, publicKey: keys[operator.getDid()] }],
 * };
 * const openings = buildRestraintOpenings({
 *   accounting,
 *   perRecord: { [operator.getDid()]: { magnitude: 12, blinding: work.blinding as string } },
 * });
 * console.log(openings.length);
 * ```
 */
export function buildRestraintOpenings(options: BuildRestraintOpeningsOptions): unknown[] {
  return ask('restraint.buildOpenings', { ...options, ...proofRule(options) }, 'openings', 'la');
}

export interface AttestRestraintOptions extends PacingSigning, PacingProofs {
  accounting: Json;
  ceiling: number;
  quota: number;
  mode?: string | null;
  openings?: readonly Json[];
  seedRoot?: string | null;
  sampleSize?: number;
  externalProof?: Json | null;
  totalOpening?: Json | null;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * The operator's signed statement that the period kept its ceiling and
 * quota.
 *
 * @example
 * ```ts
 * import { workloadCommitment, workRecord, buildRestraintOpenings, attestRestraint, Signer, generateDidKeyIdentity, enrollCensusDevice, buildCensus } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = Signer.fromKeypair(id);
 * const keys = { [operator.getDid()]: await operator.getPublicKeyMultikey() };
 * const enrolled = await enrollCensusDevice(operator, {
 *   deviceDid: operator.getDid(),
 *   deviceId: 'serial-1',
 *   hardwareAttestation: { quote: 'evidence from the device' },
 * });
 * const census = buildCensus(operator.getDid(), [enrolled], keys).census!;
 * const workload = workloadCommitment({ workloadId: 'train-1', salt: 'uAAECAwQFBgcICQoLDA0ODw' });
 * const work = await workRecord(operator, {
 *   censusCommitment: census.commitmentDigest,
 *   period: '2027-01',
 *   workload,
 *   magnitude: 12,
 * });
 * const accounting = {
 *   census,
 *   period: '2027-01',
 *   records: [{ record: work.credential, publicKey: keys[operator.getDid()] }],
 * };
 * const openings = buildRestraintOpenings({
 *   accounting,
 *   perRecord: { [operator.getDid()]: { magnitude: 12, blinding: work.blinding as string } },
 * });
 * const attestation = await attestRestraint(operator, { accounting, ceiling: 100, quota: 1000, openings });
 * console.log(attestation.proof);
 * ```
 */
export function attestRestraint(signer: Signer, options: AttestRestraintOptions): Promise<Json> {
  return signed(signer, 'restraint.attestRestraint', 'operator', { ...options, ...proofRule(options) });
}

export interface VerifyRestraintOptions extends PacingProofs {
  attestation: Json;
  operatorPublicKey: BudgetPublicKey;
  accounting: Json;
  policy?: Json | null;
  sampleSeed?: string | null;
  log?: Json | null;
  logEntries?: readonly unknown[];
  digestEntries?: readonly number[];
  devicePublicKeys?: Record<string, BudgetPublicKey>;
  /**
   * What your proof backend answered, under the `key` of the `proofCheck` an
   * earlier call gave back: `{ [proofCheck.key]: true }`. An answer under any
   * other key is not counted.
   */
  proofResults?: Json | null;
}

/**
 * Check an attestation against your own view of the period.
 *
 * In external-proof mode the answer's `proofCheck` holds `backend`, `proof`,
 * `params` and `key`. Run your backend on `proof` and `params`, then call again
 * with `proofResults: { [key]: answer }`.
 *
 * @example
 * ```ts
 * import { workloadCommitment, workRecord, buildRestraintOpenings, attestRestraint, verifyRestraint, Signer, generateDidKeyIdentity, enrollCensusDevice, buildCensus } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = Signer.fromKeypair(id);
 * const keys = { [operator.getDid()]: await operator.getPublicKeyMultikey() };
 * const enrolled = await enrollCensusDevice(operator, {
 *   deviceDid: operator.getDid(),
 *   deviceId: 'serial-1',
 *   hardwareAttestation: { quote: 'evidence from the device' },
 * });
 * const census = buildCensus(operator.getDid(), [enrolled], keys).census!;
 * const workload = workloadCommitment({ workloadId: 'train-1', salt: 'uAAECAwQFBgcICQoLDA0ODw' });
 * const work = await workRecord(operator, {
 *   censusCommitment: census.commitmentDigest,
 *   period: '2027-01',
 *   workload,
 *   magnitude: 12,
 * });
 * const accounting = {
 *   census,
 *   period: '2027-01',
 *   records: [{ record: work.credential, publicKey: keys[operator.getDid()] }],
 * };
 * const openings = buildRestraintOpenings({
 *   accounting,
 *   perRecord: { [operator.getDid()]: { magnitude: 12, blinding: work.blinding as string } },
 * });
 * const attestation = await attestRestraint(operator, { accounting, ceiling: 100, quota: 1000, openings });
 * const answer = verifyRestraint({ attestation, operatorPublicKey: keys[operator.getDid()], accounting });
 * console.log(answer.reasons);
 * ```
 */
export function verifyRestraint(options: VerifyRestraintOptions): Json {
  return askAll('restraint.verifyRestraint', { ...options, ...proofRule(options), operatorPublicKey: keyMember(options.operatorPublicKey), devicePublicKeys: keyMap(options.devicePublicKeys) }, { reasons: 'ls', seedBasis: 's?', proofCheck: 'o?' });
}
