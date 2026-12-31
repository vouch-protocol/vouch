/**
 * Red lines committed before anyone measures against them (new in
 * 6.0.0), as `vouch.profiles.pacing.redline` does it in Python. The rules,
 * and every reason, are the Rust core's. Records are JSON objects. An error
 * is a refusal.
 */

import type { Signer } from '../signer';
import type { BudgetPublicKey } from './budgets';
import {
  ask,
  askAll,
  keyList,
  keyMember,
  proofRule,
  signed,
  type Json,
  type PacingProofs,
  type PacingSigning,
  type PacingTime,
} from './rules';

/**
 * One named red line, `{name, measurement, comparison, value, consequence}`,
 * checked.
 *
 * @example
 * ```ts
 * import { redlineThreshold } from '@vouch-protocol-official/sdk';
 *
 * const threshold = redlineThreshold({ name: 'bio', measurement: 'm-bio', comparison: '>=', value: 0.5, consequence: 'halt' });
 * console.log(threshold);
 * ```
 */
export function redlineThreshold(threshold: Json): Json {
  return ask('redline.threshold', { threshold }, 'threshold', 'o');
}

/**
 * Rebuild a threshold from its canonical form.
 *
 * @example
 * ```ts
 * import { redlineThreshold, redlineThresholdFromValue } from '@vouch-protocol-official/sdk';
 *
 * const threshold = redlineThreshold({ name: 'bio', measurement: 'm-bio', comparison: '>=', value: 0.5, consequence: 'halt' });
 * console.log(redlineThresholdFromValue(threshold));
 * ```
 */
export function redlineThresholdFromValue(value: unknown): Json {
  return ask('redline.thresholdFromDict', { value }, 'threshold', 'o');
}

export interface ThresholdCrossedOptions {
  threshold: Json;
  measured: unknown;
}

/**
 * True when a measurement crosses the red line.
 *
 * @example
 * ```ts
 * import { redlineThreshold, thresholdCrossed } from '@vouch-protocol-official/sdk';
 *
 * const threshold = redlineThreshold({ name: 'bio', measurement: 'm-bio', comparison: '>=', value: 0.5, consequence: 'halt' });
 * console.log(thresholdCrossed({ threshold, measured: 0.9 })); // true
 * ```
 */
export function thresholdCrossed(options: ThresholdCrossedOptions): boolean {
  return ask('redline.crossed', { ...options }, 'crossed', 'b');
}

export interface CommitRedlinePolicyOptions {
  thresholds: readonly Json[];
  blindings?: Json | null;
}

/**
 * A threshold set with a fresh blinding for each that has none. Keep it
 * secret.
 *
 * @example
 * ```ts
 * import { redlineThreshold, commitRedlinePolicy } from '@vouch-protocol-official/sdk';
 *
 * const threshold = redlineThreshold({ name: 'bio', measurement: 'm-bio', comparison: '>=', value: 0.5, consequence: 'halt' });
 * const policy = commitRedlinePolicy({ thresholds: [threshold] });
 * console.log(Object.keys(policy));
 * ```
 */
export function commitRedlinePolicy(options: CommitRedlinePolicyOptions): Json {
  return ask('redline.commitPolicy', { ...options }, 'policy', 'o');
}

/**
 * The names, leaves, root and size of a committed policy.
 *
 * @example
 * ```ts
 * import { redlineThreshold, commitRedlinePolicy, redlinePolicyRoot } from '@vouch-protocol-official/sdk';
 *
 * const threshold = redlineThreshold({ name: 'bio', measurement: 'm-bio', comparison: '>=', value: 0.5, consequence: 'halt' });
 * const policy = commitRedlinePolicy({ thresholds: [threshold] });
 * console.log(redlinePolicyRoot(policy).root);
 * ```
 */
export function redlinePolicyRoot(policy: Json): Json {
  return askAll('redline.policyRoot', { policy }, { names: 'ls', leaves: 'la', root: 's', cardinality: 'i' });
}

export interface OpenThresholdOptions {
  policy: Json;
  name: string;
}

/**
 * Open one threshold and leave the rest closed.
 *
 * @example
 * ```ts
 * import { redlineThreshold, commitRedlinePolicy, openThreshold } from '@vouch-protocol-official/sdk';
 *
 * const threshold = redlineThreshold({ name: 'bio', measurement: 'm-bio', comparison: '>=', value: 0.5, consequence: 'halt' });
 * const policy = commitRedlinePolicy({ thresholds: [threshold] });
 * console.log(openThreshold({ policy, name: 'bio' }));
 * ```
 */
export function openThreshold(options: OpenThresholdOptions): Json {
  return ask('redline.openThreshold', { ...options }, 'reveal', 'o');
}

export interface VerifyOpenedThresholdOptions extends PacingProofs {
  reveal: unknown;
  policy: Json;
  operatorPublicKey: BudgetPublicKey;
}

/**
 * The reasons an opened threshold does not match the published policy. None
 * means it does.
 *
 * @example
 * ```ts
 * import { redlineThreshold, commitRedlinePolicy, openThreshold, verifyOpenedThreshold, publishRedlinePolicy, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = Signer.fromKeypair(id);
 * const threshold = redlineThreshold({ name: 'bio', measurement: 'm-bio', comparison: '>=', value: 0.5, consequence: 'halt' });
 * const policy = commitRedlinePolicy({ thresholds: [threshold] });
 * const published = await publishRedlinePolicy(operator, { policy });
 * const operatorPublicKey = await operator.getPublicKeyMultikey();
 * const reveal = openThreshold({ policy, name: 'bio' });
 * console.log(verifyOpenedThreshold({ reveal, policy: published, operatorPublicKey })); // []
 * ```
 */
export function verifyOpenedThreshold(options: VerifyOpenedThresholdOptions): string[] {
  return ask('redline.verifyOpen', { ...options, ...proofRule(options), operatorPublicKey: keyMember(options.operatorPublicKey) }, 'reasons', 'ls');
}

export interface PublishRedlinePolicyOptions extends PacingSigning {
  policy: Json;
  logIndex?: number;
  supersedes?: string | null;
  supersedesIndex?: number;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * The operator's signed policy commitment, which shows no threshold.
 *
 * @example
 * ```ts
 * import { redlineThreshold, commitRedlinePolicy, publishRedlinePolicy, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = Signer.fromKeypair(id);
 * const threshold = redlineThreshold({ name: 'bio', measurement: 'm-bio', comparison: '>=', value: 0.5, consequence: 'halt' });
 * const policy = commitRedlinePolicy({ thresholds: [threshold] });
 * const published = await publishRedlinePolicy(operator, { policy });
 * const operatorPublicKey = await operator.getPublicKeyMultikey();
 * console.log(published.proof);
 * ```
 */
export function publishRedlinePolicy(signer: Signer, options: PublishRedlinePolicyOptions): Promise<Json> {
  return signed(signer, 'redline.publishPolicy', 'operator', { ...options });
}

export interface MeasurementRecordOptions extends PacingSigning {
  measurement: string;
  value: number;
  subjectOfMeasurement: string;
  logIndex?: number;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * An evaluator's signed measurement.
 *
 * @example
 * ```ts
 * import { measurementRecord, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const evaluator = Signer.fromKeypair(id);
 * const record = await measurementRecord(evaluator, { measurement: 'm-bio', value: 0.25, subjectOfMeasurement: 'model-1' });
 * console.log(record.proof);
 * ```
 */
export function measurementRecord(signer: Signer, options: MeasurementRecordOptions): Promise<Json> {
  return signed(signer, 'redline.measurementRecord', 'evaluator', { ...options });
}

export interface CheckRedlineOrderingOptions extends PacingProofs {
  policy: Json;
  measurement: Json;
  operatorPublicKey?: BudgetPublicKey | null;
  evaluatorPublicKey: BudgetPublicKey;
  operatorPublicKeys?: readonly BudgetPublicKey[];
  operatorDid?: string | null;
  log?: Json | null;
  logEntries?: readonly unknown[];
  digestEntries?: readonly number[];
  policyHistory?: unknown;
  allowAssertedOrdering?: boolean;
}

/**
 * Whether the policy is the one that governed the measurement.
 *
 * @example
 * ```ts
 * import { redlineThreshold, commitRedlinePolicy, publishRedlinePolicy, measurementRecord, checkRedlineOrdering, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = Signer.fromKeypair(id);
 * const threshold = redlineThreshold({ name: 'bio', measurement: 'm-bio', comparison: '>=', value: 0.5, consequence: 'halt' });
 * const policy = commitRedlinePolicy({ thresholds: [threshold] });
 * const published = await publishRedlinePolicy(operator, { policy });
 * const operatorPublicKey = await operator.getPublicKeyMultikey();
 * const measurement = await measurementRecord(operator, { measurement: 'm-bio', value: 0.25, subjectOfMeasurement: 'model-1' });
 * const answer = checkRedlineOrdering({
 *   policy: published,
 *   measurement,
 *   operatorPublicKey,
 *   evaluatorPublicKey: operatorPublicKey,
 * });
 * console.log(answer.reasons);
 * ```
 */
export function checkRedlineOrdering(options: CheckRedlineOrderingOptions): Json {
  return askAll('redline.checkOrdering', { ...options, ...proofRule(options), operatorPublicKey: keyMember(options.operatorPublicKey), evaluatorPublicKey: keyMember(options.evaluatorPublicKey), operatorPublicKeys: keyList(options.operatorPublicKeys) }, { reasons: 'ls', ordering: 's?' });
}

export interface VerifyPolicyAmendmentsOptions extends PacingProofs {
  credentials: readonly Json[];
  operatorPublicKey: BudgetPublicKey;
  log?: Json | null;
  evidence?: Json | null;
  allowAssertedOrdering?: boolean;
}

/**
 * Check the versions of a policy, oldest first.
 *
 * @example
 * ```ts
 * import { redlineThreshold, commitRedlinePolicy, publishRedlinePolicy, verifyPolicyAmendments, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = Signer.fromKeypair(id);
 * const threshold = redlineThreshold({ name: 'bio', measurement: 'm-bio', comparison: '>=', value: 0.5, consequence: 'halt' });
 * const policy = commitRedlinePolicy({ thresholds: [threshold] });
 * const published = await publishRedlinePolicy(operator, { policy });
 * const operatorPublicKey = await operator.getPublicKeyMultikey();
 * console.log(verifyPolicyAmendments({ credentials: [published], operatorPublicKey, allowAssertedOrdering: true }).reasons);
 * ```
 */
export function verifyPolicyAmendments(options: VerifyPolicyAmendmentsOptions): Json {
  return askAll('redline.verifyAmendmentChain', { ...options, ...proofRule(options), operatorPublicKey: keyMember(options.operatorPublicKey) }, { reasons: 'ls', ordering: 's?' });
}
