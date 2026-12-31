/**
 * Oversight work measured against the compute it watches (new in
 * 6.0.0), as `vouch.profiles.pacing.oversight` does it in Python. The
 * rules, and every reason, are the Rust core's. Records are JSON objects. An
 * error is a refusal.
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

export interface OversightReceiptKeyOptions {
  performer: string;
  nonce: string;
}

/**
 * The ledger key of one receipt: its performer and nonce together.
 *
 * @example
 * ```ts
 * import { oversightReceiptKey } from '@vouch-protocol-official/sdk';
 *
 * console.log(oversightReceiptKey({ performer: 'did:web:lab.example', nonce: 'n-1' }));
 * ```
 */
export function oversightReceiptKey(options: OversightReceiptKeyOptions): string {
  return ask('oversight.receiptKey', { ...options }, 'key', 's');
}

export interface OversightReceiptOptions extends PacingSigning {
  workClass: string;
  measure: number;
  period: string;
  artifactDigests: readonly string[];
  nonce: string;
  independence?: string | null;
  unit?: string | null;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * A signed receipt for oversight work, bound to the artifacts it looked at.
 *
 * @example
 * ```ts
 * import { oversightReceipt, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const performer = Signer.fromKeypair(id);
 * const receipt = await oversightReceipt(performer, {
 *   workClass: 'human-review',
 *   measure: 8,
 *   period: '2027-01',
 *   artifactDigests: ['uA'],
 *   nonce: 'n-1',
 * });
 * console.log(receipt.proof);
 * ```
 */
export function oversightReceipt(signer: Signer, options: OversightReceiptOptions): Promise<Json> {
  return signed(signer, 'oversight.oversightReceipt', 'performer', { ...options });
}

export interface RegisterOversightMeasureOptions {
  ledger?: Json | null;
  key: string;
  measure: number;
}

/**
 * Make a receipt's measure available in the ledger.
 *
 * @example
 * ```ts
 * import { registerOversightMeasure } from '@vouch-protocol-official/sdk';
 *
 * console.log(registerOversightMeasure({ key: 'a', measure: 8 }));
 * ```
 */
export function registerOversightMeasure(options: RegisterOversightMeasureOptions): Json {
  return ask('oversight.register', { ...options }, 'ledger', 'o');
}

export interface AvailableOversightOptions {
  ledger?: Json | null;
  key: string;
  measure: number;
}

/**
 * How much of a receipt's measure is still unspent.
 *
 * @example
 * ```ts
 * import { availableOversight } from '@vouch-protocol-official/sdk';
 *
 * console.log(availableOversight({ key: 'a', measure: 8 })); // 8
 * ```
 */
export function availableOversight(options: AvailableOversightOptions): number {
  return ask('oversight.available', { ...options }, 'available', 'n');
}

export interface SpendOversightOptions {
  ledger?: Json | null;
  key: string;
  amount: number;
}

/**
 * Spend part or all of a receipt's measure.
 *
 * @example
 * ```ts
 * import { registerOversightMeasure, spendOversight } from '@vouch-protocol-official/sdk';
 *
 * const ledger = registerOversightMeasure({ key: 'a', measure: 8 });
 * console.log(spendOversight({ ledger, key: 'a', amount: 1 }));
 * ```
 */
export function spendOversight(options: SpendOversightOptions): Json {
  return ask('oversight.spend', { ...options }, 'ledger', 'o');
}

export interface AccumulateOversightOptions extends PacingProofs {
  receipts: readonly Json[];
  stepArtifacts: readonly string[];
  period: string;
  publicKeys: Record<string, BudgetPublicKey>;
  ledger?: Json | null;
  classWeights?: Json | null;
  independenceWeights?: Json | null;
}

/**
 * The weighted oversight bound to a step's own artifacts.
 *
 * @example
 * ```ts
 * import { oversightReceipt, accumulateOversight, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const performer = Signer.fromKeypair(id);
 * const receipt = await oversightReceipt(performer, {
 *   workClass: 'human-review',
 *   measure: 8,
 *   period: '2027-01',
 *   artifactDigests: ['uA'],
 *   nonce: 'n-1',
 * });
 * const publicKeys = { [performer.getDid()]: await performer.getPublicKeyMultikey() };
 * const { accumulation, ledger } = accumulateOversight({
 *   receipts: [receipt],
 *   stepArtifacts: ['uA'],
 *   period: '2027-01',
 *   publicKeys,
 * });
 * console.log(accumulation.total);
 * ```
 */
export function accumulateOversight(options: AccumulateOversightOptions): Json {
  return askAll('oversight.accumulate', { ...options, ...proofRule(options), publicKeys: keyMap(options.publicKeys) }, { accumulation: 'o', ledger: 'o' });
}

export interface CheckOversightRatioOptions {
  computeMeasure: number;
  accumulation: Json;
  ratio: number;
  classFloors?: Json | null;
}

/**
 * The reasons the oversight is too little for this compute. None means it is
 * enough.
 *
 * @example
 * ```ts
 * import { oversightReceipt, accumulateOversight, checkOversightRatio, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const performer = Signer.fromKeypair(id);
 * const receipt = await oversightReceipt(performer, {
 *   workClass: 'human-review',
 *   measure: 8,
 *   period: '2027-01',
 *   artifactDigests: ['uA'],
 *   nonce: 'n-1',
 * });
 * const publicKeys = { [performer.getDid()]: await performer.getPublicKeyMultikey() };
 * const { accumulation, ledger } = accumulateOversight({
 *   receipts: [receipt],
 *   stepArtifacts: ['uA'],
 *   period: '2027-01',
 *   publicKeys,
 * });
 * console.log(checkOversightRatio({ computeMeasure: 1, accumulation, ratio: 1 })); // []
 * ```
 */
export function checkOversightRatio(options: CheckOversightRatioOptions): string[] {
  return ask('oversight.checkRatio', { ...options }, 'reasons', 'ls');
}

export interface AuthorizeOversightStepOptions extends PacingSigning {
  stepId: string;
  computeMeasure: number;
  accumulation: Json;
  ratio: number;
  ledger: Json;
  policyReference?: string | null;
  classFloors?: Json | null;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * The operator's signed authorization of a step, and the ledger with the
 * receipts spent. Keep the new ledger.
 *
 * @example
 * ```ts
 * import { oversightReceipt, accumulateOversight, authorizeOversightStep, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const performer = Signer.fromKeypair(id);
 * const receipt = await oversightReceipt(performer, {
 *   workClass: 'human-review',
 *   measure: 8,
 *   period: '2027-01',
 *   artifactDigests: ['uA'],
 *   nonce: 'n-1',
 * });
 * const publicKeys = { [performer.getDid()]: await performer.getPublicKeyMultikey() };
 * const { accumulation, ledger } = accumulateOversight({
 *   receipts: [receipt],
 *   stepArtifacts: ['uA'],
 *   period: '2027-01',
 *   publicKeys,
 * });
 * const step = await authorizeOversightStep(performer, {
 *   stepId: 'step-1',
 *   computeMeasure: 1,
 *   accumulation,
 *   ratio: 1,
 *   ledger,
 * });
 * console.log(step.credential);
 * ```
 */
export function authorizeOversightStep(signer: Signer, options: AuthorizeOversightStepOptions): Promise<Json> {
  return signedAnswer(signer, 'oversight.authorizeStep', 'operator', { ...options }, { credential: 'o', ledger: 'o' }, 'credential');
}

export interface VerifyOversightAuthorizationOptions extends PacingProofs {
  authorization: unknown;
  publicKey: BudgetPublicKey;
  expectedRatio?: number;
  /** Refuse an authorization for any other step. New in 6.1.0. */
  expectedStep?: string;
}

/**
 * The reasons a published authorization does not hold. None means it does.
 *
 * @example
 * ```ts
 * import { oversightReceipt, accumulateOversight, authorizeOversightStep, verifyOversightAuthorization, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const performer = Signer.fromKeypair(id);
 * const receipt = await oversightReceipt(performer, {
 *   workClass: 'human-review',
 *   measure: 8,
 *   period: '2027-01',
 *   artifactDigests: ['uA'],
 *   nonce: 'n-1',
 * });
 * const publicKeys = { [performer.getDid()]: await performer.getPublicKeyMultikey() };
 * const { accumulation, ledger } = accumulateOversight({
 *   receipts: [receipt],
 *   stepArtifacts: ['uA'],
 *   period: '2027-01',
 *   publicKeys,
 * });
 * const step = await authorizeOversightStep(performer, {
 *   stepId: 'step-1',
 *   computeMeasure: 1,
 *   accumulation,
 *   ratio: 1,
 *   ledger,
 * });
 * const publicKey = await performer.getPublicKeyMultikey();
 * console.log(verifyOversightAuthorization({ authorization: step.credential, publicKey })); // []
 * ```
 */
export function verifyOversightAuthorization(options: VerifyOversightAuthorizationOptions): string[] {
  return ask('oversight.verifyAuthorization', { ...options, ...proofRule(options), publicKey: keyMember(options.publicKey) }, 'reasons', 'ls');
}

/**
 * The nonces a set of receipts carries, in order.
 *
 * @example
 * ```ts
 * import { oversightReceipt, receiptNonces, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const performer = Signer.fromKeypair(id);
 * const receipt = await oversightReceipt(performer, {
 *   workClass: 'human-review',
 *   measure: 8,
 *   period: '2027-01',
 *   artifactDigests: ['uA'],
 *   nonce: 'n-1',
 * });
 * console.log(receiptNonces([receipt])); // ['n-1']
 * ```
 */
export function receiptNonces(receipts: readonly Json[]): unknown[] {
  return ask('oversight.receiptNonces', { receipts }, 'nonces', 'la');
}
