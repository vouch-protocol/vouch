/**
 * Compute counted in two books, the operator's and the provider's (new in
 * the next release), as `vouch.profiles.pacing.custody` does it in Python.
 * The rules, and every reason, are the Rust core's. Records are JSON
 * objects. An error is a refusal.
 */

import type { Signer } from '../signer';
import type { BudgetPublicKey } from './budgets';
import { ask, askAll, keyMap, keyMember, signed, signedAnswer, type Json, type PacingTime } from './rules';

export interface ComputeMandateOptions {
  operator: string;
  period: string;
  envelope: number;
  perWorkloadCeiling?: number;
  providerEnvelopes?: Json | null;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * The signed authority under which workloads may be admitted for a period.
 *
 * @example
 * ```ts
 * import { computeMandate, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const issuer = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const mandate = await computeMandate(issuer, {
 *   operator: issuer.getDid(),
 *   period: '2027-01',
 *   envelope: 100,
 * });
 * const mandatePublicKey = await issuer.getPublicKeyMultikey();
 * console.log(mandate.proof);
 * ```
 */
export function computeMandate(signer: Signer, options: ComputeMandateOptions): Promise<Json> {
  return signed(signer, 'custody.computeMandate', 'issuer', { ...options });
}

/**
 * The identifier that binds receipts to a mandate.
 *
 * @example
 * ```ts
 * import { computeMandate, mandateId, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const issuer = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const mandate = await computeMandate(issuer, {
 *   operator: issuer.getDid(),
 *   period: '2027-01',
 *   envelope: 100,
 * });
 * const mandatePublicKey = await issuer.getPublicKeyMultikey();
 * console.log(mandateId(mandate));
 * ```
 */
export function mandateId(mandate: Json): string {
  return ask('custody.mandateId', { mandate }, 'mandateId', 's');
}

export interface AllocationReceiptOptions {
  mandate: Json;
  workloadId: string;
  period: string;
  magnitude: number;
  magnitudeCommitment?: string | null;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * A provider's signed receipt for an admitted workload.
 *
 * @example
 * ```ts
 * import { computeMandate, allocationReceipt, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const issuer = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const mandate = await computeMandate(issuer, {
 *   operator: issuer.getDid(),
 *   period: '2027-01',
 *   envelope: 100,
 * });
 * const mandatePublicKey = await issuer.getPublicKeyMultikey();
 * const receipt = await allocationReceipt(issuer, { mandate, workloadId: 'w-1', period: '2027-01', magnitude: 5 });
 * console.log(receipt.proof);
 * ```
 */
export function allocationReceipt(signer: Signer, options: AllocationReceiptOptions): Promise<Json> {
  return signed(signer, 'custody.allocationReceipt', 'signerDid', { ...options });
}

export interface AdmissionLimitOptions {
  mandate: Json;
  mandatePublicKey: BudgetPublicKey;
  providerDid: string;
  tally?: number;
  admitted?: unknown;
}

/**
 * A provider's limit under a mandate, or the reason it has none.
 *
 * @example
 * ```ts
 * import { computeMandate, admissionLimit, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const issuer = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const mandate = await computeMandate(issuer, {
 *   operator: issuer.getDid(),
 *   period: '2027-01',
 *   envelope: 100,
 * });
 * const mandatePublicKey = await issuer.getPublicKeyMultikey();
 * console.log(admissionLimit({ mandate, mandatePublicKey, providerDid: 'did:web:north.example' }).limit);
 * ```
 */
export function admissionLimit(options: AdmissionLimitOptions): Json {
  return askAll('custody.admissionLimit', { ...options, mandatePublicKey: keyMember(options.mandatePublicKey) }, { limit: 'i?', reason: 's?', envelope: 'i', ceiling: 'i?' });
}

export interface AdmitWorkloadOptions {
  mandate: Json;
  mandatePublicKey: BudgetPublicKey;
  providerDid: string;
  workloadId: string;
  period: string;
  magnitude: number;
  tally?: number;
  admitted?: unknown;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * Admit a workload and sign its receipt, or refuse with a reason. Keep the
 * new `tally` and `admitted`.
 *
 * @example
 * ```ts
 * import { computeMandate, admitWorkload, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const issuer = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const mandate = await computeMandate(issuer, {
 *   operator: issuer.getDid(),
 *   period: '2027-01',
 *   envelope: 100,
 * });
 * const mandatePublicKey = await issuer.getPublicKeyMultikey();
 * const answer = await admitWorkload(issuer, {
 *   mandate,
 *   mandatePublicKey,
 *   providerDid: issuer.getDid(),
 *   workloadId: 'w-1',
 *   period: '2027-01',
 *   magnitude: 5,
 * });
 * console.log(answer.reason, answer.tally);
 * ```
 */
export function admitWorkload(signer: Signer, options: AdmitWorkloadOptions): Promise<Json> {
  return signedAnswer(signer, 'custody.admit', 'signerDid', { ...options, mandatePublicKey: keyMember(options.mandatePublicKey) }, { receipt: 'o?', reason: 's?', tally: 'i', admitted: 'a' }, 'receipt');
}

export interface DeclaredComputeLedgerOptions {
  period: string;
  entries: readonly Json[];
  mandate?: Json | null;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * The operator's signed account of a period.
 *
 * @example
 * ```ts
 * import { declaredComputeLedger, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const ledger = await declaredComputeLedger(operator, {
 *   period: '2027-01',
 *   entries: [{ workload: 'w-1', provider: 'did:web:north.example', magnitude: 3 }],
 * });
 * const operatorPublicKey = await operator.getPublicKeyMultikey();
 * console.log(ledger.proof);
 * ```
 */
export function declaredComputeLedger(signer: Signer, options: DeclaredComputeLedgerOptions): Promise<Json> {
  return signed(signer, 'custody.declaredLedger', 'operator', { ...options });
}

export interface ReconcileComputeOptions {
  ledger: unknown;
  receipts: readonly Json[];
  operatorPublicKey: BudgetPublicKey;
  providerPublicKeys: Record<string, BudgetPublicKey>;
  mandate?: Json | null;
  mandatePublicKey?: BudgetPublicKey | null;
  tolerance?: number;
}

/**
 * Where the operator's ledger and the providers' receipts differ.
 *
 * @example
 * ```ts
 * import { declaredComputeLedger, reconcileCompute, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const ledger = await declaredComputeLedger(operator, {
 *   period: '2027-01',
 *   entries: [{ workload: 'w-1', provider: 'did:web:north.example', magnitude: 3 }],
 * });
 * const operatorPublicKey = await operator.getPublicKeyMultikey();
 * console.log(reconcileCompute({ ledger, receipts: [], operatorPublicKey, providerPublicKeys: {} }));
 * ```
 */
export function reconcileCompute(options: ReconcileComputeOptions): unknown[] {
  return ask('custody.reconcile', { ...options, operatorPublicKey: keyMember(options.operatorPublicKey), providerPublicKeys: keyMap(options.providerPublicKeys), mandatePublicKey: keyMember(options.mandatePublicKey) }, 'divergences', 'la');
}

export interface ProviderAggregateOptions {
  counterparty: string;
  period: string;
  totalMagnitude: number;
  workloadCount?: number;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * A provider's signed total for a party that has not enrolled.
 *
 * @example
 * ```ts
 * import { providerAggregate, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const provider = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const total = await providerAggregate(provider, { counterparty: 'did:web:other.example', period: '2027-01', totalMagnitude: 40 });
 * console.log(total.proof);
 * ```
 */
export function providerAggregate(signer: Signer, options: ProviderAggregateOptions): Promise<Json> {
  return signed(signer, 'custody.providerAggregate', 'signerDid', { ...options });
}
