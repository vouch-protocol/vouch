/**
 * Steps registered before they begin (new in the next release), as
 * `vouch.profiles.pacing.prereg` does it in Python. The rules, and every
 * reason, are the Rust core's. Records are JSON objects. An error is a
 * refusal.
 */

import type { Signer } from '../signer';
import type { BudgetPublicKey } from './budgets';
import { ask, askAll, keyMap, keyMember, signed, timeMember, timeOrNow, type Json, type PacingTime } from './rules';

/**
 * The digest that fixes a step's configuration.
 *
 * @example
 * ```ts
 * import { configurationDigest } from '@vouch-protocol-official/sdk';
 *
 * console.log(configurationDigest({ model: 'm-1' }));
 * ```
 */
export function configurationDigest(configuration: unknown): string {
  return ask('prereg.configurationDigest', { configuration }, 'digest', 's');
}

/**
 * The digest that fixes a step's evaluation plan.
 *
 * @example
 * ```ts
 * import { evaluationPlanDigest } from '@vouch-protocol-official/sdk';
 *
 * console.log(evaluationPlanDigest({ evaluations: ['bio'] }));
 * ```
 */
export function evaluationPlanDigest(evaluationPlan: unknown): string {
  return ask('prereg.evaluationPlanDigest', { evaluationPlan }, 'digest', 's');
}

/**
 * The digest that execution, objection and results records bind to.
 *
 * @example
 * ```ts
 * import { stepRegistrationDigest } from '@vouch-protocol-official/sdk';
 *
 * console.log(stepRegistrationDigest({ id: 'urn:registration' }));
 * ```
 */
export function stepRegistrationDigest(registration: unknown): string {
  return ask('prereg.registrationDigest', { registration }, 'digest', 's');
}

export interface RegisterStepOptions {
  stepId: string;
  configuration: Json;
  evaluationPlan: Json;
  minSeconds: number;
  objectionAuthorities: readonly string[];
  opensAt: PacingTime;
  supersedes?: string | null;
  logReference?: Json | null;
  id?: string | null;
}

/**
 * The operator's signed registration of a step before it begins.
 *
 * @example
 * ```ts
 * import { registerStep, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const registration = await registerStep(operator, {
 *   stepId: 'step-1',
 *   configuration: { model: 'm-1' },
 *   evaluationPlan: { evaluations: ['bio'] },
 *   minSeconds: 100,
 *   objectionAuthorities: ['did:web:authority.example'],
 *   opensAt: '2026-01-01T00:00:00Z',
 * });
 * console.log(registration.proof);
 * ```
 */
export function registerStep(signer: Signer, options: RegisterStepOptions): Promise<Json> {
  return signed(signer, 'prereg.registerStep', 'operator', { ...options, opensAt: timeMember(options.opensAt) }, false);
}

export interface ObjectToStepOptions {
  registration: Json;
  reasonCode: string;
  statement?: string | null;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * An authority's signed objection to a registered step.
 *
 * @example
 * ```ts
 * import { registerStep, objectToStep, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const registration = await registerStep(operator, {
 *   stepId: 'step-1',
 *   configuration: { model: 'm-1' },
 *   evaluationPlan: { evaluations: ['bio'] },
 *   minSeconds: 100,
 *   objectionAuthorities: ['did:web:authority.example'],
 *   opensAt: '2026-01-01T00:00:00Z',
 * });
 * const objection = await objectToStep(operator, { registration, reasonCode: 'plan-too-narrow' });
 * console.log(objection.proof);
 * ```
 */
export function objectToStep(signer: Signer, options: ObjectToStepOptions): Promise<Json> {
  return signed(signer, 'prereg.objectToStep', 'objector', { ...options });
}

export interface IssueExecutionOptions {
  registration: Json;
  logIndex?: number;
  logTreeSize?: number;
  inclusionProof?: readonly string[];
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * The operator's signed execution record, for after the objection window.
 *
 * @example
 * ```ts
 * import { registerStep, issueExecution, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const registration = await registerStep(operator, {
 *   stepId: 'step-1',
 *   configuration: { model: 'm-1' },
 *   evaluationPlan: { evaluations: ['bio'] },
 *   minSeconds: 100,
 *   objectionAuthorities: ['did:web:authority.example'],
 *   opensAt: '2026-01-01T00:00:00Z',
 * });
 * const execution = await issueExecution(operator, { registration });
 * console.log(execution.proof);
 * ```
 */
export function issueExecution(signer: Signer, options: IssueExecutionOptions): Promise<Json> {
  return signed(signer, 'prereg.issueExecution', 'operator', { ...options });
}

/**
 * When the objection window closes, by the registration's own dates.
 *
 * @example
 * ```ts
 * import { registerStep, objectionWindowClosesAt, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const registration = await registerStep(operator, {
 *   stepId: 'step-1',
 *   configuration: { model: 'm-1' },
 *   evaluationPlan: { evaluations: ['bio'] },
 *   minSeconds: 100,
 *   objectionAuthorities: ['did:web:authority.example'],
 *   opensAt: '2026-01-01T00:00:00Z',
 * });
 * console.log(objectionWindowClosesAt(registration));
 * ```
 */
export function objectionWindowClosesAt(registration: Json): string | null {
  return ask('prereg.windowClosesAt', { registration }, 'closesAt', 's?');
}

export interface DecideStepAdmissionOptions {
  execution: Json;
  registration: unknown;
  submittedConfiguration: Json;
  operatorPublicKey: BudgetPublicKey;
  /** Default now. */
  now?: PacingTime;
  objections?: readonly Json[];
  objectionPublicKeys?: Record<string, BudgetPublicKey>;
  supersededBy?: string | null;
  log?: Json | null;
  registrationEvidence?: Json | null;
  firstSeen?: string | null;
  minWindowSeconds?: number;
  allowAssertedOrdering?: boolean;
}

/**
 * The scheduler's decision on a registered step, with the basis it rests on.
 *
 * @example
 * ```ts
 * import { registerStep, issueExecution, decideStepAdmission, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const registration = await registerStep(operator, {
 *   stepId: 'step-1',
 *   configuration: { model: 'm-1' },
 *   evaluationPlan: { evaluations: ['bio'] },
 *   minSeconds: 100,
 *   objectionAuthorities: ['did:web:authority.example'],
 *   opensAt: '2026-01-01T00:00:00Z',
 * });
 * const execution = await issueExecution(operator, { registration });
 * const decision = decideStepAdmission({
 *   execution,
 *   registration,
 *   submittedConfiguration: { model: 'm-1' },
 *   operatorPublicKey: await operator.getPublicKeyMultikey(),
 *   allowAssertedOrdering: true,
 * });
 * console.log(decision.admitted, decision.reason);
 * ```
 */
export function decideStepAdmission(options: DecideStepAdmissionOptions): Json {
  return askAll('prereg.decideAdmission', { ...options, operatorPublicKey: keyMember(options.operatorPublicKey), now: timeOrNow(options.now), objectionPublicKeys: keyMap(options.objectionPublicKeys) }, { admitted: 'b', reason: 's?', ordering: 's?', windowOpensAt: 's?', windowClosesAt: 's?' });
}

export interface PublishStepResultsOptions {
  registration: Json;
  results: unknown;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * The operator's signed results, bound to the committed evaluation plan.
 *
 * @example
 * ```ts
 * import { registerStep, publishStepResults, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const registration = await registerStep(operator, {
 *   stepId: 'step-1',
 *   configuration: { model: 'm-1' },
 *   evaluationPlan: { evaluations: ['bio'] },
 *   minSeconds: 100,
 *   objectionAuthorities: ['did:web:authority.example'],
 *   opensAt: '2026-01-01T00:00:00Z',
 * });
 * const results = await publishStepResults(operator, { registration, results: { bio: 0.1 } });
 * console.log(results.proof);
 * ```
 */
export function publishStepResults(signer: Signer, options: PublishStepResultsOptions): Promise<Json> {
  return signed(signer, 'prereg.publishResults', 'operator', { ...options });
}

export interface CheckStepResultsOptions {
  results: Json;
  registration: Json;
  operatorPublicKey: BudgetPublicKey;
}

/**
 * How published results depart from the committed plan. None means they do
 * not.
 *
 * @example
 * ```ts
 * import { registerStep, publishStepResults, checkStepResults, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const registration = await registerStep(operator, {
 *   stepId: 'step-1',
 *   configuration: { model: 'm-1' },
 *   evaluationPlan: { evaluations: ['bio'] },
 *   minSeconds: 100,
 *   objectionAuthorities: ['did:web:authority.example'],
 *   opensAt: '2026-01-01T00:00:00Z',
 * });
 * const results = await publishStepResults(operator, { registration, results: { bio: 0.1 } });
 * const operatorPublicKey = await operator.getPublicKeyMultikey();
 * console.log(checkStepResults({ results, registration, operatorPublicKey }));
 * ```
 */
export function checkStepResults(options: CheckStepResultsOptions): string[] {
  return ask('prereg.checkResults', { ...options, operatorPublicKey: keyMember(options.operatorPublicKey) }, 'divergences', 'ls');
}
