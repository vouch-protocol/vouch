/**
 * A delay that has to be worked through before a system grows (new in
 * 6.0.0), as `vouch.profiles.pacing.fuse` does it in Python. The
 * rules, and every reason, are the Rust core's. Records are JSON objects. An
 * error is a refusal.
 */

import type { Signer } from '../signer';
import type { BudgetPublicKey } from './budgets';
import {
  ask,
  keyMember,
  proofRule,
  signed,
  type Json,
  type PacingProofs,
  type PacingSigning,
  type PacingTime,
} from './rules';

export interface RequiredDelayStepsOptions {
  increment: number;
  parameters?: Json | null;
}

/**
 * The sequential steps a capability increment needs.
 *
 * @example
 * ```ts
 * import { requiredDelaySteps } from '@vouch-protocol-official/sdk';
 *
 * console.log(requiredDelaySteps({ increment: 1 }));
 * ```
 */
export function requiredDelaySteps(options: RequiredDelayStepsOptions): number {
  return ask('fuse.requiredSteps', { ...options }, 'steps', 'i');
}

export interface DeriveDelaySeedOptions {
  logRoot: string;
  registrationDigest: string;
}

/**
 * The seed a delay starts from: the log root and the step's own
 * registration.
 *
 * @example
 * ```ts
 * import { deriveDelaySeed } from '@vouch-protocol-official/sdk';
 *
 * console.log(deriveDelaySeed({ logRoot: 'uLogRoot', registrationDigest: 'uRegistration' }));
 * ```
 */
export function deriveDelaySeed(options: DeriveDelaySeedOptions): string {
  return ask('fuse.deriveSeed', { ...options }, 'seed', 's');
}

export interface EvaluateDelayOptions {
  seed: string;
  steps: number;
  checkpointInterval?: number;
}

/**
 * Run the delay and give its proof.
 *
 * @example
 * ```ts
 * import { deriveDelaySeed, evaluateDelay } from '@vouch-protocol-official/sdk';
 *
 * const seed = deriveDelaySeed({ logRoot: 'uLogRoot', registrationDigest: 'uRegistration' });
 * console.log(evaluateDelay({ seed, steps: 25 }));
 * ```
 */
export function evaluateDelay(options: EvaluateDelayOptions): Json {
  return ask('fuse.evaluate', { ...options }, 'proof', 'o');
}

export interface VerifyDelayOptions {
  seed: string;
  steps: number;
  proof: unknown;
}

/**
 * True when the proof matches this seed and step count.
 *
 * @example
 * ```ts
 * import { deriveDelaySeed, evaluateDelay, verifyDelay } from '@vouch-protocol-official/sdk';
 *
 * const seed = deriveDelaySeed({ logRoot: 'uLogRoot', registrationDigest: 'uRegistration' });
 * console.log(verifyDelay({ seed, steps: 25, proof: evaluateDelay({ seed, steps: 25 }) })); // true
 * ```
 */
export function verifyDelay(options: VerifyDelayOptions): boolean {
  return ask('fuse.verify', { ...options }, 'valid', 'b');
}

export interface AdvancementCredentialOptions extends PacingSigning {
  stepId: string;
  increment: number;
  referencePoint: number;
  measurement: number;
  logRoot: string;
  registrationDigest: string;
  parameters?: Json | null;
  checkpointInterval?: number;
  deploymentClass?: string | null;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * Run the required delay and sign the advancement record.
 *
 * @example
 * ```ts
 * import { advancementCredential, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = Signer.fromKeypair(id);
 * const parameters = { baseSteps: 10, maxSteps: 200, stepsPerUnit: 4 };
 * const roots = { logRoot: 'uLogRoot', registrationDigest: 'uRegistration' };
 * const credential = await advancementCredential(operator, {
 *   ...roots,
 *   parameters,
 *   stepId: 'advance-1',
 *   increment: 1,
 *   referencePoint: 1,
 *   measurement: 1,
 * });
 * console.log(credential.proof);
 * ```
 */
export function advancementCredential(signer: Signer, options: AdvancementCredentialOptions): Promise<Json> {
  return signed(signer, 'fuse.advancementCredential', 'operator', { ...options });
}

export interface CheckAdvancementOptions extends PacingProofs {
  credential: unknown;
  operatorPublicKey: BudgetPublicKey;
  logRoot: string;
  registrationDigest: string;
  parameters?: Json | null;
  expectedIncrement?: number;
  maxCheckpointInterval?: number;
}

/**
 * The reasons an advancement may not go ahead. None means it may.
 *
 * @example
 * ```ts
 * import { advancementCredential, checkAdvancement, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const operator = Signer.fromKeypair(id);
 * const parameters = { baseSteps: 10, maxSteps: 200, stepsPerUnit: 4 };
 * const roots = { logRoot: 'uLogRoot', registrationDigest: 'uRegistration' };
 * const credential = await advancementCredential(operator, {
 *   ...roots,
 *   parameters,
 *   stepId: 'advance-1',
 *   increment: 1,
 *   referencePoint: 1,
 *   measurement: 1,
 * });
 * const operatorPublicKey = await operator.getPublicKeyMultikey();
 * console.log(checkAdvancement({ ...roots, parameters, credential, operatorPublicKey })); // []
 * ```
 */
export function checkAdvancement(options: CheckAdvancementOptions): string[] {
  return ask('fuse.checkAdvancement', { ...options, ...proofRule(options), operatorPublicKey: keyMember(options.operatorPublicKey) }, 'reasons', 'ls');
}

export interface StageUnlockOptions {
  cumulativeSteps: number;
  stages: unknown;
}

/**
 * The deployment classes the sequential evidence so far has unlocked.
 *
 * @example
 * ```ts
 * import { stageUnlock } from '@vouch-protocol-official/sdk';
 *
 * console.log(stageUnlock({ cumulativeSteps: 5, stages: [] })); // []
 * ```
 */
export function stageUnlock(options: StageUnlockOptions): unknown[] {
  return ask('fuse.stageUnlock', { ...options }, 'unlocked', 'la');
}
