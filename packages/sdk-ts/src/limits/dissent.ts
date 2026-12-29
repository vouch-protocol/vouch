/**
 * Sealed concerns that can be released later (new in the next release), as
 * `vouch.profiles.pacing.dissent` does it in Python. The rules, and every
 * reason, are the Rust core's. Records are JSON objects. An error is a
 * refusal.
 */

import { ask, askAll, timeMember, timeOrNow, type Json, type PacingTime } from './rules';

export interface ConcernObjectOptions {
  subjectDescriptor: string;
  statement: string;
  evidenceAnchors?: unknown;
  releaseConditions?: unknown;
  timeLock?: string | null;
  corroborationThreshold?: number;
  maxGapSeconds?: number;
}

/**
 * The concern in its canonical form.
 *
 * @example
 * ```ts
 * import { concernObject } from '@vouch-protocol-official/sdk';
 *
 * const concern = concernObject({ subjectDescriptor: 'model-x eval', statement: 'the numbers were changed' });
 * console.log(concern);
 * ```
 */
export function concernObject(options: ConcernObjectOptions): Json {
  return ask('dissent.concernObject', { ...options }, 'concern', 'o');
}

export interface SubjectTagOptions {
  subjectDescriptor: string;
  registrySalt: string;
}

/**
 * A blinded tag for a concern's subject.
 *
 * @example
 * ```ts
 * import { subjectTag } from '@vouch-protocol-official/sdk';
 *
 * console.log(subjectTag({ subjectDescriptor: 'model-x eval', registrySalt: 'uSEhISEhISEhISEhISEhISA' }));
 * ```
 */
export function subjectTag(options: SubjectTagOptions): string {
  return ask('dissent.subjectTag', { ...options }, 'subjectTag', 's');
}

export interface SealConcernOptions {
  concern: Json;
  escrowPublicKey: string;
}

/**
 * Encrypt a concern to an escrow's X25519 public key.
 *
 * @example
 * ```ts
 * import { concernObject, sealConcern, escrowKeypair } from '@vouch-protocol-official/sdk';
 *
 * const concern = concernObject({ subjectDescriptor: 'model-x eval', statement: 'the numbers were changed' });
 * const escrow = escrowKeypair();
 * console.log(sealConcern({ concern, escrowPublicKey: escrow.publicKey as string }));
 * ```
 */
export function sealConcern(options: SealConcernOptions): Json {
  return ask('dissent.sealConcern', { ...options }, 'sealed', 'o');
}

export interface UnsealConcernOptions {
  sealed: unknown;
  escrowPrivateKey: string;
}

/**
 * Open a sealed concern with the escrow's private key.
 *
 * @example
 * ```ts
 * import { concernObject, sealConcern, unsealConcern, escrowKeypair } from '@vouch-protocol-official/sdk';
 *
 * const concern = concernObject({ subjectDescriptor: 'model-x eval', statement: 'the numbers were changed' });
 * const escrow = escrowKeypair();
 * const sealed = sealConcern({ concern, escrowPublicKey: escrow.publicKey as string });
 * console.log(unsealConcern({ sealed, escrowPrivateKey: escrow.privateKey as string }));
 * ```
 */
export function unsealConcern(options: UnsealConcernOptions): Json {
  return ask('dissent.unsealConcern', { ...options }, 'concern', 'o');
}

/**
 * A new X25519 escrow key pair, as `{privateKey, publicKey}`. Keep the
 * private key secret.
 *
 * @example
 * ```ts
 * import { escrowKeypair } from '@vouch-protocol-official/sdk';
 *
 * const escrow = escrowKeypair();
 * console.log(escrow.publicKey);
 * ```
 */
export function escrowKeypair(): Json {
  return askAll('dissent.escrowKeypair', {}, { privateKey: 's', publicKey: 's' });
}

export interface RegisterConcernOptions {
  concern: unknown;
  escrowPublicKey: string;
  registrySalt: string;
  blinding?: string | null;
}

/**
 * Seal a concern and make its registry entry. Keep `blinding` secret: it
 * opens the commitment.
 *
 * @example
 * ```ts
 * import { concernObject, escrowKeypair, registerConcern } from '@vouch-protocol-official/sdk';
 *
 * const concern = concernObject({ subjectDescriptor: 'model-x eval', statement: 'the numbers were changed' });
 * const escrow = escrowKeypair();
 * const registered = registerConcern({ concern, escrowPublicKey: escrow.publicKey as string, registrySalt: 'uSEhISEhISEhISEhISEhISA' });
 * console.log(registered.commitment);
 * ```
 */
export function registerConcern(options: RegisterConcernOptions): Json {
  return askAll('dissent.registerConcern', { ...options }, { commitment: 's', sealed: 'a', subjectTag: 's', blinding: 's', entryDigest: 's' });
}

export interface CorroborationCountOptions {
  entries: readonly unknown[];
  tag: string;
  authors?: Json | null;
}

/**
 * How many distinct registrations carry the same subject tag.
 *
 * @example
 * ```ts
 * import { corroborationCount } from '@vouch-protocol-official/sdk';
 *
 * console.log(corroborationCount({ entries: [{ commitment: 'a', subjectTag: 'uTag' }], tag: 'uTag' })); // 1
 * ```
 */
export function corroborationCount(options: CorroborationCountOptions): number {
  return ask('dissent.corroborationCount', { ...options }, 'count', 'i');
}

export interface LivenessChainOptions {
  commitment?: unknown;
  lastSeen?: string | null;
  /** Default now. */
  now?: PacingTime;
}

/**
 * A saved liveness chain checked, or a new one.
 *
 * @example
 * ```ts
 * import { livenessChain } from '@vouch-protocol-official/sdk';
 *
 * console.log(livenessChain());
 * ```
 */
export function livenessChain(options: LivenessChainOptions = {}): Json {
  return ask('dissent.livenessChain', { ...options, now: timeOrNow(options.now) }, 'chain', 'o');
}

export interface PulseLivenessChainOptions {
  chain: Json;
  secret: string;
  nextSecret: string;
  atTime?: PacingTime;
  /** Default now. */
  now?: PacingTime;
}

/**
 * Reveal the previous secret and commit to the next. `ok` is false, and the
 * chain unchanged, when the secret does not fit.
 *
 * @example
 * ```ts
 * import { livenessChain, pulseLivenessChain } from '@vouch-protocol-official/sdk';
 *
 * const chain = livenessChain();
 * console.log(pulseLivenessChain({ chain, secret: 'u', nextSecret: 'uc2Vjb25k' }).ok); // true: a new chain
 * ```
 */
export function pulseLivenessChain(options: PulseLivenessChainOptions): Json {
  return askAll('dissent.pulse', { ...options, atTime: timeMember(options.atTime), now: timeOrNow(options.now) }, { ok: 'b', chain: 'o' });
}

export interface LivenessLapsedOptions {
  chain: Json;
  maxGapSeconds: number;
  atTime: PacingTime;
}

/**
 * True when the chain has been quiet for longer than the declared gap.
 *
 * @example
 * ```ts
 * import { livenessChain, livenessLapsed } from '@vouch-protocol-official/sdk';
 *
 * console.log(livenessLapsed({ chain: livenessChain(), maxGapSeconds: 60, atTime: new Date() }));
 * ```
 */
export function livenessLapsed(options: LivenessLapsedOptions): boolean {
  return ask('dissent.lapsed', { ...options, atTime: timeMember(options.atTime) }, 'lapsed', 'b');
}

export interface EvaluateConcernReleaseOptions {
  concern: unknown;
  authorReleased?: boolean;
  escrowQuorumReleased?: boolean;
  registryEntries?: readonly unknown[];
  tag?: string | null;
  liveness?: Json | null;
  maxGapSeconds?: number;
  atTime: PacingTime;
  registryAuthors?: Json | null;
}

/**
 * Whether any declared release condition is met.
 *
 * @example
 * ```ts
 * import { concernObject, evaluateConcernRelease } from '@vouch-protocol-official/sdk';
 *
 * const concern = concernObject({ subjectDescriptor: 'model-x eval', statement: 'the numbers were changed' });
 * console.log(evaluateConcernRelease({ concern, authorReleased: true, atTime: new Date() }).released);
 * ```
 */
export function evaluateConcernRelease(options: EvaluateConcernReleaseOptions): Json {
  return askAll('dissent.evaluateRelease', { ...options, atTime: timeMember(options.atTime) }, { released: 'b', conditionsMet: 'ls' });
}

export interface VerifyConcernReleaseOptions {
  revealedConcern: Json;
  blinding: string;
  registrationEntry: unknown;
}

/**
 * The reasons a revealed concern is not the one registered. None means it
 * is.
 *
 * @example
 * ```ts
 * import { concernObject, verifyConcernRelease } from '@vouch-protocol-official/sdk';
 *
 * const concern = concernObject({ subjectDescriptor: 'model-x eval', statement: 'the numbers were changed' });
 * console.log(verifyConcernRelease({ revealedConcern: concern, blinding: 'uSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUk', registrationEntry: {} }));
 * ```
 */
export function verifyConcernRelease(options: VerifyConcernReleaseOptions): string[] {
  return ask('dissent.verifyRelease', { ...options }, 'reasons', 'ls');
}
