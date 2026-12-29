/**
 * How far a piece of work is from the last person who looked at it (new in
 * the next release), as `vouch.profiles.pacing.recursion` does it in Python.
 * The rules, and every reason, are the Rust core's. Records are JSON
 * objects. An error is a refusal.
 */

import type { Signer } from '../signer';
import type { BudgetPublicKey } from './budgets';
import { ask, askAll, keyMember, signed, type Json, type PacingTime } from './rules';

export interface AuthorshipCredentialOptions {
  artifactDigest: unknown;
  authorClass: string;
  custodyClass?: string | null;
  authorizedBy?: string | null;
  derivedFrom?: unknown;
  artifactClass?: string | null;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * The author's signed record of who made an artifact. `authorClass` is
 * `"human"` or `"autonomous"`.
 *
 * @example
 * ```ts
 * import { authorshipCredential, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const author = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const record = await authorshipCredential(author, { artifactDigest: 'uArtifactA', authorClass: 'autonomous' });
 * console.log(record.proof);
 * ```
 */
export function authorshipCredential(signer: Signer, options: AuthorshipCredentialOptions): Promise<Json> {
  return signed(signer, 'recursion.authorshipCredential', 'author', { ...options });
}

export interface HumanReviewOptions {
  artifactDigest: string;
  custodyClass?: string | null;
  statement?: string | null;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * A person's signed review of one artifact's exact digest.
 *
 * @example
 * ```ts
 * import { humanReview, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const reviewer = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const review = await humanReview(reviewer, {
 *   artifactDigest: 'uArtifactA',
 *   custodyClass: 'human-presence-authenticator',
 * });
 * console.log(review.proof);
 * ```
 */
export function humanReview(signer: Signer, options: HumanReviewOptions): Promise<Json> {
  return signed(signer, 'recursion.humanReview', 'reviewer', { ...options });
}

export interface HumanDistancesOptions {
  graph: readonly Json[];
  artifacts: readonly string[];
}

/**
 * Each artifact's distance to a person, over the records in `graph` as
 * `{add, credential, publicKey}`.
 *
 * @example
 * ```ts
 * import { authorshipCredential, humanDistances, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const author = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const record = await authorshipCredential(author, { artifactDigest: 'uArtifactA', authorClass: 'autonomous' });
 * const graph = [{ add: 'authorship', credential: record, publicKey: await author.getPublicKeyMultikey() }];
 * console.log(humanDistances({ graph, artifacts: ['uArtifactA'] }).maxHumanDistance); // null: no person yet
 * ```
 */
export function humanDistances(options: HumanDistancesOptions): Json {
  return askAll('recursion.distances', { ...options }, { admitted: 'la', distances: 'o', reviewed: 'o', reasons: 'ls', maxHumanDistance: 'i?' });
}

export interface PipelineStepCredentialOptions {
  stepId: string;
  inputs: readonly string[];
  graph: readonly Json[];
  bound: number;
  classBounds?: Json | null;
  policyReference?: string | null;
  id?: string | null;
  /** Default now. */
  validFrom?: PacingTime;
}

/**
 * The operator's signed pipeline step, holding the distances measured from
 * the graph.
 *
 * @example
 * ```ts
 * import { authorshipCredential, pipelineStepCredential, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const author = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const record = await authorshipCredential(author, { artifactDigest: 'uArtifactA', authorClass: 'autonomous' });
 * const graph = [{ add: 'authorship', credential: record, publicKey: await author.getPublicKeyMultikey() }];
 * const step = await pipelineStepCredential(author, { stepId: 'train-1', inputs: ['uArtifactA'], graph, bound: 3 });
 * console.log(step.proof);
 * ```
 */
export function pipelineStepCredential(signer: Signer, options: PipelineStepCredentialOptions): Promise<Json> {
  return signed(signer, 'recursion.stepCredential', 'operator', { ...options });
}

export interface CheckPipelineStepOptions {
  step: unknown;
  operatorPublicKey: BudgetPublicKey;
  graph: readonly Json[];
  bound?: number;
  classBounds?: Json | null;
}

/**
 * The reasons a pipeline step may not run. None means it may.
 *
 * @example
 * ```ts
 * import { authorshipCredential, pipelineStepCredential, checkPipelineStep, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const id = await generateDidKeyIdentity();
 * const author = new Signer({ privateKey: id.privateKeyJwk, did: id.did! });
 * const record = await authorshipCredential(author, { artifactDigest: 'uArtifactA', authorClass: 'autonomous' });
 * const graph = [{ add: 'authorship', credential: record, publicKey: await author.getPublicKeyMultikey() }];
 * const step = await pipelineStepCredential(author, { stepId: 'train-1', inputs: ['uArtifactA'], graph, bound: 3 });
 * console.log(checkPipelineStep({ step, operatorPublicKey: await author.getPublicKeyMultikey(), graph }));
 * ```
 */
export function checkPipelineStep(options: CheckPipelineStepOptions): string[] {
  return ask('recursion.checkStep', { ...options, operatorPublicKey: keyMember(options.operatorPublicKey) }, 'reasons', 'ls');
}
