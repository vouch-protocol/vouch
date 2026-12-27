/**
 * Graduated pace control and weight-bound load authorization (new in the next
 * release), as `vouch.profiles.pacing.pace` and `load_auth` do them in Python.
 * The rules, and every reason, are the Rust core's. Records are JSON objects.
 * An error is a refusal.
 */

import { b64 } from '../core';
import type { Signer } from '../signer';
import { BudgetPublicKey, publicKeyMember } from './budgets';
import { LimitStore, limitStoreOrDefault, limitsCall, protocolNow, runLimit } from './store';

type Json = Record<string, unknown>;

/** A time, or a protocol time already written. */
export type PacingTime = Date | string;

function ask<T>(name: string, request: Json, member: string): T {
  return limitsCall<Record<string, T>>({ ...request, fn: `pacing.${name}` })[member];
}

/** Sign, with `signer`, the unsigned credential a rule makes. */
async function signed(signer: Signer, name: string, issuerMember: string, request: Json): Promise<Json> {
  const now = new Date();
  const credential = ask<Json>(
    name,
    { ...request, [issuerMember]: signer.getDid(), validFrom: protocolNow(now) },
    'credential'
  );
  return signer.attachProof(credential, { created: now });
}

function holderKeys(keys: Record<string, BudgetPublicKey>): Json {
  return Object.fromEntries(Object.entries(keys).map(([did, key]) => [did, publicKeyMember(key)]));
}

export interface PaceEpochOptions {
  epoch: number;
  /** The decay rate, per second. Larger contracts authority faster. */
  paceLambda: number;
  /** When it takes effect (default now). */
  effectiveFrom?: PacingTime;
  /** The activity classes it governs. Empty means all activity. */
  scope?: string[];
  classOverrides?: Record<string, number>;
  statement?: string;
}

/** The unsigned pace epoch record. */
export function paceEpoch(options: PaceEpochOptions): Json {
  return ask('pace.paceEpoch', { ...options, effectiveFrom: protocolNow(options.effectiveFrom) }, 'record');
}

/** What endorsements of a pace epoch record bind to. */
export function epochDigest(record: Json): string {
  return ask('pace.epochDigest', { record }, 'digest');
}

/** One quorum holder's signed endorsement of a pace epoch. */
export function endorseEpoch(holder: Signer, record: Json): Promise<Json> {
  return signed(holder, 'pace.endorseEpoch', 'holder', { record });
}

/** Who holds shares of the pace control, and how many must agree. */
export class QuorumPolicy {
  readonly holders: readonly string[];
  readonly minimum: number;

  constructor(holders: readonly string[], minimum: number) {
    const checked = limitsCall<{ holders: string[]; minimum: number }>({
      fn: 'pacing.pace.quorumPolicy',
      holders,
      minimum,
    });
    this.holders = Object.freeze(checked.holders);
    this.minimum = checked.minimum;
  }
}

/**
 * The reasons a pace epoch is not in force. None means a quorum of distinct
 * named holders signed this exact record.
 */
export function verifyEpoch(
  record: Json,
  endorsements: readonly Json[],
  policy: QuorumPolicy,
  holderPublicKeys: Record<string, BudgetPublicKey>
): string[] {
  return ask(
    'pace.verifyEpoch',
    { record, endorsements, policy, holderPublicKeys: holderKeys(holderPublicKeys) },
    'reasons'
  );
}

/** The epoch in force, or null. It never goes back. */
export function selectEpoch(
  records: readonly Json[],
  options: { at?: PacingTime; floorEpoch?: number; lastAccepted?: Json | null } = {}
): Json | null {
  return ask(
    'pace.selectEpoch',
    { records, at: protocolNow(options.at), floorEpoch: options.floorEpoch, lastAccepted: options.lastAccepted },
    'record'
  );
}

export interface EffectiveLambdaOptions {
  /** `"routine"` when left out. */
  consequenceClass?: string;
  defaultLambda?: number;
  /** When a current epoch was last seen. */
  lastObserved?: PacingTime;
  maxAgeSeconds?: number;
  staleLambda?: number;
  at?: PacingTime;
}

/** The decay rate to apply now. `record` may be null. */
export function effectiveLambda(record: Json | null, options: EffectiveLambdaOptions = {}): number {
  const { lastObserved, at, ...rest } = options;
  return ask(
    'pace.effectiveLambda',
    {
      ...rest,
      record,
      lastObserved: lastObserved === undefined ? undefined : protocolNow(lastObserved),
      at: protocolNow(at),
    },
    'lambda'
  );
}

/** A grant's standing at a time, 0 before `anchoredAt`. */
export function effectiveStanding(options: {
  anchoredAt: PacingTime;
  initialStanding: number;
  paceLambda: number;
  at?: PacingTime;
}): number {
  return ask(
    'pace.effectiveStanding',
    { ...options, anchoredAt: protocolNow(options.anchoredAt), at: protocolNow(options.at) },
    'standing'
  );
}

/** The consequence classes still open at this standing. */
export function permittedClasses(standing: number, thresholds?: Record<string, number>): string[] {
  return ask('pace.permittedClasses', { standing, thresholds }, 'classes');
}

/** Whether an operation of this class may proceed. */
export function permits(consequenceClass: string, standing: number, thresholds?: Record<string, number>): boolean {
  return ask<unknown>('pace.permits', { consequenceClass, standing, thresholds }, 'permits') === true;
}

/** How long a grant takes to lose half its standing; Infinity when never. */
export function halfLifeSeconds(paceLambda: number): number {
  return ask<number | null>('pace.halfLifeSeconds', { paceLambda }, 'seconds') ?? Infinity;
}

/** What {@link PaceKeeper.accept} found. */
export interface PaceAnswer {
  allowed: boolean;
  reasons: string[];
  /** The pace in force, when allowed. */
  pace: Json | null;
  /** The pace the store holds, as far as this answer knows. */
  storedPace: Json | null;
  changed: boolean;
  /** The reasons of each candidate, in order. */
  candidates: string[][];
}

export interface PaceKeeperOptions {
  store?: LimitStore | null;
  /** The epoch your earlier keeper last accepted, 1 or more. */
  floorEpoch?: number;
  /** This keeper never had a pace. */
  newKeeper?: boolean;
}

/**
 * Keeps the pace in force, so it survives restarts and never goes back. On
 * first use a keeper needs `floorEpoch` or `newKeeper`. A refusal never means
 * "use your default rate": keep the last pace you had, or the stricter of that
 * and your rate for a stale pace.
 */
export class PaceKeeper {
  private readonly keys: Json;
  private readonly store: LimitStore;
  private readonly floorEpoch?: number;
  private readonly newKeeper: boolean;

  constructor(
    private readonly policy: QuorumPolicy,
    holderPublicKeys: Record<string, BudgetPublicKey>,
    options: PaceKeeperOptions = {}
  ) {
    this.keys = holderKeys(holderPublicKeys);
    this.store = limitStoreOrDefault(options.store);
    this.floorEpoch = options.floorEpoch;
    this.newKeeper = options.newKeeper === true;
  }

  /**
   * Check each candidate, choose the pace in force and keep it. Each candidate
   * is the JSON text of `{"record", "endorsements"}`, as you received it.
   */
  async accept(candidates: readonly string[], at?: PacingTime, scope?: readonly string[]): Promise<PaceAnswer> {
    const answer = await runLimit(this.store, {
      fn: 'pacing.pace.accept',
      policy: this.policy,
      holderPublicKeys: this.keys,
      candidates,
      at: protocolNow(at),
      scope,
      floorEpoch: this.floorEpoch,
      newKeeper: this.newKeeper ? true : undefined,
    });
    return {
      allowed: answer.allowed === true,
      reasons: answer.reasons,
      pace: (answer.pace ?? null) as Json | null,
      storedPace: (answer.storedPace ?? null) as Json | null,
      changed: answer.changed === true,
      candidates: (answer.candidates ?? []) as string[][],
    };
  }
}

/** One named parameter tensor. */
export interface Tensor {
  name: string;
  bytes: Uint8Array;
}

function tensorList(tensors: readonly Tensor[]): Json[] {
  return tensors.map(({ name, bytes }) => {
    if (!(bytes instanceof Uint8Array)) throw new TypeError('each tensor must be {name, bytes}');
    return { name, bytes: b64(bytes) };
  });
}

/** The digest of a parameter set in its canonical order. */
export function canonicalTensorDigest(tensors: readonly Tensor[]): string {
  return ask('loadAuth.canonicalTensorDigest', { tensors: tensorList(tensors) }, 'digest');
}

/** The identifier the parameters name themselves by. */
export function deriveWeightIdentifier(tensorDigest: string): string {
  return ask('loadAuth.deriveWeightIdentifier', { tensorDigest }, 'identifier');
}

/** Digest a parameter set and derive its identifier. */
export function identifierFor(tensors: readonly Tensor[]): string {
  return ask('loadAuth.identifierFor', { tensors: tensorList(tensors) }, 'identifier');
}

export interface LoadAuthorizationOptions {
  weightIdentifier: string;
  envelope: Json;
  decayLambda: number;
  /** When standing is measured from (default now). */
  anchoredAt?: PacingTime;
  initialStanding?: number;
  conditions?: Record<string, string>;
  parentIdentifier?: string;
  runtimeClasses?: string[];
}

/** The unsigned load authorization record. */
export function loadAuthorization(options: LoadAuthorizationOptions): Json {
  return ask(
    'loadAuth.loadAuthorization',
    { ...options, anchoredAt: protocolNow(options.anchoredAt) },
    'record'
  );
}

/** What endorsements of a load authorization bind to. */
export function authorizationDigest(record: Json): string {
  return ask('loadAuth.authorizationDigest', { record }, 'digest');
}

/** One quorum holder's signed endorsement of a load authorization. */
export function endorseAuthorization(holder: Signer, record: Json): Promise<Json> {
  return signed(holder, 'loadAuth.endorseAuthorization', 'holder', { record });
}

/** A runtime's signed statement of its class and configuration. */
export function runtimeAttestation(
  runtime: Signer,
  options: { runtimeClass: string; configuration: Json }
): Promise<Json> {
  return signed(runtime, 'loadAuth.runtimeAttestation', 'runtime', { ...options });
}

/** The envelope in force at a standing. */
export function attenuateEnvelope(envelope: Json, standing: number, thresholds?: Record<string, number>): Json {
  return ask('loadAuth.attenuateEnvelope', { envelope, standing, thresholds }, 'envelope');
}

/** Whether `derived` grants nothing that `authorized` does not. */
export function isAttenuation(derived: Json, authorized: Json): boolean {
  return ask<unknown>('loadAuth.isAttenuation', { derived, authorized }, 'attenuation') === true;
}

export interface CheckLoadOptions {
  record: Json;
  endorsements: readonly Json[];
  policy: QuorumPolicy;
  holderPublicKeys: Record<string, BudgetPublicKey>;
  tensors: readonly Tensor[];
  deploymentClass: string;
  at?: PacingTime;
  paceLambda?: number;
  thresholds?: Record<string, number>;
  runtimeClass?: string;
}

export interface LoadDecision {
  admitted: boolean;
  standing: number;
  envelope: Json;
  reasons: string[];
}

/** Whether these exact parameters may be loaded now, and under what envelope. */
export function checkLoad(options: CheckLoadOptions): LoadDecision {
  const decision = limitsCall<LoadDecision>({
    ...options,
    fn: 'pacing.loadAuth.checkLoad',
    holderPublicKeys: holderKeys(options.holderPublicKeys),
    tensors: tensorList(options.tensors),
    at: protocolNow(options.at),
  });
  return { ...decision, admitted: decision.admitted === true };
}
