/**
 * Disconnected-edge / DTN trust primitives (TypeScript), PAD-106 to PAD-124.
 *
 * Mirrors `vouch/robotics` (Python) and `core/vouch-core/src/robotics_dtn.rs`
 * with byte-identical credential shapes, so a disconnected-edge credential signed
 * in any language verifies in every other. Covers bounded-staleness revocation,
 * presenter freshness + graded decay, channel-geometry presence, ephemeris-scoped
 * authority, two-body kinematic plausibility, distributed proof-of-location, beam
 * presence, dead-man revocation, a dynamic sparse-Merkle revocation accumulator,
 * swarm quarantine, quorum-of-orbits trust distribution, offline key continuity,
 * time-quality, connectivity-scaled autonomy, integrity-risk, perception
 * consensus, mutual-attestation mesh, and DTN bundle custody.
 *
 * The open layer only: signed formats and deterministic verifier predicates.
 * Hardware acquisition (ranging, TPM, orbital state) is the caller's concern.
 */

import * as crypto from 'crypto';

import { coreMessage } from '../core';

import type { Signer } from '../signer';

import { type PhysicalAction, scopeProblems } from './capability';
import {
  defined,
  isoSeconds,
  keyMap,
  nowArg,
  plainKeyMap,
  rcall,
  rverify,
  signedBuild,
  untilOf,
  wrapAs,
} from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
import { RoboticsError } from './identity';
import { type Keys, issuerSet, noKeySource, rawOf, strictInt } from './verify';

type Obj = Record<string, unknown>;
type Vec3 = [number, number, number];

// Types --------------------------------------------------------------------
export const FRESHNESS_TOKEN_TYPE = 'FreshnessToken';
export const PRESENCE_ATTESTATION_TYPE = 'ChannelGeometryPresenceAttestation';
export const GEOSCOPED_GRANT_TYPE = 'EphemerisScopedGrantCredential';
export const RANGE_OBSERVATION_TYPE = 'RangeObservationCredential';
export const PROOF_OF_LOCATION_TYPE = 'ProofOfLocationCredential';
export const BEAM_PRESENCE_TYPE = 'BeamPresenceAttestation';
export const CONDITIONAL_REVOCATION_TYPE = 'ConditionalRevocationCredential';
export const REVOCATION_ACCUMULATOR_TYPE = 'RevocationAccumulatorRoot';
export const DISTRESS_TYPE = 'DistressAttestation';
export const TRUST_STATE_UPDATE_TYPE = 'TrustStateUpdate';
export const KEY_CONTINUITY_PREDELEGATION_TYPE = 'KeyContinuityPredelegation';
export const CONTINUITY_APPROVAL_TYPE = 'ContinuityApproval';
export const TIME_QUALITY_TYPE = 'TimeQualityAttestation';
export const AUTONOMY_SCHEDULE_TYPE = 'AutonomyDecaySchedule';
export const INTEGRITY_RISK_TYPE = 'IntegrityRiskAttestation';
export const PERCEPTION_CLAIM_TYPE = 'SharedPerceptionClaim';
export const INTERACTION_ATTESTATION_TYPE = 'InteractionAttestation';
export const BUNDLE_CREDENTIAL_TYPE = 'BundleTrustCredential';
export const CUSTODY_TRANSFER_TYPE = 'BundleCustodyTransfer';

export const CONSEQUENCE_ROUTINE = 'routine';
export const CONSEQUENCE_SENSITIVE = 'sensitive';
export const CONSEQUENCE_CRITICAL = 'critical';
export const SPEED_OF_LIGHT_MPS = 299792458.0;
export const MU_EARTH = 3.986004418e14;
export const INTEGRITY_FULL = 'full';
export const INTEGRITY_NARROWED = 'narrowed';
export const INTEGRITY_SUSPECT = 'suspect';

// Helpers ------------------------------------------------------------------

/** Build and sign through the core with any Signer; a refusal is a RoboticsError. */
function dbuild(builder: string, signer: Signer, params: Obj, postQuantum: boolean | undefined): Promise<Obj> {
  return signedBuild(builder, signer, { params: defined(params) }, wrapAs(RoboticsError), postQuantum);
}

/** Throw unless the caller chose a replay rule (checked before any verification). */
function requireNonceRule(replay: Replay | undefined): void {
  if (!replay || (replay.expectedNonce === undefined && replay.seenNonces === undefined)) {
    throw new RoboticsError('pass expectedNonce or a seenNonces set (replay protection)');
  }
}

/**
 * A rule in the core; a refused input is a RoboticsError. `check` (for a
 * rule that checks signatures) carries the post-quantum rule.
 */
function dcall<T>(name: string, params: Obj, check?: PostQuantumCheck): T {
  const rule = check === undefined ? {} : pqRule(check);
  try {
    return rcall<T>(name, { params: defined(params), ...rule });
  } catch (e) {
    throw new RoboticsError(coreMessage(e));
  }
}

/** A `{params}` verifier facade answering a subject or null; refused input is undefined. */
function dverify(
  name: string,
  credential: unknown,
  keys: Keys,
  extra: Obj,
  now: Date | string | undefined,
  check: PostQuantumCheck | undefined
): Obj | undefined {
  const rule = pqRule(check);
  return rverify('verify_' + name, {
    params: defined({ ...extra, credential, publicKeys: keyMap(keys, [credential]), now: nowArg(now) }),
    ...rule,
  });
}

/** The replay members of a facade request. */
function replayArgs(replay: Partial<Replay> | undefined): Obj {
  if (!replay) return {};
  return {
    verifierEpoch: replay.verifierEpoch,
    tier: replay.tier,
    maxEpochGap: replay.maxEpochGap,
    seenEpoch: replay.seenEpoch,
    expectedNonce: replay.expectedNonce,
    seenNonces: replay.seenNonces !== undefined ? [...replay.seenNonces].filter((n) => typeof n === 'string') : undefined,
  };
}

/** Throw unless `verifierEpoch` is a non-negative integer (the caller's own clock). */
function checkVerifierEpoch(verifierEpoch: unknown): void {
  if (!Number.isSafeInteger(verifierEpoch) || (verifierEpoch as number) < 0) {
    throw new RoboticsError('verifierEpoch must be a non-negative integer');
  }
}

// PAD-106: bounded-staleness revocation ------------------------------------
/** The tier's default budgets (unknown tiers read as critical), from the core. */
function tierDefaults(tier: string): {
  stalenessBudgetSeconds: number;
  maxEpochGap: number;
  weightThreshold: number;
  timeUncertaintyBudget: number;
} {
  return dcall('tier_defaults', { tier });
}

/** The default revocation-snapshot staleness budget for a tier, in seconds. */
export function defaultStalenessBudgetSeconds(tier: string): number {
  return tierDefaults(tier).stalenessBudgetSeconds;
}

export interface FreshnessVerdict {
  allow: boolean;
  tier: string;
  reason: string;
  stalenessSeconds?: number;
  budgetSeconds: number;
}

/** Bounded-staleness gate (PAD-106) on an unsigned snapshot. Fails closed on every ambiguous state. Decided by the core. */
export function evaluateFreshness(
  tier: string,
  snapshot: Obj | undefined,
  now: Date,
  budgetOverride?: number
): FreshnessVerdict {
  const v = dcall<FreshnessVerdict & { stalenessSeconds: number | null }>('evaluate_freshness', {
    tier,
    snapshot: snapshot ?? undefined,
    budgetSeconds: budgetOverride,
    now: nowArg(now),
  });
  return verdict(v);
}

function verdict(v: FreshnessVerdict & { stalenessSeconds?: number | null }): FreshnessVerdict {
  const out: FreshnessVerdict = { allow: v.allow, tier: v.tier, reason: v.reason, budgetSeconds: v.budgetSeconds };
  if (v.stalenessSeconds !== null && v.stalenessSeconds !== undefined) out.stalenessSeconds = v.stalenessSeconds;
  return out;
}

// PAD-107 / 119: freshness token + graded decay ----------------------------
/** The tier's default epoch gap (routine 100, sensitive 10, critical 1). */
export function defaultMaxEpochGap(tier: string): number {
  return epochGapBudget(tier);
}

/** Build and sign a freshness_token credential (laid out and checked by the core). */
export async function buildFreshnessToken(
  relaySigner: Signer,
  opts: { subjectDid: string; epoch: number; nonce: string } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_freshness_token', relaySigner, {
    relayDid: relaySigner.getDid(),
    subjectDid: opts.subjectDid,
    epoch: opts.epoch,
    nonce: opts.nonce,
  }, opts.postQuantum);
}

/**
 * Replay protection for a signed edge artifact (freshness token, presence,
 * beam, time quality, integrity risk, bundle): the epoch rule and the nonce
 * rule the verifier applies, plus where it remembers accepted nonces. One of
 * `expectedNonce` or `seenNonces` is required.
 */
export interface Replay {
  /** The verifier's current epoch (a non-negative integer). */
  verifierEpoch: number;
  /** The consequence tier for the default epoch gap (unknown = critical). */
  tier?: string;
  /** An explicit epoch gap that replaces the tier default. */
  maxEpochGap?: number;
  /** The newest epoch already accepted from this source (no rollback). */
  seenEpoch?: number;
  /** The nonce the verifier issued for this exchange. */
  expectedNonce?: string;
  /** Nonces already accepted; the nonce is added on success. */
  seenNonces?: Set<string>;
}

/** The allowed epoch gap: an explicit non-negative gap, else the tier default (the core decides). */
export function epochGapBudget(tier: string, maxEpochGap?: number): number {
  return dcall<number>('epoch_gap_budget', { tier, maxEpochGap });
}

/**
 * The shared epoch rule: the artifact's epoch is a non-negative integer (never
 * a boolean), not ahead of `verifierEpoch`, at most the gap behind it, and not
 * older than `seenEpoch`. Throws on a negative or non-integer `verifierEpoch`.
 * The core decides.
 */
export function epochAcceptable(
  epoch: unknown,
  opts: { verifierEpoch: number; tier?: string; maxEpochGap?: number; seenEpoch?: number }
): boolean {
  checkVerifierEpoch(opts.verifierEpoch);
  return dcall<boolean>('epoch_acceptable', {
    epoch: epoch === undefined ? null : epoch,
    verifierEpoch: opts.verifierEpoch,
    tier: opts.tier,
    maxEpochGap: opts.maxEpochGap,
    seenEpoch: opts.seenEpoch,
  });
}

/**
 * The shared nonce rule: a non-empty string nonce that equals `expectedNonce`
 * (when given) and is not in `seenNonces` (when given). At least one of the
 * two is required (throws otherwise). The core decides.
 */
export function nonceAcceptable(nonce: unknown, opts: { expectedNonce?: string; seenNonces?: Set<string> }): boolean {
  if (opts.expectedNonce === undefined && opts.seenNonces === undefined) {
    throw new RoboticsError('pass expectedNonce or a seenNonces set (replay protection)');
  }
  const r = replayArgs(opts);
  return dcall<boolean>('nonce_acceptable', {
    nonce: nonce === undefined ? null : nonce,
    expectedNonce: r.expectedNonce,
    seenNonces: r.seenNonces,
  });
}

function remember(replay: Replay, subject: Obj): void {
  if (replay.seenNonces !== undefined && typeof subject.nonce === 'string') replay.seenNonces.add(subject.nonce);
}

/**
 * Verify a FreshnessToken: the relay's proof bound to the relay as issuer, the
 * token is for `expectedSubject` (a token is not a bearer pass), and the
 * {@link Replay} nonce and epoch rules. On success the nonce is remembered.
 * The rules run in the core.
 */
export function verifyFreshnessToken(
  token: Obj,
  relayKeys: Keys,
  opts: { expectedSubject: string; replay: Replay; now?: Date | string } & PostQuantumCheck
): Obj | undefined {
  if (!opts || typeof opts.expectedSubject !== 'string' || !opts.expectedSubject) {
    throw new RoboticsError('expectedSubject is required');
  }
  requireNonceRule(opts.replay);
  checkVerifierEpoch(opts.replay.verifierEpoch);
  const subject = dverify(
    'freshness_token',
    token,
    relayKeys,
    { expectedSubject: opts.expectedSubject, ...replayArgs(opts.replay) },
    opts.now,
    opts
  );
  if (subject) remember(opts.replay, subject);
  return subject;
}

/** The decay weight after `elapsedEpochs` (exponential or linear half-life), computed by the core. */
export function decayWeight(elapsedEpochs: number, halfLifeEpochs: number, form = 'exponential'): number {
  return dcall<number>('decay_weight', { elapsedEpochs, halfLifeEpochs, form });
}

/** The tier's default decay-weight threshold. */
export function defaultWeightThreshold(tier: string): number {
  return tierDefaults(tier).weightThreshold;
}

/** True when the decay weight is at least the tier's threshold (or the override). Decided by the core. */
export function decayPermits(
  elapsedEpochs: number,
  halfLifeEpochs: number,
  tier = CONSEQUENCE_CRITICAL,
  form = 'exponential',
  thresholdOverride?: number
): boolean {
  return dcall<boolean>('decay_permits', { elapsedEpochs, halfLifeEpochs, tier, form, thresholdOverride });
}

// PAD-108: channel-geometry presence ---------------------------------------
/** Distance between two positions in metres (computed by the core). */
export function expectedRangeM(a: Vec3, b: Vec3): number {
  return dcall<number>('expected_range_m', { a, b });
}

/** The peer's velocity along the line of sight, m/s (computed by the core). */
export function radialVelocityMps(verifier: Vec3, peer: Vec3, peerVel: Vec3): number {
  return dcall<number>('radial_velocity_mps', { verifier, peer, peerVel });
}

/** The expected Doppler shift in Hz (computed by the core). */
export function expectedDopplerHz(verifier: Vec3, peer: Vec3, peerVel: Vec3, carrierHz: number, propagationMps = SPEED_OF_LIGHT_MPS): number {
  return dcall<number>('expected_doppler_hz', { verifier, peer, peerVel, carrierHz, propagationMps });
}

/** The widest presence tolerance a verifier accepts by default (metres). */
export const DEFAULT_MAX_TOLERANCE_M = 10.0;
/** The widest beam a verifier accepts by default (10 degrees, in radians). */
export const DEFAULT_MAX_BEAMWIDTH_RAD = (10.0 * Math.PI) / 180.0;

/** True when the measured range agrees with the claimed position within `toleranceM` (the core decides). */
export function checkPresence(verifierPosition: Vec3, claimedPeerPosition: Vec3, measuredRangeM: number, toleranceM: number): boolean {
  try {
    return rcall<{ ok: boolean }>('check_presence', {
      params: { verifierPosition, claimedPeerPosition, measuredRangeM, toleranceM },
    }).ok;
  } catch {
    return false;
  }
}

/** Build and sign a presence_attestation credential (laid out and checked by the core). */
export async function buildPresenceAttestation(
  signer: Signer,
  opts: { peerDid: string; nonce: string; claimedPosition: Vec3; measuredRangeM: number; toleranceM: number; claimedVelocity?: Vec3 } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_presence_attestation', signer, {
    issuerDid: signer.getDid(),
    peerDid: opts.peerDid,
    nonce: opts.nonce,
    claimedPosition: opts.claimedPosition,
    measuredRangeM: opts.measuredRangeM,
    toleranceM: opts.toleranceM,
    claimedVelocity: opts.claimedVelocity,
  }, opts.postQuantum);
}

/**
 * Verify a presence attestation: the proof bound to its issuer, the
 * {@link Replay} nonce rule, and that the measured range agrees with the
 * claimed position relative to `verifierPosition`, within the smaller of the
 * signed tolerance and `maxToleranceM` (default 10 m). All geometry must be
 * finite. On success the nonce is remembered. The rules run in the core.
 */
export function verifyPresenceAttestation(
  attestation: Obj,
  keys: Keys,
  opts: { verifierPosition: Vec3; replay: Replay; maxToleranceM?: number; now?: Date | string } & PostQuantumCheck
): Obj | undefined {
  const maxTol = opts.maxToleranceM ?? DEFAULT_MAX_TOLERANCE_M;
  if (!Number.isFinite(maxTol)) throw new RoboticsError('maxToleranceM must be a finite number');
  requireNonceRule(opts.replay);
  const r = replayArgs(opts.replay);
  const subject = dverify(
    'presence_attestation',
    attestation,
    keys,
    {
      verifierPosition: opts.verifierPosition,
      maxToleranceM: maxTol,
      expectedNonce: r.expectedNonce,
      seenNonces: r.seenNonces,
    },
    opts.now,
    opts
  );
  if (subject) remember(opts.replay, subject);
  return subject;
}

// PAD-109: ephemeris-scoped authority --------------------------------------
/** True when `position` lies in the region (sphere, box or altitude band). Decided by the core. */
export function regionContains(region: Obj, position: Vec3): boolean {
  return dcall<boolean>('region_contains', { region, position });
}

/** True when the child region lies inside the parent region. Decided by the core. */
export function regionAttenuates(parent: Obj, child: Obj): boolean {
  return dcall<boolean>('region_attenuates', { parent, child });
}

/**
 * Build and sign a geoscoped_grant credential (laid out and checked by the core).
 * Authority tied to a place also ends in time, so `validSeconds` (a positive
 * whole number, counted from `validFrom`, default now) is required.
 */
export async function buildGeoscopedGrant(
  signer: Signer,
  opts: {
    holderDid: string;
    grantId: string;
    region: Obj;
    validSeconds: number;
    physicalScope?: Obj;
    parentGrantId?: string;
    validFrom?: Date;
  } & PostQuantumSigning
): Promise<Obj> {
  if (!Number.isInteger(opts.validSeconds) || opts.validSeconds <= 0) {
    throw new RoboticsError('validSeconds must be a positive whole number of seconds');
  }
  if (opts.physicalScope !== undefined) {
    const problems = scopeProblems(opts.physicalScope);
    if (problems.length > 0) throw new RoboticsError(problems.join('; '));
  }
  return dbuild('build_geoscoped_grant', signer, {
    issuerDid: signer.getDid(),
    holderDid: opts.holderDid,
    grantId: opts.grantId,
    region: opts.region,
    physicalScope: opts.physicalScope,
    parentGrantId: opts.parentGrantId,
    validSeconds: opts.validSeconds,
    created: opts.validFrom ? isoSeconds(opts.validFrom) : undefined,
  }, opts.postQuantum);
}

/**
 * Verify an ephemeris-scoped grant: its proof, a validUntil (a grant with none
 * is refused), a credentialSubject with no member besides id, grantId, region,
 * physicalScope and parentGrantId, and, with `parentRegion`, a region inside
 * it. The rules run in the core.
 */
export function verifyGeoscopedGrant(credential: Obj, keys: Keys, parentRegion?: Obj, now?: Date | string, check?: PostQuantumCheck): Obj | undefined {
  return dverify('geoscoped_grant', credential, keys, { parentRegion }, now, check);
}

/**
 * Verify a geoscoped sub-grant against its parent grant credential `parent`
 * (the signed parent grant).
 *
 * Two key sources, for two different jobs. `rootKeys` holds the parties you
 * trust to issue a root grant: the parent must verify under it and must be a
 * root grant itself (no parentGrantId of its own). Only the parent's issuer is
 * looked up in it. `holderKeys` (optional) holds the key of the party the
 * parent grants to (its credentialSubject.id); a did:key holder needs no
 * entry. A holder key is never used to check a root grant.
 *
 * The sub-grant must be signed by the parent's issuer or by the parent's
 * holder. It must name the parent's grantId as its parentGrantId (with a
 * grantId of its own), end no later than the parent, sit inside the parent's
 * region, and, when the parent carries a physicalScope, carry one of its own
 * that is no broader. The rules run in the core.
 *
 * @example
 * ```ts
 * import { Signer, buildGeoscopedGrant, generateDidKeyIdentity, verifyGeoscopedSubGrant } from '@vouch-protocol-official/sdk';
 *
 * const site = await generateDidKeyIdentity();
 * const owner = Signer.fromKeypair(site);
 * const arm = await generateDidKeyIdentity();
 * const yard = await buildGeoscopedGrant(owner, {
 *   holderDid: arm.did,
 *   grantId: 'yard',
 *   region: { type: 'sphere', centerM: [0, 0, 0], radiusM: 50 },
 *   physicalScope: { maxForceN: 10 },
 *   validSeconds: 600,
 * });
 * const bay = await buildGeoscopedGrant(owner, {
 *   holderDid: arm.did,
 *   grantId: 'bay-3',
 *   region: { type: 'sphere', centerM: [0, 0, 0], radiusM: 10 },
 *   physicalScope: { maxForceN: 5 },
 *   parentGrantId: 'yard',
 *   validSeconds: 300,
 * });
 * // The yard grant must come from a party you trust to issue root grants.
 * const ok = verifyGeoscopedSubGrant(bay, yard, {
 *   rootKeys: { [site.did]: site.publicKeyMultikey },
 *   mldsaKeys: { [site.did]: owner.publicKeyMLDSA() },
 * });
 * console.log(ok?.grantId); // 'bay-3'
 * ```
 */
export function verifyGeoscopedSubGrant(
  credential: Obj,
  parent: Obj,
  opts: { rootKeys: Keys; holderKeys?: Keys; now?: Date | string } & PostQuantumCheck
): Obj | undefined {
  if (!parent || typeof parent !== 'object' || Array.isArray(parent)) return undefined;
  if (!opts || typeof opts !== 'object') return undefined;
  const rule = pqRule(opts);
  return rverify('verify_geoscoped_sub_grant', {
    params: defined({
      credential,
      parent,
      rootKeys: keyMap(opts.rootKeys, [parent]),
      holderKeys: opts.holderKeys === undefined ? undefined : keyMap(opts.holderKeys, [credential]),
      now: nowArg(opts.now),
    }),
    ...rule,
  });
}

/** True when a verified grant's region contains `position`. Decided by the core. */
export function geoscopePermits(subject: Obj, position: Vec3): boolean {
  try {
    return rcall<boolean>('geoscope_permits', { params: { subject: subject ?? null, position } });
  } catch {
    return false;
  }
}

// PAD-114: two-body propagation + kinematic plausibility -------------------

/** Two-body (Kepler, universal variable) propagation of a state by `dt` seconds, computed by the core. */
export function propagateTwoBody(r0: Vec3, v0: Vec3, dt: number, mu = MU_EARTH): [Vec3, Vec3] {
  const r = dcall<{ position: Vec3; velocity: Vec3 }>('propagate_two_body', { r0, v0, dt, mu });
  return [r.position, r.velocity];
}

/** True when the claimed position is within reach of the propagated orbit. Decided by the core. */
export function reachableTwoBody(
  priorPosition: Vec3,
  priorVelocity: Vec3,
  claimedPosition: Vec3,
  elapsedSeconds: number,
  mu = MU_EARTH,
  maxDeltaVMps = 0,
  toleranceM = 0
): boolean {
  return dcall<boolean>('reachable_two_body', {
    priorPosition,
    priorVelocity,
    claimedPosition,
    elapsedSeconds,
    mu,
    maxDeltaVMps,
    toleranceM,
  });
}

/** True when the claimed position is reachable under the motion envelope. Decided by the core. */
export function kinematicallyReachable(
  priorPosition: Vec3,
  claimedPosition: Vec3,
  elapsedSeconds: number,
  envelope: Obj,
  priorVelocity?: Vec3,
  toleranceM = 0
): boolean {
  return dcall<boolean>('kinematically_reachable', {
    priorPosition,
    claimedPosition,
    elapsedSeconds,
    envelope,
    priorVelocity,
    toleranceM,
  });
}

// PAD-113: distributed proof of location -----------------------------------
/** Build and sign a range_observation credential (laid out and checked by the core). */
export async function buildRangeObservation(
  observerSigner: Signer,
  opts: { targetDid: string; observerPosition: Vec3; measuredRangeM: number; nonce: string; epoch: number } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_range_observation', observerSigner, {
    observerDid: observerSigner.getDid(),
    targetDid: opts.targetDid,
    observerPosition: opts.observerPosition,
    measuredRangeM: opts.measuredRangeM,
    nonce: opts.nonce,
    epoch: opts.epoch,
  }, opts.postQuantum);
}

/** Verify a range observation signed by the observer it names. The rules run in the core. */
export function verifyRangeObservation(observation: Obj, observerKeys: Keys, now?: Date | string, check?: PostQuantumCheck): Obj | undefined {
  return dverify('range_observation', observation, observerKeys, {}, now, check);
}

/**
 * Count the DISTINCT observers whose signed range observation is consistent
 * with `claimedPosition`. The core verifies every observation under
 * `observerKeys` (or, without keys, a did:key observer in `trustedIssuers`);
 * an observation counts for its verified issuer only, when it names that
 * issuer as `observer`, and each observer counts once. With `targetDid`, only
 * observations of that target count.
 */
export function countConsistent(
  observations: Obj[],
  observerKeys: Keys,
  claimedPosition: Vec3,
  toleranceM: number,
  opts: { targetDid?: string; trustedIssuers?: Set<string> | string[]; now?: Date | string } & PostQuantumCheck = {}
): number {
  return dcall<number>('count_consistent', {
    observations: Array.isArray(observations) ? observations : [],
    publicKeys: keyMap(observerKeys, observations),
    claimedPosition,
    toleranceM,
    targetDid: opts.targetDid,
    trustedIssuers: memberList(opts.trustedIssuers),
    now: nowArg(opts.now),
  }, opts);
}

/**
 * True when the caller named no parties: no key source and no trusted set. A
 * threshold then counts nobody, since any number of fresh did:key identities
 * could otherwise sign (the core facades read the member list as trusted).
 */
function noParties(keys: Keys, trusted: Set<string> | string[] | undefined | null): boolean {
  return noKeySource(keys) && (trusted === undefined || trusted === null);
}

/** A member set as a list (a non-set value is refused by the core). */
function memberList(v: Set<string> | string[] | undefined | null): unknown {
  if (v === undefined || v === null) return undefined;
  return v instanceof Set ? [...v] : v;
}

/** True if at least `threshold` distinct observers are consistent with the claimed position (see {@link countConsistent}). */
export function locationConfirmed(
  observations: Obj[],
  observerKeys: Keys,
  claimedPosition: Vec3,
  toleranceM: number,
  threshold: number,
  opts: { targetDid?: string; trustedIssuers?: Set<string> | string[]; now?: Date | string } & PostQuantumCheck = {}
): boolean {
  if (!Number.isSafeInteger(threshold) || threshold <= 0) throw new RoboticsError('threshold must be a positive integer');
  return dcall<boolean>('location_confirmed', {
    observations: Array.isArray(observations) ? observations : [],
    publicKeys: keyMap(observerKeys, observations),
    claimedPosition,
    toleranceM,
    threshold,
    targetDid: opts.targetDid,
    trustedIssuers: memberList(opts.trustedIssuers),
    now: nowArg(opts.now),
  }, opts);
}

/** Build and sign a proof_of_location credential (laid out and checked by the core). */
export async function buildProofOfLocation(
  combinerSigner: Signer,
  opts: { targetDid: string; position: Vec3; observerDids: string[]; epoch: number } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_proof_of_location', combinerSigner, {
    combinerDid: combinerSigner.getDid(),
    targetDid: opts.targetDid,
    position: opts.position,
    observerDids: opts.observerDids,
    epoch: opts.epoch,
  }, opts.postQuantum);
}

// PAD-121: narrow-beam presence --------------------------------------------
/** True when `peerDirection` lies inside a beam of `beamwidthRad` around `pointing`. Decided by the core. */
export function withinBeam(pointing: Vec3, peerDirection: Vec3, beamwidthRad: number): boolean {
  try {
    return rcall<boolean>('within_beam', { params: { pointing, peerDirection, beamwidthRad } });
  } catch {
    return false;
  }
}

/** Build and sign a beam_presence credential (laid out and checked by the core). */
export async function buildBeamPresence(
  signer: Signer,
  opts: { peerDid: string; nonce: string; pointing: Vec3; beamwidthRad: number } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_beam_presence', signer, {
    issuerDid: signer.getDid(),
    peerDid: opts.peerDid,
    nonce: opts.nonce,
    pointing: opts.pointing,
    beamwidthRad: opts.beamwidthRad,
  }, opts.postQuantum);
}

/**
 * Verify a beam presence attestation: the proof bound to its issuer, the
 * {@link Replay} nonce rule, and that `peerDirection` lies within the smaller
 * of the signed beam width and `maxBeamwidthRad` (default 10 degrees). All
 * geometry must be finite. On success the nonce is remembered. The rules run
 * in the core.
 */
export function verifyBeamPresence(
  attestation: Obj,
  keys: Keys,
  opts: { peerDirection: Vec3; replay: Replay; maxBeamwidthRad?: number; now?: Date | string } & PostQuantumCheck
): Obj | undefined {
  requireNonceRule(opts.replay);
  const r = replayArgs(opts.replay);
  const subject = dverify(
    'beam_presence',
    attestation,
    keys,
    {
      peerDirection: opts.peerDirection,
      maxBeamwidthRad: opts.maxBeamwidthRad ?? DEFAULT_MAX_BEAMWIDTH_RAD,
      expectedNonce: r.expectedNonce,
      seenNonces: r.seenNonces,
    },
    opts.now,
    opts
  );
  if (subject) remember(opts.replay, subject);
  return subject;
}

// PAD-112: conditional dead-man revocation ---------------------------------
/** Build and sign a conditional_revocation credential (laid out and checked by the core). */
export async function buildConditionalRevocation(
  authoritySigner: Signer,
  opts: { targetCredentialId: string; subjectDid: string; deadlineEpoch: number } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_conditional_revocation', authoritySigner, {
    authorityDid: authoritySigner.getDid(),
    targetCredentialId: opts.targetCredentialId,
    subjectDid: opts.subjectDid,
    deadlineEpoch: opts.deadlineEpoch,
  }, opts.postQuantum);
}

/** Verify a dead-man revocation signed by its authority. The rules run in the core. */
export function verifyConditionalRevocation(credential: Obj, authorityKeys: Keys, now?: Date | string, check?: PostQuantumCheck): Obj | undefined {
  return dverify('conditional_revocation', credential, authorityKeys, {}, now, check);
}

/** A signed renewal of a dead-man revocation's target. */
export const REVOCATION_RENEWAL_TYPE = 'ConditionalRevocationRenewal';

/** Build and sign a revocation_renewal credential (laid out and checked by the core). */
export async function buildRevocationRenewal(
  authoritySigner: Signer,
  opts: { targetCredentialId: string; subjectDid: string; renewalEpoch: number } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_revocation_renewal', authoritySigner, {
    authorityDid: authoritySigner.getDid(),
    targetCredentialId: opts.targetCredentialId,
    subjectDid: opts.subjectDid,
    renewalEpoch: opts.renewalEpoch,
  }, opts.postQuantum);
}

/**
 * True if the dead-man revocation has fired: the deadline passed and no
 * renewal at or beyond the deadline was observed. The core verifies each
 * signed renewal under `authorityKeys`; only renewals issued by
 * `authorityDid` (required when renewals are given), naming the same target
 * and subject, count.
 */
export function conditionalRevocationActive(
  subject: Obj,
  opts: {
    currentEpoch: number;
    authorityDid?: string;
    renewals?: Obj[];
    authorityKeys?: Keys;
    trustedIssuers?: Set<string> | string[];
    now?: Date | string;
  } & PostQuantumCheck
): boolean {
  const renewals = Array.isArray(opts.renewals) ? opts.renewals : [];
  return dcall<boolean>('conditional_revocation_active', {
    subject,
    currentEpoch: opts.currentEpoch,
    authorityDid: opts.authorityDid,
    renewals,
    publicKeys: keyMap(opts.authorityKeys ?? null, renewals, [opts.authorityDid]),
    trustedIssuers: memberList(opts.trustedIssuers),
    now: nowArg(opts.now),
  }, opts);
}

// PAD-120: dynamic revocation accumulator (sparse Merkle tree) --------------
function mb64(b: Buffer): string {
  return 'u' + b.toString('base64url');
}
function unmb64(s: string): Buffer {
  if (!s.startsWith('u')) throw new RoboticsError("expected multibase 'u' prefix");
  return Buffer.from(s.slice(1), 'base64url');
}

/**
 * The authority's revocation accumulator: a sparse Merkle tree over the
 * revoked credential ids. This class keeps the revoked set; the core computes
 * the root and the compressed non-revocation proofs.
 */
export class SparseMerkleTree {
  private revoked = new Set<string>();
  revoke(credentialId: string): void {
    this.revoked.add(credentialId);
  }
  unrevoke(credentialId: string): void {
    this.revoked.delete(credentialId);
  }
  isRevoked(credentialId: string): boolean {
    return this.revoked.has(credentialId);
  }
  /** The revoked credential ids. */
  revokedIds(): string[] {
    return [...this.revoked];
  }
  root(): Buffer {
    return unmb64(this.rootMultibase());
  }
  rootMultibase(): string {
    return dcall<{ root: string }>('sparse_merkle_root', { revokedIds: [...this.revoked] }).root;
  }
  nonRevocationProof(credentialId: string): Obj {
    return dcall<Obj>('build_non_revocation_proof', { revokedIds: [...this.revoked], credentialId });
  }
}

/** True when `proof` shows `credentialId` absent from the tree with this root. The core checks. */
export function verifyNonRevocationProof(credentialId: string, proof: Obj, root: Buffer): boolean {
  try {
    return rcall<boolean>('verify_non_revocation_proof', {
      params: { credentialId, proof, root: mb64(Buffer.from(root)) },
    });
  } catch {
    return false;
  }
}

/** Build and sign a revocation_accumulator_root credential (laid out and checked by the core). */
export async function buildRevocationAccumulatorRoot(
  authoritySigner: Signer,
  opts: { tree: SparseMerkleTree; epoch: number } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_revocation_accumulator_root', authoritySigner, {
    authorityDid: authoritySigner.getDid(),
    revokedIds: opts.tree.revokedIds(),
    epoch: opts.epoch,
  }, opts.postQuantum);
}

export function buildNonRevocationProof(opts: { tree: SparseMerkleTree; credentialId: string }): Obj {
  return opts.tree.nonRevocationProof(opts.credentialId);
}

/**
 * Verify, offline and holding no status list, that `credentialId` is not
 * revoked as of the authority's signed accumulator root: the root bound to its
 * issuer with subject id = issuer, and the root's epoch within the gap of
 * `verifierEpoch` and not older than `seenEpoch` (no rollback). Returns
 * { ok, epoch }; record the epoch as the new `seenEpoch` on success. The rules
 * run in the core.
 */
export function verifyNonRevocation(
  credentialId: string,
  proof: Obj,
  signedRootCredential: Obj,
  authorityKeys: Keys,
  opts: { verifierEpoch: number; tier?: string; maxEpochGap?: number; seenEpoch?: number; now?: Date | string } & PostQuantumCheck
): { ok: boolean; epoch?: number } {
  if (!credentialId) throw new RoboticsError('credentialId is required');
  checkVerifierEpoch(opts.verifierEpoch);
  const rule = pqRule(opts);
  return epochResult(() =>
    rcall('verify_non_revocation', {
      params: defined({
        credentialId,
        proof,
        signedRoot: signedRootCredential,
        publicKeys: keyMap(authorityKeys, [signedRootCredential]),
        verifierEpoch: opts.verifierEpoch,
        tier: opts.tier,
        maxEpochGap: opts.maxEpochGap,
        seenEpoch: opts.seenEpoch,
        now: nowArg(opts.now),
      }),
      ...rule,
    })
  );
}

function epochResult(f: () => { ok: boolean; epoch: number | null }): { ok: boolean; epoch?: number } {
  try {
    const r = f();
    return r.ok && typeof r.epoch === 'number' ? { ok: true, epoch: r.epoch } : { ok: false };
  } catch {
    return { ok: false };
  }
}

// PAD-110/111/116: quarantine, quorum, key continuity ----------------------
/** Build and sign a distress_attestation credential (laid out and checked by the core). */
export async function buildDistressAttestation(
  observerSigner: Signer,
  opts: { targetDid: string; reason: string; evidenceRef: string; epoch: number } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_distress_attestation', observerSigner, {
    observerDid: observerSigner.getDid(),
    targetDid: opts.targetDid,
    reason: opts.reason,
    evidenceRef: opts.evidenceRef,
    epoch: opts.epoch,
  }, opts.postQuantum);
}

/** Verify a distress attestation signed by the observer it names. The rules run in the core. */
export function verifyDistressAttestation(attestation: Obj, observerKeys: Keys, now?: Date | string, check?: PostQuantumCheck): Obj | undefined {
  return dverify('distress_attestation', attestation, observerKeys, {}, now, check);
}

/**
 * True if at least `threshold` distinct members signed distress against
 * `targetDid` within the inclusive epoch `window` (required, so a quarantine
 * lapses once its distress ages out). The core verifies each attestation
 * under `observerKeys`; only issuers in `memberDids` that name themselves as
 * `observer` count. With `dedupeByKey`, members that share one key count once.
 */
export function isQuarantined(
  attestations: Obj[],
  observerKeys: Keys,
  targetDid: string,
  threshold: number,
  memberDids: Set<string> | string[],
  window: [number, number],
  opts: { dedupeByKey?: boolean; trustedIssuers?: Set<string> | string[]; now?: Date | string } & PostQuantumCheck = {}
): boolean {
  if (!Number.isSafeInteger(threshold) || threshold <= 0) throw new RoboticsError('threshold must be a positive integer');
  if (!Array.isArray(window) || strictInt(window[0]) === null || strictInt(window[1]) === null || window[0] > window[1]) {
    throw new RoboticsError('window must be (firstEpoch, lastEpoch) integers');
  }
  const members = issuerSet(memberDids);
  if (!members || members.size === 0) return false;
  if (noParties(observerKeys, opts.trustedIssuers)) return false;
  return dcall<boolean>('is_quarantined', {
    credentials: Array.isArray(attestations) ? attestations : [],
    publicKeys: keyMap(observerKeys, attestations),
    targetDid,
    threshold,
    members: [...members],
    window,
    dedupeByKey: opts.dedupeByKey === true,
    trustedIssuers: memberList(opts.trustedIssuers),
    now: nowArg(opts.now),
  }, opts);
}

/** Build and sign a trust_state_update credential (laid out and checked by the core). */
export async function buildTrustStateUpdate(
  anchorSigner: Signer,
  opts: { scope: string; change: Obj; epoch: number; failureDomain: string } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_trust_state_update', anchorSigner, {
    anchorDid: anchorSigner.getDid(),
    scope: opts.scope,
    change: opts.change,
    epoch: opts.epoch,
    failureDomain: opts.failureDomain,
  }, opts.postQuantum);
}

/** Verify a trust-state update self-signed by its anchor. The rules run in the core. */
export function verifyTrustStateUpdate(update: Obj, anchorKeys: Keys, now?: Date | string, check?: PostQuantumCheck): Obj | undefined {
  return dverify('trust_state_update', update, anchorKeys, {}, now, check);
}

/** One provisioned trust anchor: its key and the failure domain the verifier assigns it. */
export interface TrustAnchor {
  publicKey: crypto.KeyObject | Uint8Array;
  failureDomain: string;
}

/**
 * Accept a trust-state change only on corroboration by independent anchors.
 * Each update is verified with its anchor's own key from `anchors` (only
 * provisioned anchors count) and its failure domain comes from `anchors` (the
 * domain written in the update is ignored). Every verified update must agree on
 * the same (scope, change, epoch), else nothing is accepted. The epoch must be
 * strictly greater than `currentEpoch`; a (scope, epoch) already in `accepted`
 * is refused, and on acceptance it is recorded there. At least `threshold`
 * distinct failure domains must sign. The rules run in the core.
 */
export function acceptTrustStateUpdate(
  updates: Obj[],
  anchors: Record<string, TrustAnchor>,
  opts: { currentEpoch: number; threshold: number; accepted?: Set<string>; now?: Date | string } & PostQuantumCheck
): boolean {
  const rule = pqRule(opts);
  if (!Number.isSafeInteger(opts.threshold) || opts.threshold <= 0) throw new RoboticsError('threshold must be a positive integer');
  const provisioned: Record<string, { x: string; domain: string }> = {};
  for (const [did, a] of Object.entries(anchors ?? {})) {
    if (!did.startsWith('did:') || !a || typeof a.failureDomain !== 'string' || !a.failureDomain) continue;
    const raw = rawOf(a.publicKey);
    if (raw) provisioned[did] = { x: Buffer.from(raw).toString('base64url'), domain: a.failureDomain };
  }
  if (Object.keys(provisioned).length === 0) return false;
  const accepted: Array<[string, number]> = [];
  for (const k of opts.accepted ?? []) {
    try {
      const pair = JSON.parse(k);
      if (Array.isArray(pair) && pair.length === 2 && typeof pair[0] === 'string' && Number.isSafeInteger(pair[1])) {
        accepted.push([pair[0], pair[1]]);
      }
    } catch {
      // not a key acceptTrustStateUpdate recorded
    }
  }
  let r: { accepted: boolean; recorded: Array<[string, number]> };
  try {
    r = rcall('accept_trust_state_update', {
      params: defined({
        updates: Array.isArray(updates) ? updates : [],
        anchors: provisioned,
        currentEpoch: opts.currentEpoch,
        threshold: opts.threshold,
        accepted,
        now: nowArg(opts.now),
      }),
      ...rule,
    });
  } catch {
    return false;
  }
  if (r.accepted && opts.accepted) {
    for (const [scope, epoch] of r.recorded) opts.accepted.add(acceptedTrustUpdateKey(scope, epoch));
  }
  return r.accepted;
}

/** The key acceptTrustStateUpdate records in its `accepted` set for (scope, epoch). */
export function acceptedTrustUpdateKey(scope: string, epoch: number): string {
  return JSON.stringify([scope, epoch]);
}

/** Build and sign a key_continuity_predelegation credential (laid out and checked by the core). */
export async function buildKeyContinuityPredelegation(
  authoritySigner: Signer,
  opts: { missionCredentialId: string; memberDids: string[]; threshold: number; epochWindow: [number, number] } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_key_continuity_predelegation', authoritySigner, {
    authorityDid: authoritySigner.getDid(),
    missionCredentialId: opts.missionCredentialId,
    memberDids: opts.memberDids,
    threshold: opts.threshold,
    epochWindow: opts.epochWindow,
  }, opts.postQuantum);
}

/** Build and sign a continuity_approval credential (laid out and checked by the core). */
export async function buildContinuityApproval(
  memberSigner: Signer,
  opts: { reissuanceId: string; supersedes: string; epoch: number } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_continuity_approval', memberSigner, {
    memberDid: memberSigner.getDid(),
    reissuanceId: opts.reissuanceId,
    supersedes: opts.supersedes,
    epoch: opts.epoch,
  }, opts.postQuantum);
}

/**
 * Confirm an offline re-issuance.
 *
 * 1. The pre-delegation verifies, bound to the authority as issuer, and
 *    pre-delegated exactly the credential being superseded (its subject id
 *    equals `supersedes`); it carries a member list, a threshold and an
 *    `epochWindow` [lo, hi].
 * 2. Each approval verifies with the member's own key (`memberKeys`), names its
 *    signer as `member`, is in the member list, is for THIS re-issuance and
 *    THIS superseded credential, and has an epoch inside the window.
 * 3. At least `threshold` distinct members approved (members sharing one key
 *    count once).
 * 4. The pre-delegation's bound, `preserve_or_narrow`, holds between
 *    `supersededCredential` (whose id is `supersedes`) and `reissuedCredential`
 *    (whose id is `reissuanceId`): see {@link preservesOrNarrows}. The caller
 *    verifies those two credentials' own signatures by their type.
 *
 * The rules run in the core.
 */
export function verifyKeyContinuity(opts: {
  predelegation: Obj;
  authorityKeys: Keys;
  reissuanceId: string;
  supersedes: string;
  approvals: Obj[];
  memberKeys: Record<string, crypto.KeyObject | Uint8Array>;
  supersededCredential: Obj;
  reissuedCredential: Obj;
  now?: Date | string;
} & PostQuantumCheck): boolean {
  const rule = pqRule(opts);
  try {
    return rcall<boolean>('verify_key_continuity', {
      params: defined({
        predelegation: opts.predelegation,
        authorityKeys: keyMap(opts.authorityKeys, [opts.predelegation]),
        reissuanceId: opts.reissuanceId,
        supersedes: opts.supersedes,
        approvals: Array.isArray(opts.approvals) ? opts.approvals : [],
        memberKeys: plainKeyMap(opts.memberKeys) ?? {},
        supersededCredential: opts.supersededCredential,
        reissuedCredential: opts.reissuedCredential,
        now: nowArg(opts.now),
      }),
      ...rule,
    });
  } catch {
    return false;
  }
}

/**
 * True when `reissued` grants nothing `original` did not: the issuer is the
 * original's (or `authorityDid`, the authority that pre-delegated the
 * re-issuance); the same subject party and the same types; the reissued
 * subject has exactly the original's fields (a dropped field could be a
 * dropped limit), each no broader (a physicalScope must attenuate the
 * original's, a list must be a subset, anything else must be equal); credentialStatus is kept unchanged (so the credential stays
 * revocable); when the original has a validFrom the reissued one has one too,
 * no earlier; when the original has a validUntil the reissued one has one
 * too, no later; and no other top-level field is added or changed. Decided by
 * the core.
 */
export function preservesOrNarrows(original: Obj, reissued: Obj, authorityDid?: string | null): boolean {
  if (!original || typeof original !== 'object' || !reissued || typeof reissued !== 'object') return false;
  try {
    return rcall<boolean>('preserves_or_narrows', {
      params: defined({ original, reissued, authorityDid: authorityDid ?? undefined }),
    });
  } catch {
    return false;
  }
}

// PAD-115/117/118: time-quality, autonomy, integrity -----------------------
/** The tier's default time-uncertainty budget, in seconds. */
export function defaultTimeUncertaintyBudget(tier: string): number {
  return tierDefaults(tier).timeUncertaintyBudget;
}

/** Build and sign a time_quality_attestation credential (laid out and checked by the core). */
export async function buildTimeQualityAttestation(
  signer: Signer,
  opts: { sourceClass: string; sinceDisciplineS: number; uncertaintyS: number; epoch: number; nonce?: string } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_time_quality_attestation', signer, {
    signerDid: signer.getDid(),
    sourceClass: opts.sourceClass,
    sinceDisciplineS: opts.sinceDisciplineS,
    uncertaintyS: opts.uncertaintyS,
    epoch: opts.epoch,
    nonce: opts.nonce ?? crypto.randomUUID(),
  }, opts.postQuantum);
}

/**
 * Verify a time-quality attestation: bound to the node it describes, the
 * {@link Replay} epoch and nonce rules (the nonce is remembered on success),
 * and finite non-negative numbers. The rules run in the core.
 */
export function verifyTimeQualityAttestation(
  attestation: Obj,
  keys: Keys,
  opts: { replay: Replay; expectedSubject?: string; now?: Date | string } & PostQuantumCheck
): Obj | undefined {
  return verifyNode('time_quality_attestation', attestation, keys, opts);
}

/** A node self-attestation with replay rules (time quality, integrity risk). */
function verifyNode(
  name: string,
  attestation: Obj,
  keys: Keys,
  opts: { replay: Replay; expectedSubject?: string; now?: Date | string } & PostQuantumCheck
): Obj | undefined {
  if (!opts.replay) throw new RoboticsError('replay rules are required');
  requireNonceRule(opts.replay);
  checkVerifierEpoch(opts.replay.verifierEpoch);
  const rule = pqRule(opts);
  const subject = rverify('verify_' + name, {
    params: defined({
      credential: attestation,
      publicKeys: keyMap(keys, [attestation]),
      expectedSubject: opts.expectedSubject,
      ...replayArgs(opts.replay),
      now: nowArg(opts.now),
    }),
    ...rule,
  });
  if (subject) remember(opts.replay, subject);
  return subject;
}

/** True when the attested time uncertainty is within the tier's budget (or the override). Decided by the core. */
export function timeQualityPermits(subject: Obj, tier = CONSEQUENCE_CRITICAL, budgetOverride?: number): boolean {
  try {
    return rcall<boolean>('time_quality_permits', { params: defined({ subject, tier, budgetOverride }) });
  } catch {
    return false;
  }
}

/**
 * Why a decay schedule's steps are invalid, or null: steps must be a non-empty
 * list of {maxStalenessEpochs: int >= 0, physicalScope}, thresholds strictly
 * ascending, each scope well-formed and an attenuation of the one before
 * (narrow only). Checked by the core.
 */
export function scheduleProblem(steps: unknown): string | null {
  try {
    return rcall<string | null>('schedule_problem', { params: { steps: steps === undefined ? null : steps } });
  } catch (e) {
    return coreMessage(e);
  }
}

/** Build and sign a autonomy_schedule credential (laid out and checked by the core). */
export async function buildAutonomySchedule(
  authoritySigner: Signer,
  opts: { subjectDid: string; steps: Obj[] } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_autonomy_schedule', authoritySigner, {
    authorityDid: authoritySigner.getDid(),
    subjectDid: opts.subjectDid,
    steps: opts.steps,
  }, opts.postQuantum);
}

/**
 * Verify a decay schedule: the authority's bound proof, that it governs
 * `expectedSubject` (required), and that its steps still validate. The rules
 * run in the core.
 */
export function verifyAutonomySchedule(
  schedule: Obj,
  authorityKeys: Keys,
  opts: { expectedSubject: string; now?: Date | string } & PostQuantumCheck
): Obj | undefined {
  if (!opts || !opts.expectedSubject) throw new RoboticsError('expectedSubject is required');
  return dverify('autonomy_schedule', schedule, authorityKeys, { expectedSubject: opts.expectedSubject }, opts.now, opts);
}

/**
 * The scope for the current staleness: the first step whose maxStalenessEpochs
 * >= staleness. A malformed schedule, a negative staleness, or a staleness
 * past the last step gives undefined (no authority) unless `holdLast` keeps
 * the tightest step's scope. Decided by the core.
 */
export function selectEnvelope(scheduleSubject: Obj, stalenessEpochs: number, holdLast = false): Obj | undefined {
  if (!Number.isSafeInteger(stalenessEpochs)) return undefined;
  try {
    const r = rcall<Obj | null>('select_envelope', {
      params: { subject: scheduleSubject ?? null, stalenessEpochs, holdLast },
    });
    return r ?? undefined;
  } catch {
    return undefined;
  }
}

/** True when the envelope in force at this staleness allows the action. Decided by the core. */
export function autonomyPermits(scheduleSubject: Obj, stalenessEpochs: number, action: PhysicalAction, holdLast = false): boolean {
  if (!Number.isSafeInteger(stalenessEpochs)) return false;
  try {
    return rcall<boolean>('autonomy_permits', {
      params: { subject: scheduleSubject ?? null, stalenessEpochs, action, holdLast },
    });
  } catch {
    return false;
  }
}

/** Build and sign a integrity_risk_attestation credential (laid out and checked by the core). */
export async function buildIntegrityRiskAttestation(
  signer: Signer,
  opts: { cumulativeRisk: number; epoch: number; nonce?: string; metrics?: Obj; prevHash?: string } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_integrity_risk_attestation', signer, {
    signerDid: signer.getDid(),
    cumulativeRisk: opts.cumulativeRisk,
    epoch: opts.epoch,
    nonce: opts.nonce ?? crypto.randomUUID(),
    metrics: opts.metrics,
    prevHash: opts.prevHash,
  }, opts.postQuantum);
}

/** Multibase SHA-256 of the JCS form of a signed integrity attestation (the prevHash link), computed by the core. */
export function integrityAttestationHash(attestation: Obj): string {
  return dcall<string>('integrity_attestation_hash', { attestation });
}

/**
 * Verify an integrity-risk attestation with the same binding, epoch and nonce
 * rules as {@link verifyTimeQualityAttestation}; the risk must be finite and
 * non-negative. The rules run in the core.
 */
export function verifyIntegrityRiskAttestation(
  attestation: Obj,
  keys: Keys,
  opts: { replay: Replay; expectedSubject?: string; now?: Date | string } & PostQuantumCheck
): Obj | undefined {
  return verifyNode('integrity_risk_attestation', attestation, keys, opts);
}

/**
 * Verify an ordered history of integrity attestations from one node: every
 * link verifies, is about `expectedSubject` (its issuer), carries a strictly
 * increasing epoch and a non-decreasing cumulative risk, and each link after
 * the first names the previous one by {@link integrityAttestationHash} as its
 * prevHash. The newest link meets the epoch-gap rule. Returns the latest
 * subject on success. The rules run in the core.
 */
export function verifyIntegrityChain(
  attestations: Obj[],
  keys: Keys,
  opts: {
    verifierEpoch: number;
    expectedSubject: string;
    tier?: string;
    maxEpochGap?: number;
    now?: Date | string;
    /** integrityAttestationHash of the last link this verifier accepted: the chain must start there. */
    priorHead?: string;
    /** The epoch of that link: no link may be older. */
    seenEpoch?: number;
  } & PostQuantumCheck
): Obj | undefined {
  const rule = pqRule(opts);
  if (!Array.isArray(attestations) || attestations.length === 0) return undefined;
  if (opts.priorHead !== undefined && opts.priorHead !== null && (typeof opts.priorHead !== 'string' || !opts.priorHead)) {
    return undefined;
  }
  return rverify('verify_integrity_chain', {
    params: defined({
      attestations,
      publicKeys: keyMap(keys, attestations, [opts.expectedSubject]),
      verifierEpoch: opts.verifierEpoch,
      expectedSubject: opts.expectedSubject,
      tier: opts.tier,
      maxEpochGap: opts.maxEpochGap,
      priorHead: opts.priorHead ?? undefined,
      seenEpoch: opts.seenEpoch ?? undefined,
      now: nowArg(opts.now),
    }),
    ...rule,
  });
}

/** The authority level for a cumulative risk: full, narrowed or suspect. Decided by the core. */
export function integrityAuthorityLevel(cumulativeRisk: number, narrowThreshold = 0.3, suspectThreshold = 0.7): string {
  if (typeof cumulativeRisk !== 'number' || !Number.isFinite(cumulativeRisk)) return INTEGRITY_SUSPECT;
  return dcall<string>('integrity_authority_level', { cumulativeRisk, narrowThreshold, suspectThreshold });
}

// PAD-122/123: perception consensus + mesh ---------------------------------
/** Build and sign a perception_claim credential (laid out and checked by the core). */
export async function buildPerceptionClaim(
  signer: Signer,
  opts: { sceneNonce: string; feature: string; value: unknown; epoch: number } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_perception_claim', signer, {
    signerDid: signer.getDid(),
    sceneNonce: opts.sceneNonce,
    feature: opts.feature,
    value: opts.value === undefined ? null : opts.value,
    epoch: opts.epoch,
  }, opts.postQuantum);
}

/** Verify a shared perception claim self-signed by its node. The rules run in the core. */
export function verifyPerceptionClaim(claim: Obj, keys: Keys, now?: Date | string, check?: PostQuantumCheck): Obj | undefined {
  return dverify('perception_claim', claim, keys, {}, now, check);
}

/**
 * Cross-check signed perception claims of one shared feature. The core
 * verifies each claim under `keys`; a claim counts for its verified issuer
 * only, and only when its subject id is that issuer. All claims must be for
 * the same scene and feature (`sceneNonce` / `feature` when given, else the
 * first claim's). A node that signed two different values is flagged
 * (equivocation). A node is corroborated when at least `threshold` OTHER
 * non-equivocating signers agree within `tolerance`. Returns
 * { corroborated, flagged }, each sorted.
 */
export function crossCheckPerception(
  claims: Obj[],
  keys: Keys,
  tolerance: number,
  threshold: number,
  opts: { sceneNonce?: string; feature?: string; trustedIssuers?: Set<string> | string[]; now?: Date | string } & PostQuantumCheck = {}
): { corroborated: string[]; flagged: string[] } {
  if (!Number.isSafeInteger(threshold) || threshold <= 0) throw new RoboticsError('threshold must be a positive integer');
  for (const [name, v] of [['sceneNonce', opts.sceneNonce], ['feature', opts.feature]] as const) {
    if (v !== undefined && (typeof v !== 'string' || !v)) throw new RoboticsError(`${name} must be a non-empty string`);
  }
  return dcall('cross_check_perception', {
    claims: Array.isArray(claims) ? claims : [],
    publicKeys: keyMap(keys, claims),
    tolerance,
    threshold,
    sceneNonce: opts.sceneNonce,
    feature: opts.feature,
    trustedIssuers: memberList(opts.trustedIssuers),
    now: nowArg(opts.now),
  }, opts);
}

/** Build and sign a interaction_attestation credential (laid out and checked by the core). */
export async function buildInteractionAttestation(
  signer: Signer,
  opts: { peerDid: string; outcome: string; epoch: number } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_interaction_attestation', signer, {
    signerDid: signer.getDid(),
    peerDid: opts.peerDid,
    outcome: opts.outcome,
    epoch: opts.epoch,
  }, opts.postQuantum);
}

/** Verify an interaction attestation signed by the attestor it names. The rules run in the core. */
export function verifyInteractionAttestation(attestation: Obj, attestorKeys: Keys, now?: Date | string, check?: PostQuantumCheck): Obj | undefined {
  return dverify('interaction_attestation', attestation, attestorKeys, {}, now, check);
}

/**
 * A node's cluster standing: the decay-weighted sum of the freshest positive
 * interaction attestation from each DISTINCT neighbor. The core verifies each
 * attestation under `keys`; one counts only when its signer is in
 * `memberDids`, names itself as `attestor`, and is not the node itself (no
 * self-attestation).
 */
export function nodeStanding(
  attestations: Obj[],
  keys: Keys,
  nodeDid: string,
  currentEpoch: number,
  halfLifeEpochs: number,
  memberDids: Set<string> | string[],
  positiveOutcomes: string[] = ['ok', 'success', 'authenticated'],
  opts: { trustedIssuers?: Set<string> | string[]; now?: Date | string } & PostQuantumCheck = {}
): number {
  const members = issuerSet(memberDids);
  if (!members) throw new RoboticsError('memberDids must be a set of DIDs');
  if (noParties(keys, opts.trustedIssuers)) return 0;
  return dcall<number>('node_standing', {
    attestations: Array.isArray(attestations) ? attestations : [],
    publicKeys: keyMap(keys, attestations),
    nodeDid,
    currentEpoch,
    halfLifeEpochs,
    memberDids: [...members],
    positiveOutcomes,
    trustedIssuers: memberList(opts.trustedIssuers),
    now: nowArg(opts.now),
  }, opts);
}

// PAD-124: DTN bundle custody ----------------------------------------------
/** Bind a credential's intent to a DTN bundle, signed by the originator (laid out and checked by the core). */
export async function bindCredentialToBundle(
  originatorSigner: Signer,
  opts: { bundleId: string; payloadHash: string; intent: Obj; epoch: number; nonce?: string; validSeconds?: number; validFrom?: Date } & PostQuantumSigning
): Promise<Obj> {
  const from = opts.validFrom ?? new Date();
  return dbuild('bind_credential_to_bundle', originatorSigner, {
    originatorDid: originatorSigner.getDid(),
    bundleId: opts.bundleId,
    payloadHash: opts.payloadHash,
    intent: opts.intent,
    epoch: opts.epoch,
    nonce: opts.nonce ?? crypto.randomUUID(),
    validWindow: opts.validSeconds !== undefined ? [isoSeconds(from), untilOf(from, opts.validSeconds)] : undefined,
  }, opts.postQuantum);
}

/**
 * Verify a bundle's trust binding on arrival: the originator's proof bound to
 * the issuer named as `originator`, any window at `now`, the bound payload
 * hash, and the {@link Replay} epoch rule (pass the routine tier for slow
 * bundles) and nonce rule (the nonce is remembered on success). The rules run
 * in the core.
 */
export function verifyBundleTrust(
  bundleCredential: Obj,
  originatorKeys: Keys,
  opts: { payloadHash: string; replay: Replay; now?: Date | string } & PostQuantumCheck
): Obj | undefined {
  requireNonceRule(opts.replay);
  checkVerifierEpoch(opts.replay.verifierEpoch);
  const subject = dverify(
    'bundle_trust',
    bundleCredential,
    originatorKeys,
    { payloadHash: opts.payloadHash, ...replayArgs(opts.replay), tier: opts.replay.tier ?? CONSEQUENCE_CRITICAL },
    opts.now,
    opts
  );
  if (subject) remember(opts.replay, subject);
  return subject;
}

/** Build and sign a custody_transfer credential (laid out and checked by the core). */
export async function buildBundleCustodyTransfer(
  relaySigner: Signer,
  opts: { bundleId: string; previousCustodian: string | null; epoch: number } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_custody_transfer', relaySigner, {
    relayDid: relaySigner.getDid(),
    bundleId: opts.bundleId,
    previousCustodian: opts.previousCustodian ?? undefined,
    epoch: opts.epoch,
  }, opts.postQuantum);
}

/** Verify a bundle custody transfer signed by the custodian it names. The rules run in the core. */
export function verifyBundleCustodyTransfer(transfer: Obj, custodianKeys: Keys, now?: Date | string, check?: PostQuantumCheck): Obj | undefined {
  return dverify('custody_transfer', transfer, custodianKeys, {}, now, check);
}

/**
 * Confirm signed custody transfers form an unbroken chain for `bundleId`, in
 * chain order. The core verifies each transfer under `custodianKeys`; every
 * link must be signed by the custodian it names, the first previousCustodian
 * is the originator, each later one the prior custodian, and epochs strictly
 * increase.
 */
export function bundleCustodyChainOk(
  transfers: Obj[],
  custodianKeys: Keys,
  bundleId: string,
  originator: string,
  opts: { trustedIssuers?: Set<string> | string[]; now?: Date | string } & PostQuantumCheck = {}
): boolean {
  const rule = pqRule(opts);
  try {
    return rcall<boolean>('custody_chain_ok', {
      params: defined({
        transfers: Array.isArray(transfers) ? transfers : [],
        publicKeys: keyMap(custodianKeys, transfers),
        bundleId,
        originator,
        trustedIssuers: memberList(opts.trustedIssuers),
        now: nowArg(opts.now),
      }),
      ...rule,
    });
  } catch {
    return false;
  }
}

// PAD-120: carried proof of validity (Merkle valid-set witness) -----------------
export const VALIDITY_ROOT_TYPE = 'ValiditySetRootCredential';
/** The longest validity witness a verifier walks. */
export const MAX_WITNESS_STEPS = 64;

/** Build and sign a validity_root credential (laid out and checked by the core). */
export async function buildValidityRoot(
  authoritySigner: Signer,
  opts: { validIds: string[]; epoch: number } & PostQuantumSigning
): Promise<Obj> {
  return dbuild('build_validity_root', authoritySigner, {
    authorityDid: authoritySigner.getDid(),
    validIds: opts.validIds,
    epoch: opts.epoch,
    created: isoSeconds(new Date()),
  }, opts.postQuantum);
}

/** The compact inclusion witness proving `credentialId` is in the valid set (built by the core). */
export function buildValidityWitness(opts: { validIds: string[]; credentialId: string }): Obj {
  return dcall<Obj>('build_validity_witness', { validIds: opts.validIds, credentialId: opts.credentialId });
}

/**
 * Verify, offline, that `credentialId` is in the authority's signed valid set:
 * the root bound to its issuer with subject id = issuer, the witness for
 * `credentialId` with at most MAX_WITNESS_STEPS steps, and the root's epoch
 * within the gap of `verifierEpoch` and not older than `seenEpoch`. Returns
 * { ok, epoch }. The rules run in the core.
 */
export function verifyValidityWitness(
  witness: Obj,
  signedRoot: Obj,
  authorityKeys: Keys,
  opts: { credentialId: string; verifierEpoch: number; tier?: string; maxEpochGap?: number; seenEpoch?: number; now?: Date | string } & PostQuantumCheck
): { ok: boolean; epoch?: number } {
  if (!opts.credentialId) throw new RoboticsError('credentialId is required');
  checkVerifierEpoch(opts.verifierEpoch);
  const rule = pqRule(opts);
  return epochResult(() =>
    rcall('verify_validity_witness', {
      params: defined({
        witness,
        signedRoot,
        publicKeys: keyMap(authorityKeys, [signedRoot]) ?? {},
        credentialId: opts.credentialId,
        verifierEpoch: opts.verifierEpoch,
        tier: opts.tier,
        maxEpochGap: opts.maxEpochGap,
        seenEpoch: opts.seenEpoch,
        now: nowArg(opts.now),
      }),
      ...rule,
    })
  );
}

// Status lists: the verified snapshot gate --------------------------------------

/**
 * True when `statusList` is a BitstringStatusListCredential signed by the
 * issuer it names: issuer a DID, no null validity bound, exactly one proof,
 * assertionMethod by a key of the issuer, created/expires (when present) strict
 * with now inside (with `clockSkewSeconds`, default 30), and the Ed25519
 * signature verifying under the issuer's key from `keys`. The list's own
 * window is not judged here. Checked by the core.
 */
export function verifyStatusListSignature(
  statusList: Obj,
  keys: Keys,
  opts: { now?: Date | string; clockSkewSeconds?: number } & PostQuantumCheck = {}
): boolean {
  if (!statusList || typeof statusList !== 'object' || Array.isArray(statusList)) return false;
  const rule = pqRule(opts);
  try {
    return rcall<boolean>('verify_status_list_signature', {
      params: defined({
        statusList,
        publicKeys: keyMap(keys, [statusList]) ?? {},
        clockSkewSeconds: opts.clockSkewSeconds ?? 30,
        now: nowArg(opts.now),
      }),
      ...rule,
    });
  } catch {
    return false;
  }
}

/**
 * The verified bounded-staleness gate: a snapshot not from `credentialIssuer`,
 * or whose signature fails, counts as none; a set or misfit status bit in the
 * verified snapshot denies; then the age is judged against the tier's budget.
 * The rules run in the core.
 */
export function evaluateSnapshotFreshness(opts: {
  tier: string;
  credentialStatus?: Obj | null;
  snapshot?: Obj | null;
  credentialIssuer: string;
  keys: Keys;
  now?: Date | string;
  budgetOverride?: number;
  clockSkewSeconds?: number;
} & PostQuantumCheck): FreshnessVerdict {
  const snapshot = opts.snapshot ?? undefined;
  const v = dcall<FreshnessVerdict & { stalenessSeconds: number | null }>('evaluate_snapshot_freshness', {
    tier: opts.tier,
    credentialStatus: opts.credentialStatus ?? undefined,
    snapshot,
    credentialIssuer: opts.credentialIssuer,
    publicKeys: keyMap(opts.keys, snapshot ? [snapshot] : [], [opts.credentialIssuer]) ?? {},
    now: nowArg(opts.now),
    budgetSeconds: opts.budgetOverride,
    clockSkewSeconds: opts.clockSkewSeconds,
  }, opts);
  const out: FreshnessVerdict = { allow: v.allow, tier: v.tier, reason: v.reason, budgetSeconds: v.budgetSeconds };
  if (v.stalenessSeconds !== null && v.stalenessSeconds !== undefined) out.stalenessSeconds = v.stalenessSeconds;
  return out;
}
