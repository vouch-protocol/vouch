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

import { ed25519PublicKeyFromRaw, verifyProof } from '../data-integrity';
import { canonicalize } from '../jcs';
import { verifyStatus } from '../status-list';
import type { Signer } from '../signer';
import { VC_CONTEXT_V2, VOUCH_CONTEXT_V1 } from '../vc';

import { attenuates, checkPhysicalAction, scopeProblems } from './capability';
import type { PhysicalAction } from './capability';
import { RoboticsError } from './identity';
import {
  type Keys,
  type VerifiedPair,
  type VerifyResult,
  finiteNumber,
  inputTooLarge,
  issuerId,
  issuerSet,
  iterPairs,
  nowNs,
  proofUnboundReason,
  rawOf,
  resolveIssuerKey,
  sameJson,
  strictInt,
  timeNs,
  verifyBound,
} from './verify';
import { lifetimeMs } from '../lifetime';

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
function tierOrCritical(t: string): string {
  return t === CONSEQUENCE_ROUTINE || t === CONSEQUENCE_SENSITIVE || t === CONSEQUENCE_CRITICAL
    ? t
    : CONSEQUENCE_CRITICAL;
}

async function signSubject(signer: Signer, credType: string, subject: Obj): Promise<Obj> {
  const credential: Obj = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', credType],
    issuer: signer.getDid(),
    credentialSubject: subject,
  };
  return signer.attachProof(credential);
}

/** Verify through the shared issuer-binding helper with an optional window at `now`. */
function boundTyped(
  credential: unknown,
  keys: Keys,
  credType: string,
  now?: Date | string,
  issuerDid?: string
): VerifyResult {
  return verifyBound(credential, keys, credType, 'if_present', now, { issuerDid: issuerDid ?? null });
}

/** Throw unless the caller chose a replay rule (checked before any verification). */
function requireNonceRule(replay: Replay | undefined): void {
  if (!replay || (replay.expectedNonce === undefined && replay.seenNonces === undefined)) {
    throw new RoboticsError('pass expectedNonce or a seenNonces set (replay protection)');
  }
}

function boundSubject(credential: unknown, keys: Keys, credType: string, now?: Date | string): Obj | undefined {
  const r = boundTyped(credential, keys, credType, now);
  return r.ok ? r.subject : undefined;
}

/** {@link boundSubject}, and the subject's `role` field must name the issuer. */
function boundRole(credential: unknown, keys: Keys, credType: string, role: string, now?: Date | string): Obj | undefined {
  const r = boundTyped(credential, keys, credType, now);
  return r.ok && r.subject[role] === r.issuer ? r.subject : undefined;
}

function finiteVec3(v: unknown): Vec3 | undefined {
  if (!Array.isArray(v) || v.length !== 3) return undefined;
  const out = v.map((x) => finiteNumber(x));
  return out.every((x) => x !== null) ? (out as Vec3) : undefined;
}

function finite3(v: Vec3): boolean {
  return Array.isArray(v) && v.length === 3 && v.every((x) => typeof x === 'number' && Number.isFinite(x));
}

function usable(v: number): boolean {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0;
}

function checkEpochNonce(epoch: number, nonce: string): void {
  if (!Number.isSafeInteger(epoch) || epoch < 0) throw new RoboticsError('epoch must be a non-negative integer');
  if (typeof nonce !== 'string' || !nonce) throw new RoboticsError('nonce is required');
}

function asVec3(v: unknown): Vec3 | undefined {
  if (Array.isArray(v) && v.length === 3 && v.every((x) => typeof x === 'number')) {
    return [v[0], v[1], v[2]] as Vec3;
  }
  return undefined;
}

// PAD-106: bounded-staleness revocation ------------------------------------
export function defaultStalenessBudgetSeconds(tier: string): number {
  switch (tierOrCritical(tier)) {
    case CONSEQUENCE_ROUTINE:
      return 30 * 24 * 60 * 60;
    case CONSEQUENCE_SENSITIVE:
      return 24 * 60 * 60;
    default:
      return 60 * 60;
  }
}

export interface FreshnessVerdict {
  allow: boolean;
  tier: string;
  reason: string;
  stalenessSeconds?: number;
  budgetSeconds: number;
}

/**
 * The snapshot's freshness anchor, or undefined when unusable: a missing or
 * malformed validFrom, a malformed validUntil, dated after now, or past its own
 * validUntil (no skew).
 */
function snapshotAsOf(snapshot: Obj, nowEpoch: number): number | undefined {
  if (!snapshot || typeof snapshot !== 'object') return undefined;
  const vf = timeNs(snapshot.validFrom);
  if (vf === null) return undefined;
  let vu: bigint | null = null;
  if (snapshot.validUntil !== undefined && snapshot.validUntil !== null) {
    vu = timeNs(snapshot.validUntil);
    if (vu === null) return undefined;
  }
  const now = BigInt(nowEpoch) * 1_000_000_000n;
  if ((vu !== null && vf > vu) || vf > now || (vu !== null && now > vu)) return undefined;
  return Number(vf / 1_000_000_000n);
}

/** Bounded-staleness gate (PAD-106). Fails closed on every ambiguous state. */
export function evaluateFreshness(
  tier: string,
  snapshot: Obj | undefined,
  now: Date,
  budgetOverride?: number
): FreshnessVerdict {
  const t = tierOrCritical(tier);
  const budget = budgetOverride ?? defaultStalenessBudgetSeconds(t);
  const nowEpoch = Math.floor(now.getTime() / 1000);
  const asOf = snapshot ? snapshotAsOf(snapshot, nowEpoch) : undefined;
  if (asOf === undefined) {
    if (t === CONSEQUENCE_ROUTINE) {
      return { allow: true, tier: t, reason: 'no usable revocation snapshot; routine tier tolerates it', budgetSeconds: budget };
    }
    return { allow: false, tier: t, reason: `no usable revocation snapshot; ${t} tier fails closed`, budgetSeconds: budget };
  }
  const staleness = nowEpoch - asOf;
  const allow = staleness <= budget;
  const reason = allow
    ? `snapshot age ${staleness}s within ${t} budget ${budget}s`
    : `snapshot age ${staleness}s exceeds ${t} budget ${budget}s; fails closed`;
  return { allow, tier: t, reason, stalenessSeconds: staleness, budgetSeconds: budget };
}

// PAD-107 / 119: freshness token + graded decay ----------------------------
export function defaultMaxEpochGap(tier: string): number {
  switch (tierOrCritical(tier)) {
    case CONSEQUENCE_ROUTINE:
      return 100;
    case CONSEQUENCE_SENSITIVE:
      return 10;
    default:
      return 1;
  }
}

export async function buildFreshnessToken(
  relaySigner: Signer,
  opts: { subjectDid: string; epoch: number; nonce: string }
): Promise<Obj> {
  if (!Number.isInteger(opts.epoch) || opts.epoch < 0) throw new RoboticsError('epoch must be a non-negative integer');
  return signSubject(relaySigner, FRESHNESS_TOKEN_TYPE, { id: opts.subjectDid, epoch: opts.epoch, nonce: opts.nonce });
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

/** The allowed epoch gap: an explicit non-negative gap, else the tier default. */
export function epochGapBudget(tier: string, maxEpochGap?: number): number {
  if (maxEpochGap !== undefined) {
    if (!Number.isSafeInteger(maxEpochGap) || maxEpochGap < 0) throw new RoboticsError('maxEpochGap must be non-negative');
    return maxEpochGap;
  }
  return defaultMaxEpochGap(tier);
}

/**
 * The shared epoch rule: the artifact's epoch is a non-negative integer (never
 * a boolean), not ahead of `verifierEpoch`, at most the gap behind it, and not
 * older than `seenEpoch`. Throws on a negative or non-integer `verifierEpoch`.
 */
export function epochAcceptable(
  epoch: unknown,
  opts: { verifierEpoch: number; tier?: string; maxEpochGap?: number; seenEpoch?: number }
): boolean {
  if (!Number.isSafeInteger(opts.verifierEpoch) || opts.verifierEpoch < 0) {
    throw new RoboticsError('verifierEpoch must be a non-negative integer');
  }
  const e = strictInt(epoch);
  if (e === null || e < 0) return false;
  if (opts.seenEpoch !== undefined && e < opts.seenEpoch) return false;
  const gap = opts.verifierEpoch - e;
  return gap >= 0 && gap <= epochGapBudget(opts.tier ?? CONSEQUENCE_CRITICAL, opts.maxEpochGap);
}

/**
 * The shared nonce rule: a non-empty string nonce that equals `expectedNonce`
 * (when given) and is not in `seenNonces` (when given). At least one of the
 * two is required (throws otherwise).
 */
export function nonceAcceptable(nonce: unknown, opts: { expectedNonce?: string; seenNonces?: Set<string> }): boolean {
  if (opts.expectedNonce === undefined && opts.seenNonces === undefined) {
    throw new RoboticsError('pass expectedNonce or a seenNonces set (replay protection)');
  }
  if (typeof nonce !== 'string' || !nonce) return false;
  if (opts.expectedNonce !== undefined && opts.expectedNonce !== nonce) return false;
  return !(opts.seenNonces !== undefined && opts.seenNonces.has(nonce));
}

function remember(replay: Replay, subject: Obj): void {
  if (replay.seenNonces !== undefined && typeof subject.nonce === 'string') replay.seenNonces.add(subject.nonce);
}

/**
 * Verify a FreshnessToken: the relay's proof bound to the relay as issuer, the
 * token is for `expectedSubject` (a token is not a bearer pass), and the
 * {@link Replay} nonce and epoch rules. On success the nonce is remembered.
 */
export function verifyFreshnessToken(
  token: Obj,
  relayKeys: Keys,
  opts: { expectedSubject: string; replay: Replay; now?: Date | string }
): Obj | undefined {
  if (!opts || typeof opts.expectedSubject !== 'string' || !opts.expectedSubject) {
    throw new RoboticsError('expectedSubject is required');
  }
  requireNonceRule(opts.replay);
  const subject = boundSubject(token, relayKeys, FRESHNESS_TOKEN_TYPE, opts.now);
  if (!subject || subject.id !== opts.expectedSubject) return undefined;
  if (!nonceAcceptable(subject.nonce, opts.replay) || !epochAcceptable(subject.epoch, opts.replay)) return undefined;
  remember(opts.replay, subject);
  return subject;
}

export function decayWeight(elapsedEpochs: number, halfLifeEpochs: number, form = 'exponential'): number {
  if (elapsedEpochs < 0) throw new RoboticsError('elapsedEpochs must be non-negative');
  if (halfLifeEpochs <= 0) throw new RoboticsError('halfLifeEpochs must be positive');
  if (form === 'exponential') return Math.pow(0.5, elapsedEpochs / halfLifeEpochs);
  if (form === 'linear') return Math.max(0, 1 - elapsedEpochs / (2 * halfLifeEpochs));
  throw new RoboticsError(`unknown decay form: ${form}`);
}

export function defaultWeightThreshold(tier: string): number {
  switch (tierOrCritical(tier)) {
    case CONSEQUENCE_ROUTINE:
      return 0.1;
    case CONSEQUENCE_SENSITIVE:
      return 0.5;
    default:
      return 0.9;
  }
}

export function decayPermits(
  elapsedEpochs: number,
  halfLifeEpochs: number,
  tier = CONSEQUENCE_CRITICAL,
  form = 'exponential',
  thresholdOverride?: number
): boolean {
  const w = decayWeight(elapsedEpochs, halfLifeEpochs, form);
  return w >= (thresholdOverride ?? defaultWeightThreshold(tier));
}

// PAD-108: channel-geometry presence ---------------------------------------
export function expectedRangeM(a: Vec3, b: Vec3): number {
  return Math.sqrt((a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2 + (a[2] - b[2]) ** 2);
}

export function radialVelocityMps(verifier: Vec3, peer: Vec3, peerVel: Vec3): number {
  const los: Vec3 = [peer[0] - verifier[0], peer[1] - verifier[1], peer[2] - verifier[2]];
  const dist = Math.sqrt(los[0] ** 2 + los[1] ** 2 + los[2] ** 2);
  if (dist === 0) return 0;
  return (los[0] * peerVel[0] + los[1] * peerVel[1] + los[2] * peerVel[2]) / dist;
}

export function expectedDopplerHz(verifier: Vec3, peer: Vec3, peerVel: Vec3, carrierHz: number, propagationMps = SPEED_OF_LIGHT_MPS): number {
  return -(radialVelocityMps(verifier, peer, peerVel) / propagationMps) * carrierHz;
}

/** The widest presence tolerance a verifier accepts by default (metres). */
export const DEFAULT_MAX_TOLERANCE_M = 10.0;
/** The widest beam a verifier accepts by default (10 degrees, in radians). */
export const DEFAULT_MAX_BEAMWIDTH_RAD = (10.0 * Math.PI) / 180.0;

export function checkPresence(verifierPosition: Vec3, claimedPeerPosition: Vec3, measuredRangeM: number, toleranceM: number): boolean {
  const gap = Math.abs(measuredRangeM - expectedRangeM(verifierPosition, claimedPeerPosition));
  return Number.isFinite(gap) && Number.isFinite(toleranceM) && gap <= toleranceM;
}

export async function buildPresenceAttestation(
  signer: Signer,
  opts: { peerDid: string; nonce: string; claimedPosition: Vec3; measuredRangeM: number; toleranceM: number; claimedVelocity?: Vec3 }
): Promise<Obj> {
  const geometry: Obj = {
    claimedPosition: opts.claimedPosition,
    measuredRangeM: opts.measuredRangeM,
    toleranceM: opts.toleranceM,
  };
  if (opts.claimedVelocity) geometry.claimedVelocity = opts.claimedVelocity;
  return signSubject(signer, PRESENCE_ATTESTATION_TYPE, { id: opts.peerDid, nonce: opts.nonce, geometry });
}

/**
 * Verify a presence attestation: the proof bound to its issuer, the
 * {@link Replay} nonce rule, and that the measured range agrees with the
 * claimed position relative to `verifierPosition`, within the smaller of the
 * signed tolerance and `maxToleranceM` (default 10 m). All geometry must be
 * finite. On success the nonce is remembered.
 */
export function verifyPresenceAttestation(
  attestation: Obj,
  keys: Keys,
  opts: { verifierPosition: Vec3; replay: Replay; maxToleranceM?: number; now?: Date | string }
): Obj | undefined {
  const maxTol = opts.maxToleranceM ?? DEFAULT_MAX_TOLERANCE_M;
  if (!Number.isFinite(maxTol)) throw new RoboticsError('maxToleranceM must be a finite number');
  requireNonceRule(opts.replay);
  const subject = boundSubject(attestation, keys, PRESENCE_ATTESTATION_TYPE, opts.now);
  if (!subject) return undefined;
  if (!nonceAcceptable(subject.nonce, opts.replay)) return undefined;
  const geometry = subject.geometry;
  if (!geometry || typeof geometry !== 'object' || Array.isArray(geometry)) return undefined;
  const g = geometry as Obj;
  const claimed = finiteVec3(g.claimedPosition);
  const measured = finiteNumber(g.measuredRangeM);
  const tolerance = finiteNumber(g.toleranceM);
  if (!claimed || !finite3(opts.verifierPosition) || measured === null || tolerance === null || tolerance < 0) {
    return undefined;
  }
  // The signed tolerance never widens past the verifier's own limit.
  if (!checkPresence(opts.verifierPosition, claimed, measured, Math.min(tolerance, maxTol))) return undefined;
  remember(opts.replay, subject);
  return subject;
}

// PAD-109: ephemeris-scoped authority --------------------------------------
export function regionContains(region: Obj, position: Vec3): boolean {
  const kind = region.type;
  if (kind === 'sphere') {
    const center = asVec3(region.centerM);
    const radius = region.radiusM;
    if (!center || typeof radius !== 'number') throw new RoboticsError('sphere needs centerM and radiusM');
    if (radius < 0) throw new RoboticsError('region.radiusM must be non-negative');
    return expectedRangeM(position, center) <= radius;
  }
  if (kind === 'box') {
    const lo = asVec3(region.minM);
    const hi = asVec3(region.maxM);
    if (!lo || !hi) throw new RoboticsError('box needs minM and maxM');
    return [0, 1, 2].every((i) => lo[i] <= position[i] && position[i] <= hi[i]);
  }
  if (kind === 'altitudeBand') {
    const lo = region.minM;
    const hi = region.maxM;
    if (typeof lo !== 'number' || typeof hi !== 'number') throw new RoboticsError('altitudeBand needs minM and maxM');
    return lo <= position[2] && position[2] <= hi;
  }
  throw new RoboticsError(`unknown region type: ${String(kind)}`);
}

export function regionAttenuates(parent: Obj, child: Obj): boolean {
  if (parent.type !== child.type) return false;
  if (parent.type === 'sphere') {
    const pc = asVec3(parent.centerM);
    const cc = asVec3(child.centerM);
    const pr = parent.radiusM;
    const cr = child.radiusM;
    if (!pc || !cc || typeof pr !== 'number' || typeof cr !== 'number') return false;
    if (pr < 0 || cr < 0) throw new RoboticsError('radii must be non-negative');
    return expectedRangeM(cc, pc) + cr <= pr;
  }
  if (parent.type === 'box') {
    const plo = asVec3(parent.minM);
    const phi = asVec3(parent.maxM);
    const clo = asVec3(child.minM);
    const chi = asVec3(child.maxM);
    if (!plo || !phi || !clo || !chi) return false;
    return [0, 1, 2].every((i) => plo[i] <= clo[i] && chi[i] <= phi[i]);
  }
  if (parent.type === 'altitudeBand') {
    const plo = parent.minM;
    const phi = parent.maxM;
    const clo = child.minM;
    const chi = child.maxM;
    if ([plo, phi, clo, chi].some((x) => typeof x !== 'number')) return false;
    return (plo as number) <= (clo as number) && (chi as number) <= (phi as number);
  }
  throw new RoboticsError(`unknown region type: ${String(parent.type)}`);
}

export async function buildGeoscopedGrant(
  signer: Signer,
  opts: { holderDid: string; grantId: string; region: Obj; physicalScope?: Obj; parentGrantId?: string }
): Promise<Obj> {
  if (!opts.grantId) throw new RoboticsError('grantId is required');
  regionContains(opts.region, [0, 0, 0]);
  const subject: Obj = { id: opts.holderDid, grantId: opts.grantId, region: opts.region };
  if (opts.physicalScope) subject.physicalScope = opts.physicalScope;
  if (opts.parentGrantId !== undefined) subject.parentGrantId = opts.parentGrantId;
  return signSubject(signer, GEOSCOPED_GRANT_TYPE, subject);
}

export function verifyGeoscopedGrant(credential: Obj, keys: Keys, parentRegion?: Obj, now?: Date | string): Obj | undefined {
  const subject = boundSubject(credential, keys, GEOSCOPED_GRANT_TYPE, now);
  if (!subject) return undefined;
  const region = subject.region as Obj | undefined;
  if (!region || typeof region !== 'object') return undefined;
  if (parentRegion !== undefined) {
    try {
      if (!regionAttenuates(parentRegion, region)) return undefined;
    } catch {
      return undefined;
    }
  }
  return subject;
}

export function geoscopePermits(subject: Obj, position: Vec3): boolean {
  const region = subject.region as Obj | undefined;
  if (!region) return false;
  try {
    return regionContains(region, position);
  } catch {
    return false;
  }
}

// PAD-114: two-body propagation + kinematic plausibility -------------------
function stumpffC(z: number): number {
  if (z > 1e-12) return (1 - Math.cos(Math.sqrt(z))) / z;
  if (z < -1e-12) return (Math.cosh(Math.sqrt(-z)) - 1) / -z;
  return 0.5;
}
function stumpffS(z: number): number {
  if (z > 1e-12) {
    const s = Math.sqrt(z);
    return (s - Math.sin(s)) / s ** 3;
  }
  if (z < -1e-12) {
    const s = Math.sqrt(-z);
    return (Math.sinh(s) - s) / s ** 3;
  }
  return 1 / 6;
}
const dot3 = (a: Vec3, b: Vec3): number => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const norm3 = (a: Vec3): number => Math.sqrt(dot3(a, a));

export function propagateTwoBody(r0: Vec3, v0: Vec3, dt: number, mu = MU_EARTH): [Vec3, Vec3] {
  if (mu <= 0) throw new RoboticsError('mu must be positive');
  if (dt === 0) return [r0, v0];
  const r0mag = norm3(r0);
  if (r0mag === 0) throw new RoboticsError('degenerate state: |r0| = 0');
  const v0mag = norm3(v0);
  const sqrtMu = Math.sqrt(mu);
  const vr0 = dot3(r0, v0) / r0mag;
  const alpha = 2 / r0mag - (v0mag * v0mag) / mu;
  let chi = sqrtMu * Math.abs(alpha) * dt;
  let converged = false;
  for (let i = 0; i < 100; i++) {
    const z = alpha * chi * chi;
    const c = stumpffC(z);
    const s = stumpffS(z);
    const f = (r0mag * vr0) / sqrtMu * chi * chi * c + (1 - alpha * r0mag) * chi ** 3 * s + r0mag * chi - sqrtMu * dt;
    const df = (r0mag * vr0) / sqrtMu * chi * (1 - alpha * chi * chi * s) + (1 - alpha * r0mag) * chi * chi * c + r0mag;
    if (df === 0) throw new RoboticsError('two-body propagation stalled');
    const dchi = f / df;
    chi -= dchi;
    if (Math.abs(dchi) < 1e-8) {
      converged = true;
      break;
    }
  }
  if (!converged) throw new RoboticsError('two-body propagation did not converge');
  const z = alpha * chi * chi;
  const c = stumpffC(z);
  const s = stumpffS(z);
  const fl = 1 - (chi * chi / r0mag) * c;
  const gl = dt - (chi ** 3 / sqrtMu) * s;
  const r: Vec3 = [fl * r0[0] + gl * v0[0], fl * r0[1] + gl * v0[1], fl * r0[2] + gl * v0[2]];
  const rmag = norm3(r);
  if (rmag === 0) throw new RoboticsError('degenerate propagated state');
  const fdot = (sqrtMu / (rmag * r0mag)) * (alpha * chi ** 3 * s - chi);
  const gdot = 1 - (chi * chi / rmag) * c;
  const v: Vec3 = [fdot * r0[0] + gdot * v0[0], fdot * r0[1] + gdot * v0[1], fdot * r0[2] + gdot * v0[2]];
  return [r, v];
}

export function reachableTwoBody(
  priorPosition: Vec3,
  priorVelocity: Vec3,
  claimedPosition: Vec3,
  elapsedSeconds: number,
  mu = MU_EARTH,
  maxDeltaVMps = 0,
  toleranceM = 0
): boolean {
  if (elapsedSeconds < 0) throw new RoboticsError('elapsedSeconds must be non-negative');
  const [rPred] = propagateTwoBody(priorPosition, priorVelocity, elapsedSeconds, mu);
  return expectedRangeM(claimedPosition, rPred) <= maxDeltaVMps * elapsedSeconds + toleranceM;
}

export function kinematicallyReachable(
  priorPosition: Vec3,
  claimedPosition: Vec3,
  elapsedSeconds: number,
  envelope: Obj,
  priorVelocity?: Vec3,
  toleranceM = 0
): boolean {
  if (elapsedSeconds < 0) throw new RoboticsError('elapsedSeconds must be non-negative');
  if (envelope.model === 'two-body') {
    if (!priorVelocity) throw new RoboticsError('two-body model requires priorVelocity');
    const mu = typeof envelope.muM3S2 === 'number' ? envelope.muM3S2 : MU_EARTH;
    const dv = typeof envelope.maxDeltaVMps === 'number' ? envelope.maxDeltaVMps : 0;
    return reachableTwoBody(priorPosition, priorVelocity, claimedPosition, elapsedSeconds, mu, dv, toleranceM);
  }
  const d = expectedRangeM(priorPosition, claimedPosition);
  let reach: number;
  if (typeof envelope.maxDeltaVMps === 'number') {
    const v0 = priorVelocity ? norm3(priorVelocity) : 0;
    reach = (v0 + envelope.maxDeltaVMps) * elapsedSeconds;
  } else {
    reach = (typeof envelope.maxSpeedMps === 'number' ? envelope.maxSpeedMps : 0) * elapsedSeconds;
  }
  return d <= reach + toleranceM;
}

// PAD-113: distributed proof of location -----------------------------------
export async function buildRangeObservation(
  observerSigner: Signer,
  opts: { targetDid: string; observerPosition: Vec3; measuredRangeM: number; nonce: string; epoch: number }
): Promise<Obj> {
  return signSubject(observerSigner, RANGE_OBSERVATION_TYPE, {
    id: opts.targetDid,
    observer: observerSigner.getDid(),
    observerPosition: opts.observerPosition,
    measuredRangeM: opts.measuredRangeM,
    nonce: opts.nonce,
    epoch: opts.epoch,
  });
}

export function verifyRangeObservation(observation: Obj, observerKeys: Keys, now?: Date | string): Obj | undefined {
  return boundRole(observation, observerKeys, RANGE_OBSERVATION_TYPE, 'observer', now);
}

function rangeConsistent(s: Obj, p: Vec3, toleranceM: number): boolean {
  const obs = finiteVec3(s.observerPosition);
  const measured = finiteNumber(s.measuredRangeM);
  if (!obs || measured === null) return false;
  const gap = Math.abs(measured - expectedRangeM(obs, p));
  return Number.isFinite(gap) && gap <= toleranceM;
}

/**
 * Count the DISTINCT observers whose range observation is consistent with
 * `claimedPosition`. `verified` holds (issuer, subject) pairs; an observation
 * counts for its verified issuer only, when it names that issuer as
 * `observer`, and each observer counts once. When `targetDid` is given, only
 * observations of that target count.
 */
export function countConsistent(verified: VerifiedPair[], claimedPosition: Vec3, toleranceM: number, targetDid?: string): number {
  if (!usable(toleranceM)) throw new RoboticsError('toleranceM must be a finite non-negative number');
  if (!finite3(claimedPosition)) throw new RoboticsError('claimedPosition must be finite');
  const observers = new Set<string>();
  for (const { issuer, subject } of iterPairs(verified)) {
    if (subject.observer !== issuer) continue;
    if (targetDid !== undefined && subject.id !== targetDid) continue;
    if (rangeConsistent(subject, claimedPosition, toleranceM)) observers.add(issuer);
  }
  return observers.size;
}

/** True if at least `threshold` distinct observers are consistent with the claimed position. */
export function locationConfirmed(
  verified: VerifiedPair[],
  claimedPosition: Vec3,
  toleranceM: number,
  threshold: number,
  targetDid?: string
): boolean {
  if (!Number.isSafeInteger(threshold) || threshold <= 0) throw new RoboticsError('threshold must be a positive integer');
  return countConsistent(verified, claimedPosition, toleranceM, targetDid) >= threshold;
}

export async function buildProofOfLocation(
  combinerSigner: Signer,
  opts: { targetDid: string; position: Vec3; observerDids: string[]; epoch: number }
): Promise<Obj> {
  return signSubject(combinerSigner, PROOF_OF_LOCATION_TYPE, {
    id: opts.targetDid,
    position: opts.position,
    observers: opts.observerDids,
    epoch: opts.epoch,
  });
}

// PAD-121: narrow-beam presence --------------------------------------------
export function withinBeam(pointing: Vec3, peerDirection: Vec3, beamwidthRad: number): boolean {
  if (beamwidthRad < 0) return false;
  const na = norm3(pointing);
  const nb = norm3(peerDirection);
  if (na === 0 || nb === 0) return false;
  const cos = Math.min(1, Math.max(-1, dot3(pointing, peerDirection) / (na * nb)));
  return Math.acos(cos) <= beamwidthRad / 2;
}

export async function buildBeamPresence(
  signer: Signer,
  opts: { peerDid: string; nonce: string; pointing: Vec3; beamwidthRad: number }
): Promise<Obj> {
  return signSubject(signer, BEAM_PRESENCE_TYPE, {
    id: opts.peerDid,
    nonce: opts.nonce,
    pointing: opts.pointing,
    beamwidthRad: opts.beamwidthRad,
  });
}

/**
 * Verify a beam presence attestation: the proof bound to its issuer, the
 * {@link Replay} nonce rule, and that `peerDirection` lies within the smaller
 * of the signed beam width and `maxBeamwidthRad` (default 10 degrees). All
 * geometry must be finite. On success the nonce is remembered.
 */
export function verifyBeamPresence(
  attestation: Obj,
  keys: Keys,
  opts: { peerDirection: Vec3; replay: Replay; maxBeamwidthRad?: number; now?: Date | string }
): Obj | undefined {
  const maxBw = opts.maxBeamwidthRad ?? DEFAULT_MAX_BEAMWIDTH_RAD;
  requireNonceRule(opts.replay);
  const subject = boundSubject(attestation, keys, BEAM_PRESENCE_TYPE, opts.now);
  if (!subject) return undefined;
  if (!nonceAcceptable(subject.nonce, opts.replay)) return undefined;
  const pointing = finiteVec3(subject.pointing);
  const beamwidth = finiteNumber(subject.beamwidthRad);
  if (!pointing || beamwidth === null || beamwidth < 0 || !finite3(opts.peerDirection)) return undefined;
  // The signed beam never widens past the verifier's own limit.
  if (!withinBeam(pointing, opts.peerDirection, Math.min(beamwidth, maxBw))) return undefined;
  remember(opts.replay, subject);
  return subject;
}

// PAD-112: conditional dead-man revocation ---------------------------------
export async function buildConditionalRevocation(
  authoritySigner: Signer,
  opts: { targetCredentialId: string; subjectDid: string; deadlineEpoch: number }
): Promise<Obj> {
  if (!opts.targetCredentialId) throw new RoboticsError('targetCredentialId is required');
  if (!Number.isInteger(opts.deadlineEpoch) || opts.deadlineEpoch < 0) throw new RoboticsError('deadlineEpoch must be non-negative integer');
  return signSubject(authoritySigner, CONDITIONAL_REVOCATION_TYPE, {
    id: opts.subjectDid,
    targetCredentialId: opts.targetCredentialId,
    deadlineEpoch: opts.deadlineEpoch,
    renewalPredicate: 'renewal_epoch_gte_deadline',
  });
}

export function verifyConditionalRevocation(credential: Obj, authorityKeys: Keys, now?: Date | string): Obj | undefined {
  const subject = boundSubject(credential, authorityKeys, CONDITIONAL_REVOCATION_TYPE, now);
  if (!subject || typeof subject.targetCredentialId !== 'string' || strictInt(subject.deadlineEpoch) === null) {
    return undefined;
  }
  return subject;
}

/** A signed renewal of a dead-man revocation's target. */
export const REVOCATION_RENEWAL_TYPE = 'ConditionalRevocationRenewal';

/**
 * The authority signs a renewal of `targetCredentialId` at `renewalEpoch`,
 * cancelling a dead-man revocation whose deadline is at or before it.
 */
export async function buildRevocationRenewal(
  authoritySigner: Signer,
  opts: { targetCredentialId: string; subjectDid: string; renewalEpoch: number }
): Promise<Obj> {
  if (!opts.targetCredentialId || !opts.subjectDid) throw new RoboticsError('targetCredentialId and subjectDid are required');
  if (!Number.isSafeInteger(opts.renewalEpoch) || opts.renewalEpoch < 0) {
    throw new RoboticsError('renewalEpoch must be a non-negative integer');
  }
  return signSubject(authoritySigner, REVOCATION_RENEWAL_TYPE, {
    id: opts.subjectDid,
    targetCredentialId: opts.targetCredentialId,
    renewalEpoch: opts.renewalEpoch,
  });
}

/**
 * True if the dead-man revocation has fired: the deadline passed and no
 * renewal at or beyond the deadline was observed. Only verified renewals count
 * (pairs from collectVerified over REVOCATION_RENEWAL_TYPE), issued by
 * `authorityDid` (required when renewals are given), naming the same target
 * and subject.
 */
export function conditionalRevocationActive(
  subject: Obj,
  opts: { currentEpoch: number; authorityDid?: string; verifiedRenewals?: VerifiedPair[] }
): boolean {
  const deadline = strictInt(subject.deadlineEpoch);
  if (deadline === null) throw new RoboticsError('subject missing integer deadlineEpoch');
  if (opts.currentEpoch <= deadline) return false;
  const renewals = opts.verifiedRenewals ?? [];
  if (renewals.length > 0 && !opts.authorityDid) throw new RoboticsError('authorityDid is required to weigh renewals');
  for (const { issuer, subject: renewal } of iterPairs(renewals)) {
    if (issuer !== opts.authorityDid || !sameJson(renewal.targetCredentialId, subject.targetCredentialId) || !sameJson(renewal.id, subject.id)) {
      continue;
    }
    const e = strictInt(renewal.renewalEpoch);
    if (e !== null && e >= deadline) return false;
  }
  return true;
}

// PAD-120: dynamic revocation accumulator (sparse Merkle tree) --------------
const SMT_DEPTH = 256;
function sha256(...parts: Buffer[]): Buffer {
  const h = crypto.createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
}
const EMPTY_LEAF = Buffer.alloc(32);
const REVOKED_LEAF = sha256(Buffer.from('vouch:smt:revoked-leaf:v1'));
let _defaults: Buffer[] | undefined;
function smtDefaults(): Buffer[] {
  if (!_defaults) {
    const d: Buffer[] = new Array(SMT_DEPTH + 1);
    d[SMT_DEPTH] = EMPTY_LEAF;
    for (let i = SMT_DEPTH - 1; i >= 0; i--) d[i] = sha256(d[i + 1], d[i + 1]);
    _defaults = d;
  }
  return _defaults;
}
function smtKey(credentialId: string): Buffer {
  return sha256(Buffer.from(credentialId, 'utf8'));
}
function smtBit(key: Buffer, level: number): number {
  return (key[level >> 3] >> (7 - (level & 7))) & 1;
}
function smtNode(level: number, keys: Buffer[]): Buffer {
  if (keys.length === 0) return smtDefaults()[level];
  if (level === SMT_DEPTH) return REVOKED_LEAF;
  const left: Buffer[] = [];
  const right: Buffer[] = [];
  for (const k of keys) (smtBit(k, level) === 0 ? left : right).push(k);
  return sha256(smtNode(level + 1, left), smtNode(level + 1, right));
}
function mb64(b: Buffer): string {
  return 'u' + b.toString('base64url');
}
function unmb64(s: string): Buffer {
  if (!s.startsWith('u')) throw new RoboticsError("expected multibase 'u' prefix");
  return Buffer.from(s.slice(1), 'base64url');
}

export class SparseMerkleTree {
  private revoked = new Map<string, Buffer>();
  revoke(credentialId: string): void {
    const k = smtKey(credentialId);
    this.revoked.set(k.toString('hex'), k);
  }
  unrevoke(credentialId: string): void {
    this.revoked.delete(smtKey(credentialId).toString('hex'));
  }
  isRevoked(credentialId: string): boolean {
    return this.revoked.has(smtKey(credentialId).toString('hex'));
  }
  root(): Buffer {
    return smtNode(0, [...this.revoked.values()]);
  }
  rootMultibase(): string {
    return mb64(this.root());
  }
  nonRevocationProof(credentialId: string): Obj {
    const key = smtKey(credentialId);
    let keys = [...this.revoked.values()];
    const bitmap = Buffer.alloc(SMT_DEPTH / 8);
    const siblings: string[] = [];
    for (let level = 0; level < SMT_DEPTH; level++) {
      const left: Buffer[] = [];
      const right: Buffer[] = [];
      for (const k of keys) (smtBit(k, level) === 0 ? left : right).push(k);
      let sib: Buffer;
      if (smtBit(key, level) === 0) {
        sib = smtNode(level + 1, right);
        keys = left;
      } else {
        sib = smtNode(level + 1, left);
        keys = right;
      }
      if (!sib.equals(smtDefaults()[level + 1])) {
        bitmap[level >> 3] |= 1 << (7 - (level & 7));
        siblings.push(mb64(sib));
      }
    }
    return { bitmap: mb64(bitmap), siblings };
  }
}

export function verifyNonRevocationProof(credentialId: string, proof: Obj, root: Buffer): boolean {
  try {
    const key = smtKey(credentialId);
    const bitmap = unmb64(String(proof.bitmap));
    if (bitmap.length !== SMT_DEPTH / 8) return false;
    const sibList = (proof.siblings as unknown[]).map((s) => unmb64(String(s)));
    const sibByLevel: Buffer[] = new Array(SMT_DEPTH);
    let idx = 0;
    for (let level = 0; level < SMT_DEPTH; level++) {
      if ((bitmap[level >> 3] >> (7 - (level & 7))) & 1) {
        if (idx >= sibList.length || sibList[idx].length !== 32) return false;
        sibByLevel[level] = sibList[idx++];
      } else {
        sibByLevel[level] = smtDefaults()[level + 1];
      }
    }
    if (idx !== sibList.length) return false;
    let current: Buffer = EMPTY_LEAF;
    for (let level = SMT_DEPTH - 1; level >= 0; level--) {
      const sibling = sibByLevel[level];
      current = smtBit(key, level) === 0 ? sha256(current, sibling) : sha256(sibling, current);
    }
    return current.equals(root);
  } catch {
    return false;
  }
}

export async function buildRevocationAccumulatorRoot(
  authoritySigner: Signer,
  opts: { tree: SparseMerkleTree; epoch: number }
): Promise<Obj> {
  if (!Number.isInteger(opts.epoch) || opts.epoch < 0) throw new RoboticsError('epoch must be non-negative');
  return signSubject(authoritySigner, REVOCATION_ACCUMULATOR_TYPE, {
    id: authoritySigner.getDid(),
    epoch: opts.epoch,
    revocationRoot: opts.tree.rootMultibase(),
  });
}

export function buildNonRevocationProof(opts: { tree: SparseMerkleTree; credentialId: string }): Obj {
  return opts.tree.nonRevocationProof(opts.credentialId);
}

/**
 * Verify, offline and holding no status list, that `credentialId` is not
 * revoked as of the authority's signed accumulator root: the root bound to its
 * issuer with subject id = issuer, and the root's epoch within the gap of
 * `verifierEpoch` and not older than `seenEpoch` (no rollback). Returns
 * { ok, epoch }; record the epoch as the new `seenEpoch` on success.
 */
export function verifyNonRevocation(
  credentialId: string,
  proof: Obj,
  signedRootCredential: Obj,
  authorityKeys: Keys,
  opts: { verifierEpoch: number; tier?: string; maxEpochGap?: number; seenEpoch?: number; now?: Date | string }
): { ok: boolean; epoch?: number } {
  if (!credentialId) throw new RoboticsError('credentialId is required');
  const r = boundTyped(signedRootCredential, authorityKeys, REVOCATION_ACCUMULATOR_TYPE, opts.now);
  if (!r.ok || r.subject.id !== r.issuer) return { ok: false };
  if (!epochAcceptable(r.subject.epoch, opts)) return { ok: false };
  const rootMb = r.subject.revocationRoot;
  if (typeof rootMb !== 'string') return { ok: false };
  let root: Buffer;
  try {
    root = unmb64(rootMb);
  } catch {
    return { ok: false };
  }
  if (root.length !== 32 || !proof || typeof proof !== 'object') return { ok: false };
  if (!verifyNonRevocationProof(credentialId, proof, root)) return { ok: false };
  return { ok: true, epoch: r.subject.epoch as number };
}

// PAD-110/111/116: quarantine, quorum, key continuity ----------------------
export async function buildDistressAttestation(
  observerSigner: Signer,
  opts: { targetDid: string; reason: string; evidenceRef: string; epoch: number }
): Promise<Obj> {
  if (!opts.targetDid || !opts.reason || !opts.evidenceRef) throw new RoboticsError('targetDid, reason, evidenceRef required');
  return signSubject(observerSigner, DISTRESS_TYPE, {
    id: opts.targetDid,
    observer: observerSigner.getDid(),
    reason: opts.reason,
    evidenceRef: opts.evidenceRef,
    epoch: opts.epoch,
  });
}

export function verifyDistressAttestation(attestation: Obj, observerKeys: Keys, now?: Date | string): Obj | undefined {
  return boundRole(attestation, observerKeys, DISTRESS_TYPE, 'observer', now);
}

function rawHex(k: unknown): string | null {
  const raw = rawOf(k);
  return raw ? Buffer.from(raw).toString('hex') : null;
}

/**
 * How many of `dids` have distinct keys (when `keys` maps DIDs to keys); a DID
 * with no key on file stands for itself.
 */
function distinctByKey(dids: Set<string>, keys?: Record<string, crypto.KeyObject | Uint8Array>): number {
  if (!keys) return dids.size;
  const seen = new Set<string>();
  for (const did of [...dids].sort()) {
    const raw = Object.prototype.hasOwnProperty.call(keys, did) ? rawHex(keys[did]) : null;
    seen.add(raw !== null ? `key:${raw}` : `did:${did}`);
  }
  return seen.size;
}

/**
 * True if at least `threshold` distinct attested members signed distress
 * against `targetDid` within the inclusive epoch `window` (required, so a
 * quarantine lapses once its distress ages out). `verified` holds (issuer,
 * subject) pairs (type DistressAttestation); the count is over verified issuers
 * in `memberDids` whose subject names them as `observer`. When `keys` maps DIDs
 * to keys, members that share one key count once.
 */
export function isQuarantined(
  verified: VerifiedPair[],
  targetDid: string,
  threshold: number,
  memberDids: Set<string>,
  window: [number, number],
  keys?: Record<string, crypto.KeyObject | Uint8Array>
): boolean {
  if (!Number.isSafeInteger(threshold) || threshold <= 0) throw new RoboticsError('threshold must be a positive integer');
  if (!Array.isArray(window) || strictInt(window[0]) === null || strictInt(window[1]) === null || window[0] > window[1]) {
    throw new RoboticsError('window must be (firstEpoch, lastEpoch) integers');
  }
  const members = issuerSet(memberDids);
  if (!members || members.size === 0) return false;
  const signers = new Set<string>();
  for (const { issuer, subject } of iterPairs(verified)) {
    if (subject.id !== targetDid || subject.observer !== issuer || !members.has(issuer)) continue;
    const e = strictInt(subject.epoch);
    if (e === null || e < window[0] || e > window[1]) continue;
    signers.add(issuer);
  }
  return distinctByKey(signers, keys) >= threshold;
}

export async function buildTrustStateUpdate(
  anchorSigner: Signer,
  opts: { scope: string; change: Obj; epoch: number; failureDomain: string }
): Promise<Obj> {
  if (!opts.scope || !opts.failureDomain) throw new RoboticsError('scope and failureDomain required');
  return signSubject(anchorSigner, TRUST_STATE_UPDATE_TYPE, {
    id: anchorSigner.getDid(),
    scope: opts.scope,
    change: opts.change,
    epoch: opts.epoch,
    failureDomain: opts.failureDomain,
  });
}

export function verifyTrustStateUpdate(update: Obj, anchorKeys: Keys, now?: Date | string): Obj | undefined {
  return boundRole(update, anchorKeys, TRUST_STATE_UPDATE_TYPE, 'id', now);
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
 * distinct failure domains must sign.
 */
export function acceptTrustStateUpdate(
  updates: Obj[],
  anchors: Record<string, TrustAnchor>,
  opts: { currentEpoch: number; threshold: number; accepted?: Set<string>; now?: Date | string }
): boolean {
  if (!Number.isSafeInteger(opts.threshold) || opts.threshold <= 0) throw new RoboticsError('threshold must be a positive integer');
  const keys: Record<string, crypto.KeyObject | Uint8Array> = {};
  const domainOf: Record<string, string> = {};
  for (const [did, a] of Object.entries(anchors ?? {})) {
    if (did.startsWith('did:') && a && typeof a.failureDomain === 'string' && a.failureDomain) {
      keys[did] = a.publicKey;
      domainOf[did] = a.failureDomain;
    }
  }
  if (Object.keys(keys).length === 0) return false;
  let agreed: string | undefined;
  let agreedSubject: Obj | undefined;
  const signers = new Set<string>();
  for (const update of Array.isArray(updates) ? updates : []) {
    const subject = verifyTrustStateUpdate(update, keys, opts.now);
    if (!subject) continue;
    const triple = JSON.stringify([canon(subject.scope), canon(subject.change), canon(subject.epoch)]);
    if (agreed === undefined) {
      agreed = triple;
      agreedSubject = subject;
    } else if (triple !== agreed) {
      return false;
    }
    if (typeof subject.id === 'string') signers.add(subject.id);
  }
  if (!agreedSubject) return false;
  const scope = agreedSubject.scope;
  const epoch = strictInt(agreedSubject.epoch);
  if (typeof scope !== 'string' || epoch === null || epoch <= opts.currentEpoch) return false;
  const key = acceptedTrustUpdateKey(scope, epoch);
  if (opts.accepted?.has(key)) return false;
  const domains = new Set<string>();
  for (const d of signers) if (domainOf[d] !== undefined) domains.add(domainOf[d]);
  if (domains.size < opts.threshold) return false;
  opts.accepted?.add(key);
  return true;
}

/** The key acceptTrustStateUpdate records in its `accepted` set for (scope, epoch). */
export function acceptedTrustUpdateKey(scope: string, epoch: number): string {
  return JSON.stringify([scope, epoch]);
}

function canon(v: unknown): string {
  return v === undefined ? 'absent' : Buffer.from(canonicalize(v)).toString('utf8');
}

export async function buildKeyContinuityPredelegation(
  authoritySigner: Signer,
  opts: { missionCredentialId: string; memberDids: string[]; threshold: number; epochWindow: [number, number] }
): Promise<Obj> {
  const w = opts.epochWindow;
  if (!Array.isArray(w) || strictInt(w[0]) === null || strictInt(w[1]) === null || w[0] > w[1]) {
    throw new RoboticsError('epochWindow must be (firstEpoch, lastEpoch) integers');
  }
  const members = [...new Set(opts.memberDids)].sort();
  if (!Number.isSafeInteger(opts.threshold) || opts.threshold <= 0 || opts.threshold > members.length) {
    throw new RoboticsError('threshold must be in 1..=len(members)');
  }
  return signSubject(authoritySigner, KEY_CONTINUITY_PREDELEGATION_TYPE, {
    id: opts.missionCredentialId,
    members,
    threshold: opts.threshold,
    epochWindow: [w[0], w[1]],
    bound: 'preserve_or_narrow',
  });
}

export async function buildContinuityApproval(
  memberSigner: Signer,
  opts: { reissuanceId: string; supersedes: string; epoch: number }
): Promise<Obj> {
  return signSubject(memberSigner, CONTINUITY_APPROVAL_TYPE, {
    id: opts.reissuanceId,
    member: memberSigner.getDid(),
    supersedes: opts.supersedes,
    epoch: opts.epoch,
  });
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
}): boolean {
  const r = verifyBound(opts.predelegation, opts.authorityKeys, KEY_CONTINUITY_PREDELEGATION_TYPE, 'if_present', opts.now);
  if (!r.ok) return false;
  const pre = r.subject;
  if (!opts.supersedes || pre.id !== opts.supersedes) return false;
  const members = pre.members;
  if (!Array.isArray(members) || !members.every((m) => typeof m === 'string')) return false;
  const threshold = strictInt(pre.threshold);
  if (threshold === null || threshold <= 0) return false;
  const w = pre.epochWindow;
  if (!Array.isArray(w) || w.length !== 2) return false;
  const lo = strictInt(w[0]);
  const hi = strictInt(w[1]);
  if (lo === null || hi === null || lo > hi) return false;
  const approvers = new Set<string>();
  for (const approval of Array.isArray(opts.approvals) ? opts.approvals : []) {
    // The members come from the authority's verified pre-delegation, so they
    // are a named set: did:key members verify under their own keys.
    const v = verifyBound(approval, opts.memberKeys, CONTINUITY_APPROVAL_TYPE, 'if_present', opts.now, {
      trustedIssuers: members as string[],
    });
    if (!v.ok) continue;
    if (v.subject.member !== v.issuer || !members.includes(v.issuer)) continue;
    if (v.subject.id !== opts.reissuanceId || v.subject.supersedes !== opts.supersedes) continue;
    const e = strictInt(v.subject.epoch);
    if (e === null || e < lo || e > hi) continue;
    approvers.add(v.issuer);
  }
  if (distinctByKey(approvers, opts.memberKeys) < threshold) return false;
  if (pre.bound !== 'preserve_or_narrow') return false;
  const sup = opts.supersededCredential;
  const re = opts.reissuedCredential;
  if (!sup || typeof sup !== 'object' || !re || typeof re !== 'object') return false;
  if (sup.id !== opts.supersedes || re.id !== opts.reissuanceId) return false;
  return preservesOrNarrows(sup, re, r.issuer);
}

/** Top-level fields a re-issuance may change, each checked by its own rule. */
const REISSUE_FIELDS = new Set([
  'id',
  'proof',
  'issuer',
  'type',
  'validFrom',
  'validUntil',
  'credentialSubject',
  'credentialStatus',
]);

/**
 * True when `reissued` grants nothing `original` did not: the issuer is the
 * original's (or `authorityDid`, the authority that pre-delegated the
 * re-issuance); the same subject party and the same types; every field of the
 * reissued subject exists in the original and is no broader (a physicalScope
 * must attenuate the original's, a list must be a subset, anything else must
 * be equal); credentialStatus is kept unchanged (so the credential stays
 * revocable); when the original has a validFrom the reissued one has one too,
 * no earlier; when the original has a validUntil the reissued one has one
 * too, no later; and no other top-level field is added or changed.
 */
export function preservesOrNarrows(original: Obj, reissued: Obj, authorityDid?: string | null): boolean {
  if (!original || typeof original !== 'object' || !reissued || typeof reissued !== 'object') return false;
  const oSub = original?.credentialSubject;
  const rSub = reissued?.credentialSubject;
  if (!oSub || typeof oSub !== 'object' || Array.isArray(oSub) || !rSub || typeof rSub !== 'object' || Array.isArray(rSub)) {
    return false;
  }
  const o = oSub as Obj;
  const r = rSub as Obj;
  if (!sameJson(o.id, r.id) || !sameJson(original.type, reissued.type)) return false;
  const oIssuer = issuerId(original.issuer);
  const rIssuer = issuerId(reissued.issuer);
  if (rIssuer !== oIssuer && (authorityDid === undefined || authorityDid === null || rIssuer !== authorityDid)) {
    return false;
  }
  const has = (x: Obj, k: string) => Object.prototype.hasOwnProperty.call(x, k);
  if (has(original, 'credentialStatus') !== has(reissued, 'credentialStatus')) return false;
  if (!sameJson(original.credentialStatus, reissued.credentialStatus)) return false;
  for (const key of new Set([...Object.keys(original), ...Object.keys(reissued)])) {
    if (REISSUE_FIELDS.has(key)) continue;
    if (!has(original, key) || !has(reissued, key) || !sameJson(original[key], reissued[key])) return false;
  }
  for (const [key, value] of Object.entries(r)) {
    if (!Object.prototype.hasOwnProperty.call(o, key)) return false;
    const base = o[key];
    if (key === 'physicalScope') {
      const isObj = (x: unknown) => !!x && typeof x === 'object' && !Array.isArray(x);
      if (!isObj(value) || !isObj(base) || !attenuates(base as Obj, value as Obj)) return false;
    } else if (Array.isArray(value) && Array.isArray(base)) {
      const have = new Set(base.map((b) => canon(b)));
      if (!value.every((v) => have.has(canon(v)))) return false;
    } else if (!sameJson(value, base)) {
      return false;
    }
  }
  if (has(original, 'validFrom')) {
    const of = timeNs(original.validFrom);
    const rf = timeNs(reissued.validFrom);
    if (of === null || rf === null || rf < of) return false;
  }
  if (original.validUntil !== undefined) {
    const ou = timeNs(original.validUntil);
    const ru = timeNs(reissued.validUntil);
    if (ou === null || ru === null || ru > ou) return false;
  }
  return true;
}

// PAD-115/117/118: time-quality, autonomy, integrity -----------------------
export function defaultTimeUncertaintyBudget(tier: string): number {
  switch (tierOrCritical(tier)) {
    case CONSEQUENCE_ROUTINE:
      return 3600;
    case CONSEQUENCE_SENSITIVE:
      return 60;
    default:
      return 1;
  }
}

export async function buildTimeQualityAttestation(
  signer: Signer,
  opts: { sourceClass: string; sinceDisciplineS: number; uncertaintyS: number; epoch: number; nonce?: string }
): Promise<Obj> {
  if (!usable(opts.uncertaintyS) || !usable(opts.sinceDisciplineS)) {
    throw new RoboticsError('uncertaintyS and sinceDisciplineS must be finite and non-negative');
  }
  const nonce = opts.nonce ?? crypto.randomUUID();
  checkEpochNonce(opts.epoch, nonce);
  return signSubject(signer, TIME_QUALITY_TYPE, {
    id: signer.getDid(),
    sourceClass: opts.sourceClass,
    sinceDisciplineS: opts.sinceDisciplineS,
    uncertaintyS: opts.uncertaintyS,
    epoch: opts.epoch,
    nonce,
  });
}

/**
 * Shared checks for a node's self-attestation (time quality, integrity risk):
 * bound proof, subject id = issuer (= `expectedSubject` when given), and the
 * {@link Replay} epoch and nonce rules.
 */
function verifyNodeAttestation(
  attestation: Obj,
  keys: Keys,
  expectedType: string,
  replay: Replay,
  expectedSubject: string | undefined,
  now: Date | string | undefined
): Obj | undefined {
  if (!replay) throw new RoboticsError('replay rules are required');
  requireNonceRule(replay);
  // With no key, a did:key node verifies only when expectedSubject names it.
  const r = boundTyped(attestation, keys, expectedType, now, expectedSubject);
  if (!r.ok || r.subject.id !== r.issuer) return undefined;
  if (expectedSubject !== undefined && expectedSubject !== r.issuer) return undefined;
  if (!epochAcceptable(r.subject.epoch, replay) || !nonceAcceptable(r.subject.nonce, replay)) return undefined;
  return r.subject;
}

/**
 * Verify a time-quality attestation: bound to the node it describes, the
 * {@link Replay} epoch and nonce rules (the nonce is remembered on success),
 * and finite non-negative numbers.
 */
export function verifyTimeQualityAttestation(
  attestation: Obj,
  keys: Keys,
  opts: { replay: Replay; expectedSubject?: string; now?: Date | string }
): Obj | undefined {
  const subject = verifyNodeAttestation(attestation, keys, TIME_QUALITY_TYPE, opts.replay, opts.expectedSubject, opts.now);
  if (!subject) return undefined;
  const u = finiteNumber(subject.uncertaintyS);
  const d = finiteNumber(subject.sinceDisciplineS);
  if (u === null || d === null || u < 0 || d < 0) return undefined;
  remember(opts.replay, subject);
  return subject;
}

export function timeQualityPermits(subject: Obj, tier = CONSEQUENCE_CRITICAL, budgetOverride?: number): boolean {
  const unc = finiteNumber(subject.uncertaintyS);
  if (unc === null || unc < 0) return false;
  const budget = budgetOverride ?? defaultTimeUncertaintyBudget(tier);
  return usable(budget) && unc <= budget;
}

/**
 * Why a decay schedule's steps are invalid, or null: steps must be a non-empty
 * list of {maxStalenessEpochs: int >= 0, physicalScope}, thresholds strictly
 * ascending, each scope well-formed and an attenuation of the one before
 * (narrow only).
 */
export function scheduleProblem(steps: unknown): string | null {
  if (!Array.isArray(steps) || steps.length === 0) return 'steps must be a non-empty list';
  let prevThresh = -1;
  let prevScope: Obj | undefined;
  for (const st of steps) {
    if (!st || typeof st !== 'object' || Array.isArray(st)) return 'each step must be an object';
    const t = strictInt((st as Obj).maxStalenessEpochs);
    if (t === null || t <= prevThresh) return 'maxStalenessEpochs must be strictly ascending non-negative integers';
    prevThresh = t;
    const scope = (st as Obj).physicalScope;
    if (!scope || typeof scope !== 'object' || Array.isArray(scope) || scopeProblems(scope).length > 0) {
      return 'each step needs a well-formed physicalScope object';
    }
    if (prevScope && !attenuates(prevScope, scope as Obj)) return "each step's scope must attenuate the previous (narrow only)";
    prevScope = scope as Obj;
  }
  return null;
}

export async function buildAutonomySchedule(
  authoritySigner: Signer,
  opts: { subjectDid: string; steps: Obj[] }
): Promise<Obj> {
  const problem = scheduleProblem(opts.steps);
  if (problem) throw new RoboticsError(problem);
  if (!opts.subjectDid) throw new RoboticsError('subjectDid is required');
  return signSubject(authoritySigner, AUTONOMY_SCHEDULE_TYPE, { id: opts.subjectDid, steps: opts.steps });
}

/**
 * Verify a decay schedule: the authority's bound proof, that it governs
 * `expectedSubject` (required), and that its steps still validate.
 */
export function verifyAutonomySchedule(
  schedule: Obj,
  authorityKeys: Keys,
  opts: { expectedSubject: string; now?: Date | string }
): Obj | undefined {
  if (!opts || !opts.expectedSubject) throw new RoboticsError('expectedSubject is required');
  const subject = boundSubject(schedule, authorityKeys, AUTONOMY_SCHEDULE_TYPE, opts.now);
  if (!subject || subject.id !== opts.expectedSubject || scheduleProblem(subject.steps) !== null) return undefined;
  return subject;
}

/**
 * The scope for the current staleness: the first step whose maxStalenessEpochs
 * >= staleness. Steps are re-validated here; a malformed schedule, a negative
 * staleness, or a staleness past the last step gives undefined (no authority)
 * unless `holdLast` keeps the tightest step's scope.
 */
export function selectEnvelope(scheduleSubject: Obj, stalenessEpochs: number, holdLast = false): Obj | undefined {
  if (scheduleProblem(scheduleSubject?.steps) !== null) return undefined;
  if (strictInt(stalenessEpochs) === null || stalenessEpochs < 0) return undefined;
  const steps = scheduleSubject.steps as Obj[];
  for (const st of steps) {
    const t = strictInt(st.maxStalenessEpochs);
    if (t !== null && stalenessEpochs <= t) return st.physicalScope as Obj;
  }
  return holdLast ? (steps[steps.length - 1].physicalScope as Obj) : undefined;
}

export function autonomyPermits(scheduleSubject: Obj, stalenessEpochs: number, action: PhysicalAction, holdLast = false): boolean {
  const scope = selectEnvelope(scheduleSubject, stalenessEpochs, holdLast);
  if (!scope) return false;
  return checkPhysicalAction(scope, action).ok;
}

export async function buildIntegrityRiskAttestation(
  signer: Signer,
  opts: { cumulativeRisk: number; epoch: number; nonce?: string; metrics?: Obj; prevHash?: string }
): Promise<Obj> {
  if (!usable(opts.cumulativeRisk)) throw new RoboticsError('cumulativeRisk must be finite and non-negative');
  const nonce = opts.nonce ?? crypto.randomUUID();
  checkEpochNonce(opts.epoch, nonce);
  const subject: Obj = { id: signer.getDid(), cumulativeRisk: opts.cumulativeRisk, epoch: opts.epoch, nonce };
  if (opts.metrics) subject.metrics = opts.metrics;
  if (opts.prevHash !== undefined) subject.prevHash = opts.prevHash;
  return signSubject(signer, INTEGRITY_RISK_TYPE, subject);
}

/** Multibase SHA-256 of the JCS form of a signed integrity attestation (the prevHash link). */
export function integrityAttestationHash(attestation: Obj): string {
  return mb64(crypto.createHash('sha256').update(canonicalize(attestation)).digest());
}

/**
 * Verify an integrity-risk attestation with the same binding, epoch and nonce
 * rules as {@link verifyTimeQualityAttestation}; the risk must be finite and
 * non-negative.
 */
export function verifyIntegrityRiskAttestation(
  attestation: Obj,
  keys: Keys,
  opts: { replay: Replay; expectedSubject?: string; now?: Date | string }
): Obj | undefined {
  const subject = verifyNodeAttestation(attestation, keys, INTEGRITY_RISK_TYPE, opts.replay, opts.expectedSubject, opts.now);
  if (!subject) return undefined;
  const risk = finiteNumber(subject.cumulativeRisk);
  if (risk === null || risk < 0) return undefined;
  remember(opts.replay, subject);
  return subject;
}

/**
 * Verify an ordered history of integrity attestations from one node: every
 * link verifies, is about `expectedSubject` (its issuer), carries a strictly
 * increasing epoch and a non-decreasing cumulative risk, and each link after
 * the first names the previous one by {@link integrityAttestationHash} as its
 * prevHash. The newest link meets the epoch-gap rule. Returns the latest
 * subject on success.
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
  }
): Obj | undefined {
  if (!Array.isArray(attestations) || attestations.length === 0) return undefined;
  if (opts.priorHead !== undefined && opts.priorHead !== null) {
    if (typeof opts.priorHead !== 'string' || !opts.priorHead) return undefined;
    try {
      if (integrityAttestationHash(attestations[0]) !== opts.priorHead) return undefined;
    } catch {
      return undefined;
    }
  }
  const seenEpoch = opts.seenEpoch ?? null;
  if (seenEpoch !== null && (strictInt(seenEpoch) === null || seenEpoch < 0)) return undefined;
  let prevAtt: Obj | undefined;
  let prevSub: Obj | undefined;
  for (let i = 0; i < attestations.length; i++) {
    const att = attestations[i];
    const r = boundTyped(att, keys, INTEGRITY_RISK_TYPE, opts.now, opts.expectedSubject);
    if (!r.ok || r.subject.id !== opts.expectedSubject || r.issuer !== opts.expectedSubject) return undefined;
    const risk = finiteNumber(r.subject.cumulativeRisk);
    const epoch = strictInt(r.subject.epoch);
    if (risk === null || risk < 0 || epoch === null || epoch < 0) return undefined;
    if (seenEpoch !== null && epoch < seenEpoch) return undefined;
    if (prevSub && prevAtt) {
      if (epoch <= (prevSub.epoch as number) || risk < (prevSub.cumulativeRisk as number)) return undefined;
      if (r.subject.prevHash !== integrityAttestationHash(prevAtt)) return undefined;
    }
    if (
      i + 1 === attestations.length &&
      !epochAcceptable(r.subject.epoch, { verifierEpoch: opts.verifierEpoch, tier: opts.tier, maxEpochGap: opts.maxEpochGap })
    ) {
      return undefined;
    }
    prevAtt = att;
    prevSub = r.subject;
  }
  return prevSub;
}

export function integrityAuthorityLevel(cumulativeRisk: number, narrowThreshold = 0.3, suspectThreshold = 0.7): string {
  if (!usable(cumulativeRisk) || cumulativeRisk >= suspectThreshold) return INTEGRITY_SUSPECT;
  if (cumulativeRisk >= narrowThreshold) return INTEGRITY_NARROWED;
  return INTEGRITY_FULL;
}

// PAD-122/123: perception consensus + mesh ---------------------------------
export async function buildPerceptionClaim(
  signer: Signer,
  opts: { sceneNonce: string; feature: string; value: unknown; epoch: number }
): Promise<Obj> {
  if (!opts.sceneNonce || !opts.feature) throw new RoboticsError('sceneNonce and feature required');
  return signSubject(signer, PERCEPTION_CLAIM_TYPE, {
    id: signer.getDid(),
    sceneNonce: opts.sceneNonce,
    feature: opts.feature,
    value: opts.value,
    epoch: opts.epoch,
  });
}

export function verifyPerceptionClaim(claim: Obj, keys: Keys, now?: Date | string): Obj | undefined {
  return boundRole(claim, keys, PERCEPTION_CLAIM_TYPE, 'id', now);
}

function valueDistance(a: unknown, b: unknown): number | undefined {
  const x = finiteNumber(a);
  const y = finiteNumber(b);
  if (x !== null && y !== null) return Math.abs(x - y);
  if (Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.length > 0) {
    let sum = 0;
    for (let i = 0; i < a.length; i++) {
      const xi = finiteNumber(a[i]);
      const yi = finiteNumber(b[i]);
      if (xi === null || yi === null) return undefined;
      sum += (xi - yi) ** 2;
    }
    const d = Math.sqrt(sum);
    return Number.isFinite(d) ? d : undefined;
  }
  return undefined;
}

/**
 * Cross-check signed perception claims of one shared feature. `verified` holds
 * (issuer, subject) pairs (type SharedPerceptionClaim); a claim counts for its
 * verified issuer only, and only when its subject id is that issuer. All claims
 * must be for the same scene and feature (`sceneNonce` / `feature` when given,
 * else the first claim's). A node that signed two different values is flagged
 * (equivocation). A node is corroborated when at least `threshold` OTHER
 * non-equivocating signers agree within `tolerance`. Returns
 * { corroborated, flagged }, each sorted.
 */
export function crossCheckPerception(
  verified: VerifiedPair[],
  tolerance: number,
  threshold: number,
  opts: { sceneNonce?: string; feature?: string } = {}
): { corroborated: string[]; flagged: string[] } {
  if (!Number.isSafeInteger(threshold) || threshold <= 0) throw new RoboticsError('threshold must be a positive integer');
  if (!usable(tolerance)) throw new RoboticsError('tolerance must be a finite non-negative number');
  for (const [name, v] of [['sceneNonce', opts.sceneNonce], ['feature', opts.feature]] as const) {
    if (v !== undefined && (typeof v !== 'string' || !v)) throw new RoboticsError(`${name} must be a non-empty string`);
  }
  let scene: string | undefined = opts.sceneNonce !== undefined ? canon(opts.sceneNonce) : undefined;
  let feat: string | undefined = opts.feature !== undefined ? canon(opts.feature) : undefined;
  const byNode = new Map<string, Obj>();
  const equivocating = new Set<string>();
  for (const { issuer, subject } of iterPairs(verified)) {
    if (subject.id !== issuer) continue;
    // A claim with no scene or feature never joins the comparison.
    if (typeof subject.sceneNonce !== 'string' || !subject.sceneNonce) continue;
    if (typeof subject.feature !== 'string' || !subject.feature) continue;
    const sn = canon(subject.sceneNonce);
    const ft = canon(subject.feature);
    if (scene === undefined) scene = sn;
    if (feat === undefined) feat = ft;
    if (sn !== scene || ft !== feat) continue;
    const prior = byNode.get(issuer);
    if (prior !== undefined) {
      if (canon(prior.value) !== canon(subject.value)) equivocating.add(issuer);
      continue;
    }
    byNode.set(issuer, subject);
  }
  const corroborated: string[] = [];
  const flagged: string[] = [];
  for (const [did, s] of byNode) {
    if (equivocating.has(did)) {
      flagged.push(did);
      continue;
    }
    let agree = 0;
    for (const [other, o] of byNode) {
      if (other === did || equivocating.has(other)) continue;
      const d = valueDistance(s.value, o.value);
      if (d !== undefined && d <= tolerance) agree += 1;
    }
    (agree >= threshold ? corroborated : flagged).push(did);
  }
  corroborated.sort();
  flagged.sort();
  return { corroborated, flagged };
}

export async function buildInteractionAttestation(
  signer: Signer,
  opts: { peerDid: string; outcome: string; epoch: number }
): Promise<Obj> {
  if (!opts.peerDid) throw new RoboticsError('peerDid required');
  return signSubject(signer, INTERACTION_ATTESTATION_TYPE, {
    id: opts.peerDid,
    attestor: signer.getDid(),
    outcome: opts.outcome,
    epoch: opts.epoch,
  });
}

export function verifyInteractionAttestation(attestation: Obj, attestorKeys: Keys, now?: Date | string): Obj | undefined {
  return boundRole(attestation, attestorKeys, INTERACTION_ATTESTATION_TYPE, 'attestor', now);
}

/**
 * A node's cluster standing: the decay-weighted sum of the freshest positive
 * interaction attestation from each DISTINCT neighbor. `verified` holds
 * (issuer, subject) pairs (type InteractionAttestation); an attestation counts
 * only when its signer is in `memberDids`, names itself as `attestor`, and is
 * not the node itself (no self-attestation).
 */
export function nodeStanding(
  verified: VerifiedPair[],
  nodeDid: string,
  currentEpoch: number,
  halfLifeEpochs: number,
  memberDids: Set<string>,
  positiveOutcomes: string[] = ['ok', 'success', 'authenticated']
): number {
  const members = issuerSet(memberDids);
  if (!members) throw new RoboticsError('memberDids must be a set of DIDs');
  const freshest = new Map<string, number>();
  for (const { issuer, subject } of iterPairs(verified)) {
    if (subject.id !== nodeDid || issuer === nodeDid) continue;
    if (subject.attestor !== issuer || !members.has(issuer)) continue;
    if (typeof subject.outcome !== 'string' || !positiveOutcomes.includes(subject.outcome)) continue;
    const e = strictInt(subject.epoch);
    if (e === null || e > currentEpoch) continue;
    const cur = freshest.get(issuer);
    if (cur === undefined || e > cur) freshest.set(issuer, e);
  }
  let total = 0;
  for (const e of freshest.values()) {
    try {
      total += decayWeight(currentEpoch - e, halfLifeEpochs);
    } catch {
      // a malformed half-life weighs nothing
    }
  }
  return total;
}

// PAD-124: DTN bundle custody ----------------------------------------------
export async function bindCredentialToBundle(
  originatorSigner: Signer,
  opts: { bundleId: string; payloadHash: string; intent: Obj; epoch: number; nonce?: string; validSeconds?: number; validFrom?: Date }
): Promise<Obj> {
  if (!opts.bundleId || !opts.payloadHash) throw new RoboticsError('bundleId and payloadHash required');
  const nonce = opts.nonce ?? crypto.randomUUID();
  checkEpochNonce(opts.epoch, nonce);
  const credential: Obj = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', BUNDLE_CREDENTIAL_TYPE],
    issuer: originatorSigner.getDid(),
    credentialSubject: {
      id: opts.bundleId,
      originator: originatorSigner.getDid(),
      payloadHash: opts.payloadHash,
      intent: opts.intent,
      epoch: opts.epoch,
      nonce,
    },
  };
  if (opts.validSeconds !== undefined) {
    const from = opts.validFrom ?? new Date();
    credential.validFrom = from.toISOString().replace(/\.\d{3}Z$/, 'Z');
    credential.validUntil = new Date(from.getTime() + lifetimeMs(opts.validSeconds)).toISOString().replace(/\.\d{3}Z$/, 'Z');
  }
  return originatorSigner.attachProof(credential);
}

/**
 * Verify a bundle's trust binding on arrival: the originator's proof bound to
 * the issuer named as `originator`, any window at `now`, the bound payload
 * hash, and the {@link Replay} epoch rule (pass the routine tier for slow
 * bundles) and nonce rule (the nonce is remembered on success).
 */
export function verifyBundleTrust(
  bundleCredential: Obj,
  originatorKeys: Keys,
  opts: { payloadHash: string; replay: Replay; now?: Date | string }
): Obj | undefined {
  requireNonceRule(opts.replay);
  const subject = boundRole(bundleCredential, originatorKeys, BUNDLE_CREDENTIAL_TYPE, 'originator', opts.now);
  if (!subject || subject.payloadHash !== opts.payloadHash) return undefined;
  if (!nonceAcceptable(subject.nonce, opts.replay) || !epochAcceptable(subject.epoch, opts.replay)) return undefined;
  remember(opts.replay, subject);
  return subject;
}

export async function buildCustodyTransfer(
  relaySigner: Signer,
  opts: { bundleId: string; previousCustodian: string | null; epoch: number }
): Promise<Obj> {
  return signSubject(relaySigner, CUSTODY_TRANSFER_TYPE, {
    id: opts.bundleId,
    custodian: relaySigner.getDid(),
    previousCustodian: opts.previousCustodian,
    epoch: opts.epoch,
  });
}

export function verifyCustodyTransfer(transfer: Obj, custodianKeys: Keys, now?: Date | string): Obj | undefined {
  return boundRole(transfer, custodianKeys, CUSTODY_TRANSFER_TYPE, 'custodian', now);
}

/**
 * Confirm verified custody transfers form an unbroken chain for `bundleId`.
 * `verified` holds (issuer, subject) pairs in chain order. Every link must be
 * signed by the custodian it names; the first previousCustodian is the
 * originator, each later one the prior custodian, and epochs strictly
 * increase.
 */
export function custodyChainOk(verified: VerifiedPair[], bundleId: string, originator: string): boolean {
  const chain = iterPairs(verified).filter((p) => p.subject.id === bundleId);
  if (chain.length === 0) return false;
  let expectedPrev = originator;
  let last: number | null = null;
  for (const { issuer, subject } of chain) {
    if (subject.custodian !== issuer) return false;
    const e = strictInt(subject.epoch);
    if (e === null || (last !== null && e <= last)) return false;
    last = e;
    if (typeof subject.previousCustodian !== 'string' || subject.previousCustodian !== expectedPrev) return false;
    expectedPrev = issuer;
  }
  return true;
}

// PAD-120: carried proof of validity (Merkle valid-set witness) -----------------
export const VALIDITY_ROOT_TYPE = 'ValiditySetRootCredential';
/** The longest validity witness a verifier walks. */
export const MAX_WITNESS_STEPS = 64;

const merkleLeaf = (b: Buffer): Buffer => sha256(Buffer.from([0]), b);
const merkleNode = (l: Buffer, r: Buffer): Buffer => sha256(Buffer.from([1]), l, r);

function sortedValidIds(ids: string[]): string[] {
  const ordered = [...new Set(ids)].sort();
  if (ordered.length === 0) throw new RoboticsError('validIds must be non-empty');
  return ordered;
}

function merkleLevels(ids: string[]): Buffer[][] {
  let level = ids.map((i) => merkleLeaf(Buffer.from(i, 'utf8')));
  const levels = [level];
  while (level.length > 1) {
    const next: Buffer[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? merkleNode(level[i], level[i + 1]) : level[i]);
    levels.push(next);
    level = next;
  }
  return levels;
}

/** Sign the authority's valid set as a Merkle root (RFC 6962 hashing over the sorted ids) at `epoch`. */
export async function buildValidityRoot(authoritySigner: Signer, opts: { validIds: string[]; epoch: number }): Promise<Obj> {
  if (!Number.isSafeInteger(opts.epoch) || opts.epoch < 0) throw new RoboticsError('epoch must be a non-negative integer');
  const ordered = sortedValidIds(opts.validIds);
  const levels = merkleLevels(ordered);
  return signSubject(authoritySigner, VALIDITY_ROOT_TYPE, {
    id: authoritySigner.getDid(),
    epoch: opts.epoch,
    validSetRoot: mb64(levels[levels.length - 1][0]),
    validSetSize: ordered.length,
  });
}

/** The compact inclusion witness proving `credentialId` is in the valid set. */
export function buildValidityWitness(opts: { validIds: string[]; credentialId: string }): Obj {
  const ordered = sortedValidIds(opts.validIds);
  const index = ordered.indexOf(opts.credentialId);
  if (index < 0) throw new RoboticsError('credentialId is not in the valid set');
  const levels = merkleLevels(ordered);
  const steps: Obj[] = [];
  let i = index;
  for (const level of levels.slice(0, -1)) {
    if (i % 2 === 0) {
      if (i + 1 < level.length) steps.push({ sibling: mb64(level[i + 1]), isRight: true });
    } else {
      steps.push({ sibling: mb64(level[i - 1]), isRight: false });
    }
    i = Math.floor(i / 2);
  }
  return { credentialId: opts.credentialId, leafIndex: index, steps };
}

/**
 * Verify, offline, that `credentialId` is in the authority's signed valid set:
 * the root bound to its issuer with subject id = issuer, the witness for
 * `credentialId` with at most MAX_WITNESS_STEPS steps, and the root's epoch
 * within the gap of `verifierEpoch` and not older than `seenEpoch`. Returns
 * { ok, epoch }.
 */
export function verifyValidityWitness(
  witness: Obj,
  signedRoot: Obj,
  authorityKeys: Keys,
  opts: { credentialId: string; verifierEpoch: number; tier?: string; maxEpochGap?: number; seenEpoch?: number; now?: Date | string }
): { ok: boolean; epoch?: number } {
  if (!opts.credentialId) throw new RoboticsError('credentialId is required');
  const r = boundTyped(signedRoot, authorityKeys, VALIDITY_ROOT_TYPE, opts.now);
  if (!r.ok || r.subject.id !== r.issuer) return { ok: false };
  if (!epochAcceptable(r.subject.epoch, opts)) return { ok: false };
  const rootMb = r.subject.validSetRoot;
  if (typeof rootMb !== 'string' || !witness || typeof witness !== 'object') return { ok: false };
  let root: Buffer;
  try {
    root = unmb64(rootMb);
  } catch {
    return { ok: false };
  }
  if (root.length !== 32 || witness.credentialId !== opts.credentialId) return { ok: false };
  const steps = witness.steps === undefined ? [] : witness.steps;
  if (!Array.isArray(steps) || steps.length > MAX_WITNESS_STEPS) return { ok: false };
  const index = strictInt(witness.leafIndex);
  if (index === null || index < 0) return { ok: false };
  let cur = merkleLeaf(Buffer.from(opts.credentialId, 'utf8'));
  for (const st of steps) {
    if (!st || typeof st !== 'object' || typeof (st as Obj).isRight !== 'boolean') return { ok: false };
    let sib: Buffer;
    try {
      sib = unmb64((st as Obj).sibling as string);
    } catch {
      return { ok: false };
    }
    if (sib.length !== 32) return { ok: false };
    cur = (st as Obj).isRight ? merkleNode(cur, sib) : merkleNode(sib, cur);
  }
  return cur.equals(root) ? { ok: true, epoch: r.subject.epoch as number } : { ok: false };
}

// Status lists: the verified snapshot gate --------------------------------------

/**
 * True when `statusList` is a BitstringStatusListCredential signed by the
 * issuer it names: issuer a DID, no null validity bound, exactly one proof,
 * assertionMethod by a key of the issuer, created/expires (when present) strict
 * with now inside (with `clockSkewSeconds`), and the Ed25519 signature
 * verifying under the issuer's key from `keys`. The list's own window is not
 * judged here.
 */
export function verifyStatusListSignature(
  statusList: Obj,
  keys: Keys,
  opts: { now?: Date | string; clockSkewSeconds?: number } = {}
): boolean {
  if (!statusList || typeof statusList !== 'object' || Array.isArray(statusList)) return false;
  if (inputTooLarge(statusList) !== null) return false;
  const types = statusList.type;
  if (!Array.isArray(types) || !types.includes('BitstringStatusListCredential')) return false;
  const issuer = issuerId(statusList.issuer);
  if (issuer === null || !issuer.startsWith('did:')) return false;
  if (statusList.validFrom === null || statusList.validUntil === null) return false;
  const raw = statusList.proof;
  const proof = Array.isArray(raw) ? (raw.length === 1 ? raw[0] : undefined) : raw;
  if (proofUnboundReason(proof, issuer) !== null) return false;
  const p = proof as Obj;
  const bound = (k: string): bigint | null | undefined => (p[k] === undefined ? undefined : timeNs(p[k]));
  const created = bound('created');
  const expires = bound('expires');
  if (created === null || expires === null) return false;
  const skew = BigInt(opts.clockSkewSeconds ?? 30) * 1_000_000_000n;
  let now: bigint;
  try {
    now = nowNs(opts.now);
  } catch {
    return false;
  }
  if (created !== undefined && expires !== undefined && created > expires) return false;
  if (created !== undefined && created - now > skew) return false;
  if (expires !== undefined && now - expires > skew) return false;
  const k = resolveIssuerKey(issuer, keys);
  if ('reason' in k) return false;
  try {
    return verifyProof(statusList, ed25519PublicKeyFromRaw(k.key));
  } catch {
    return false;
  }
}

/**
 * The verified bounded-staleness gate: a snapshot not from `credentialIssuer`,
 * or whose signature fails, counts as none; a set or misfit status bit in the
 * verified snapshot denies; then the age is judged by {@link evaluateFreshness}.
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
}): FreshnessVerdict {
  const now = new Date(Number(nowNs(opts.now) / 1_000_000n));
  let note = '';
  let usable: Obj | undefined = opts.snapshot ?? undefined;
  if (usable !== undefined) {
    if (issuerId(usable.issuer) !== opts.credentialIssuer) {
      usable = undefined;
      note = "the snapshot is not from the credential's issuer";
    } else if (!verifyStatusListSignature(usable, opts.keys, { now, clockSkewSeconds: opts.clockSkewSeconds })) {
      usable = undefined;
      note = "the snapshot's signature does not verify";
    }
  }
  if (usable !== undefined && opts.credentialStatus) {
    const t = tierOrCritical(opts.tier);
    const budgetSeconds = opts.budgetOverride ?? defaultStalenessBudgetSeconds(t);
    let set: boolean;
    try {
      set = verifyStatus({ credentialStatus: opts.credentialStatus, statusListCredential: usable });
    } catch {
      return { allow: false, tier: t, reason: 'status entry does not fit the snapshot', budgetSeconds };
    }
    if (set) return { allow: false, tier: t, reason: 'status bit is set in the verified snapshot', budgetSeconds };
  }
  const v = evaluateFreshness(opts.tier, usable, now, opts.budgetOverride);
  return note ? { ...v, reason: `${v.reason} (${note})` } : v;
}
