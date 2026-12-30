/**
 * Robot liveness heartbeat with safety-envelope conformance (TypeScript).
 *
 * Mirrors `vouch/robotics/liveness.py` with byte-identical output. A robot's
 * identity and capability credentials, once minted, stay valid until something
 * revokes them. This module makes robot trust living: the robot periodically
 * re-attests that it is alive and that its actual motion over the last interval
 * stayed inside the physical envelope its capability credential permits. A
 * verifier then treats the robot as trusted only while a fresh, conformant
 * heartbeat exists, inverting the model from "trusted until revoked" to
 * "untrusted until renewed".
 *
 * The per-interval motion digest is the physical analogue of the agent
 * behavioral digest. It carries aggregates of what the robot actually did over
 * the interval (peak force, peak speed, peak speed while a human was near, count
 * of zone breaches) and asserts whether those stayed inside the declared
 * envelope. A RobotHeartbeatCredential is an eddsa-jcs-2022 VC carrying the
 * robot DID, a session id, the interval index, the declared interval length, and
 * the motion digest, signed by the robot's own key.
 */

import type { Signer } from '../signer';

import { RoboticsError } from './identity';
import { coreMessage, toJsonText } from '../core';

import { isoSeconds, keyArgs, nowArg, rbool, rcall, rverify, signedBuild, wrapAs } from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
import type { Keys } from './verify';

export const ROBOT_HEARTBEAT_TYPE = 'RobotHeartbeatCredential';

// Default number of missed intervals tolerated before trust is considered stale.
export const DEFAULT_GRACE_INTERVALS = 2;

/** Parse a "YYYY-MM-DDTHH:MM:SSZ" timestamp. */
/** One observed motion sample, used for testing and audit. */
export interface MotionSample {
  forceN?: number;
  speedMps?: number;
  /** Left out when the sample did not say (it was checked as near a person). */
  nearHumans?: boolean;
  zone?: string;
  timestampNs: number;
}

export interface MotionDigest {
  samples: number;
  maxForceN: number;
  maxSpeedMps: number;
  maxSpeedNearHumansMps: number;
  zoneBreaches: number;
  breachCount: number;
  withinEnvelope: boolean;
  /** True when the samples were checked against a scope. */
  scopeChecked: boolean;
}

export interface RecordMotionOptions {
  forceN?: number;
  speedMps?: number;
  nearHumans?: boolean | null;
  zone?: string;
  timeHm?: string;
}

/**
 * Collector for per-interval motion telemetry.
 *
 * The collector accumulates aggregates of what the robot physically did over a
 * heartbeat interval and, when given the robot's physical scope, counts how many
 * samples fell outside the declared envelope. When the scope is omitted, the
 * digest still reports observed maxima but cannot judge conformance: it
 * reports a zero breach count and scopeChecked false. A scope given as null,
 * or one the check cannot read in full, also gives scopeChecked false (and
 * every sample counts as a breach). Only a digest with scopeChecked true and at least one sample counts
 * as monitoring evidence in a conformance check.
 */
export class MotionCollector {
  private scope?: Record<string, unknown> | null;
  private _samples = 0;
  private _maxForce = 0.0;
  private _maxSpeed = 0.0;
  private _maxSpeedNear = 0.0;
  private _zoneBreaches = 0;
  private _breaches = 0;
  private _allChecked = true;
  private _audit: MotionSample[] = [];

  /**
   * `scope` left out means no scope. A scope given as null is a scope that
   * could not be read (one loaded from a file that had none, say): every
   * sample then counts as a breach.
   */
  constructor(scope?: Record<string, unknown> | null) {
    this.scope = scope;
  }

  /**
   * The core's digest of `samples` against the scope. A scope with no JSON
   * form can never be read in full: every sample then counts as a breach and
   * the digest says it was not checked.
   */
  private coreDigest(samples: Record<string, unknown>[]): MotionDigest {
    let scope: unknown = null;
    if (this.scope !== undefined) {
      scope = 'unreadable';
      if (this.scope !== null) {
        try {
          toJsonText(this.scope);
          scope = this.scope;
        } catch {
          // keep 'unreadable'
        }
      }
    }
    try {
      return rcall<MotionDigest>('motion_digest', { params: { scope, samples } });
    } catch {
      return rcall<MotionDigest>('motion_digest', { params: { scope: 'unreadable', samples } });
    }
  }

  /**
   * Record a single observed motion sample. A force or speed that is not a
   * finite non-negative number, a nearHumans that is not true, false or null, or a
   * zone or time that is not a string throws RoboticsError.
   */
  record(opts: RecordMotionOptions = {}): void {
    // nearHumans is passed on as given: left out, the core checks the sample
    // as if a person were near, the same as checkPhysicalAction.
    const { forceN, speedMps, nearHumans, zone, timeHm } = opts;
    if (forceN !== undefined && !(typeof forceN === 'number' && Number.isFinite(forceN) && forceN >= 0)) {
      throw new RoboticsError(`forceN must be a finite non-negative number, got ${forceN}`);
    }
    if (speedMps !== undefined && !(typeof speedMps === 'number' && Number.isFinite(speedMps) && speedMps >= 0)) {
      throw new RoboticsError(`speedMps must be a finite non-negative number, got ${speedMps}`);
    }
    if (nearHumans !== undefined && nearHumans !== null && typeof nearHumans !== 'boolean') {
      throw new RoboticsError(`nearHumans must be true, false or null, got ${String(nearHumans)}`);
    }
    if (zone !== undefined && typeof zone !== 'string') {
      throw new RoboticsError(`zone must be a string, got ${String(zone)}`);
    }
    if (timeHm !== undefined && typeof timeHm !== 'string') {
      throw new RoboticsError(`timeHm must be a string, got ${String(timeHm)}`);
    }

    const sample: Record<string, unknown> = {};
    if (forceN !== undefined) sample.forceN = forceN;
    if (speedMps !== undefined) sample.speedMps = speedMps;
    // null, like undefined, means the sample did not say: checked as near.
    if (nearHumans !== undefined && nearHumans !== null) sample.nearHumans = nearHumans;
    if (zone !== undefined) sample.zone = zone;
    if (timeHm !== undefined) sample.timeHm = timeHm;
    // The core judges the sample (its maxima, whether it is a breach, and
    // whether the scope could be read); the collector only adds them up.
    const one = this.coreDigest([sample]);
    this._samples += 1;
    this._maxForce = Math.max(this._maxForce, one.maxForceN);
    this._maxSpeed = Math.max(this._maxSpeed, one.maxSpeedMps);
    this._maxSpeedNear = Math.max(this._maxSpeedNear, one.maxSpeedNearHumansMps);
    this._zoneBreaches += one.zoneBreaches;
    this._breaches += one.breachCount;
    this._allChecked = this._allChecked && one.scopeChecked === true;

    if (this._audit.length < 4096) {
      this._audit.push({ forceN, speedMps, nearHumans: nearHumans ?? undefined, zone, timestampNs: nowNs() });
    }
  }

  /** Return a copy of the per-sample audit trail (not part of the digest). */
  snapshotSamples(): MotionSample[] {
    return this._audit.map((s) => ({ ...s }));
  }

  /**
   * Return the motionDigest object for embedding in a heartbeat credential.
   * It equals the core's digest of the recorded samples: the core judged each
   * sample as it was recorded.
   */
  digest(): MotionDigest {
    const base = this.coreDigest([]);
    return {
      samples: this._samples,
      maxForceN: this._maxForce,
      maxSpeedMps: this._maxSpeed,
      maxSpeedNearHumansMps: this._maxSpeedNear,
      zoneBreaches: this._zoneBreaches,
      breachCount: this._breaches,
      withinEnvelope: this._breaches === 0,
      scopeChecked: base.scopeChecked === true && this._allChecked,
    };
  }

  /** Clear all state. Call after submitting a heartbeat to start fresh. */
  reset(): void {
    this._samples = 0;
    this._maxForce = 0.0;
    this._maxSpeed = 0.0;
    this._maxSpeedNear = 0.0;
    this._zoneBreaches = 0;
    this._breaches = 0;
    this._allChecked = true;
    this._audit = [];
  }
}

/**
 * Throw RoboticsError unless `digest` is a well-formed motionDigest (counts,
 * finite non-negative maxima, withinEnvelope agreeing with breachCount). The
 * core checks it and names the problem.
 */
export function validateMotionDigest(digest: Record<string, unknown>): void {
  if (digest === null || typeof digest !== 'object' || Array.isArray(digest)) {
    throw new RoboticsError('motionDigest must be an object');
  }
  let r: { ok: boolean; reason: string | null };
  try {
    r = rcall('motion_digest_problem', { params: { digest } });
  } catch (e) {
    throw new RoboticsError(coreMessage(e));
  }
  if (!r.ok) throw new RoboticsError(r.reason ?? 'motionDigest is malformed');
}

export interface BuildHeartbeatOptions extends PostQuantumSigning {
  sessionId: string;
  intervalIndex: number;
  motionDigest: Record<string, unknown>;
  intervalSeconds: number;
  issuedAt?: Date;
}

/**
 * Build a signed RobotHeartbeatCredential. The robot self-issues with its own
 * Vouch key. `motionDigest` is produced by a MotionCollector over the interval;
 * `intervalSeconds` is the declared heartbeat cadence, which a verifier uses to
 * judge freshness. The core checks the inputs and lays out the credential.
 */
export async function buildRobotHeartbeat(
  signer: Signer,
  opts: BuildHeartbeatOptions
): Promise<Record<string, unknown>> {
  if (!Number.isSafeInteger(opts.intervalIndex) || opts.intervalIndex < 0) {
    throw new RoboticsError('intervalIndex must be non-negative');
  }
  if (!Number.isSafeInteger(opts.intervalSeconds) || opts.intervalSeconds <= 0) {
    throw new RoboticsError('intervalSeconds must be positive');
  }
  validateMotionDigest(opts.motionDigest);
  return signedBuild(
    'build_robot_heartbeat',
    signer,
    {
      params: {
        robotDid: signer.getDid(),
        sessionId: opts.sessionId,
        intervalIndex: opts.intervalIndex,
        intervalSeconds: opts.intervalSeconds,
        motionDigest: opts.motionDigest,
        validFrom: isoSeconds(opts.issuedAt ?? new Date()),
      },
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify a RobotHeartbeatCredential: self-attested by the robot, validFrom
 * present and current at `now`, and a well-formed motionDigest. The rules run
 * in the core.
 */
export function verifyRobotHeartbeat(
  credential: Record<string, unknown>,
  robotKeys: Keys,
  opts: { now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const k = keyArgs(credential, robotKeys);
  if (!k) return { ok: false };
  const subject = rverify('verify_robot_heartbeat', {
    ...pqRule(opts),
    credential,
    robotPublicKey: k.publicKey,
    issuerDid: k.issuerDid,
    now: nowArg(opts.now),
  });
  return subject ? { ok: true, subject } : { ok: false };
}

/** The longest cadence a heartbeat may declare for itself (seconds). */
export const MAX_INTERVAL_SECONDS = 3600;

export interface IsLiveOptions {
  now?: Date | string;
  intervalSeconds?: number;
  graceIntervals?: number;
}

/**
 * True when a heartbeat shows the robot live at `now`: a well-formed digest with
 * samples, checked against a scope (scopeChecked true) and within its envelope,
 * issued no more than `graceIntervals` cadences ago (and not from beyond one
 * cadence in the future). The rule runs in the core.
 */
export function isLive(
  credential: Record<string, unknown>,
  opts: IsLiveOptions = {}
): boolean {
  const graceIntervals = opts.graceIntervals ?? DEFAULT_GRACE_INTERVALS;
  if (!Number.isInteger(graceIntervals) || graceIntervals < 1) {
    throw new RoboticsError('graceIntervals must be at least 1');
  }
  if (opts.intervalSeconds !== undefined && !Number.isSafeInteger(opts.intervalSeconds)) return false;
  return rbool('is_live', {
    credential: credential ?? null,
    intervalSeconds: opts.intervalSeconds,
    graceIntervals,
    now: nowArg(opts.now),
  });
}

function nowNs(): number {
  return Number(process.hrtime.bigint());
}
