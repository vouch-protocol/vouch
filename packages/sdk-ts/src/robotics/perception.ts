/**
 * Robot perception provenance (TypeScript).
 *
 * Mirrors `vouch/robotics/perception.py` with byte-identical output. A robot's
 * cameras, lidar, radar, and microphones produce the evidence it acts on, and
 * that evidence is exactly what an operator wants to dispute after the fact.
 * This module lets a robot sign the provenance of each captured frame at
 * capture time: a record binding the frame's hash, the sensor that produced it,
 * the modality, the capture time, and the robot's DID. The records are
 * hash-linked into an append-only chain, so the sequence of what the robot
 * perceived is tamper-evident, and a signed attestation anchors a frame (or a
 * segment of frames, via the chain head) to the robot's key.
 *
 * The frames themselves are not carried here, only their hashes, so the log
 * stays small and the raw sensor data can live wherever the deployment keeps
 * it. A verifier with the frame recomputes its hash and checks it against the
 * record. This is the open layer: the robot signs frame hashes in software,
 * reusing the black-box chain semantics.
 */

import { coreMessage, type RoboticsLimitsSource } from '../core';
import type { Signer } from '../signer';

import type { Keys } from './verify';
import {
  b64,
  defined,
  isoSeconds,
  keyArgs,
  nowArg,
  rcall,
  rverify,
  signedBuild,
  untilOf,
  wrapAs,
} from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';

import { GENESIS_PREV_HASH } from './blackbox';
import { RoboticsError } from './identity';

export const PERCEPTION_TYPE = 'PerceptionProvenanceCredential';
export const PERCEPTION_LOG_VERSION = '1.0';

// Standard sensor modalities. Implementers MAY use additional values, but these
// are the interoperable set a verifier can rely on.
export const MODALITIES: ReadonlySet<string> = new Set([
  'camera',
  'lidar',
  'radar',
  'depth',
  'audio',
  'thermal',
]);

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** Multibase SHA-256 of a raw sensor frame (computed by the core). */
export function hashFrame(frame: Uint8Array): string {
  if (!(frame instanceof Uint8Array) && !Buffer.isBuffer(frame)) {
    throw new RoboticsError('frame must be bytes');
  }
  return rcall<string>('hash_frame', { frame: b64(frame) });
}

export interface RecordFrameOptions {
  sensorId: string;
  modality: string;
  frame?: Uint8Array;
  frameHash?: string;
  timestamp?: string;
}

/**
 * Append-only, hash-linked log of sensor-frame provenance records.
 *
 * Each entry carries a sequence number, a timestamp, the sensor id, the
 * modality, the frame hash, and the hash of the previous entry, so the sequence
 * of perceived frames is tamper-evident. The frames are not stored; only their
 * hashes are.
 */
export class PerceptionLog {
  readonly genesisPrevHash: string;
  private _entries: Array<Record<string, unknown>> = [];
  private _head: string;

  constructor(genesisPrevHash: string = GENESIS_PREV_HASH) {
    this.genesisPrevHash = genesisPrevHash;
    this._head = genesisPrevHash;
  }

  /**
   * Append one frame-provenance record and return it. Provide either the raw
   * `frame` (it is hashed) or a precomputed `frameHash`.
   */
  record(opts: RecordFrameOptions): Record<string, unknown> {
    const { sensorId, modality, frame, frameHash, timestamp } = opts;
    if (frame !== undefined && !(frame instanceof Uint8Array)) throw new RoboticsError('frame must be bytes');
    let out: { entry: Record<string, unknown>; head: string };
    try {
      out = rcall('perception_record_entry', {
        params: defined({
          sensorId,
          modality,
          frameMb: frame !== undefined ? 'u' + Buffer.from(frame).toString('base64url') : undefined,
          frameHash,
          timestamp: timestamp ?? iso(new Date()),
          prevHash: this._head,
          seq: this._entries.length,
        }),
      });
    } catch (e) {
      throw new RoboticsError(coreMessage(e));
    }
    const body = out.entry;
    this._entries.push(body);
    this._head = body.entryHash as string;
    return body;
  }

  /**
   * Append one frame-provenance record and return it. The same as
   * {@link record}, by the name the black-box and safety logs use. It calls
   * {@link record}, so both give the same entry.
   */
  append(opts: RecordFrameOptions): Record<string, unknown> {
    return this.record(opts);
  }

  head(): string {
    return this._head;
  }

  count(): number {
    return this._entries.length;
  }

  entries(): Array<Record<string, unknown>> {
    return this._entries.map((e) => ({ ...e }));
  }
}

/** Verify a perception log's hash chain (the rules run in the core). */
export function verifyPerceptionLog(
  entries: Array<Record<string, unknown>>,
  genesisPrevHash: string = GENESIS_PREV_HASH,
  opts: { limits?: RoboticsLimitsSource } = {}
): { ok: boolean; reason?: string } {
  if (!Array.isArray(entries)) return { ok: false, reason: 'entries is not a list' };
  try {
    const r = rcall<{ ok: boolean; reason: string | null }>('verify_perception_log', { entries, genesisPrevHash }, opts.limits);
    return r.ok ? { ok: true } : { ok: false, reason: r.reason ?? undefined };
  } catch (e) {
    return { ok: false, reason: coreMessage(e) };
  }
}

export interface BuildPerceptionAttestationOptions extends PostQuantumSigning {
  robotDid: string;
  sensorId: string;
  modality: string;
  frameHash: string;
  capturedAt?: Date;
  logHead?: string;
  /** The number of log entries up to `logHead`, so a verifier can tell a segment was not cut short. */
  logCount?: number;
  validSeconds?: number;
  validFrom?: Date;
}

/** Build a signed PerceptionProvenanceCredential for one frame (checked and laid out by the core). */
export async function buildPerceptionAttestation(
  signer: Signer,
  opts: BuildPerceptionAttestationOptions
): Promise<Record<string, unknown>> {
  if (opts.logCount !== undefined && (!Number.isSafeInteger(opts.logCount) || opts.logCount < 0)) {
    throw new RoboticsError('logCount must be a non-negative integer');
  }
  const issued = opts.validFrom ?? new Date();
  return signedBuild(
    'build_perception_attestation',
    signer,
    {
      params: defined({
        robotDid: opts.robotDid,
        sensorId: opts.sensorId,
        modality: opts.modality,
        frameHash: opts.frameHash,
        capturedAt: isoSeconds(opts.capturedAt ?? issued),
        logHead: opts.logHead,
        logCount: opts.logCount,
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify a PerceptionProvenanceCredential: self-attested by the robot, validFrom
 * present and current at `now`, a standard modality and a frame hash, and (with
 * `frame`) the frame hashing to the attested value. The rules run in the core.
 */
export function verifyPerceptionAttestation(
  credential: Record<string, unknown>,
  keys: Keys,
  opts: { frame?: Uint8Array; now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const k = keyArgs(credential, keys);
  if (!k) return { ok: false };
  if (opts.frame !== undefined && !(opts.frame instanceof Uint8Array)) return { ok: false };
  const subject = rverify('verify_perception_attestation', {
    ...pqRule(opts),
    credential,
    publicKey: k.publicKey,
    issuerDid: k.issuerDid,
    frameMb: opts.frame !== undefined ? 'u' + Buffer.from(opts.frame).toString('base64url') : undefined,
    now: nowArg(opts.now),
  });
  return subject ? { ok: true, subject } : { ok: false };
}

/**
 * Verify a perception log segment against a signed attestation that anchors
 * its head and count. The rules run in the core.
 */
export function verifyPerceptionSegment(
  entries: Array<Record<string, unknown>>,
  attestation: Record<string, unknown>,
  keys: Keys,
  opts: { genesisPrevHash?: string; now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; reason?: string } {
  const k = keyArgs(attestation, keys);
  if (!k) return { ok: false, reason: 'attestation does not verify' };
  try {
    const r = rcall<{ ok: boolean; reason: string | null }>('verify_perception_segment', {
      ...pqRule(opts),
      params: defined({ entries, attestation, genesisPrevHash: opts.genesisPrevHash }),
      publicKey: k.publicKey,
      issuerDid: k.issuerDid,
      now: nowArg(opts.now),
    });
    return r.ok ? { ok: true } : { ok: false, reason: r.reason ?? undefined };
  } catch (e) {
    return { ok: false, reason: coreMessage(e) };
  }
}
