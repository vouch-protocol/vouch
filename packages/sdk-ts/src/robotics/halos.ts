/**
 * Halos safety-evidence recorder (NVIDIA Halos integration), TypeScript.
 *
 * Mirrors `vouch/robotics/halos.py` with byte-identical output. NVIDIA Halos
 * certifies that a robot's stack is functionally safe and secure by design. It
 * does not, on its own, produce a verifiable record of what a specific robot
 * did, or bind that record to the robot's identity. This module is the evidence
 * layer that sits under a Halos-certified stack.
 *
 * A `SafetyEventRecorder` captures the safety-relevant event stream produced by
 * the Halos Outside-In Safety Blueprint components (the Safety AI Monitor, the
 * Safety Event Integrator, the Safety Decision Maker, and the sensor input
 * pipeline), plus emergency stops and operator actions, into the tamper-evident,
 * encrypted black-box. The robot then signs a `HalosSafetyEvidenceCredential`
 * that seals the black-box chain head and entry count and binds them to the
 * robot's identity and to the exact Halos stack elements it ran on.
 *
 * A verifier that holds the sealed credential and the entries confirms the
 * record is unaltered, that it has not been truncated or extended since it was
 * sealed, that it is attributable to that specific robot, and that it names the
 * certified Halos configuration it was produced on, all without the black-box
 * key. Only a holder of the black-box key can read the payloads, so the record
 * stays confidential while remaining verifiable.
 *
 * This composes the existing black-box and robot-identity primitives and adds no
 * new cryptography.
 */

import type { Signer } from '../signer';

import { defined, isoSeconds, keyArgs, nowArg, rcall, signedBuild, wrapAs } from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
import type { Keys } from './verify';

import { BlackBoxLog } from './blackbox';

export const HALOS_SAFETY_EVIDENCE_TYPE = 'HalosSafetyEvidenceCredential';

/**
 * The safety-relevant event producers in a Halos-certified stack: the four
 * Outside-In Safety Blueprint components, plus an emergency stop and an operator
 * action. A recorder rejects any event from a source outside this set, so the
 * record maps to a known part of the certified stack.
 */
export const HALOS_EVENT_SOURCES: ReadonlySet<string> = new Set([
  'SIPP', // Sensor Input Processing Pipeline
  'SAIM', // Safety AI Monitor
  'SEI', // Safety Event Integrator
  'SDM', // Safety Decision Maker (runs on the IGX Functional Safety Island)
  'estop', // emergency stop
  'operator', // human operator action
]);

export class HalosError extends Error {}

/**
 * Records the Halos safety-event stream into the tamper-evident black-box.
 *
 * Wraps a `BlackBoxLog`: each recorded event is encrypted and hash-linked, so
 * the stream is confidential yet tamper-evident. `key` is 32 bytes (AES-256).
 */
export class SafetyEventRecorder {
  private log: BlackBoxLog;

  constructor(key: Uint8Array) {
    this.log = new BlackBoxLog(key);
  }

  /** Record one safety event from a named Halos stack source. */
  record(
    source: string,
    event: string,
    detail?: Record<string, unknown>,
    opts: { timestamp?: string } = {}
  ): Record<string, unknown> {
    if (!HALOS_EVENT_SOURCES.has(source)) {
      throw new HalosError(`unknown Halos event source: ${JSON.stringify(source)}`);
    }
    const payload: Record<string, unknown> = { source, detail: detail ?? {} };
    return this.log.append(event, payload, opts);
  }

  head(): string {
    return this.log.head();
  }

  count(): number {
    return this.log.entries().length;
  }

  entries(): Array<Record<string, unknown>> {
    return this.log.entries();
  }

  /** Decrypt one entry with this recorder's black-box key. */
  openEntry(entry: Record<string, unknown>): Record<string, unknown> {
    return this.log.openEntry(entry);
  }
}

export interface BuildSafetyEvidenceOptions extends PostQuantumSigning {
  halosStack: Record<string, unknown>;
  window: { from: string; to: string };
  recorder?: SafetyEventRecorder;
  blackboxHead?: string;
  entryCount?: number;
  robotIdentity?: string;
  validSeconds?: number;
  validFrom?: Date;
  created?: Date;
}

/**
 * Seal a robot's Halos safety-event record into a signed
 * HalosSafetyEvidenceCredential: the black-box head and entry count (from the
 * recorder, or given), the Halos stack and the window. Checked and laid out
 * by the core; signed by the robot's Signer.
 */
export async function buildSafetyEvidence(
  robotSigner: Signer,
  opts: BuildSafetyEvidenceOptions
): Promise<Record<string, unknown>> {
  let head = opts.blackboxHead;
  let count = opts.entryCount;
  if (opts.recorder !== undefined) {
    head = opts.recorder.head();
    count = opts.recorder.count();
  } else if (head === undefined || count === undefined) {
    throw new HalosError('pass a recorder, or both blackboxHead and entryCount');
  }
  const issued = opts.validFrom ?? new Date();
  return signedBuild(
    'build_safety_evidence',
    robotSigner,
    {
      params: defined({
        robotDid: robotSigner.getDid(),
        halosStack: opts.halosStack,
        window: opts.window,
        blackboxHead: head,
        entryCount: count,
        robotIdentity: opts.robotIdentity,
        validSeconds: opts.validSeconds,
        validFrom: isoSeconds(issued),
        created: isoSeconds(opts.created ?? new Date()),
      }),
    },
    wrapAs(HalosError),
    opts.postQuantum
  );
}

/**
 * Verify a HalosSafetyEvidenceCredential: self-attested by the robot, validFrom
 * present and current at `now`, a whole entry count and, with `entries`, the
 * black-box log chaining to the sealed head with that many entries. The rules
 * run in the core.
 */
export function verifySafetyEvidence(
  credential: Record<string, any>,
  robotKeys: Keys,
  opts: { entries?: Array<Record<string, any>>; now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const k = keyArgs(credential, robotKeys);
  if (!k) return { ok: false };
  try {
    const r = rcall<{ ok: boolean; subject: Record<string, unknown> | null }>('verify_safety_evidence', {
      ...pqRule(opts),
      credential,
      robotPub: k.publicKey,
      issuerDid: k.issuerDid,
      entries: opts.entries,
      now: nowArg(opts.now),
    });
    return r.ok && r.subject ? { ok: true, subject: r.subject } : { ok: false };
  } catch {
    return { ok: false };
  }
}
