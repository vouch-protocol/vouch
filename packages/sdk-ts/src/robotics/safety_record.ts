/**
 * Robot accountable safety record (TypeScript).
 *
 * Mirrors `vouch/robotics/safety_record.py` with byte-identical output. Where
 * the black box is an encrypted flight recorder for confidential telemetry, the
 * safety ledger is its accountable, readable counterpart: an append-only,
 * hash-linked log of the safety-relevant events in a robot's life (incidents,
 * near-misses, manual overrides, kill-switch triggers, envelope breaches). The
 * entries are plaintext on purpose, because their value is that an owner, an
 * insurer, or a regulator can read and trust them. The chain is tamper-evident,
 * so no entry can be altered or removed without detection.
 *
 * A RobotSafetyRecordCredential is an eddsa-jcs-2022 VC that summarizes a stretch
 * of the ledger (counts by event type and by severity, the period covered, and
 * the ledger head hash that anchors it) into one portable, signed artifact that
 * travels with the robot across owners and across organizations. The ledger
 * reuses the black-box chain semantics so the two logs verify the same way.
 */

import type { Signer } from '../signer';

import { coreMessage, type RoboticsLimitsSource } from '../core';

import { GENESIS_PREV_HASH } from './blackbox';
import { defined, isoSeconds, paramsVerify, rcall, signedBuild, untilOf, wrapAs } from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning } from './post-quantum-rule';
import { RoboticsError } from './identity';
import { type Keys, issuerSet } from './verify';

export const SAFETY_RECORD_TYPE = 'RobotSafetyRecordCredential';
export const SAFETY_LOG_VERSION = '1.0';

// Standard safety event types. Implementers MAY use additional types, but these
// are the interoperable set a verifier and an insurer can rely on.
export const EVENT_TYPES: ReadonlySet<string> = new Set([
  'incident',
  'near_miss',
  'manual_override',
  'kill_switch',
  'envelope_breach',
  'maintenance',
]);

// Severity bands, ordered from least to most serious.
export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export interface SafetySummary {
  eventCounts: Record<string, number>;
  severityCounts: Record<string, number>;
  totalEvents: number;
  logHead?: string;
}

export interface AppendEventOptions {
  severity?: Severity;
  details?: Record<string, unknown>;
  actor?: string;
  timestamp?: string;
}

/**
 * Append-only, plaintext, hash-linked safety event ledger.
 *
 * Each appended entry carries a sequence number, a timestamp, the event type, a
 * severity, optional details, and the hash of the previous entry, so the log is
 * tamper-evident. Unlike the black box, entries are not encrypted: a safety
 * record is meant to be read and trusted by third parties.
 */
export class SafetyEventLog {
  readonly genesisPrevHash: string;
  private _entries: Array<Record<string, unknown>> = [];
  private _head: string;

  constructor(genesisPrevHash: string = GENESIS_PREV_HASH) {
    this.genesisPrevHash = genesisPrevHash;
    this._head = genesisPrevHash;
  }

  /** Append one safety event and return the new entry. */
  append(eventType: string, opts: AppendEventOptions = {}): Record<string, unknown> {
    let out: { entry: Record<string, unknown>; head: string };
    try {
      out = rcall('safety_append_entry', {
        params: defined({
          eventType,
          severity: opts.severity ?? 'info',
          details: opts.details,
          actor: opts.actor,
          timestamp: opts.timestamp ?? iso(new Date()),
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

  head(): string {
    return this._head;
  }

  entries(): Array<Record<string, unknown>> {
    return this._entries.map((e) => ({ ...e }));
  }

  /** Produce a summary object for embedding in a safety-record credential. */
  summarize(): SafetySummary {
    return summarizeEntries(this._entries, this._head);
  }
}

/** Verify a safety ledger's hash chain (the rules run in the core). */
export function verifySafetyLog(
  entries: Array<Record<string, unknown>>,
  genesisPrevHash: string = GENESIS_PREV_HASH,
  opts: { limits?: RoboticsLimitsSource } = {}
): { ok: boolean; reason?: string } {
  if (!Array.isArray(entries)) return { ok: false, reason: 'entries is not a list' };
  try {
    const r = rcall<{ ok: boolean; reason: string | null }>('verify_safety_log', { entries, genesisPrevHash }, opts.limits);
    return r.ok ? { ok: true } : { ok: false, reason: r.reason ?? undefined };
  } catch (e) {
    return { ok: false, reason: coreMessage(e) };
  }
}

/**
 * Count a ledger's events by type and severity (every standard type and band
 * present, zero when unseen). The core counts.
 */
export function summarizeEntries(
  entries: Array<Record<string, unknown>>,
  head?: string
): SafetySummary {
  return rcall<SafetySummary>('summarize_entries', { entries, head });
}

export interface BuildSafetyRecordOptions extends PostQuantumSigning {
  robotDid: string;
  summary: Record<string, unknown>;
  periodStart?: Date;
  periodEnd?: Date;
  validSeconds?: number;
  validFrom?: Date;
}

/** Build a signed RobotSafetyRecordCredential over a ledger summary (checked and laid out by the core). */
export async function buildSafetyRecord(
  signer: Signer,
  opts: BuildSafetyRecordOptions
): Promise<Record<string, unknown>> {
  validateSafetySummary(opts.summary);
  const issued = opts.validFrom ?? new Date();
  return signedBuild(
    'build_safety_record',
    signer,
    {
      params: defined({
        issuerDid: signer.getDid(),
        robotDid: opts.robotDid,
        summary: opts.summary,
        periodStart: opts.periodStart !== undefined ? isoSeconds(opts.periodStart) : undefined,
        periodEnd: opts.periodEnd !== undefined ? isoSeconds(opts.periodEnd) : undefined,
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/** Throw RoboticsError unless `summary` is a well-formed safety summary (checked by the core). */
export function validateSafetySummary(summary: Record<string, unknown>): void {
  if (summary === null || typeof summary !== 'object' || Array.isArray(summary)) {
    throw new RoboticsError('summary must be an object');
  }
  let r: { ok: boolean; reason: string | null };
  try {
    r = rcall('validate_safety_summary', { params: { summary } });
  } catch (e) {
    throw new RoboticsError(coreMessage(e));
  }
  if (!r.ok) throw new RoboticsError(r.reason ?? 'summary is malformed');
}

export interface VerifySafetyRecordOptions extends PostQuantumCheck {
  /** The ledger entries: they must link, end at the summary's logHead with exactly totalEvents entries, and reproduce the counts. */
  entries?: Array<Record<string, unknown>>;
  /** The record must be about this robot. */
  robotDid?: string;
  /** The issuer must be in this set. Without `entries` the record is accepted only when this names its issuer. */
  trustedIssuers?: Set<string>;
  now?: Date | string;
}

/**
 * Verify a RobotSafetyRecordCredential: the proof bound to the issuer, validFrom
 * present and current at `now`, a well-formed summary, the robot and the
 * trusted issuers when given and, with `entries`, the ledger's head, count and
 * recounted totals. The rules run in the core.
 */
export function verifySafetyRecord(
  credential: Record<string, unknown>,
  keys: Keys,
  opts: VerifySafetyRecordOptions = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  let trusted: string[] | undefined;
  if (opts.trustedIssuers !== undefined && opts.trustedIssuers !== null) {
    const t = issuerSet(opts.trustedIssuers);
    if (t === null) return { ok: false };
    trusted = [...t];
  }
  const subject = paramsVerify(
    'verify_safety_record_params',
    credential,
    keys,
    { entries: opts.entries, robotDid: opts.robotDid, trustedIssuers: trusted },
    opts
  );
  return subject ? { ok: true, subject } : { ok: false };
}
