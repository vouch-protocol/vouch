/**
 * Robot black-box log and kill-switch credential (Phase 5.5), TypeScript.
 *
 * Mirrors `vouch/robotics/blackbox.py`. The black box is an append-only,
 * AES-256-GCM-encrypted, hash-linked event log: payloads are confidential, the
 * chain is tamper-evident without the key, and only the key opens the payloads.
 * The encrypted blob is `nonce(12) || ciphertext || tag(16)`, the same layout
 * Python's AESGCM produces, so a Python-written entry decrypts here and vice
 * versa, and the JCS hash chain verifies across languages.
 *
 * The kill-switch credential is a verifiable emergency stop proving who issued
 * it and, with an authority allowlist, that only an attested authority can
 * trigger it.
 */

import type { Signer } from '../signer';

import { coreMessage, type RoboticsLimitsSource } from '../core';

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
import { type Keys, issuerSet } from './verify';

export const KILLSWITCH_TYPE = 'KillSwitchCredential';
/**
 * Version 1.1 entries bind their header (every field but the ciphertext and
 * the hash) into AES-GCM as associated data; 1.0 entries do not.
 */
export const BLACKBOX_VERSION = '1.1';
/** The pre-1.1 entry version, still opened (without associated data). */
export const BLACKBOX_LEGACY_VERSION = '1.0';
/** A signed black-box head: entry count plus last hash. */
export const BLACKBOX_HEAD_TYPE = 'BlackBoxHeadCredential';
/** Size cap for a log handed to a verifier (before canonicalization). */
export const MAX_LOG_BYTES = 64 * 1024 * 1024;
export const EMERGENCY_STOP = 'emergency_stop';
export const GENESIS_PREV_HASH = 'u' + Buffer.alloc(32).toString('base64url');

export class BlackBoxError extends Error {}

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** A core call whose refusal is a BlackBoxError. */
function bb<T>(name: string, request: Record<string, unknown>): T {
  try {
    return rcall<T>(name, request);
  } catch (e) {
    throw new BlackBoxError(coreMessage(e));
  }
}

/**
 * Append-only, encrypted, hash-chained black-box log. Each entry's payload is
 * sealed with AES-256-GCM under the log key; the core builds, seals and
 * chains every entry. This class keeps the log and its head.
 */
export class BlackBoxLog {
  readonly genesisPrevHash: string;
  private key: Buffer;
  private _entries: Array<Record<string, unknown>> = [];
  private _head: string;

  constructor(key: Uint8Array, genesisPrevHash: string = GENESIS_PREV_HASH) {
    if (key.length !== 32) throw new BlackBoxError('key must be 32 bytes (AES-256)');
    this.key = Buffer.from(key);
    this.genesisPrevHash = genesisPrevHash;
    this._head = genesisPrevHash;
  }

  append(
    event: string,
    payload: Record<string, unknown>,
    opts: { timestamp?: string } = {}
  ): Record<string, unknown> {
    const body = bb<Record<string, unknown>>('blackbox_append_entry', {
      key: b64(this.key),
      seq: this._entries.length,
      event,
      payload,
      timestamp: opts.timestamp ?? iso(new Date()),
      prevHash: this._head,
    });
    this._entries.push(body);
    this._head = body.entryHash as string;
    return body;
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

  openEntry(entry: Record<string, unknown>): Record<string, unknown> {
    return openEntry(entry, this.key);
  }
}

/** Decrypt one entry's payload (the core checks the version, header and tag). */
export function openEntry(entry: Record<string, any>, key: Uint8Array): Record<string, unknown> {
  return bb<Record<string, unknown>>('blackbox_open_entry', { entry, key: b64(key) });
}

function chainResult(r: { ok: boolean; reason?: string | null }): { ok: boolean; reason?: string } {
  return r.ok ? { ok: true } : { ok: false, reason: r.reason ?? undefined };
}

/** Verify a black-box log's hash chain (the rules run in the core). */
export function verifyBlackboxChain(
  entries: Array<Record<string, any>>,
  genesisPrevHash: string = GENESIS_PREV_HASH,
  opts: { limits?: RoboticsLimitsSource } = {}
): { ok: boolean; reason?: string } {
  if (!Array.isArray(entries)) return { ok: false, reason: 'entries is not a list' };
  try {
    return chainResult(rcall('verify_blackbox_chain', { entries, genesisPrevHash }, opts.limits));
  } catch (e) {
    return { ok: false, reason: coreMessage(e) };
  }
}

/**
 * Verify a log against an anchored head and entry count: the chain verifies,
 * it has exactly `count` entries, and it ends at `head`.
 */
export function verifyChainAgainstHead(
  entries: Array<Record<string, any>>,
  head: unknown,
  count: unknown,
  genesisPrevHash: string = GENESIS_PREV_HASH,
  opts: { limits?: RoboticsLimitsSource } = {}
): { ok: boolean; reason?: string } {
  if (!Array.isArray(entries)) return { ok: false, reason: 'entries is not a list' };
  try {
    return chainResult(
      rcall(
        'verify_chain_against_head',
        { params: defined({ entries, head, count, genesisPrevHash }) },
        opts.limits
      )
    );
  } catch (e) {
    return { ok: false, reason: coreMessage(e) };
  }
}

/** Sign a black-box head: the robot anchors its log's head and entry count (laid out by the core). */
export async function buildBlackboxHead(
  robotSigner: Signer,
  opts: { head: string; entryCount: number; validFrom?: Date; validSeconds?: number } & PostQuantumSigning
): Promise<Record<string, unknown>> {
  const issued = opts.validFrom ?? new Date();
  return signedBuild(
    'build_blackbox_head',
    robotSigner,
    {
      params: defined({
        robotDid: robotSigner.getDid(),
        logHead: opts.head,
        entryCount: opts.entryCount,
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(BlackBoxError),
    opts.postQuantum
  );
}

/**
 * Verify a signed black-box head (self-attested by the robot, validFrom
 * present, current at `now`) and the log against it. The rules run in the core.
 */
export function verifyBlackboxHead(
  credential: Record<string, unknown>,
  robotKeys: Keys,
  entries: Array<Record<string, any>>,
  opts: { genesisPrevHash?: string; now?: Date | string; limits?: RoboticsLimitsSource } & PostQuantumCheck = {}
): { ok: boolean; reason?: string } {
  const rule = pqRule(opts);
  const k = keyArgs(credential, robotKeys);
  if (!k) return { ok: false, reason: 'no key for the head issuer' };
  try {
    return chainResult(
      rcall(
        'verify_blackbox_head',
        {
          params: defined({ head: credential, entries, genesisPrevHash: opts.genesisPrevHash }),
          robotPub: k.publicKey,
          issuerDid: k.issuerDid,
          now: nowArg(opts.now),
          ...rule,
        },
        opts.limits
      )
    );
  } catch (e) {
    return { ok: false, reason: coreMessage(e) };
  }
}

// ---------------------------------------------------------------------------
// Kill-switch credential
// ---------------------------------------------------------------------------

export interface BuildKillswitchOptions extends PostQuantumSigning {
  target: string;
  reason: string;
  command?: string;
  scope?: string[];
  validSeconds?: number;
  validFrom?: Date;
}

/** Build a signed KillSwitchCredential from an authority (laid out by the core). */
export async function buildKillswitchCredential(
  authoritySigner: Signer,
  opts: BuildKillswitchOptions
): Promise<Record<string, unknown>> {
  const issued = opts.validFrom ?? new Date();
  return signedBuild(
    'build_killswitch_credential',
    authoritySigner,
    {
      params: defined({
        issuerDid: authoritySigner.getDid(),
        target: opts.target,
        reason: opts.reason,
        command: opts.command,
        scope: opts.scope,
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(BlackBoxError),
    opts.postQuantum
  );
}

/**
 * Verify a KillSwitchCredential: the proof bound to the issuing authority,
 * validFrom present and the window current at `now`, `issuedBy` (when present)
 * equal to the issuer, and the issuer in `trustedAuthorities` when given. The
 * rules run in the core.
 */
export function verifyKillswitchCredential(
  credential: Record<string, any>,
  keys: Keys,
  opts: { trustedAuthorities?: Set<string>; now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const rule = pqRule(opts);
  const k = keyArgs(credential, keys);
  if (!k) return { ok: false };
  let trusted: string[] | undefined;
  if (opts.trustedAuthorities !== undefined && opts.trustedAuthorities !== null) {
    const t = issuerSet(opts.trustedAuthorities);
    if (t === null) return { ok: false };
    trusted = [...t];
  }
  const subject = rverify('verify_killswitch_credential', {
    credential,
    publicKey: k.publicKey,
    issuerDid: k.issuerDid,
    trustedAuthorities: trusted,
    now: nowArg(opts.now),
    ...rule,
  });
  return subject ? { ok: true, subject } : { ok: false };
}
