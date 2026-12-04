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

import * as crypto from 'crypto';

import { canonicalize } from '../jcs';
import type { Signer } from '../signer';
import { VC_CONTEXT_V2, VOUCH_CONTEXT_V1 } from '../vc';

import {
  type Keys,
  inputTooLarge,
  selfAttested,
  strictInt,
  verifyBound,
  verifyRoboticsCredential,
} from './verify';
import { lifetimeMs } from '../lifetime';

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

function mb64(b: Uint8Array): string {
  return 'u' + Buffer.from(b).toString('base64url');
}

function unmb64(s: string): Buffer {
  if (!s.startsWith('u')) throw new BlackBoxError("expected multibase 'u' prefix");
  return Buffer.from(s.slice(1), 'base64url');
}

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/**
 * Hash of an entry body, excluding any existing `entryHash` field:
 * "u" + base64url-nopad(sha256(JCS(body without entryHash))). Shared by the
 * black-box chain and the safety-record ledger so both verify the same way.
 */
export function entryHash(body: Record<string, unknown>): string {
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(body)) if (k !== 'entryHash') clean[k] = v;
  return mb64(crypto.createHash('sha256').update(canonicalize(clean)).digest());
}

/** The entry header bound into AES-GCM: JCS of every field but the ciphertext and the entry hash. */
function entryAad(entry: Record<string, unknown>): Buffer {
  const header: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(entry)) {
    if (k !== 'ciphertext' && k !== 'entryHash') header[k] = v;
  }
  return Buffer.from(canonicalize(header));
}

/** Append-only, encrypted, hash-linked event log. `key` is 32 bytes (AES-256). */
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
    const nonce = crypto.randomBytes(12);
    const plaintext = Buffer.from(canonicalize(payload));
    const body: Record<string, unknown> = {
      version: BLACKBOX_VERSION,
      seq: this._entries.length,
      timestamp: opts.timestamp ?? iso(new Date()),
      event,
      prevHash: this._head,
    };
    const cipher = crypto.createCipheriv('aes-256-gcm', this.key, nonce);
    cipher.setAAD(entryAad(body));
    const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    body.ciphertext = mb64(Buffer.concat([nonce, ct, tag]));
    body.entryHash = entryHash(body);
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

/**
 * Decrypt a black-box entry payload. A version 1.1 entry opens with its header
 * as associated data, so a changed label, time, sequence number or link fails
 * to decrypt; a 1.0 entry was written before the header was bound and opens
 * without it. Returns the original payload object.
 */
export function openEntry(entry: Record<string, any>, key: Uint8Array): Record<string, unknown> {
  if (!entry || typeof entry !== 'object' || typeof entry.ciphertext !== 'string') {
    throw new BlackBoxError('entry has no ciphertext');
  }
  let aad: Buffer | null;
  if (entry.version === BLACKBOX_VERSION) aad = entryAad(entry);
  else if (entry.version === BLACKBOX_LEGACY_VERSION) aad = null;
  else throw new BlackBoxError(`unsupported black-box entry version ${JSON.stringify(entry.version)}`);
  const blob = unmb64(entry.ciphertext);
  if (blob.length < 12 + 16) throw new BlackBoxError('ciphertext too short');
  const nonce = blob.subarray(0, 12);
  const ct = blob.subarray(12, blob.length - 16);
  const tag = blob.subarray(blob.length - 16);
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(key), nonce);
    if (aad !== null) decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
    return JSON.parse(pt.toString('utf8'));
  } catch (e) {
    throw new BlackBoxError(`decryption failed: ${(e as Error).message}`);
  }
}

/** Verify the hash chain over (encrypted) entries. Tamper-evident without the key. */
export function verifyBlackboxChain(
  entries: Array<Record<string, any>>,
  genesisPrevHash: string = GENESIS_PREV_HASH
): { ok: boolean; reason?: string } {
  if (!Array.isArray(entries)) return { ok: false, reason: 'entries is not a list' };
  const big = inputTooLarge(entries, MAX_LOG_BYTES);
  if (big) return { ok: false, reason: big };
  let prev = genesisPrevHash;
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      return { ok: false, reason: `entry ${i} is not an object` };
    }
    if (strictInt(entry.seq) !== i) return { ok: false, reason: `entry ${i} seq mismatch` };
    if (entry.prevHash !== prev) return { ok: false, reason: `entry ${i} prevHash does not link` };
    if (entry.entryHash !== entryHash(entry)) {
      return { ok: false, reason: `entry ${i} entryHash mismatch (tampered)` };
    }
    prev = entry.entryHash;
  }
  return { ok: true };
}

/**
 * Verify the hash links AND that the log ends at a known head: `head` and
 * `count` come from something signed (a head credential, a safety-record
 * summary, a perception attestation). A log cut short, extended or rebuilt does
 * not end at that head with that many entries.
 */
export function verifyChainAgainstHead(
  entries: Array<Record<string, any>>,
  head: unknown,
  count: unknown,
  genesisPrevHash: string = GENESIS_PREV_HASH
): { ok: boolean; reason?: string } {
  const res = verifyBlackboxChain(entries, genesisPrevHash);
  if (!res.ok) return res;
  const n = strictInt(count);
  if (n === null || n < 0) return { ok: false, reason: 'anchored count is not a non-negative integer' };
  if (entries.length !== n) {
    return { ok: false, reason: `log has ${entries.length} entries, the signed head says ${n}` };
  }
  const last = entries.length > 0 ? entries[entries.length - 1].entryHash : genesisPrevHash;
  if (typeof head !== 'string' || head !== last) return { ok: false, reason: 'log does not end at the signed head' };
  return { ok: true };
}

/**
 * Sign the head of a black-box log (entry count plus last hash). The robot is
 * the issuer and the subject.
 */
export async function buildBlackboxHead(
  robotSigner: Signer,
  opts: { head: string; entryCount: number; validFrom?: Date; validSeconds?: number }
): Promise<Record<string, unknown>> {
  const issued = opts.validFrom ?? new Date();
  const did = robotSigner.getDid();
  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', BLACKBOX_HEAD_TYPE],
    issuer: did,
    validFrom: iso(issued),
    credentialSubject: { id: did, logHead: opts.head, entryCount: opts.entryCount },
  };
  if (opts.validSeconds !== undefined) {
    credential.validUntil = iso(new Date(issued.getTime() + lifetimeMs(opts.validSeconds)));
  }
  return robotSigner.attachProof(credential);
}

/**
 * Verify a log against the robot's signed head: the head credential must
 * verify bound to the robot as issuer and subject, and the log must link and
 * end at the signed head with exactly the signed number of entries.
 */
export function verifyBlackboxHead(
  credential: Record<string, unknown>,
  robotKeys: Keys,
  entries: Array<Record<string, any>>,
  opts: { genesisPrevHash?: string; now?: Date | string } = {}
): { ok: boolean; reason?: string } {
  const r = verifyBound(credential, robotKeys, BLACKBOX_HEAD_TYPE, 'from_required', opts.now);
  if (!r.ok) return { ok: false, reason: r.reason };
  if (!selfAttested(r)) return { ok: false, reason: 'head is not issued by the robot it describes' };
  return verifyChainAgainstHead(entries, r.subject.logHead, r.subject.entryCount, opts.genesisPrevHash);
}

// ---------------------------------------------------------------------------
// Kill-switch credential
// ---------------------------------------------------------------------------

export interface BuildKillswitchOptions {
  target: string;
  reason: string;
  command?: string;
  scope?: string[];
  validSeconds?: number;
  validFrom?: Date;
}

/** Build a signed KillSwitchCredential proving who issued an emergency stop. */
export async function buildKillswitchCredential(
  authoritySigner: Signer,
  opts: BuildKillswitchOptions
): Promise<Record<string, unknown>> {
  const issued = opts.validFrom ?? new Date();
  const subject: Record<string, unknown> = {
    id: opts.target,
    command: opts.command ?? EMERGENCY_STOP,
    reason: opts.reason,
    issuedBy: authoritySigner.getDid(),
  };
  if (opts.scope !== undefined) subject.scope = [...opts.scope];

  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', KILLSWITCH_TYPE],
    issuer: authoritySigner.getDid(),
    validFrom: iso(issued),
    credentialSubject: subject,
  };
  if (opts.validSeconds !== undefined) {
    credential.validUntil = iso(new Date(issued.getTime() + lifetimeMs(opts.validSeconds)));
  }
  return authoritySigner.attachProof(credential);
}

/**
 * Verify a KillSwitchCredential bound to its issuer, with validFrom present and
 * the window current at `now`. When `trustedAuthorities` is supplied, the
 * issuer DID MUST be in it, so only an attested authority can trigger the stop;
 * `issuedBy`, when present, must be the issuer.
 */
export function verifyKillswitchCredential(
  credential: Record<string, any>,
  keys: Keys,
  opts: { trustedAuthorities?: Set<string>; now?: Date | string } = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const r = verifyRoboticsCredential(credential, keys, KILLSWITCH_TYPE, {
    window: 'from_required',
    now: opts.now,
    trustedIssuers: opts.trustedAuthorities,
  });
  if (!r.ok) return { ok: false };
  if ('issuedBy' in r.subject && r.subject.issuedBy !== r.issuer) return { ok: false };
  return { ok: true, subject: r.subject };
}
