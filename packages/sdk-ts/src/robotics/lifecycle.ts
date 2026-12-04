/**
 * Robot lifecycle (TypeScript): ownership transfer, key rotation, decommission.
 *
 * Mirrors `vouch/robotics/lifecycle.py` with byte-identical output. A robot
 * outlives its first owner. It is commissioned, resold, repurposed, and
 * eventually scrapped, and each of those transitions needs to be
 * cryptographically accountable so the chain of custody, the key history, and
 * the end of life are verifiable.
 *
 *   - Ownership transfer: the current owner signs a transfer of the robot to a
 *     new owner. Linking each transfer to the previous one forms a chain of
 *     custody.
 *   - Key rotation: the robot's current key authorizes a new key, forming a key
 *     history (for a routine rotation or after a compromise).
 *   - Decommission: an owner or authority signs the retirement of the robot,
 *     after which a verifier should refuse to trust it.
 *
 * This is the open layer: plain, signed lifecycle credentials. Hosted ownership
 * registries, managed rotation pipelines, and fleet decommissioning services are
 * out of scope for the open layer.
 */

import * as crypto from 'crypto';

import { ed25519RawPublicKey } from '../data-integrity';
import { decode as decodeMultikey } from '../multikey';
import type { Signer } from '../signer';
import { VC_CONTEXT_V2, VOUCH_CONTEXT_V1 } from '../vc';

import { RoboticsError } from './identity';
import {
  type Keys,
  issuerId,
  selfAttested,
  timeNs,
  verifyBound,
  verifyRoboticsCredential,
} from './verify';
import { lifetimeMs } from '../lifetime';

export const OWNERSHIP_TRANSFER_TYPE = 'RobotOwnershipTransferCredential';
export const KEY_ROTATION_TYPE = 'RobotKeyRotationCredential';
export const DECOMMISSION_TYPE = 'RobotDecommissionCredential';

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function nonEmpty(v: unknown): v is string {
  return typeof v === 'string' && v.length > 0;
}

function multikeyRaw(v: unknown): Uint8Array | null {
  if (typeof v !== 'string' || !v.startsWith('z')) return null;
  try {
    const d = decodeMultikey(v);
    return d.algorithm === 'Ed25519' && d.rawKey.length === 32 ? d.rawKey : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Ownership transfer (chain of custody)
// ---------------------------------------------------------------------------

export interface BuildOwnershipTransferOptions {
  robotDid: string;
  toOwner: string;
  fromOwner?: string;
  prevTransferId?: string;
  /** This transfer's `id`; a urn:uuid is generated when omitted. */
  credentialId?: string;
  transferredAt?: Date;
}

/**
 * Build a signed transfer of `robotDid` from the current owner to `toOwner`.
 * The signer is the current owner; `fromOwner` defaults to the signer's DID.
 * `prevTransferId` links this transfer to the previous one, forming a chain.
 */
export async function buildOwnershipTransfer(
  currentOwnerSigner: Signer,
  opts: BuildOwnershipTransferOptions
): Promise<Record<string, unknown>> {
  if (!opts.robotDid || !opts.toOwner) {
    throw new RoboticsError('robotDid and toOwner are required');
  }
  const issued = opts.transferredAt ?? new Date();
  const seller = opts.fromOwner ?? currentOwnerSigner.getDid();
  const subject: Record<string, unknown> = {
    id: opts.robotDid,
    fromOwner: seller,
    toOwner: opts.toOwner,
  };
  if (opts.prevTransferId !== undefined) {
    subject.prevTransferId = opts.prevTransferId;
  }

  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    id: opts.credentialId ?? `urn:uuid:${crypto.randomUUID()}`,
    type: ['VerifiableCredential', OWNERSHIP_TRANSFER_TYPE],
    issuer: currentOwnerSigner.getDid(),
    validFrom: iso(issued),
    credentialSubject: subject,
  };
  return currentOwnerSigner.attachProof(credential);
}

export interface VerifyOwnershipTransferOptions {
  /** When given, the transfer must be for this robot. */
  robotDid?: string;
  now?: Date | string;
  /**
   * The owner the caller expects to have signed. With no key, a did:key owner
   * verifies under its own key only when this names it.
   */
  fromOwner?: string;
}

/**
 * Verify a transfer: the proof bound to the issuer, the issuer is the
 * fromOwner (only the current owner can transfer the robot), toOwner and the
 * robot id are non-empty, validFrom no later than now, and (when given) the
 * transfer is for `robotDid`. `ownerKeys` is a `{ownerDid: key}` source (or the
 * bare key of a did:key owner). Returns { ok, subject }.
 */
export function verifyOwnershipTransfer(
  credential: Record<string, unknown>,
  ownerKeys: Keys,
  opts: VerifyOwnershipTransferOptions = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const r = verifyBound(credential, ownerKeys, OWNERSHIP_TRANSFER_TYPE, 'from_required', opts.now, {
    issuerDid: opts.fromOwner ?? null,
  });
  if (!r.ok) return { ok: false };
  const s = r.subject;
  if (!nonEmpty(s.toOwner) || s.fromOwner !== r.issuer || !nonEmpty(s.id)) return { ok: false };
  if (opts.robotDid !== undefined && s.id !== opts.robotDid) return { ok: false };
  return { ok: true, subject: s };
}

export interface VerifyCustodyChainOptions {
  /** Required: the chain must be for this robot. */
  robotDid: string;
  /** Required: the first owner. Without it the chain proves nothing. */
  originOwner?: string;
  now?: Date | string;
}

/**
 * Verify an ordered list of transfer credentials forms a valid chain of custody
 * for `robotDid`: every link verifies under the owner who signed it (keys from
 * `publicKeys`), names the previous link's `id` as its `prevTransferId`, is
 * dated no earlier than the previous link, each toOwner is the next link's
 * fromOwner, and the first fromOwner is `originOwner`. `originOwner` is
 * required: anyone can sign a first transfer of any robot from themselves to
 * themselves, so a chain with no known starting owner is refused. Each link's
 * issuer is pinned (the origin, then each toOwner), so did:key owners verify
 * under their own keys even when `publicKeys` has no entry for them. Returns
 * { ok, currentOwner }.
 */
export function verifyCustodyChain(
  transfers: Array<Record<string, unknown>>,
  publicKeys: Keys,
  opts: VerifyCustodyChainOptions
): { ok: boolean; currentOwner?: string } {
  if (!opts || !nonEmpty(opts.robotDid) || !Array.isArray(transfers)) return { ok: false };
  if (!nonEmpty(opts.originOwner)) return { ok: false };
  let expectedFrom: string = opts.originOwner;
  let currentOwner: string | undefined = opts.originOwner;
  let prevId: string | null = null;
  let prevTime: bigint | null = null;
  for (let i = 0; i < transfers.length; i++) {
    const transfer = transfers[i];
    const { ok, subject } = verifyOwnershipTransfer(transfer, publicKeys, {
      robotDid: opts.robotDid,
      now: opts.now,
      fromOwner: expectedFrom,
    });
    if (!ok || subject === undefined) return { ok: false };
    if (subject.fromOwner !== expectedFrom) return { ok: false };
    const t = timeNs(transfer.validFrom);
    if (t === null || (prevTime !== null && t < prevTime)) return { ok: false };
    if (i > 0 && (prevId === null || subject.prevTransferId !== prevId)) return { ok: false };
    prevId = nonEmpty(transfer.id) ? transfer.id : null;
    prevTime = t;
    currentOwner = subject.toOwner as string;
    expectedFrom = currentOwner;
  }
  return { ok: true, currentOwner };
}

// ---------------------------------------------------------------------------
// Key rotation (key history)
// ---------------------------------------------------------------------------

export interface BuildKeyRotationOptions {
  robotDid: string;
  newKeyMultibase: string;
  reason?: string;
  rotatedAt?: Date;
}

/**
 * Build a key-rotation credential in which the robot's current (old) key
 * authorizes a new key. Signed by the old key, so anyone trusting the old key
 * can trust the new one.
 */
export async function buildKeyRotation(
  oldKeySigner: Signer,
  opts: BuildKeyRotationOptions
): Promise<Record<string, unknown>> {
  if (!opts.newKeyMultibase) {
    throw new RoboticsError('newKeyMultibase is required');
  }
  const issued = opts.rotatedAt ?? new Date();
  const subject: Record<string, unknown> = {
    id: opts.robotDid,
    previousKey: await oldKeySigner.getPublicKeyMultikey(),
    newKey: opts.newKeyMultibase,
  };
  if (opts.reason !== undefined) {
    subject.reason = opts.reason;
  }

  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', KEY_ROTATION_TYPE],
    issuer: opts.robotDid,
    validFrom: iso(issued),
    credentialSubject: subject,
  };
  return oldKeySigner.attachProof(credential);
}

function trustedKeyFor(keys: Keys, did: string): Uint8Array | null {
  let k: unknown = null;
  if (keys instanceof Uint8Array || keys instanceof crypto.KeyObject) k = keys;
  else if (typeof keys === 'function') k = keys(did);
  else if (keys && typeof keys === 'object') k = (keys as Record<string, unknown>)[did];
  if (k instanceof Uint8Array) return k.length === 32 ? k : null;
  if (k instanceof crypto.KeyObject) {
    try {
      return ed25519RawPublicKey(k);
    } catch {
      return null;
    }
  }
  return null;
}

export interface VerifyKeyRotationOptions {
  /** When given, the rotation must be for this robot. */
  robotDid?: string;
  now?: Date | string;
}

/**
 * Verify a key rotation: the robot's OLD key signed it, binding the new key.
 * The rotation is a self-attestation: the issuer must be the robot
 * (credentialSubject.id), previousKey must decode to exactly the key the
 * caller trusts as the robot's current key (`oldKeys`: a bare key, or a
 * `{robotDid: key}` source), the proof is checked under that key, and newKey
 * must decode and differ. Returns { ok, subject } with `newKey` the successor.
 */
export function verifyKeyRotation(
  credential: Record<string, unknown>,
  oldKeys: Keys,
  opts: VerifyKeyRotationOptions = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const issuer = issuerId(credential?.issuer);
  if (issuer === null) return { ok: false };
  const trusted = trustedKeyFor(oldKeys, issuer);
  if (!trusted) return { ok: false };
  const sub = (credential.credentialSubject ?? {}) as Record<string, unknown>;
  const prev = multikeyRaw(sub.previousKey);
  if (!prev || !Buffer.from(prev).equals(Buffer.from(trusted))) return { ok: false };
  const r = verifyBound(credential, { [issuer]: trusted }, KEY_ROTATION_TYPE, 'from_required', opts.now);
  if (!selfAttested(r)) return { ok: false };
  if (opts.robotDid !== undefined && opts.robotDid !== r.issuer) return { ok: false };
  const next = multikeyRaw(r.subject.newKey);
  if (!next || Buffer.from(next).equals(Buffer.from(trusted))) return { ok: false };
  return { ok: true, subject: r.subject };
}

/**
 * Verify an ordered list of key rotations forms one linear key history from
 * `originKeyMultibase`. Each rotation must be signed by the key it rotates
 * from, decoded from the multibase itself; every rotation is for the same
 * robot (`robotDid` when given, else the first rotation's robot) and dated no
 * earlier than the one before; a key that appears twice (a fork or a cycle) is
 * refused. Returns { ok, currentKey }.
 */
export function verifyKeyHistory(
  rotations: Array<Record<string, unknown>>,
  originKeyMultibase: string,
  opts: VerifyKeyRotationOptions = {}
): { ok: boolean; currentKey?: string } {
  const origin = multikeyRaw(originKeyMultibase);
  if (!origin) return { ok: false };
  let currentKey = originKeyMultibase;
  let currentRaw = origin;
  const seen = new Set<string>([Buffer.from(origin).toString('hex')]);
  let pinned = opts.robotDid;
  let prevTime: bigint | null = null;
  for (const rotation of rotations) {
    const { ok, subject } = verifyKeyRotation(rotation, currentRaw, { robotDid: pinned, now: opts.now });
    if (!ok || subject === undefined) return { ok: false };
    if (pinned === undefined) pinned = subject.id as string;
    const t = timeNs(rotation.validFrom);
    if (t === null || (prevTime !== null && t < prevTime)) return { ok: false };
    prevTime = t;
    const next = multikeyRaw(subject.newKey);
    if (!next || seen.has(Buffer.from(next).toString('hex'))) return { ok: false };
    seen.add(Buffer.from(next).toString('hex'));
    currentRaw = next;
    currentKey = subject.newKey as string;
  }
  return { ok: true, currentKey };
}

// ---------------------------------------------------------------------------
// Decommission (retirement)
// ---------------------------------------------------------------------------

export interface BuildDecommissionOptions {
  robotDid: string;
  reason: string;
  finalDisposition?: string;
  decommissionedAt?: Date;
  validSeconds?: number;
}

/**
 * Build a signed decommission credential retiring `robotDid`. After
 * decommissioning, a verifier should refuse to trust the robot. `signer` is the
 * owner or an authority; `finalDisposition` records the outcome (for example
 * recycled, destroyed, or transferred to parts).
 */
export async function buildDecommission(
  signer: Signer,
  opts: BuildDecommissionOptions
): Promise<Record<string, unknown>> {
  if (!opts.reason) {
    throw new RoboticsError('reason is required');
  }
  const issued = opts.decommissionedAt ?? new Date();
  const subject: Record<string, unknown> = {
    id: opts.robotDid,
    reason: opts.reason,
    decommissionedBy: signer.getDid(),
  };
  if (opts.finalDisposition !== undefined) {
    subject.finalDisposition = opts.finalDisposition;
  }

  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', DECOMMISSION_TYPE],
    issuer: signer.getDid(),
    validFrom: iso(issued),
    credentialSubject: subject,
  };
  if (opts.validSeconds !== undefined) {
    credential.validUntil = iso(new Date(issued.getTime() + lifetimeMs(opts.validSeconds)));
  }
  return signer.attachProof(credential);
}

export interface VerifyDecommissionOptions {
  trustedAuthorities?: Set<string>;
  /** When given, the retired robot must be this one. */
  robotDid?: string;
  now?: Date | string;
}

/**
 * Verify a decommission credential bound to its issuer, with decommissionedBy
 * (when present) equal to the issuer. When `trustedAuthorities` is supplied,
 * the issuer DID MUST be in it, so only an attested authority can retire the
 * robot. Returns { ok, subject }.
 */
export function verifyDecommission(
  credential: Record<string, unknown>,
  keys: Keys,
  opts: VerifyDecommissionOptions = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const r = verifyRoboticsCredential(credential, keys, DECOMMISSION_TYPE, {
    window: 'from_required',
    now: opts.now,
    trustedIssuers: opts.trustedAuthorities,
  });
  if (!r.ok) return { ok: false };
  if ('decommissionedBy' in r.subject && r.subject.decommissionedBy !== r.issuer) return { ok: false };
  if (opts.robotDid !== undefined && r.subject.id !== opts.robotDid) return { ok: false };
  return { ok: true, subject: r.subject };
}
