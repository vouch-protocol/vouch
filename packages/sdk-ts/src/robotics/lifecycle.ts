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
import type { Signer } from '../signer';

import { RoboticsError } from './identity';
import {
  b64,
  defined,
  isoSeconds,
  keyArgs,
  keyMap,
  nowArg,
  paramsVerify,
  rcall,
  rverify,
  signedBuild,
  untilOf,
  wrapAs,
} from './core-bridge';
import { type Keys, PinnedIssuer, issuerId, issuerSet, noKeySource } from './verify';

export const OWNERSHIP_TRANSFER_TYPE = 'RobotOwnershipTransferCredential';
export const KEY_ROTATION_TYPE = 'RobotKeyRotationCredential';
export const DECOMMISSION_TYPE = 'RobotDecommissionCredential';

function nonEmpty(v: unknown): v is string {
  return typeof v === 'string' && v.length > 0;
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

/** Build a signed OwnershipTransfer from the current owner (laid out by the core). */
export async function buildOwnershipTransfer(
  currentOwnerSigner: Signer,
  opts: BuildOwnershipTransferOptions
): Promise<Record<string, unknown>> {
  return signedBuild(
    'build_ownership_transfer',
    currentOwnerSigner,
    {
      params: defined({
        issuerDid: currentOwnerSigner.getDid(),
        robotDid: opts.robotDid,
        toOwner: opts.toOwner,
        fromOwner: opts.fromOwner,
        prevTransferId: opts.prevTransferId,
        credentialId: opts.credentialId ?? `urn:uuid:${crypto.randomUUID()}`,
        validFrom: isoSeconds(opts.transferredAt ?? new Date()),
      }),
    },
    wrapAs(RoboticsError)
  );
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
 * Verify an OwnershipTransfer: self-signed by the owner giving the robot up
 * (`fromOwner` is the issuer), validFrom present and current at `now`, a
 * non-empty new owner and robot, and (when given) the expected robot and
 * signer. The rules run in the core.
 */
export function verifyOwnershipTransfer(
  credential: Record<string, unknown>,
  ownerKeys: Keys,
  opts: VerifyOwnershipTransferOptions = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const k =
    opts.fromOwner !== undefined && noKeySource(ownerKeys) && !(ownerKeys instanceof PinnedIssuer)
      ? { issuerDid: opts.fromOwner }
      : keyArgs(credential, ownerKeys);
  if (!k) return { ok: false };
  if (opts.fromOwner !== undefined && issuerId(credential?.issuer) !== opts.fromOwner) return { ok: false };
  const subject = rverify('verify_ownership_transfer', {
    credential,
    publicKey: k.publicKey,
    issuerDid: k.issuerDid,
    robotDid: opts.robotDid,
    now: nowArg(opts.now),
  });
  return subject ? { ok: true, subject } : { ok: false };
}

export interface BuildCustodyHeadOptions {
  robotDid: string;
  /** The `toOwner` of the newest transfer the robot accepted, or the origin owner before any transfer. */
  owner: string;
  /** The `id` of that newest transfer (none before any). */
  headTransferId?: string;
  /** A verifier's challenge to echo, so the answer can't be replayed. */
  challenge?: string;
  attestedAt?: Date;
}

/**
 * Build a RobotCustodyHead: the robot signs who owns it now and which transfer
 * it follows. Signed by the robot. A former owner no longer holds the robot, so
 * it can't get a fresh head that names itself after a sale. Laid out by the core.
 *
 * @example
 * ```ts
 * import { Signer, generateIdentity, buildOwnershipTransfer, buildCustodyHead, verifyCustodyChain } from '@vouch-protocol-official/sdk';
 *
 * const car = Signer.fromKeypair(await generateIdentity('car-17.fleet.example'));
 * const fleet = Signer.fromKeypair(await generateIdentity('fleet.example'));
 * const buyer = Signer.fromKeypair(await generateIdentity('buyer.example'));
 * const sale = await buildOwnershipTransfer(fleet, { robotDid: car.getDid(), toOwner: buyer.getDid() });
 * const head = await buildCustodyHead(car, {
 *   robotDid: car.getDid(),
 *   owner: buyer.getDid(),
 *   headTransferId: sale.id as string,
 *   challenge: 'check-381',
 * });
 * const keys = { [fleet.getDid()]: await fleet.getPublicKeyMultikey(), [car.getDid()]: await car.getPublicKeyMultikey() };
 * const res = verifyCustodyChain([sale], keys, {
 *   robotDid: car.getDid(),
 *   originOwner: fleet.getDid(),
 *   custodyHead: head,
 *   challenge: 'check-381',
 * });
 * if (!res.ok || res.currentOwner !== buyer.getDid()) throw new Error('custody not confirmed');
 * ```
 */
export async function buildCustodyHead(
  robotSigner: Signer,
  opts: BuildCustodyHeadOptions
): Promise<Record<string, unknown>> {
  if (!nonEmpty(opts.robotDid) || !nonEmpty(opts.owner)) {
    throw new RoboticsError('robotDid and owner are required');
  }
  return signedBuild(
    'build_custody_head',
    robotSigner,
    {
      params: defined({
        robotDid: opts.robotDid,
        owner: opts.owner,
        headTransferId: opts.headTransferId,
        challenge: opts.challenge,
        attestedAt: opts.attestedAt ? isoSeconds(opts.attestedAt) : undefined,
      }),
    },
    wrapAs(RoboticsError)
  );
}

export interface VerifyCustodyChainOptions {
  /** Required: the chain must be for this robot. */
  robotDid: string;
  /** Required: the first owner. Without it the chain proves nothing. */
  originOwner?: string;
  /**
   * The robot's own signed head. It must name the last transfer and its
   * `toOwner`, verify under the robot's key (in `publicKeys`, or a did:key
   * robot's own), and be fresh. Without it the result is not ok, unless
   * `historyOnly` is set.
   */
  custodyHead?: Record<string, unknown>;
  /** A challenge the head must carry. */
  challenge?: string;
  /** How old the head may be (one day by default). */
  maxAgeSeconds?: number;
  /** Check the links alone, for an audit of past sales. No current owner is named. */
  historyOnly?: boolean;
  now?: Date | string;
}

/**
 * Verify a robot's chain of custody from `originOwner`: each transfer verifies,
 * is signed by the owner before it, names the previous transfer and is dated
 * no earlier. The robot's `custodyHead` must confirm the end of the chain.
 * Returns `currentOwner` (set only when the head confirmed it) and `lastOwner`
 * (the last link's `toOwner`). The rules run in the core.
 */
export function verifyCustodyChain(
  transfers: Array<Record<string, unknown>>,
  publicKeys: Keys,
  opts: VerifyCustodyChainOptions
): { ok: boolean; currentOwner?: string; lastOwner?: string } {
  if (!opts || !nonEmpty(opts.robotDid) || !Array.isArray(transfers)) return { ok: false };
  if (!nonEmpty(opts.originOwner)) return { ok: false };
  if (opts.custodyHead !== undefined && (typeof opts.custodyHead !== 'object' || opts.custodyHead === null)) {
    return { ok: false };
  }
  try {
    const signed = opts.custodyHead ? [...transfers, opts.custodyHead] : transfers;
    const r = rcall<{ ok: boolean; currentOwner: string | null; lastOwner: string | null }>(
      'verify_custody_chain',
      {
        params: defined({
          transfers,
          publicKeys: keyMap(publicKeys, signed, [opts.originOwner]),
          robotDid: opts.robotDid,
          originOwner: opts.originOwner,
          custodyHead: opts.custodyHead,
          challenge: opts.challenge,
          maxAgeSeconds: opts.maxAgeSeconds,
          historyOnly: opts.historyOnly,
          now: nowArg(opts.now),
        }),
      }
    );
    if (!r.ok) return { ok: false };
    return {
      ok: true,
      currentOwner: r.currentOwner ?? undefined,
      lastOwner: r.lastOwner ?? undefined,
    };
  } catch {
    return { ok: false };
  }
}

// The names every Vouch Protocol SDK shares for who owns a robot. "Custody"
// also names who holds a task (custody.ts) and which relay carries a data
// bundle (dtn.ts), so these say "ownership". Each is the same function under
// a second name: both give the same answer.

/** {@link buildCustodyHead} by its shared name: the robot signs who owns it now. */
export const buildOwnershipHead = buildCustodyHead;

/** Options for {@link buildOwnershipHead}: the same type as {@link BuildCustodyHeadOptions}. */
export type BuildOwnershipHeadOptions = BuildCustodyHeadOptions;

/** {@link verifyCustodyChain} by its shared name: who owns the robot now, and the sales before. */
export const verifyOwnershipChain = verifyCustodyChain;

/** Options for {@link verifyOwnershipChain}: the same type as {@link VerifyCustodyChainOptions}. */
export type VerifyOwnershipChainOptions = VerifyCustodyChainOptions;

// ---------------------------------------------------------------------------
// Key rotation (key history)
// ---------------------------------------------------------------------------

export interface BuildKeyRotationOptions {
  robotDid: string;
  newKeyMultibase: string;
  reason?: string;
  rotatedAt?: Date;
}

/** Build a KeyRotation signed with the robot's old key, naming the new key (laid out by the core). */
export async function buildKeyRotation(
  oldKeySigner: Signer,
  opts: BuildKeyRotationOptions
): Promise<Record<string, unknown>> {
  return signedBuild(
    'build_key_rotation',
    oldKeySigner,
    {
      params: defined({
        robotDid: opts.robotDid,
        newKey: opts.newKeyMultibase,
        reason: opts.reason,
        validFrom: isoSeconds(opts.rotatedAt ?? new Date()),
      }),
    },
    wrapAs(RoboticsError)
  );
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
 * Verify a KeyRotation: signed with the robot's current (old) key, which the
 * caller trusts, naming that key as `previousKey` and a different `newKey`;
 * self-attested, validFrom present and current at `now`. The rules run in the
 * core.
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
  const subject = rverify('verify_key_rotation', {
    credential,
    oldPublicKey: b64(trusted),
    robotDid: opts.robotDid,
    now: nowArg(opts.now),
  });
  return subject ? { ok: true, subject } : { ok: false };
}

/**
 * Verify a robot's key history from `originKeyMultibase`: each rotation is
 * signed by the key before it, about the same robot, dated no earlier, and
 * never returns to an earlier key. Returns the current key. The rules run in
 * the core.
 */
export function verifyKeyHistory(
  rotations: Array<Record<string, unknown>>,
  originKeyMultibase: string,
  opts: VerifyKeyRotationOptions = {}
): { ok: boolean; currentKey?: string } {
  if (!Array.isArray(rotations) || typeof originKeyMultibase !== 'string') return { ok: false };
  try {
    const r = rcall<{ ok: boolean; currentKey: string | null }>('verify_key_history', {
      params: defined({ rotations, originKey: originKeyMultibase, robotDid: opts.robotDid, now: nowArg(opts.now) }),
    });
    return r.ok ? { ok: true, currentKey: r.currentKey ?? undefined } : { ok: false };
  } catch {
    return { ok: false };
  }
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

/** Build a signed DecommissionCredential (laid out by the core). */
export async function buildDecommission(
  signer: Signer,
  opts: BuildDecommissionOptions
): Promise<Record<string, unknown>> {
  const issued = opts.decommissionedAt ?? new Date();
  return signedBuild(
    'build_decommission',
    signer,
    {
      params: defined({
        issuerDid: signer.getDid(),
        robotDid: opts.robotDid,
        reason: opts.reason,
        finalDisposition: opts.finalDisposition,
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError)
  );
}

export interface VerifyDecommissionOptions {
  trustedAuthorities?: Set<string>;
  /** When given, the retired robot must be this one. */
  robotDid?: string;
  now?: Date | string;
}

/**
 * Verify a DecommissionCredential: the proof bound to the issuing authority,
 * validFrom present and current at `now`, `decommissionedBy` (when present)
 * equal to the issuer, the issuer in `trustedAuthorities` when given, and (when
 * given) the robot. The rules run in the core.
 */
export function verifyDecommission(
  credential: Record<string, unknown>,
  keys: Keys,
  opts: VerifyDecommissionOptions = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  let trusted: string[] | undefined;
  if (opts.trustedAuthorities !== undefined && opts.trustedAuthorities !== null) {
    const t = issuerSet(opts.trustedAuthorities);
    if (t === null) return { ok: false };
    trusted = [...t];
  }
  const subject = paramsVerify(
    'verify_decommission_params',
    credential,
    keys,
    { trustedAuthorities: trusted, robotDid: opts.robotDid },
    opts.now
  );
  return subject ? { ok: true, subject } : { ok: false };
}
