/**
 * Hardware-rooted robot identity (TypeScript), Phase 5.1.
 *
 * Mirrors `vouch/robotics/identity.py` with byte-identical output. A
 * RobotIdentityCredential is an eddsa-jcs-2022 VC whose subject carries the
 * robot's make, model, and serial, a lifecycle history, and a `hardwareRoot`
 * block. The hardware root signs a binding over (robot DID, robot key), so the
 * software identity key is provably bound to a specific piece of hardware.
 * Verification checks both the credential proof (robot key) and the hardware
 * attestation (root key). Cross-language interop with the Python module is
 * REQUIRED: both produce byte-identical canonical bytes and verify each other.
 */

import * as crypto from 'crypto';

import { newEd25519PrivateKey } from '../ed25519-key';
import { canonicalize } from '../jcs';
import { encodeEd25519Public } from '../multikey';
import type { Signer } from '../signer';

import { coreMessage } from '../core';
import { defined, keyArgs, nowArg, rverify, signedBuild } from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
import type { Keys } from './verify';
import { lifetimeMs } from '../lifetime';

export const VC_CONTEXT_V2 = 'https://www.w3.org/ns/credentials/v2';
export const VOUCH_CONTEXT_V1 = 'https://vouch-protocol.com/contexts/v1';
export const ROBOT_IDENTITY_TYPE = 'RobotIdentityCredential';

export class RoboticsError extends Error {}

// Node needs DER-wrapped keys; raw Ed25519 keys get these fixed prefixes.
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function privKeyFromSeed(seed: Uint8Array): crypto.KeyObject {
  if (seed.length !== 32) throw new RoboticsError('Ed25519 seed must be 32 bytes');
  return crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, Buffer.from(seed)]),
    format: 'der',
    type: 'pkcs8',
  });
}

function rawPublicOf(key: crypto.KeyObject): Uint8Array {
  const jwk = key.export({ format: 'jwk' }) as { x?: string };
  if (!jwk.x) throw new RoboticsError('cannot extract Ed25519 public key bytes');
  return new Uint8Array(Buffer.from(jwk.x, 'base64url'));
}

function mb64(b: Uint8Array): string {
  return 'u' + Buffer.from(b).toString('base64url');
}

/** Canonical bytes the hardware root signs to bind the identity key. */
function bindingBytes(robotDid: string, robotKeyMultibase: string): Uint8Array {
  return canonicalize({ key: robotKeyMultibase, robotDid });
}

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

// ---------------------------------------------------------------------------
// Hardware root of trust
// ---------------------------------------------------------------------------

export interface HardwareRootOfTrust {
  readonly kind: string;
  publicKeyRaw(): Uint8Array;
  sign(data: Uint8Array): Uint8Array;
  publicKeyMultibase(): string;
}

/**
 * Reference root of trust backed by a local Ed25519 key. Stands in for a TPM or
 * secure element in development and tests. NOT a hardware root: a real
 * deployment MUST use a hardware-backed implementation.
 */
export class SoftwareRootOfTrust implements HardwareRootOfTrust {
  readonly kind: string;
  private sk: crypto.KeyObject;
  private pkRaw: Uint8Array;

  constructor(seed?: Uint8Array, kind = 'Software') {
    this.sk = seed ? privKeyFromSeed(seed) : newEd25519PrivateKey();
    this.pkRaw = rawPublicOf(crypto.createPublicKey(this.sk));
    this.kind = kind;
  }

  publicKeyRaw(): Uint8Array {
    return this.pkRaw;
  }

  sign(data: Uint8Array): Uint8Array {
    return new Uint8Array(crypto.sign(null, Buffer.from(data), this.sk));
  }

  publicKeyMultibase(): string {
    return encodeEd25519Public(this.pkRaw);
  }
}

// ---------------------------------------------------------------------------
// Mint and verify
// ---------------------------------------------------------------------------

export interface MintRobotIdentityOptions extends PostQuantumSigning {
  make: string;
  model: string;
  serial: string;
  owner?: string;
  lifecycle?: Array<Record<string, unknown>>;
  validSeconds?: number;
  validFrom?: Date;
}

/**
 * Mint a hardware-attested RobotIdentityCredential. The robot self-issues with
 * its Vouch key (`robotSigner`); the hardware root signs a binding over the
 * robot DID and key, embedded as `hardwareRoot.attestation`.
 */
export async function mintRobotIdentity(
  robotSigner: Signer,
  root: HardwareRootOfTrust,
  opts: MintRobotIdentityOptions
): Promise<Record<string, unknown>> {
  const robotDid = robotSigner.getDid();
  const robotKeyMb = await robotSigner.getPublicKeyMultikey();
  const attestation = root.sign(bindingBytes(robotDid, robotKeyMb));
  const issued = opts.validFrom ?? new Date();
  return signedBuild(
    'mint_robot_identity',
    robotSigner,
    {
      params: defined({
        robotDid,
        make: opts.make,
        model: opts.model,
        serial: opts.serial,
        owner: opts.owner,
        rootKind: root.kind,
        rootPublicMultibase: root.publicKeyMultibase(),
        attestation: mb64(attestation),
        lifecycle: opts.lifecycle,
        validFrom: iso(issued),
        validUntil:
          opts.validSeconds !== undefined ? iso(new Date(issued.getTime() + lifetimeMs(opts.validSeconds))) : undefined,
      }),
    },
    (e) => new RoboticsError(coreMessage(e)),
    opts.postQuantum
  );
}

/**
 * Verify a RobotIdentityCredential: the proof bound to the robot as issuer
 * (which must also be credentialSubject.id), validFrom present and the window
 * current at `now`, AND the hardware-root attestation binding the robot key to
 * the hardware. `robotKeys` is a `{robotDid: key}` source (or, for a did:key
 * robot, the bare key). When `hardwareRootKey` is given, the credential's
 * hardware-root key must be exactly that key. The rules run in the core.
 */
export function verifyRobotIdentity(
  credential: Record<string, unknown>,
  robotKeys: Keys,
  opts: { hardwareRootKey?: Uint8Array; now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const k = keyArgs(credential, robotKeys);
  if (!k) return { ok: false };
  let hardwareRootMb: string | undefined;
  if (opts.hardwareRootKey !== undefined) {
    if (!(opts.hardwareRootKey instanceof Uint8Array) || opts.hardwareRootKey.length !== 32) return { ok: false };
    hardwareRootMb = encodeEd25519Public(opts.hardwareRootKey);
  }
  const subject = rverify('verify_robot_identity', {
    ...pqRule(opts),
    credential,
    robotPub: k.publicKey,
    issuerDid: k.issuerDid,
    hardwareRootMb,
    now: nowArg(opts.now),
  });
  return subject ? { ok: true, subject } : { ok: false };
}

/** Build a lifecycle history entry. */
export function lifecycleEvent(
  event: string,
  opts: { actor?: string; details?: Record<string, unknown>; timestamp?: Date } = {}
): Record<string, unknown> {
  const entry: Record<string, unknown> = {
    event,
    timestamp: iso(opts.timestamp ?? new Date()),
  };
  if (opts.actor !== undefined) entry.actor = opts.actor;
  if (opts.details !== undefined) entry.details = opts.details;
  return entry;
}
