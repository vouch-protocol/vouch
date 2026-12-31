/**
 * Revocation for robot credentials (TypeScript).
 *
 * Mirrors `vouch/robotics/revocation.py`. Robot identity, provenance, and
 * capability credentials need the same two-level revocation the rest of Vouch
 * already provides, applied to physical machines:
 *
 *   - Whole-DID kill (key compromise): a robot whose identity key is leaked or
 *     whose hardware is captured is revoked at the DID level through the same
 *     revocation path Vouch already uses for agents. A robot DID is an ordinary
 *     DID, so the existing distribution mechanism applies unchanged. The Python
 *     SDK re-exports a `RevocationRegistry` here for discoverability; the
 *     TypeScript SDK does not ship a registry class, so whole-DID kill reuses the
 *     existing revocation path rather than a robotics-specific wrapper.
 *
 *   - Surgical per-credential revocation: a single capability grant, a
 *     superseded provenance attestation, or one identity credential is retired
 *     without killing the robot's whole identity, by carrying a
 *     BitstringStatusList entry. This module adds the ergonomics for putting that
 *     entry on any robot credential and checking it, over the existing
 *     `status-list` primitives.
 *
 * The fleet-scale operation of these (SLA'd propagation, dashboards, cross-fleet
 * aggregation) is a service concern layered on top; the formats and the verifier
 * here are the open, free protocol surface.
 */

import type { Signer } from '../signer';
import { coreMessage } from '../core';
import { STATUS_PURPOSE_REVOCATION, StatusListError, type StatusPurpose } from '../status-list';

import { RoboticsError } from './identity';
import { defined, isoSeconds, keyMap, nowArg, rcall, signedBuild, wrapAs } from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
import type { Keys } from './verify';

// Re-export the status-list primitives a robot fleet uses for surgical
// per-credential revocation, matching the Python module's surface.
export {
  StatusListError,
  buildStatusListCredential,
  buildStatusListEntry,
} from '../status-list';

export interface AttachCredentialStatusOptions extends PostQuantumSigning {
  statusListCredential: string;
  statusListIndex: number;
  statusPurpose?: StatusPurpose;
  entryId?: string;
}

/**
 * Add a BitstringStatusListEntry to `credential` and re-sign it, so the proof
 * covers the new status (laid out by the core, signed by `signer`).
 */
export async function attachCredentialStatus(
  credential: Record<string, unknown>,
  signer: Signer,
  opts: AttachCredentialStatusOptions
): Promise<Record<string, unknown>> {
  return signedBuild(
    'attach_credential_status',
    signer,
    {
      credential,
      params: defined({
        statusListCredential: opts.statusListCredential,
        statusListIndex: opts.statusListIndex,
        statusPurpose: opts.statusPurpose ?? STATUS_PURPOSE_REVOCATION,
        entryId: opts.entryId,
        created: isoSeconds(new Date()),
      }),
    },
    wrapAs(StatusListError),
    opts.postQuantum
  );
}

export interface CheckCredentialStatusOptions extends PostQuantumCheck {
  statusPurpose?: StatusPurpose;
  keys?: Keys;
  now?: Date | string;
}

/**
 * True when the status list marks `credential` for the purpose. The list must
 * be the one an entry references and come from the credential's issuer; with
 * `keys`, its own signature must verify. A mismatch throws RoboticsError. The
 * rules run in the core.
 *
 * This reads the bit. It checks the list's own signature only when `keys` is
 * given. {@link checkRobotCredentialStatus} always checks it.
 */
export function checkCredentialStatus(
  credential: Record<string, unknown>,
  statusListCredential: Record<string, unknown>,
  opts: CheckCredentialStatusOptions = {}
): boolean {
  let r: { result: boolean };
  try {
    r = rcall('check_credential_status_signed', {
      ...pqRule(opts),
      params: defined({
        credential,
        statusList: statusListCredential,
        statusPurpose: opts.statusPurpose ?? STATUS_PURPOSE_REVOCATION,
        publicKeys:
          opts.keys !== undefined ? (keyMap(opts.keys, [statusListCredential]) ?? {}) : undefined,
        now: opts.keys !== undefined ? nowArg(opts.now) : undefined,
      }),
    });
  } catch (e) {
    throw new RoboticsError(coreMessage(e));
  }
  return r.result === true;
}

/** Options for {@link checkRobotCredentialStatus}: `keys` is required. */
export interface CheckRobotCredentialStatusOptions extends PostQuantumCheck {
  /** Which bit to read (revocation by default). */
  statusPurpose?: StatusPurpose;
  /** The key of the list's issuer: a `{did: key}` map, a resolver, or the bare key of a did:key issuer. */
  keys: NonNullable<Keys>;
  /** The verifier's clock for the list's proof dates (default: now). */
  now?: Date | string;
}

/** The refusal when the signed status check is given no key source. */
export const KEYS_NEEDED =
  "checkRobotCredentialStatus always checks the status list's signature: give keys, the keys of the list's issuer";

/**
 * True when the status list marks `credential` for the purpose, after
 * checking the list's own signature.
 *
 * This is {@link checkCredentialStatus} with the signature check always on.
 * Use it when the list came from somewhere you do not control. Every Vouch
 * Protocol SDK has this function under the same name.
 *
 * False when the credential has no status entry for the purpose, or when
 * every matching bit is clear. A list that no entry references, a list from
 * another issuer, and a list whose signature does not verify all throw
 * RoboticsError. The rules run in the core.
 *
 * @throws TypeError `opts.keys` is missing.
 *
 * @example
 * ```ts
 * import { Signer, StatusList, attachCredentialStatus, buildPhysicalScopeCredential, buildStatusListCredential, checkRobotCredentialStatus, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const fleet = await generateDidKeyIdentity();
 * const owner = Signer.fromKeypair(fleet);
 * const list = new StatusList({ statusListId: 'https://fleet.example/status/1' });
 * const scope = await buildPhysicalScopeCredential(owner, { subjectDid: 'did:web:arm-7.fleet.example', maxForceN: 50 });
 * const credential = await attachCredentialStatus(scope, owner, {
 *   statusListCredential: list.statusListId,
 *   statusListIndex: 0,
 * });
 * list.revoke(0);
 * const published = await owner.attachProofSet(buildStatusListCredential({ issuerDid: fleet.did, statusList: list }));
 * // The list's own signatures are checked with the keys of its issuer.
 * const mldsaKeys = { [fleet.did]: owner.publicKeyMLDSA() };
 * console.log(checkRobotCredentialStatus(credential, published, { keys: fleet.publicKeyMultikey, mldsaKeys })); // true
 * ```
 */
export function checkRobotCredentialStatus(
  credential: Record<string, unknown>,
  statusListCredential: Record<string, unknown>,
  opts: CheckRobotCredentialStatusOptions
): boolean {
  if (opts === undefined || opts === null || opts.keys === undefined || opts.keys === null) {
    throw new TypeError(KEYS_NEEDED);
  }
  return checkCredentialStatus(credential, statusListCredential, {
    statusPurpose: opts.statusPurpose,
    keys: opts.keys,
    now: opts.now,
    mldsaKeys: opts.mldsaKeys,
    requirePostQuantum: opts.requirePostQuantum,
  });
}
