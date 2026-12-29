/**
 * Root of Trust for robot identity (TypeScript): bind a hardware-rooted robot to
 * a recognized manufacturer, anchored to one pinned Vouch Protocol root.
 *
 * The Root of Trust for Machine Identity lets a pinned Vouch root recognize
 * issuers, and a recognized issuer bind a subject DID to attributes, verified
 * offline against the one pinned root. This extends that to robots. A recognized
 * manufacturer (an issuer the root granted the `issueRobotIdentity` action)
 * issues an identity that binds a robot's DID and its hardware-rooted key to
 * attributes such as make, model, serial, and owner. The robot separately holds
 * a hardware-attested RobotIdentityCredential (vouch.robotics.identity) proving
 * its key is bound to a secure element.
 *
 * `verifyRobotIdentityChain` closes the loop: from one pinned root, a verifier
 * confirms both that the robot is a legitimate robot from a recognized
 * manufacturer (the authority chain) and that the key the manufacturer vouched
 * for is genuinely hardware-rooted (the secure-element attestation), and that the
 * two name the same robot and the same key. It follows the anchor-once model and
 * the reason-code style of the underlying root_of_trust.
 *
 * Mirrors `vouch/robotics/root_identity.py` with matching behavior and reason
 * codes.
 */

import * as crypto from 'crypto';

import { ed25519RawPublicKey } from '../data-integrity';
import { ACTION_ISSUE_ROBOT_IDENTITY, buildTrustCredential, walkChain } from '../root-of-trust';
import type { Signer } from '../signer';
import { refuseRenamed } from '../renamed';
import type { MldsaKeyMap } from '../mldsa-pins';

export { ACTION_ISSUE_ROBOT_IDENTITY };

/** Outcome of {@link verifyRobotIdentityChain}. */
export interface RobotIdentityChainResult {
  /**
   * True only if the authority chain verified against the pinned root AND the
   * vouched key is hardware-rooted for the same robot.
   */
  ok: boolean;
  /** Structured failure reason when `ok` is false, else undefined. */
  reason?: string;
  /** The robot the identity describes. */
  robotDid?: string;
  /** The recognized manufacturer that issued the identity. */
  issuerDid?: string;
  /** The pinned Vouch root the chain anchored to. */
  rootDid?: string;
  /** The identity attributes the manufacturer bound. */
  attributes?: Record<string, unknown>;
  /** True when the vouched key is secure-element-rooted. */
  hardwareRooted: boolean;
}

export interface BuildRobotIdentityCredentialOptions {
  /** The robot's DID (the subject of this credential). */
  robotDid: string;
  /** The robot's Ed25519 hardware-rooted key as a Multikey. */
  hardwareKeyMultibase: string;
  /** Identity attributes to bind (make, model, serial, owner, and so on). */
  attributes: Record<string, unknown>;
  /** Validity window. Defaults to one year. */
  validSeconds?: number;
  validFrom?: Date;
  created?: Date;
  /** Optional W3C `credentialStatus` entry for revocation. */
  credentialStatus?: Record<string, unknown>;
  credentialId?: string;
  /**
   * The public key of the robot's secure element as the manufacturer recorded
   * it. Bound as `hardwareRootKey`, it lets a verifier tell the robot's
   * hardware attestation comes from that exact hardware; without it the chain
   * verifies but is never hardware-rooted.
   */
  hardwareRootKeyMultibase?: string;
  /**
   * Sign with the manufacturer's ML-DSA key too (default true): two proofs,
   * Ed25519 and ML-DSA. `false` signs with the Ed25519 key alone.
   */
  postQuantum?: boolean;
}

export interface VerifyRobotIdentityChainOptions {
  /** The Vouch root DID the verifier pins. */
  trustedRoot: string;
  /** The robot's Ed25519 public key, used to check the hardware credential. */
  robotPublicKey: crypto.KeyObject;
  /** Optional Root of Trust credential to check for self-consistency. */
  rootCredential?: Record<string, unknown>;
  /** Allow network did:web resolution. Defaults false. */
  allowDidResolution?: boolean;
  /**
   * Keys you already hold: a map of DID -> public key (JWK JSON or Multikey),
   * so nothing is fetched for those DIDs. Use it for an issuer whose DID is
   * not a did:key. It goes together with `trustedRoot`, which names the one
   * root you trust. Python (`pinned_keys`), TypeScript and Go use this name.
   */
  pinnedKeys?: Record<string, string>;
  /** Allowed clock drift for temporal checks. */
  clockSkewSeconds?: number;
  /** Optional callback returning true if a credential is revoked. */
  isRevoked?: (credential: Record<string, unknown>) => boolean;
  /** The instant the robot's own credential is checked at (default: now). */
  now?: Date | string;
  /**
   * The root's and the manufacturer's credentials, and the robot's own
   * hardware credential, must carry their ML-DSA proof (default true).
   * `false` takes credentials signed with the Ed25519 key alone, unless the
   * issuer's ML-DSA key is pinned in `mldsaKeys`.
   */
  requirePostQuantum?: boolean;
  /**
   * The ML-DSA public keys you pinned, by DID (raw bytes or a "u" Multikey):
   * the root's, the manufacturer's and the robot's. A did:key names only its
   * Ed25519 key, so each issuer's ML-DSA key comes from here.
   */
  mldsaKeys?: MldsaKeyMap;
}

/**
 * Issue an authority robot identity: a recognized manufacturer binds `robotDid`,
 * its hardware-rooted key (`hardwareKeyMultibase`, the robot's Ed25519 key as a
 * Multikey), and identity `attributes` (make, model, serial, owner). The
 * manufacturer must be a recognized issuer for the `issueRobotIdentity` action.
 * The credential is an AgentIdentityCredential so the shared identity-chain
 * verification applies, with the hardware key and a robot marker carried in the
 * bound identity attributes. It is a different call from `mintRobotIdentity`,
 * where the robot signs for itself. By default it carries two proofs, the
 * manufacturer's Ed25519 proof and its ML-DSA proof; `postQuantum: false`
 * signs with the Ed25519 key alone.
 */
export async function buildRobotIdentityCredential(
  issuerSigner: Signer,
  opts: BuildRobotIdentityCredentialOptions
): Promise<Record<string, unknown>> {
  // The core binds the robot marker and the keys into the attributes, with
  // the reference's refusals, for any issuer DID the signer holds.
  return buildTrustCredential(issuerSigner, {
    kind: 'robotIdentity',
    robotDid: opts.robotDid,
    hardwareKeyMultibase: opts.hardwareKeyMultibase,
    hardwareRootKeyMultibase: opts.hardwareRootKeyMultibase,
    attributes: opts.attributes,
    validSeconds: opts.validSeconds,
    validFrom: opts.validFrom,
    created: opts.created,
    credentialStatus: opts.credentialStatus,
    credentialId: opts.credentialId,
    postQuantum: opts.postQuantum,
  });
}

/**
 * Verify a robot's identity against a single pinned Vouch root, confirming both
 * provenance and hardware-rooting.
 *
 * From `trustedRoot`, the pinned root DID:
 *
 * 1. The authority chain: the recognized manufacturer must be recognized by the
 *    pinned root for the `issueRobotIdentity` action, and the authority identity
 *    must be signed by that manufacturer (via the shared identity-chain walk;
 *    keys of issuers that are not did:key come from `pinnedKeys`).
 * 2. The vouched key: the authority identity must carry a hardware key.
 * 3. The robot credential: the robot's own RobotIdentityCredential must verify
 *    under `robotPublicKey` and its secure-element attestation, name the same
 *    robot, and its key must equal the key the manufacturer vouched for.
 * 4. The hardware root: when the manufacturer bound a `hardwareRootKey`, the
 *    attestation's hardware key must be exactly that key (else
 *    `hardware_root_mismatch`), and only then is `hardwareRooted` true.
 *
 * Post-quantum by default: the root's and the manufacturer's credentials,
 * and the robot's own hardware credential, need their ML-DSA proof, checked
 * with the ML-DSA key pinned for the issuer in `mldsaKeys` (see
 * `verifyIdentityChain`); `requirePostQuantum: false` takes Ed25519-only
 * credentials from issuers with no pinned ML-DSA key.
 *
 * Every rule runs in the Rust core (`rootOfTrustRules` `verifyRobotChain`);
 * returns a {@link RobotIdentityChainResult} with a reason code on any failure.
 *
 * @throws Error when `clockSkewSeconds` is not a whole number from 0 to 120.
 */
export async function verifyRobotIdentityChain(
  authorityIdentity: Record<string, unknown>,
  recognizedIssuerCredential: Record<string, unknown>,
  robotHardwareCredential: Record<string, unknown>,
  opts: VerifyRobotIdentityChainOptions
): Promise<RobotIdentityChainResult> {
  refuseRenamed(opts, { trustedRoots: 'pinnedKeys' });
  const pinnedKeys = opts.pinnedKeys;
  const raw = opts.robotPublicKey ? ed25519RawPublicKey(opts.robotPublicKey) : null;
  const now =
    opts.now instanceof Date ? opts.now.toISOString() : typeof opts.now === 'string' ? opts.now : undefined;
  const out = await walkChain(
    {
      op: 'verifyRobotChain',
      authorityIdentity,
      recognized: recognizedIssuerCredential,
      hardwareCredential: robotHardwareCredential,
      robotPublicKey: raw ? Buffer.from(raw).toString('base64') : '',
      trustedRoot: opts.trustedRoot ?? '',
      root: opts.rootCredential ?? null,
      clockSkewSeconds: opts.clockSkewSeconds ?? 30,
      now,
    },
    { recognized: recognizedIssuerCredential, identity: authorityIdentity },
    {
      pinnedKeys,
      isRevoked: opts.isRevoked,
      requirePostQuantum: opts.requirePostQuantum,
      mldsaKeys: opts.mldsaKeys,
    }
  );
  if (!out.ok) {
    return { ok: false, reason: out.reason ?? undefined, rootDid: opts.trustedRoot, hardwareRooted: false };
  }
  return {
    ok: true,
    robotDid: out.robotDid as string,
    issuerDid: out.issuerDid as string,
    rootDid: out.rootDid as string,
    attributes: out.attributes as Record<string, unknown>,
    hardwareRooted: out.hardwareRooted === true,
  };
}
