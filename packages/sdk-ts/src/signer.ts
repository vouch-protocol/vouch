/**
 * Vouch Protocol Signer (TypeScript).
 *
 * Issues Verifiable Credentials with W3C Data Integrity proofs
 * (eddsa-jcs-2022, Specification §3.1) via Signer.sign(). The post-quantum
 * hybrid profile (hybrid-eddsa-mldsa44-jcs-2026) is available via
 * Signer.signHybrid().
 */

import * as crypto from 'crypto';
import * as jose from 'jose';

import { capabilityView, nonExpansion } from './attenuation';
import {
  GrantDigestError,
  PARENT_NOT_PLAIN_JSON,
  chainCapability,
  checkGrantChain,
  grantDigest,
  isGrantIntent,
  parentGrants,
} from './grant-chain';
import { pyTruthy } from './pycompat';
import { tryParseProtocolTimeNs } from './timefmt';
import { buildProof } from './data-integrity';
import {
  buildDualProof,
  generateMLDSA44KeyPair,
  hybridVerificationMethodPair,
} from './data-integrity-hybrid';
import {
  decode as decodeMultikey,
  encodeEd25519Public,
  encodeMLDSA44Public,
} from './multikey';
import type {
  SignOptions,
  SignerConfig,
  JWKKey,
} from './types';
import {
  buildVouchCredential,
  type DelegationLink,
  type Intent,
  type VouchCredential,
} from './vc';
import { checkValidSeconds } from './lifetime';

// v1.7 removes the fixed delegation depth limit (was 5).

/**
 * Fit a child credential's window inside its parent grant's window. Throws if
 * the grant has no usable window or has expired.
 */
function clampToParentWindow(
  parent: VouchCredential,
  validFrom: Date | undefined,
  validSeconds: number
): [Date, number] {
  const pfNs = tryParseProtocolTimeNs(parent.validFrom);
  const puNs = tryParseProtocolTimeNs(parent.validUntil);
  if (pfNs === null || puNs === null) {
    throw new Error('Delegation refused: the parent grant has no validity window');
  }
  // Whole milliseconds: the start rounds up and the end rounds down, so the
  // child window stays inside the parent's at full precision.
  const pf = Number((pfNs + 999_999n) / 1_000_000n);
  const pu = Number(puNs / 1_000_000n);
  let start = (validFrom ?? new Date()).getTime();
  start = Math.max(start, pf);
  const remaining = Math.floor((pu - start) / 1000);
  if (remaining <= 0) {
    throw new Error('Delegation refused: the parent grant has expired');
  }
  return [new Date(start), Math.min(validSeconds, remaining)];
}

/**
 * Signer for creating Vouch credentials (modern) or Vouch-Tokens (legacy).
 *
 * @example
 * ```typescript
 * const signer = new Signer({ privateKey: privateKeyJwk, did });
 *
 * // Legacy JWS path (unchanged):
 * const token = await signer.sign({ action: 'read_database' });
 *
 * // Modern VC + Data Integrity:
 * const cred = await signer.sign({
 *  intent: {
 *   action: 'read_database',
 *   target: 'users_table',
 *   resource: 'https://api.example.com/v1/users',
 *  },
 * });
 * ```
 */
export class Signer {
  private did: string;
  private defaultExpiry: number;
  private keyPromise!: Promise<jose.KeyLike | Uint8Array>;
  private rawPrivateKeyPromise!: Promise<crypto.KeyObject>;
  private rawPublicKeyBytesPromise!: Promise<Uint8Array>;

  // Set for a backend Signer (fromBackend): the private key lives outside this
  // process and this callback produces the signature over the signing input.
  private signFunc?: (signingInput: Uint8Array) => Uint8Array;
  private backendPublicKeyJwk?: string;
  private backendPublicMultikey?: string;

  // Lazily-generated ML-DSA-44 keypair for the hybrid post-quantum profile
  // (Specification §13.2). Independent of any other PQ key the caller may
  // have configured for legacy paths.
  private mldsa44SecretKey?: Uint8Array;
  private mldsa44PublicKey?: Uint8Array;

  constructor(config: SignerConfig) {
    if (!config.privateKey) {
      throw new Error('privateKey is required');
    }
    if (!config.did) {
      throw new Error('did is required');
    }

    this.did = config.did;
    checkValidSeconds(config.defaultExpirySeconds);
    this.defaultExpiry = config.defaultExpirySeconds ?? 300;

    const jwk =
      typeof config.privateKey === 'string'
        ? (JSON.parse(config.privateKey) as JWKKey)
        : (config.privateKey as JWKKey);

    if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') {
      throw new Error('Key must be Ed25519 (OKP with crv Ed25519)');
    }

    // Legacy JWS path (jose KeyLike).
    this.keyPromise = jose.importJWK(jwk as jose.JWK, 'EdDSA');

    // Modern Data Integrity path. Use Node's KeyObject for raw Ed25519
    // signing of the Data Integrity signing input.
    const rawPriv = crypto.createPrivateKey({
      key: jwk as crypto.JsonWebKey,
      format: 'jwk',
    });
    this.rawPrivateKeyPromise = Promise.resolve(rawPriv);

    // Public-key raw bytes for Multikey export.
    this.rawPublicKeyBytesPromise = (async () => {
      if (jwk.x) {
        return base64UrlDecode(jwk.x);
      }
      // Fallback: derive from the already-built private key.
      const pub = crypto.createPublicKey(rawPriv);
      const pubJwk = pub.export({ format: 'jwk' }) as JWKKey;
      if (!pubJwk.x) {
        throw new Error(
          'Cannot derive Ed25519 public key bytes from private key'
        );
      }
      return base64UrlDecode(pubJwk.x);
    })();
  }

  /**
   * Build a Signer from a generated identity (the result of generateIdentity),
   * so you do not have to unpack privateKeyJwk and did by hand.
   */
  static fromKeypair(
    keypair: { privateKeyJwk: string; did: string | null },
    opts?: { defaultExpirySeconds?: number }
  ): Signer {
    if (!keypair.did) {
      throw new Error(
        'Signer.fromKeypair requires a keypair with a DID; generate it with a ' +
        "domain, e.g. generateIdentity('agent.example')"
      );
    }
    return new Signer({
      privateKey: keypair.privateKeyJwk,
      did: keypair.did,
      defaultExpirySeconds: opts?.defaultExpirySeconds,
    });
  }

  /**
   * Build a Signer whose Ed25519 private key lives outside this process.
   *
   * Instead of a private JWK you supply the agent's public key and a callback
   * `sign(signingInput) -> signature` that produces the Ed25519 signature over
   * the signing input. The raw key never enters this process, so it can live in an OS
   * secure element, a sidecar, a cloud KMS/HSM, or an MPC quorum. This Signer
   * issues Data Integrity credentials; the legacy JWS sign() and the hybrid
   * profile, which need the raw key, are not available.
   *
   * @param did The agent's DID.
   * @param publicKey The agent's public key as a JWK JSON string or a Multikey
   *          (z-prefixed) string.
   * @param sign Callback that signs the 64-byte Data Integrity signing input,
   *        returns the 64-byte Ed25519 signature.
   */
  static fromBackend(
    did: string,
    publicKey: string,
    sign: (digest: Uint8Array) => Uint8Array,
    opts?: { defaultExpirySeconds?: number }
  ): Signer {
    if (!did) throw new Error('Signer.fromBackend requires a did');
    if (!publicKey) throw new Error('Signer.fromBackend requires the public key');
    if (typeof sign !== 'function') {
      throw new Error('Signer.fromBackend requires a sign callback');
    }
    checkValidSeconds(opts?.defaultExpirySeconds);
    const s: Signer = Object.create(Signer.prototype);
    s.initBackend(did, publicKey, sign, opts?.defaultExpirySeconds ?? 300);
    return s;
  }

  private initBackend(
    did: string,
    publicKey: string,
    sign: (digest: Uint8Array) => Uint8Array,
    defaultExpiry: number
  ): void {
    this.did = did;
    this.defaultExpiry = defaultExpiry;
    this.signFunc = sign;
    const { jwk, multikey } = normalizePublicKey(publicKey);
    this.backendPublicKeyJwk = jwk;
    this.backendPublicMultikey = multikey;
  }

  /**
   * Get the DID associated with this signer.
   */
  getDid(): string {
    return this.did;
  }

  /**
   * Canonical verification method ID for this signer (Specification §5.5).
   */
  verificationMethodId(): string {
    return `${this.did}#key-1`;
  }

  /**
   * Public key in Multikey format (z-prefixed base58btc, with the
   * Ed25519 multicodec prefix). Used in modern DID Documents per
   * Specification §4.3.
   */
  async getPublicKeyMultikey(): Promise<string> {
    if (this.backendPublicMultikey) return this.backendPublicMultikey;
    const raw = await this.rawPublicKeyBytesPromise;
    return encodeEd25519Public(raw);
  }

  /**
   * Attach an eddsa-jcs-2022 Data Integrity proof to a pre-built credential.
   *
   * For custom credential types (for example robotics credentials) that the
   * caller assembles by hand rather than from an intent. Mirrors the signing
   * step of `sign`. Returns the credential with its `proof` set.
   */
  async attachProof(
    credential: Record<string, unknown>,
    opts?: { created?: Date }
  ): Promise<Record<string, unknown>> {
    const signOpts = await this.proofSignOptions();
    const proof = buildProof(credential, {
      ...signOpts,
      created: opts?.created,
    });
    return { ...credential, proof };
  }

  /**
   * Attach a post-quantum proof SET to a pre-built credential: an
   * `eddsa-jcs-2022` proof and an `mldsa44-jcs-2024` proof, each standing on
   * its own. The post-quantum counterpart to `attachProof`, for custom
   * credential types the caller assembles by hand. Any existing proof is
   * replaced. Lazily generates the ML-DSA-44 keypair.
   *
   * The verification methods default to the signer's #key-1 (Ed25519) and the
   * parallel #key-2 slot (ML-DSA-44); pass them explicitly to bind the proofs
   * to a different subject, for example a robot credential whose issuer is not
   * the signer's DID.
   */
  async attachProofHybrid(
    credential: Record<string, unknown>,
    opts?: {
      created?: Date;
      ed25519VerificationMethod?: string;
      mldsa44VerificationMethod?: string;
    }
  ): Promise<Record<string, unknown>> {
    this.ensureMldsa44KeyPair();
    const ed25519PrivateKey = await this.rawPrivateKeyPromise;
    const pair = hybridVerificationMethodPair(this.verificationMethodId());
    const proof = buildDualProof(credential, {
      ed25519PrivateKey,
      mldsa44SecretKey: this.mldsa44SecretKey!,
      ed25519VerificationMethod: opts?.ed25519VerificationMethod ?? pair.ed25519,
      mldsa44VerificationMethod: opts?.mldsa44VerificationMethod ?? pair.mldsa44,
      created: opts?.created,
    });
    const base: Record<string, unknown> = { ...credential };
    delete base.proof;
    return { ...base, proof };
  }

  /**
   * Get the public key in JWK format (for DID Documents).
   */
  async getPublicKeyJwk(): Promise<string> {
    if (this.backendPublicKeyJwk) return this.backendPublicKeyJwk;
    const key = await this.keyPromise;
    const publicJwk = await jose.exportJWK(key);
    delete (publicJwk as { d?: string }).d;
    return JSON.stringify(publicJwk);
  }

  // ------------------------------------------------------------------
  // Modern path: VC + Data Integrity (eddsa-jcs-2022).
  // ------------------------------------------------------------------

  /**
   * Issue a Verifiable Credential with a Data Integrity proof.
   *
   * Implements the v1.0 issuance path per Specification §5 and §7.1.
   * Returns a credential dict that can be JSON-serialized and transmitted
   * in an HTTP body or header.
   */
  async sign(opts: SignOptions): Promise<VouchCredential> {
    const intent = mergeIntent(opts);
    let chain: DelegationLink[] | undefined = opts.delegationChain;
    let parentDigest: string | undefined;
    checkValidSeconds(opts.validSeconds);
    let validSeconds = opts.validSeconds ?? this.defaultExpiry;
    let validFrom = opts.validFrom;
    if (opts.parentCredential !== undefined && opts.parentCredential !== null) {
      [chain, parentDigest, validFrom, validSeconds] = this.delegationFromParent(
        opts.parentCredential,
        intent,
        validFrom,
        validSeconds
      );
    }

    const credential = buildVouchCredential({
      issuerDid: this.did,
      intent,
      validSeconds,
      reputationScore: opts.reputationScore,
      delegationChain: chain,
      credentialId: opts.credentialId,
      validFrom,
      parentGrantDigest: parentDigest,
    });

    const proof = buildProof(
      credential as unknown as Record<string, unknown>,
      await this.proofSignOptions()
    );
    credential.proof = proof;
    return credential;
  }

  /**
   * Build the signing options for buildProof: the raw key if this Signer holds
   * it, otherwise the backend sign callback.
   */
  private async proofSignOptions(): Promise<{
    privateKey?: crypto.KeyObject;
    sign?: (digest: Uint8Array) => Uint8Array;
    verificationMethod: string;
  }> {
    if (this.signFunc) {
      return { sign: this.signFunc, verificationMethod: this.verificationMethodId() };
    }
    const privateKey = await this.rawPrivateKeyPromise;
    return { privateKey, verificationMethod: this.verificationMethodId() };
  }

  /**
   * JSON-serialized form of `sign` for HTTP transport.
   */
  async signJson(opts: SignOptions): Promise<string> {
    const cred = await this.sign(opts);
    return JSON.stringify(cred);
  }

  /**
   * Issue a Vouch Credential under the post-quantum profile
   * (Specification §13.2). The credential carries a `proof` SET: one
   * `eddsa-jcs-2022` proof and one `mldsa44-jcs-2024` proof, each computed
   * over the same unsecured document with its own proof configuration.
   * Verification REQUIRES both to validate, and a verifier that understands
   * only one of the two cryptosuites can still check that proof.
   *
   * Note: this profile produces credentials roughly 2.5 KB larger than
   * the eddsa-jcs-2022 default. Callers using this profile SHOULD
   * transmit credentials in the HTTP request body.
   */
  async signHybrid(opts: SignOptions): Promise<VouchCredential> {
    if (this.signFunc) {
      throw new Error(
        'signHybrid is not supported for a backend Signer (fromBackend); ' +
        'use the eddsa-jcs-2022 path or hold the key locally'
      );
    }
    const intent = mergeIntent(opts);
    let chain: DelegationLink[] | undefined = opts.delegationChain;
    let parentDigest: string | undefined;
    checkValidSeconds(opts.validSeconds);
    let validSeconds = opts.validSeconds ?? this.defaultExpiry;
    let validFrom = opts.validFrom;
    if (opts.parentCredential !== undefined && opts.parentCredential !== null) {
      [chain, parentDigest, validFrom, validSeconds] = this.delegationFromParent(
        opts.parentCredential,
        intent,
        validFrom,
        validSeconds
      );
    }

    const credential = buildVouchCredential({
      issuerDid: this.did,
      intent,
      validSeconds,
      reputationScore: opts.reputationScore,
      delegationChain: chain,
      credentialId: opts.credentialId,
      validFrom,
      parentGrantDigest: parentDigest,
    });

    this.ensureMldsa44KeyPair();
    const ed25519PrivateKey = await this.rawPrivateKeyPromise;
    const pair = hybridVerificationMethodPair(this.verificationMethodId());
    credential.proof = buildDualProof(
      credential as unknown as Record<string, unknown>,
      {
        ed25519PrivateKey,
        mldsa44SecretKey: this.mldsa44SecretKey!,
        ed25519VerificationMethod: pair.ed25519,
        mldsa44VerificationMethod: pair.mldsa44,
      }
    );
    return credential;
  }

  /**
   * Return the ML-DSA-44 public key bytes (1312 bytes). Used by callers
   * that want to publish a second Multikey verification method in the
   * DID Document for hybrid verification.
   */
  publicKeyMLDSA44(): Uint8Array {
    this.ensureMldsa44KeyPair();
    return this.mldsa44PublicKey!;
  }

  /**
   * ML-DSA-44 public key encoded as a Multikey string
   * (z-prefixed base58btc, with the ML-DSA-44 multicodec prefix).
   */
  publicKeyMLDSA44Multikey(): string {
    return encodeMLDSA44Public(this.publicKeyMLDSA44());
  }

  private ensureMldsa44KeyPair(): void {
    if (this.mldsa44SecretKey && this.mldsa44PublicKey) return;
    const kp = generateMLDSA44KeyPair();
    this.mldsa44SecretKey = kp.secretKey;
    this.mldsa44PublicKey = kp.publicKey;
  }

  /**
   * What signing under `parentCredential` adds to a new credential:
   * [delegation links, parent grant digest, validFrom, validSeconds].
   *
   * A new grant (its intent names a delegatee) is a bare sub-grant: no links,
   * and the digest of its direct parent grant. Anything else gets one link per
   * grant of the chain and no digest. Either way the window is clamped to the
   * direct parent grant, which sits inside every grant above it (the chain
   * check refuses a grant that outlives, or starts before, a grant above it).
   *
   * A parent grant with no JCS form (a NaN or infinite number, a lone
   * surrogate, or a type JSON cannot carry) has no digest, so a sub-grant
   * cannot name it: "Delegation refused: the parent grant is not plain JSON,
   * so it has no digest".
   */
  private delegationFromParent(
    parentCredential: unknown,
    intent: Intent,
    validFrom: Date | undefined,
    validSeconds: number
  ): [DelegationLink[] | undefined, string | undefined, Date, number] {
    try {
      const links = this.extendDelegationChainFromParent(parentCredential, intent);
      const directParent = links[links.length - 1].parentCredential as unknown as VouchCredential;
      // A child never outlives, or starts before, the grant it acts under (the
      // time dimension of the non-expansion rule).
      const [from, seconds] = clampToParentWindow(directParent, validFrom, validSeconds);
      if (isGrantIntent(intent)) return [undefined, grantDigest(directParent), from, seconds];
      return [links, undefined, from, seconds];
    } catch (e) {
      // The digest error names only the kind of value; the refusal says what
      // the signer was handed, and keeps no cause.
      if (e instanceof GrantDigestError) throw new Error(PARENT_NOT_PLAIN_JSON);
      throw e;
    }
  }

  /** The delegation links for signing under `parentCredential` (see `delegationLinks`). */
  private extendDelegationChainFromParent(
    parentCredential: unknown,
    currentIntent: Intent
  ): DelegationLink[] {
    return delegationLinks(parentCredential, currentIntent, this.did);
  }
}

/**
 * Check `parentCredential` and build the delegation links for
 * `currentIntent` signed under it by `agentDid`.
 *
 * This is the step `Signer.sign` runs with `parentCredential`, public for an
 * agent that holds no key in this process (its key sits in the sidecar, a
 * KMS or another program) and needs the links for whatever signs for it.
 * The checks and refusal texts are the ones signing gives. For a sub-grant
 * (an intent that names a delegatee) signing attaches no links; it names the
 * parent grant by digest instead (see `grantChain`).
 *
 * Implements Specification §9.2 link structure and the non-expansion rule
 * (§9.3): the new step may not broaden the chain on any dimension.
 *
 * The parent is a signed grant that names this signer as its `delegatee` (a
 * root grant, or an older grant that embeds its chain), or a grant chain: a
 * list of grants, root first, whose last grant names this signer. Each link
 * embeds its grant (`parentCredential`) so a verifier can check the grant's
 * signature, the linkage, and narrowing from the credential alone.
 *
 * @throws Error the parent is unsigned, names no delegatee or a different
 *   one, is a grant that names a parent grant without its ancestors, is a
 *   chain whose grants do not follow on from each other, are not bound to
 *   each other, are not issued by a DID string, or widen on any dimension
 *   (time included) from one grant to the next, embeds an older nested link
 *   that names another issuer or subject than its grant, or the child would
 *   broaden it on any dimension (`checkGrantChain`).
 * @throws TypeError the parent is neither a grant nor a grant chain.
 */
export function delegationLinks(
  parentCredential: unknown,
  currentIntent: Intent,
  agentDid: string
): DelegationLink[] {
  const grants = parentGrants(parentCredential);
  const parentObj = grants[grants.length - 1];
  const parentSubject = parentObj.credentialSubject;
  const parentIntent =
    parentSubject && typeof parentSubject === 'object' && !Array.isArray(parentSubject)
      ? (parentSubject as Record<string, unknown>).intent
      : undefined;
  if (!parentIntent || typeof parentIntent !== 'object' || Array.isArray(parentIntent)) {
    throw new Error('Delegation refused: the parent grant carries no intent object');
  }
  const parentFields = parentIntent as Record<string, unknown>;

  // v1.7 removes the fixed depth limit; cost is a verifier-side budget.
  // Resource first, so the long-standing error message is unchanged.
  const parentResource = parentFields.resource ?? '';
  const childResource = currentIntent.resource ?? '';
  if (
    typeof parentResource === 'string' &&
    typeof childResource === 'string' &&
    parentResource &&
    childResource &&
    !isSubResource(childResource, parentResource)
  ) {
    throw new Error(
      'Delegation violates resource-narrowing rule: child resource ' +
      `${JSON.stringify(childResource)} is not a sub-resource of parent ` +
      `${JSON.stringify(parentResource)}`
    );
  }

  const proof = parentObj.proof;
  if (!pyTruthy(parentObj.issuer) || proof === null || typeof proof !== 'object') {
    throw new Error('Delegation refused: the parent grant is not a signed credential');
  }
  const delegatee = parentFields.delegatee;
  if (!pyTruthy(delegatee)) {
    throw new Error(
      "Delegation refused: the parent grant names no delegatee; issue it with the delegatee's DID"
    );
  }
  if (delegatee !== agentDid) {
    throw new Error(
      `Delegation refused: the parent grant names delegatee ${JSON.stringify(delegatee)}, ` +
        `not this signer ${JSON.stringify(agentDid)}`
    );
  }

  // The chain from its link fields: every grant signed by a DID, each
  // delegatee the next grant's issuer, every grant bound to the one before
  // it and no broader than it. The links are deep copies.
  const links = checkGrantChain(grants, currentIntent);

  const dimension = nonExpansion(
    chainCapability(grants, false),
    capabilityView({ credentialSubject: { intent: currentIntent } }, false)
  );
  if (dimension !== null) {
    throw new Error(
      'Delegation violates the non-expansion rule: the child is broader than the parent ' +
        `grant on ${JSON.stringify(dimension)}`
    );
  }
  return links as unknown as DelegationLink[];
}

/**
 * Generate a new Ed25519 keypair for Vouch signing.
 *
 * @param domain - Optional domain for did:web generation
 * @returns Object containing privateKey, publicKey, and optional did
 */
export async function generateIdentity(domain?: string): Promise<{
  privateKeyJwk: string;
  publicKeyJwk: string;
  publicKeyMultikey: string;
  did: string | null;
}> {
  const { publicKey, privateKey } = await jose.generateKeyPair('EdDSA', {
    crv: 'Ed25519',
  });

  const privateJwk = await jose.exportJWK(privateKey);
  const publicJwk = await jose.exportJWK(publicKey);

  const xRaw = base64UrlDecode(publicJwk.x as string);

  return {
    privateKeyJwk: JSON.stringify(privateJwk),
    publicKeyJwk: JSON.stringify(publicJwk),
    publicKeyMultikey: encodeEd25519Public(xRaw),
    did: domain ? `did:web:${domain}` : null,
  };
}

/**
 * Generate a new Ed25519 identity whose DID is a did:key.
 *
 * A did:key carries its public key in the identifier, so it verifies offline
 * with nothing to host. The result works with {@link Signer.fromKeypair},
 * {@link sign}, and as an entry of a guard's `trustedDids`:
 * ```typescript
 * const me = await generateDidKeyIdentity();
 * const signer = Signer.fromKeypair(me);
 * const guarded = requireSigned(handler, { trustedDids: [me.did] });
 * ```
 *
 * @returns The DID (`did:key:` followed by the public Multikey), the private
 *   key as a JWK JSON string, and the public key as a JWK and as a Multikey.
 */
export async function generateDidKeyIdentity(): Promise<{
  did: string;
  privateKeyJwk: string;
  publicKeyJwk: string;
  publicKeyMultikey: string;
}> {
  const keys = await generateIdentity();
  return { ...keys, did: `did:key:${keys.publicKeyMultikey}` };
}

/**
 * Sign an intent as a Vouch Credential in one line, no Signer to construct.
 *
 * The sending-side counterpart to {@link verify}:
 * ```typescript
 * const keys = await generateIdentity('agent.example');
 * const signed = await sign(keys, {
 *   action: 'read', target: 'did:web:files', resource: 'https://files/x',
 * });
 * ```
 */
export async function sign(
  keypair: { privateKeyJwk: string; did: string | null },
  opts: SignOptions
): Promise<VouchCredential> {
  return Signer.fromKeypair(keypair).sign(opts);
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/** Combine a dict intent with the named action/target/resource shortcuts. */
function mergeIntent(opts: SignOptions): Intent {
  const merged: Record<string, unknown> = { ...(opts.intent ?? {}) };
  if (opts.action !== undefined) merged.action = opts.action;
  if (opts.target !== undefined) merged.target = opts.target;
  if (opts.resource !== undefined) merged.resource = opts.resource;
  return merged as Intent;
}

/** Accept a JWK JSON string or a Multikey (z...) string, return both forms. */
function normalizePublicKey(publicKey: string): { jwk: string; multikey: string } {
  if (publicKey.startsWith('z')) {
    const { algorithm, rawKey } = decodeMultikey(publicKey);
    if (algorithm !== 'Ed25519') {
      throw new Error(`Expected an Ed25519 public key, got ${algorithm}`);
    }
    const jwk = JSON.stringify({
      kty: 'OKP',
      crv: 'Ed25519',
      x: base64UrlEncode(rawKey),
    });
    return { jwk, multikey: publicKey };
  }
  const parsed = JSON.parse(publicKey) as JWKKey;
  if (parsed.kty !== 'OKP' || parsed.crv !== 'Ed25519' || !parsed.x) {
    throw new Error('Public key JWK must be an Ed25519 key (OKP, crv Ed25519)');
  }
  const raw = base64UrlDecode(parsed.x);
  return { jwk: publicKey, multikey: encodeEd25519Public(raw) };
}

function base64UrlDecode(s: string): Uint8Array {
  const padded = s
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(s.length + ((4 - (s.length % 4)) % 4), '=');
  return new Uint8Array(Buffer.from(padded, 'base64'));
}

function base64UrlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function isSubResource(child: string, parent: string): boolean {
  if (child === parent) return true;
  const trimmed = parent.replace(/\/+$/, '');
  return child.startsWith(trimmed + '/');
}
