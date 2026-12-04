/**
 * Vouch Protocol Signer (TypeScript).
 *
 * Issues Verifiable Credentials with W3C Data Integrity proofs
 * (eddsa-jcs-2022, Specification §3.1) via Signer.sign(). The post-quantum
 * profile (a proof set of eddsa-jcs-2022 and mldsa44-jcs-2024) is available
 * via Signer.signHybrid().
 *
 * The credential is built by the Rust core (`./core`), the same code as every
 * other Vouch Protocol SDK: the intent checks, the lifetime, signing under a
 * parent grant or grant chain (the delegation links, or a sub-grant's parent
 * digest, and the window clamped to the parent grant), and the refusals.
 * This module holds the key: it signs the core's signing input in process,
 * or hands it to a backend that keeps the key elsewhere.
 */

import * as crypto from 'crypto';
import * as jose from 'jose';

import { core, coreMessage, toJsonText } from './core';
import { buildProof } from './data-integrity';
import {
  buildDualProof,
  generateMLDSA44KeyPair,
  hybridVerificationMethodPair,
} from './data-integrity-hybrid';
import { PARENT_NOT_PLAIN_JSON } from './grant-chain';
import {
  b58encode,
  decode as decodeMultikey,
  encodeEd25519Public,
  encodeMLDSA44Public,
} from './multikey';
import type {
  SignOptions,
  SignerConfig,
  JWKKey,
} from './types';
import type { DelegationLink, Intent, VouchCredential } from './vc';
import { checkValidSeconds } from './lifetime';

/** A time as a protocol time (milliseconds kept; the core reads it to the microsecond). */
function protocolTime(d: Date): string {
  if (!(d instanceof Date) || Number.isNaN(d.getTime())) throw new TypeError('validFrom must be a valid Date');
  return d.toISOString();
}

/**
 * Ask the core to issue, or to prepare a credential for signing. Its
 * refusal is an Error with the reference's words.
 */
function issue(request: Record<string, unknown>): Record<string, unknown> {
  let text: string;
  try {
    text = core().issueCredential(JSON.stringify(request));
  } catch (error) {
    throw refusal(error);
  }
  return JSON.parse(text) as Record<string, unknown>;
}

/** The core's refusal as the reference raises it: a parent of the wrong kind is a TypeError. */
function refusal(error: unknown): Error {
  const message = coreMessage(error).replace(/^json error: /, '');
  return message.startsWith('parent_credential must be') ? new TypeError(message) : new Error(message);
}

/** A parent grant or grant chain as plain JSON (it must have a JCS form to be named). */
function plainParent(parent: unknown): unknown {
  try {
    return JSON.parse(toJsonText(parent));
  } catch {
    throw new Error(PARENT_NOT_PLAIN_JSON);
  }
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
    if (!this.signFunc) {
      // The key is here: the core signs with it, as the reference signs.
      return issue({ ...this.issueRequest(opts), ed25519Seed: await this.seed() }) as unknown as VouchCredential;
    }
    // The key is elsewhere: the core prepares, the backend signs.
    const prepared = issue({ ...this.issueRequest(opts), prepare: true });
    const input = new Uint8Array(Buffer.from(prepared.signingInput as string, 'base64'));
    const signature = this.signFunc
      ? this.signFunc(input)
      : new Uint8Array(crypto.sign(null, input, await this.rawPrivateKeyPromise));
    const proof = { ...(prepared.proof as Record<string, unknown>), proofValue: 'z' + b58encode(signature) };
    return { ...(prepared.credential as Record<string, unknown>), proof } as unknown as VouchCredential;
  }

  /** The Ed25519 seed (base64) of a Signer that holds its key. */
  private async seed(): Promise<string> {
    const jwk = (await this.rawPrivateKeyPromise).export({ format: 'jwk' }) as { d?: string };
    if (!jwk.d) throw new Error('this Signer holds no Ed25519 private key');
    return Buffer.from(jwk.d, 'base64url').toString('base64');
  }

  /** The core's issuance request for `opts` (no key in it). */
  private issueRequest(opts: SignOptions): Record<string, unknown> {
    checkValidSeconds(opts.validSeconds);
    const request: Record<string, unknown> = {
      issuer: this.did,
      intent: mergeIntent(opts),
      now: protocolTime(new Date()),
      validSeconds: opts.validSeconds ?? this.defaultExpiry,
      verificationMethod: this.verificationMethodId(),
    };
    if (opts.validFrom !== undefined) request.validFrom = protocolTime(opts.validFrom);
    if (opts.reputationScore !== undefined) request.reputationScore = opts.reputationScore;
    if (opts.credentialId !== undefined) request.credentialId = opts.credentialId;
    if (opts.delegationChain !== undefined) request.delegationChain = opts.delegationChain;
    if (opts.parentCredential !== undefined && opts.parentCredential !== null) {
      request.parentCredential = plainParent(opts.parentCredential);
    }
    return request;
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
    this.ensureMldsa44KeyPair();
    return issue({
      ...this.issueRequest(opts),
      ed25519Seed: await this.seed(),
      postQuantum: true,
      mldsa44SecretKey: Buffer.from(this.mldsa44SecretKey!).toString('base64'),
      mldsa44PublicKey: Buffer.from(this.mldsa44PublicKey!).toString('base64'),
    }) as unknown as VouchCredential;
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
  let text: string;
  try {
    text = core().delegationLinks(
      JSON.stringify({ parentCredential: plainParent(parentCredential), intent: currentIntent, signerDid: agentDid })
    );
  } catch (error) {
    throw refusal(error);
  }
  return JSON.parse(text) as DelegationLink[];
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
