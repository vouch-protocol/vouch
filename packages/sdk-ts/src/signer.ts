/**
 * Vouch Protocol Signer (TypeScript).
 *
 * Issues Verifiable Credentials with W3C Data Integrity proofs via
 * Signer.sign(). By default the credential carries a proof set: an
 * eddsa-jcs-2022 proof (Ed25519) and an ML-DSA proof (mldsa44-jcs-2024, or
 * mldsa65-jcs-2024 for an ML-DSA-65 key), plus an SLH-DSA proof when the
 * signer holds that key. `postQuantum: false` signs with Ed25519 alone.
 * Signer.signPostQuantum() picks the post-quantum proofs by name.
 *
 * The credential is built by the Rust core (`./core`), the same code as every
 * other Vouch Protocol SDK: the intent checks, the lifetime, signing under a
 * parent grant or grant chain (the delegation links, or a sub-grant's parent
 * digest, and the window clamped to the parent grant), and the refusals.
 * This module holds the key: it signs the core's signing input in process,
 * or hands it to a backend that keeps the key elsewhere.
 */

import { hideFields, inspectCustom, printed } from './printed';
import * as crypto from 'crypto';
import { newEd25519KeyPair } from './ed25519-key';
import { mldsaKeysMatch } from './mldsa-check';
import * as jose from 'jose';

import { core, coreMessage, toJsonText, WholeNumberError } from './core';
import { buildProof, signerVerificationMethod } from './data-integrity';
import {
  buildProofSet,
  generateMLDSAKeyPair,
  hybridVerificationMethodPair,
  getMlDsa,
  mldsaLevelOfPublic,
  mldsaLevelOfSecret,
  mldsaLevelOfSuite,
  mldsaSuiteOfPublic,
  slhdsa128PublicKey,
  slhdsa128VerificationMethodFor,
  MLDSA44_CRYPTOSUITE_ID,
  MLDSA65_CRYPTOSUITE_ID,
  MLDSA87_CRYPTOSUITE_ID,
  SLHDSA128_CRYPTOSUITE_ID,
} from './data-integrity-hybrid';
import { PARENT_NOT_PLAIN_JSON } from './grant-chain';
import { parseKeyJson } from './key-json';
import { isMlDsaAlgorithm, MLDSA_KEY_ID, SLHDSA128, type StoredKey } from './keystore';
import { grantFor } from './operator-grant';
import { knownGrantKeys, sayUnchecked } from './parent-check';
import {
  b58encode,
  decode as decodeMultikey,
  encodeEd25519Public,
  encodeMLDSAPublic,
  encodeSLHDSA128Public,
} from './multikey';
import { POST_QUANTUM_DEFAULTS, signsPostQuantum } from './pq-defaults';
import { MLDSA_RENAMED, refuseRenamed } from './renamed';
import type {
  SignOptions,
  SignerConfig,
  JWKKey,
} from './types';
import type { DelegationLink, Intent, VouchCredential } from './vc';
import { checkValidSeconds } from './lifetime';
import {
  ACTION_STAND_IN,
  ATTR_ACTION,
  ATTR_CREDENTIAL_ID,
  ATTR_DELEGATEE,
  ATTR_DID,
  ATTR_PROOF,
  observe,
  proofSuite,
  showableAction,
  showableText,
  telemetryEnabled,
} from './telemetry';

// The fields that hold a private key or what signs with one.
const SIGNER_SECRETS = [
  'keyPromise',
  'rawPrivateKeyPromise',
  'signFunc',
  'mldsaSecretKey',
  'slhdsa128SecretKey',
] as const;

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
  // A value with no JSON form (a number that is not finite, for one) is
  // refused here, never written as null.
  const body = toJsonText(request);
  let text: string;
  try {
    text = core().issueCredential(body);
  } catch (error) {
    throw refusal(error);
  }
  return JSON.parse(text) as Record<string, unknown>;
}

/** The core's refusal as the reference raises it: a parent of the wrong kind is a TypeError. */
function refusal(error: unknown): Error {
  // core-wasm 4.4.0 puts "json error: " in front; removable once sdk-ts needs core-wasm 4.4.1 or later.
  const message = coreMessage(error).replace(/^json error: /, '');
  return message.startsWith('parent_credential must be') ? new TypeError(message) : new Error(message);
}

/** A parent grant or grant chain as plain JSON (it must have a JCS form to be named). */
function plainParent(parent: unknown): unknown {
  try {
    return JSON.parse(toJsonText(parent));
  } catch (error) {
    // A whole number outside the 64-bit range: the core's own message.
    if (error instanceof WholeNumberError) throw error;
    throw new Error(PARENT_NOT_PLAIN_JSON);
  }
}

/**
 * Why a signer with no post-quantum key cannot sign with one, and what to do
 * (the reference's text, in this SDK's words).
 */
export function noPostQuantumKeyMessage(did: string): string {
  return (
    `${did} holds no post-quantum key, so it cannot sign with one. Add one with ` +
    '`vouch init --add-post-quantum-key`, or sign with postQuantum: false.'
  );
}

/**
 * Signers whose refusal, when they hold no ML-DSA key, says something more
 * specific than {@link noPostQuantumKeyMessage}. Each is mapped to what it
 * calls: it throws, and says how to add one.
 */
const noKeyOfItsOwn = new WeakMap<Signer, () => never>();

/**
 * Have `signer` call `refuse` when it would sign post-quantum without an
 * ML-DSA key. An AgentIdentity does this, so that its refusal names the
 * identity's own way to add one. Not part of the public API.
 */
export function makesNoKeyOfItsOwn(signer: Signer, refuse: () => never): void {
  noKeyOfItsOwn.set(signer, refuse);
}

/** The post-quantum keys among an identity's further keys, as a Signer takes them. */
function postQuantumKeysOf(
  rows: readonly StoredKey[] | undefined,
): Pick<SignerConfig, 'mldsaKey' | 'slhdsa128SecretKey'> {
  const held = (alg: string) => rows?.find((row) => row.alg === alg && row.privateKey instanceof Uint8Array);
  const mlDsa = rows?.find((row) => isMlDsaAlgorithm(row.alg) && row.privateKey instanceof Uint8Array);
  return {
    mldsaKey: mlDsa && { publicKey: decodeMultikey(mlDsa.publicKey).rawKey, secretKey: mlDsa.privateKey },
    slhdsa128SecretKey: held(SLHDSA128)?.privateKey,
  };
}

/**
 * Signs credentials with one identity's Ed25519 key and, by default, its
 * ML-DSA key too. Most code uses {@link AgentIdentity} or
 * {@link sign} instead, which build a Signer for you.
 *
 * @example
 * ```ts
 * import { Signer, generateIdentity } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateIdentity('agent.example.com');
 * const signer = Signer.fromKeypair(keys);
 * const credential = await signer.sign({
 *   intent: { action: 'read', target: 'inbox', resource: 'mail/inbox' },
 * });
 * console.log(credential.issuer); // did:web:agent.example.com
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

  // The identity's ML-DSA key (of any level), for the post-quantum proof
  // (Specification §13.2). A key is never made up on the spot: no verifier
  // could know it.
  private mldsaSecretKey?: Uint8Array;
  private mldsaPublicKey?: Uint8Array;

  // The identity's SLH-DSA-SHA2-128s key (the #key-3 slot), when it has one.
  private slhdsa128SecretKey?: Uint8Array;
  private slhdsa128PublicKeyBytes?: Uint8Array;

  constructor(config: SignerConfig) {
    if (!config.privateKey) {
      throw new Error('privateKey is required');
    }
    if (!config.did) {
      throw new Error('did is required');
    }

    refuseRenamed(config, MLDSA_RENAMED);
    this.did = config.did;
    if (config.mldsaKey !== undefined) {
      const { publicKey, secretKey } = config.mldsaKey;
      if (
        !(publicKey instanceof Uint8Array) ||
        !(secretKey instanceof Uint8Array) ||
        !mldsaKeysMatch(publicKey, secretKey)
      ) {
        throw new Error(
          'mldsaKey must be an ML-DSA public key (ML-DSA-44 or ML-DSA-65) and the secret key that belongs to it'
        );
      }
      // An ML-DSA-87 key signs only while that suite is switched on.
      if (mldsaLevelOfPublic(publicKey) === 87) mldsaLevelOfSuite(MLDSA87_CRYPTOSUITE_ID);
      this.mldsaPublicKey = Uint8Array.from(publicKey);
      this.mldsaSecretKey = Uint8Array.from(secretKey);
    }
    checkValidSeconds(config.defaultExpirySeconds);
    this.defaultExpiry = config.defaultExpirySeconds ?? 300;
    if (config.slhdsa128SecretKey !== undefined) {
      // The core checks the key holds the public key that belongs to it.
      this.slhdsa128PublicKeyBytes = slhdsa128PublicKey(config.slhdsa128SecretKey);
      this.slhdsa128SecretKey = new Uint8Array(config.slhdsa128SecretKey);
    }

    const jwk =
      typeof config.privateKey === 'string'
        ? (parseKeyJson(config.privateKey) as JWKKey)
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
    hideFields(this, SIGNER_SECRETS);
  }

  /**
   * Build a Signer from a generated identity (the result of generateIdentity),
   * so you do not have to unpack privateKeyJwk and did by hand. An identity a
   * key store loaded brings its saved post-quantum keys along.
   */
  static fromKeypair(
    keypair: { privateKeyJwk: string; did: string | null; additionalKeys?: StoredKey[] },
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
      ...postQuantumKeysOf(keypair.additionalKeys),
    });
  }

  /**
   * Build a Signer whose Ed25519 private key lives outside this process.
   *
   * Instead of a private JWK you supply the agent's public key and a callback
   * `sign(signingInput) -> signature` that produces the Ed25519 signature over
   * the signing input. The raw key never enters this process, so it can live in an OS
   * secure element, a sidecar, a cloud KMS/HSM, or an MPC quorum. This Signer
   * signs with the Ed25519 key alone, so it signs only with `postQuantum: false`.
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
    hideFields(this, SIGNER_SECRETS);
  }

  /**
   * Get the DID associated with this signer.
   */
  getDid(): string {
    return this.did;
  }

  /** The DID, for JSON.stringify. No secret key. */
  toJSON(): { did: string } {
    return { did: this.did };
  }

  /** What console.log and util.inspect show: the DID and no secret key. */
  [inspectCustom](): string {
    return printed('Signer', { did: this.did });
  }

  /**
   * The verification method ID this signer's Ed25519 proofs name
   * (Specification §5.5): `did:key:<mb>#<mb>` for a did:key, with the key
   * value as the fragment; `<did>#key-1` for any other DID.
   */
  verificationMethodId(): string {
    return signerVerificationMethod(this.did);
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
   * `eddsa-jcs-2022` proof (Ed25519) and an ML-DSA proof of the key's level
   * (`mldsa44-jcs-2024` or `mldsa65-jcs-2024`), and an `slhdsa128-jcs-2024`
   * proof (SLH-DSA) when this signer holds an SLH-DSA key, each standing on
   * its own. The post-quantum counterpart to `attachProof`, for custom
   * credential types the caller assembles by hand. Any existing proof is
   * replaced. `suites` chooses the post-quantum proofs by name, as
   * `postQuantumSuites` does for signPostQuantum.
   *
   * The verification methods default to the signer's Ed25519 method and the
   * parallel #key-2 slot (ML-DSA); pass them explicitly to bind the proofs
   * to a different subject, for example a robot credential whose issuer is not
   * the signer's DID.
   */
  async attachProofSet(
    credential: Record<string, unknown>,
    opts?: {
      created?: Date;
      ed25519VerificationMethod?: string;
      mldsaVerificationMethod?: string;
      slhdsa128VerificationMethod?: string;
      suites?: string[];
    }
  ): Promise<Record<string, unknown>> {
    refuseRenamed(opts, MLDSA_RENAMED);
    if (this.signFunc) throw new Error(this.keyHeldElsewhere());
    const chosen = this.postQuantumSuites(opts?.suites);
    const withMl = chosen.some(isMlDsaSuite);
    const withSlh = chosen.includes(SLHDSA128_CRYPTOSUITE_ID);
    const ed25519PrivateKey = await this.rawPrivateKeyPromise;
    const pair = hybridVerificationMethodPair(this.verificationMethodId());
    const proof = buildProofSet(credential, {
      ed25519PrivateKey,
      mldsaSecretKey: withMl ? this.mldsaSecretKey! : undefined,
      slhdsa128SecretKey: withSlh ? this.slhdsa128SecretKey! : undefined,
      ed25519VerificationMethod: opts?.ed25519VerificationMethod ?? pair.ed25519,
      mldsaVerificationMethod: opts?.mldsaVerificationMethod ?? pair.mldsa,
      slhdsa128VerificationMethod:
        opts?.slhdsa128VerificationMethod ??
        slhdsa128VerificationMethodFor(opts?.ed25519VerificationMethod ?? pair.ed25519),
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
   * Issue a Verifiable Credential with Data Integrity proofs.
   *
   * By default (`postQuantum` left out or true) the credential carries a
   * proof set: the Ed25519 proof, the ML-DSA proof of the key this signer
   * holds, and the SLH-DSA proof when it holds that key too
   * ({@link Signer.signPostQuantum}). A signer with no ML-DSA key refuses
   * and says how to add one. `postQuantum: false` signs with the Ed25519
   * key alone: one `proof` object (eddsa-jcs-2022).
   *
   * Implements the v1.0 issuance path per Specification §5 and §7.1.
   * Returns a credential dict that can be JSON-serialized and transmitted
   * in an HTTP body or header.
   *
   * @throws Error the post-quantum proof is asked for and this signer holds
   *   no ML-DSA key, or its key is held elsewhere (`fromBackend`).
   */
  async sign(opts: SignOptions): Promise<VouchCredential> {
    if (signsPostQuantum(opts?.postQuantum)) return this.observed(opts, () => this.signPostQuantumCore(opts));
    if (opts.postQuantumSuites !== undefined) {
      throw new Error('postQuantumSuites chooses post-quantum proofs; leave postQuantum true with it');
    }
    return this.observed(opts, () => this.signCore(opts));
  }

  /**
   * Run one issuance inside a `vouch.sign` (or, for a grant, `vouch.delegate`)
   * span when telemetry is on (see telemetry.ts).
   */
  private observed(opts: SignOptions, issueIt: () => Promise<VouchCredential>): Promise<VouchCredential> {
    if (!telemetryEnabled()) return issueIt();
    const intent = mergeIntent(opts) as Record<string, unknown>;
    const delegatee = typeof intent.delegatee === 'string' ? intent.delegatee : undefined;
    const kind = delegatee !== undefined ? 'delegate' : 'sign';
    return observe(
      `vouch.${kind}`,
      kind,
      {
        [ATTR_DID]: showableText(this.did || undefined, '<did>'),
        [ATTR_ACTION]: typeof intent.action === 'string' ? showableAction(intent.action) : undefined,
        [ATTR_DELEGATEE]: showableText(delegatee, '<did>'),
      },
      async (op) => {
        let credential: VouchCredential;
        try {
          credential = await issueIt();
        } catch (error) {
          // A refused signing shows no text the caller chose, as the Go
          // sidecar's refused request does.
          if (typeof intent.action === 'string') op.set(ATTR_ACTION, ACTION_STAND_IN);
          if (delegatee !== undefined) op.set(ATTR_DELEGATEE, '<did>');
          throw error;
        }
        op.set(ATTR_CREDENTIAL_ID, showableText((credential as unknown as { id?: unknown }).id, '<credential>'));
        op.set(ATTR_PROOF, proofSuite(credential));
        return credential;
      },
    );
  }

  private async signCore(opts: SignOptions): Promise<VouchCredential> {
    if (!this.signFunc) {
      // The key is here: the core signs with it, as the reference signs.
      const request = await this.issueRequest(opts);
      const credential = issue({ ...request, ed25519Seed: await this.seed() });
      sayUnchecked(request);
      return credential as unknown as VouchCredential;
    }
    // The key is elsewhere: the core prepares, the backend signs.
    const request = await this.issueRequest(opts);
    const prepared = issue({ ...request, prepare: true });
    const input = new Uint8Array(Buffer.from(prepared.signingInput as string, 'base64'));
    const signature = this.signFunc
      ? this.signFunc(input)
      : new Uint8Array(crypto.sign(null, input, await this.rawPrivateKeyPromise));
    const proof = { ...(prepared.proof as Record<string, unknown>), proofValue: 'z' + b58encode(signature) };
    sayUnchecked(request);
    return { ...(prepared.credential as Record<string, unknown>), proof } as unknown as VouchCredential;
  }

  /**
   * The Ed25519 signature (64 bytes) of `input`: the bytes a core rule hands
   * back to sign, such as a heartbeat's or a live pass's.
   */
  async signBytes(input: Uint8Array): Promise<Uint8Array> {
    if (this.signFunc) return this.signFunc(input);
    return new Uint8Array(crypto.sign(null, input, await this.rawPrivateKeyPromise));
  }

  /**
   * The ML-DSA signature of `input`: the second signature of a live message,
   * over the bytes a core rule hands back to sign.
   *
   * @throws Error this signer holds no ML-DSA key, saying how to add one or
   *   to sign with `postQuantum: false`.
   * @internal
   */
  _signBytesMLDSA(input: Uint8Array): Uint8Array {
    this.ensureMldsaKeyPair();
    const secret = this.mldsaSecretKey!;
    return getMlDsa(mldsaLevelOfSecret(secret)).sign(secret, input);
  }

  /**
   * The members with which a core rule signs with this signer's Ed25519 seed
   * (hex) and its ML-DSA key.
   *
   * @throws Error a key of this signer is not in this process.
   * @internal
   */
  async _bothKeys(): Promise<{ seed: string; mldsaSecretKey: string; mldsaPublicKey: string }> {
    this.ensureMldsaKeyPair();
    if (this.signFunc) throw new Error(noPostQuantumKeyMessage(this.did));
    return {
      seed: Buffer.from(await this.seed(), 'base64').toString('hex'),
      mldsaSecretKey: Buffer.from(this.mldsaSecretKey!).toString('base64'),
      mldsaPublicKey: Buffer.from(this.mldsaPublicKey!).toString('base64'),
    };
  }

  /** The Ed25519 seed (base64) of a Signer that holds its key. */
  private async seed(): Promise<string> {
    const jwk = (await this.rawPrivateKeyPromise).export({ format: 'jwk' }) as { d?: string };
    if (!jwk.d) throw new Error('this Signer holds no Ed25519 private key');
    return Buffer.from(jwk.d, 'base64url').toString('base64');
  }

  /** The core's issuance request for `opts` (no key in it). */
  private async issueRequest(opts: SignOptions): Promise<Record<string, unknown>> {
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
      Object.assign(request, await knownGrantKeys(request.parentCredential, opts));
      if (this.hasMLDSAKey()) {
        // A grant that names another key for this signer is no use to it: said
        // here, before any server has to refuse the call.
        const known = request.mldsaKeys as Record<string, unknown> | undefined;
        request.mldsaKeys = { ...known, [this.did]: this.publicKeyMLDSAMultikey() };
      }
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
   * (Specification §13.2), with the post-quantum proofs chosen by name. The
   * credential carries a `proof` SET: one `eddsa-jcs-2022` proof (Ed25519)
   * and one ML-DSA proof of the key's level (`mldsa44-jcs-2024`, or
   * `mldsa65-jcs-2024` for an ML-DSA-65 key), each computed over the same
   * unsecured document with its own proof configuration. Verification
   * REQUIRES every proof to validate, and a verifier that understands only
   * one of the cryptosuites can still check that proof. This is what
   * {@link Signer.sign} makes by default.
   *
   * A signer that holds an SLH-DSA-SHA2-128s key adds an
   * `slhdsa128-jcs-2024` proof (SLH-DSA) as a third member;
   * `opts.postQuantumSuites` chooses the post-quantum proofs by name instead.
   *
   * It signs only with keys this signer holds, never with one made up on
   * the spot: no verifier could know it. Hand the public key to whoever
   * verifies (`publicKeyMLDSA`), or publish it in the DID document.
   *
   * Note: this profile produces credentials roughly 3.5 KB larger than one
   * eddsa-jcs-2022 proof alone. Callers SHOULD transmit credentials in the
   * HTTP request body.
   */
  async signPostQuantum(opts: SignOptions): Promise<VouchCredential> {
    return this.observed(opts, () => this.signPostQuantumCore(opts));
  }

  /** Why a backend Signer signs with the Ed25519 key alone. */
  private keyHeldElsewhere(): string {
    return (
      `the key of ${this.did} is held elsewhere, so this signer signs with the Ed25519 key alone: ` +
      'sign with postQuantum: false'
    );
  }

  private async signPostQuantumCore(opts: SignOptions): Promise<VouchCredential> {
    if (this.signFunc) throw new Error(this.keyHeldElsewhere());
    const chosen = this.postQuantumSuites(opts.postQuantumSuites);
    const request: Record<string, unknown> = {
      ...(await this.issueRequest(opts)),
      ed25519Seed: await this.seed(),
      postQuantum: true,
    };
    if (chosen.some(isMlDsaSuite)) {
      request.mldsaSecretKey = Buffer.from(this.mldsaSecretKey!).toString('base64');
      request.mldsaPublicKey = Buffer.from(this.mldsaPublicKey!).toString('base64');
    }
    if (chosen.includes(SLHDSA128_CRYPTOSUITE_ID)) {
      request.slhdsa128SecretKey = Buffer.from(this.slhdsa128SecretKey!).toString('base64');
    }
    const credential = issue(request);
    sayUnchecked(request);
    return credential as unknown as VouchCredential;
  }


  /** True when this signer holds an SLH-DSA-SHA2-128s key. */
  hasSLHDSA128Key(): boolean {
    return this.slhdsa128SecretKey !== undefined;
  }

  /** True when this signer holds an ML-DSA key (of any level). */
  hasMLDSAKey(): boolean {
    return this.mldsaSecretKey !== undefined && this.mldsaPublicKey !== undefined;
  }

  /** The SLH-DSA-SHA2-128s public key bytes (32 bytes). Throws without one. */
  publicKeySLHDSA128(): Uint8Array {
    if (!this.slhdsa128PublicKeyBytes) {
      throw new Error('this signer holds no SLH-DSA-SHA2-128s key');
    }
    return this.slhdsa128PublicKeyBytes;
  }

  /** The SLH-DSA-SHA2-128s public key as a Multikey string ("u", base64url). */
  publicKeySLHDSA128Multikey(): string {
    return encodeSLHDSA128Public(this.publicKeySLHDSA128());
  }

  /**
   * The post-quantum proofs a proof set gets: the ones named, else the
   * ML-DSA proof of the key held, plus SLH-DSA when this signer holds that
   * key.
   *
   * @throws Error a name is not a post-quantum suite, none is named, the
   *   ML-DSA suite named is not the level of the key held, this signer holds
   *   no ML-DSA key, or SLH-DSA is named and this signer holds no SLH-DSA key.
   */
  private postQuantumSuites(suites?: string[]): string[] {
    const mldsaSuites = [MLDSA44_CRYPTOSUITE_ID, MLDSA65_CRYPTOSUITE_ID, MLDSA87_CRYPTOSUITE_ID];
    const known = [...mldsaSuites, SLHDSA128_CRYPTOSUITE_ID];
    if (suites === undefined) {
      const ml = this.mldsaSuite();
      return this.hasSLHDSA128Key() ? [ml, SLHDSA128_CRYPTOSUITE_ID] : [ml];
    }
    if (
      !Array.isArray(suites) ||
      suites.length === 0 ||
      suites.some((s) => !known.includes(s)) ||
      new Set(suites).size !== suites.length ||
      suites.filter((s) => mldsaSuites.includes(s)).length > 1
    ) {
      throw new Error(
        'postQuantumSuites names the post-quantum proofs: one ML-DSA suite (mldsa44-jcs-2024, ' +
        'mldsa65-jcs-2024), slhdsa128-jcs-2024, or one of each'
      );
    }
    if (suites.includes(MLDSA87_CRYPTOSUITE_ID)) mldsaLevelOfSuite(MLDSA87_CRYPTOSUITE_ID);
    if (suites.includes(SLHDSA128_CRYPTOSUITE_ID) && !this.hasSLHDSA128Key()) {
      throw new Error('this signer holds no SLH-DSA-SHA2-128s key (pass slhdsa128SecretKey)');
    }
    const named = suites.find((s) => mldsaSuites.includes(s));
    if (named !== undefined) {
      const held = this.mldsaSuite();
      if (named !== held) {
        throw new Error(`${this.did} holds an ML-DSA key for ${held}, so it cannot sign with ${named}`);
      }
    }
    return known.filter((s) => suites.includes(s));
  }

  /**
   * The ML-DSA suite this signer's key signs with: `mldsa44-jcs-2024` or
   * `mldsa65-jcs-2024`, by the key's level.
   *
   * @throws Error this signer holds no ML-DSA key.
   */
  private mldsaSuite(): string {
    return mldsaSuiteOfPublic(this.publicKeyMLDSA());
  }

  /**
   * The ML-DSA public key bytes of this signer (1312 bytes for ML-DSA-44,
   * 1952 for ML-DSA-65). Publish it as the `#key-2` verification method of
   * the DID document, or hand it to whoever verifies.
   *
   * @throws Error this signer holds no ML-DSA key, saying how to add one or
   *   to sign with `postQuantum: false`.
   */
  publicKeyMLDSA(): Uint8Array {
    this.ensureMldsaKeyPair();
    return this.mldsaPublicKey!;
  }

  /**
   * The ML-DSA public key as a Multikey string ("u", base64url, as in the
   * W3C draft).
   */
  publicKeyMLDSAMultikey(): string {
    return encodeMLDSAPublic(this.publicKeyMLDSA());
  }

  /**
   * Make sure this signer holds its ML-DSA key. A key is never made up on
   * the spot: no verifier could know it.
   *
   * @throws Error the signer holds none, saying how to add one.
   */
  private ensureMldsaKeyPair(): void {
    if (this.hasMLDSAKey()) return;
    noKeyOfItsOwn.get(this)?.();
    throw new Error(noPostQuantumKeyMessage(this.did));
  }
}

/** True for an ML-DSA cryptosuite name of any level. */
function isMlDsaSuite(suite: string): boolean {
  return suite === MLDSA44_CRYPTOSUITE_ID || suite === MLDSA65_CRYPTOSUITE_ID || suite === MLDSA87_CRYPTOSUITE_ID;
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
 * Every grant's signature must verify, for each issuer whose key is at hand:
 * a did:key is its own key, and `known` is `await knownGrantKeys(parent,
 * { keyResolver, documents })` for any other issuer.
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
  agentDid: string,
  known: Record<string, unknown> = {}
): DelegationLink[] {
  const body = toJsonText({
    parentCredential: plainParent(parentCredential),
    intent: currentIntent,
    signerDid: agentDid,
    now: protocolTime(new Date()),
    ...known,
  });
  let text: string;
  try {
    text = core().delegationLinks(body);
  } catch (error) {
    throw refusal(error);
  }
  return JSON.parse(text) as DelegationLink[];
}

/**
 * Generate a new identity: an Ed25519 key pair and, by default, an ML-DSA
 * key for post-quantum signing.
 *
 * With a `domain` the identity is `did:web:<domain>`, whose DID document is
 * then hosted at that domain. Without one, `did` is null: use
 * {@link generateDidKeyIdentity} for a did:key.
 *
 * The identity also gets an ML-DSA key (ML-DSA-44 unless `postQuantumSuite`
 * names `mldsa65-jcs-2024`), in `additionalKeys` as `#key-2`: its public key
 * as a "u" Multikey and its secret key as raw bytes. {@link Signer.fromKeypair}
 * and {@link sign} sign with both keys from the start. `postQuantum: false`
 * makes an Ed25519-only identity, for the rare case that needs one: it then
 * signs only with `postQuantum: false`.
 *
 * @param domain - Optional domain for did:web generation
 * @returns The private key as a JWK JSON string, the public key as a JWK and
 *   as a Multikey, the DID (or null), and the further keys (the ML-DSA key).
 * @throws Error `postQuantumSuite` is not an ML-DSA suite that is switched on.
 *
 * @example
 * ```ts
 * import { generateIdentity } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateIdentity('agent.example.com');
 * console.log(keys.did); // did:web:agent.example.com
 * const classical = await generateIdentity('old.example.com', { postQuantum: false });
 * console.log(classical.additionalKeys.length); // 0
 * ```
 */
export async function generateIdentity(
  domain?: string,
  opts?: { postQuantum?: boolean; postQuantumSuite?: string }
): Promise<{
  privateKeyJwk: string;
  publicKeyJwk: string;
  publicKeyMultikey: string;
  did: string | null;
  /** The identity's ML-DSA key (`#key-2`), unless made with `postQuantum: false`. */
  additionalKeys: StoredKey[];
}> {
  const postQuantum =
    opts?.postQuantum === undefined ? POST_QUANTUM_DEFAULTS.newIdentity : opts.postQuantum;
  if (typeof postQuantum !== 'boolean') throw new TypeError('postQuantum must be true or false');
  // The level is checked before anything is made.
  const level = postQuantum ? mldsaLevelOfSuite(opts?.postQuantumSuite ?? MLDSA44_CRYPTOSUITE_ID) : undefined;
  // Made from random bytes, so exporting it can never freeze Node 20 (see ed25519-key.ts).
  const { publicKey, privateKey } = newEd25519KeyPair();

  const privateJwk = await jose.exportJWK(privateKey);
  const publicJwk = await jose.exportJWK(publicKey);

  const xRaw = base64UrlDecode(publicJwk.x as string);
  const additionalKeys: StoredKey[] = [];
  if (level !== undefined) {
    const made = generateMLDSAKeyPair(level);
    additionalKeys.push({
      id: MLDSA_KEY_ID,
      alg: `ML-DSA-${level}`,
      publicKey: encodeMLDSAPublic(made.publicKey),
      privateKey: made.secretKey,
    });
  }

  return {
    privateKeyJwk: JSON.stringify(privateJwk),
    publicKeyJwk: JSON.stringify(publicJwk),
    publicKeyMultikey: encodeEd25519Public(xRaw),
    did: domain ? `did:web:${domain}` : null,
    additionalKeys,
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
 * It holds an ML-DSA key too, as {@link generateIdentity} makes it, unless
 * `postQuantum: false`.
 *
 * @returns The DID (`did:key:` followed by the public Multikey), the private
 *   key as a JWK JSON string, the public key as a JWK and as a Multikey, and
 *   the further keys (the ML-DSA key).
 */
export async function generateDidKeyIdentity(opts?: { postQuantum?: boolean; postQuantumSuite?: string }): Promise<{
  did: string;
  privateKeyJwk: string;
  publicKeyJwk: string;
  publicKeyMultikey: string;
  /** The identity's ML-DSA key (`#key-2`), unless made with `postQuantum: false`. */
  additionalKeys: StoredKey[];
}> {
  const keys = await generateIdentity(undefined, opts);
  return { ...keys, did: `did:key:${keys.publicKeyMultikey}` };
}

/**
 * Sign an intent as a Vouch Credential in one line, no Signer to construct.
 * Without a `parentCredential` it is signed under the grant the environment
 * variable `VOUCH_GRANT` names, when there is one. What comes back is checked
 * as `agent.sign` checks it.
 *
 * The sending-side counterpart to {@link verify}:
 * ```typescript
 * const keys = await generateIdentity('agent.example');
 * const signed = await sign(keys, {
 *   action: 'read', target: 'did:web:files', resource: 'https://files/x',
 * });
 * ```
 *
 * @example
 * ```ts
 * import { generateIdentity, sign, verify } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateIdentity('agent.example.com');
 * const credential = await sign(keys, { action: 'read', target: 'reports-api', resource: 'reports/q3' });
 * // Two signatures, so the verifier gets both public keys (the ML-DSA one is `#key-2`).
 * const mldsaPublicKey = keys.additionalKeys[0].publicKey;
 * console.log((await verify(credential, keys.publicKeyJwk, { mldsaPublicKey })).valid); // true
 * ```
 */
export async function sign(
  keypair: { privateKeyJwk: string; did: string | null; additionalKeys?: StoredKey[] },
  opts: SignOptions
): Promise<VouchCredential> {
  const signer = Signer.fromKeypair(keypair);
  return (await grantFor(signer, opts?.parentCredential)).sign(signer, opts);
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
  if (opts.amount !== undefined) merged.amount = opts.amount;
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
  const parsed = parseKeyJson(publicKey) as JWKKey;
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
