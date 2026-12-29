/**
 * Vouch Protocol Signer (TypeScript).
 *
 * Issues Verifiable Credentials with W3C Data Integrity proofs
 * (eddsa-jcs-2022, Specification §3.1) via Signer.sign(): one signature,
 * Ed25519. The post-quantum profile is available via
 * Signer.signPostQuantum() (earlier name: signHybrid). It makes a proof set:
 * Ed25519 with ML-DSA-44, SLH-DSA, or both.
 *
 * The credential is built by the Rust core (`./core`), the same code as every
 * other Vouch Protocol SDK: the intent checks, the lifetime, signing under a
 * parent grant or grant chain (the delegation links, or a sub-grant's parent
 * digest, and the window clamped to the parent grant), and the refusals.
 * This module holds the key: it signs the core's signing input in process,
 * or hands it to a backend that keeps the key elsewhere.
 */

import * as crypto from 'crypto';
import { mldsa44KeysMatch } from './mldsa44-check';
import * as jose from 'jose';

import { core, coreMessage, toJsonText, WholeNumberError } from './core';
import { buildProof, signerVerificationMethod } from './data-integrity';
import {
  buildProofSet,
  generateMLDSA44KeyPair,
  hybridVerificationMethodPair,
  slhdsa128PublicKey,
  slhdsa128VerificationMethodFor,
  MLDSA44_CRYPTOSUITE_ID,
  SLHDSA128_CRYPTOSUITE_ID,
} from './data-integrity-hybrid';
import { PARENT_NOT_PLAIN_JSON } from './grant-chain';
import { parseKeyJson } from './key-json';
import { MLDSA44, SLHDSA128, type StoredKey } from './keystore';
import { grantFor } from './operator-grant';
import { knownGrantKeys, sayUnchecked } from './parent-check';
import {
  b58encode,
  decode as decodeMultikey,
  encodeEd25519Public,
  encodeMLDSA44Public,
  encodeSLHDSA128Public,
} from './multikey';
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
 * Signers that make no ML-DSA-44 key of their own. Each is mapped to what it
 * calls in place of making one: it throws, and says how to add one.
 */
const noKeyOfItsOwn = new WeakMap<Signer, () => never>();

/**
 * Have `signer` make no ML-DSA-44 key of its own: when it would sign
 * post-quantum without one, it calls `refuse`. An Agent does this, so that its
 * signer signs with the keys of its identity alone. Not part of the public API.
 */
export function makesNoKeyOfItsOwn(signer: Signer, refuse: () => never): void {
  noKeyOfItsOwn.set(signer, refuse);
}

/** The post-quantum keys among an identity's further keys, as a Signer takes them. */
function postQuantumKeysOf(
  rows: readonly StoredKey[] | undefined,
): Pick<SignerConfig, 'mldsa44Key' | 'slhdsa128SecretKey'> {
  const held = (alg: string) => rows?.find((row) => row.alg === alg && row.privateKey instanceof Uint8Array);
  const mlDsa = held(MLDSA44);
  return {
    mldsa44Key: mlDsa && { publicKey: decodeMultikey(mlDsa.publicKey).rawKey, secretKey: mlDsa.privateKey },
    slhdsa128SecretKey: held(SLHDSA128)?.privateKey,
  };
}

/**
 * Signs credentials with one identity's Ed25519 key, and with its ML-DSA-44
 * key too for the post-quantum form. Most code uses {@link Agent} or
 * {@link sign} instead, which build a Signer for you.
 *
 * @example
 * ```ts
 * import { Signer, generateIdentity } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateIdentity('agent.example.com');
 * const signer = new Signer({ privateKey: keys.privateKeyJwk, did: keys.did! });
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

  // Lazily-generated ML-DSA-44 keypair for the hybrid post-quantum profile
  // (Specification §13.2). Independent of any other PQ key the caller may
  // have configured for legacy paths.
  private mldsa44SecretKey?: Uint8Array;
  private mldsa44PublicKey?: Uint8Array;
  // True when the ML-DSA-44 pair was made by this object and is kept nowhere.
  private mldsa44MadeHere?: boolean;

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

    this.did = config.did;
    if (config.mldsa44Key !== undefined) {
      const { publicKey, secretKey } = config.mldsa44Key;
      if (
        !(publicKey instanceof Uint8Array) ||
        !(secretKey instanceof Uint8Array) ||
        !mldsa44KeysMatch(publicKey, secretKey)
      ) {
        throw new Error('mldsa44Key must be an ML-DSA-44 public key and the secret key that belongs to it');
      }
      this.mldsa44PublicKey = Uint8Array.from(publicKey);
      this.mldsa44SecretKey = Uint8Array.from(secretKey);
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
   * `eddsa-jcs-2022` proof (Ed25519) and an `mldsa44-jcs-2024` proof
   * (ML-DSA-44), and an `slhdsa128-jcs-2024` proof (SLH-DSA) when this
   * signer holds an SLH-DSA key, each standing on its own. The post-quantum
   * counterpart to `attachProof`, for custom credential types the caller
   * assembles by hand. Any existing proof is replaced. Lazily generates the
   * ML-DSA-44 keypair. `suites` chooses the post-quantum proofs by name, as
   * `postQuantumSuites` does for signPostQuantum.
   *
   * The verification methods default to the signer's Ed25519 method and the
   * parallel #key-2 slot (ML-DSA-44); pass them explicitly to bind the proofs
   * to a different subject, for example a robot credential whose issuer is not
   * the signer's DID.
   *
   * {@link Signer.attachProofSet} is the shared name of this call.
   */
  async attachProofHybrid(
    credential: Record<string, unknown>,
    opts?: {
      created?: Date;
      ed25519VerificationMethod?: string;
      mldsa44VerificationMethod?: string;
      slhdsa128VerificationMethod?: string;
      suites?: string[];
    }
  ): Promise<Record<string, unknown>> {
    const chosen = this.postQuantumSuites(opts?.suites);
    const withMl = chosen.includes(MLDSA44_CRYPTOSUITE_ID);
    const withSlh = chosen.includes(SLHDSA128_CRYPTOSUITE_ID);
    if (withMl) this.ensureMldsa44KeyPair();
    const ed25519PrivateKey = await this.rawPrivateKeyPromise;
    const pair = hybridVerificationMethodPair(this.verificationMethodId());
    const proof = buildProofSet(credential, {
      ed25519PrivateKey,
      mldsa44SecretKey: withMl ? this.mldsa44SecretKey! : undefined,
      slhdsa128SecretKey: withSlh ? this.slhdsa128SecretKey! : undefined,
      ed25519VerificationMethod: opts?.ed25519VerificationMethod ?? pair.ed25519,
      mldsa44VerificationMethod: opts?.mldsa44VerificationMethod ?? pair.mldsa44,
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
   * Add post-quantum signatures to a finished credential. The shared name of
   * {@link Signer.attachProofHybrid}, the same in every Vouch Protocol SDK:
   * it takes the same options and gives the same credential.
   *
   * The credential gets a proof set, one proof for each signature: Ed25519
   * and ML-DSA-44, and SLH-DSA too when this signer holds an SLH-DSA key.
   * `suites` picks the post-quantum ones by name, so it can ask for Ed25519
   * with SLH-DSA alone. Any proof already there is replaced.
   */
  async attachProofSet(
    credential: Record<string, unknown>,
    opts?: Parameters<Signer['attachProofHybrid']>[1]
  ): Promise<Record<string, unknown>> {
    return this.attachProofHybrid(credential, opts);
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
   * The credential carries one signature, Ed25519, even when this signer
   * also holds ML-DSA-44 and SLH-DSA keys. For those signatures too, use
   * {@link Signer.signPostQuantum}.
   *
   * Implements the v1.0 issuance path per Specification §5 and §7.1.
   * Returns a credential dict that can be JSON-serialized and transmitted
   * in an HTTP body or header.
   */
  async sign(opts: SignOptions): Promise<VouchCredential> {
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
   * `eddsa-jcs-2022` proof (Ed25519) and one `mldsa44-jcs-2024` proof
   * (ML-DSA-44), each computed over the same unsecured document with its own
   * proof configuration.
   * Verification REQUIRES every proof to validate, and a verifier that
   * understands only one of the cryptosuites can still check that proof.
   *
   * A signer that holds an SLH-DSA-SHA2-128s key adds an
   * `slhdsa128-jcs-2024` proof (SLH-DSA) as a third member;
   * `opts.postQuantumSuites` chooses the post-quantum proofs by name instead.
   *
   * A signer built on its own with no ML-DSA-44 key makes one on the first
   * call, which lasts as long as the signer: hand it to whoever verifies
   * (`publicKeyMLDSA44`). The signer of an `Agent` signs with the key its
   * identity holds.
   *
   * Note: this profile produces credentials roughly 2.5 KB larger than
   * the eddsa-jcs-2022 default. Callers using this profile SHOULD
   * transmit credentials in the HTTP request body.
   *
   * {@link Signer.signPostQuantum} is the shared name of this call.
   */
  async signHybrid(opts: SignOptions): Promise<VouchCredential> {
    return this.observed(opts, () => this.signHybridCore(opts));
  }

  /**
   * Sign an intent with post-quantum signatures too. The shared name of
   * {@link Signer.signHybrid}, the same in every Vouch Protocol SDK: it takes
   * the same options and gives the same credential.
   *
   * The credential carries a proof set, one proof for each signature:
   * Ed25519 and ML-DSA-44, and SLH-DSA too when this signer holds an SLH-DSA
   * key. `opts.postQuantumSuites` picks the post-quantum ones by name, so it
   * can ask for Ed25519 with SLH-DSA alone. A verifier needs every proof in
   * the set to check out.
   */
  async signPostQuantum(opts: SignOptions): Promise<VouchCredential> {
    return this.signHybrid(opts);
  }

  private async signHybridCore(opts: SignOptions): Promise<VouchCredential> {
    if (this.signFunc) {
      throw new Error(
        'signHybrid is not supported for a backend Signer (fromBackend); ' +
        'use the eddsa-jcs-2022 path or hold the key locally'
      );
    }
    const chosen = this.postQuantumSuites(opts.postQuantumSuites);
    const request: Record<string, unknown> = {
      ...(await this.issueRequest(opts)),
      ed25519Seed: await this.seed(),
      postQuantum: true,
    };
    if (chosen.includes(MLDSA44_CRYPTOSUITE_ID)) {
      this.ensureMldsa44KeyPair();
      request.mldsa44SecretKey = Buffer.from(this.mldsa44SecretKey!).toString('base64');
      request.mldsa44PublicKey = Buffer.from(this.mldsa44PublicKey!).toString('base64');
    }
    if (chosen.includes(SLHDSA128_CRYPTOSUITE_ID)) {
      request.slhdsa128SecretKey = Buffer.from(this.slhdsa128SecretKey!).toString('base64');
    }
    const credential = issue(request);
    sayUnchecked(request);
    return credential as unknown as VouchCredential;
  }

  /**
   * True when this signer was given an ML-DSA-44 key of its own, such as the
   * key its identity saves. A key it made up on the spot does not count: it
   * is gone when the process ends.
   */
  hasMLDSA44Key(): boolean {
    return this.mldsa44SecretKey !== undefined && !this.mldsa44MadeHere;
  }

  /** True when this signer holds an SLH-DSA-SHA2-128s key. */
  hasSLHDSA128Key(): boolean {
    return this.slhdsa128SecretKey !== undefined;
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
   * The post-quantum proofs a proof set gets: the ones named, else ML-DSA-44
   * plus SLH-DSA when this signer holds that key.
   */
  private postQuantumSuites(suites?: string[]): string[] {
    const known = [MLDSA44_CRYPTOSUITE_ID, SLHDSA128_CRYPTOSUITE_ID];
    if (suites === undefined) {
      return this.hasSLHDSA128Key() ? known : [MLDSA44_CRYPTOSUITE_ID];
    }
    if (
      !Array.isArray(suites) ||
      suites.length === 0 ||
      suites.some((s) => !known.includes(s)) ||
      new Set(suites).size !== suites.length
    ) {
      throw new Error(
        'postQuantumSuites names the post-quantum proofs: mldsa44-jcs-2024, slhdsa128-jcs-2024 or both'
      );
    }
    if (suites.includes(SLHDSA128_CRYPTOSUITE_ID) && !this.hasSLHDSA128Key()) {
      throw new Error('this signer holds no SLH-DSA-SHA2-128s key (pass slhdsa128SecretKey)');
    }
    return known.filter((s) => suites.includes(s));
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
    noKeyOfItsOwn.get(this)?.();
    const kp = generateMLDSA44KeyPair();
    this.mldsa44SecretKey = kp.secretKey;
    this.mldsa44PublicKey = kp.publicKey;
    this.mldsa44MadeHere = true;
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
 * Generate a new Ed25519 keypair for Vouch signing.
 *
 * @param domain - Optional domain for did:web generation
 * @returns Object containing privateKey, publicKey, and optional did
 *
 * @example
 * ```ts
 * import { generateIdentity } from '@vouch-protocol-official/sdk';
 *
 * const keys = await generateIdentity('agent.example.com');
 * console.log(keys.did); // did:web:agent.example.com
 * ```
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
 * console.log((await verify(credential, keys.publicKeyJwk)).isValid); // true
 * ```
 */
export async function sign(
  keypair: { privateKeyJwk: string; did: string | null },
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
