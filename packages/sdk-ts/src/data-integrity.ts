/**
 * Data Integrity proof builder and verifier, `eddsa-jcs-2022` cryptosuite.
 *
 * Thin calls into the Rust core (`proofRules`), the reference's rules. Implements §3.1 of [VC-DI-EDDSA]:
 *   https://www.w3.org/TR/vc-di-eddsa/#eddsa-jcs-2022
 *
 * The cryptosuite produces a `DataIntegrityProof` object that attaches
 * alongside the credential payload as a sibling `proof` property. No JWS,
 * no JOSE, no Base64 wrapping of the payload, the credential remains
 * human-readable JSON.
 *
 * Signing flow (the W3C Data Integrity hashing algorithm, so proofs issued
 * here verify under any conformant `eddsa-jcs-2022` implementation):
 *   1. Build the proof configuration (the unsigned proof plus the document's
 *      `@context`) and JCS-canonicalize it (RFC 8785).
 *   2. JCS-canonicalize the unsecured document (the credential with no proof).
 *   3. hashData = SHA-256(canonical proof configuration)
 *                 || SHA-256(canonical document)   (64 bytes, config first).
 *   4. Ed25519-sign hashData.
 *   5. proofValue = "z" + base58btc(signature).
 *
 * Verification also accepts the pre-alignment signing input (a single SHA-256
 * over the JCS form of the credential with the unsigned proof attached) so
 * credentials issued before this alignment keep verifying. See
 * {@link legacyProofDigest}.
 *
 * A document holds only whole numbers inside the 64-bit range (from -2^63 to
 * 2^64 - 1). Signing and verifying refuse any other whole number, a bigint or a
 * number, wherever it sits: it has no exact JSON reading. Write an amount that
 * large as text. A JavaScript number keeps no difference between 1e21 and the
 * whole number it stands for, so a whole number from 2^64 up is refused too,
 * as is one below -2^63. JSON.parse reads a long amount that way: read such a
 * document with a parser that keeps big numbers as bigints, or write the
 * amount as text.
 */

import * as crypto from 'crypto';
import { b64, unb64 } from './core';
import { checkEd25519PublicKey } from './ed25519-strict';
import { proofCall, proofVerdict } from './proof-rules';

export const CRYPTOSUITE_ID = 'eddsa-jcs-2022';
export const PROOF_TYPE = 'DataIntegrityProof';

export interface DataIntegrityProof {
  /** A copy of the document's `@context`, as eddsa-jcs-2022 describes. */
  '@context'?: unknown;
  type: string;
  cryptosuite: string;
  created: string;
  verificationMethod: string;
  proofPurpose: string;
  proofValue?: string;
}

/**
 * The verificationMethod an Ed25519 proof by `did` names. A did:key names its
 * key the way the did:key method does, with the key value as the fragment
 * (`did:key:<mb>#<mb>`); any other DID names `<did>#key-1`.
 *
 * @example
 * ```ts
 * import { signerVerificationMethod } from '@vouch-protocol-official/sdk';
 *
 * signerVerificationMethod('did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK');
 * // 'did:key:z6MkhaXg...doK#z6MkhaXg...doK'
 * signerVerificationMethod('did:web:agent.example.com'); // 'did:web:agent.example.com#key-1'
 * ```
 */
export function signerVerificationMethod(did: string): string {
  return proofCall<{ verificationMethod: string }>({ op: 'signerMethod', did }).verificationMethod;
}

/**
 * True when `proof`'s verificationMethod names a key of `issuer`. An Ed25519
 * proof by a did:key issuer names exactly `<did>#<mb>` (the key value) or
 * `<did>#key-1`. Any other DID, and every post-quantum proof, needs the part
 * before `#` to be the issuer.
 *
 * @example
 * ```ts
 * import { proofNamesIssuer } from '@vouch-protocol-official/sdk';
 *
 * const did = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
 * proofNamesIssuer({ cryptosuite: 'eddsa-jcs-2022', verificationMethod: `${did}#key-1` }, did); // true
 * proofNamesIssuer({ cryptosuite: 'eddsa-jcs-2022', verificationMethod: `${did}#primary` }, did); // false
 * ```
 */
export function proofNamesIssuer(proof: unknown, issuer: unknown): boolean {
  return issuerRule('proofNamesIssuer', 'names', ['cryptosuite', 'verificationMethod'], proof, issuer);
}

/**
 * True when `issuer` is a DID, `proof` is for assertionMethod and it names a
 * key of `issuer` ({@link proofNamesIssuer}). This is the rule the full check
 * gives every proof of a credential. For use inside this SDK.
 *
 * @internal
 */
export function proofBoundToIssuer(proof: unknown, issuer: unknown): boolean {
  return issuerRule(
    'proofBoundToIssuer',
    'bound',
    ['cryptosuite', 'verificationMethod', 'proofPurpose'],
    proof,
    issuer,
  );
}

/**
 * Ask the core one yes-or-no question about a proof and an issuer. Only the
 * named text members of the proof go to the core. Anything the core refuses
 * (such as text that is not valid Unicode) is a no.
 */
function issuerRule(op: string, answerKey: string, fields: string[], proof: unknown, issuer: unknown): boolean {
  if (proof === null || typeof proof !== 'object' || Array.isArray(proof) || typeof issuer !== 'string') {
    return false;
  }
  const p = proof as Record<string, unknown>;
  const named: Record<string, string> = {};
  for (const k of fields) {
    if (typeof p[k] === 'string') named[k] = p[k] as string;
  }
  try {
    return proofCall<Record<string, unknown>>({ op, proof: named, issuer })[answerKey] === true;
  } catch {
    return false;
  }
}

/**
 * Compute the 64-byte W3C Data Integrity signing input for a JCS cryptosuite:
 * SHA-256 of the canonical proof configuration, joined with SHA-256 of the
 * canonical unsecured document. This is the value that gets signed. A proof
 * `@context` the document's `@context` does not start with is refused.
 */
export function hashData(
  credential: Record<string, unknown>,
  unsignedProof: Record<string, unknown>
): Uint8Array {
  return unb64(
    proofCall<{ hashData: string }>({ op: 'hashData', document: credential, proof: unsignedProof })
      .hashData
  );
}

/**
 * The pre-alignment signing input: a single SHA-256 over the JCS canonical form
 * of the credential with the unsigned proof attached. Retained so credentials
 * issued before the Data Integrity alignment continue to verify. Never used for
 * new proofs.
 */
export function legacyProofDigest(
  credential: Record<string, unknown>,
  unsignedProof: Record<string, unknown>
): Uint8Array {
  return unb64(
    proofCall<{ digest: string }>({ op: 'legacyDigest', document: credential, proof: unsignedProof })
      .digest
  );
}

export interface BuildProofOptions {
  /**
   * The Ed25519 private key (signs in process), OR provide `sign` instead to
   * keep the key outside this process. One of the two is required.
   */
  privateKey?: crypto.KeyObject;
  /**
   * A callback that signs the 64-byte signing input and returns the 64-byte
   * Ed25519 signature, without exposing the key to this process (an OS secure
   * element, a sidecar, a cloud KMS/HSM, or an MPC quorum). If both are set,
   * `sign` wins.
   */
  sign?: (signingInput: Uint8Array) => Uint8Array;
  verificationMethod: string;
  proofPurpose?: string;
  created?: Date;
}

/**
 * The unsigned proof of `cryptosuite` for `credential` and the 64-byte input
 * to sign, from the core. The signer attaches the signature with
 * {@link attachSignature}.
 */
export function prepareProof(
  credential: Record<string, unknown>,
  opts: { cryptosuite?: string; verificationMethod: string; proofPurpose?: string; created?: Date }
): { proof: DataIntegrityProof; signingInput: Uint8Array } {
  const out = proofCall<{ proof: DataIntegrityProof; signingInput: string }>({
    op: 'prepare',
    document: credential,
    cryptosuite: opts.cryptosuite ?? CRYPTOSUITE_ID,
    verificationMethod: opts.verificationMethod,
    proofPurpose: opts.proofPurpose ?? 'assertionMethod',
    created: formatIso8601(opts.created ?? new Date()),
  });
  return { proof: out.proof, signingInput: unb64(out.signingInput) };
}

/** Attach a signature to an unsigned proof of its cryptosuite (in the core). */
export function attachSignature(proof: DataIntegrityProof, signature: Uint8Array): DataIntegrityProof {
  if (!(signature instanceof Uint8Array)) {
    throw new Error('the signing backend returned no valid signature');
  }
  return proofCall<{ proof: DataIntegrityProof }>({ op: 'attach', proof, signature: b64(signature) }).proof;
}

/**
 * Generate a Data Integrity proof object for `credential`.
 *
 * Sign either with `opts.privateKey` (in process) or `opts.sign` (a callback
 * that signs the digest without exposing the key). Returns the proof dict
 * (caller attaches it to the credential). The proof, its signing input and
 * the proofValue come from the core.
 *
 * Conforms to eddsa-jcs-2022 §3.1.
 */
export function buildProof(
  credential: Record<string, unknown>,
  opts: BuildProofOptions
): DataIntegrityProof {
  if (!opts.sign && !opts.privateKey) {
    throw new Error('buildProof needs a privateKey or a sign callback');
  }
  const { proof, signingInput } = prepareProof(credential, opts);
  // Ed25519 signing in Node.js: algorithm parameter is null, the key type
  // alone determines the algorithm.
  const signature = opts.sign
    ? opts.sign(signingInput)
    : new Uint8Array(crypto.sign(null, signingInput, opts.privateKey as crypto.KeyObject));
  return attachSignature(proof, signature);
}

/**
 * Verify a Data Integrity proof attached to `credential` (in the core).
 *
 * Returns true on success, false on signature failure (a key or signature the
 * strict Ed25519 rules refuse, or a key that is not Ed25519, does not verify).
 * Throws on malformed proof structure, with the reference's text. A signature
 * over the pre-alignment signing input is also accepted, so credentials
 * issued before the Data Integrity alignment keep verifying.
 *
 * The answer is about the signature and the key you pass. Someone other than
 * the issuer may sign a document (an endorsement, a co-signature), so this
 * call does not compare the names: use {@link proofNamesIssuer} for that, or
 * {@link Verifier.verify}, which checks everything.
 */
export function verifyProof(
  credential: Record<string, unknown>,
  publicKey: crypto.KeyObject
): boolean {
  const raw = ed25519RawPublicKey(publicKey);
  // A key that is not Ed25519 is checked against the proof's structure with
  // a key no proof verifies under (all zero bytes, refused as weak).
  return proofVerdict({
    op: 'verify',
    document: credential,
    publicKey: b64(raw ?? new Uint8Array(32)),
  });
}

/**
 * Verify an Ed25519 signature the strict way (the Rust core's verify_strict):
 * the key and the signature's R must be canonical points that are not of small
 * order, S must be below the group order, and the signature must verify.
 */
export function verifyEd25519Strict(
  publicKey: crypto.KeyObject | Uint8Array,
  message: Uint8Array,
  signature: Uint8Array
): boolean {
  const raw = publicKey instanceof Uint8Array ? publicKey : ed25519RawPublicKey(publicKey);
  if (!raw || !(signature instanceof Uint8Array) || !(message instanceof Uint8Array)) return false;
  try {
    return (
      proofCall<{ valid: boolean }>({
        op: 'ed25519Verify',
        publicKey: b64(raw),
        message: b64(message),
        signature: b64(signature),
      }).valid === true
    );
  } catch {
    return false;
  }
}

/**
 * Decode an eddsa-jcs-2022 proofValue: multibase base58btc ('z') that decodes
 * to exactly 64 bytes, a signature the strict rules accept. Anything else
 * throws (the reference's text).
 */
export function decodeEd25519ProofValue(proofValue: unknown): Uint8Array {
  return unb64(
    proofCall<{ signature: string }>({
      op: 'decodeProofValue',
      cryptosuite: CRYPTOSUITE_ID,
      proofValue: proofValue === undefined ? null : proofValue,
    }).signature
  );
}

/**
 * A proof that carries its own `@context` must carry the document's: the
 * signing input always uses the document's, so a different one would be
 * displayed but never signed. Throws otherwise (checked in the core).
 */
export function checkProofContext(
  credential: Record<string, unknown>,
  proof: Record<string, unknown>
): void {
  if (!Object.prototype.hasOwnProperty.call(proof, '@context')) return;
  hashData(credential, proof);
}

/** The raw 32 bytes of an Ed25519 public KeyObject, or null for any other key. */
export function ed25519RawPublicKey(key: crypto.KeyObject): Uint8Array | null {
  try {
    const pub =
      key instanceof crypto.KeyObject && key.type === 'public'
        ? key
        : crypto.createPublicKey(key as unknown as crypto.KeyObject);
    if (pub.asymmetricKeyType !== 'ed25519') return null;
    const jwk = pub.export({ format: 'jwk' }) as { x?: string };
    if (typeof jwk.x !== 'string') return null;
    return new Uint8Array(Buffer.from(jwk.x, 'base64url'));
  } catch {
    return null;
  }
}

/** True for an Ed25519 public key that is canonical and not of small order. */
export function isStrictEd25519PublicKeyObject(key: crypto.KeyObject): boolean {
  const raw = ed25519RawPublicKey(key);
  if (!raw) return false;
  try {
    checkEd25519PublicKey(raw);
    return true;
  } catch {
    return false;
  }
}

/**
 * Build an Ed25519 public KeyObject from 32 raw bytes, refusing a key that is
 * not canonical or has small order.
 */
export function ed25519PublicKeyFromRaw(raw: Uint8Array): crypto.KeyObject {
  checkEd25519PublicKey(raw);
  return crypto.createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(raw).toString('base64url') } as crypto.JsonWebKey,
    format: 'jwk',
  });
}

function formatIso8601(d: Date): string {
  // RFC 3339 / XML Schema dateTime, second precision with Z suffix.
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}
