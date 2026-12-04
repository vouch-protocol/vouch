/**
 * Build the v1.6.x composite proof, for refusal tests only.
 *
 * The composite proof is one proof object with the cryptosuite
 * `hybrid-eddsa-mldsa44-jcs-2026`, whose proofValue is "z" plus the base58btc
 * encoding of an Ed25519 signature followed by an ML-DSA-44 signature, both
 * over the pre-alignment 32-byte digest. Every verifier refuses it as of 4.0
 * and the SDK does not build it. The tests still need a composite credential
 * whose two signatures are valid, to show that it is refused for its
 * cryptosuite and not for a bad signature.
 */

import * as crypto from 'crypto';

import { legacyProofDigest, PROOF_TYPE } from '../src/data-integrity';
import type { DataIntegrityProof } from '../src/data-integrity';
import { getMlDsa44 } from '../src/data-integrity-hybrid';
import { b58encode } from '../src/multikey';

export const COMPOSITE_CRYPTOSUITE = 'hybrid-eddsa-mldsa44-jcs-2026';
export const REFUSAL_REASON = 'a proof uses an unsupported cryptosuite';

export function buildCompositeProof(
  credential: Record<string, unknown>,
  opts: {
    ed25519PrivateKey: crypto.KeyObject;
    mldsa44SecretKey: Uint8Array;
    verificationMethod: string;
    created?: Date;
  }
): DataIntegrityProof {
  const proof: DataIntegrityProof = {
    type: PROOF_TYPE,
    cryptosuite: COMPOSITE_CRYPTOSUITE,
    created: (opts.created ?? new Date()).toISOString().replace(/\.\d{3}Z$/, 'Z'),
    verificationMethod: opts.verificationMethod,
    proofPurpose: 'assertionMethod',
  };
  const base: Record<string, unknown> = { ...credential };
  delete base.proof;
  const digest = legacyProofDigest(base, proof as unknown as Record<string, unknown>);
  const edSig = crypto.sign(null, digest, opts.ed25519PrivateKey);
  const mlSig = getMlDsa44().sign(opts.mldsa44SecretKey, digest);
  const combined = new Uint8Array(edSig.length + mlSig.length);
  combined.set(edSig, 0);
  combined.set(mlSig, edSig.length);
  proof.proofValue = 'z' + b58encode(combined);
  return proof;
}
