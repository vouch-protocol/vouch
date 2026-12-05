/**
 * Portable (React-Native-safe) `eddsa-jcs-2022` Data Integrity proof helpers.
 *
 * Byte-compatible with the Node `buildProof`/`verifyProof` in
 * `./data-integrity`, but with NO Node `crypto` and NO `jose`: signing uses
 * `@noble/ed25519`; the signing input, the proof and verification run in the
 * Rust core (`proofRules`).
 *
 * Algorithm (identical to the Node path, [VC-DI-EDDSA] eddsa-jcs-2022, the
 * W3C Data Integrity hashing algorithm):
 *   1. Build the proof configuration (the unsigned proof plus the document's
 *      `@context`) and JCS-canonicalize it (RFC 8785).
 *   2. JCS-canonicalize the unsecured document (the credential with no proof).
 *   3. hashData = SHA-256(canonical proof configuration)
 *                 || SHA-256(canonical document)   (64 bytes, config first).
 *   4. Ed25519-sign hashData.
 *   5. proofValue = "z" + base58btc(signature).
 *
 * Verification also accepts the pre-alignment signing input (a single SHA-256
 * over the JCS form of the credential with the unsigned proof attached), so
 * credentials issued before this alignment keep verifying.
 *
 * Keys are raw bytes: a 32-byte Ed25519 seed (private) and the 32-byte public
 * key. A proof produced here verifies with the Node `verifyProof`, and vice
 * versa.
 */

import * as ed25519 from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';

import { proofCall, proofVerdict } from './proof-rules';
import type { DataIntegrityProof } from './data-integrity';

// @noble/ed25519 v3's synchronous API needs a sha512 implementation wired in.
// Done lazily (not at import time) so merely importing this module stays
// side-effect-free for tree-shaking; only assigns if nothing else set it.
let edReady = false;
function ensureEd(): void {
  if (edReady) return;
  const hashes = (ed25519 as { hashes: { sha512?: (m: Uint8Array) => Uint8Array } }).hashes;
  if (!hashes.sha512) hashes.sha512 = sha512;
  edReady = true;
}

function b64(bytes: Uint8Array): string {
  let text = '';
  for (const b of bytes) text += String.fromCharCode(b);
  return btoa(text);
}

function unb64(text: string): Uint8Array {
  const raw = atob(text);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

/**
 * Compute the 64-byte W3C Data Integrity signing input for a JCS cryptosuite:
 * SHA-256 of the canonical proof configuration, joined with SHA-256 of the
 * canonical unsecured document (in the core). Byte-identical to the Node
 * `hashData`.
 */
export function hashDataPortable(
  credential: Record<string, unknown>,
  unsignedProof: Record<string, unknown>
): Uint8Array {
  return unb64(
    proofCall<{ hashData: string }>({ op: 'hashData', document: credential, proof: unsignedProof })
      .hashData
  );
}

/**
 * The pre-alignment signing input: a single SHA-256 over the JCS canonical
 * form of the credential with the unsigned proof attached. Retained so
 * credentials issued before the alignment keep verifying. Never used for new
 * proofs.
 */
export function legacyProofDigestPortable(
  credential: Record<string, unknown>,
  unsignedProof: Record<string, unknown>
): Uint8Array {
  return unb64(
    proofCall<{ digest: string }>({ op: 'legacyDigest', document: credential, proof: unsignedProof })
      .digest
  );
}

export interface BuildProofPortableOptions {
  /** 32-byte raw Ed25519 private seed. */
  rawPrivateKey: Uint8Array;
  verificationMethod: string;
  proofPurpose?: string;
  created?: Date;
}

/**
 * Build an `eddsa-jcs-2022` Data Integrity proof for `credential` using a raw
 * 32-byte Ed25519 seed. Returns the proof object (the caller attaches it).
 * Byte-compatible with the Node `buildProof`: the proof, its signing input and
 * the proofValue come from the core; only the signature is made here.
 */
export function buildProofPortable(
  credential: Record<string, unknown>,
  opts: BuildProofPortableOptions
): DataIntegrityProof {
  if (opts.rawPrivateKey.length !== 32) {
    throw new Error(
      `Ed25519 private seed must be 32 bytes, got ${opts.rawPrivateKey.length}`
    );
  }
  ensureEd();
  const prepared = proofCall<{ proof: DataIntegrityProof; signingInput: string }>({
    op: 'prepare',
    document: credential,
    verificationMethod: opts.verificationMethod,
    proofPurpose: opts.proofPurpose ?? 'assertionMethod',
    created: formatIso8601(opts.created ?? new Date()),
  });
  const signature = ed25519.sign(unb64(prepared.signingInput), opts.rawPrivateKey);
  return proofCall<{ proof: DataIntegrityProof }>({
    op: 'attach',
    proof: prepared.proof,
    signature: b64(signature),
  }).proof;
}

/**
 * Verify an `eddsa-jcs-2022` Data Integrity proof attached to `credential`
 * using a raw 32-byte Ed25519 public key (in the core). Returns true on
 * success, false on signature failure (including a key or signature the
 * strict Ed25519 rules refuse). Throws on malformed proof structure.
 * Byte-compatible with the Node `verifyProof`, including its acceptance of
 * the pre-alignment signing input.
 */
export function verifyProofPortable(
  credential: Record<string, unknown>,
  rawPublicKey: Uint8Array
): boolean {
  if (rawPublicKey.length !== 32) {
    throw new Error(
      `Ed25519 public key must be 32 bytes, got ${rawPublicKey.length}`
    );
  }
  return proofVerdict({ op: 'verify', document: credential, publicKey: b64(rawPublicKey) });
}

function formatIso8601(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}
