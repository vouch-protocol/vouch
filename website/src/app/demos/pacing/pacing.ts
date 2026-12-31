'use client';

import { iso, mldsaKeysOf, signBoth, type Core, type Identity, type Json } from '../_shared/wasm';

/** The calls the demos that sign make. */
export const NEEDS = ['limitsRules', 'generateEd25519', 'generateMldsa', 'encodeMldsaMultikey', 'signDual'] as const;

/** One pacing rule of the core, such as `pacing.fuse.verify`. A refusal throws. */
export function rule(core: Core, fn: string, params: Record<string, unknown>): Json {
  return JSON.parse(core.limitsRules(JSON.stringify({ fn, ...params })));
}

/** True when this copy of the core reads both proofs of a pacing record, as it does from 5.1.0. */
function readsBoth(core: Core): boolean {
  try {
    rule(core, 'pacing.oversight.verifyAuthorization', { authorization: {}, publicKey: '', mldsaKeys: {} });
    return true;
  } catch {
    return false; // the rule does not know the member
  }
}

/**
 * A record the core made, signed by `by` with both of its keys. An older core reads
 * only the Ed25519 proof, so there the record carries that one alone.
 */
export function signAs(core: Core, by: Identity, record: Json): Json {
  const signed = signBoth(core, record, by, iso(new Date()));
  return readsBoth(core) ? signed : { ...signed, proof: signed.proof[0] };
}

/** What a check needs to read both proofs: each signer's ML-DSA key, by DID. */
export const checkedWith = (core: Core, ...signers: Identity[]) =>
  readsBoth(core) ? { mldsaKeys: mldsaKeysOf(...signers) } : {};

/** 32 random bytes in multibase base64url, as the pacing records write digests. */
export function randomDigest(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const b64 = btoa(String.fromCharCode(...Array.from(bytes)));
  return 'u' + b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** The words of a refusal, without the core's "json error: " in front. */
export const refusal = (e: unknown) => (e instanceof Error ? e.message : String(e)).replace(/^json error: /, '');
