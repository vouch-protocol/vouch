'use client';

import { iso, type Core, type Json } from '../_shared/wasm';

/** A throwaway identity made in this browser, with its public key as a Multikey. */
export type Keyholder = { seed_b64: string; public_b64: string; multikey: string; did_key: string };

export const keyholder = (core: Core): Keyholder => JSON.parse(core.generateEd25519());

/** One pacing rule of the core, such as `pacing.fuse.verify`. A refusal throws. */
export function rule(core: Core, fn: string, params: Record<string, unknown>): Json {
  return JSON.parse(core.limitsRules(JSON.stringify({ fn, ...params })));
}

/** A record the core made, signed by `by` with an eddsa-jcs-2022 proof. */
export function signAs(core: Core, by: Keyholder, record: Json): Json {
  const method = `${by.did_key}#${by.did_key.slice('did:key:'.length)}`;
  return JSON.parse(core.sign(JSON.stringify(record), by.seed_b64, method, iso(new Date())));
}

/** 32 random bytes in multibase base64url, as the pacing records write digests. */
export function randomDigest(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const b64 = btoa(String.fromCharCode(...Array.from(bytes)));
  return 'u' + b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** The words of a refusal, without the core's "json error: " in front. */
export const refusal = (e: unknown) => (e instanceof Error ? e.message : String(e)).replace(/^json error: /, '');
