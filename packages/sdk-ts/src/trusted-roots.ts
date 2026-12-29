/**
 * Trusted starting points for delegation chains.
 *
 * A delegation chain says "A let B act, and B let C act". It is only worth
 * something if A is someone you trust. So a verifier handed a chained
 * credential needs to know which starting points (trusted roots) you accept.
 * Mirrors `vouch/trusted_roots.py`. Name them in the call
 * (`await verify(credential, key, { trustedRoots: ['yourcompany.com'] })`) or
 * in the policy file's `trust.roots`. A verifier never reads the environment
 * or a personal list.
 *
 * A bare domain is short for its did:web identifier: `yourcompany.com` means
 * `did:web:yourcompany.com`. Full DIDs (`did:web:...`, `did:key:...`,
 * `did:webvh:...`) work too. A did:webvh root is always the exact DID, SCID
 * included; a domain never stands for one.
 */

import { core, coreJson, coreMessage } from './core';

/** A trusted root is not a DID or a domain name. */
export class TrustedRootError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TrustedRootError';
  }
}

/**
 * The DID a trusted root names. A full DID is kept as it is; a bare domain
 * (`yourcompany.com`, or `yourcompany.com:8443` with a port) becomes its
 * did:web identifier. The rule runs in the Rust core.
 *
 * @throws TrustedRootError the value is neither.
 */
export function normalizeRoot(value: unknown): string {
  if (typeof value !== 'string') throw new TrustedRootError('a trusted root is a DID or a domain name');
  try {
    return coreJson<{ did: string }>(core().normalizeTrustedRoot, { root: value }).did;
  } catch (error) {
    // core-wasm 4.4.0 puts "json error: " in front; removable once sdk-ts needs core-wasm 4.4.1 or later.
    throw new TrustedRootError(coreMessage(error).replace(/^json error: /, '').replace(/^did:webvh: /, ''));
  }
}

/**
 * The refusal for a chained credential when nobody named a trusted root. A
 * refusal names the chain's starting point in place of "<root DID>".
 */
export const NO_TRUSTED_ROOTS_MESSAGE =
  "the chain's starting point is not trusted: run `vouch trust <root DID>`";
