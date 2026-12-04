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

import { parseDidWeb } from './did-resolve';
import { DidWebvhError, parseDidWebvh } from './did-webvh';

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
 * did:web identifier.
 *
 * @throws TrustedRootError the value is neither.
 */
export function normalizeRoot(value: unknown): string {
  if (typeof value !== 'string' || !value || value !== value.trim()) {
    throw new TrustedRootError('a trusted root is a DID or a domain name');
  }
  const shown = JSON.stringify(value.slice(0, 80));
  if (value.startsWith('did:')) {
    const first = value.indexOf(':', 4);
    if (first <= 4 || first === value.length - 1 || /\s/.test(value)) {
      throw new TrustedRootError(`not a DID: ${shown}`);
    }
    if (value.startsWith('did:web:')) {
      try {
        parseDidWeb(value);
      } catch (e) {
        throw new TrustedRootError((e as Error).message);
      }
    }
    if (value.startsWith('did:webvh:')) {
      // A did:webvh root is that exact DID: its SCID pins one log, so it is
      // never widened to the domain or to the did:web DID there.
      try {
        parseDidWebvh(value);
      } catch (e) {
        if (e instanceof DidWebvhError) throw new TrustedRootError(e.message);
        throw e;
      }
    }
    return value;
  }
  const did = 'did:web:' + value.replace(/:/g, '%3A');
  try {
    parseDidWeb(did);
  } catch {
    throw new TrustedRootError(`not a DID or a domain name: ${shown} (for example yourcompany.com)`);
  }
  return did;
}

/**
 * The refusal for a chained credential when nobody named a trusted root. A
 * refusal names the chain's starting point in place of "<root DID>".
 */
export const NO_TRUSTED_ROOTS_MESSAGE =
  "the chain's starting point is not trusted: run `vouch trust <root DID>`";
