/**
 * Vouch Protocol TypeScript SDK Types
 */

import type { VouchCredential, Intent, DelegationLink } from './vc';
import type { DidLogFetcher, VersionRecord } from './did-webvh';

export type { VouchCredential, Intent, DelegationLink };

/**
 * Passport returned after successful verification of a legacy JWS token.
 */
export interface Passport {
  /** Subject DID */
  sub: string;
  /** Issuer DID */
  iss: string;
  /** Issued at timestamp */
  iat: number;
  /** Expiration timestamp */
  exp: number;
  /** Unique token ID */
  jti: string;
  /** Signed payload */
  payload: Record<string, unknown>;
  /** Raw JWT claims */
  rawClaims: Record<string, unknown>;
}

/**
 * Result of legacy JWS verification.
 */
export interface VerificationResult {
  isValid: boolean;
  passport: Passport | null;
  error?: string;
}

/**
 * Verified Verifiable Credential under Vouch Protocol v1.0.
 *
 * Returned by `Verifier.verify()` and
 * `Verifier.checkVouchCredential()`. Parallel to the legacy `Passport`,
 * new code should prefer this type.
 */
export interface CredentialPassport {
  /** credentialSubject.id, the agent's DID */
  sub: string;
  /** issuer DID */
  iss: string;
  /** ISO 8601 timestamp string */
  validFrom: string;
  /** ISO 8601 timestamp string */
  validUntil: string;
  /** Credential id, e.g. "urn:uuid:..." */
  credentialId: string;
  /** Intent payload (action, target, resource) */
  intent: Intent;
  /** Convenience accessor: intent.action. */
  action?: string;
  /** Convenience accessor: intent.target. */
  target?: string;
  /** Convenience accessor: intent.resource. */
  resource?: string;
  /** Issuer DID. Alias for `iss`. */
  issuer: string;
  /** True if the credential's validity window has passed (no skew). */
  isExpired: boolean;
  /** Optional self-reported reputation score in [0, 100] */
  reputationScore?: number;
  /** Ordered delegation chain from root to current */
  delegationChain: DelegationLink[];
  /** Full verified credential */
  rawCredential: VouchCredential;
  /**
   * The credential's `parentGrantDigest` when it has one. A credential that
   * carries one is a sub-grant: it verifies on its own (its signature and
   * window), but whether it was made under a trusted chain is checked with its
   * grant chain, by verifying a credential signed under it or the chain
   * presented as a fleet chain (`verifyDelegatedChain`).
   */
  parentGrantDigest?: string;
}

/**
 * Result of credential verification (modern path).
 */
export interface CredentialVerificationResult {
  isValid: boolean;
  passport: CredentialPassport | null;
  error?: string;
  /** The issuer's Ed25519 key (Multikey) the credential verified under, when valid. */
  issuerKey?: string;
}

/**
 * Configuration for Signer
 */
export interface SignerConfig {
  /** Private key in JWK format (JSON string or object) */
  privateKey: string | JWKKey;
  /** DID identifier for the signer */
  did: string;
  /** Default token expiry in seconds (default: 300) */
  defaultExpirySeconds?: number;
}

/**
 * Configuration for Verifier
 */
export interface VerifierConfig {
  /** Map of trusted DIDs to their public keys */
  trustedRoots?: Record<string, string | JWKKey>;
  /** Clock skew tolerance in seconds (default: 30) */
  clockSkewSeconds?: number;
  /**
   * The record of the highest version seen of each did:webvh issuer, so a log
   * served later rolled back or forked is refused: by default the
   * process-wide `DEFAULT_WEBVH_RECORD`, or your own (anything with `get` and
   * `put`), or `false` for none.
   */
  didWebvhRecord?: VersionRecord | boolean | null;
  /**
   * Optional `url -> bytes` that gets did:webvh logs instead of the built-in
   * HTTPS fetch. The log is checked in full either way.
   */
  fetchDidLog?: DidLogFetcher;
}

/**
 * JWK Key structure
 */
export interface JWKKey {
  kty: string;
  crv?: string;
  x?: string;
  d?: string;
  kid?: string;
}

/**
 * Options for issuing a Vouch Credential (modern path).
 */
export interface SignOptions {
  /**
   * Intent payload. MUST contain action, target, resource once merged with the
   * named fields below. Pass the whole intent here, or use the
   * action/target/resource shortcuts, or combine them (named fields win).
   */
  intent?: Intent;
  /** Intent action (alternative to intent.action). */
  action?: string;
  /** Intent target (alternative to intent.target). */
  target?: string;
  /** Intent resource (alternative to intent.resource). */
  resource?: string;
  /** Override the default validity window in seconds. */
  validSeconds?: number;
  /** Optional self-reported reputation score in [0, 100]. */
  reputationScore?: number;
  /** Override the issued-at moment (default: now). */
  validFrom?: Date;
  /** Optional credential id, defaults to a fresh UUID URN. */
  credentialId?: string;
  /**
   * The grant this credential is signed under, naming this signer as its
   * delegatee: a root grant (an object), or a grant chain (a list of grants,
   * root first, as `grantChain` returns). A credential gets one delegation
   * link per grant. A new grant (its intent names a delegatee) is a sub-grant
   * instead: it carries no links, only `parentGrantDigest`, the digest of the
   * last grant; hand its delegatee `grantChain(parent, grant)`. The
   * non-expansion and resource-narrowing rules apply (Specification §9.3,
   * §9.4).
   */
  parentCredential?: VouchCredential | VouchCredential[];
  /** Pre-built delegation chain to attach (advanced). */
  delegationChain?: DelegationLink[];
}
