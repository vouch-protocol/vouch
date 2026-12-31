/**
 * Vouch Protocol TypeScript SDK Types
 */

import type { VouchCredential, Intent, DelegationLink } from './vc';
import type { GrantKeySource } from './parent-check';
import type { DidLogFetcher, VersionRecord } from './did-webvh';
import type { RefusalCode } from './help';

export type { VouchCredential, Intent, DelegationLink };

/**
 * Passport returned after successful verification of a legacy JWS token.
 */
export interface Passport {
  /** Subject DID */
  sub: string;
  /** Issuer DID */
  issuer: string;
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
  issuer: string;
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
  /**
   * The DID whose grant said which post-quantum key is this agent's, when
   * that grant is all this verifier has it from. Left out when the key was
   * pinned, looked up or published, or none was used. Read it before you give
   * this DID something of its own: the signer of that grant stands behind the
   * key. New in 6.1.0.
   */
  keyNamedBy?: string;
}

/**
 * The answer of `verify`.
 */
export interface VerifyOutcome {
  /** Whether the credential passed every check. Accept only when `valid === true`. */
  valid: boolean;
  passport: CredentialPassport | null;
  /** Why the credential was refused. */
  reason?: string;
  /** The issuer's Ed25519 key (Multikey) the credential verified under, when valid. */
  issuerKey?: string;
  /** The verifier budget limit reached ("size" or "depth"), when `reason` is `verifier_budget_exceeded`. */
  limit?: string;
  /**
   * For a log: which proof a grant or a status list was refused over, "a proof whose key is
   * not known" or "a post-quantum proof is missing". `reason` is the same with and without it.
   */
  cause?: string;
  /**
   * For a refusal over the validity window whose signature holds: the signed end time (expired) or
   * start time (not yet valid), in UTC ISO 8601 with Z. Left out otherwise, since unsigned times could
   * have been changed.
   */
  windowTime?: string;
  /** The DID or the grant's digest on the server's own revoked list (`vouch revoke`) that refused it. */
  revokedEntry?: string;
  /** What to do next, in one or two plain sentences, when the credential was refused and the table has help for it. */
  help?: string;
  /**
   * One fixed word for `reason`, the same in every language, when a chain of grants was refused or the credential was
   * already used (see `REFUSAL_CODES`). Left out when the credential is valid or the refusal has no code.
   */
  code?: RefusalCode;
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
  /**
   * The identity's saved ML-DSA key: ML-DSA-44 (a 1312-byte public key and
   * its 2560-byte secret key) or ML-DSA-65 (1952 and 4032 bytes), for
   * example from a key file. Without it the signer holds no post-quantum
   * key: it signs only with `postQuantum: false`, and refuses otherwise. A
   * key is never made up on the spot, because no verifier could know it.
   */
  mldsaKey?: { publicKey: Uint8Array; secretKey: Uint8Array };
  /**
   * The identity's SLH-DSA-SHA2-128s secret key (64 bytes, the #key-3 slot).
   * A signer that holds one adds an `slhdsa128-jcs-2024` proof to its
   * post-quantum proof sets.
   */
  slhdsa128SecretKey?: Uint8Array;
}

/**
 * Configuration for Verifier
 */
export interface VerifierConfig {
  /**
   * Who this verifier trusts to start a delegation chain: one DID, a list of DIDs, or a map of DIDs to their public
   * keys. A bare domain means its did:web. The keys in a map are also used for those issuers. A DID given without a
   * key may start a chain, and its key is found from the DID. An empty list or map trusts nobody.
   */
  trustedRoot?: string | string[] | Record<string, string | JWKKey>;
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
  /** What the action spends (alternative to intent.amount), for a grant that caps spending. 0 when it spends nothing. */
  amount?: number;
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
  /**
   * Answers a grant issuer's DID with its key, to check the parent grants'
   * signatures with (a did:key needs none). A grant that does not verify is
   * refused. One whose key is not at hand is signed under, with one warning:
   * signing fetches nothing.
   */
  keyResolver?: GrantKeySource['keyResolver'];
  /** DID documents of grant issuers, by DID, for the same check. */
  documents?: GrantKeySource['documents'];
  /** Pre-built delegation chain to attach (advanced). */
  delegationChain?: DelegationLink[];
  /**
   * Add the post-quantum proof (true by default): the credential then
   * carries a proof set, the Ed25519 proof plus the ML-DSA proof of the key
   * the signer holds (and SLH-DSA when it holds that key). `false` signs
   * with the Ed25519 key alone. A signer with no ML-DSA key, or whose key is
   * held elsewhere, refuses unless this is `false`.
   */
  postQuantum?: boolean;
  /**
   * The post-quantum proofs of the proof set, by cryptosuite name: the
   * ML-DSA suite of the key held (`mldsa44-jcs-2024` or
   * `mldsa65-jcs-2024`), `slhdsa128-jcs-2024`, or one of each. Left out, the
   * set carries the ML-DSA proof, plus the SLH-DSA proof when the signer
   * holds an SLH-DSA key. The Ed25519 proof is always there.
   */
  postQuantumSuites?: string[];
}
