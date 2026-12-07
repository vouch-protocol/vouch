/**
 * Verifiable Credential envelope for Vouch Protocol.
 *
 * Mirrors `vouch/vc.py`. Builds a `VouchCredential` per Specification §5:
 * a VC Data Model 2.0 credential carrying an agent's intent, optional
 * reputation, and optional delegation chain, secured by a Data Integrity
 * proof (eddsa-jcs-2022).
 */

import { lifetimeMs } from './lifetime';

export const VC_CONTEXT_V2 = 'https://www.w3.org/ns/credentials/v2';
export const VOUCH_CONTEXT_V1 = 'https://vouch-protocol.com/contexts/v1';

export const VC_TYPE = 'VerifiableCredential';
export const VOUCH_CREDENTIAL_TYPE = 'VouchCredential';
export const SESSION_VOUCHER_TYPE = 'SessionVoucher';

export const PROTOCOL_VERSION = '1.0';

export interface Intent {
  action: string;
  target: string;
  resource: string;
  [extra: string]: unknown;
}

export interface DelegationLink {
  issuer: string;
  subject: string;
  intent: Intent;
  validFrom?: string;
  validUntil?: string;
  parentProofValue?: string;
  /** The signed grant this link was derived from (Specification 9.3). */
  parentCredential?: Record<string, unknown>;
}

export interface CredentialSubject {
  id: string;
  vouchVersion: string;
  intent: Intent;
  reputationScore?: number;
  /**
   * For a sub-grant, the digest of the grant it was made under
   * (`grantDigest`). A credential carries this or a delegationChain, never both.
   */
  parentGrantDigest?: string;
  delegationChain?: DelegationLink[];
}

export interface VouchCredential {
  '@context': string[];
  id: string;
  type: string[];
  issuer: string;
  validFrom: string;
  validUntil: string;
  credentialSubject: CredentialSubject;
  credentialStatus?: unknown;
  proof?: unknown;
}

export interface BuildVouchCredentialOptions {
  issuerDid: string;
  intent: Intent;
  validSeconds?: number;
  reputationScore?: number;
  delegationChain?: DelegationLink[];
  credentialId?: string;
  validFrom?: Date;
  credentialStatus?: Record<string, unknown>;
  /**
   * For a sub-grant, the digest of the grant it is made under (`grantDigest`),
   * written to `credentialSubject.parentGrantDigest`.
   */
  parentGrantDigest?: string;
}

/**
 * Construct an unsigned Vouch Credential. Caller is responsible for
 * attaching a Data Integrity proof via `buildProof`.
 *
 * `credentialStatus` is typically built via `buildStatusListEntry` to
 * reference a BitstringStatusListCredential (Specification §11.2).
 *
 * @throws Error the intent is missing a required field, or both
 *   `parentGrantDigest` and a `delegationChain` are given (a grant names its
 *   parent one way, never both).
 */
export function buildVouchCredential(
  opts: BuildVouchCredentialOptions
): VouchCredential {
  validateIntent(opts.intent);
  if ((opts.intent as unknown as Record<string, unknown>).delegatee === opts.issuerDid) {
    throw new Error('Delegation refused: a grant cannot name its own issuer as the delegatee (delegation_cycle)');
  }
  if (opts.parentGrantDigest !== undefined && opts.parentGrantDigest !== null) {
    if (typeof opts.parentGrantDigest !== 'string' || !opts.parentGrantDigest) {
      throw new Error('parentGrantDigest must be a grant digest string');
    }
    if (opts.delegationChain && opts.delegationChain.length > 0) {
      throw new Error('a credential carries parentGrantDigest or a delegationChain, never both');
    }
  }

  const issuedAt = opts.validFrom ?? new Date();
  const validSeconds = opts.validSeconds ?? 300;
  const expiresAt = new Date(issuedAt.getTime() + lifetimeMs(validSeconds));

  const subject: CredentialSubject = {
    id: opts.issuerDid,
    vouchVersion: PROTOCOL_VERSION,
    intent: opts.intent,
  };

  if (opts.reputationScore !== undefined) {
    subject.reputationScore = Math.max(
      0,
      Math.min(100, Math.floor(opts.reputationScore))
    );
  }

  if (opts.parentGrantDigest !== undefined && opts.parentGrantDigest !== null) {
    subject.parentGrantDigest = opts.parentGrantDigest;
  }

  if (opts.delegationChain && opts.delegationChain.length > 0) {
    subject.delegationChain = opts.delegationChain;
  }

  const vc: VouchCredential = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    id: opts.credentialId ?? newUuidUrn(),
    type: [VC_TYPE, VOUCH_CREDENTIAL_TYPE],
    issuer: opts.issuerDid,
    validFrom: iso(issuedAt),
    validUntil: iso(expiresAt),
    credentialSubject: subject,
  };

  if (opts.credentialStatus !== undefined) {
    vc.credentialStatus = opts.credentialStatus;
  }

  return vc;
}

/** A non-empty string, or a non-empty list of non-empty strings. */
function isScopeValue(v: unknown): boolean {
  if (typeof v === 'string') return v.length > 0;
  return Array.isArray(v) && v.length > 0 && v.every((i) => typeof i === 'string' && i.length > 0);
}

/** `did:<method>:<id>` with a non-empty method and id. */
function isDidText(v: string): boolean {
  if (!v.startsWith('did:')) return false;
  const rest = v.slice(4);
  const colon = rest.indexOf(':');
  return colon > 0 && colon < rest.length - 1;
}

/**
 * The rules the Rust core applies before signing (Specification 5.4.1):
 * `action` and `target` are a non-empty string or a non-empty list of
 * non-empty strings, `delegatee`, when present, is a DID, a grant (an intent
 * that names a delegatee) may leave `target` out, and `resource` is a
 * non-empty string.
 */
function validateIntent(intent: Intent): void {
  if (!intent || typeof intent !== 'object' || Array.isArray(intent)) {
    throw new TypeError('intent must be an object');
  }
  const fields = intent as unknown as Record<string, unknown>;
  const missing = (name: string): Error =>
    new Error(
      `intent.${name} is REQUIRED (Specification §5.4.1), ` +
        'Vouch credentials MUST bind to a concrete resource'
    );
  const action = fields.action;
  if (action === undefined || action === null || action === '') throw missing('action');
  if (!isScopeValue(action)) {
    throw new Error('intent.action must be a non-empty string or a non-empty list of non-empty strings');
  }
  const hasDelegatee = Object.prototype.hasOwnProperty.call(fields, 'delegatee');
  if (hasDelegatee && !(typeof fields.delegatee === 'string' && isDidText(fields.delegatee))) {
    throw new Error('intent.delegatee is not a DID');
  }
  const target = fields.target;
  if (target === undefined || target === null) {
    if (!hasDelegatee) throw missing('target');
  } else if (target === '') {
    throw missing('target');
  } else if (!isScopeValue(target)) {
    throw new Error('intent.target must be a non-empty string or a non-empty list of non-empty strings');
  }
  const resource = fields.resource;
  if (resource === undefined || resource === null || resource === '') throw missing('resource');
  if (typeof resource !== 'string') {
    throw new Error('intent.resource is REQUIRED and must be a non-empty string');
  }
}

function newUuidUrn(): string {
  // Resolve a UUID v4 from Web Crypto so this module stays free of the Node
  // `crypto` import and is importable in React Native (Hermes). Works in:
  //   - Node 18+ and modern browsers (globalThis.crypto.randomUUID)
  //   - React Native with a getRandomValues polyfill but no randomUUID
  //     (e.g. react-native-get-random-values) via the v4 fallback below.
  const webCrypto: Crypto | undefined = (globalThis as { crypto?: Crypto }).crypto;
  if (webCrypto && typeof webCrypto.randomUUID === 'function') {
    return `urn:uuid:${webCrypto.randomUUID()}`;
  }
  if (webCrypto && typeof webCrypto.getRandomValues === 'function') {
    return `urn:uuid:${uuidV4FromRandomValues(webCrypto)}`;
  }
  throw new Error(
    'No Web Crypto RNG available to generate a credential id. Pass ' +
    '`credentialId` explicitly, or install a getRandomValues polyfill ' +
    '(e.g. react-native-get-random-values).'
  );
}

function uuidV4FromRandomValues(webCrypto: Crypto): string {
  const bytes = new Uint8Array(16);
  webCrypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
  bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant 10xx
  const hex: string[] = [];
  for (let i = 0; i < 16; i++) hex.push(bytes[i].toString(16).padStart(2, '0'));
  return (
    hex[0] + hex[1] + hex[2] + hex[3] + '-' +
    hex[4] + hex[5] + '-' +
    hex[6] + hex[7] + '-' +
    hex[8] + hex[9] + '-' +
    hex[10] + hex[11] + hex[12] + hex[13] + hex[14] + hex[15]
  );
}

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}
