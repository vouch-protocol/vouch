/**
 * Authority Freshness: authority state as a first-class input to trust freshness.
 *
 * Mirrors `vouch/authority_state.py` and the Rust core
 * `core/vouch-core/src/authority_state.rs`. Time-decay trust answers "how long
 * ago was this trust established". That is not enough for a high-consequence
 * agent whose mandate can be suspended seconds after a valid credential is
 * issued. This module adds the state axis: a signed `AuthorityState` credential
 * carrying a monotonic `authorityEpoch` and a `status`, plus the collapse rule
 * that rejects a voucher minted under a stale epoch for a state-freshness
 * action, even when its time-decay trust still passes.
 *
 * The credential is a plain VC Data Model 2.0 object signed with the shared
 * `eddsa-jcs-2022` Data Integrity path, so it canonicalizes byte-identically
 * across every language binding. The interop vector is shared under
 * `test-vectors/authority-state/`.
 */

import * as crypto from 'crypto';

import {
  buildProof,
  ed25519RawPublicKey,
  isStrictEd25519PublicKeyObject,
  verifyProof,
  type BuildProofOptions,
} from './data-integrity';
import { grantDigest } from './grant-chain';
import { decode as decodeMultikey } from './multikey';
import { checkClockSkew, parseProtocolTime, windowState } from './timefmt';
import { VC_CONTEXT_V2, VOUCH_CONTEXT_V1, VC_TYPE } from './vc';
import { lifetimeMs } from './lifetime';

export const AUTHORITY_STATE_TYPE = 'AuthorityState';

// Authority status vocabulary. `active` is the only value under which a
// state-freshness-requiring action may proceed; every other value is an
// authority-relevant transition that MUST bump `authorityEpoch`.
export const STATUS_ACTIVE = 'active';
export const STATUS_SUSPENDED = 'suspended';
export const STATUS_INCIDENT = 'incident';
export const STATUS_EXPOSURE_BREACHED = 'exposure_breached';
export const STATUS_REVOKED = 'revoked';

export const VALID_AUTHORITY_STATUSES: readonly string[] = [
  STATUS_ACTIVE,
  STATUS_SUSPENDED,
  STATUS_INCIDENT,
  STATUS_EXPOSURE_BREACHED,
  STATUS_REVOKED,
];

// Consequence tiers, ordered by how much a stale authority view is tolerated.
// Shared vocabulary with bounded-staleness revocation.
export const CONSEQUENCE_ROUTINE = 'routine';
export const CONSEQUENCE_SENSITIVE = 'sensitive';
export const CONSEQUENCE_CRITICAL = 'critical';

export const VALID_CONSEQUENCE_TIERS: readonly string[] = [
  CONSEQUENCE_ROUTINE,
  CONSEQUENCE_SENSITIVE,
  CONSEQUENCE_CRITICAL,
];

/** Raised when an AuthorityState credential is malformed. */
export class AuthorityStateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuthorityStateError';
  }
}

/** A whole number from 0 to 2^53-1, the range every binding holds exactly. */
function isEpoch(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isValidStatus(status: unknown): status is string {
  return typeof status === 'string' && VALID_AUTHORITY_STATUSES.includes(status);
}

// --------------------------------------------------------------------------- //
// The AuthorityState credential
// --------------------------------------------------------------------------- //

export interface AuthorityStateCredentialSubject {
  id: string;
  authorityEpoch: number;
  status: string;
}

export interface AuthorityStateCredential {
  '@context': string[];
  id: string;
  type: string[];
  issuer: string;
  validFrom: string;
  validUntil: string;
  credentialSubject: AuthorityStateCredentialSubject;
  proof?: unknown;
}

/**
 * Inputs to build an unsigned AuthorityState credential. Deterministic and
 * clock-free in the style of the Rust core: the caller supplies the id and the
 * validity window. `validUntil` may be given directly, or derived from a
 * `Date` `validFrom` plus `validSeconds` (default 300).
 */
export interface BuildAuthorityStateOptions {
  issuerDid: string;
  authorityEpoch: number;
  status?: string;
  credentialId: string;
  validFrom: string | Date;
  validUntil?: string | Date;
  validSeconds?: number;
  /** The DID the state is about; defaults to `issuerDid` when omitted. */
  subjectDid?: string;
}

/**
 * Construct an unsigned AuthorityState credential.
 *
 * The wire shape is a plain VC Data Model 2.0 credential so it canonicalizes
 * byte-identically across every language binding. The caller attaches a Data
 * Integrity proof (`buildProof`) signed by the authority's key before
 * publishing it.
 */
export function buildAuthorityState(
  opts: BuildAuthorityStateOptions
): AuthorityStateCredential {
  const epoch = opts.authorityEpoch;
  if (!Number.isInteger(epoch)) {
    throw new AuthorityStateError('authorityEpoch must be an integer');
  }
  if (!isEpoch(epoch)) {
    throw new AuthorityStateError(
      `authorityEpoch must be a whole number from 0 to 2^53-1, got ${epoch}`
    );
  }
  const status = opts.status ?? STATUS_ACTIVE;
  if (!isValidStatus(status)) {
    throw new AuthorityStateError(
      `status must be one of ${JSON.stringify(VALID_AUTHORITY_STATUSES)}, got ${JSON.stringify(status)}`
    );
  }
  if (!opts.issuerDid) {
    throw new AuthorityStateError('issuerDid is required');
  }

  const validFrom = isoString(opts.validFrom);
  let validUntil: string;
  if (opts.validUntil !== undefined) {
    validUntil = isoString(opts.validUntil);
  } else {
    const base =
      opts.validFrom instanceof Date
        ? opts.validFrom
        : parseProtocolTime(validFrom);
    const seconds = opts.validSeconds ?? 300;
    validUntil = isoString(new Date(base.getTime() + lifetimeMs(seconds)));
  }

  // Field insertion order matches the Python and Rust builders. JCS re-sorts
  // keys during canonicalization, so this is cosmetic for the signature, but it
  // keeps the emitted JSON identical to the shared interop vector.
  return {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    id: opts.credentialId,
    type: [VC_TYPE, AUTHORITY_STATE_TYPE],
    issuer: opts.issuerDid,
    validFrom,
    validUntil,
    credentialSubject: {
      id: opts.subjectDid ?? opts.issuerDid,
      authorityEpoch: epoch,
      status,
    },
  };
}

/**
 * Build and sign an AuthorityState credential in one step (eddsa-jcs-2022).
 * Mirrors `sign_vouch_credential`: build, then attach a Data Integrity proof
 * via the shared `buildProof`. Sign with `proofOpts.privateKey` (in process) or
 * `proofOpts.sign` (a callback that keeps the key outside this process).
 */
export function signAuthorityState(
  opts: BuildAuthorityStateOptions,
  proofOpts: BuildProofOptions
): AuthorityStateCredential {
  const credential = buildAuthorityState(opts);
  const proof = buildProof(
    credential as unknown as Record<string, unknown>,
    proofOpts
  );
  return { ...credential, proof };
}

/**
 * The outcome of verifying an AuthorityState credential. Proof validity and
 * temporal validity are reported separately so "bad signature" is
 * distinguished from "expired", mirroring the Rust `VerifyResult`.
 *
 * `proofValid` also requires the proof to be bound to the issuer: a single
 * proof object with proofPurpose `assertionMethod` and a verificationMethod of
 * the issuer's DID, the issuer being a non-empty string.
 */
export interface AuthorityVerifyResult {
  proofValid: boolean;
  timeValid: boolean;
}

/** A credential, or its JSON text. See `verifyAuthorityState` on the text form. */
type AuthorityStateInput =
  | AuthorityStateCredential
  | Record<string, unknown>
  | string;

/**
 * Verify an AuthorityState credential's Data Integrity proof and validity
 * window. Same shape as the Rust `verify`: the type MUST be, or include,
 * `AuthorityState`, the `eddsa-jcs-2022` proof is checked against `publicKey`
 * and bound to the issuer, and the temporal window is checked against `nowIso`
 * with `clockSkewSeconds` of tolerance.
 *
 * validFrom and validUntil must be strings, the subject an object, the status
 * one of the five known values and the epoch a whole number from 0 to 2^53-1;
 * anything else throws `AuthorityStateError`.
 *
 * Pass the JSON text when it comes from outside. A parsed object cannot tell
 * the epoch `5.0` from `5`, because JavaScript has one number type, and the
 * reference refuses an epoch written as a float. From text, the literal is
 * checked.
 *
 * `publicKey` accepts a Node `KeyObject`, raw 32-byte Ed25519 key bytes, a
 * Multikey (`z`-prefixed) string, a JWK object, or a JWK JSON string.
 */
export function verifyAuthorityState(
  credential: AuthorityStateInput,
  publicKey: crypto.KeyObject | Uint8Array | string | Record<string, unknown>,
  nowIso: string,
  clockSkewSeconds = 30
): AuthorityVerifyResult {
  const { cred, epochLiteral } = readInput(credential);
  const typeField = cred.type;
  const types = Array.isArray(typeField)
    ? typeField
    : typeof typeField === 'string'
      ? [typeField]
      : [];
  if (!types.every((t) => typeof t === 'string') || !types.includes(AUTHORITY_STATE_TYPE)) {
    throw new AuthorityStateError('credential is not an AuthorityState');
  }

  const key = coerceEd25519PublicKey(publicKey);
  if (!key) {
    throw new AuthorityStateError('could not coerce public key to Ed25519');
  }

  let proofValid: boolean;
  try {
    proofValid = verifyProof(cred, key) && proofBoundToIssuer(cred);
  } catch {
    proofValid = false;
  }
  // A did:key names its own key: nothing else can sign for it, whatever key
  // the caller passed.
  const issuer = authorityIssuer(cred);
  if (issuer !== undefined && issuer.startsWith('did:key:')) {
    const own = didKeyEd25519(issuer);
    if (own === null || !sameKey(own, key)) proofValid = false;
  }

  // The shape the reference enforces at verify time.
  readEpochOf(cred, epochLiteral);
  readAuthorityStatus(cred);
  const timeValid = verifyTemporal(cred, nowIso, clockSkewSeconds);
  return { proofValid, timeValid };
}

/**
 * Read `credentialSubject.authorityEpoch` without verifying the proof. For
 * deciding which of two credentials is newer; never a substitute for
 * `verifyAuthorityState`. The epoch is a whole number from 0 to 2^53-1. Pass
 * the JSON text to have a float literal such as `5.0` refused (see
 * `verifyAuthorityState`).
 */
export function readAuthorityEpoch(credential: AuthorityStateInput): number {
  const { cred, epochLiteral } = readInput(credential);
  return readEpochOf(cred, epochLiteral);
}

function readEpochOf(
  cred: Record<string, unknown>,
  epochLiteral: string | undefined
): number {
  const subject = cred.credentialSubject;
  const epoch =
    subject && typeof subject === 'object' && !Array.isArray(subject)
      ? (subject as Record<string, unknown>).authorityEpoch
      : undefined;
  if (!isEpoch(epoch)) {
    throw new AuthorityStateError('missing or invalid authorityEpoch');
  }
  if (epochLiteral !== undefined && !/^-?(0|[1-9][0-9]*)$/.test(epochLiteral)) {
    throw new AuthorityStateError('authorityEpoch must be written as an integer');
  }
  return epoch === 0 ? 0 : epoch; // -0 reads as 0
}

/** Read `credentialSubject.status` without verifying the proof. */
export function readAuthorityStatus(credential: AuthorityStateInput): string {
  const subject = readInput(credential).cred.credentialSubject;
  const status =
    subject && typeof subject === 'object' && !Array.isArray(subject)
      ? (subject as Record<string, unknown>).status
      : undefined;
  if (!isValidStatus(status)) {
    throw new AuthorityStateError('missing or invalid status');
  }
  return status;
}

// --------------------------------------------------------------------------- //
// The collapse rule: consequence -> freshness policy
// --------------------------------------------------------------------------- //

/**
 * How a consequence tier treats authority state.
 *
 * - `enforceEpoch`: reject a voucher minted under an epoch older than the
 *   highest epoch the verifier has learned for the authority.
 * - `requireLiveCosign`: do not trust any cached epoch; require a live M-of-N
 *   co-sign read at action time.
 */
export interface FreshnessRule {
  enforceEpoch: boolean;
  requireLiveCosign: boolean;
}

/**
 * The consequence -> policy map. `routine` gets time-decay only; `sensitive`
 * collapses the window on a stale epoch; `critical` additionally demands a live
 * co-sign. Deployments MAY substitute their own map; the tier ordering is the
 * normative part.
 */
export const AUTHORITY_FRESHNESS_POLICY: Record<string, FreshnessRule> = {
  [CONSEQUENCE_ROUTINE]: { enforceEpoch: false, requireLiveCosign: false },
  [CONSEQUENCE_SENSITIVE]: { enforceEpoch: true, requireLiveCosign: false },
  [CONSEQUENCE_CRITICAL]: { enforceEpoch: true, requireLiveCosign: true },
};

/** The outcome of an Authority Freshness evaluation. */
export interface AuthorityFreshnessVerdict {
  allow: boolean;
  tier: string;
  reason: string;
}

/**
 * Decide whether an action passes the Authority Freshness gate.
 *
 * `voucherEpoch` / `lastSeenEpoch` are null or undefined when unknown.
 * `currentStatus` is null or undefined when the verifier holds no current
 * AuthorityState. `liveCosignOk` is the verified-fresh state of a live co-sign,
 * for the `critical` tier only. An unknown tier coerces to `critical`
 * (fail-closed).
 *
 * Decision order (first failure wins):
 *   tier == routine                            -> ALLOW (time-decay only)
 *   currentStatus known and not active         -> DENY  authority_status_not_active
 *   requireLiveCosign and not liveCosignOk     -> DENY  live_cosign_required
 *   enforceEpoch, epoch unavailable            -> DENY  authority_epoch_unknown
 *   enforceEpoch, voucherEpoch < lastSeen      -> DENY  authority_epoch_stale
 *   otherwise                                  -> ALLOW
 */
/**
 * Render an epoch for a reason code; "?" when absent, so the string is
 * identical across every language binding.
 */
function epochStr(epoch: number | null | undefined): string {
  return epoch == null ? '?' : String(epoch);
}

export function evaluateAuthorityFreshness(
  tier: string,
  voucherEpoch: number | null | undefined,
  lastSeenEpoch: number | null | undefined,
  currentStatus?: string | null,
  liveCosignOk?: boolean | null,
  policy: Record<string, FreshnessRule> = AUTHORITY_FRESHNESS_POLICY
): AuthorityFreshnessVerdict {
  for (const [name, value] of [
    ['voucherEpoch', voucherEpoch],
    ['lastSeenEpoch', lastSeenEpoch],
  ] as const) {
    if (value != null && !isEpoch(value)) {
      throw new RangeError(`${name} must be a whole number from 0 to 2^53 - 1`);
    }
  }
  const canonicalTier = VALID_CONSEQUENCE_TIERS.includes(tier)
    ? tier
    : CONSEQUENCE_CRITICAL;
  const rule =
    policy[canonicalTier] ?? { enforceEpoch: true, requireLiveCosign: true };
  const mk = (allow: boolean, reason: string): AuthorityFreshnessVerdict => ({
    allow,
    tier: canonicalTier,
    reason,
  });

  if (!rule.enforceEpoch && !rule.requireLiveCosign) {
    return mk(true, 'routine tier: time-decay only');
  }

  if (currentStatus != null && currentStatus !== STATUS_ACTIVE) {
    return mk(false, `authority_status_not_active:status=${currentStatus}`);
  }

  if (rule.requireLiveCosign && liveCosignOk !== true) {
    return mk(false, `live_cosign_required:tier=${canonicalTier}`);
  }

  if (rule.enforceEpoch) {
    if (voucherEpoch == null || lastSeenEpoch == null) {
      // An absent epoch renders as "?" so the reason code is identical in every
      // language binding. Pinned by the interop vector.
      return mk(
        false,
        `authority_epoch_unknown:voucher=${epochStr(voucherEpoch)},seen=${epochStr(lastSeenEpoch)}`
      );
    }
    if (voucherEpoch < lastSeenEpoch) {
      return mk(
        false,
        `authority_epoch_stale:seen=${lastSeenEpoch},voucher=${voucherEpoch}`
      );
    }
  }

  return mk(true, `${canonicalTier} tier: authority state fresh`);
}

// --------------------------------------------------------------------------- //
// helpers
// --------------------------------------------------------------------------- //

function isoString(value: string | Date): string {
  if (typeof value === 'string') return value;
  // RFC 3339 / XML Schema dateTime, second precision with a Z suffix.
  return value.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/**
 * Check the credential's validity window against `nowIso` with the given clock
 * skew tolerance (seconds). Mirrors the Rust `verify_temporal`: false when the
 * window is missing/unparseable, when now is past `validUntil` beyond skew, or
 * before `validFrom` beyond skew.
 */
function verifyTemporal(
  credential: Record<string, unknown>,
  nowIso: string,
  clockSkewSeconds: number
): boolean {
  // The one strict protocol-time grammar, compared to the nanosecond. A
  // missing bound, a malformed time or skew, or an inverted window is false.
  if (typeof credential.validFrom !== 'string' || typeof credential.validUntil !== 'string') {
    return false;
  }
  try {
    return windowState(nowIso, credential.validFrom, credential.validUntil, clockSkewSeconds) === 'ok';
  } catch {
    return false;
  }
}

/** A credential object, or JSON text parsed with the epoch's literal kept. */
function readInput(credential: AuthorityStateInput): {
  cred: Record<string, unknown>;
  epochLiteral: string | undefined;
} {
  if (typeof credential !== 'string') {
    return { cred: credential as Record<string, unknown>, epochLiteral: undefined };
  }
  let parsed: unknown;
  try {
    parsed = parseJsonNoDuplicates(credential);
  } catch {
    throw new AuthorityStateError('credential is not valid JSON, or names a key twice');
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new AuthorityStateError('credential must be a JSON object');
  }
  return {
    cred: parsed as Record<string, unknown>,
    epochLiteral: findEpochLiteral(credential),
  };
}

// --------------------------------------------------------------------------- //
// Authority state by reference: issuer binding, content digest, voucher fields
// --------------------------------------------------------------------------- //

/** Refusal reasons of the authority-state-by-reference rules, the same text in every binding. */
export const AUTHORITY_STATE_MISSING = 'authority_state_missing';
export const AUTHORITY_STATE_DIGEST_MISMATCH = 'authority_state_digest_mismatch';
export const AUTHORITY_ISSUER_UNTRUSTED = 'authority_issuer_untrusted';
/** The largest AuthorityState a heartbeat carries or a validator takes (JCS bytes). */
export const MAX_AUTHORITY_STATE_BYTES = 8192;

/**
 * Parse JSON text with a key named twice in one object refused (JSON readers
 * resolve that differently, so every reader must see the same object). Keys
 * are compared after unescaping, as the reference compares them. Throws on
 * text that is not JSON or names a key twice.
 */
export function parseJsonNoDuplicates(text: string): unknown {
  const value = JSON.parse(text) as unknown;
  let i = 0;
  const ws = (): void => {
    while (i < text.length && ' \n\r\t'.includes(text[i])) i++;
  };
  const str = (): string => {
    const start = i;
    i++;
    while (text[i] !== '"') i += text[i] === '\\' ? 2 : 1;
    i++;
    return JSON.parse(text.slice(start, i)) as string;
  };
  const walk = (): void => {
    ws();
    const c = text[i];
    if (c === '{') {
      i++;
      ws();
      const seen = new Set<string>();
      if (text[i] === '}') {
        i++;
        return;
      }
      for (;;) {
        ws();
        const key = str();
        if (seen.has(key)) throw new SyntaxError(`duplicate key ${JSON.stringify(key)}`);
        seen.add(key);
        ws();
        i++; // the colon
        walk();
        ws();
        if (text[i++] === '}') return;
      }
    }
    if (c === '[') {
      i++;
      ws();
      if (text[i] === ']') {
        i++;
        return;
      }
      for (;;) {
        walk();
        ws();
        if (text[i++] === ']') return;
      }
    }
    if (c === '"') {
      str();
      return;
    }
    while (i < text.length && !',}] \n\r\t'.includes(text[i])) i++;
  };
  walk();
  return value;
}

/**
 * The content digest of an AuthorityState: what a heartbeat signs as
 * `authorityStateDigest` and a SessionVoucher records.
 * `"u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(credential)))` over the
 * credential without its `proof`, the same encoding as `grantDigest`. Text is
 * parsed with a key named twice refused. Throws `AuthorityStateError` for
 * anything but a JSON object.
 */
export function authorityStateDigest(credential: AuthorityStateInput): string {
  let cred: unknown = credential;
  if (typeof credential === 'string') {
    try {
      cred = parseJsonNoDuplicates(credential);
    } catch (e) {
      throw new AuthorityStateError(`the AuthorityState is not JSON: ${(e as Error).message}`);
    }
  }
  if (cred === null || typeof cred !== 'object' || Array.isArray(cred)) {
    throw new AuthorityStateError('an AuthorityState must be a JSON object');
  }
  const body: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(cred as Record<string, unknown>)) {
    if (k !== 'proof') body[k] = v;
  }
  try {
    return grantDigest(body);
  } catch (e) {
    throw new AuthorityStateError(`the AuthorityState has no JCS form: ${(e as Error).message}`);
  }
}

type PublicKeyInput = crypto.KeyObject | Uint8Array | string | Record<string, unknown>;

/** The Ed25519 key a did:key DID names, or null. */
function didKeyEd25519(did: string): crypto.KeyObject | null {
  if (!did.startsWith('did:key:')) return null;
  try {
    const { algorithm, rawKey } = decodeMultikey(did.slice('did:key:'.length));
    if (algorithm !== 'Ed25519') return null;
    const key = publicKeyFromRaw(rawKey);
    return key && isStrictEd25519PublicKeyObject(key) ? key : null;
  } catch {
    return null;
  }
}

function sameKey(a: crypto.KeyObject, b: crypto.KeyObject): boolean {
  const ra = ed25519RawPublicKey(a);
  const rb = ed25519RawPublicKey(b);
  return ra !== null && rb !== null && Buffer.from(ra).equals(Buffer.from(rb));
}

/** The error for an empty trusted-authority map or list, in every language. */
export const EMPTY_TRUSTED_AUTHORITIES =
  'the trusted-authority list is empty: name at least one authority, or leave trusted_authorities out';

/** A trusted-authority map as given, or normalised; never empty. */
function trustedMap(
  trusted: Map<string, crypto.KeyObject> | Record<string, PublicKeyInput | null> | readonly string[]
): Map<string, crypto.KeyObject> {
  if (trusted instanceof Map && [...trusted.values()].every((k) => k instanceof crypto.KeyObject)) {
    if (trusted.size === 0) throw new AuthorityStateError(EMPTY_TRUSTED_AUTHORITIES);
    return trusted as Map<string, crypto.KeyObject>;
  }
  return trustedAuthorityKeys(trusted as Record<string, PublicKeyInput | null> | readonly string[]);
}

/**
 * Normalise trusted authorities to {authority DID: Ed25519 key}.
 *
 * Accepts a mapping {DID: key} (a KeyObject, raw bytes, a Multikey, a JWK, or
 * null for a did:key) or a list of did:key DIDs (each key is read from its
 * DID). An authority is always a DID bound to one key: a state counts only
 * when it verifies under the key of the DID it names as its issuer. Throws
 * `AuthorityStateError` for an empty map or list (a configuration error: it
 * would trust no one while looking set up), an entry that is not a DID with a
 * usable Ed25519 key, or a did:key given a key other than its own.
 */
export function trustedAuthorityKeys(
  trusted: Record<string, PublicKeyInput | null> | readonly string[] | Map<string, PublicKeyInput | null>
): Map<string, crypto.KeyObject> {
  let items: Array<[unknown, PublicKeyInput | null]>;
  if (Array.isArray(trusted)) items = trusted.map((did) => [did, null]);
  else if (trusted instanceof Map) items = [...trusted.entries()];
  else if (trusted !== null && typeof trusted === 'object') {
    items = Object.entries(trusted as Record<string, PublicKeyInput | null>);
  } else {
    throw new AuthorityStateError('trusted authorities must be {DID: key} or a list of did:key DIDs');
  }
  if (items.length === 0) throw new AuthorityStateError(EMPTY_TRUSTED_AUTHORITIES);
  const out = new Map<string, crypto.KeyObject>();
  for (const [did, key] of items) {
    if (typeof did !== 'string' || !did.startsWith('did:')) {
      throw new AuthorityStateError(`trusted authority ${String(did)} is not a DID`);
    }
    const own = did.startsWith('did:key:') ? didKeyEd25519(did) : null;
    let resolved: crypto.KeyObject | null = own;
    if (key !== null && key !== undefined) {
      try {
        resolved = coerceEd25519PublicKey(key);
      } catch {
        resolved = null;
      }
      if (resolved && !isStrictEd25519PublicKeyObject(resolved)) resolved = null;
    }
    if (!resolved) throw new AuthorityStateError(`trusted authority ${did}: no usable Ed25519 key`);
    if (own && !sameKey(own, resolved)) {
      throw new AuthorityStateError(`trusted authority ${did}: the key is not the one its DID names`);
    }
    out.set(did, resolved);
  }
  return out;
}

/** The verified content of an AuthorityState credential. */
export interface AuthorityStatePassport {
  issuerDid: string;
  subjectDid: string;
  authorityEpoch: number;
  status: string;
  validFrom: string;
  validUntil: string;
}

/** Whose key an AuthorityState must verify under. See `verifyAuthorityStateBound`. */
export interface AuthorityBinding {
  trustedAuthorities?: Map<string, crypto.KeyObject> | Record<string, PublicKeyInput | null> | readonly string[];
  publicKey?: PublicKeyInput;
  issuerDid?: string;
}

/**
 * Verify an AuthorityState under its own issuer's key.
 *
 * - With `trustedAuthorities` the key is the one trusted for the DID the state
 *   names as its issuer; a state from any other issuer is refused
 *   (`publicKey` is then not used).
 * - With `publicKey`, pass `issuerDid` too: the state must name that issuer.
 *   Without it the key is taken as the issuer's on the caller's word (the old
 *   form).
 * - With neither, only a did:key issuer verifies, under the key its DID names.
 *
 * A did:key issuer's state verifies only under its own key, whatever key is
 * passed. Returns the passport, or null for any refusal however malformed the
 * credential (text with a key named twice included). Throws only for a clock
 * skew outside 0 to 120, or malformed or empty `trustedAuthorities`.
 */
export function verifyAuthorityStateBound(
  credential: AuthorityStateInput,
  binding: AuthorityBinding,
  nowIso: string,
  clockSkewSeconds = 30
): AuthorityStatePassport | null {
  checkClockSkew(clockSkewSeconds);
  const trusted = binding.trustedAuthorities === undefined ? undefined : trustedMap(binding.trustedAuthorities);
  let cred: Record<string, unknown>;
  try {
    cred = readInput(credential).cred;
  } catch {
    return null;
  }
  if (cred === null || typeof cred !== 'object' || Array.isArray(cred)) return null;
  const claimed = authorityIssuer(cred);
  if (claimed === undefined) return null;
  if (binding.issuerDid !== undefined && binding.issuerDid !== claimed) return null;
  let key: PublicKeyInput | null | undefined;
  if (trusted !== undefined) key = trusted.get(claimed);
  else if (binding.publicKey !== undefined) key = binding.publicKey;
  else key = didKeyEd25519(claimed);
  if (key === null || key === undefined) return null;
  try {
    const r = verifyAuthorityState(credential, key, nowIso, clockSkewSeconds);
    if (!r.proofValid || !r.timeValid) return null;
    const subject = cred.credentialSubject as Record<string, unknown>;
    const subjectId = subject.id;
    return {
      issuerDid: claimed,
      subjectDid: typeof subjectId === 'string' && subjectId !== '' ? subjectId : claimed,
      authorityEpoch: readAuthorityEpoch(credential),
      status: readAuthorityStatus(cred),
      validFrom: cred.validFrom as string,
      validUntil: cred.validUntil as string,
    };
  } catch {
    return null;
  }
}

/**
 * The fields a SessionVoucher records from a verified AuthorityState: all four
 * or none. A lone `authorityEpoch` (written by validators before authority
 * state by reference) is an agent's own claim: it is ignored, never trusted.
 */
export const VOUCHER_AUTHORITY_FIELDS: readonly string[] = [
  'authorityStateDigest',
  'authorityEpoch',
  'authorityStatus',
  'authorityIssuer',
];

/**
 * Why a voucher's authority fields (in its `credentialSubject`) are not well
 * formed, or null. A voucher verifier refuses such a voucher as
 * `voucher_malformed:<problem>`; the epoch's own range is checked apart.
 */
export function voucherAuthorityProblem(subject: unknown): string | null {
  if (subject === null || typeof subject !== 'object' || Array.isArray(subject)) return null;
  const s = subject as Record<string, unknown>;
  const present = VOUCHER_AUTHORITY_FIELDS.filter((name) => Object.prototype.hasOwnProperty.call(s, name));
  if (present.length === 0 || (present.length === 1 && present[0] === 'authorityEpoch')) return null;
  if (present.length !== VOUCHER_AUTHORITY_FIELDS.length) {
    return 'the authority fields must be all present or all absent';
  }
  for (const name of ['authorityStateDigest', 'authorityStatus', 'authorityIssuer']) {
    if (typeof s[name] !== 'string' || s[name] === '') return `${name} must be a non-empty string`;
  }
  return null;
}

/** The authority record of a SessionVoucher. */
export interface VoucherAuthority {
  digest: string;
  epoch: number;
  status: string;
  issuer: string;
}

/**
 * The authority record of a voucher, or null when it carries none. A lone
 * `authorityEpoch` counts as none: a voucher's epoch counts only with its
 * `authorityStateDigest` (a state the validator verified). Read only after the
 * voucher verified.
 */
export function voucherAuthority(voucher: unknown): VoucherAuthority | null {
  if (voucher === null || typeof voucher !== 'object' || Array.isArray(voucher)) return null;
  const subject = (voucher as Record<string, unknown>).credentialSubject;
  if (subject === null || typeof subject !== 'object' || Array.isArray(subject)) return null;
  const s = subject as Record<string, unknown>;
  if (voucherAuthorityProblem(s) !== null || !Object.prototype.hasOwnProperty.call(s, 'authorityStateDigest')) {
    return null;
  }
  if (!isEpoch(s.authorityEpoch)) return null;
  return {
    digest: s.authorityStateDigest as string,
    epoch: s.authorityEpoch === 0 ? 0 : s.authorityEpoch,
    status: s.authorityStatus as string,
    issuer: s.authorityIssuer as string,
  };
}

/**
 * The epoch a verifier may take from a voucher for Authority Freshness: the
 * recorded one, or null for a voucher without the four authority fields.
 */
export function voucherAuthorityEpoch(voucher: unknown): number | null {
  return voucherAuthority(voucher)?.epoch ?? null;
}

/** The outcome of `checkAttachedAuthorityState`. */
export interface AttachedAuthorityVerdict {
  ok: boolean;
  reason: string | null;
  passport: AuthorityStatePassport | null;
}

/**
 * Check the AuthorityState attached to a call against the trusted authorities
 * and the call's voucher, as a verifier does before Authority Freshness:
 *
 * - no state, or one that does not parse: `authority_state_missing`;
 * - its issuer is not a trusted authority: `authority_issuer_untrusted`;
 * - it does not verify under that issuer's key, or its subject is not the
 *   caller: `authority_state_missing`;
 * - the voucher records no authority, another digest or another issuer:
 *   `authority_state_digest_mismatch`.
 *
 * On success the passport's epoch and status are what Authority Freshness
 * compares; an epoch is never learned from a voucher. Throws for an empty
 * trusted-authority map or list (a configuration error).
 */
export function checkAttachedAuthorityState(
  state: AuthorityStateInput | null | undefined,
  trustedAuthorities: Map<string, crypto.KeyObject> | Record<string, PublicKeyInput | null> | readonly string[],
  voucher: unknown,
  caller: string | null | undefined,
  nowIso: string,
  clockSkewSeconds = 30
): AttachedAuthorityVerdict {
  checkClockSkew(clockSkewSeconds);
  const keys = trustedMap(trustedAuthorities);
  const no = (reason: string): AttachedAuthorityVerdict => ({ ok: false, reason, passport: null });
  if (state === null || state === undefined) return no(AUTHORITY_STATE_MISSING);
  let cred: Record<string, unknown>;
  try {
    cred = readInput(state).cred;
  } catch {
    return no(AUTHORITY_STATE_MISSING);
  }
  if (cred === null || typeof cred !== 'object' || Array.isArray(cred)) return no(AUTHORITY_STATE_MISSING);
  const issuer = authorityIssuer(cred);
  if (issuer === undefined || !keys.has(issuer)) return no(AUTHORITY_ISSUER_UNTRUSTED);
  const passport = verifyAuthorityStateBound(state, { trustedAuthorities: keys }, nowIso, clockSkewSeconds);
  if (passport === null || !caller || passport.subjectDid !== caller) return no(AUTHORITY_STATE_MISSING);
  let digest: string;
  try {
    digest = authorityStateDigest(cred);
  } catch {
    return no(AUTHORITY_STATE_MISSING);
  }
  const recorded = voucher === null || voucher === undefined ? null : voucherAuthority(voucher);
  if (recorded === null || recorded.digest !== digest || recorded.issuer !== issuer) {
    return no(AUTHORITY_STATE_DIGEST_MISMATCH);
  }
  return { ok: true, reason: null, passport };
}

/**
 * The issuer DID as the reference reads it for an AuthorityState: a non-empty
 * string, or the first entry of a non-empty list when that is one. An issuer
 * object is refused.
 */
function authorityIssuer(cred: Record<string, unknown>): string | undefined {
  const issuer = cred.issuer;
  const first = Array.isArray(issuer) ? issuer[0] : issuer;
  return typeof first === 'string' && first !== '' ? first : undefined;
}

/**
 * True when the proof is one object made for `assertionMethod` with a
 * verificationMethod of the issuer's DID (the part before `#`).
 */
function proofBoundToIssuer(cred: Record<string, unknown>): boolean {
  const proof = cred.proof;
  if (proof === null || typeof proof !== 'object' || Array.isArray(proof)) return false;
  const p = proof as Record<string, unknown>;
  const issuer = authorityIssuer(cred);
  if (issuer === undefined || p.proofPurpose !== 'assertionMethod') return false;
  const vm = p.verificationMethod;
  return typeof vm === 'string' && vm !== '' && vm.split('#', 1)[0] === issuer;
}

/**
 * The raw text of `credentialSubject.authorityEpoch` in well-formed JSON text
 * (the last one when a key repeats, as JSON.parse reads it), or undefined when
 * it cannot be found. Lets a verifier tell `5.0` and `1e2` from `5`.
 */
function findEpochLiteral(text: string): string | undefined {
  let i = 0;
  let found: string | undefined;
  const skipSpace = (): void => {
    while (i < text.length && ' \n\r\t'.includes(text[i])) i++;
  };
  const readString = (): string => {
    const start = i;
    i++;
    while (text[i] !== '"') i += text[i] === '\\' ? 2 : 1;
    i++;
    return JSON.parse(text.slice(start, i)) as string;
  };
  const readValue = (path: string[]): void => {
    skipSpace();
    const c = text[i];
    if (c === '{') {
      i++;
      skipSpace();
      if (text[i] === '}') {
        i++;
        return;
      }
      for (;;) {
        skipSpace();
        const key = readString();
        skipSpace();
        i++; // the colon
        readValue(path.length < 2 ? [...path, key] : [...path, '']);
        skipSpace();
        if (text[i++] === '}') return;
      }
    }
    if (c === '[') {
      i++;
      skipSpace();
      if (text[i] === ']') {
        i++;
        return;
      }
      for (;;) {
        readValue(path.length < 2 ? [...path, '[]'] : [...path, '']);
        skipSpace();
        if (text[i++] === ']') return;
      }
    }
    if (c === '"') {
      readString();
      return;
    }
    const start = i;
    while (i < text.length && !',}] \n\r\t'.includes(text[i])) i++;
    if (path.length === 2 && path[0] === 'credentialSubject' && path[1] === 'authorityEpoch') {
      found = text.slice(start, i);
    }
  };
  try {
    readValue([]);
  } catch {
    return undefined;
  }
  return found;
}

function coerceEd25519PublicKey(
  publicKey: crypto.KeyObject | Uint8Array | string | Record<string, unknown>
): crypto.KeyObject | null {
  if (publicKey instanceof crypto.KeyObject) {
    return publicKey;
  }
  if (publicKey instanceof Uint8Array || Buffer.isBuffer(publicKey)) {
    return publicKeyFromRaw(new Uint8Array(publicKey as Uint8Array));
  }
  if (typeof publicKey === 'string') {
    if (publicKey.startsWith('did:key:')) return didKeyEd25519(publicKey);
    if (publicKey.startsWith('z')) {
      try {
        const { algorithm, rawKey } = decodeMultikey(publicKey);
        if (algorithm !== 'Ed25519') return null;
        return publicKeyFromRaw(rawKey);
      } catch {
        return null;
      }
    }
    try {
      return jwkToKeyObject(JSON.parse(publicKey) as Record<string, unknown>);
    } catch {
      return null;
    }
  }
  if (typeof publicKey === 'object' && publicKey !== null) {
    return jwkToKeyObject(publicKey as Record<string, unknown>);
  }
  return null;
}

function publicKeyFromRaw(raw: Uint8Array): crypto.KeyObject | null {
  if (raw.length !== 32) return null;
  const x = Buffer.from(raw).toString('base64url');
  return crypto.createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x } as crypto.JsonWebKey,
    format: 'jwk',
  });
}

function jwkToKeyObject(jwk: Record<string, unknown>): crypto.KeyObject | null {
  if (jwk.kty === 'OKP' && jwk.crv === 'Ed25519') {
    return crypto.createPublicKey({
      key: jwk as crypto.JsonWebKey,
      format: 'jwk',
    });
  }
  return null;
}
