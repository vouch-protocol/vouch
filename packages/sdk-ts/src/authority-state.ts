/**
 * Authority Freshness: authority state as a first-class input to trust freshness.
 *
 * Every rule here runs in the Rust core (`core/vouch-core/src/authority_state.rs`,
 * through `./core`), the same code as every other Vouch Protocol SDK. Time-decay trust answers "how long
 * ago was this trust established". That is not enough for a high-consequence
 * agent whose mandate can be suspended seconds after a valid credential is
 * issued. This module adds the state axis: a signed `AuthorityState` credential
 * carrying a monotonic `authorityEpoch` and a `status`, plus the collapse rule
 * that rejects a live pass minted under a stale epoch for a state-freshness
 * action, even when its time-decay trust still passes.
 *
 * The credential is a plain VC Data Model 2.0 object signed with the shared
 * `eddsa-jcs-2022` Data Integrity path, so it canonicalizes byte-identically
 * across every language binding. The interop vector is shared under
 * `test-vectors/authority-state/`.
 */

import * as crypto from 'crypto';

import { core, coreMessage, toJsonText } from './core';
import { buildProof, ed25519RawPublicKey, isStrictEd25519PublicKeyObject, type BuildProofOptions } from './data-integrity';
import { buildProofSet, hybridVerificationMethodPair } from './data-integrity-hybrid';
import { decode as decodeMultikey } from './multikey';
import { requiresPostQuantum, signsPostQuantum } from './pq-defaults';
import { mldsaMultikey } from './robotics/post-quantum-rule';
import { checkMembers, type RecordChecking, type RecordSigning } from './record-proofs';
import { checkClockSkew, parseProtocolTime } from './timefmt';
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

/** A whole number from 0 to 2^53-1, the range every binding holds exactly. */
function isEpoch(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

/** Run a core call; its refusal becomes an `AuthorityStateError`. */
function inCore<T>(fn: () => T): T {
  try {
    return fn();
  } catch (error) {
    if (error instanceof AuthorityStateError || error instanceof RangeError) throw error;
    // core-wasm 4.4.0 puts "json error: " in front; removable once sdk-ts needs core-wasm 4.4.1 or later.
    throw new AuthorityStateError(coreMessage(error).replace(/^json error: /, ''));
  }
}

/** A credential as the core reads it: its JSON text (text is passed as it is). */
function credentialText(credential: AuthorityStateInput): string {
  if (typeof credential === 'string') return credential;
  try {
    return toJsonText(credential);
  } catch (e) {
    throw new AuthorityStateError(`the AuthorityState has no JCS form: ${(e as Error).message}`);
  }
}

/** A key as raw Ed25519 bytes in base64, or null when it is not one. */
function keyBase64(key: PublicKeyInput): string | null {
  let obj: crypto.KeyObject | null;
  try {
    obj = coerceEd25519PublicKey(key);
  } catch {
    obj = null;
  }
  const raw = obj && isStrictEd25519PublicKeyObject(obj) ? ed25519RawPublicKey(obj) : null;
  return raw ? Buffer.from(raw).toString('base64') : null;
}

/** Trusted authorities as the core reads them: `{DID: base64 key, or both its keys}`. */
export function trustedJson(trusted: TrustedAuthorities): string {
  const out: Record<string, unknown> = {};
  for (const [did, { ed25519, mldsa }] of trustedPins(trusted)) {
    const key = keyBase64(ed25519);
    out[did] = mldsa === undefined ? key : { ed25519: key, mldsa };
  }
  return JSON.stringify(out);
}

/** The second signature's key and rule, as the core's calls take them. */
function secondKey(options: RecordChecking): { mldsaPublicKey?: string; requirePostQuantum: boolean } {
  return checkMembers(options) as { mldsaPublicKey?: string; requirePostQuantum: boolean };
}

function isoString(value: string | Date): string {
  if (typeof value === 'string') return value;
  // RFC 3339 / XML Schema dateTime, second precision with a Z suffix.
  return value.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/**
 * Construct an unsigned AuthorityState credential.
 *
 * The wire shape is a plain VC Data Model 2.0 credential so it canonicalizes
 * byte-identically across every language binding. The caller attaches a Data
 * Integrity proof (`buildProof`) signed by the authority's key before
 * publishing it.
 */
export function buildAuthorityState(opts: BuildAuthorityStateOptions): AuthorityStateCredential {
  const epoch = opts.authorityEpoch;
  if (!Number.isInteger(epoch)) throw new AuthorityStateError('authorityEpoch must be an integer');
  const validFrom = isoString(opts.validFrom);
  let validUntil: string;
  if (opts.validUntil !== undefined) {
    validUntil = isoString(opts.validUntil);
  } else {
    const base = opts.validFrom instanceof Date ? opts.validFrom : parseProtocolTime(validFrom);
    validUntil = isoString(new Date(base.getTime() + lifetimeMs(opts.validSeconds ?? 300)));
  }
  if (!opts.issuerDid) throw new AuthorityStateError('issuerDid is required');
  return inCore(() =>
    JSON.parse(
      core().buildAuthorityState(
        opts.issuerDid,
        opts.credentialId,
        epoch,
        opts.status ?? STATUS_ACTIVE,
        validFrom,
        validUntil,
        opts.subjectDid
      )
    )
  ) as AuthorityStateCredential;
}

/** The keys that sign an AuthorityState, and how. */
export interface AuthorityStateSigning extends BuildProofOptions, RecordSigning {
  /** The authority's ML-DSA secret key, raw bytes (new in 5.1.0 of Vouch Protocol). */
  mldsaSecretKey?: Uint8Array;
}

/**
 * Build and sign an AuthorityState credential in one step, with two proofs:
 * Ed25519 (`proofOpts.privateKey`) and ML-DSA (`proofOpts.mldsaSecretKey`).
 * `postQuantum: false` signs with the Ed25519 key alone, as
 * `proofOpts.sign` (a callback that keeps the key outside this process) must.
 *
 * @throws AuthorityStateError two proofs are asked for, and a key is missing.
 */
export function signAuthorityState(
  opts: BuildAuthorityStateOptions,
  proofOpts: AuthorityStateSigning
): AuthorityStateCredential {
  const credential = buildAuthorityState(opts);
  const document = credential as unknown as Record<string, unknown>;
  const { mldsaSecretKey, postQuantum, ...ed25519 } = proofOpts;
  if (!signsPostQuantum(postQuantum)) return { ...credential, proof: buildProof(document, ed25519) };
  if (ed25519.sign || !ed25519.privateKey) {
    throw new AuthorityStateError(
      `the key of ${opts.issuerDid} is held elsewhere, so it signs with the Ed25519 key alone: sign with postQuantum: false`
    );
  }
  if (!mldsaSecretKey) {
    throw new AuthorityStateError(
      'an AuthorityState is signed with two keys: give mldsaSecretKey (`vouch init --add-post-quantum-key` adds one), ' +
        'or sign with postQuantum: false'
    );
  }
  const methods = hybridVerificationMethodPair(ed25519.verificationMethod);
  const proof = buildProofSet(document, {
    ed25519PrivateKey: ed25519.privateKey,
    ed25519VerificationMethod: methods.ed25519,
    mldsaSecretKey,
    mldsaVerificationMethod: methods.mldsa,
    proofPurpose: ed25519.proofPurpose,
    created: ed25519.created,
  });
  return { ...credential, proof };
}

/**
 * The outcome of verifying an AuthorityState credential. Proof validity and
 * temporal validity are reported separately so "bad signature" is
 * distinguished from "expired".
 *
 * `proofValid` also requires each proof to be bound to the issuer: proofPurpose
 * `assertionMethod` and a verificationMethod of the issuer's DID, the issuer
 * being a non-empty string.
 */
export interface AuthorityVerifyResult {
  proofValid: boolean;
  timeValid: boolean;
}

/** A credential, or its JSON text. See `verifyAuthorityState` on the text form. */
type AuthorityStateInput = AuthorityStateCredential | Record<string, unknown> | string;

/**
 * Verify an AuthorityState credential's Data Integrity proofs and validity
 * window: the type MUST be, or include, `AuthorityState`, the
 * `eddsa-jcs-2022` proof is checked against `publicKey` and the ML-DSA proof
 * against `options.mldsaPublicKey`, both bound to the issuer, and the temporal window is checked against `nowIso` with
 * `clockSkewSeconds` of tolerance.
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
 *
 * A state with one proof, made with 5.0.0 or older, is checked with
 * `requirePostQuantum: false`.
 */
export function verifyAuthorityState(
  credential: AuthorityStateInput,
  publicKey: crypto.KeyObject | Uint8Array | string | Record<string, unknown>,
  nowIso: string,
  clockSkewSeconds = 30,
  options: RecordChecking = {}
): AuthorityVerifyResult {
  const { mldsaPublicKey, requirePostQuantum } = secondKey(options);
  const text = credentialText(credential);
  const key = keyBase64(publicKey);
  if (!key) throw new AuthorityStateError('could not coerce public key to Ed25519');
  const r = inCore(() =>
    JSON.parse(core().verifyAuthorityState(text, key, nowIso, clockSkewSeconds, mldsaPublicKey, requirePostQuantum))
  ) as AuthorityVerifyResult;
  return { proofValid: r.proofValid, timeValid: r.timeValid };
}

/**
 * Read `credentialSubject.authorityEpoch` without verifying the proof. For
 * deciding which of two credentials is newer; never a substitute for
 * `verifyAuthorityState`. The epoch is a whole number from 0 to 2^53-1. Pass
 * the JSON text to have a float literal such as `5.0` refused (see
 * `verifyAuthorityState`).
 */
export function readAuthorityEpoch(credential: AuthorityStateInput): number {
  const text = credentialText(credential);
  const epoch = inCore(() => core().readAuthorityEpoch(text));
  return epoch === 0 ? 0 : epoch; // -0 reads as 0
}

/** Read `credentialSubject.status` without verifying the proof. */
export function readAuthorityStatus(credential: AuthorityStateInput): string {
  const text = credentialText(credential);
  return inCore(() => core().readAuthorityStatus(text));
}

// --------------------------------------------------------------------------- //
// The collapse rule: consequence -> freshness policy
// --------------------------------------------------------------------------- //

/**
 * How a consequence tier treats authority state.
 *
 * - `enforceEpoch`: reject a live pass minted under an epoch older than the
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
 * `livePassEpoch` / `lastSeenEpoch` are null or undefined when unknown.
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
 *   enforceEpoch, livePassEpoch < lastSeen      -> DENY  authority_epoch_stale
 *   otherwise                                  -> ALLOW
 *
 * @throws RangeError an epoch is given but is not a whole number from 0 to 2^53 - 1.
 */
export function evaluateAuthorityFreshness(
  tier: string,
  livePassEpoch: number | null | undefined,
  lastSeenEpoch: number | null | undefined,
  currentStatus?: string | null,
  liveCosignOk?: boolean | null,
  policy: Record<string, FreshnessRule> = AUTHORITY_FRESHNESS_POLICY
): AuthorityFreshnessVerdict {
  for (const [name, value] of [
    ['livePassEpoch', livePassEpoch],
    ['lastSeenEpoch', lastSeenEpoch],
  ] as const) {
    if (value != null && !isEpoch(value)) {
      throw new RangeError(`${name} must be a whole number from 0 to 2^53 - 1`);
    }
  }
  const request = {
    tier,
    livePassEpoch: livePassEpoch ?? null,
    lastSeenEpoch: lastSeenEpoch ?? null,
    currentStatus: currentStatus ?? null,
    liveCosignOk: liveCosignOk ?? null,
    policy,
  };
  return JSON.parse(core().evaluateAuthorityFreshnessPolicy(toJsonText(request))) as AuthorityFreshnessVerdict;
}

// --------------------------------------------------------------------------- //
// Authority state by reference: issuer binding, content digest, livePass fields
// --------------------------------------------------------------------------- //

/** Refusal reasons of the authority-state-by-reference rules, the same text in every binding. */
export const AUTHORITY_STATE_MISSING = 'authority_state_missing';
export const AUTHORITY_STATE_DIGEST_MISMATCH = 'authority_state_digest_mismatch';
export const AUTHORITY_ISSUER_UNTRUSTED = 'authority_issuer_untrusted';
/** The largest AuthorityState a heartbeat carries or a vitals service takes (JCS bytes). */
export const MAX_AUTHORITY_STATE_BYTES = 8192;

/**
 * Parse JSON text with a key named twice in one object refused (JSON readers
 * resolve that differently, so every reader must see the same object). Keys
 * are compared after unescaping, as the reference compares them. Throws on
 * text that is not JSON or names a key twice.
 */
export function parseJsonNoDuplicates(text: string): unknown {
  const value = JSON.parse(text) as unknown;
  try {
    core().checkJsonNoDuplicates(text);
  } catch (error) {
    // core-wasm 4.4.0 puts "json error: " in front; removable once sdk-ts needs core-wasm 4.4.1 or later.
    throw new SyntaxError(coreMessage(error).replace(/^json error: /, ''));
  }
  return value;
}

/**
 * The content digest of an AuthorityState: what a heartbeat signs as
 * `authorityStateDigest` and a LivePass records.
 * `"u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(credential)))` over the
 * credential without its `proof`, the same encoding as `grantDigest`. Text is
 * parsed with a key named twice refused. Throws `AuthorityStateError` for
 * anything but a JSON object.
 */
export function authorityStateDigest(credential: AuthorityStateInput): string {
  const text = credentialText(credential);
  return inCore(() => core().authorityStateDigest(text));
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

/**
 * An authority's two keys, as in a policy's `trust.keys` (new in 5.1.0 of
 * Vouch Protocol). A did:key may leave out `ed25519`: its DID names that key.
 */
export interface AuthorityKeys {
  ed25519?: PublicKeyInput | null;
  /** Raw bytes or a "u" Multikey. */
  mldsa?: Uint8Array | string;
}

/** The authorities a caller trusts: `{DID: its keys}`, or a list of did:key DIDs. */
export type TrustedAuthorities =
  | Map<string, PublicKeyInput | AuthorityKeys | null>
  | Record<string, PublicKeyInput | AuthorityKeys | null>
  | readonly string[];

function isPin(given: unknown): given is AuthorityKeys {
  return (
    typeof given === 'object' &&
    given !== null &&
    !(given instanceof Uint8Array) &&
    !(given instanceof crypto.KeyObject) &&
    ('ed25519' in given || 'mldsa' in given)
  );
}

/** {@link trustedAuthorityKeys} with each authority's ML-DSA key beside its Ed25519 one. */
function trustedPins(trusted: TrustedAuthorities): Map<string, { ed25519: crypto.KeyObject; mldsa?: string }> {
  let items: Array<[unknown, PublicKeyInput | AuthorityKeys | null]>;
  if (Array.isArray(trusted)) items = trusted.map((did) => [did, null]);
  else if (trusted instanceof Map) items = [...trusted.entries()];
  else if (trusted !== null && typeof trusted === 'object') items = Object.entries(trusted);
  else throw new AuthorityStateError('trusted authorities must be {DID: key} or a list of did:key DIDs');
  if (items.length === 0) throw new AuthorityStateError(EMPTY_TRUSTED_AUTHORITIES);
  const out = new Map<string, { ed25519: crypto.KeyObject; mldsa?: string }>();
  for (const [did, given] of items) {
    if (typeof did !== 'string' || !did.startsWith('did:')) {
      throw new AuthorityStateError(`trusted authority ${String(did)} is not a DID`);
    }
    let key: PublicKeyInput | null | undefined;
    let mldsa: string | undefined;
    if (isPin(given)) {
      const extra = Object.keys(given).find((name) => name !== 'ed25519' && name !== 'mldsa');
      if (extra !== undefined) throw new AuthorityStateError(`trusted authority ${did}: unknown key '${extra}'`);
      key = given.ed25519;
      if (given.mldsa !== undefined && given.mldsa !== null) {
        mldsa = mldsaMultikey(given.mldsa);
        if (mldsa === undefined) throw new AuthorityStateError(`trusted authority ${did}: no usable ML-DSA key`);
      }
    } else key = given;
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
    out.set(did, { ed25519: resolved, mldsa });
  }
  return out;
}

/**
 * Normalise trusted authorities to {authority DID: Ed25519 key}.
 *
 * Accepts a mapping {DID: key} (a KeyObject, raw bytes, a Multikey, a JWK, or
 * null for a did:key), or both keys of the authority (`{ed25519, mldsa}`), or a list of did:key DIDs (each key is read from its
 * DID). An authority is always a DID bound to one key: a state counts only
 * when it verifies under the key of the DID it names as its issuer. Throws
 * `AuthorityStateError` for an empty map or list (a configuration error: it
 * would trust no one while looking set up), an entry that is not a DID with a
 * usable Ed25519 key, or a did:key given a key other than its own.
 */
export function trustedAuthorityKeys(trusted: TrustedAuthorities): Map<string, crypto.KeyObject> {
  return new Map([...trustedPins(trusted)].map(([did, { ed25519 }]) => [did, ed25519]));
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
export interface AuthorityBinding extends RecordChecking {
  trustedAuthorities?: TrustedAuthorities;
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
 * credential (text with a key named twice included).
 *
 * A state carries two proofs, so name both keys of the authority:
 * `{ed25519, mldsa}` in `trustedAuthorities`, or `mldsaPublicKey` beside
 * `publicKey`. `requirePostQuantum: false` takes a state with one, made with
 * 5.0.0 or older. Throws only for a clock
 * skew outside 0 to 120, or malformed or empty `trustedAuthorities`.
 */
export function verifyAuthorityStateBound(
  credential: AuthorityStateInput,
  binding: AuthorityBinding,
  nowIso: string,
  clockSkewSeconds = 30
): AuthorityStatePassport | null {
  checkClockSkew(clockSkewSeconds);
  const { mldsaPublicKey, requirePostQuantum } = secondKey(binding);
  const trusted = binding.trustedAuthorities === undefined ? undefined : trustedJson(binding.trustedAuthorities);
  let text: string;
  try {
    text = credentialText(credential);
  } catch {
    return null;
  }
  let key: string | undefined;
  if (trusted === undefined && binding.publicKey !== undefined) {
    const b64 = keyBase64(binding.publicKey);
    if (b64 === null) return null;
    key = b64;
  }
  const r = inCore(() =>
    JSON.parse(
      core().verifyAuthorityStateBound(
        text,
        trusted,
        key,
        binding.issuerDid,
        nowIso,
        clockSkewSeconds,
        mldsaPublicKey,
        requirePostQuantum
      )
    )
  ) as { valid: boolean; passport: AuthorityStatePassport | null };
  return r.valid ? r.passport : null;
}

/**
 * The fields a LivePass records from a verified AuthorityState: all four
 * or none. A lone `authorityEpoch` (written by vitals services before authority
 * state by reference) is an agent's own claim: it is ignored, never trusted.
 */
export const LIVE_PASS_AUTHORITY_FIELDS: readonly string[] = [
  'authorityStateDigest',
  'authorityEpoch',
  'authorityStatus',
  'authorityIssuer',
];

/**
 * Why a live pass's authority fields (in its `credentialSubject`) are not well
 * formed, or null. A live pass verifier refuses such a live pass as
 * `live_pass_malformed:<problem>`; the epoch's own range is checked apart.
 */
export function livePassAuthorityProblem(subject: unknown): string | null {
  let text: string;
  try {
    // Only the four fields are read and no signature is checked, so a wide
    // number elsewhere in the subject does not hide their problem.
    text = toJsonText(subject ?? null, false);
  } catch {
    return null;
  }
  return core().livePassAuthorityProblem(text) ?? null;
}

/** The authority record of a LivePass. */
export interface LivePassAuthority {
  digest: string;
  epoch: number;
  status: string;
  issuer: string;
}

/**
 * The authority record of a live pass, or null when it carries none. A lone
 * `authorityEpoch` counts as none: a live pass's epoch counts only with its
 * `authorityStateDigest` (a state the vitals service verified). Read only after the
 * livePass verified.
 */
export function livePassAuthority(livePass: unknown): LivePassAuthority | null {
  let text: string;
  try {
    text = toJsonText(livePass ?? null);
  } catch {
    return null;
  }
  return JSON.parse(core().livePassAuthority(text)) as LivePassAuthority | null;
}

/**
 * The epoch a verifier may take from a live pass for Authority Freshness: the
 * recorded one, or null for a live pass without the four authority fields.
 */
export function livePassAuthorityEpoch(livePass: unknown): number | null {
  return livePassAuthority(livePass)?.epoch ?? null;
}

/** The outcome of `checkAttachedAuthorityState`. */
export interface AttachedAuthorityVerdict {
  ok: boolean;
  reason: string | null;
  passport: AuthorityStatePassport | null;
}

/**
 * Check the AuthorityState attached to a call against the trusted authorities
 * and the call's live pass, as a verifier does before Authority Freshness:
 *
 * - no state, or one that does not parse: `authority_state_missing`;
 * - its issuer is not a trusted authority: `authority_issuer_untrusted`;
 * - it does not verify under that issuer's key, or its subject is not the
 *   caller: `authority_state_missing`;
 * - the live pass records no authority, another digest or another issuer:
 *   `authority_state_digest_mismatch`.
 *
 * On success the passport's epoch and status are what Authority Freshness
 * compares; an epoch is never learned from a live pass. Throws for an empty
 * trusted-authority map or list (a configuration error).
 */
export function checkAttachedAuthorityState(
  state: AuthorityStateInput | null | undefined,
  trustedAuthorities: TrustedAuthorities,
  livePass: unknown,
  caller: string | null | undefined,
  nowIso: string,
  clockSkewSeconds = 30,
  options: { requirePostQuantum?: boolean } = {}
): AttachedAuthorityVerdict {
  checkClockSkew(clockSkewSeconds);
  const both = requiresPostQuantum(options.requirePostQuantum);
  const trusted = trustedJson(trustedAuthorities);
  const no = (reason: string): AttachedAuthorityVerdict => ({ ok: false, reason, passport: null });
  if (state === null || state === undefined) return no(AUTHORITY_STATE_MISSING);
  let text: string;
  let livePassText: string | undefined;
  try {
    text = credentialText(state);
  } catch {
    return no(AUTHORITY_STATE_MISSING);
  }
  try {
    livePassText = livePass === null || livePass === undefined ? undefined : toJsonText(livePass);
  } catch {
    livePassText = undefined;
  }
  return inCore(() =>
    JSON.parse(
      core().checkAttachedAuthorityState(text, trusted, livePassText, caller || undefined, nowIso, clockSkewSeconds, both)
    )
  ) as AttachedAuthorityVerdict;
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
