/**
 * BitstringStatusList implementation for Vouch Protocol.
 *
 * Mirrors `vouch/status_list.py`. Implements credential-level revocation
 * and suspension status per VC-BITSTRING-STATUS-LIST
 * (https://www.w3.org/TR/vc-bitstring-status-list/), referenced in
 * Specification §11.2.
 *
 * Cross-implementation interop is verified against the canonical test
 * vector at `test-vectors/bitstring-status-list/vector.json`.
 */

import * as crypto from 'crypto';

import { core, coreMessage, toJsonText, wideNumbersAsZero } from './core';
import { ed25519RawPublicKey, proofNamesIssuer } from './data-integrity';
import {
  isMlDsaCryptosuite,
  MLDSA44_CRYPTOSUITE_ID,
  mldsaSuiteOfPublic,
  SLHDSA128_CRYPTOSUITE_ID,
} from './data-integrity-hybrid';
import { requiresPostQuantum } from './pq-defaults';
import { proofCall } from './proof-rules';
import {
  assertionKey,
  ed25519KeyFromDidKey,
  ed25519KeyFromDocument,
  mldsaKeyFromDocument,
  resolveDidWebDocument,
} from './did-resolve';
import { DEFAULT_WEBVH_RECORD, isDidWebvh, resolveDidWebvhForVerifier, type DidLogFetcher } from './did-webvh';
import { decode as decodeMultikey, MLDSA_ALGORITHMS, mldsaAlgorithmOfLength } from './multikey';
import { MAX_LIST_VALUES, safeFetchJson, type JsonFetcher } from './safe-fetch';
import { checkClockSkew, resolveNowNs, ProtocolTimeError } from './timefmt';
import { VC_CONTEXT_V2, VC_TYPE } from './vc';
import { lifetimeMs } from './lifetime';

// BitstringStatusList §4.2: minimum bitstring length is 131,072 bits (16 KiB).
export const DEFAULT_BITSTRING_LENGTH = 131_072;

// BitstringStatusList §4.1
export const STATUS_PURPOSE_REVOCATION = 'revocation';
export const STATUS_PURPOSE_SUSPENSION = 'suspension';
export const STATUS_PURPOSE_MESSAGE = 'message';

export const VALID_STATUS_PURPOSES = [
  STATUS_PURPOSE_REVOCATION,
  STATUS_PURPOSE_SUSPENSION,
  STATUS_PURPOSE_MESSAGE,
] as const;

export type StatusPurpose = (typeof VALID_STATUS_PURPOSES)[number];

export const BITSTRING_STATUS_LIST_CREDENTIAL_TYPE = 'BitstringStatusListCredential';
export const BITSTRING_STATUS_LIST_SUBJECT_TYPE = 'BitstringStatusList';
export const BITSTRING_STATUS_LIST_ENTRY_TYPE = 'BitstringStatusListEntry';

// Multibase prefix for base64url-no-pad per the multibase spec.
export const MULTIBASE_BASE64URL_PREFIX = 'u';

/**
 * The largest bitstring a verifier will decompress (16 MiB, 134,217,728 bits).
 * A gzip member can expand about a thousand times, so the limit is applied
 * while decompressing, never after.
 */
export const MAX_DECODED_BITSTRING_BYTES = 16 * 1024 * 1024;

/** A status list or a status entry cannot be read or used. */
export class StatusListError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'StatusListError';
  }
}

export interface StatusListOptions {
  statusListId: string;
  statusPurpose?: StatusPurpose;
  length?: number;
}

/**
 * In-memory bitstring for credential status tracking. Bit ordering follows
 * BitstringStatusList §4.2: bit at index `i` is stored at byte `i >> 3`,
 * with bit position `7 - (i % 8)` (most significant bit first within each byte).
 *
 * @example
 * ```ts
 * import { StatusList } from '@vouch-protocol-official/sdk';
 *
 * const status = new StatusList({ statusListId: 'https://status.example.com/lists/1' });
 * const index = status.allocateIndex();
 * status.revoke(index);
 * console.log(status.isSet(index)); // true
 * ```
 */
export class StatusList {
  readonly statusListId: string;
  readonly statusPurpose: StatusPurpose;
  readonly length: number;
  private bits: Uint8Array;
  private nextIndex: number;

  constructor(opts: StatusListOptions) {
    const purpose = opts.statusPurpose ?? STATUS_PURPOSE_REVOCATION;
    const length = opts.length ?? DEFAULT_BITSTRING_LENGTH;

    if (!opts.statusListId) {
      throw new StatusListError('statusListId is required');
    }
    if (!VALID_STATUS_PURPOSES.includes(purpose)) {
      throw new StatusListError(
        `statusPurpose must be one of ${VALID_STATUS_PURPOSES.join(', ')}, got ${purpose}`
      );
    }
    if (length < DEFAULT_BITSTRING_LENGTH) {
      throw new StatusListError(
        `bitstring length must be at least ${DEFAULT_BITSTRING_LENGTH} ` +
          `per BitstringStatusList §4.2, got ${length}`
      );
    }
    if (length % 8 !== 0) {
      throw new StatusListError(
        `bitstring length must be a multiple of 8, got ${length}`
      );
    }

    this.statusListId = opts.statusListId;
    this.statusPurpose = purpose;
    this.length = length;
    this.bits = new Uint8Array(length / 8);
    this.nextIndex = 0;
  }

  /**
   * Return the next unused index and advance the cursor.
   */
  allocateIndex(): number {
    if (this.nextIndex >= this.length) {
      throw new StatusListError(
        `status list exhausted: all ${this.length} indices allocated`
      );
    }
    const idx = this.nextIndex;
    this.nextIndex += 1;
    return idx;
  }

  setStatus(index: number, value = true): void {
    this.checkIndex(index);
    const byteIdx = index >> 3;
    const bitPos = 7 - (index % 8);
    if (value) {
      this.bits[byteIdx] |= 1 << bitPos;
    } else {
      this.bits[byteIdx] &= (~(1 << bitPos)) & 0xff;
    }
  }

  getStatus(index: number): boolean {
    this.checkIndex(index);
    const byteIdx = index >> 3;
    const bitPos = 7 - (index % 8);
    return (this.bits[byteIdx] & (1 << bitPos)) !== 0;
  }

  revoke(index: number): void {
    this.setStatus(index, true);
  }

  reinstate(index: number): void {
    this.setStatus(index, false);
  }

  isSet(index: number): boolean {
    return this.getStatus(index);
  }

  /**
   * Internal accessor used by the bytes-equality interop test. Returns a
   * defensive copy of the raw bitstring (uncompressed).
   */
  rawBytes(): Uint8Array {
    return new Uint8Array(this.bits);
  }

  /**
   * Return the multibase (base64url, no pad) string of the gzip-compressed
   * bitstring per BitstringStatusList §4.2.
   *
   * The core writes it (one gzip member with a fixed header and zlib's
   * level-9 deflate stream), so every SDK gives the same text for the same
   * bits.
   */
  encode(): string {
    return statusRules<{ encodedList: string }>({
      op: 'encode',
      bits: Buffer.from(this.bits).toString('base64'),
    }).encodedList;
  }

  /**
   * Reconstruct a StatusList from its multibase encoding.
   *
   * Caller is responsible for verifying the Data Integrity proof on the
   * enclosing BitstringStatusListCredential BEFORE calling this method.
   */
  static decode(
    encoded: string,
    statusListId: string,
    statusPurpose: StatusPurpose = STATUS_PURPOSE_REVOCATION
  ): StatusList {
    if (!encoded.startsWith(MULTIBASE_BASE64URL_PREFIX)) {
      throw new StatusListError(
        `encoded list must use multibase prefix '${MULTIBASE_BASE64URL_PREFIX}' (base64url), ` +
          `got '${encoded.slice(0, 1)}'`
      );
    }

    const raw = decodeBitstring(encoded);
    const length = raw.length * 8;

    const lst = new StatusList({
      statusListId,
      statusPurpose,
      length,
    });
    lst.bits = new Uint8Array(raw);
    return lst;
  }

  private checkIndex(index: number): void {
    if (!Number.isInteger(index) || index < 0 || index >= this.length) {
      throw new StatusListError(
        `index ${index} out of range [0, ${this.length})`
      );
    }
  }

  // -----------------------------------------------------------------------
  // Persistence
  // -----------------------------------------------------------------------

  /**
   * Serialize the StatusList to a state object suitable for persistence.
   *
   * The state object carries everything needed to reconstruct the list,
   * including `nextIndex` (which is NOT recoverable from the encoded
   * bitstring alone). Issuers SHOULD persist this state after every
   * revocation or allocation and reload it on startup to avoid
   * re-allocating already-used indices.
   */
  toStateDict(): StatusListStateDict {
    return {
      version: 1,
      statusListId: this.statusListId,
      statusPurpose: this.statusPurpose,
      length: this.length,
      nextIndex: this.nextIndex,
      encodedList: this.encode(),
    };
  }

  /**
   * Reconstruct a StatusList from a state object produced by `toStateDict`.
   */
  static fromStateDict(state: StatusListStateDict): StatusList {
    const required = [
      'statusListId',
      'statusPurpose',
      'length',
      'nextIndex',
      'encodedList',
    ] as const;
    for (const key of required) {
      if (!(key in state)) {
        throw new StatusListError(`state dict missing required key: ${key}`);
      }
    }

    const lst = StatusList.decode(
      state.encodedList,
      state.statusListId,
      state.statusPurpose
    );
    if (lst.length !== state.length) {
      throw new StatusListError(
        `length mismatch: state declares ${state.length}, decoded bitstring has ${lst.length}`
      );
    }
    const nextIndex = state.nextIndex as unknown;
    if (typeof nextIndex !== 'number' || !Number.isInteger(nextIndex)) {
      throw new StatusListError('nextIndex must be an integer');
    }
    if (nextIndex < 0 || nextIndex > lst.length) {
      throw new StatusListError(
        `nextIndex ${nextIndex} out of range [0, ${lst.length}]`
      );
    }
    lst.nextIndex = nextIndex;
    return lst;
  }
}

export interface StatusListStateDict {
  version: 1;
  statusListId: string;
  statusPurpose: StatusPurpose;
  length: number;
  nextIndex: number;
  encodedList: string;
}

export interface BuildStatusListCredentialOptions {
  issuerDid: string;
  statusList: StatusList;
  credentialId?: string;
  validSeconds?: number;
  validFrom?: Date;
}

export interface BitstringStatusListCredential {
  '@context': string[];
  id: string;
  type: string[];
  issuer: string;
  validFrom: string;
  validUntil: string;
  credentialSubject: {
    id: string;
    type: string;
    statusPurpose: StatusPurpose;
    encodedList: string;
  };
  proof?: unknown;
}

/**
 * Construct an unsigned BitstringStatusListCredential VC per W3C
 * BitstringStatusList §4. Caller attaches a Data Integrity proof before
 * publishing at the URL referenced by issued credentials.
 */
export function buildStatusListCredential(
  opts: BuildStatusListCredentialOptions
): BitstringStatusListCredential {
  const issuedAt = opts.validFrom ?? new Date();
  const validSeconds = opts.validSeconds ?? 30 * 24 * 60 * 60;
  const expiresAt = new Date(issuedAt.getTime() + lifetimeMs(validSeconds));
  const listId = opts.credentialId ?? opts.statusList.statusListId;

  return {
    '@context': [VC_CONTEXT_V2],
    id: listId,
    type: [VC_TYPE, BITSTRING_STATUS_LIST_CREDENTIAL_TYPE],
    issuer: opts.issuerDid,
    validFrom: iso(issuedAt),
    validUntil: iso(expiresAt),
    credentialSubject: {
      id: `${listId}#list`,
      type: BITSTRING_STATUS_LIST_SUBJECT_TYPE,
      statusPurpose: opts.statusList.statusPurpose,
      encodedList: opts.statusList.encode(),
    },
  };
}

export interface BuildStatusListEntryOptions {
  statusListCredential: string;
  statusListIndex: number;
  statusPurpose?: StatusPurpose;
  entryId?: string;
}

export interface BitstringStatusListEntry {
  id: string;
  type: string;
  statusPurpose: StatusPurpose;
  statusListIndex: string;
  statusListCredential: string;
}

/**
 * Construct a `credentialStatus` entry for a Vouch Credential, referencing
 * a specific bit index in a published BitstringStatusListCredential.
 */
export function buildStatusListEntry(
  opts: BuildStatusListEntryOptions
): BitstringStatusListEntry {
  const purpose = opts.statusPurpose ?? STATUS_PURPOSE_REVOCATION;
  if (!VALID_STATUS_PURPOSES.includes(purpose)) {
    throw new StatusListError(
      `statusPurpose must be one of ${VALID_STATUS_PURPOSES.join(', ')}, got ${purpose}`
    );
  }
  if (!Number.isInteger(opts.statusListIndex) || opts.statusListIndex < 0) {
    throw new StatusListError('statusListIndex must be a non-negative integer');
  }
  if (!opts.statusListCredential) {
    throw new StatusListError('statusListCredential URL is required');
  }

  return {
    id: opts.entryId ?? `${opts.statusListCredential}#${opts.statusListIndex}`,
    type: BITSTRING_STATUS_LIST_ENTRY_TYPE,
    statusPurpose: purpose,
    statusListIndex: String(opts.statusListIndex),
    statusListCredential: opts.statusListCredential,
  };
}

export interface VerifyStatusOptions {
  credentialStatus: BitstringStatusListEntry | Record<string, unknown>;
  statusListCredential: BitstringStatusListCredential | Record<string, unknown>;
}

/**
 * Verify a credential's status by looking up its bit in a fetched status
 * list credential.
 *
 * Returns true if the bit is set (e.g., revoked, suspended, or message-bit-on),
 * false if the bit is in its default state.
 *
 * This applies the strict profile and reads the bit only. It does not check
 * the list's signature, its issuer or its validity window:
 * {@link checkCredentialStatus} does all of that, and is what a verifier should
 * call.
 *
 * The strict profile (checked by the core): `statusListIndex` is a string
 * matching `^(0|[1-9][0-9]*)$` inside the bitstring; `statusPurpose` is one of
 * the defined purposes on both sides and the two match; the list's `type` is
 * an array containing `BitstringStatusListCredential`; its `id` equals
 * `statusListCredential`; and `encodedList` follows {@link decodeBitstring}.
 *
 * @throws StatusListError on any deviation from the profile.
 *
 * @example
 * ```ts
 * import { StatusList, buildStatusListCredential, verifyStatus } from '@vouch-protocol-official/sdk';
 *
 * const status = new StatusList({ statusListId: 'https://status.example.com/lists/1' });
 * const index = status.allocateIndex();
 * status.revoke(index);
 * const statusListCredential = buildStatusListCredential({
 *   issuerDid: 'did:web:issuer.example.com',
 *   statusList: status,
 * });
 * const credentialStatus = {
 *   type: 'BitstringStatusListEntry',
 *   statusPurpose: 'revocation',
 *   statusListIndex: String(index),
 *   statusListCredential: 'https://status.example.com/lists/1',
 * };
 * console.log(verifyStatus({ credentialStatus, statusListCredential })); // true
 * ```
 */
export function verifyStatus(opts: VerifyStatusOptions): boolean {
  return statusRules<{ set: boolean }>({
    op: 'bit',
    credentialStatus: opts.credentialStatus ?? null,
    list: opts.statusListCredential ?? null,
  }).set;
}

/**
 * One status list rule in the core (`statusListRules`). A refusal is a
 * StatusListError with the core's reason.
 */
function statusRules<T>(request: Record<string, unknown>): T {
  let text: string;
  try {
    text = toJsonText(request);
  } catch (e) {
    throw new StatusListError(`status input has no JSON form: ${coreMessage(e)}`);
  }
  try {
    return JSON.parse(core().statusListRules(text)) as T;
  } catch (e) {
    // core-wasm 4.4.0 puts "json error: " in front; removable once sdk-ts needs core-wasm 4.4.1 or later.
    throw new StatusListError(coreMessage(e).replace(/^json error: /, ''));
  }
}

/**
 * Decode an `encodedList` under the strict profile (checked by the core).
 *
 * The value must be the multibase prefix `u` followed by base64url with no
 * padding and canonical trailing bits. It must hold exactly one gzip member
 * and nothing after it (RFC 1952: compression method 8, no reserved flag bits,
 * a correct header CRC when one is present, a correct CRC-32 and size). The
 * member decompresses to at most 16 MiB (the limit is enforced while
 * decompressing), and the bitstring must be at least 131,072 bits long.
 *
 * @throws StatusListError on any deviation from the profile.
 */
export function decodeBitstring(encoded: unknown): Uint8Array {
  if (typeof encoded !== 'string' || !encoded) {
    throw new StatusListError('encodedList must be a non-empty string');
  }
  let bits: string;
  try {
    bits = statusRules<{ bits: string }>({ op: 'decode', encodedList: encoded }).bits;
  } catch (e) {
    if (/exceeds/.test((e as Error).message)) {
      throw new StatusListError(`decoded bitstring is larger than ${MAX_DECODED_BITSTRING_BYTES} bytes`);
    }
    throw e;
  }
  return new Uint8Array(Buffer.from(bits, 'base64'));
}

function asObj(v: unknown): Record<string, unknown> | null {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

// ---------------------------------------------------------------------------
// Full status check for a credential (verifier side)
// ---------------------------------------------------------------------------

export const STATUS_OK = 'status_ok';
export const STATUS_NONE = 'no_status';
export const STATUS_REVOKED = 'revoked';
export const STATUS_SUSPENDED = 'suspended';
export const STATUS_UNAVAILABLE = 'status_unavailable';

/** A credential may list several status entries; more than this is refused. */
export const MAX_STATUS_ENTRIES = 8;

/** Largest status list credential fetched by the default fetcher (5 MiB). */
export const MAX_STATUS_LIST_BYTES = 5 * 1024 * 1024;

export interface StatusCheckResult {
  /** True when the credential may be accepted on status grounds. */
  ok: boolean;
  /** `status_ok`, `no_status`, `revoked`, `suspended` or `status_unavailable`. */
  reason: string;
  /** A short fixed explanation. Never a fetched body or a fetch error. */
  detail: string;
}

/**
 * `(issuer DID, verificationMethod id) -> key` for a status list proof: a
 * KeyObject, a Multikey string or an Ed25519 JWK for the Ed25519 proof, raw
 * bytes or a "u" Multikey for an ML-DSA proof (any level). Return null (or throw) when
 * the method is not one of the issuer's assertionMethod keys.
 */
export type StatusKeyResolver = (
  issuer: string,
  verificationMethod: string
) => unknown | Promise<unknown>;

export interface CheckCredentialStatusOptions {
  /** `url -> status list credential`. Must throw on failure. Default: a safe https fetch. */
  fetchStatusList?: JsonFetcher;
  /**
   * Default: did:key offline, did:web through the DID document, did:webvh
   * through the latest state of its verified log (assertionMethod keys only).
   */
  keyResolver?: StatusKeyResolver;
  /** Fetcher for did:web DID documents used by the default key resolver. */
  fetchDidDocument?: JsonFetcher;
  /** Fetcher for did:webvh logs (raw bytes) used by the default key resolver. */
  fetchDidLog?: DidLogFetcher;
  /** The verifier's clock (default: now). */
  now?: Date | string;
  /** Tolerance on the list's validity window, 0 to 120 (default 30). */
  clockSkewSeconds?: number;
  /**
   * Refuse a list without a verified post-quantum proof (default true).
   * `false` accepts a list with the Ed25519 proof alone, unless the issuer's
   * DID document publishes a post-quantum key.
   */
  requirePostQuantum?: boolean;
  /**
   * Cryptosuites every list must carry a verified proof of, for example
   * `['eddsa-jcs-2022', 'slhdsa128-jcs-2024']`.
   */
  requireSuites?: string[];
}

class Unavailable extends Error {}

function issuerId(v: unknown): string | null {
  if (typeof v === 'string' && v) return v;
  const o = asObj(v);
  return o && typeof o.id === 'string' && o.id ? o.id : null;
}

/**
 * The default status-list key resolver: did:key offline, did:web via its
 * document, did:webvh via the latest state of its verified log, checked
 * against {@link DEFAULT_WEBVH_RECORD} so a rolled-back log is refused (a state
 * read over the default fetch is reused as the verifiers reuse it). Each
 * prefix keeps its trailing colon, so a did:webvh issuer never takes the
 * did:web path.
 */
export function defaultStatusKeyResolver(
  fetchDidDocument?: JsonFetcher,
  fetchDidLog?: DidLogFetcher
): StatusKeyResolver {
  return keyResolverOver(issuerDocuments(fetchDidDocument, fetchDidLog));
}

type IssuerDocuments = (issuer: string) => Promise<Record<string, unknown>> | null;

/**
 * The DID document of a did:web issuer, or of a did:webvh issuer from the
 * latest state of its verified log, read once per issuer; null for any other
 * DID method.
 */
function issuerDocuments(fetchDidDocument?: JsonFetcher, fetchDidLog?: DidLogFetcher): IssuerDocuments {
  const docs = new Map<string, Promise<Record<string, unknown>>>();
  return (issuer: string) => {
    const webvh = isDidWebvh(issuer);
    if (!webvh && !issuer.startsWith('did:web:')) return null;
    let doc = docs.get(issuer);
    if (!doc) {
      doc = webvh
        ? resolveDidWebvhForVerifier(issuer, {
            record: DEFAULT_WEBVH_RECORD,
            fetch: fetchDidLog,
            keep: fetchDidLog === undefined,
          }).then((resolution) => resolution.document)
        : resolveDidWebDocument(issuer, fetchDidDocument);
      // A failed read is reported where the document is used.
      doc.catch(() => undefined);
      docs.set(issuer, doc);
    }
    return doc;
  };
}

function keyResolverOver(documents: IssuerDocuments): StatusKeyResolver {
  return async (issuer: string, vm: string) => {
    if (issuer.startsWith('did:key:')) return ed25519KeyFromDidKey(issuer);
    const doc = documents(issuer);
    if (doc === null) return null;
    const d = await doc;
    try {
      return ed25519KeyFromDocument(d, issuer, vm);
    } catch {
      // not an Ed25519 key: try the post-quantum kinds below
    }
    try {
      return mldsaKeyFromDocument(d, issuer, vm);
    } catch {
      // not an ML-DSA key either
    }
    return assertionKey(d, issuer, vm, 'SLH-DSA-SHA2-128s');
  };
}

function coerceEd25519(key: unknown): crypto.KeyObject | null {
  try {
    if (key instanceof crypto.KeyObject) return key.asymmetricKeyType === 'ed25519' ? key : null;
    if (typeof key === 'string' && key.startsWith('z')) {
      const { algorithm, rawKey } = decodeMultikey(key);
      if (algorithm !== 'Ed25519') return null;
      return crypto.createPublicKey({
        key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(rawKey).toString('base64url') } as crypto.JsonWebKey,
        format: 'jwk',
      });
    }
    const jwk = asObj(key);
    if (jwk && jwk.kty === 'OKP' && jwk.crv === 'Ed25519' && typeof jwk.x === 'string' && !('d' in jwk)) {
      return crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
    }
  } catch {
    return null;
  }
  return null;
}

/** An ML-DSA public key of any level: raw bytes or a "u" Multikey. */
function coerceMlDsa(key: unknown): Uint8Array | null {
  if (key instanceof Uint8Array) return mldsaAlgorithmOfLength(key.length) !== undefined ? key : null;
  if (typeof key === 'string' && key.startsWith('u')) {
    try {
      const { algorithm, rawKey } = decodeMultikey(key);
      return (MLDSA_ALGORITHMS as readonly string[]).includes(algorithm) ? rawKey : null;
    } catch {
      return null;
    }
  }
  return null;
}

function coerceSlhDsa128(key: unknown): Uint8Array | null {
  if (key instanceof Uint8Array) return key.length === 32 ? key : null;
  if (typeof key === 'string') {
    try {
      const { algorithm, rawKey } = decodeMultikey(key);
      return algorithm === 'SLH-DSA-SHA2-128s' && rawKey.length === 32 ? rawKey : null;
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * The ML-DSA suite of the key `doc` publishes for `did` in its `#key-2`
 * slot, by the key's level: `mldsa44-jcs-2024` when it cannot be read.
 */
function publishedMlDsaSuite(doc: Record<string, unknown>, did: string): string {
  try {
    return mldsaSuiteOfPublic(mldsaKeyFromDocument(doc, did, `${did}#key-2`));
  } catch {
    return MLDSA44_CRYPTOSUITE_ID;
  }
}

/** Which post-quantum assertion keys `doc` lists for `did` (the core's rule; closed when unreadable). */
function publishedSuites(doc: Record<string, unknown>, did: string): { mldsa: boolean; slhdsa128: boolean } {
  try {
    // The rules read no number, so one past 64 bits goes over as 0.
    const document = wideNumbersAsZero(doc);
    const r = proofCall<{ mldsa: boolean; slhdsa128: boolean }>({ op: 'documentPublishes', document, did });
    return { mldsa: r.mldsa === true, slhdsa128: r.slhdsa128 === true };
  } catch {
    return { mldsa: true, slhdsa128: true };
  }
}

async function resolveKey(resolver: StatusKeyResolver, issuer: string, vm: string): Promise<unknown> {
  try {
    return await resolver(issuer, vm);
  } catch {
    throw new Unavailable('no key to check the status list signature with');
  }
}

/**
 * Check one fetched status list for `issuer` in the core: the issuer, the
 * validity window, the proof bounds and purposes, and the signature under the
 * keys the resolver gives for the list's own verification methods.
 */
async function checkList(
  lst: unknown,
  issuer: string,
  resolver: StatusKeyResolver,
  now: string,
  skew: number,
  purpose: unknown,
  required: { requirePostQuantum: boolean; requireSuites: string[] | undefined }
): Promise<void> {
  if (!asObj(lst)) throw new Unavailable('status list is not a JSON object');
  let needed: { issuer: string | null; proofs: Array<{ cryptosuite: string; verificationMethod: string }> };
  try {
    needed = statusRules({ op: 'keysNeeded', list: lst });
  } catch {
    throw new Unavailable('status list is malformed');
  }
  let ed: Uint8Array | null = null;
  let ml: Uint8Array | null = null;
  let slh: Uint8Array | null = null;
  // Every proof on a list must verify with a key the issuer lists for its
  // assertions: a proof whose key cannot be found is refused.
  let missing = false;
  if (needed.issuer === issuer) {
    for (const p of needed.proofs) {
      if (!proofNamesIssuer(p, issuer)) continue;
      if (p.cryptosuite === 'eddsa-jcs-2022') {
        const k = coerceEd25519(await resolveKey(resolver, issuer, p.verificationMethod));
        if (k === null) missing = true;
        else ed ??= ed25519RawPublicKey(k);
      } else if (isMlDsaCryptosuite(p.cryptosuite)) {
        const k = coerceMlDsa(await resolveKey(resolver, issuer, p.verificationMethod));
        if (k === null) missing = true;
        else ml ??= k;
      } else if (p.cryptosuite === SLHDSA128_CRYPTOSUITE_ID) {
        const k = coerceSlhDsa128(await resolveKey(resolver, issuer, p.verificationMethod));
        if (k === null) missing = true;
        else slh ??= k;
      }
    }
  }
  if (missing) throw new Unavailable('no key to check the status list signature with');
  let r: { ok: boolean; reason: string | null };
  try {
    r = statusRules({
      op: 'validate',
      list: lst,
      issuer,
      ed25519Key: ed ? Buffer.from(ed).toString('base64') : undefined,
      mldsaKey: ml ? Buffer.from(ml).toString('base64') : undefined,
      slhdsa128Key: slh ? Buffer.from(slh).toString('base64') : undefined,
      requirePostQuantum: required.requirePostQuantum,
      requireSuites: required.requireSuites,
      purpose: typeof purpose === 'string' ? purpose : undefined,
      now,
      clockSkewSeconds: skew,
    });
  } catch {
    throw new Unavailable('status list is malformed');
  }
  if (!r.ok) throw new Unavailable(r.reason ?? 'status list does not verify');
}

/**
 * Check every status entry a credential carries, failing closed. Mirrors
 * `vouch.status_list.check_credential_status`.
 *
 * For each `credentialStatus` entry (one object, or an array of them):
 *
 * 1. The entry must be a `BitstringStatusListEntry`; any other type cannot be
 *    checked, so the result is `status_unavailable`.
 * 2. The status list credential is fetched (https only, no redirects, a total
 *    deadline and a 5 MiB cap, unless the caller passes its own fetcher).
 * 3. The core checks the list: its issuer must equal the credential's issuer,
 *    now must fall in the list's validity window, and every proof on the list
 *    must use `proofPurpose: assertionMethod` with a verificationMethod of the
 *    issuer's DID and verify with the key the resolver returns for it.
 * 4. The strict profile of {@link verifyStatus} is applied and the bit read. A
 *    set `revocation` bit gives `revoked`, a set `suspension` bit gives
 *    `suspended`; a `message` bit does not refuse.
 *
 * Any failure along the way gives `status_unavailable`. Nothing is cached, so
 * a later call tries again.
 *
 * @throws ProtocolTimeError `now` or the skew is not acceptable (a caller
 *   error, not a status result).
 */
export async function checkCredentialStatus(
  credential: unknown,
  opts: CheckCredentialStatusOptions = {}
): Promise<StatusCheckResult> {
  resolveNowNs(opts.now);
  const now = opts.now === undefined || opts.now === null ? new Date().toISOString() : opts.now instanceof Date ? opts.now.toISOString() : opts.now;
  const skew = checkClockSkew(opts.clockSkewSeconds ?? 30);
  const requirePostQuantum = requiresPostQuantum(opts.requirePostQuantum);
  if (
    opts.requireSuites !== undefined &&
    (!Array.isArray(opts.requireSuites) || !opts.requireSuites.every((s) => typeof s === 'string'))
  ) {
    throw new TypeError('requireSuites must be a list of cryptosuite names');
  }
  const required = {
    requirePostQuantum,
    requireSuites: opts.requireSuites === undefined ? undefined : [...opts.requireSuites],
  };
  const cred = asObj(credential);
  if (!cred) return { ok: false, reason: STATUS_UNAVAILABLE, detail: 'credential is not an object' };
  if (!('credentialStatus' in cred)) {
    return { ok: true, reason: STATUS_NONE, detail: 'credential carries no status entry' };
  }
  const raw = cred.credentialStatus;
  const entries: unknown[] = asObj(raw) ? [raw] : Array.isArray(raw) ? raw : [];
  if (entries.length === 0) {
    return { ok: false, reason: STATUS_UNAVAILABLE, detail: 'credentialStatus is malformed' };
  }
  if (entries.length > MAX_STATUS_ENTRIES) {
    return { ok: false, reason: STATUS_UNAVAILABLE, detail: 'too many credentialStatus entries' };
  }
  const issuer = issuerId(cred.issuer);
  if (!issuer) return { ok: false, reason: STATUS_UNAVAILABLE, detail: 'credential has no issuer' };

  const fetchList: JsonFetcher =
    opts.fetchStatusList ?? ((url: string) => safeFetchJson(url, { maxBytes: MAX_STATUS_LIST_BYTES, maxValues: MAX_LIST_VALUES, framed: true }));
  let resolver = opts.keyResolver;
  if (resolver === undefined) {
    // Keys come from the issuer's DID document, so the post-quantum keys it
    // publishes are required on its lists.
    const documents = issuerDocuments(opts.fetchDidDocument, opts.fetchDidLog);
    resolver = keyResolverOver(documents);
    const doc = documents(issuer);
    if (doc !== null) {
      let published: { mldsa: boolean; slhdsa128: boolean } | null = null;
      let mlSuite = MLDSA44_CRYPTOSUITE_ID;
      try {
        const d = await doc;
        published = publishedSuites(d, issuer);
        mlSuite = publishedMlDsaSuite(d, issuer);
      } catch {
        // An unreadable document leaves every proof without a key: refused below.
      }
      // Each published key asks for its own proof, by name: a proof of the
      // other suite does not stand in for it. The ML-DSA proof is the one of
      // the published key's level.
      for (const [listed, suite] of [
        [published?.mldsa, mlSuite],
        [published?.slhdsa128, SLHDSA128_CRYPTOSUITE_ID],
      ] as const) {
        if (!listed) continue;
        const suites = required.requireSuites ?? [];
        if (!suites.includes(suite)) suites.push(suite);
        required.requireSuites = suites;
      }
    }
  }
  const lists = new Map<string, unknown>();
  for (const e of entries) {
    const entry = asObj(e);
    if (!entry || entry.type !== BITSTRING_STATUS_LIST_ENTRY_TYPE) {
      return { ok: false, reason: STATUS_UNAVAILABLE, detail: 'credentialStatus entry type is not supported' };
    }
    const url = entry.statusListCredential;
    if (typeof url !== 'string' || !url) {
      return { ok: false, reason: STATUS_UNAVAILABLE, detail: 'credentialStatus is malformed' };
    }
    let isSet: boolean;
    try {
      if (!lists.has(url)) {
        let lst: unknown;
        try {
          lst = await fetchList(url);
        } catch {
          throw new Unavailable('status list could not be fetched');
        }
        lists.set(url, lst);
        await checkList(lst, issuer, resolver, now, skew, entry.statusPurpose, required);
      }
      try {
        isSet = verifyStatus({
          credentialStatus: entry,
          statusListCredential: lists.get(url) as Record<string, unknown>,
        });
      } catch {
        throw new Unavailable('status list does not match the strict profile');
      }
    } catch (err) {
      if (err instanceof Unavailable) {
        return { ok: false, reason: STATUS_UNAVAILABLE, detail: err.message };
      }
      if (err instanceof ProtocolTimeError) throw err;
      return { ok: false, reason: STATUS_UNAVAILABLE, detail: 'status could not be established' };
    }
    if (isSet) {
      if (entry.statusPurpose === STATUS_PURPOSE_REVOCATION) {
        return { ok: false, reason: STATUS_REVOKED, detail: 'credential is revoked' };
      }
      if (entry.statusPurpose === STATUS_PURPOSE_SUSPENSION) {
        return { ok: false, reason: STATUS_SUSPENDED, detail: 'credential is suspended' };
      }
    }
  }
  return { ok: true, reason: STATUS_OK, detail: 'every status entry checked' };
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}
